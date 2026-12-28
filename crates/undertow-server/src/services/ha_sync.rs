//! High-Availability (HA) Controller primary/standby live state synchronization and failover promotion.
//!
//! Security model:
//! - Every `HaSyncBundle` is AEAD-encrypted under an HKDF key derived from the shared Fleet Root
//!   Identity AND Ed25519-signed by the Primary's root key over a canonical domain-separated digest.
//! - Standby strictly enforces root trust, signature verification, timestamp freshness ([-300s, +60s]),
//!   and monotonic `bundle_revision` anti-downgrade before mutating local state.
//! - While in `Standby` role, dynamic listeners and proxy pools are staged to disk without binding
//!   conflicting ports; promoting to `Primary` unlocks Fleet writes and activates all staged services.

mod client;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio::time::sleep;
use tracing::{info, warn};
use undertow_protocol::fleet::FleetStateSnapshot;
use undertow_transport::{
    chacha_open_random_nonce, chacha_seal_random_nonce, hkdf_sha256, parse_ed25519_pubkey_hex,
    validate_private_file, verify_ed25519_signature, write_private_file, IdentityKeyPair,
    Sha256Hasher, ED25519_SIGNATURE_LEN,
};
use zeroize::Zeroizing;

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::desired_cascades::DesiredCascadeRegistry;
use crate::services::desired_tunnels::DesiredTunnelRegistry;
use crate::services::listeners::ServerListenerRegistry;
use crate::services::proxy_accounts::PersistedProxyAccounts;
use crate::services::proxy_acl::{ProxyAclPolicy, ProxyAclRegistry};
use crate::services::proxy_pool::ProxyPoolRegistry;
use crate::services::webhooks::{redact_webhook_url, StoredWebhook};

use client::fetch_remote_bundle;

const HA_BUNDLE_SCHEMA_VERSION: u32 = 1;
const HA_STATE_FILE_VERSION: u32 = 1;
const MAX_PAST_SKEW_SECS: u64 = 300;
const MAX_FUTURE_SKEW_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedHaRevisions {
    version: u32,
    applied_revision: u64,
    exported_revision: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaRole {
    #[default]
    Standalone,
    Primary,
    Standby,
}

impl HaRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Primary => "primary",
            Self::Standby => "standby",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "standalone" => Ok(Self::Standalone),
            "primary" => Ok(Self::Primary),
            "standby" => Ok(Self::Standby),
            other => {
                bail!("invalid --ha-role {other:?} (expected standalone, primary, or standby)")
            }
        }
    }
}

#[derive(Clone)]
pub struct HaConfig {
    pub role: HaRole,
    pub primary_url: Option<String>,
    pub sync_token: Option<Zeroizing<String>>,
    pub sync_interval_secs: u64,
    pub tls_pin_sha256: Option<String>,
    /// Automatically promote Standby after this many consecutive sync failures (0 = manual only).
    pub auto_promote_after_failures: u32,
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            role: HaRole::Standalone,
            primary_url: None,
            sync_token: None,
            sync_interval_secs: 10,
            tls_pin_sha256: None,
            auto_promote_after_failures: 0,
        }
    }
}

impl std::fmt::Debug for HaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaConfig")
            .field("role", &self.role)
            .field(
                "primary_url",
                &self.primary_url.as_deref().map(redact_webhook_url),
            )
            .field("sync_interval_secs", &self.sync_interval_secs)
            .field(
                "auto_promote_after_failures",
                &self.auto_promote_after_failures,
            )
            .finish_non_exhaustive()
    }
}

/// Cryptographically signed & AEAD-encrypted HA replication bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaSyncBundle {
    pub schema_version: u32,
    pub bundle_revision: u64,
    pub exported_at_secs: u64,
    pub primary_root_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_snapshot_hex: Option<String>,
    pub config_ciphertext_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HaConfigPayload {
    desired_tunnels_json: String,
    desired_cascades_json: String,
    listeners_json: String,
    proxy_pools_json: String,
    proxy_acl: ProxyAclPolicy,
    proxy_accounts: PersistedProxyAccounts,
    webhooks: Vec<StoredWebhook>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HaStatusView {
    pub role: HaRole,
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_url_redacted: Option<String>,
    pub sync_interval_secs: u64,
    pub auto_promote_after_failures: u32,
    pub applied_revision: u64,
    pub exported_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sync_ok_ms: Option<u64>,
    pub consecutive_failures: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promoted_at_ms: Option<u64>,
    pub fleet_read_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HaSyncApplySummary {
    pub bundle_revision: u64,
    pub already_current: bool,
    pub fleet_merged: bool,
    pub tunnels_count: usize,
    pub cascades_count: usize,
    pub staged_listeners_count: usize,
    pub staged_pools_count: usize,
    pub accounts_count: usize,
    pub webhooks_count: usize,
}

struct HaState {
    role: HaRole,
    applied_revision: u64,
    last_sync_ok_ms: Option<u64>,
    consecutive_failures: u32,
    last_error: Option<String>,
    promoted_at_ms: Option<u64>,
}

/// Cohesive owner of HA controller role, signed bundle replication, and promotion lifecycle.
pub struct HaSyncManager {
    config: HaConfig,
    state_path: Option<PathBuf>,
    aead_key: Zeroizing<[u8; 32]>,
    export_rev: AtomicU64,
    sync_lock: tokio::sync::Mutex<()>,
    apply_op_lock: Mutex<()>,
    state: Mutex<HaState>,
}

impl HaSyncManager {
    pub fn new(
        server_identity: &IdentityKeyPair,
        config: HaConfig,
        state_path: Option<PathBuf>,
    ) -> Self {
        let aead_key = derive_ha_aead_key(server_identity);
        let (persisted_applied, persisted_exported) = state_path
            .as_deref()
            .and_then(|p| load_ha_revisions(p).ok())
            .unwrap_or((0, 0));
        let init_rev = now_unix_secs()
            .max(persisted_exported)
            .max(persisted_applied)
            .max(1);
        let role = config.role;
        Self {
            config,
            state_path,
            aead_key,
            export_rev: AtomicU64::new(init_rev),
            sync_lock: tokio::sync::Mutex::new(()),
            apply_op_lock: Mutex::new(()),
            state: Mutex::new(HaState {
                role,
                applied_revision: persisted_applied,
                last_sync_ok_ms: None,
                consecutive_failures: 0,
                last_error: None,
                promoted_at_ms: None,
            }),
        }
    }

    fn persist_revisions(&self, applied_revision: u64, exported_revision: u64) -> Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let doc = PersistedHaRevisions {
            version: HA_STATE_FILE_VERSION,
            applied_revision,
            exported_revision,
        };
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        write_private_file(path, &bytes).map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }

    pub fn role(&self) -> HaRole {
        self.state.lock().unwrap().role
    }

    pub fn status_view(&self, inner: &ControllerInner) -> HaStatusView {
        let g = self.state.lock().unwrap();
        let fleet_read_only = inner
            .config
            .fleet_registry
            .as_ref()
            .is_some_and(|f| f.is_read_only());
        HaStatusView {
            role: g.role,
            configured: g.role != HaRole::Standalone || self.config.primary_url.is_some(),
            primary_url_redacted: self.config.primary_url.as_deref().map(redact_webhook_url),
            sync_interval_secs: self.config.sync_interval_secs.clamp(1, 300),
            auto_promote_after_failures: self.config.auto_promote_after_failures,
            applied_revision: g.applied_revision,
            exported_revision: self.export_rev.load(Ordering::Relaxed),
            last_sync_ok_ms: g.last_sync_ok_ms,
            consecutive_failures: g.consecutive_failures,
            last_error: g.last_error.clone(),
            promoted_at_ms: g.promoted_at_ms,
            fleet_read_only,
        }
    }

    /// Exports a root-signed, AEAD-encrypted replication bundle from an active Primary controller.
    pub fn export_bundle(&self, inner: &ControllerInner) -> Result<HaSyncBundle> {
        if self.role() == HaRole::Standby {
            bail!("standby controller cannot export authoritative HA bundle");
        }
        let now_secs = now_unix_secs();
        let fleet_snapshot_hex = if let Some(fleet) = &inner.config.fleet_registry {
            let snap = fleet
                .export_snapshot(&inner.security)
                .map_err(anyhow::Error::msg)?;
            Some(snap.to_hex().map_err(|e| anyhow::anyhow!("{e}"))?)
        } else {
            None
        };
        let acl_v = inner.proxy_acl.view();
        let payload = HaConfigPayload {
            desired_tunnels_json: inner.desired_tunnels.export_ha_json()?,
            desired_cascades_json: inner.desired_cascades.export_ha_json()?,
            listeners_json: inner.listeners.export_ha_json()?,
            proxy_pools_json: inner.proxy_pools.export_ha_json()?,
            proxy_acl: ProxyAclPolicy {
                enabled: acl_v.enabled,
                block_cloud_metadata: acl_v.block_cloud_metadata,
                block_loopback: acl_v.block_loopback,
                block_private_lan: acl_v.block_private_lan,
                allow_rules: acl_v.allow_rules,
                deny_rules: acl_v.deny_rules,
            },
            proxy_accounts: inner.proxy_accounts.export_persisted(),
            webhooks: inner.webhooks.export_stored(),
        };
        let bundle_revision = self
            .export_rev
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let applied_rev = self.state.lock().unwrap().applied_revision;
        let _ = self.persist_revisions(applied_rev, bundle_revision);
        let root_id = inner.security.server_identity();
        let root_pub_hex = root_id.public_key_hex();
        let aad = bundle_aad(
            HA_BUNDLE_SCHEMA_VERSION,
            bundle_revision,
            now_secs,
            &root_pub_hex,
        );
        let plain = serde_json::to_vec(&payload)?;
        let ct = chacha_seal_random_nonce(&plain, &aad, Some(&*self.aead_key))
            .map_err(|e| anyhow::anyhow!("encrypt HA bundle failed: {e}"))?;
        let ct_hex = hex::encode(ct);
        let msg = canonical_signing_bytes(
            HA_BUNDLE_SCHEMA_VERSION,
            bundle_revision,
            now_secs,
            &root_pub_hex,
            fleet_snapshot_hex.as_deref(),
            &ct_hex,
        );
        let sig = root_id
            .sign(&msg)
            .map_err(|e| anyhow::anyhow!("sign HA bundle failed: {e}"))?;
        Ok(HaSyncBundle {
            schema_version: HA_BUNDLE_SCHEMA_VERSION,
            bundle_revision,
            exported_at_secs: now_secs,
            primary_root_pubkey_hex: root_pub_hex,
            fleet_snapshot_hex,
            config_ciphertext_hex: ct_hex,
            signature_hex: hex::encode(sig),
        })
    }

    /// Verifies and applies a signed `HaSyncBundle` onto a `Standby` controller.
    pub fn apply_bundle(
        &self,
        inner: &ControllerInner,
        bundle: &HaSyncBundle,
    ) -> Result<HaSyncApplySummary> {
        let _op = self.apply_op_lock.lock().unwrap();
        if self.role() != HaRole::Standby {
            bail!("only a Standby controller may apply incoming HA sync bundles");
        }
        if bundle.schema_version != HA_BUNDLE_SCHEMA_VERSION {
            bail!(
                "unsupported HA bundle schema_version {}",
                bundle.schema_version
            );
        }
        let signer_pk = parse_ed25519_pubkey_hex(&bundle.primary_root_pubkey_hex)
            .map_err(|e| anyhow::anyhow!("invalid primary_root_pubkey_hex: {e}"))?;
        let trusted_roots = if let Some(fleet) = &inner.config.fleet_registry {
            fleet.trust_roots()
        } else {
            vec![inner.security.server_identity().public_key_bytes()]
        };
        if !trusted_roots.iter().any(|r| r == &signer_pk) {
            bail!("HA bundle signer is not in trusted root keys");
        }
        let sig_raw = hex::decode(bundle.signature_hex.trim())
            .map_err(|_| anyhow::anyhow!("invalid HA signature hex"))?;
        let sig: [u8; ED25519_SIGNATURE_LEN] = sig_raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid HA signature length"))?;
        let msg = canonical_signing_bytes(
            bundle.schema_version,
            bundle.bundle_revision,
            bundle.exported_at_secs,
            &bundle.primary_root_pubkey_hex,
            bundle.fleet_snapshot_hex.as_deref(),
            &bundle.config_ciphertext_hex,
        );
        verify_ed25519_signature(&signer_pk, &msg, &sig)
            .map_err(|_| anyhow::anyhow!("HA bundle Ed25519 signature verification failed"))?;

        let now_secs = now_unix_secs();
        if bundle.exported_at_secs.saturating_add(MAX_PAST_SKEW_SECS) < now_secs {
            bail!("HA bundle timestamp is stale (> {MAX_PAST_SKEW_SECS}s old)");
        }
        if bundle.exported_at_secs > now_secs.saturating_add(MAX_FUTURE_SKEW_SECS) {
            bail!("HA bundle timestamp is too far in the future");
        }

        let prev_rev = self.state.lock().unwrap().applied_revision;
        if bundle.bundle_revision < prev_rev {
            bail!(
                "refusing HA downgrade: incoming revision {} < applied revision {}",
                bundle.bundle_revision,
                prev_rev
            );
        }
        if prev_rev > 0 && bundle.bundle_revision == prev_rev {
            let mut g = self.state.lock().unwrap();
            g.last_sync_ok_ms = Some(now_unix_ms());
            g.consecutive_failures = 0;
            g.last_error = None;
            inner.telemetry.record_ha_sync_ok(prev_rev, now_secs);
            return Ok(HaSyncApplySummary {
                bundle_revision: prev_rev,
                already_current: true,
                fleet_merged: false,
                tunnels_count: 0,
                cascades_count: 0,
                staged_listeners_count: 0,
                staged_pools_count: 0,
                accounts_count: 0,
                webhooks_count: 0,
            });
        }

        let aad = bundle_aad(
            bundle.schema_version,
            bundle.bundle_revision,
            bundle.exported_at_secs,
            &bundle.primary_root_pubkey_hex,
        );
        let ct = hex::decode(bundle.config_ciphertext_hex.trim())
            .map_err(|_| anyhow::anyhow!("invalid HA config ciphertext hex"))?;
        let plain = chacha_open_random_nonce(&ct, &aad, Some(&*self.aead_key))
            .map_err(|e| anyhow::anyhow!("decrypt HA config payload failed: {e}"))?;
        let payload: HaConfigPayload = serde_json::from_slice(&plain)?;

        // Pre-validate ALL 8 subsystems before mutating any state (P0-6 atomicity).
        let parsed_fleet_snap = if let (Some(fleet), Some(snap_hex)) =
            (&inner.config.fleet_registry, &bundle.fleet_snapshot_hex)
        {
            let snap = FleetStateSnapshot::from_hex(snap_hex)
                .map_err(|e| anyhow::anyhow!("parse HA fleet snapshot failed: {e}"))?;
            let (_, _, _, _, conflicts, _) =
                fleet.preview_snapshot(&snap).map_err(anyhow::Error::msg)?;
            if conflicts > 0 {
                bail!("refusing HA fleet snapshot with {conflicts} identity binding conflicts");
            }
            Some(snap)
        } else {
            None
        };
        DesiredTunnelRegistry::validate_ha_json(&payload.desired_tunnels_json)?;
        DesiredCascadeRegistry::validate_ha_json(&payload.desired_cascades_json)?;
        ServerListenerRegistry::validate_ha_json(&payload.listeners_json)?;
        ProxyPoolRegistry::validate_ha_json(&payload.proxy_pools_json)?;
        ProxyAclRegistry::validate_policy(&payload.proxy_acl).map_err(anyhow::Error::msg)?;
        inner
            .proxy_accounts
            .validate_import_persisted(&payload.proxy_accounts)?;
        inner.webhooks.validate_import_stored(&payload.webhooks)?;

        let mut fleet_merged = false;
        if let (Some(fleet), Some(snap)) = (&inner.config.fleet_registry, parsed_fleet_snap) {
            fleet.import_snapshot(&snap).map_err(anyhow::Error::msg)?;
            fleet_merged = true;
        }

        let tunnels_count = inner
            .desired_tunnels
            .import_ha_json(&payload.desired_tunnels_json)?;
        let cascades_count = inner
            .desired_cascades
            .import_ha_json(&payload.desired_cascades_json)?;
        let staged_listeners_count = inner.listeners.stage_ha_json(&payload.listeners_json)?;
        let staged_pools_count = inner.proxy_pools.stage_ha_json(&payload.proxy_pools_json)?;
        inner.proxy_acl.update(payload.proxy_acl, None)?;
        let accounts_count = payload.proxy_accounts.items.len();
        inner
            .proxy_accounts
            .import_persisted(payload.proxy_accounts)?;
        let webhooks_count = payload.webhooks.len();
        inner.webhooks.import_stored(payload.webhooks)?;

        self.export_rev
            .fetch_max(bundle.bundle_revision, Ordering::AcqRel);
        let next_exp = self.export_rev.load(Ordering::Acquire);
        self.persist_revisions(bundle.bundle_revision, next_exp)?;
        {
            let mut g = self.state.lock().unwrap();
            g.applied_revision = bundle.bundle_revision;
            g.last_sync_ok_ms = Some(now_unix_ms());
            g.consecutive_failures = 0;
            g.last_error = None;
        }
        inner
            .telemetry
            .record_ha_sync_ok(bundle.bundle_revision, now_secs);
        inner.bump_epoch();

        Ok(HaSyncApplySummary {
            bundle_revision: bundle.bundle_revision,
            already_current: false,
            fleet_merged,
            tunnels_count,
            cascades_count,
            staged_listeners_count,
            staged_pools_count,
            accounts_count,
            webhooks_count,
        })
    }

    /// Pulls the latest signed bundle from the configured Primary URL and applies it.
    pub async fn sync_once(&self, inner: &Arc<ControllerInner>) -> Result<HaSyncApplySummary> {
        let _guard = self.sync_lock.lock().await;
        if self.role() != HaRole::Standby {
            bail!("sync_once is only valid in Standby role");
        }
        let Some(url) = self.config.primary_url.as_deref() else {
            bail!("--ha-primary-url is not configured");
        };
        let Some(token) = self.config.sync_token.as_deref() else {
            bail!("--ha-sync-token-file is not configured");
        };
        let bundle =
            match fetch_remote_bundle(url, token.as_str(), self.config.tls_pin_sha256.as_deref())
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    self.record_sync_failure(inner, &e.to_string()).await;
                    return Err(e);
                }
            };
        match self.apply_bundle(inner, &bundle) {
            Ok(summary) => Ok(summary),
            Err(e) => {
                self.record_sync_failure(inner, &e.to_string()).await;
                Err(e)
            }
        }
    }

    async fn record_sync_failure(&self, inner: &Arc<ControllerInner>, err_msg: &str) {
        let should_promote = {
            let mut g = self.state.lock().unwrap();
            g.consecutive_failures = g.consecutive_failures.saturating_add(1);
            g.last_error = Some(err_msg.to_string());
            g.role == HaRole::Standby
                && self.config.auto_promote_after_failures > 0
                && g.consecutive_failures >= self.config.auto_promote_after_failures
        };
        inner.telemetry.record_ha_sync_err();
        inner.audit_event(
            AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Error)
                .with_subject("ha_controller")
                .with_detail(&format!("ha_sync_failed:{err_msg}")),
        );
        if should_promote {
            warn!(
                failures = self.config.auto_promote_after_failures,
                "HA primary unreachable threshold reached; auto-promoting Standby to Primary"
            );
            let _ = self.promote_to_primary_inner(inner, "auto_failover");
        }
    }

    /// Promotes a `Standby` controller to writable `Primary` and activates staged services.
    pub fn promote_to_primary(
        &self,
        inner: &Arc<ControllerInner>,
        trigger: &str,
    ) -> Result<HaStatusView> {
        self.promote_to_primary_inner(inner, trigger)
    }

    fn promote_to_primary_inner(
        &self,
        inner: &Arc<ControllerInner>,
        trigger: &str,
    ) -> Result<HaStatusView> {
        let _op = self.apply_op_lock.lock().unwrap();
        {
            let mut g = self.state.lock().unwrap();
            if g.role != HaRole::Standby {
                bail!("controller is already in {:?} role (not Standby)", g.role);
            }
            g.role = HaRole::Primary;
            g.promoted_at_ms = Some(now_unix_ms());
            g.last_error = None;
        }
        if let Some(fleet) = &inner.config.fleet_registry {
            fleet.set_read_only(false);
        }
        crate::services::listeners::spawn_restore_persisted(inner.clone());
        crate::services::proxy_pool::spawn_restore_persisted(inner.clone());
        for uuid in inner.topology_node_uuids() {
            crate::services::desired_tunnels::maybe_restore_for_node(inner.clone(), uuid.clone());
            crate::services::desired_cascades::maybe_restore_for_node(inner.clone(), uuid);
        }
        inner.bump_epoch();
        info!(trigger, "HA Standby promoted to active Primary controller");
        inner.audit_event(
            AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
                .with_subject("ha_controller")
                .with_detail(&format!("ha_promoted_to_primary:{trigger}")),
        );
        Ok(self.status_view(inner))
    }
}

pub(crate) fn spawn_ha_sync_worker(inner: Arc<ControllerInner>) {
    if inner.ha_sync.role() != HaRole::Standby || inner.ha_sync.config.primary_url.is_none() {
        return;
    }
    let interval = Duration::from_secs(inner.ha_sync.config.sync_interval_secs.clamp(1, 300));
    tokio::spawn(async move {
        let mut shutdown_rx = inner.subscribe_shutdown();
        let mut first = true;
        loop {
            let wait = if first {
                first = false;
                Duration::from_millis(500)
            } else {
                interval
            };
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                _ = sleep(wait) => {
                    if inner.is_shutdown() || inner.ha_sync.role() != HaRole::Standby {
                        break;
                    }
                    let _ = inner.ha_sync.sync_once(&inner).await;
                }
            }
        }
    });
}

fn load_ha_revisions(path: &std::path::Path) -> Result<(u64, u64)> {
    if !path.exists() {
        return Ok((0, 0));
    }
    validate_private_file(path).map_err(anyhow::Error::new)?;
    let raw = std::fs::read_to_string(path)?;
    let doc: PersistedHaRevisions = serde_json::from_str(&raw)?;
    if doc.version != HA_STATE_FILE_VERSION {
        bail!("unsupported ha_state.json version {}", doc.version);
    }
    Ok((doc.applied_revision, doc.exported_revision))
}

fn derive_ha_aead_key(id: &IdentityKeyPair) -> Zeroizing<[u8; 32]> {
    let pkcs8 = id.to_pkcs8_hex();
    hkdf_sha256(
        b"undertow-ha-sync-v1-salt",
        pkcs8.as_bytes(),
        b"undertow-ha-config-aead",
    )
    .expect("hkdf-sha256")
}

fn bundle_aad(version: u32, rev: u64, exported_at: u64, root_pub_hex: &str) -> Vec<u8> {
    format!("undertow-ha-v{version}:{rev}:{exported_at}:{root_pub_hex}").into_bytes()
}

fn canonical_signing_bytes(
    version: u32,
    rev: u64,
    exported_at: u64,
    root_pub_hex: &str,
    fleet_snap_hex: Option<&str>,
    ct_hex: &str,
) -> Vec<u8> {
    let mut h_fleet = Sha256Hasher::new();
    h_fleet.update(fleet_snap_hex.unwrap_or("").as_bytes());
    let fleet_digest = hex::encode(h_fleet.finish());

    let mut h_ct = Sha256Hasher::new();
    h_ct.update(ct_hex.as_bytes());
    let ct_digest = hex::encode(h_ct.finish());

    format!(
        "undertow-ha-bundle-v1:{version}:{rev}:{exported_at}:{root_pub_hex}:{fleet_digest}:{ct_digest}"
    )
    .into_bytes()
}
