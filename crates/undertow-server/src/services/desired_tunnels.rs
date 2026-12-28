//! Persistent server-side desired tunnel rules (`0600`) with automatic replay
//! once a verified, non-revoked node reconnects after a server restart.
//!
//! Security properties:
//! - Persisted with `0600` permissions via `write_private_file`; validated on load.
//! - SOCKS5 passwords are AEAD-encrypted (`ChaCha20-Poly1305`) using a 32-byte key
//!   derived from the server's persistent Ed25519 root identity (never plaintext on disk).
//! - Public DTOs (`DesiredTunnelView`) never expose passwords or ciphertext.
//! - Revoked nodes are purged and never auto-restored.

mod ha;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use undertow_protocol::Sha256Hasher;
use undertow_transport::{
    chacha_open_random_nonce, chacha_seal_random_nonce, fill_random, validate_private_file,
    write_private_file, IdentityKeyPair,
};
use zeroize::Zeroizing;

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::{backward, forward, socks};

const TUNNELS_STATE_VERSION: u32 = 1;
const MAX_DESIRED_RULES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesiredTunnelKind {
    Socks,
    Forward,
    Backward,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TunnelRestoreStatus {
    Active,
    WaitingNode,
    Restoring,
    Restored,
    Expiring,
    Failed { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTunnelRule {
    id: String,
    node_uuid: String,
    kind: DesiredTunnelKind,
    #[serde(default)]
    name: String,
    listen_addr: String,
    #[serde(default)]
    target_addr: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password_enc: String,
    #[serde(default = "default_true")]
    auto_restore: bool,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    #[serde(default)]
    updated_at_ms: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTunnelFile {
    version: u32,
    #[serde(default)]
    rules: Vec<StoredTunnelRule>,
}

/// Sanitized, secret-free view exposed to Web/API/status consumers.
#[derive(Debug, Clone, Serialize)]
pub struct DesiredTunnelView {
    pub id: String,
    pub node_uuid: String,
    pub kind: DesiredTunnelKind,
    pub name: String,
    pub listen_addr: String,
    pub target_addr: String,
    pub has_auth: bool,
    pub auto_restore: bool,
    pub expires_at_ms: Option<u64>,
    pub remaining_secs: Option<u64>,
    pub restore_status: TunnelRestoreStatus,
    pub updated_at_ms: u64,
}

#[derive(Clone)]
struct RuleEntry {
    stored: StoredTunnelRule,
    status: TunnelRestoreStatus,
}

struct DesiredInner {
    rules: Vec<RuleEntry>,
    in_flight_nodes: HashSet<String>,
}

pub(crate) struct DesiredTunnelRegistry {
    state_file: Option<PathBuf>,
    seal_key: Zeroizing<[u8; 32]>,
    enabled: bool,
    inner: Mutex<DesiredInner>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_rule_id() -> String {
    let mut b = [0u8; 8];
    let _ = fill_random(&mut b);
    format!("dt_{}", hex::encode(b))
}

fn derive_seal_key(identity: &IdentityKeyPair) -> Zeroizing<[u8; 32]> {
    let pkcs8 = identity.to_pkcs8_hex();
    let mut h = Sha256Hasher::new();
    h.update(b"ut-v4-desired-tunnels-seal-key-v1:");
    h.update(pkcs8.as_bytes());
    Zeroizing::new(h.finish())
}

fn aad_for_rule(node_uuid: &str, listen_addr: &str) -> Vec<u8> {
    format!("ut-v4-socks-pw:{node_uuid}:{listen_addr}").into_bytes()
}

fn seal_password(
    key: &[u8; 32],
    node_uuid: &str,
    listen_addr: &str,
    password: &str,
) -> Result<String, String> {
    if password.is_empty() {
        return Ok(String::new());
    }
    let aad = aad_for_rule(node_uuid, listen_addr);
    let ct = chacha_seal_random_nonce(password.as_bytes(), &aad, Some(key))
        .map_err(|e| e.to_string())?;
    Ok(hex::encode(ct))
}

fn open_password(
    key: &[u8; 32],
    node_uuid: &str,
    listen_addr: &str,
    password_enc: &str,
) -> Result<String, String> {
    if password_enc.is_empty() {
        return Ok(String::new());
    }
    let raw = hex::decode(password_enc).map_err(|e| format!("bad password_enc hex: {e}"))?;
    let aad = aad_for_rule(node_uuid, listen_addr);
    let pt = chacha_open_random_nonce(&raw, &aad, Some(key)).map_err(|e| e.to_string())?;
    String::from_utf8(pt).map_err(|e| format!("non-utf8 password: {e}"))
}

impl DesiredTunnelRegistry {
    pub fn open(
        identity: &IdentityKeyPair,
        state_file: Option<PathBuf>,
        auto_restore_enabled: bool,
    ) -> anyhow::Result<Self> {
        let seal_key = derive_seal_key(identity);
        let mut rules = Vec::new();
        if let Some(path) = &state_file {
            if path.exists() {
                validate_private_file(path).map_err(anyhow::Error::new)?;
                let raw = std::fs::read_to_string(path)?;
                let doc: StoredTunnelFile = serde_json::from_str(&raw)?;
                if doc.version != TUNNELS_STATE_VERSION {
                    anyhow::bail!(
                        "unsupported tunnels state version {} in {}",
                        doc.version,
                        path.display()
                    );
                }
                let now = now_ms();
                for r in doc.rules.into_iter().take(MAX_DESIRED_RULES) {
                    if r.expires_at_ms.is_some_and(|exp| exp <= now) {
                        continue;
                    }
                    if r.auto_restore {
                        rules.push(RuleEntry {
                            stored: r,
                            status: TunnelRestoreStatus::WaitingNode,
                        });
                    }
                }
            }
        }
        Ok(Self {
            state_file,
            seal_key,
            enabled: auto_restore_enabled,
            inner: Mutex::new(DesiredInner {
                rules,
                in_flight_nodes: HashSet::new(),
            }),
        })
    }

    pub fn is_auto_restore_enabled(&self) -> bool {
        self.enabled
    }

    fn persist_locked(&self, rules: &[RuleEntry]) {
        let Some(path) = &self.state_file else {
            return;
        };
        let doc = StoredTunnelFile {
            version: TUNNELS_STATE_VERSION,
            rules: rules
                .iter()
                .filter(|r| r.stored.auto_restore)
                .map(|r| r.stored.clone())
                .collect(),
        };
        match serde_json::to_vec_pretty(&doc) {
            Ok(mut bytes) => {
                bytes.push(b'\n');
                if let Err(e) = write_private_file(path, &bytes) {
                    warn!(path = %path.display(), error = %e, "failed to persist desired tunnels state");
                }
            }
            Err(e) => warn!(error = %e, "failed to serialize desired tunnels state"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_socks_with_ttl(
        &self,
        node_uuid: &str,
        listen_addr: &str,
        username: &str,
        password: &str,
        name: &str,
        auto_restore: bool,
        ttl_secs: Option<u64>,
    ) -> (String, Option<u64>) {
        let password_enc =
            seal_password(&self.seal_key, node_uuid, listen_addr, password).unwrap_or_default();
        let now = now_ms();
        let eff_ttl = ttl_secs.filter(|&s| s > 0).map(|s| s.clamp(5, 30 * 86_400));
        let expires_at_ms = eff_ttl.map(|s| now.saturating_add(s.saturating_mul(1000)));
        let auto_restore = if eff_ttl.is_some() { false } else { auto_restore };
        let mut guard = self.inner.lock().unwrap();
        guard
            .rules
            .retain(|r| !(r.stored.node_uuid == node_uuid && r.stored.kind == DesiredTunnelKind::Socks));
        let id = random_rule_id();
        guard.rules.push(RuleEntry {
            stored: StoredTunnelRule {
                id: id.clone(),
                node_uuid: node_uuid.to_string(),
                kind: DesiredTunnelKind::Socks,
                name: name.to_string(),
                listen_addr: listen_addr.to_string(),
                target_addr: String::new(),
                username: username.to_string(),
                password_enc,
                auto_restore,
                expires_at_ms,
                updated_at_ms: now,
            },
            status: TunnelRestoreStatus::Active,
        });
        self.persist_locked(&guard.rules);
        (id, eff_ttl)
    }

    pub fn record_forward_with_ttl(
        &self,
        node_uuid: &str,
        listen_addr: &str,
        remote_addr: &str,
        name: &str,
        auto_restore: bool,
        ttl_secs: Option<u64>,
    ) -> (String, Option<u64>) {
        let now = now_ms();
        let eff_ttl = ttl_secs.filter(|&s| s > 0).map(|s| s.clamp(5, 30 * 86_400));
        let expires_at_ms = eff_ttl.map(|s| now.saturating_add(s.saturating_mul(1000)));
        let auto_restore = if eff_ttl.is_some() { false } else { auto_restore };
        let mut guard = self.inner.lock().unwrap();
        guard.rules.retain(|r| {
            !(r.stored.node_uuid == node_uuid
                && r.stored.kind == DesiredTunnelKind::Forward
                && r.stored.listen_addr == listen_addr)
        });
        let id = random_rule_id();
        guard.rules.push(RuleEntry {
            stored: StoredTunnelRule {
                id: id.clone(),
                node_uuid: node_uuid.to_string(),
                kind: DesiredTunnelKind::Forward,
                name: name.to_string(),
                listen_addr: listen_addr.to_string(),
                target_addr: remote_addr.to_string(),
                username: String::new(),
                password_enc: String::new(),
                auto_restore,
                expires_at_ms,
                updated_at_ms: now,
            },
            status: TunnelRestoreStatus::Active,
        });
        self.persist_locked(&guard.rules);
        (id, eff_ttl)
    }

    pub fn record_backward_with_ttl(
        &self,
        node_uuid: &str,
        rport: &str,
        lport: &str,
        name: &str,
        auto_restore: bool,
        ttl_secs: Option<u64>,
    ) -> (String, Option<u64>) {
        let now = now_ms();
        let eff_ttl = ttl_secs.filter(|&s| s > 0).map(|s| s.clamp(5, 30 * 86_400));
        let expires_at_ms = eff_ttl.map(|s| now.saturating_add(s.saturating_mul(1000)));
        let auto_restore = if eff_ttl.is_some() { false } else { auto_restore };
        let mut guard = self.inner.lock().unwrap();
        guard.rules.retain(|r| {
            !(r.stored.node_uuid == node_uuid
                && r.stored.kind == DesiredTunnelKind::Backward
                && r.stored.listen_addr == rport)
        });
        let id = random_rule_id();
        guard.rules.push(RuleEntry {
            stored: StoredTunnelRule {
                id: id.clone(),
                node_uuid: node_uuid.to_string(),
                kind: DesiredTunnelKind::Backward,
                name: name.to_string(),
                listen_addr: rport.to_string(),
                target_addr: lport.to_string(),
                username: String::new(),
                password_enc: String::new(),
                auto_restore,
                expires_at_ms,
                updated_at_ms: now,
            },
            status: TunnelRestoreStatus::Active,
        });
        self.persist_locked(&guard.rules);
        (id, eff_ttl)
    }

    pub fn remove_socks(&self, node_uuid: &str) {
        let mut guard = self.inner.lock().unwrap();
        let before = guard.rules.len();
        guard
            .rules
            .retain(|r| !(r.stored.node_uuid == node_uuid && r.stored.kind == DesiredTunnelKind::Socks));
        if guard.rules.len() != before {
            self.persist_locked(&guard.rules);
        }
    }

    pub fn remove_forward_matching(&self, node_uuid: &str, local_addr: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        let before = guard.rules.len();
        guard.rules.retain(|r| {
            if r.stored.node_uuid != node_uuid || r.stored.kind != DesiredTunnelKind::Forward {
                return true;
            }
            match local_addr {
                Some(addr) => r.stored.listen_addr != addr,
                None => false,
            }
        });
        if guard.rules.len() != before {
            self.persist_locked(&guard.rules);
        }
    }

    pub fn remove_backward_matching(&self, node_uuid: &str, rport: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        let before = guard.rules.len();
        guard.rules.retain(|r| {
            if r.stored.node_uuid != node_uuid || r.stored.kind != DesiredTunnelKind::Backward {
                return true;
            }
            match rport {
                Some(rp) => r.stored.listen_addr != rp,
                None => false,
            }
        });
        if guard.rules.len() != before {
            self.persist_locked(&guard.rules);
        }
    }

    pub fn purge_node(&self, node_uuid: &str) {
        let mut guard = self.inner.lock().unwrap();
        let before = guard.rules.len();
        guard.rules.retain(|r| r.stored.node_uuid != node_uuid);
        if guard.rules.len() != before {
            self.persist_locked(&guard.rules);
        }
    }

    pub fn mark_node_offline(&self, node_uuid: &str) {
        let mut guard = self.inner.lock().unwrap();
        for r in &mut guard.rules {
            if r.stored.node_uuid == node_uuid && r.stored.auto_restore {
                r.status = TunnelRestoreStatus::WaitingNode;
            }
        }
    }

    pub fn set_auto_restore(
        &self,
        rule_id: &str,
        enabled: bool,
    ) -> anyhow::Result<Option<DesiredTunnelView>> {
        let mut guard = self.inner.lock().unwrap();
        let mut found = None;
        for r in &mut guard.rules {
            if r.stored.id == rule_id {
                if enabled && r.stored.expires_at_ms.is_some() {
                    anyhow::bail!("限时 TTL 规则不可开启重启自动恢复。");
                }
                r.stored.auto_restore = enabled;
                r.stored.updated_at_ms = now_ms();
                found = Some(to_view(r));
                break;
            }
        }
        if found.is_some() {
            self.persist_locked(&guard.rules);
        }
        Ok(found)
    }

    pub fn list_views(&self) -> Vec<DesiredTunnelView> {
        let guard = self.inner.lock().unwrap();
        guard.rules.iter().map(to_view).collect()
    }

    fn claim_pending_for_node(&self, node_uuid: &str) -> Vec<StoredTunnelRule> {
        if !self.enabled {
            return Vec::new();
        }
        let mut guard = self.inner.lock().unwrap();
        if !guard.in_flight_nodes.insert(node_uuid.to_string()) {
            return Vec::new();
        }
        let now = now_ms();
        let mut pending = Vec::new();
        for r in &mut guard.rules {
            if r.stored.expires_at_ms.is_some_and(|exp| exp <= now) {
                continue;
            }
            if r.stored.node_uuid == node_uuid
                && r.stored.auto_restore
                && matches!(
                    r.status,
                    TunnelRestoreStatus::WaitingNode | TunnelRestoreStatus::Failed { .. }
                )
            {
                r.status = TunnelRestoreStatus::Restoring;
                pending.push(r.stored.clone());
            }
        }
        if pending.is_empty() {
            guard.in_flight_nodes.remove(node_uuid);
        }
        pending
    }

    fn finish_node_restore(&self, node_uuid: &str) {
        self.inner.lock().unwrap().in_flight_nodes.remove(node_uuid);
    }

    fn update_status(&self, rule_id: &str, status: TunnelRestoreStatus) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(entry) = guard.rules.iter_mut().find(|r| r.stored.id == rule_id) {
            entry.status = status;
        }
    }

    /// Marks expired rules as `Expiring` without deleting them until stop is confirmed (P0-05).
    fn claim_expired(&self, now: u64) -> Vec<StoredTunnelRule> {
        let mut guard = self.inner.lock().unwrap();
        let mut expired = Vec::new();
        for r in &mut guard.rules {
            if r.stored.expires_at_ms.is_some_and(|exp| exp <= now)
                && !matches!(r.status, TunnelRestoreStatus::Expiring)
            {
                r.status = TunnelRestoreStatus::Expiring;
                expired.push(r.stored.clone());
            }
        }
        expired
    }

    fn remove_rule_by_id(&self, rule_id: &str) {
        let mut guard = self.inner.lock().unwrap();
        let before = guard.rules.len();
        guard.rules.retain(|r| r.stored.id != rule_id);
        if guard.rules.len() != before {
            self.persist_locked(&guard.rules);
        }
    }

    fn rule_still_matches(&self, rule_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .rules
            .iter()
            .any(|r| r.stored.id == rule_id)
    }
}

fn to_view(entry: &RuleEntry) -> DesiredTunnelView {
    let now = now_ms();
    let remaining_secs = entry
        .stored
        .expires_at_ms
        .map(|exp| exp.saturating_sub(now) / 1000);
    DesiredTunnelView {
        id: entry.stored.id.clone(),
        node_uuid: entry.stored.node_uuid.clone(),
        kind: entry.stored.kind,
        name: entry.stored.name.clone(),
        listen_addr: entry.stored.listen_addr.clone(),
        target_addr: entry.stored.target_addr.clone(),
        has_auth: !entry.stored.username.is_empty() || !entry.stored.password_enc.is_empty(),
        auto_restore: entry.stored.auto_restore,
        expires_at_ms: entry.stored.expires_at_ms,
        remaining_secs,
        restore_status: entry.status.clone(),
        updated_at_ms: entry.stored.updated_at_ms,
    }
}

/// Spawns a 1s background reaper that stops TTL-expiring temporary tunnels concurrently,
/// verifies exact instance match & real stop outcome before removing records (P0-05).
pub(crate) fn spawn_ttl_reaper(inner: Arc<ControllerInner>) {
    tokio::spawn(async move {
        let mut shutdown_rx = inner.subscribe_shutdown();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                    if inner.is_shutdown() {
                        break;
                    }
                    let expired = inner.desired_tunnels.claim_expired(now_ms());
                    for rule in expired {
                        let task_inner = inner.clone();
                        tokio::spawn(async move {
                            // Verify rule was not already manually replaced/removed before stopping!
                            if !task_inner.desired_tunnels.rule_still_matches(&rule.id) {
                                return;
                            }
                            let stop_res: anyhow::Result<bool> = match rule.kind {
                                DesiredTunnelKind::Socks => {
                                    let matches_live = task_inner
                                        .socks
                                        .info(&rule.node_uuid)
                                        .is_some_and(|s| s.listen_addr.to_string() == rule.listen_addr);
                                    if matches_live {
                                        socks::stop_socks(&task_inner, &rule.node_uuid).await
                                    } else {
                                        Ok(false)
                                    }
                                }
                                DesiredTunnelKind::Forward => {
                                    let matches_live = task_inner
                                        .forwards
                                        .info(&rule.node_uuid)
                                        .into_iter()
                                        .any(|f| f.local_addr.to_string() == rule.listen_addr);
                                    if matches_live {
                                        forward::stop_forward_verified(
                                            &task_inner,
                                            &rule.node_uuid,
                                            0,
                                            Some(&rule.listen_addr),
                                        )
                                        .await
                                        .map(|n| n > 0)
                                    } else {
                                        Ok(false)
                                    }
                                }
                                DesiredTunnelKind::Backward => {
                                    let matches_live = task_inner
                                        .backwards
                                        .info(&rule.node_uuid)
                                        .into_iter()
                                        .any(|b| b.rport == rule.listen_addr);
                                    if !matches_live {
                                        Ok(false)
                                    } else if task_inner.ensure_node_online(&rule.node_uuid).is_err() {
                                        // Node already offline; service is no longer active.
                                        Ok(false)
                                    } else {
                                        backward::stop_backward(
                                            &task_inner,
                                            &rule.node_uuid,
                                            0,
                                            Some(rule.listen_addr.clone()),
                                        )
                                        .await
                                        .map(|n| n > 0)
                                    }
                                }
                            };

                            match stop_res {
                                Ok(actually_stopped) => {
                                    task_inner.desired_tunnels.remove_rule_by_id(&rule.id);
                                    if actually_stopped {
                                        task_inner.audit_event(
                                            AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
                                                .with_subject(format!("{:?}:{}", rule.kind, rule.node_uuid))
                                                .with_detail("ttl_expired"),
                                        );
                                    }
                                }
                                Err(e) => {
                                    warn!(rule = %rule.id, error = %e, "TTL tunnel expiration stop failed");
                                    task_inner.desired_tunnels.update_status(
                                        &rule.id,
                                        TunnelRestoreStatus::Failed {
                                            reason: format!("到期停止失败: {e}"),
                                        },
                                    );
                                    task_inner.audit_event(
                                        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Error)
                                            .with_subject(format!("{:?}:{}", rule.kind, rule.node_uuid))
                                            .with_detail("ttl_expire_stop_failed"),
                                    );
                                }
                            }
                            task_inner.bump_epoch();
                        });
                    }
                }
            }
        }
    });
}

/// Spawns automatic replay of persisted `auto_restore = true` rules for `node_uuid`
/// after the node has passed E2E/identity verification and reported `MyInfo`.
pub(crate) fn maybe_restore_for_node(inner: Arc<ControllerInner>, node_uuid: String) {
    if !inner.desired_tunnels.is_auto_restore_enabled()
        || inner.ha_sync.role() == crate::services::ha_sync::HaRole::Standby
    {
        return;
    }
    if inner.security.is_revoked(Some(&node_uuid), None) {
        inner.desired_tunnels.purge_node(&node_uuid);
        return;
    }
    let pending = inner.desired_tunnels.claim_pending_for_node(&node_uuid);
    if pending.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for rule in pending {
            if inner.is_shutdown() {
                break;
            }
            if inner.security.is_revoked(Some(&node_uuid), None) {
                inner.desired_tunnels.purge_node(&node_uuid);
                break;
            }
            if rule.expires_at_ms.is_some_and(|exp| exp <= now_ms()) {
                inner.desired_tunnels.remove_rule_by_id(&rule.id);
                continue;
            }
            let outcome: anyhow::Result<()> = match rule.kind {
                DesiredTunnelKind::Socks => {
                    if inner.socks.info(&node_uuid).is_some() {
                        Ok(())
                    } else {
                        match open_password(
                            &inner.desired_tunnels.seal_key,
                            &node_uuid,
                            &rule.listen_addr,
                            &rule.password_enc,
                        ) {
                            Ok(pw) => socks::start_socks(
                                &inner,
                                &node_uuid,
                                &rule.listen_addr,
                                &rule.username,
                                &pw,
                            )
                            .await
                            .map(|_| ()),
                            Err(e) => Err(anyhow::anyhow!("failed to decrypt socks credentials: {e}")),
                        }
                    }
                }
                DesiredTunnelKind::Forward => {
                    let already = inner
                        .forwards
                        .info(&node_uuid)
                        .iter()
                        .any(|f| f.local_addr.to_string() == rule.listen_addr);
                    if already {
                        Ok(())
                    } else {
                        forward::start_forward(
                            &inner,
                            &node_uuid,
                            &rule.listen_addr,
                            &rule.target_addr,
                        )
                        .await
                        .map(|_| ())
                    }
                }
                DesiredTunnelKind::Backward => {
                    let already = inner
                        .backwards
                        .info(&node_uuid)
                        .iter()
                        .any(|b| b.rport == rule.listen_addr);
                    if already {
                        Ok(())
                    } else {
                        backward::start_backward(
                            &inner,
                            &node_uuid,
                            &rule.target_addr,
                            &rule.listen_addr,
                        )
                        .await
                    }
                }
            };

            match outcome {
                Ok(()) => {
                    info!(node = %node_uuid, rule = %rule.id, kind = ?rule.kind, "auto-restored desired tunnel");
                    inner
                        .desired_tunnels
                        .update_status(&rule.id, TunnelRestoreStatus::Restored);
                    inner.audit_event(
                        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
                            .with_subject(&node_uuid)
                            .with_detail("auto_restored"),
                    );
                }
                Err(e) => {
                    warn!(node = %node_uuid, rule = %rule.id, error = %e, "failed to auto-restore desired tunnel");
                    inner.desired_tunnels.update_status(
                        &rule.id,
                        TunnelRestoreStatus::Failed {
                            reason: e.to_string(),
                        },
                    );
                    inner.audit_event(
                        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Error)
                            .with_subject(&node_uuid)
                            .with_detail("auto_restore_failed"),
                    );
                }
            }
            inner.bump_epoch();
        }
        inner.desired_tunnels.finish_node_restore(&node_uuid);
    });
}
