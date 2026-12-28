//! Public `Controller` API for fleet certificate/token/snapshot/rotation management.
//! Used by the REPL, `attach` control sessions, and offline CLI helpers.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde::Serialize;
use undertow_protocol::fleet::{
    now_unix_secs, EnrollTokenV1, FleetStateSnapshot, ListenerRestoreGrantV1, ServerRotationRecord,
    SCOPE_RELAY,
};
use undertow_transport::{fill_random, IdentityKeyPair};

use super::Controller;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::fleet::{parse_pubkey_hex, FleetRegistry};

#[derive(Debug, Clone, Serialize)]
pub struct FleetSummary {
    pub enabled: bool,
    pub read_only: bool,
    pub enroll_enabled: bool,
    pub require_cert: bool,
    pub allow_legacy_psk: bool,
    pub server_pubkey: String,
    pub trust_roots: Vec<String>,
    pub revision: String,
    pub known_nodes: usize,
    pub used_enroll_tokens: usize,
    pub revoked_uuids: usize,
    pub revoked_pubkeys: usize,
    pub revoked_serials: usize,
    pub state_file_configured: bool,
    pub wire_mode: String,
    pub tls_enable: bool,
    pub listen_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotPreview {
    pub local_revision: String,
    pub snapshot_revision: String,
    pub snapshot_nodes: usize,
    pub new_nodes: usize,
    pub binding_conflicts: usize,
    pub added_revocations: usize,
}

impl Controller {
    pub fn fleet_registry_handle(&self) -> Option<Arc<FleetRegistry>> {
        self.inner.config.fleet_registry.clone()
    }

    pub fn fleet_trust_roots_hex(&self) -> Vec<String> {
        match &self.inner.config.fleet_registry {
            Some(f) => f.trust_roots_hex(),
            None => vec![self.server_pubkey_hex()],
        }
    }

    pub fn fleet_issue_enroll_token(
        &self,
        ttl_secs: u64,
        scopes: Vec<String>,
        out_path: &Path,
    ) -> Result<u64> {
        let mut raw = [0u8; 8];
        fill_random(&mut raw).map_err(|e| anyhow::anyhow!(e))?;
        let serial = (u64::from_be_bytes(raw) & 0x7fff_ffff_ffff_ffff).max(1);
        let clean_scopes = if scopes.is_empty() {
            vec![SCOPE_RELAY.to_string()]
        } else {
            scopes
        };
        let token = EnrollTokenV1::issue(
            self.inner.security.server_identity(),
            serial,
            clean_scopes,
            ttl_secs.clamp(30, 24 * 3600),
            now_unix_secs(),
        )
        .map_err(|e| anyhow::anyhow!("token issue failed: {e}"))?;
        token.save(out_path).map_err(|e| {
            anyhow::anyhow!("failed to write enroll token {}: {e}", out_path.display())
        })?;
        self.audit_event(
            AuditEvent::new(AuditAction::FleetTokenIssued, AuditOutcome::Success)
                .with_subject(serial.to_string())
                .with_detail("enroll_token_issued"),
        );
        Ok(serial)
    }

    pub fn fleet_issue_cert_bundle(
        &self,
        pubkey_hex: &str,
        ttl_secs: Option<u64>,
        scopes: Vec<String>,
        out_path: &Path,
    ) -> Result<(String, u64)> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller; start with --enable-fleet");
        };
        let pk = parse_pubkey_hex(pubkey_hex).map_err(anyhow::Error::msg)?;
        let bundle = fleet
            .issue_cert(pk, scopes, ttl_secs, None)
            .map_err(anyhow::Error::msg)?;
        bundle
            .save(out_path)
            .map_err(|e| anyhow::anyhow!("failed to write bundle {}: {e}", out_path.display()))?;
        let uuid = bundle.uuid().to_string();
        let serial = bundle.cert.serial;
        self.audit_event(
            AuditEvent::new(AuditAction::FleetCertIssued, AuditOutcome::Success)
                .with_subject(uuid.clone())
                .with_detail(&format!("serial={serial}")),
        );
        Ok((uuid, serial))
    }

    pub fn fleet_export_snapshot_to(&self, out_path: &Path) -> Result<u64> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller; start with --enable-fleet");
        };
        let snap = fleet
            .export_snapshot(&self.inner.security)
            .map_err(anyhow::Error::msg)?;
        snap.save(out_path)
            .map_err(|e| anyhow::anyhow!("failed to write snapshot {}: {e}", out_path.display()))?;
        let rev = snap.revision;
        self.audit_event(
            AuditEvent::new(AuditAction::FleetSnapshotExported, AuditOutcome::Success)
                .with_subject(rev.to_string())
                .with_detail("snapshot_exported"),
        );
        Ok(rev)
    }

    pub fn fleet_import_snapshot_from(&self, in_path: &Path) -> Result<u64> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller; start with --enable-fleet");
        };
        let snap = FleetStateSnapshot::load(in_path).map_err(|e| anyhow::anyhow!(e))?;
        fleet
            .import_snapshot(&snap)
            .map_err(anyhow::Error::msg)
            .context("failed to import fleet snapshot")?;
        Ok(snap.revision)
    }

    pub fn fleet_rotate_identity_to(
        &self,
        new_id_file: &Path,
        out_record: &Path,
        grace_secs: u64,
    ) -> Result<String> {
        let new_root = IdentityKeyPair::load_or_generate_file(new_id_file)
            .map_err(|e| anyhow::anyhow!("failed to load/generate new root key: {e}"))?;
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller; start with --enable-fleet");
        };
        let rec = fleet
            .rotation_record(&new_root, grace_secs.clamp(60, 30 * 24 * 3600))
            .map_err(anyhow::Error::msg)?;
        rec.save(out_record).map_err(|e| {
            anyhow::anyhow!(
                "failed to write rotation record {}: {e}",
                out_record.display()
            )
        })?;
        self.audit_event(
            AuditEvent::new(AuditAction::FleetIdentityRotated, AuditOutcome::Success)
                .with_subject(hex::encode(rec.new_root_pub))
                .with_detail("rotation_record_created"),
        );
        Ok(hex::encode(rec.new_root_pub))
    }

    pub fn fleet_import_rotation_record_file(&self, path: &Path) -> Result<()> {
        let rec = ServerRotationRecord::load(path).map_err(|e| anyhow::anyhow!(e))?;
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller; start with --enable-fleet");
        };
        fleet
            .import_rotation_record(&rec)
            .map_err(anyhow::Error::msg)
    }

    pub fn fleet_summary(&self) -> FleetSummary {
        let (rev_u, rev_pk, rev_ser) = self.inner.security.revocation_counts();
        let (
            revision,
            known_nodes,
            used_enroll_tokens,
            read_only,
            enroll_enabled,
            state_file_configured,
        ) = match &self.inner.config.fleet_registry {
            Some(f) => f.stats_snapshot(),
            None => (0, 0, 0, false, false, false),
        };
        FleetSummary {
            enabled: self.inner.config.fleet_registry.is_some(),
            read_only,
            enroll_enabled,
            require_cert: self.inner.config.require_cert,
            allow_legacy_psk: self.inner.config.allow_legacy_psk,
            server_pubkey: self.server_pubkey_hex(),
            trust_roots: self.fleet_trust_roots_hex(),
            revision: revision.to_string(),
            known_nodes,
            used_enroll_tokens,
            revoked_uuids: rev_u,
            revoked_pubkeys: rev_pk,
            revoked_serials: rev_ser,
            state_file_configured,
            wire_mode: format!("{:?}", self.inner.config.wire_mode).to_lowercase(),
            tls_enable: self.inner.config.tls_enable,
            listen_addr: self.local_addr().map(|a| a.to_string()),
        }
    }

    /// Issues a one-time root-signed `EnrollTokenV1` in memory (returns `(serial, expires_at, hex)`),
    /// eliminating arbitrary server filesystem path inputs for Web callers.
    pub fn fleet_issue_enroll_token_mem(
        &self,
        ttl_secs: u64,
        scopes: Vec<String>,
        actor: Option<&str>,
    ) -> Result<(u64, u64, String)> {
        if let Some(f) = &self.inner.config.fleet_registry {
            let (_, _, _, read_only, enroll_enabled, _) = f.stats_snapshot();
            if read_only {
                bail!("fleet registry is in read-only cold-standby mode");
            }
            if !enroll_enabled {
                bail!("online enrollment is disabled on this server");
            }
        }
        let mut raw = [0u8; 8];
        fill_random(&mut raw).map_err(|e| anyhow::anyhow!(e))?;
        let serial = (u64::from_be_bytes(raw) & 0x7fff_ffff_ffff_ffff).max(1);
        let clean_scopes = if scopes.is_empty() {
            vec![SCOPE_RELAY.to_string()]
        } else {
            scopes
        };
        let token = EnrollTokenV1::issue(
            self.inner.security.server_identity(),
            serial,
            clean_scopes,
            ttl_secs.clamp(30, 24 * 3600),
            now_unix_secs(),
        )
        .map_err(|e| anyhow::anyhow!("token issue failed: {e}"))?;
        let mut ev = AuditEvent::new(AuditAction::FleetTokenIssued, AuditOutcome::Success)
            .with_subject(serial.to_string())
            .with_detail("web_enroll_token_issued");
        if let Some(a) = actor {
            ev = ev.with_actor(a);
        }
        self.audit_event(ev);
        Ok((serial, token.expires_at, token.to_hex()))
    }

    /// Issues an offline `NodeIdentityBundle` in memory (`(uuid, serial, hex)`).
    pub fn fleet_issue_cert_bundle_mem(
        &self,
        pubkey_hex: &str,
        ttl_secs: Option<u64>,
        scopes: Vec<String>,
        actor: Option<&str>,
    ) -> Result<(String, u64, String)> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller");
        };
        let pk = parse_pubkey_hex(pubkey_hex).map_err(anyhow::Error::msg)?;
        let bundle = fleet
            .issue_cert(pk, scopes, ttl_secs, None)
            .map_err(anyhow::Error::msg)?;
        let uuid = bundle.uuid().to_string();
        let serial = bundle.cert.serial;
        let hex_out = hex::encode(bundle.to_bytes());
        let mut ev = AuditEvent::new(AuditAction::FleetCertIssued, AuditOutcome::Success)
            .with_subject(uuid.clone())
            .with_detail(&format!("serial={serial}"));
        if let Some(a) = actor {
            ev = ev.with_actor(a);
        }
        self.audit_event(ev);
        Ok((uuid, serial, hex_out))
    }

    /// Issues a server-signed TTL `ListenerRestoreGrantV1` in memory (`(expires_at, hex)`).
    pub fn fleet_issue_restore_grant_mem(
        &self,
        node_uuid: &str,
        listen_addr: &str,
        ttl_secs: u64,
        actor: Option<&str>,
    ) -> Result<(u64, String)> {
        let grant = ListenerRestoreGrantV1::issue(
            self.inner.security.server_identity(),
            node_uuid,
            listen_addr,
            ttl_secs.clamp(60, 7 * 24 * 3600),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        let mut ev = AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_subject(node_uuid)
            .with_detail("restore_grant_issued");
        if let Some(a) = actor {
            ev = ev.with_actor(a);
        }
        self.audit_event(ev);
        Ok((grant.expires_at, grant.to_hex()))
    }

    /// Read-only verification & diff preview of a hex-encoded `FleetStateSnapshot`.
    pub fn fleet_preview_snapshot_hex(&self, raw_hex: &str) -> Result<SnapshotPreview> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller");
        };
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| anyhow::anyhow!("invalid snapshot hex: {e}"))?;
        let snap = FleetStateSnapshot::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("invalid snapshot format: {e}"))?;
        let (local_rev, snap_rev, snap_nodes, new_nodes, conflicts, added_revs) =
            fleet.preview_snapshot(&snap).map_err(anyhow::Error::msg)?;
        Ok(SnapshotPreview {
            local_revision: local_rev.to_string(),
            snapshot_revision: snap_rev.to_string(),
            snapshot_nodes: snap_nodes,
            new_nodes,
            binding_conflicts: conflicts,
            added_revocations: added_revs,
        })
    }

    /// Verifies and commits a hex-encoded `FleetStateSnapshot` using local trust roots only.
    pub fn fleet_import_snapshot_hex(&self, raw_hex: &str, actor: Option<&str>) -> Result<u64> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller");
        };
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| anyhow::anyhow!("invalid snapshot hex: {e}"))?;
        let snap = FleetStateSnapshot::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("invalid snapshot format: {e}"))?;
        fleet
            .import_snapshot(&snap)
            .map_err(anyhow::Error::msg)
            .context("failed to import fleet snapshot")?;
        let mut ev = AuditEvent::new(AuditAction::FleetSnapshotExported, AuditOutcome::Success)
            .with_subject(snap.revision.to_string())
            .with_detail("snapshot_imported");
        if let Some(a) = actor {
            ev = ev.with_actor(a);
        }
        self.audit_event(ev);
        Ok(snap.revision)
    }

    /// Exports a root-signed `FleetStateSnapshot` in memory as hex for one-time admin cold-standby download.
    pub fn fleet_export_snapshot_hex_mem(
        &self,
        actor: Option<&str>,
    ) -> Result<(u64, usize, String)> {
        let Some(fleet) = &self.inner.config.fleet_registry else {
            bail!("fleet registry is disabled on this controller");
        };
        let snap = fleet
            .export_snapshot(&self.inner.security)
            .map_err(anyhow::Error::msg)?;
        let rev = snap.revision;
        let count = snap.nodes.len();
        let raw_hex = hex::encode(snap.to_bytes().map_err(anyhow::Error::msg)?);
        let mut ev = AuditEvent::new(AuditAction::FleetSnapshotExported, AuditOutcome::Success)
            .with_subject(rev.to_string())
            .with_detail("web_snapshot_exported");
        if let Some(a) = actor {
            ev = ev.with_actor(a);
        }
        self.audit_event(ev);
        Ok((rev, count, raw_hex))
    }
}
