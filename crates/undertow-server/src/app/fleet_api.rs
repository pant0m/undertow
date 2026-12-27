//! Public `Controller` API for fleet certificate/token/snapshot/rotation management.
//! Used by the REPL, `attach` control sessions, and offline CLI helpers.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use undertow_protocol::fleet::{
    now_unix_secs, EnrollTokenV1, FleetStateSnapshot, ServerRotationRecord, SCOPE_RELAY,
};
use undertow_transport::{fill_random, IdentityKeyPair};

use super::Controller;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::fleet::{parse_pubkey_hex, FleetRegistry};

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
}
