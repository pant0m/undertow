//! HA state export/import and auto-restore replay helpers for `DesiredTunnelRegistry`.

use std::sync::Arc;

use anyhow::{bail, Result};
use tracing::{info, warn};
use undertow_transport::write_private_file;

use super::{
    now_ms, open_password, DesiredTunnelKind, DesiredTunnelRegistry, RuleEntry, StoredTunnelFile,
    TunnelRestoreStatus, MAX_DESIRED_RULES, TUNNELS_STATE_VERSION,
};
use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::{backward, forward, socks};

impl DesiredTunnelRegistry {
    pub(crate) fn validate_ha_json(raw: &str) -> Result<()> {
        let doc: StoredTunnelFile = serde_json::from_str(raw)?;
        if doc.version != TUNNELS_STATE_VERSION {
            bail!(
                "unsupported desired tunnels HA payload version {}",
                doc.version
            );
        }
        Ok(())
    }

    pub(crate) fn export_ha_json(&self) -> Result<String> {
        let g = self.inner.lock().unwrap();
        let rules = g
            .rules
            .iter()
            .filter(|e| e.stored.auto_restore)
            .map(|e| e.stored.clone())
            .collect();
        Ok(serde_json::to_string(&StoredTunnelFile {
            version: TUNNELS_STATE_VERSION,
            rules,
        })?)
    }

    pub(crate) fn import_ha_json(&self, raw: &str) -> Result<usize> {
        let doc: StoredTunnelFile = serde_json::from_str(raw)?;
        if doc.version != TUNNELS_STATE_VERSION {
            bail!(
                "unsupported desired tunnels HA payload version {}",
                doc.version
            );
        }
        let now = now_ms();
        let mut next = Vec::new();
        for r in doc.rules.into_iter().take(MAX_DESIRED_RULES) {
            if r.expires_at_ms.is_some_and(|exp| exp <= now) || !r.auto_restore {
                continue;
            }
            next.push(RuleEntry {
                stored: r,
                status: TunnelRestoreStatus::WaitingNode,
            });
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(path) = &self.state_file {
            let persist_doc = StoredTunnelFile {
                version: TUNNELS_STATE_VERSION,
                rules: next.iter().map(|e| e.stored.clone()).collect(),
            };
            let mut bytes = serde_json::to_vec_pretty(&persist_doc)?;
            bytes.push(b'\n');
            write_private_file(path, &bytes).map_err(|e| anyhow::anyhow!(e))?;
        }
        let count = next.len();
        g.rules = next;
        Ok(count)
    }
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
                            Err(e) => {
                                Err(anyhow::anyhow!("failed to decrypt socks credentials: {e}"))
                            }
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
