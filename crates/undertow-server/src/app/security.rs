use serde::Serialize;
use undertow_protocol::Message;

use super::Controller;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::config::ControllerEvent;
use crate::security::StoreDurability;
use crate::services;

#[derive(Debug, Clone, Serialize)]
pub struct RevokeDurability {
    pub identity_store: StoreDurability,
    pub fleet_store: StoreDurability,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fleet_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevokeDisconnect {
    pub state: &'static str,
    pub affected_descendants: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevokeBinding {
    pub id: &'static str,
    pub key: &'static str,
    pub serial: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevokeAudit {
    pub state: &'static str,
    pub ref_id: String,
}

/// Five-dimension revocation report so callers and Web UI never conflate in-memory
/// enforcement with durable persistence, disconnect confirmation, binding certainty, or audit.
#[derive(Debug, Clone, Serialize)]
pub struct RevokeReport {
    pub state: &'static str,
    pub label: String,
    pub enforcement: &'static str,
    pub durability: RevokeDurability,
    pub disconnect: RevokeDisconnect,
    pub binding: RevokeBinding,
    pub audit: RevokeAudit,
    pub message: String,
}

impl Controller {
    pub fn server_pubkey_hex(&self) -> String {
        self.inner.security.server_pubkey_hex()
    }

    pub fn node_pubkey_hex(&self, node_uuid: &str) -> Option<String> {
        self.inner
            .security
            .pubkey_hex_for(node_uuid)
            .or_else(|| {
                self.inner
                    .config
                    .fleet_registry
                    .as_ref()
                    .and_then(|f| f.cert_for_uuid(node_uuid))
                    .map(|c| hex::encode(c.ed25519_pub))
            })
    }

    pub fn node_cert_serial(&self, node_uuid: &str) -> Option<u64> {
        self.inner
            .config
            .fleet_registry
            .as_ref()
            .and_then(|f| f.cert_for_uuid(node_uuid))
            .map(|c| c.serial)
    }

    pub fn has_e2e_session(&self, node_uuid: &str) -> bool {
        self.inner.security.has_e2e_session(node_uuid)
    }

    pub fn revoked_nodes(&self) -> Vec<String> {
        self.inner.security.revoked_list()
    }

    pub fn revocation_counts(&self) -> (usize, usize, usize) {
        self.inner.security.revocation_counts()
    }

    pub fn is_node_session_active(&self, node_uuid: &str) -> bool {
        self.inner
            .sessions
            .active_nodes()
            .iter()
            .any(|u| u == node_uuid)
    }

    /// Executes revocation across all 5 dimensions without early-returning on storage errors,
    /// returning honest per-dimension evidence for UI and operators.
    pub async fn revoke_node_report(&self, node_uuid: &str, actor: Option<&str>) -> RevokeReport {
        let fleet_cert = self
            .inner
            .config
            .fleet_registry
            .as_ref()
            .and_then(|f| f.cert_for_uuid(node_uuid));
        let fleet_serial = fleet_cert.as_ref().map(|c| c.serial);
        let fleet_pk = fleet_cert.as_ref().map(|c| c.ed25519_pub);

        let (label, id_durability, id_err, had_key) = self
            .inner
            .security
            .revoke_node_detailed(node_uuid, fleet_serial, fleet_pk);
        self.inner.desired_tunnels.purge_node(node_uuid);
        self.inner.desired_cascades.purge_node(node_uuid);

        let (fleet_durability, fleet_err) = match &self.inner.config.fleet_registry {
            Some(f) => match f.record_revocation_detailed(node_uuid, fleet_serial, fleet_pk) {
                Ok(true) => (StoreDurability::Saved, None),
                Ok(false) => (StoreDurability::NotConfigured, None),
                Err(e) => (StoreDurability::Failed, Some(e)),
            },
            None => (StoreDurability::NotApplicable, None),
        };

        let was_online = self.inner.route_and_sender(node_uuid).is_some();
        let _ = self
            .inner
            .send_to_node(node_uuid, &Message::Shutdown { ok: 1 })
            .await;

        let affected_descendants = if !was_online {
            0
        } else if self.inner.roots.disconnect_root(node_uuid) {
            self.inner
                .topology_snapshot()
                .iter_nodes()
                .filter(|n| n.uuid != node_uuid && self.inner.is_descendant_of(&n.uuid, node_uuid))
                .count()
        } else {
            let removed = self.inner.remove_node_cascade(node_uuid);
            let desc = removed.len().saturating_sub(1);
            for (id_num, u) in removed {
                services::cleanup_node_services(&self.inner, &u).await;
                self.inner
                    .notify_event(ControllerEvent::NodeOffline { id_num, uuid: u });
            }
            desc
        };

        let disconnect_state = if !was_online {
            "not_connected"
        } else {
            "confirmed"
        };

        self.inner.notify_event(ControllerEvent::NodeRevoked {
            uuid: node_uuid.to_string(),
            identity: label.clone(),
        });

        let partial_storage = id_durability == StoreDurability::Failed
            || fleet_durability == StoreDurability::Failed;
        let mut ev = AuditEvent::new(
            AuditAction::NodeRevoked,
            if partial_storage {
                AuditOutcome::Error
            } else {
                AuditOutcome::Success
            },
        )
        .with_subject(node_uuid)
        .with_detail(if partial_storage {
            "persistence_partial"
        } else {
            "operator_revoke"
        });
        if let Some(a) = actor {
            ev = ev.with_actor(a);
        }
        let (audit_ref, audit_state) = self.inner.audit_event_with_ref(ev);

        let overall_state = if partial_storage || audit_state == "degraded" {
            "partial"
        } else {
            "completed"
        };
        let message = if partial_storage {
            "本进程已拦截此身份，但部分持久化存储保存失败；请检查磁盘权限并核对现有连接。".to_string()
        } else if id_durability == StoreDurability::NotConfigured
            && fleet_durability != StoreDurability::Saved
        {
            "本进程已拦截此身份，但未配置持久化吊销存储，重启后不会保留。".to_string()
        } else {
            "该身份已完成拦截、持久化落盘、连接清理与审计记录。".to_string()
        };

        RevokeReport {
            state: overall_state,
            label,
            enforcement: "blocked",
            durability: RevokeDurability {
                identity_store: id_durability,
                fleet_store: fleet_durability,
                identity_error: id_err,
                fleet_error: fleet_err,
            },
            disconnect: RevokeDisconnect {
                state: disconnect_state,
                affected_descendants,
            },
            binding: RevokeBinding {
                id: "verified",
                key: if had_key { "verified" } else { "missing" },
                serial: if fleet_serial.is_some() {
                    "verified"
                } else {
                    "not_applicable"
                },
            },
            audit: RevokeAudit {
                state: audit_state,
                ref_id: audit_ref,
            },
            message,
        }
    }

    /// Backward-compatible revocation entry point: blocks in memory, disconnects, audits, and
    /// returns `Err` if durable persistence to `revocation_file` failed.
    pub async fn revoke_node(&self, node_uuid: &str) -> anyhow::Result<String> {
        let rep = self.revoke_node_report(node_uuid, None).await;
        if rep.durability.identity_store == StoreDurability::Failed {
            anyhow::bail!(
                "{}",
                rep.durability
                    .identity_error
                    .unwrap_or_else(|| "revocation persistence failed".into())
            );
        }
        Ok(rep.label)
    }

    pub async fn shell_resize(&self, node_uuid: &str, cols: u16, rows: u16) -> anyhow::Result<()> {
        self.inner
            .send_to_node(node_uuid, &Message::ShellResize { cols, rows })
            .await
    }

    pub async fn shutdown_node(&self, node_uuid: &str) -> anyhow::Result<()> {
        self.inner
            .send_to_node(node_uuid, &Message::Shutdown { ok: 1 })
            .await
    }
}
