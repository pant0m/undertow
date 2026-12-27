use super::Controller;
use crate::config::ControllerEvent;
use crate::services;
use undertow_protocol::Message;

impl Controller {
    pub fn server_pubkey_hex(&self) -> String {
        self.inner.security.server_pubkey_hex()
    }

    pub fn node_pubkey_hex(&self, node_uuid: &str) -> Option<String> {
        self.inner.security.pubkey_hex_for(node_uuid)
    }

    pub fn has_e2e_session(&self, node_uuid: &str) -> bool {
        self.inner.security.has_e2e_session(node_uuid)
    }

    pub fn revoked_nodes(&self) -> Vec<String> {
        self.inner.security.revoked_list()
    }

    /// Revokes `node_uuid` (and its bound Ed25519 public key), sends a shutdown
    /// directive, and severs/removes its topology subtree immediately.
    pub async fn revoke_node(&self, node_uuid: &str) -> anyhow::Result<String> {
        let fleet_cert = self
            .inner
            .config
            .fleet_registry
            .as_ref()
            .and_then(|f| f.cert_for_uuid(node_uuid));
        let fleet_serial = fleet_cert.as_ref().map(|c| c.serial);
        let fleet_pk = fleet_cert.as_ref().map(|c| c.ed25519_pub);
        let label = self.inner.security.revoke_node(node_uuid)?;
        self.inner.desired_tunnels.purge_node(node_uuid);
        if let Some(s) = fleet_serial {
            self.inner.security.revoke_serial(s)?;
        }
        if let Some(f) = &self.inner.config.fleet_registry {
            f.record_revocation(node_uuid, fleet_serial, fleet_pk);
        }
        let _ = self
            .inner
            .send_to_node(node_uuid, &Message::Shutdown { ok: 1 })
            .await;
        if !self.inner.roots.disconnect_root(node_uuid) {
            let removed = self.inner.remove_node_cascade(node_uuid);
            for (id_num, u) in removed {
                services::cleanup_node_services(&self.inner, &u).await;
                self.inner
                    .notify_event(ControllerEvent::NodeOffline { id_num, uuid: u });
            }
        }
        self.inner.notify_event(ControllerEvent::NodeRevoked {
            uuid: node_uuid.to_string(),
            identity: label.clone(),
        });
        self.inner.audit_event(
            crate::audit::AuditEvent::new(
                crate::audit::AuditAction::NodeRevoked,
                crate::audit::AuditOutcome::Success,
            )
            .with_subject(node_uuid)
            .with_detail("operator_revoke"),
        );
        Ok(label)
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
