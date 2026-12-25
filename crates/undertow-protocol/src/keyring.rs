use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use undertow_crypto::E2eSessionCipher;

use crate::{msg_type, CONTROLLER_UUID};

/// Thread-safe, private-locked registry of end-to-end `Controller <-> Node` AEAD session ciphers.
///
/// Intermediate relay nodes hold only their own session with `CONTROLLER_UUID` and never possess
/// the `E2eSessionCipher` of downstream children, guaranteeing zero-trust payload confidentiality
/// across multi-hop chains while preserving zero-decrypt transit forwarding.
#[derive(Clone, Default)]
pub struct E2eKeyring {
    sessions: Arc<RwLock<HashMap<String, Arc<E2eSessionCipher>>>>,
}

impl E2eKeyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn install(&self, peer_uuid: impl Into<String>, cipher: Arc<E2eSessionCipher>) {
        self.sessions
            .write()
            .unwrap()
            .insert(peer_uuid.into(), cipher);
    }

    pub fn remove(&self, peer_uuid: &str) {
        self.sessions.write().unwrap().remove(peer_uuid);
    }

    pub fn clear(&self) {
        self.sessions.write().unwrap().clear();
    }

    pub fn get(&self, peer_uuid: &str) -> Option<Arc<E2eSessionCipher>> {
        self.sessions.read().unwrap().get(peer_uuid).cloned()
    }

    pub fn has_session(&self, peer_uuid: &str) -> bool {
        self.sessions.read().unwrap().contains_key(peer_uuid)
    }

    /// Resolves the `E2eSessionCipher` corresponding to `(sender, accepter)`.
    /// - On the controller, `sessions` is keyed by `node_uuid`.
    /// - On a node, `sessions` is keyed by `CONTROLLER_UUID`.
    pub fn resolve_for_header(&self, sender: &str, accepter: &str) -> Option<Arc<E2eSessionCipher>> {
        let guard = self.sessions.read().unwrap();
        if sender == CONTROLLER_UUID {
            guard
                .get(accepter)
                .or_else(|| guard.get(CONTROLLER_UUID))
                .cloned()
        } else if accepter == CONTROLLER_UUID {
            guard
                .get(sender)
                .or_else(|| guard.get(CONTROLLER_UUID))
                .cloned()
        } else {
            guard.get(accepter).or_else(|| guard.get(sender)).cloned()
        }
    }
}

/// Returns `true` for bootstrap and hop-local lifecycle frames that may traverse the bootstrap
/// envelope (`0x01`) prior to or during E2E session key rotation.
pub fn is_bootstrap_envelope_allowed(message_type: u16) -> bool {
    matches!(
        message_type,
        msg_type::HI
            | msg_type::UUID
            | msg_type::CHILD_UUID_REQ
            | msg_type::CHILD_UUID_RES
            | msg_type::UPSTREAM_OFFLINE
            | msg_type::UPSTREAM_REONLINE
            | msg_type::E2E_KEY_ANNOUNCE
            | msg_type::E2E_KEY_ESTABLISH
    )
}

/// Returns `true` for key-negotiation messages that must always use the bootstrap envelope (`0x01`)
/// so reconnecting nodes can rotate their E2E session key even when a previous entry exists.
pub fn always_uses_bootstrap_envelope(message_type: u16) -> bool {
    matches!(
        message_type,
        msg_type::HI
            | msg_type::UUID
            | msg_type::CHILD_UUID_REQ
            | msg_type::CHILD_UUID_RES
            | msg_type::UPSTREAM_OFFLINE
            | msg_type::UPSTREAM_REONLINE
            | msg_type::E2E_KEY_ANNOUNCE
            | msg_type::E2E_KEY_ESTABLISH
    )
}
