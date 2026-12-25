use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use undertow_crypto::E2eSessionCipher;

use crate::{msg_type, CONTROLLER_UUID};

#[derive(Default)]
struct KeyringState {
    sessions: HashMap<String, Arc<E2eSessionCipher>>,
    /// Controller-side per-epoch inbound lock: once a peer has delivered a valid E2E (`0x02`) frame
    /// for its current session, non-bootstrap frames from that peer must not use bootstrap (`0x01`).
    /// Always updated atomically alongside `sessions` (`remove`/`clear`/`install`) so a lock can
    /// never outlive the session key it belongs to.
    inbound_locked: HashSet<String>,
}

/// Thread-safe, private-locked registry of end-to-end `Controller <-> Node` AEAD session ciphers.
///
/// Intermediate relay nodes hold only their own session with `CONTROLLER_UUID` and never possess
/// the `E2eSessionCipher` of downstream children, guaranteeing zero-trust payload confidentiality
/// across multi-hop chains while preserving zero-decrypt transit forwarding.
#[derive(Clone)]
pub struct E2eKeyring {
    state: Arc<RwLock<KeyringState>>,
    is_controller: bool,
}

impl Default for E2eKeyring {
    fn default() -> Self {
        Self::for_controller()
    }
}

impl E2eKeyring {
    pub fn new() -> Self {
        Self::for_controller()
    }

    pub fn for_controller() -> Self {
        Self {
            state: Arc::new(RwLock::new(KeyringState::default())),
            is_controller: true,
        }
    }

    pub fn for_node() -> Self {
        Self {
            state: Arc::new(RwLock::new(KeyringState::default())),
            is_controller: false,
        }
    }

    pub fn install(&self, peer_uuid: impl Into<String>, cipher: Arc<E2eSessionCipher>) {
        let mut guard = self.state.write().unwrap();
        let peer = peer_uuid.into();
        guard.sessions.insert(peer.clone(), cipher);
        guard.inbound_locked.remove(&peer);
    }

    pub fn remove(&self, peer_uuid: &str) {
        let mut guard = self.state.write().unwrap();
        guard.sessions.remove(peer_uuid);
        guard.inbound_locked.remove(peer_uuid);
    }

    pub fn clear(&self) {
        let mut guard = self.state.write().unwrap();
        guard.sessions.clear();
        guard.inbound_locked.clear();
    }

    pub fn get(&self, peer_uuid: &str) -> Option<Arc<E2eSessionCipher>> {
        self.state.read().unwrap().sessions.get(peer_uuid).cloned()
    }

    pub fn has_session(&self, peer_uuid: &str) -> bool {
        self.state.read().unwrap().sessions.contains_key(peer_uuid)
    }

    pub fn is_inbound_e2e_locked(&self, sender_uuid: &str) -> bool {
        self.is_controller
            && self
                .state
                .read()
                .unwrap()
                .inbound_locked
                .contains(sender_uuid)
    }

    pub fn note_inbound_e2e(&self, sender_uuid: &str) {
        if self.is_controller {
            self.state
                .write()
                .unwrap()
                .inbound_locked
                .insert(sender_uuid.to_string());
        }
    }

    /// Resolves the `E2eSessionCipher` strictly for Controller <-> Node traffic.
    /// - On the controller, `sessions` is keyed by `node_uuid`.
    /// - On a node, the controller session is keyed by `CONTROLLER_UUID`.
    /// - Pure node-to-node hop-local messages (neither sender nor accepter is `CONTROLLER_UUID`)
    ///   never use a controller E2E session (returns `None`, using hop-AEAD + PSK envelope).
    pub fn resolve_for_header(
        &self,
        sender: &str,
        accepter: &str,
    ) -> Option<Arc<E2eSessionCipher>> {
        let guard = self.state.read().unwrap();
        if self.is_controller {
            if sender == CONTROLLER_UUID {
                guard.sessions.get(accepter).cloned()
            } else if accepter == CONTROLLER_UUID {
                guard.sessions.get(sender).cloned()
            } else {
                None
            }
        } else if sender == CONTROLLER_UUID || accepter == CONTROLLER_UUID {
            guard.sessions.get(CONTROLLER_UUID).cloned()
        } else {
            None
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
