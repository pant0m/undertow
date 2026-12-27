use std::sync::Arc;

use undertow_protocol::{msg_type, Header, CONTROLLER_UUID, TEMP_UUID};

pub type EnvelopeKeyLookup = Arc<dyn Fn(&str) -> Option<[u8; 32]> + Send + Sync>;

/// Resolves the bootstrap (`0x01`) envelope key for frames addressed to a channel's
/// local reader or sent by its local sender.
///
/// Pure-function symmetry rules (cert links only; legacy links use `bootstrap_key`):
/// - `HI` and `TEMP_UUID` bootstrap frames belong to this direct hop: use `link_key`
///   (derived from this link's X25519 handshake, shared by both link endpoints).
/// - Controller-bound frames from a node UUID use that sender node's `envelope_key`,
///   which only the node itself and the controller possess (relays pass opaque bytes).
/// - Controller-originated frames to a node UUID use the target node's `envelope_key`.
/// - Non-controller hop-local traffic uses `link_key`.
#[derive(Clone)]
pub struct EnvelopeKeyResolver {
    lookup: EnvelopeKeyLookup,
    link_key: [u8; 32],
    link_is_cert: bool,
    fallback_key: Option<[u8; 32]>,
}

impl EnvelopeKeyResolver {
    pub fn new(
        lookup: EnvelopeKeyLookup,
        link_key: [u8; 32],
        link_is_cert: bool,
        fallback_key: Option<[u8; 32]>,
    ) -> Self {
        Self {
            lookup,
            link_key,
            link_is_cert,
            fallback_key,
        }
    }

    /// Returns `Some(key)` for a specific bootstrap key, or `None` to use the
    /// channel's default `bootstrap_key`.
    pub fn resolve(&self, header: &Header) -> Option<[u8; 32]> {
        if !self.link_is_cert {
            return None;
        }
        if header.message_type == msg_type::HI
            || header.sender == TEMP_UUID
            || header.accepter == TEMP_UUID
        {
            return Some(self.link_key);
        }
        let s_ctrl = header.sender == CONTROLLER_UUID;
        let a_ctrl = header.accepter == CONTROLLER_UUID;
        if a_ctrl && !s_ctrl {
            match (self.lookup)(&header.sender) {
                Some(k) => Some(k),
                None => self.fallback_key,
            }
        } else if s_ctrl && !a_ctrl {
            match (self.lookup)(&header.accepter) {
                Some(k) => Some(k),
                None => self.fallback_key,
            }
        } else {
            Some(self.link_key)
        }
    }
}
