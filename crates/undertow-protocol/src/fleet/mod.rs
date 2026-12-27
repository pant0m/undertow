//! V3 per-node fleet identity: root-signed node certificates, enrollment tokens,
//! identity rotation records, and signed fleet state snapshots.

mod cert;
mod codec;
mod error;
mod grant;
mod snapshot;
mod token;

pub use cert::{NodeCertV1, NodeIdentityBundle};
pub use error::FleetError;
pub use grant::ListenerRestoreGrantV1;
pub use snapshot::{FleetNodeRecord, FleetStateSnapshot};
pub use token::{EnrollRequest, EnrollTokenV1, ServerRotationRecord};

#[cfg(test)]
mod tests;

pub const FLEET_FORMAT_VERSION: u8 = 1;
pub const MAX_CERT_BYTES: usize = 8 * 1024;
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024;
pub const MAX_TOKEN_BYTES: usize = 4 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_SCOPES: usize = 32;
pub const MAX_SCOPE_LEN: usize = 64;
pub const MAX_NOTES_LEN: usize = 1024;
pub const CLOCK_SKEW_SECS: u64 = 300;

pub const SCOPE_CONTROLLER: &str = "controller";
pub const SCOPE_RELAY: &str = "relay";

const TAG_CERT: &[u8] = b"UT3NODECERT1\0";
const TAG_TOKEN: &[u8] = b"UT3ENROLLTOK1\0";
const TAG_REQ: &[u8] = b"UT3ENROLLREQ\0";
const TAG_ROT: &[u8] = b"UT3ROTATION01\0";
const TAG_SNAP: &[u8] = b"UT3FLEETSNAP1\0";

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn is_valid_node_uuid(uuid: &str) -> bool {
    uuid.len() == 10
        && uuid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Per-node domain key mixed into E2E session key derivation in cert mode so the E2E KDF
/// never depends on a fleet-wide PSK (security still comes from ephemeral X25519 + Ed25519 sigs).
pub fn e2e_domain_key(node_pubkey: &[u8; 32]) -> [u8; 32] {
    let key = undertow_crypto::hkdf_sha256(b"ut3-e2e-cert-domain", node_pubkey, b"ut3-e2e-kdf")
        .expect("hkdf fixed length");
    *key
}
