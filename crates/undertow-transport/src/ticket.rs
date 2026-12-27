//! Signed short-lived Ticket v3 for covert HTTP upgrade pre-filtering.
//!
//! Token bytes (`137` raw -> base64url unpadded, ~183 chars):
//! `ver(1=3) || signer_pub(32) || ts_secs(8 BE) || nonce(16) || path_hash(16) || sig(64)`

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use undertow_crypto::{
    constant_time_eq, fill_random, verify_ed25519_signature, IdentityKeyPair, Sha256Hasher,
};
use undertow_protocol::fleet::now_unix_secs;

use crate::profile::{ProfileAuthKind, WireProfile};
use crate::ratelimit::NonceReplayCache;
use crate::TransportError;

const TICKET_VERSION: u8 = 3;
const TICKET_RAW_LEN: usize = 1 + 32 + 8 + 16 + 16 + 64;

#[derive(Debug, Clone)]
pub struct TicketV3Payload {
    pub signer_pub: [u8; 32],
    pub ts_secs: u64,
    pub nonce: [u8; 16],
}

pub type TicketVerifier = std::sync::Arc<dyn Fn(&TicketV3Payload) -> bool + Send + Sync>;

fn path_hash(path: &str) -> [u8; 16] {
    let mut h = Sha256Hasher::new();
    h.update(b"UT3-TICKET-PATH\0");
    h.update(path.as_bytes());
    let digest = h.finish();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn signing_bytes(body_without_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + body_without_sig.len());
    out.extend_from_slice(b"UT3-TICKET-V3\0");
    out.extend_from_slice(body_without_sig);
    out
}

pub fn mint_ticket_v3(identity: &IdentityKeyPair, path: &str) -> Result<String, TransportError> {
    let mut body = Vec::with_capacity(TICKET_RAW_LEN - 64);
    body.push(TICKET_VERSION);
    body.extend_from_slice(&identity.public_key_bytes());
    body.extend_from_slice(&now_unix_secs().to_be_bytes());
    let mut nonce = [0u8; 16];
    fill_random(&mut nonce).map_err(|_| TransportError::InvalidSecret)?;
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&path_hash(path));
    let sig = identity
        .sign(&signing_bytes(&body))
        .map_err(|_| TransportError::InvalidSecret)?;
    body.extend_from_slice(&sig);
    Ok(URL_SAFE_NO_PAD.encode(body))
}

pub fn verify_ticket_v3(
    token: &str,
    expected_path: &str,
    ttl_secs: u64,
    replay_cache: &NonceReplayCache,
) -> Result<TicketV3Payload, TransportError> {
    let raw = URL_SAFE_NO_PAD
        .decode(token.trim().as_bytes())
        .map_err(|_| TransportError::CoverAuthFailed)?;
    if raw.len() != TICKET_RAW_LEN || raw[0] != TICKET_VERSION {
        return Err(TransportError::CoverAuthFailed);
    }
    let body_no_sig = &raw[..TICKET_RAW_LEN - 64];
    let sig_slice = &raw[TICKET_RAW_LEN - 64..];

    let mut signer_pub = [0u8; 32];
    signer_pub.copy_from_slice(&raw[1..33]);
    let ts_secs = u64::from_be_bytes([
        raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39], raw[40],
    ]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&raw[41..57]);
    let want_ph = path_hash(expected_path);
    if !constant_time_eq(&raw[57..73], &want_ph) {
        return Err(TransportError::CoverAuthFailed);
    }

    let now = now_unix_secs();
    if now.abs_diff(ts_secs) > ttl_secs {
        return Err(TransportError::CoverAuthFailed);
    }

    let mut sig = [0u8; 64];
    sig.copy_from_slice(sig_slice);
    verify_ed25519_signature(&signer_pub, &signing_bytes(body_no_sig), &sig)
        .map_err(|_| TransportError::CoverAuthFailed)?;

    if !replay_cache.check_and_record_with_ttl(nonce, std::time::Duration::from_secs(ttl_secs + 60))
    {
        return Err(TransportError::CoverAuthFailed);
    }

    Ok(TicketV3Payload {
        signer_pub,
        ts_secs,
        nonce,
    })
}

/// Builds `(header_name, header_value)` carrying the ticket for the configured auth kind.
pub fn format_auth_header(profile: &WireProfile, token: &str) -> (&'static str, String) {
    match profile.auth_kind {
        ProfileAuthKind::Cookie => ("Cookie", format!("{}={}", profile.cookie_name(), token)),
        ProfileAuthKind::Bearer => ("Authorization", format!("Bearer {token}")),
        ProfileAuthKind::Subprotocol => (
            "Sec-WebSocket-Protocol",
            format!("{}, {}", profile.subprotocol_first(), token),
        ),
    }
}

/// Extracts candidate tokens from a request's auth header values.
pub fn extract_ticket_candidates(profile: &WireProfile, header_values: &[String]) -> Vec<String> {
    match profile.auth_kind {
        ProfileAuthKind::Cookie => {
            let cookie_name = profile.cookie_name();
            let mut out = Vec::new();
            for hv in header_values {
                for part in hv.split(';') {
                    let part = part.trim();
                    if let Some((k, v)) = part.split_once('=') {
                        if k.trim() == cookie_name && !v.trim().is_empty() {
                            out.push(v.trim().to_string());
                        }
                    }
                }
            }
            out
        }
        ProfileAuthKind::Bearer => header_values
            .iter()
            .filter_map(|hv| {
                let trimmed = hv.trim();
                let (scheme, rest) = trimmed.split_once(' ')?;
                if scheme.eq_ignore_ascii_case("bearer") && !rest.trim().is_empty() {
                    Some(rest.trim().to_string())
                } else {
                    None
                }
            })
            .collect(),
        ProfileAuthKind::Subprotocol => {
            let mut out = Vec::new();
            for hv in header_values {
                for tok in hv.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
            }
            out
        }
    }
}
