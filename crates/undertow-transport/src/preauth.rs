use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use undertow_crypto::{
    constant_time_eq, derive_psk, hkdf_sha256, hmac_sha256, verify_ed25519_signature,
    verify_hmac_sha256, DirectionalOpener, DirectionalSealer, EphemeralX25519, IdentityKeyPair,
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, HMAC_TAG_LEN, X25519_PUBLIC_KEY_LEN,
};

use crate::TransportError;

pub const PREAUTH_TIMEOUT: Duration = Duration::from_secs(10);
pub const HANDSHAKE_M1_LEN: usize = X25519_PUBLIC_KEY_LEN + HMAC_TAG_LEN; // 64 bytes
const HANDSHAKE_M2_LEN: usize =
    X25519_PUBLIC_KEY_LEN + HMAC_TAG_LEN + 1 + ED25519_PUBLIC_KEY_LEN + ED25519_SIGNATURE_LEN; // 161 bytes
const HANDSHAKE_M3_LEN: usize =
    HMAC_TAG_LEN + 1 + ED25519_PUBLIC_KEY_LEN + ED25519_SIGNATURE_LEN; // 129 bytes

/// Optional asymmetric authentication parameters for a Noise-style transport handshake.
#[derive(Clone, Default)]
pub struct HandshakeAuth {
    /// Local long-term Ed25519 identity keypair used to sign the live ephemeral X25519 transcript.
    pub local_identity: Option<IdentityKeyPair>,
    /// Expected peer Ed25519 public key (used by nodes configured with `--server-pubkey` so a
    /// leaked fleet secret can never be used to impersonate the controller).
    pub expected_peer_pubkey: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
}

/// Result of a completed mutual X25519 + Challenge-Response handshake.
pub struct HandshakeOutcome {
    pub sealer: DirectionalSealer,
    pub opener: DirectionalOpener,
    pub peer_identity_pub: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
}

fn build_m1_input(init_pub: &[u8; X25519_PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut v = Vec::with_capacity(12 + X25519_PUBLIC_KEY_LEN);
    v.extend_from_slice(b"ut-v2-hs-m1:");
    v.extend_from_slice(init_pub);
    v
}

fn build_transcript(
    init_pub: &[u8; X25519_PUBLIC_KEY_LEN],
    resp_pub: &[u8; X25519_PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut tr = Vec::with_capacity(12 + X25519_PUBLIC_KEY_LEN * 2);
    tr.extend_from_slice(b"ut-v2-hs-tr:");
    tr.extend_from_slice(init_pub);
    tr.extend_from_slice(resp_pub);
    tr
}

/// Validates a 64-byte Message 1 (`init_eph_pub || hmac`) against `secret` in constant time.
pub fn validate_m1_prefix(m1: &[u8; HANDSHAKE_M1_LEN], secret: &str) -> bool {
    let Ok(psk) = derive_psk(secret) else {
        return false;
    };
    let mut init_pub = [0u8; X25519_PUBLIC_KEY_LEN];
    init_pub.copy_from_slice(&m1[..X25519_PUBLIC_KEY_LEN]);
    let input = build_m1_input(&init_pub);
    verify_hmac_sha256(&*psk, &input, &m1[X25519_PUBLIC_KEY_LEN..])
}

/// Initiator (client) mutual ephemeral X25519 + PSK + optional Ed25519 identity handshake.
/// Clock-skew independent, 100% replay-resistant, and zero static wire signature.
pub async fn active_handshake<S>(
    stream: &mut S,
    secret: &str,
    auth: &HandshakeAuth,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let psk = derive_psk(secret).map_err(|_| TransportError::InvalidSecret)?;
    let init_eph = EphemeralX25519::generate().map_err(|_| TransportError::InvalidSecret)?;
    let init_pub = init_eph.public_key();
    let m1_tag = hmac_sha256(&*psk, &build_m1_input(&init_pub));

    let mut m1 = [0u8; HANDSHAKE_M1_LEN];
    m1[..X25519_PUBLIC_KEY_LEN].copy_from_slice(&init_pub);
    m1[X25519_PUBLIC_KEY_LEN..].copy_from_slice(&m1_tag);

    timeout(PREAUTH_TIMEOUT, async {
        stream.write_all(&m1).await?;
        stream.flush().await?;

        let mut m2 = [0u8; HANDSHAKE_M2_LEN];
        stream.read_exact(&mut m2).await?;

        let mut resp_pub = [0u8; X25519_PUBLIC_KEY_LEN];
        resp_pub.copy_from_slice(&m2[..X25519_PUBLIC_KEY_LEN]);
        let resp_tag = &m2[X25519_PUBLIC_KEY_LEN..X25519_PUBLIC_KEY_LEN + HMAC_TAG_LEN];
        let has_srv_id = m2[64];
        let mut srv_pub = [0u8; ED25519_PUBLIC_KEY_LEN];
        srv_pub.copy_from_slice(&m2[65..97]);
        let mut srv_sig = [0u8; ED25519_SIGNATURE_LEN];
        srv_sig.copy_from_slice(&m2[97..161]);

        let dh = init_eph
            .diffie_hellman(&resp_pub)
            .map_err(|_| TransportError::InvalidSecret)?;
        let (auth_key, k_i2r, k_r2i) = derive_session_keys(&init_pub, &resp_pub, &dh, &psk)?;
        let tr = build_transcript(&init_pub, &resp_pub);

        let mut resp_mac_in = Vec::with_capacity(5 + tr.len());
        resp_mac_in.extend_from_slice(b"resp:");
        resp_mac_in.extend_from_slice(&tr);
        if !verify_hmac_sha256(&auth_key, &resp_mac_in, resp_tag) {
            return Err(TransportError::InvalidSecret);
        }

        let peer_identity_pub = if has_srv_id == 1 {
            let mut sig_in = Vec::with_capacity(8 + tr.len());
            sig_in.extend_from_slice(b"resp-id:");
            sig_in.extend_from_slice(&tr);
            verify_ed25519_signature(&srv_pub, &sig_in, &srv_sig)
                .map_err(|_| TransportError::PeerIdentityRejected)?;
            if let Some(expected) = &auth.expected_peer_pubkey {
                if !constant_time_eq(&srv_pub, expected) {
                    return Err(TransportError::PeerIdentityRejected);
                }
            }
            Some(srv_pub)
        } else {
            if auth.expected_peer_pubkey.is_some() {
                return Err(TransportError::PeerIdentityRejected);
            }
            None
        };

        let mut init_mac_in = Vec::with_capacity(5 + tr.len());
        init_mac_in.extend_from_slice(b"init:");
        init_mac_in.extend_from_slice(&tr);
        let init_confirm = hmac_sha256(&auth_key, &init_mac_in);

        let mut m3 = [0u8; HANDSHAKE_M3_LEN];
        m3[..HMAC_TAG_LEN].copy_from_slice(&init_confirm);
        if let Some(local_id) = &auth.local_identity {
            let mut sig_in = Vec::with_capacity(8 + tr.len());
            sig_in.extend_from_slice(b"init-id:");
            sig_in.extend_from_slice(&tr);
            let sig = local_id
                .sign(&sig_in)
                .map_err(|_| TransportError::InvalidSecret)?;
            m3[32] = 1;
            m3[33..65].copy_from_slice(&local_id.public_key_bytes());
            m3[65..129].copy_from_slice(&sig);
        }

        stream.write_all(&m3).await?;
        stream.flush().await?;

        let sealer =
            DirectionalSealer::new(&k_i2r, *b"HI2R").map_err(|_| TransportError::InvalidSecret)?;
        let opener =
            DirectionalOpener::new(&k_r2i, *b"HR2I").map_err(|_| TransportError::InvalidSecret)?;
        Ok(HandshakeOutcome {
            sealer,
            opener,
            peer_identity_pub,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Responder (server/listener) mutual handshake; accepts an already-peeked `m1_opt` when invoked
/// after `SO_REUSEPORT` protocol sniffing.
pub async fn passive_handshake_with_m1<S>(
    stream: &mut S,
    secret: &str,
    auth: &HandshakeAuth,
    m1_opt: Option<[u8; HANDSHAKE_M1_LEN]>,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let psk = derive_psk(secret).map_err(|_| TransportError::InvalidSecret)?;

    timeout(PREAUTH_TIMEOUT, async {
        let m1 = match m1_opt {
            Some(already) => already,
            None => {
                let mut buf = [0u8; HANDSHAKE_M1_LEN];
                stream.read_exact(&mut buf).await?;
                buf
            }
        };

        let mut init_pub = [0u8; X25519_PUBLIC_KEY_LEN];
        init_pub.copy_from_slice(&m1[..X25519_PUBLIC_KEY_LEN]);
        if !verify_hmac_sha256(
            &*psk,
            &build_m1_input(&init_pub),
            &m1[X25519_PUBLIC_KEY_LEN..],
        ) {
            return Err(TransportError::InvalidSecret);
        }

        let resp_eph = EphemeralX25519::generate().map_err(|_| TransportError::InvalidSecret)?;
        let resp_pub = resp_eph.public_key();
        let dh = resp_eph
            .diffie_hellman(&init_pub)
            .map_err(|_| TransportError::InvalidSecret)?;
        let (auth_key, k_i2r, k_r2i) = derive_session_keys(&init_pub, &resp_pub, &dh, &psk)?;
        let tr = build_transcript(&init_pub, &resp_pub);

        let mut resp_mac_in = Vec::with_capacity(5 + tr.len());
        resp_mac_in.extend_from_slice(b"resp:");
        resp_mac_in.extend_from_slice(&tr);
        let resp_tag = hmac_sha256(&auth_key, &resp_mac_in);

        let mut m2 = [0u8; HANDSHAKE_M2_LEN];
        m2[..32].copy_from_slice(&resp_pub);
        m2[32..64].copy_from_slice(&resp_tag);
        if let Some(local_id) = &auth.local_identity {
            let mut sig_in = Vec::with_capacity(8 + tr.len());
            sig_in.extend_from_slice(b"resp-id:");
            sig_in.extend_from_slice(&tr);
            let sig = local_id
                .sign(&sig_in)
                .map_err(|_| TransportError::InvalidSecret)?;
            m2[64] = 1;
            m2[65..97].copy_from_slice(&local_id.public_key_bytes());
            m2[97..161].copy_from_slice(&sig);
        }

        stream.write_all(&m2).await?;
        stream.flush().await?;

        let mut m3 = [0u8; HANDSHAKE_M3_LEN];
        stream.read_exact(&mut m3).await?;

        let mut init_mac_in = Vec::with_capacity(5 + tr.len());
        init_mac_in.extend_from_slice(b"init:");
        init_mac_in.extend_from_slice(&tr);
        if !verify_hmac_sha256(&auth_key, &init_mac_in, &m3[..32]) {
            return Err(TransportError::InvalidSecret);
        }

        let peer_identity_pub = if m3[32] == 1 {
            let mut cli_pub = [0u8; ED25519_PUBLIC_KEY_LEN];
            cli_pub.copy_from_slice(&m3[33..65]);
            let mut cli_sig = [0u8; ED25519_SIGNATURE_LEN];
            cli_sig.copy_from_slice(&m3[65..129]);
            let mut sig_in = Vec::with_capacity(8 + tr.len());
            sig_in.extend_from_slice(b"init-id:");
            sig_in.extend_from_slice(&tr);
            verify_ed25519_signature(&cli_pub, &sig_in, &cli_sig)
                .map_err(|_| TransportError::PeerIdentityRejected)?;
            if let Some(expected) = &auth.expected_peer_pubkey {
                if !constant_time_eq(&cli_pub, expected) {
                    return Err(TransportError::PeerIdentityRejected);
                }
            }
            Some(cli_pub)
        } else {
            if auth.expected_peer_pubkey.is_some() {
                return Err(TransportError::PeerIdentityRejected);
            }
            None
        };

        let sealer =
            DirectionalSealer::new(&k_r2i, *b"HR2I").map_err(|_| TransportError::InvalidSecret)?;
        let opener =
            DirectionalOpener::new(&k_i2r, *b"HI2R").map_err(|_| TransportError::InvalidSecret)?;
        Ok(HandshakeOutcome {
            sealer,
            opener,
            peer_identity_pub,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Convenience wrapper for passive handshake using `secret` without extra identity constraints.
pub async fn active_preauth<S>(
    stream: &mut S,
    secret: &str,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    active_handshake(stream, secret, &HandshakeAuth::default()).await
}

pub async fn passive_preauth<S>(
    stream: &mut S,
    secret: &str,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    passive_handshake_with_m1(stream, secret, &HandshakeAuth::default(), None).await
}

type DerivedTriplet = ([u8; 32], [u8; 32], [u8; 32]);

fn derive_session_keys(
    init_pub: &[u8; 32],
    resp_pub: &[u8; 32],
    dh: &[u8; 32],
    psk: &[u8; 32],
) -> Result<DerivedTriplet, TransportError> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(init_pub);
    salt[32..].copy_from_slice(resp_pub);

    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh);
    ikm[32..].copy_from_slice(psk);

    let auth = hkdf_sha256(&salt, &ikm, b"ut-v2-hs-auth")
        .map_err(|_| TransportError::InvalidSecret)?;
    let i2r = hkdf_sha256(&salt, &ikm, b"ut-v2-hop-i2r")
        .map_err(|_| TransportError::InvalidSecret)?;
    let r2i = hkdf_sha256(&salt, &ikm, b"ut-v2-hop-r2i")
        .map_err(|_| TransportError::InvalidSecret)?;
    ikm.fill(0);
    Ok((*auth, *i2r, *r2i))
}
