//! V3 per-node certificate mutual handshake and encrypted online enrollment.
//!
//! All handshakes here bind both parties' Ed25519 identity keys (proven via `NodeCertV1`
//! signed by a trusted fleet root) to ephemeral X25519 keys with Perfect Forward Secrecy.
//! Session keys are derived solely from the ephemeral ECDH + transcript hash — never from PSK.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use undertow_crypto::{
    chacha_open_random_nonce, chacha_seal_random_nonce, constant_time_eq, fill_random, hkdf_sha256,
    verify_ed25519_signature, EphemeralX25519, IdentityKeyPair, Sha256Hasher, AEAD_KEY_LEN,
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
};
use undertow_protocol::fleet::{
    now_unix_secs, EnrollRequest, NodeCertV1, NodeIdentityBundle, CLOCK_SKEW_SECS, MAX_CERT_BYTES,
};

use crate::preauth::{HandshakeAuth, HandshakeOutcome, PREAUTH_TIMEOUT};
use crate::TransportError;

pub const CERT_HS_MAGIC: [u8; 4] = *b"UT3C";
pub const ENROLL_MAGIC: [u8; 4] = *b"U3E1";
const MAX_HS_BODY: usize = MAX_CERT_BYTES + 256;
const MAX_ENROLL_CT: usize = 64 * 1024;
const ENROLL_AAD_C2S: &[u8] = b"ut3-enroll-c2s";
const ENROLL_AAD_S2C: &[u8] = b"ut3-enroll-s2c";

fn cert_rejected() -> TransportError {
    TransportError::PeerIdentityRejected
}

fn validate_local_cert(
    auth: &HandshakeAuth,
) -> Result<(&IdentityKeyPair, &NodeCertV1), TransportError> {
    let id = auth.local_identity.as_ref().ok_or_else(cert_rejected)?;
    let cert = auth.local_cert.as_ref().ok_or_else(cert_rejected)?;
    if id.public_key_bytes() != cert.ed25519_pub || auth.trust_roots.is_empty() {
        return Err(cert_rejected());
    }
    cert.verify(&auth.trust_roots, now_unix_secs())
        .map_err(|_| cert_rejected())?;
    if auth
        .revocation
        .as_ref()
        .is_some_and(|r| r.is_cert_revoked(cert))
    {
        return Err(cert_rejected());
    }
    Ok((id, cert))
}

fn verify_peer_cert(auth: &HandshakeAuth, cert: &NodeCertV1) -> Result<(), TransportError> {
    cert.verify(&auth.trust_roots, now_unix_secs())
        .map_err(|_| cert_rejected())?;
    if auth
        .revocation
        .as_ref()
        .is_some_and(|r| r.is_cert_revoked(cert))
    {
        return Err(cert_rejected());
    }
    if let Some(expected) = &auth.expected_peer_pubkey {
        if !constant_time_eq(expected, &cert.ed25519_pub) {
            return Err(cert_rejected());
        }
    }
    if let Some(scope) = &auth.expected_peer_scope {
        cert.require_scope(scope).map_err(|_| cert_rejected())?;
    } else if !cert.has_scope("controller") && !cert.has_scope("relay") {
        return Err(cert_rejected());
    }
    Ok(())
}

fn cert_transcript_hash(
    init_pub: &[u8; 32],
    resp_pub: &[u8; 32],
    nonce_i: &[u8; 16],
    nonce_r: &[u8; 16],
    init_cert: &[u8],
    resp_cert: &[u8],
) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(b"UT3CERTHS1\0");
    h.update(init_pub);
    h.update(resp_pub);
    h.update(nonce_i);
    h.update(nonce_r);
    h.update(init_cert);
    h.update(resp_cert);
    h.finish()
}

struct CertSessionKeys {
    i2r: [u8; 32],
    r2i: [u8; 32],
    link_bootstrap: [u8; 32],
}

fn derive_cert_keys(
    dh: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<CertSessionKeys, TransportError> {
    let i2r =
        *hkdf_sha256(transcript_hash, dh, b"ut3-cert-hop-i2r").map_err(|_| cert_rejected())?;
    let r2i =
        *hkdf_sha256(transcript_hash, dh, b"ut3-cert-hop-r2i").map_err(|_| cert_rejected())?;
    let link_bootstrap = *hkdf_sha256(transcript_hash, dh, b"ut3-cert-link-bootstrap")
        .map_err(|_| cert_rejected())?;
    Ok(CertSessionKeys {
        i2r,
        r2i,
        link_bootstrap,
    })
}

async fn write_frame_b<S: AsyncWrite + Unpin>(
    stream: &mut S,
    body: &[u8],
    with_magic: bool,
) -> Result<(), TransportError> {
    if with_magic {
        stream.write_all(&CERT_HS_MAGIC).await?;
    }
    let len = u32::try_from(body.len()).map_err(|_| cert_rejected())?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame_b<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(cert_rejected());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

type InitM1Parts = ([u8; 32], [u8; 16], Vec<u8>);
type RespM2Parts = ([u8; 32], [u8; 16], Vec<u8>, [u8; 64]);

fn parse_init_m1_body(body: &[u8]) -> Result<InitM1Parts, TransportError> {
    if body.len() < 32 + 16 + 4 {
        return Err(cert_rejected());
    }
    let mut eph = [0u8; 32];
    eph.copy_from_slice(&body[..32]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&body[32..48]);
    let cert_len = u32::from_be_bytes([body[48], body[49], body[50], body[51]]) as usize;
    if 52usize.saturating_add(cert_len) != body.len() || cert_len > MAX_CERT_BYTES {
        return Err(cert_rejected());
    }
    Ok((eph, nonce, body[52..].to_vec()))
}

fn parse_resp_m2_body(body: &[u8]) -> Result<RespM2Parts, TransportError> {
    let tail = 4 + ED25519_SIGNATURE_LEN;
    if body.len() < 32 + 16 + tail {
        return Err(cert_rejected());
    }
    let mut eph = [0u8; 32];
    eph.copy_from_slice(&body[..32]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&body[32..48]);
    let cert_len = u32::from_be_bytes([body[48], body[49], body[50], body[51]]) as usize;
    if 52usize.saturating_add(cert_len + ED25519_SIGNATURE_LEN) != body.len()
        || cert_len > MAX_CERT_BYTES
    {
        return Err(cert_rejected());
    }
    let cert_raw = body[52..52 + cert_len].to_vec();
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&body[52 + cert_len..]);
    Ok((eph, nonce, cert_raw, sig))
}

fn build_m1_body(eph_pub: &[u8; 32], nonce: &[u8; 16], cert_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + 4 + cert_bytes.len());
    out.extend_from_slice(eph_pub);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(cert_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(cert_bytes);
    out
}

fn build_m2_body(
    eph_pub: &[u8; 32],
    nonce: &[u8; 16],
    cert_bytes: &[u8],
    sig: &[u8; 64],
) -> Vec<u8> {
    let mut out = build_m1_body(eph_pub, nonce, cert_bytes);
    out.extend_from_slice(sig);
    out
}

/// Initiator certificate handshake (writes `CERT_HS_MAGIC` itself).
pub async fn active_cert_handshake<S>(
    stream: &mut S,
    auth: &HandshakeAuth,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(PREAUTH_TIMEOUT, async {
        let (local_id, local_cert) = validate_local_cert(auth)?;
        let local_cert_bytes = local_cert.to_bytes();
        let eph = EphemeralX25519::generate().map_err(|_| cert_rejected())?;
        let init_pub = eph.public_key();
        let mut nonce_i = [0u8; 16];
        fill_random(&mut nonce_i).map_err(|_| cert_rejected())?;
        let m1_body = build_m1_body(&init_pub, &nonce_i, &local_cert_bytes);
        write_frame_b(stream, &m1_body, true).await?;

        let m2_body = read_frame_b(stream, MAX_HS_BODY).await?;
        let (resp_pub, nonce_r, resp_cert_raw, resp_sig) = parse_resp_m2_body(&m2_body)?;
        let resp_cert = NodeCertV1::from_bytes(&resp_cert_raw).map_err(|_| cert_rejected())?;
        verify_peer_cert(auth, &resp_cert)?;

        let tr_hash = cert_transcript_hash(
            &init_pub,
            &resp_pub,
            &nonce_i,
            &nonce_r,
            &local_cert_bytes,
            &resp_cert_raw,
        );
        let mut resp_sig_in = Vec::with_capacity(16 + 32);
        resp_sig_in.extend_from_slice(b"UT3-RESP-SIG\0");
        resp_sig_in.extend_from_slice(&tr_hash);
        verify_ed25519_signature(&resp_cert.ed25519_pub, &resp_sig_in, &resp_sig)
            .map_err(|_| cert_rejected())?;

        let dh = eph.diffie_hellman(&resp_pub).map_err(|_| cert_rejected())?;
        let keys = derive_cert_keys(&dh, &tr_hash)?;

        let mut init_sig_in = Vec::with_capacity(16 + 32);
        init_sig_in.extend_from_slice(b"UT3-INIT-SIG\0");
        init_sig_in.extend_from_slice(&tr_hash);
        let init_sig = local_id.sign(&init_sig_in).map_err(|_| cert_rejected())?;
        stream.write_all(&init_sig).await?;
        stream.flush().await?;

        let sealer = undertow_crypto::DirectionalSealer::new(&keys.i2r, *b"HI2R")
            .map_err(|_| cert_rejected())?;
        let opener = undertow_crypto::DirectionalOpener::new(&keys.r2i, *b"HR2I")
            .map_err(|_| cert_rejected())?;
        Ok(HandshakeOutcome {
            sealer,
            opener,
            peer_identity_pub: Some(resp_cert.ed25519_pub),
            peer_cert: Some(resp_cert),
            link_bootstrap_key: keys.link_bootstrap,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Responder certificate handshake; caller has already consumed `CERT_HS_MAGIC` (4 bytes).
pub async fn passive_cert_handshake_after_magic<S>(
    stream: &mut S,
    auth: &HandshakeAuth,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(PREAUTH_TIMEOUT, async {
        let (local_id, local_cert) = validate_local_cert(auth)?;
        let local_cert_bytes = local_cert.to_bytes();

        let m1_body = read_frame_b(stream, MAX_HS_BODY).await?;
        let (init_pub, nonce_i, init_cert_raw) = parse_init_m1_body(&m1_body)?;
        let init_cert = NodeCertV1::from_bytes(&init_cert_raw).map_err(|_| cert_rejected())?;
        verify_peer_cert(auth, &init_cert)?;

        let eph = EphemeralX25519::generate().map_err(|_| cert_rejected())?;
        let resp_pub = eph.public_key();
        let mut nonce_r = [0u8; 16];
        fill_random(&mut nonce_r).map_err(|_| cert_rejected())?;
        let tr_hash = cert_transcript_hash(
            &init_pub,
            &resp_pub,
            &nonce_i,
            &nonce_r,
            &init_cert_raw,
            &local_cert_bytes,
        );
        let mut resp_sig_in = Vec::with_capacity(16 + 32);
        resp_sig_in.extend_from_slice(b"UT3-RESP-SIG\0");
        resp_sig_in.extend_from_slice(&tr_hash);
        let resp_sig = local_id.sign(&resp_sig_in).map_err(|_| cert_rejected())?;
        let m2_body = build_m2_body(&resp_pub, &nonce_r, &local_cert_bytes, &resp_sig);
        write_frame_b(stream, &m2_body, false).await?;

        let init_sig = read_frame_b_exact::<S, 64>(stream).await?;
        let mut init_sig_in = Vec::with_capacity(16 + 32);
        init_sig_in.extend_from_slice(b"UT3-INIT-SIG\0");
        init_sig_in.extend_from_slice(&tr_hash);
        verify_ed25519_signature(&init_cert.ed25519_pub, &init_sig_in, &init_sig)
            .map_err(|_| cert_rejected())?;

        let dh = eph.diffie_hellman(&init_pub).map_err(|_| cert_rejected())?;
        let keys = derive_cert_keys(&dh, &tr_hash)?;

        let sealer = undertow_crypto::DirectionalSealer::new(&keys.r2i, *b"HR2I")
            .map_err(|_| cert_rejected())?;
        let opener = undertow_crypto::DirectionalOpener::new(&keys.i2r, *b"HI2R")
            .map_err(|_| cert_rejected())?;
        Ok(HandshakeOutcome {
            sealer,
            opener,
            peer_identity_pub: Some(init_cert.ed25519_pub),
            peer_cert: Some(init_cert),
            link_bootstrap_key: keys.link_bootstrap,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn read_frame_b_exact<S: AsyncRead + Unpin, const N: usize>(
    stream: &mut S,
) -> Result<[u8; N], TransportError> {
    let mut buf = [0u8; N];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

fn derive_enroll_key(
    dh: &[u8; 32],
    nonce_c: &[u8; 32],
    nonce_s: &[u8; 32],
) -> Result<([u8; AEAD_KEY_LEN], [u8; 32]), TransportError> {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(nonce_c);
    salt.extend_from_slice(nonce_s);
    let key = *hkdf_sha256(&salt, dh, b"ut3-enroll-enc").map_err(|_| cert_rejected())?;
    let mut h = Sha256Hasher::new();
    h.update(b"UT3-ENROLL-PROOF\0");
    h.update(&salt);
    let proof_nonce = h.finish();
    Ok((key, proof_nonce))
}

fn seal_enroll(
    plain: &[u8],
    aad: &[u8],
    key: &[u8; AEAD_KEY_LEN],
) -> Result<Vec<u8>, TransportError> {
    let ct = chacha_seal_random_nonce(plain, aad, Some(key)).map_err(|_| cert_rejected())?;
    if ct.len() > MAX_ENROLL_CT {
        return Err(cert_rejected());
    }
    let mut out = Vec::with_capacity(4 + ct.len());
    out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

async fn write_enroll_ct<S: AsyncWrite + Unpin>(
    stream: &mut S,
    plain: &[u8],
    aad: &[u8],
    key: &[u8; AEAD_KEY_LEN],
) -> Result<(), TransportError> {
    let out = seal_enroll(plain, aad, key)?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_enroll_ct<S: AsyncRead + Unpin>(
    stream: &mut S,
    aad: &[u8],
    key: &[u8; AEAD_KEY_LEN],
) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_ENROLL_CT {
        return Err(TransportError::EnrollmentFailed(
            "invalid response length".into(),
        ));
    }
    let mut ct = vec![0u8; len];
    stream.read_exact(&mut ct).await?;
    chacha_open_random_nonce(&ct, aad, Some(key))
        .map_err(|_| TransportError::EnrollmentFailed("response decryption failed".into()))
}

/// Initiator side of encrypted online enrollment. Caller must have established a raw
/// transport stream (TCP/TLS/WS/QUIC) WITHOUT running preauth first.
///
/// The enrollment session encrypts the token and node proof under an ephemeral X25519 DH
/// key and verifies the server's root signature against `trust_roots` / `expected_peer_pubkey`,
/// so a MITM cannot harvest enrollment tokens in transit.
pub async fn active_enroll<S>(
    stream: &mut S,
    identity: &IdentityKeyPair,
    token_bytes: &[u8],
    trust_roots: &[[u8; ED25519_PUBLIC_KEY_LEN]],
    expected_server_pubkey: Option<&[u8; ED25519_PUBLIC_KEY_LEN]>,
) -> Result<NodeIdentityBundle, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(PREAUTH_TIMEOUT, async {
        let token = undertow_protocol::fleet::EnrollTokenV1::from_bytes(token_bytes)
            .map_err(|_| TransportError::EnrollmentFailed("invalid enroll token format".into()))?;
        let now = now_unix_secs();
        token
            .verify(trust_roots, now)
            .map_err(|e| TransportError::EnrollmentFailed(format!("enroll token invalid: {e}")))?;

        let eph = EphemeralX25519::generate().map_err(|_| cert_rejected())?;
        let nonce_c = undertow_crypto::random_bytes_32().map_err(|_| cert_rejected())?;
        let mut hello = Vec::with_capacity(4 + 32 + 32);
        hello.extend_from_slice(&ENROLL_MAGIC);
        hello.extend_from_slice(&eph.public_key());
        hello.extend_from_slice(&nonce_c);
        stream.write_all(&hello).await?;
        stream.flush().await?;

        let mut resp = [0u8; 32 + 32 + 32 + 64];
        stream.read_exact(&mut resp).await?;
        let mut eph_s_pub = [0u8; 32];
        eph_s_pub.copy_from_slice(&resp[..32]);
        let mut nonce_s = [0u8; 32];
        nonce_s.copy_from_slice(&resp[32..64]);
        let mut root_pub = [0u8; 32];
        root_pub.copy_from_slice(&resp[64..96]);
        let mut srv_sig = [0u8; 64];
        srv_sig.copy_from_slice(&resp[96..160]);

        if !trust_roots.iter().any(|r| constant_time_eq(r, &root_pub)) {
            return Err(TransportError::EnrollmentFailed(
                "enrollment server root key is not trusted".into(),
            ));
        }
        if let Some(expected) = expected_server_pubkey {
            if !constant_time_eq(expected, &root_pub) {
                return Err(TransportError::EnrollmentFailed(
                    "enrollment server pubkey does not match --server-pubkey".into(),
                ));
            }
        }
        let mut srv_sig_in = Vec::with_capacity(64 + 64);
        srv_sig_in.extend_from_slice(b"UT3-ENROLL-SRV\0");
        srv_sig_in.extend_from_slice(&eph.public_key());
        srv_sig_in.extend_from_slice(&eph_s_pub);
        srv_sig_in.extend_from_slice(&nonce_c);
        srv_sig_in.extend_from_slice(&nonce_s);
        verify_ed25519_signature(&root_pub, &srv_sig_in, &srv_sig)
            .map_err(|_| TransportError::EnrollmentFailed("server proof invalid".into()))?;

        let dh = eph
            .diffie_hellman(&eph_s_pub)
            .map_err(|_| cert_rejected())?;
        let (enc_key, proof_nonce) = derive_enroll_key(&dh, &nonce_c, &nonce_s)?;
        let req = EnrollRequest::new(identity, token, proof_nonce, now)
            .map_err(|e| TransportError::EnrollmentFailed(e.to_string()))?;
        write_enroll_ct(stream, &req.to_bytes(), ENROLL_AAD_C2S, &enc_key).await?;

        let plain_resp = read_enroll_ct(stream, ENROLL_AAD_S2C, &enc_key).await?;
        let Some((&status, body)) = plain_resp.split_first() else {
            return Err(TransportError::EnrollmentFailed(
                "empty enrollment reply".into(),
            ));
        };
        if status != 1 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(256)]).into_owned();
            return Err(TransportError::EnrollmentFailed(msg));
        }
        let bundle = NodeIdentityBundle::from_bytes(body)
            .map_err(|e| TransportError::EnrollmentFailed(e.to_string()))?;
        if bundle.cert.ed25519_pub != identity.public_key_bytes() {
            return Err(TransportError::EnrollmentFailed(
                "issued certificate bound to wrong key".into(),
            ));
        }
        bundle
            .cert
            .verify(&[root_pub], now)
            .map_err(|e| TransportError::EnrollmentFailed(e.to_string()))?;
        Ok(bundle)
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Responder side of enrollment after `ENROLL_MAGIC` was already read. Performs the encrypted
/// exchange, invokes `auth.enroll_handler`, and always returns an error afterwards so the caller
/// drops the enrollment connection (it must reconnect with its issued certificate).
pub async fn passive_enroll_after_magic<S>(
    stream: &mut S,
    auth: &HandshakeAuth,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(PREAUTH_TIMEOUT, async {
        let Some(handler) = &auth.enroll_handler else {
            return Err(TransportError::EnrollmentFailed(
                "enrollment disabled on this listener".into(),
            ));
        };
        let Some(root_key) = &auth.local_identity else {
            return Err(TransportError::EnrollmentFailed(
                "enrollment server lacks root identity".into(),
            ));
        };
        let mut init_rest = [0u8; 64];
        stream.read_exact(&mut init_rest).await?;
        let mut eph_c_pub = [0u8; 32];
        eph_c_pub.copy_from_slice(&init_rest[..32]);
        let mut nonce_c = [0u8; 32];
        nonce_c.copy_from_slice(&init_rest[32..64]);

        let eph_s = EphemeralX25519::generate().map_err(|_| cert_rejected())?;
        let eph_s_pub = eph_s.public_key();
        let nonce_s = undertow_crypto::random_bytes_32().map_err(|_| cert_rejected())?;
        let mut srv_sig_in = Vec::with_capacity(64 + 64);
        srv_sig_in.extend_from_slice(b"UT3-ENROLL-SRV\0");
        srv_sig_in.extend_from_slice(&eph_c_pub);
        srv_sig_in.extend_from_slice(&eph_s_pub);
        srv_sig_in.extend_from_slice(&nonce_c);
        srv_sig_in.extend_from_slice(&nonce_s);
        let srv_sig = root_key.sign(&srv_sig_in).map_err(|_| cert_rejected())?;

        let mut resp = Vec::with_capacity(160);
        resp.extend_from_slice(&eph_s_pub);
        resp.extend_from_slice(&nonce_s);
        resp.extend_from_slice(&root_key.public_key_bytes());
        resp.extend_from_slice(&srv_sig);
        stream.write_all(&resp).await?;
        stream.flush().await?;

        let dh = eph_s
            .diffie_hellman(&eph_c_pub)
            .map_err(|_| cert_rejected())?;
        let (enc_key, proof_nonce) = derive_enroll_key(&dh, &nonce_c, &nonce_s)?;
        let plain_req = read_enroll_ct(stream, ENROLL_AAD_C2S, &enc_key).await?;

        let reply_plain = match parse_and_verify_enroll_request(&plain_req, &proof_nonce, handler) {
            Ok(bundle) => {
                let mut b = Vec::with_capacity(1 + 512);
                b.push(1u8);
                b.extend_from_slice(&bundle.to_bytes());
                b
            }
            Err(e) => {
                let msg = e.as_bytes();
                let mut b = Vec::with_capacity(1 + msg.len().min(256));
                b.push(0u8);
                b.extend_from_slice(&msg[..msg.len().min(256)]);
                b
            }
        };
        write_enroll_ct(stream, &reply_plain, ENROLL_AAD_S2C, &enc_key).await?;
        // Signal end-of-stream so reliable transports (especially QUIC bi-streams) deliver the
        // encrypted reply before connection close/drop tears down the session.
        let _ = stream.shutdown().await;
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

fn parse_and_verify_enroll_request(
    raw: &[u8],
    expected_nonce: &[u8; 32],
    handler: &crate::preauth::EnrollHandler,
) -> Result<NodeIdentityBundle, String> {
    let req = EnrollRequest::from_bytes(raw).map_err(|e| format!("bad enrollment request: {e}"))?;
    if !constant_time_eq(&req.nonce, expected_nonce) {
        return Err("enrollment nonce mismatch".into());
    }
    req.verify_proof(now_unix_secs())
        .map_err(|e| format!("enrollment key proof failed: {e}"))?;
    handler(&req)
}

/// Verifies clock-window bounds helper kept public for rotation/enrollment checks.
pub fn within_skew(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= CLOCK_SKEW_SECS
}
