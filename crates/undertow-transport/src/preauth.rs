use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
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
const HANDSHAKE_M3_LEN: usize = HMAC_TAG_LEN + 1 + ED25519_PUBLIC_KEY_LEN + ED25519_SIGNATURE_LEN; // 129 bytes

pub type EnrollHandler = std::sync::Arc<
    dyn Fn(
            &undertow_protocol::fleet::EnrollRequest,
        ) -> Result<undertow_protocol::fleet::NodeIdentityBundle, String>
        + Send
        + Sync,
>;

/// Revocation view shared by handshake verifiers. Supports in-memory updates and live
/// mtime-based reload from a JSON revocation file so node-side listeners learn revocations.
#[derive(Clone)]
pub struct RevocationSource {
    inner: std::sync::Arc<RevocationInner>,
}

#[derive(Default, Clone)]
pub struct RevocationView {
    pub uuids: std::collections::HashSet<String>,
    pub pubkeys: std::collections::HashSet<[u8; ED25519_PUBLIC_KEY_LEN]>,
    pub serials: std::collections::HashSet<u64>,
}

struct RevocationInner {
    view: std::sync::RwLock<RevocationView>,
    path: Option<std::path::PathBuf>,
    last_loaded: std::sync::Mutex<Option<(std::time::SystemTime, u64)>>,
}

impl RevocationSource {
    pub fn new(view: RevocationView) -> Self {
        Self {
            inner: std::sync::Arc::new(RevocationInner {
                view: std::sync::RwLock::new(view),
                path: None,
                last_loaded: std::sync::Mutex::new(None),
            }),
        }
    }

    pub fn from_file(path: std::path::PathBuf) -> std::io::Result<Self> {
        let view = Self::load_view_file(&path)?;
        Ok(Self {
            inner: std::sync::Arc::new(RevocationInner {
                view: std::sync::RwLock::new(view),
                path: Some(path),
                last_loaded: std::sync::Mutex::new(None),
            }),
        })
    }

    fn load_view_file(path: &std::path::Path) -> std::io::Result<RevocationView> {
        if !path.exists() {
            return Ok(RevocationView::default());
        }
        undertow_crypto::validate_private_file(path)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let raw = std::fs::read_to_string(path)?;
        let v: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut view = RevocationView::default();
        if let Some(arr) = v.get("uuids").and_then(|x| x.as_array()) {
            for u in arr.iter().filter_map(|x| x.as_str()) {
                view.uuids.insert(u.to_string());
            }
        }
        if let Some(arr) = v.get("pubkeys_hex").and_then(|x| x.as_array()) {
            for h in arr.iter().filter_map(|x| x.as_str()) {
                if let Ok(b) = hex::decode(h) {
                    if b.len() == ED25519_PUBLIC_KEY_LEN {
                        let mut pk = [0u8; ED25519_PUBLIC_KEY_LEN];
                        pk.copy_from_slice(&b);
                        view.pubkeys.insert(pk);
                    }
                }
            }
        }
        if let Some(arr) = v.get("serials").and_then(|x| x.as_array()) {
            for s in arr.iter().filter_map(|x| x.as_u64()) {
                view.serials.insert(s);
            }
        }
        Ok(view)
    }

    pub fn replace_view(&self, view: RevocationView) {
        *self.inner.view.write().unwrap() = view;
    }

    pub fn snapshot_view(&self) -> RevocationView {
        self.inner.view.read().unwrap().clone()
    }

    pub fn add_entries(
        &self,
        uuid: Option<&str>,
        pubkey: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
        serial: Option<u64>,
    ) {
        let mut w = self.inner.view.write().unwrap();
        if let Some(u) = uuid {
            w.uuids.insert(u.to_string());
        }
        if let Some(p) = pubkey {
            w.pubkeys.insert(p);
        }
        if let Some(s) = serial {
            w.serials.insert(s);
        }
    }

    pub fn merge_view(&self, other: &RevocationView) {
        let mut w = self.inner.view.write().unwrap();
        w.uuids.extend(other.uuids.iter().cloned());
        w.pubkeys.extend(other.pubkeys.iter().copied());
        w.serials.extend(other.serials.iter().copied());
    }

    pub fn refresh_if_changed(&self) {
        let Some(path) = &self.inner.path else {
            return;
        };
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let Ok(mtime) = meta.modified() else {
            return;
        };
        let len = meta.len();
        {
            let guard = self.inner.last_loaded.lock().unwrap();
            if guard
                .as_ref()
                .is_some_and(|(t, l)| *t == mtime && *l == len)
            {
                return;
            }
        }
        if let Ok(new_view) = Self::load_view_file(path) {
            *self.inner.view.write().unwrap() = new_view;
            *self.inner.last_loaded.lock().unwrap() = Some((mtime, len));
        }
    }

    pub fn is_cert_revoked(&self, cert: &undertow_protocol::fleet::NodeCertV1) -> bool {
        self.refresh_if_changed();
        let r = self.inner.view.read().unwrap();
        r.serials.contains(&cert.serial)
            || r.uuids.contains(&cert.uuid)
            || r.pubkeys.contains(&cert.ed25519_pub)
    }

    pub fn is_key_revoked(&self, pubkey: &[u8; ED25519_PUBLIC_KEY_LEN]) -> bool {
        self.refresh_if_changed();
        self.inner.view.read().unwrap().pubkeys.contains(pubkey)
    }

    pub fn is_uuid_revoked(&self, uuid: &str) -> bool {
        self.refresh_if_changed();
        self.inner.view.read().unwrap().uuids.contains(uuid)
    }
}

impl Default for RevocationSource {
    fn default() -> Self {
        Self::new(RevocationView::default())
    }
}

/// Optional asymmetric authentication parameters for a Noise-style transport handshake.
#[derive(Clone)]
pub struct HandshakeAuth {
    /// Local long-term Ed25519 identity keypair used to sign the live ephemeral X25519 transcript.
    pub local_identity: Option<IdentityKeyPair>,
    /// Expected peer Ed25519 public key (used by nodes configured with `--server-pubkey` so a
    /// leaked fleet secret can never be used to impersonate the controller).
    pub expected_peer_pubkey: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// V3 per-node certificate issued by a fleet root.
    pub local_cert: Option<undertow_protocol::fleet::NodeCertV1>,
    /// Trusted fleet root public keys (current root + grace-period rotated roots).
    pub trust_roots: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// If set, peer certificate must carry this scope (`controller` on node upstream, `relay` optional).
    pub expected_peer_scope: Option<String>,
    /// Reject legacy PSK handshakes on this listener (fail-closed cert-only listener).
    pub require_cert: bool,
    /// Whether legacy PSK handshakes are accepted when `local_cert` is not set.
    pub allow_legacy_psk: bool,
    /// Prefer legacy PSK handshake when dialing a legacy peer in mixed migration mode.
    pub prefer_legacy_psk: bool,
    /// Revocation source consulted for both local and peer certificates.
    pub revocation: Option<RevocationSource>,
    /// Enrollment request handler (configured on server listeners to accept enrollments).
    pub enroll_handler: Option<EnrollHandler>,
    /// Trusted root public keys acceptable for an enrollment server response.
    pub enroll_trust_roots: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
}

impl Default for HandshakeAuth {
    fn default() -> Self {
        Self {
            local_identity: None,
            expected_peer_pubkey: None,
            local_cert: None,
            trust_roots: Vec::new(),
            expected_peer_scope: None,
            require_cert: false,
            allow_legacy_psk: true,
            prefer_legacy_psk: false,
            revocation: None,
            enroll_handler: None,
            enroll_trust_roots: Vec::new(),
        }
    }
}

/// Result of a completed mutual X25519 handshake (PSK or per-node certificate).
pub struct HandshakeOutcome {
    pub sealer: DirectionalSealer,
    pub opener: DirectionalOpener,
    pub peer_identity_pub: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
    pub peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
    /// Per-link random bootstrap envelope key derived from this link's X25519 handshake.
    pub link_bootstrap_key: [u8; 32],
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
        let link_bootstrap_key = *hkdf_sha256(&tr, &auth_key, b"ut-v2-psk-link-bootstrap")
            .map_err(|_| TransportError::InvalidSecret)?;
        Ok(HandshakeOutcome {
            sealer,
            opener,
            peer_identity_pub,
            peer_cert: None,
            link_bootstrap_key,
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
        let link_bootstrap_key = *hkdf_sha256(&tr, &auth_key, b"ut-v2-psk-link-bootstrap")
            .map_err(|_| TransportError::InvalidSecret)?;
        Ok(HandshakeOutcome {
            sealer,
            opener,
            peer_identity_pub,
            peer_cert: None,
            link_bootstrap_key,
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

    let auth =
        hkdf_sha256(&salt, &ikm, b"ut-v2-hs-auth").map_err(|_| TransportError::InvalidSecret)?;
    let i2r =
        hkdf_sha256(&salt, &ikm, b"ut-v2-hop-i2r").map_err(|_| TransportError::InvalidSecret)?;
    let r2i =
        hkdf_sha256(&salt, &ikm, b"ut-v2-hop-r2i").map_err(|_| TransportError::InvalidSecret)?;
    ikm.fill(0);
    Ok((*auth, *i2r, *r2i))
}

/// Stream adapter serving already-peeked bytes before delegating to the underlying stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: &[u8]) -> Self {
        Self {
            prefix: prefix.to_vec(),
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Automatic active handshake: uses V3 MutualCert when `local_cert` is configured, otherwise
/// falls back to legacy PSK only when `allow_legacy_psk` permits it.
pub async fn active_handshake_auto<S>(
    stream: &mut S,
    secret: &str,
    auth: &HandshakeAuth,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if auth.local_cert.is_some() && !auth.prefer_legacy_psk {
        return crate::cert_hs::active_cert_handshake(stream, auth).await;
    }
    if auth.require_cert || !auth.allow_legacy_psk {
        return Err(TransportError::PeerIdentityRejected);
    }
    active_handshake(stream, secret, auth).await
}

/// Automatic passive handshake: sniffs the 4-byte protocol discriminator and routes to
/// certificate handshake, encrypted enrollment, or legacy PSK. Rejects legacy PSK outright
/// when `require_cert` or `!allow_legacy_psk` is set.
pub async fn passive_handshake_auto<S>(
    stream: &mut S,
    secret: &str,
    auth: &HandshakeAuth,
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    passive_handshake_auto_prefix(stream, secret, auth, &[]).await
}

/// Like `passive_handshake_auto`, but consumes already-peeked bytes from `prefix` first.
pub async fn passive_handshake_auto_prefix<S>(
    stream: &mut S,
    secret: &str,
    auth: &HandshakeAuth,
    prefix: &[u8],
) -> Result<HandshakeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wrapped = PrefixedStream::new(stream, prefix);
    let mut first4 = [0u8; 4];
    timeout(PREAUTH_TIMEOUT, wrapped.read_exact(&mut first4))
        .await
        .map_err(|_| TransportError::Timeout)??;

    if first4 == crate::cert_hs::CERT_HS_MAGIC {
        return crate::cert_hs::passive_cert_handshake_after_magic(&mut wrapped, auth).await;
    }
    if first4 == crate::cert_hs::ENROLL_MAGIC {
        crate::cert_hs::passive_enroll_after_magic(&mut wrapped, auth).await?;
        return Err(TransportError::EnrollCompleted);
    }
    if auth.require_cert || !auth.allow_legacy_psk {
        return Err(TransportError::PeerIdentityRejected);
    }
    let mut m1 = [0u8; HANDSHAKE_M1_LEN];
    m1[..4].copy_from_slice(&first4);
    timeout(PREAUTH_TIMEOUT, wrapped.read_exact(&mut m1[4..]))
        .await
        .map_err(|_| TransportError::Timeout)??;
    passive_handshake_with_m1(&mut wrapped, secret, auth, Some(m1)).await
}
