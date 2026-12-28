pub mod cert_hs;
pub mod channel;
#[cfg(feature = "ws")]
pub mod cover;
#[cfg(feature = "dns")]
pub mod dns;
pub mod endpoint;
pub mod envelope;
#[cfg(feature = "grpc")]
pub mod grpc;
pub mod http;
pub mod http_hook;
#[cfg(feature = "icmp")]
pub mod icmp;
pub mod lifecycle;
pub mod listener;
pub mod padding;
pub mod preauth;
pub mod profile;
pub mod proxy;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "quic")]
pub mod quic_mux;
pub mod ratelimit;
pub mod ticket;
pub mod tls;
pub(crate) mod wire_io;
#[cfg(feature = "ws")]
pub mod ws;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use undertow_protocol::ProtocolError;

pub use preauth::{
    active_handshake, active_handshake_auto, active_preauth, passive_handshake_auto,
    passive_handshake_auto_prefix, passive_handshake_with_m1, passive_preauth, EnrollHandler,
    HandshakeAuth, HandshakeOutcome, RevocationSource, RevocationView,
};
pub use undertow_crypto::{
    chacha_open_random_nonce, chacha_seal_random_nonce, constant_time_eq, derive_psk, fill_random,
    hkdf_sha256, hmac_sha256, parse_ed25519_pubkey_hex, pbkdf2_hmac_sha256, read_private_secret,
    validate_private_file, verify_ed25519_signature, verify_hmac_sha256, verify_pbkdf2_hmac_sha256,
    write_private_file, DirectionalOpener, DirectionalSealer, E2eSessionCipher, EphemeralX25519,
    IdentityKeyPair, Sha256Hasher, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol framing error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("operation timed out")]
    Timeout,
    #[error("handshake authentication failed")]
    InvalidSecret,
    #[error("peer Ed25519 identity rejected or mismatched")]
    PeerIdentityRejected,
    #[error("per-IP handshake rate limit exceeded")]
    RateLimited,
    #[error("frame writer channel closed")]
    ChannelClosed,
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("proxy handshake error: {0}")]
    Proxy(String),
    #[error("WebSocket upgrade negotiation failed: {0}")]
    WebSocketUpgrade(String),
    #[error("gRPC transport error: {0}")]
    Grpc(String),
    #[error("ICMP transport error: {0}")]
    Icmp(String),
    #[error("DNS transport error: {0}")]
    Dns(String),
    #[error("HTTP framing error: {0}")]
    HttpFraming(String),
    #[error("transport feature `{0}` is disabled in this build")]
    UnsupportedFeature(&'static str),
    #[error("enrollment failed: {0}")]
    EnrollmentFailed(String),
    #[error("enrollment exchange completed; reconnect with issued certificate")]
    EnrollCompleted,
    #[error("cover/wire profile authentication failed")]
    CoverAuthFailed,
    #[error("unauthenticated cover traffic handled by decoy")]
    DecoyHandled,
    #[error("authenticated bootstrap HTTP download served")]
    HttpHookServed,
}
