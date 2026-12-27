use std::path::PathBuf;

use undertow_protocol::E2eKeyring;

use crate::channel::FrameObserver;
use crate::envelope::EnvelopeKeyLookup;
use crate::http_hook::HttpGetHook;
use crate::preauth::HandshakeAuth;
use crate::ratelimit::{IpRateLimiter, NonceReplayCache};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireMode {
    #[default]
    Raw,
    Ws,
    Http,
    Quic,
    Grpc,
    Icmp,
}

impl WireMode {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("ws") || s.eq_ignore_ascii_case("wss") {
            Self::Ws
        } else if s.eq_ignore_ascii_case("grpc") || s.eq_ignore_ascii_case("grpcs") {
            Self::Grpc
        } else if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") {
            Self::Http
        } else if s.eq_ignore_ascii_case("quic") {
            Self::Quic
        } else if s.eq_ignore_ascii_case("icmp") {
            Self::Icmp
        } else {
            Self::Raw
        }
    }

    /// Returns `true` when the wire mode name explicitly requests TLS (`wss` / `https` / `grpcs`),
    /// ensuring `--down wss` or `--down grpcs` never silently downgrades to plaintext TCP.
    pub fn implies_tls(s: &str) -> bool {
        s.eq_ignore_ascii_case("wss")
            || s.eq_ignore_ascii_case("https")
            || s.eq_ignore_ascii_case("grpcs")
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Ws => "ws",
            Self::Http => "http",
            Self::Quic => "quic",
            Self::Grpc => "grpc",
            Self::Icmp => "icmp",
        }
    }

    pub fn is_quic(self) -> bool {
        self == Self::Quic
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpstreamProxy {
    #[default]
    Direct,
    Socks5 {
        proxy_addr: String,
        username: String,
        password: String,
    },
    HttpConnect {
        proxy_addr: String,
    },
}

impl UpstreamProxy {
    pub fn from_cli_options(socks: &str, user: &str, pass: &str, http: &str) -> Self {
        if !socks.is_empty() {
            Self::Socks5 {
                proxy_addr: socks.to_string(),
                username: user.to_string(),
                password: pass.to_string(),
            }
        } else if !http.is_empty() {
            Self::HttpConnect {
                proxy_addr: http.to_string(),
            }
        } else {
            Self::Direct
        }
    }
}

/// Envelope key strategy for `0x01` bootstrap frames on channels spawned by this endpoint.
#[derive(Clone, Default)]
pub enum EndpointEnvelopeMode {
    #[default]
    LegacyPsk,
    Node {
        keys: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, [u8; 32]>>>,
    },
    Controller {
        lookup: EnvelopeKeyLookup,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HsChoice {
    Auto,
    Legacy,
    Cert,
}

#[derive(Clone)]
pub struct EndpointConfig {
    pub wire_mode: WireMode,
    pub tls_enable: bool,
    pub domain: String,
    pub secret: String,
    pub proxy: UpstreamProxy,
    pub ws_path: Option<String>,
    pub tls_webpki: bool,
    pub wire_profile: Option<crate::profile::WireProfile>,
    pub ticket_verifier: Option<crate::ticket::TicketVerifier>,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub tls_pin_sha256: Option<String>,
    pub handshake_auth: HandshakeAuth,
    pub e2e_keyring: Option<E2eKeyring>,
    pub rate_limiter: IpRateLimiter,
    pub ws_replay_cache: NonceReplayCache,
    pub frame_observer: Option<FrameObserver>,
    pub envelope_mode: EndpointEnvelopeMode,
    /// When >0, active reconnects use jittered exponential backoff capped at this many seconds.
    pub reconnect_backoff_max_secs: u64,
    /// Maximum failed reconnect attempts before giving up (0 = unlimited).
    pub reconnect_max_retries: u64,
    /// Optional `0600` listener state file path for `restore_listeners` templates.
    pub state_file: Option<PathBuf>,
    pub restore_listeners: crate::lifecycle::RestoreMode,
    /// Optional JSON file containing server-signed `ListenerRestoreGrant` entries.
    pub restore_grants_file: Option<PathBuf>,
    /// Optional static failover gateway list for active node connections (round-robin on retry).
    pub connect_endpoints: Vec<String>,
    /// Optional stealth HTTP GET hook for tokenized bootstrap downloads on WS/HTTP listeners.
    pub http_get_hook: Option<HttpGetHook>,
}

impl std::fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointConfig")
            .field("wire_mode", &self.wire_mode)
            .field("tls_enable", &self.tls_enable)
            .field("domain", &self.domain)
            .field("proxy", &self.proxy)
            .field("ws_path", &self.ws_path)
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_pin_sha256", &self.tls_pin_sha256)
            .finish_non_exhaustive()
    }
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            wire_mode: WireMode::Raw,
            tls_enable: false,
            domain: "localhost".into(),
            secret: String::new(),
            proxy: UpstreamProxy::Direct,
            ws_path: None,
            tls_webpki: false,
            wire_profile: None,
            ticket_verifier: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_pin_sha256: None,
            handshake_auth: HandshakeAuth::default(),
            e2e_keyring: None,
            rate_limiter: IpRateLimiter::default(),
            ws_replay_cache: NonceReplayCache::new(),
            frame_observer: None,
            envelope_mode: EndpointEnvelopeMode::default(),
            reconnect_backoff_max_secs: 0,
            reconnect_max_retries: 0,
            state_file: None,
            restore_listeners: crate::lifecycle::RestoreMode::default(),
            restore_grants_file: None,
            connect_endpoints: Vec::new(),
            http_get_hook: None,
        }
    }
}
