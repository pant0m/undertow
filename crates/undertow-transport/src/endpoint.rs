use std::path::PathBuf;
use std::sync::Arc;

use crate::IdentityKeyPair;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::ReadHalf;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use undertow_protocol::E2eKeyring;

use crate::channel::{
    spawn_frame_channel_with_security, ChannelSecurity, FrameObserver, FrameReader, FrameSender,
};
use crate::envelope::{EnvelopeKeyLookup, EnvelopeKeyResolver};
#[cfg(feature = "grpc")]
use crate::grpc::{grpc_client_upgrade, grpc_server_upgrade};
use crate::listener::{
    bind_reuse_tcp_listener, configure_tcp_stream, AcceptedConn, TransportListener,
};
use crate::preauth::{
    active_handshake_auto, passive_handshake_auto, passive_handshake_auto_prefix, HandshakeAuth,
    HandshakeOutcome, HANDSHAKE_M1_LEN,
};
use crate::proxy::{dial_via_http_connect, dial_via_socks5};
#[cfg(feature = "quic")]
use crate::quic::{quic_connect_bi, QuicBiStream, QuicListener};
#[cfg(feature = "quic")]
use crate::quic_mux::spawn_quic_multistream_channel;
use crate::ratelimit::{IpRateLimiter, NonceReplayCache};
use crate::tls::{
    build_client_tls_config, build_client_tls_config_webpki, build_server_tls_config,
    wrap_tls_client, wrap_tls_client_strict, wrap_tls_server,
};
#[cfg(feature = "ws")]
use crate::ws::{ws_client_upgrade, ws_server_upgrade};
use crate::{BoxStream, TransportError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireMode {
    #[default]
    Raw,
    Ws,
    Http,
    Quic,
    Grpc,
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
enum HsChoice {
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
        }
    }
}

impl EndpointConfig {
    /// Returns `true` when the outer transport already provides TLS 1.3 record confidentiality
    /// (`--tls-enable` on TCP/WS/HTTP, or native UDP `quic`), avoiding double link-layer AEAD.
    pub fn outer_has_tls(&self) -> bool {
        self.tls_enable || self.wire_mode == WireMode::Quic
    }

    pub async fn bind_listener(
        &self,
        spec: &str,
        reuse_port: bool,
    ) -> Result<TransportListener, TransportError> {
        if self.wire_mode == WireMode::Quic {
            #[cfg(feature = "quic")]
            {
                let ql = QuicListener::bind(
                    spec,
                    &self.domain,
                    self.tls_cert_path.as_deref(),
                    self.tls_key_path.as_deref(),
                )?;
                return Ok(TransportListener::Quic(ql));
            }
            #[cfg(not(feature = "quic"))]
            {
                let _ = (spec, reuse_port);
                return Err(TransportError::UnsupportedFeature("quic"));
            }
        }
        let tl = bind_reuse_tcp_listener(spec, reuse_port).await?;
        Ok(TransportListener::Tcp(Arc::new(tl)))
    }

    pub async fn connect(
        &self,
        target_addr: &str,
        local_uuid: impl Into<String>,
        client_tls: Option<Arc<ClientConfig>>,
    ) -> Result<
        (
            FrameReader<ReadHalf<BoxStream>>,
            FrameSender,
            JoinHandle<Result<(), TransportError>>,
        ),
        TransportError,
    > {
        let local_uuid: String = local_uuid.into();
        let has_cert = self.handshake_auth.local_cert.is_some();
        let first_legacy = !has_cert || self.handshake_auth.prefer_legacy_psk;
        let first_choice = if !has_cert || first_legacy {
            HsChoice::Legacy
        } else {
            HsChoice::Auto
        };
        match self
            .connect_inner(target_addr, &local_uuid, client_tls, first_choice)
            .await
        {
            Ok(v) => Ok(v),
            Err(e)
                if has_cert
                    && self.handshake_auth.allow_legacy_psk
                    && !self.handshake_auth.require_cert
                    && matches!(
                        e,
                        TransportError::PeerIdentityRejected
                            | TransportError::Timeout
                            | TransportError::Io(_)
                    ) =>
            {
                // Explicit migration-mode fallback: retry the other handshake mode on a fresh stream.
                let retry_choice = if first_legacy {
                    HsChoice::Cert
                } else {
                    HsChoice::Legacy
                };
                self.connect_inner(target_addr, &local_uuid, None, retry_choice)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn connect_inner(
        &self,
        target_addr: &str,
        local_uuid: impl Into<String>,
        client_tls: Option<Arc<ClientConfig>>,
        hs_choice: HsChoice,
    ) -> Result<
        (
            FrameReader<ReadHalf<BoxStream>>,
            FrameSender,
            JoinHandle<Result<(), TransportError>>,
        ),
        TransportError,
    > {
        let local_uuid: String = local_uuid.into();

        if self.wire_mode == WireMode::Quic {
            #[cfg(feature = "quic")]
            {
                let mut bi =
                    quic_connect_bi(target_addr, &self.domain, self.tls_pin_sha256.as_deref())
                        .await?;
                let outcome = match hs_choice {
                    HsChoice::Legacy => {
                        crate::preauth::active_handshake(
                            &mut bi,
                            &self.secret,
                            &self.handshake_auth,
                        )
                        .await?
                    }
                    HsChoice::Cert => {
                        crate::cert_hs::active_cert_handshake(&mut bi, &self.handshake_auth).await?
                    }
                    HsChoice::Auto => {
                        active_handshake_auto(&mut bi, &self.secret, &self.handshake_auth).await?
                    }
                };
                return Ok(self.spawn_quic_channel_with_outcome(bi, &local_uuid, outcome));
            }
            #[cfg(not(feature = "quic"))]
            {
                let _ = (target_addr, local_uuid, client_tls);
                return Err(TransportError::UnsupportedFeature("quic"));
            }
        }

        let tcp = match &self.proxy {
            UpstreamProxy::Direct => tokio::time::timeout(
                std::time::Duration::from_secs(10),
                TcpStream::connect(target_addr),
            )
            .await
            .map_err(|_| TransportError::Timeout)??,
            UpstreamProxy::Socks5 {
                proxy_addr,
                username,
                password,
            } => {
                let creds = if username.is_empty() && password.is_empty() {
                    None
                } else {
                    Some((username.as_str(), password.as_str()))
                };
                dial_via_socks5(proxy_addr, target_addr, creds).await?
            }
            UpstreamProxy::HttpConnect { proxy_addr } => {
                dial_via_http_connect(proxy_addr, target_addr).await?
            }
        };

        let mut stream = self.wrap_client_tcp(tcp, client_tls).await?;
        let outcome = match hs_choice {
            HsChoice::Legacy => {
                crate::preauth::active_handshake(&mut stream, &self.secret, &self.handshake_auth)
                    .await?
            }
            HsChoice::Cert => {
                crate::cert_hs::active_cert_handshake(&mut stream, &self.handshake_auth).await?
            }
            HsChoice::Auto => {
                active_handshake_auto(&mut stream, &self.secret, &self.handshake_auth).await?
            }
        };
        Ok(self.spawn_channel_with_outcome(stream, &local_uuid, outcome))
    }

    pub async fn wrap_client_tcp(
        &self,
        tcp: TcpStream,
        client_tls: Option<Arc<ClientConfig>>,
    ) -> Result<BoxStream, TransportError> {
        configure_tcp_stream(&tcp);
        let use_webpki =
            self.tls_webpki || self.wire_profile.as_ref().is_some_and(|p| p.tls_webpki);
        let tls_target_domain = match &self.wire_profile {
            Some(p) if self.domain.trim().is_empty() || self.domain == "localhost" => {
                p.host.as_str()
            }
            _ => self.domain.as_str(),
        };
        let alpn: &[&[u8]] = if self.wire_mode == WireMode::Grpc {
            &[b"h2"]
        } else {
            &[b"http/1.1"]
        };
        let stream: BoxStream = if self.tls_enable {
            let cfg = match client_tls {
                Some(c) => c,
                None if use_webpki => build_client_tls_config_webpki(alpn)?,
                None => build_client_tls_config(self.tls_pin_sha256.as_deref(), alpn)?,
            };
            if use_webpki {
                wrap_tls_client_strict(tcp, cfg, tls_target_domain).await?
            } else {
                wrap_tls_client(tcp, cfg, &self.domain).await?
            }
        } else {
            Box::new(tcp)
        };

        if let Some(profile) = &self.wire_profile {
            #[cfg(feature = "ws")]
            {
                if self.wire_mode != WireMode::Ws {
                    return Err(TransportError::UnsupportedFeature(
                        "wire profile requires ws transport mode",
                    ));
                }
                let identity = self
                    .handshake_auth
                    .local_identity
                    .as_ref()
                    .ok_or(TransportError::CoverAuthFailed)?;
                return crate::cover::client_cover_upgrade(
                    stream,
                    identity,
                    profile,
                    Some(&profile.host),
                )
                .await;
            }
            #[cfg(not(feature = "ws"))]
            {
                let _ = (stream, profile);
                return Err(TransportError::UnsupportedFeature("ws"));
            }
        }

        if self.wire_mode == WireMode::Ws {
            #[cfg(feature = "ws")]
            {
                return ws_client_upgrade(
                    stream,
                    &self.domain,
                    self.ws_path.as_deref(),
                    &self.secret,
                )
                .await;
            }
            #[cfg(not(feature = "ws"))]
            {
                let _ = stream;
                return Err(TransportError::UnsupportedFeature("ws"));
            }
        }
        if self.wire_mode == WireMode::Grpc {
            #[cfg(feature = "grpc")]
            {
                return grpc_client_upgrade(
                    stream,
                    tls_target_domain,
                    self.ws_path.as_deref(),
                    &self.secret,
                    self.tls_enable,
                )
                .await;
            }
            #[cfg(not(feature = "grpc"))]
            {
                let _ = stream;
                return Err(TransportError::UnsupportedFeature("grpc"));
            }
        }
        Ok(stream)
    }

    pub async fn wrap_server_tcp(
        &self,
        tcp: TcpStream,
        server_tls: Option<Arc<ServerConfig>>,
    ) -> Result<BoxStream, TransportError> {
        configure_tcp_stream(&tcp);
        let alpn: &[&[u8]] = if self.wire_mode == WireMode::Grpc {
            &[b"h2"]
        } else {
            &[b"http/1.1"]
        };
        let stream: BoxStream = if self.tls_enable {
            let cfg = match server_tls {
                Some(c) => c,
                None => build_server_tls_config(
                    &self.domain,
                    self.tls_cert_path.as_deref(),
                    self.tls_key_path.as_deref(),
                    alpn,
                )?,
            };
            wrap_tls_server(tcp, cfg).await?
        } else {
            Box::new(tcp)
        };

        if let Some(profile) = &self.wire_profile {
            #[cfg(feature = "ws")]
            {
                if self.wire_mode != WireMode::Ws {
                    return Err(TransportError::UnsupportedFeature(
                        "wire profile requires ws transport mode",
                    ));
                }
                return crate::cover::server_cover_upgrade(
                    stream,
                    profile,
                    &self.ws_replay_cache,
                    self.ticket_verifier.as_ref(),
                )
                .await;
            }
            #[cfg(not(feature = "ws"))]
            {
                let _ = (stream, profile);
                return Err(TransportError::UnsupportedFeature("ws"));
            }
        }

        if self.wire_mode == WireMode::Ws {
            #[cfg(feature = "ws")]
            {
                return ws_server_upgrade(
                    stream,
                    self.ws_path.as_deref(),
                    &self.secret,
                    &self.ws_replay_cache,
                )
                .await;
            }
            #[cfg(not(feature = "ws"))]
            {
                let _ = stream;
                return Err(TransportError::UnsupportedFeature("ws"));
            }
        }
        if self.wire_mode == WireMode::Grpc {
            #[cfg(feature = "grpc")]
            {
                return grpc_server_upgrade(
                    stream,
                    self.ws_path.as_deref(),
                    &self.secret,
                    &self.ws_replay_cache,
                )
                .await;
            }
            #[cfg(not(feature = "grpc"))]
            {
                let _ = stream;
                return Err(TransportError::UnsupportedFeature("grpc"));
            }
        }
        Ok(stream)
    }

    #[cfg(feature = "quic")]
    pub fn spawn_quic_channel_with_outcome(
        &self,
        bi: QuicBiStream,
        local_uuid: &str,
        outcome: HandshakeOutcome,
    ) -> (
        FrameReader<ReadHalf<BoxStream>>,
        FrameSender,
        JoinHandle<Result<(), TransportError>>,
    ) {
        let security = ChannelSecurity {
            bootstrap_secret: self.secret.clone(),
            keyring: self.e2e_keyring.clone(),
            hop_sealer: None,
            hop_opener: None,
            peer_identity_pub: outcome.peer_identity_pub,
            peer_cert: outcome.peer_cert.clone(),
            envelope_keys: self.envelope_resolver_for(&outcome),
            http_mode: false,
            observer: self.frame_observer.clone(),
        };
        spawn_quic_multistream_channel(bi, local_uuid.to_string(), 128, security)
    }

    pub fn spawn_channel_with_outcome(
        &self,
        stream: BoxStream,
        local_uuid: &str,
        outcome: HandshakeOutcome,
    ) -> (
        FrameReader<ReadHalf<BoxStream>>,
        FrameSender,
        JoinHandle<Result<(), TransportError>>,
    ) {
        // Always seal hop frames on non-QUIC links (even when outer TLS is enabled) so:
        // 1) Asymmetric TLS across CDNs and reverse proxies (e.g. client `ws` -> Aliyun DCDN ->
        //    origin `wss`, or client `wss` -> Nginx/Cloudflare -> origin `ws`) always uses
        //    identical hop framing on both sides; and
        // 2) TLS-terminating CDNs/proxies cannot inspect frame headers, node UUIDs, or routes.
        let envelope_keys = self.envelope_resolver_for(&outcome);
        let security = ChannelSecurity {
            bootstrap_secret: self.secret.clone(),
            keyring: self.e2e_keyring.clone(),
            hop_sealer: Some(outcome.sealer),
            hop_opener: Some(outcome.opener),
            peer_identity_pub: outcome.peer_identity_pub,
            peer_cert: outcome.peer_cert.clone(),
            envelope_keys,
            http_mode: self.wire_mode == WireMode::Http,
            observer: self.frame_observer.clone(),
        };
        spawn_frame_channel_with_security(stream, local_uuid.to_string(), 128, security)
    }

    pub async fn accept_after_reuse_peek(
        &self,
        mut stream: BoxStream,
        m1: [u8; HANDSHAKE_M1_LEN],
        local_uuid: &str,
    ) -> Result<
        (
            FrameReader<ReadHalf<BoxStream>>,
            FrameSender,
            JoinHandle<Result<(), TransportError>>,
        ),
        TransportError,
    > {
        let outcome =
            passive_handshake_auto_prefix(&mut stream, &self.secret, &self.handshake_auth, &m1)
                .await?;
        Ok(self.spawn_channel_with_outcome(stream, local_uuid, outcome))
    }

    pub async fn accept_conn(
        &self,
        conn: AcceptedConn,
        local_uuid: impl Into<String>,
        server_tls: Option<Arc<ServerConfig>>,
    ) -> Result<
        (
            FrameReader<ReadHalf<BoxStream>>,
            FrameSender,
            JoinHandle<Result<(), TransportError>>,
        ),
        TransportError,
    > {
        let peer_ip = conn.peer_addr().ip();
        if !self.rate_limiter.allow(peer_ip) {
            return Err(TransportError::RateLimited);
        }

        let local_uuid: String = local_uuid.into();
        match conn {
            AcceptedConn::Tcp(tcp, _) => {
                let mut stream = self.wrap_server_tcp(tcp, server_tls).await?;
                let outcome =
                    passive_handshake_auto(&mut stream, &self.secret, &self.handshake_auth).await?;
                Ok(self.spawn_channel_with_outcome(stream, &local_uuid, outcome))
            }
            #[cfg(feature = "quic")]
            AcceptedConn::Quic(mut bi, _) => {
                let outcome =
                    passive_handshake_auto(&mut bi, &self.secret, &self.handshake_auth).await?;
                Ok(self.spawn_quic_channel_with_outcome(bi, &local_uuid, outcome))
            }
        }
    }

    pub async fn accept(
        &self,
        tcp: TcpStream,
        local_uuid: impl Into<String>,
        server_tls: Option<Arc<ServerConfig>>,
    ) -> Result<
        (
            FrameReader<ReadHalf<BoxStream>>,
            FrameSender,
            JoinHandle<Result<(), TransportError>>,
        ),
        TransportError,
    > {
        let peer = tcp
            .peer_addr()
            .unwrap_or_else(|_| "127.0.0.1:0".parse().unwrap());
        self.accept_conn(AcceptedConn::Tcp(tcp, peer), local_uuid, server_tls)
            .await
    }

    pub fn envelope_resolver_for(&self, outcome: &HandshakeOutcome) -> Option<EnvelopeKeyResolver> {
        let link_key = outcome.link_bootstrap_key;
        let fallback_key = undertow_crypto::derive_bootstrap_key(&self.secret).map(|z| *z);
        let link_is_cert = outcome.peer_cert.is_some();
        match &self.envelope_mode {
            EndpointEnvelopeMode::LegacyPsk => None,
            EndpointEnvelopeMode::Node { keys } => {
                let k = keys.clone();
                Some(EnvelopeKeyResolver::new(
                    std::sync::Arc::new(move |uuid: &str| k.read().unwrap().get(uuid).copied()),
                    link_key,
                    link_is_cert,
                    fallback_key,
                ))
            }
            EndpointEnvelopeMode::Controller { lookup } => Some(EnvelopeKeyResolver::new(
                lookup.clone(),
                link_key,
                link_is_cert,
                fallback_key,
            )),
        }
    }

    /// Performs an encrypted online enrollment against `target_addr` and returns the
    /// issued `NodeIdentityBundle` without leaving an authenticated tunnel open.
    pub async fn connect_enroll(
        &self,
        target_addr: &str,
        identity: &IdentityKeyPair,
        token: &undertow_protocol::fleet::EnrollTokenV1,
    ) -> Result<undertow_protocol::fleet::NodeIdentityBundle, TransportError> {
        use crate::cert_hs::active_enroll;
        let trust_roots: Vec<[u8; 32]> = if !self.handshake_auth.enroll_trust_roots.is_empty() {
            self.handshake_auth.enroll_trust_roots.clone()
        } else {
            self.handshake_auth.trust_roots.clone()
        };
        if trust_roots.is_empty() {
            return Err(TransportError::EnrollmentFailed(
                "enrollment requires a pinned server root public key".into(),
            ));
        }
        if self.wire_mode == WireMode::Quic {
            #[cfg(feature = "quic")]
            {
                let mut bi =
                    quic_connect_bi(target_addr, &self.domain, self.tls_pin_sha256.as_deref())
                        .await?;
                return active_enroll(
                    &mut bi,
                    identity,
                    &token.to_bytes(),
                    &trust_roots,
                    self.handshake_auth.expected_peer_pubkey.as_ref(),
                )
                .await;
            }
            #[cfg(not(feature = "quic"))]
            {
                let _ = target_addr;
                return Err(TransportError::UnsupportedFeature("quic"));
            }
        }

        let tcp = match &self.proxy {
            UpstreamProxy::Direct => tokio::time::timeout(
                std::time::Duration::from_secs(10),
                TcpStream::connect(target_addr),
            )
            .await
            .map_err(|_| TransportError::Timeout)??,
            UpstreamProxy::Socks5 {
                proxy_addr,
                username,
                password,
            } => {
                let creds = if username.is_empty() && password.is_empty() {
                    None
                } else {
                    Some((username.as_str(), password.as_str()))
                };
                dial_via_socks5(proxy_addr, target_addr, creds).await?
            }
            UpstreamProxy::HttpConnect { proxy_addr } => {
                dial_via_http_connect(proxy_addr, target_addr).await?
            }
        };
        let mut stream = self.wrap_client_tcp(tcp, None).await?;
        active_enroll(
            &mut stream,
            identity,
            &token.to_bytes(),
            &trust_roots,
            self.handshake_auth.expected_peer_pubkey.as_ref(),
        )
        .await
    }
}
