use std::path::PathBuf;
use std::sync::Arc;

use rustls::{ClientConfig, ServerConfig};
use tokio::io::ReadHalf;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use undertow_protocol::E2eKeyring;

use crate::channel::{
    spawn_frame_channel_with_security, ChannelSecurity, FrameObserver, FrameReader, FrameSender,
};
use crate::listener::{
    bind_reuse_tcp_listener, configure_tcp_stream, AcceptedConn, TransportListener,
};
use crate::preauth::{
    active_handshake, passive_handshake_with_m1, HandshakeAuth, HandshakeOutcome, HANDSHAKE_M1_LEN,
};
use crate::proxy::{dial_via_http_connect, dial_via_socks5};
#[cfg(feature = "quic")]
use crate::quic::{quic_connect_bi, QuicBiStream, QuicListener};
#[cfg(feature = "quic")]
use crate::quic_mux::spawn_quic_multistream_channel;
use crate::ratelimit::{IpRateLimiter, NonceReplayCache};
use crate::tls::{
    build_client_tls_config, build_server_tls_config, wrap_tls_client, wrap_tls_server,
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
}

impl WireMode {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("ws") || s.eq_ignore_ascii_case("wss") {
            Self::Ws
        } else if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") {
            Self::Http
        } else if s.eq_ignore_ascii_case("quic") {
            Self::Quic
        } else {
            Self::Raw
        }
    }

    /// Returns `true` when the wire mode name explicitly requests TLS (`wss` / `https`), ensuring
    /// `--down wss` or `-up wss -down raw` never silently downgrades to plaintext TCP.
    pub fn implies_tls(s: &str) -> bool {
        s.eq_ignore_ascii_case("wss") || s.eq_ignore_ascii_case("https")
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Ws => "ws",
            Self::Http => "http",
            Self::Quic => "quic",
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

#[derive(Clone)]
pub struct EndpointConfig {
    pub wire_mode: WireMode,
    pub tls_enable: bool,
    pub domain: String,
    pub secret: String,
    pub proxy: UpstreamProxy,
    pub ws_path: Option<String>,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub tls_pin_sha256: Option<String>,
    pub handshake_auth: HandshakeAuth,
    pub e2e_keyring: Option<E2eKeyring>,
    pub rate_limiter: IpRateLimiter,
    pub ws_replay_cache: NonceReplayCache,
    pub frame_observer: Option<FrameObserver>,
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
            tls_cert_path: None,
            tls_key_path: None,
            tls_pin_sha256: None,
            handshake_auth: HandshakeAuth::default(),
            e2e_keyring: None,
            rate_limiter: IpRateLimiter::default(),
            ws_replay_cache: NonceReplayCache::new(),
            frame_observer: None,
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

        if self.wire_mode == WireMode::Quic {
            #[cfg(feature = "quic")]
            {
                let mut bi =
                    quic_connect_bi(target_addr, &self.domain, self.tls_pin_sha256.as_deref())
                        .await?;
                let outcome = active_handshake(&mut bi, &self.secret, &self.handshake_auth).await?;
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
        let outcome = active_handshake(&mut stream, &self.secret, &self.handshake_auth).await?;
        Ok(self.spawn_channel_with_outcome(stream, &local_uuid, outcome))
    }

    pub async fn wrap_client_tcp(
        &self,
        tcp: TcpStream,
        client_tls: Option<Arc<ClientConfig>>,
    ) -> Result<BoxStream, TransportError> {
        configure_tcp_stream(&tcp);
        let stream: BoxStream = if self.tls_enable {
            let cfg = match client_tls {
                Some(c) => c,
                None => build_client_tls_config(self.tls_pin_sha256.as_deref(), &[b"http/1.1"])?,
            };
            wrap_tls_client(tcp, cfg, &self.domain).await?
        } else {
            Box::new(tcp)
        };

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
        Ok(stream)
    }

    pub async fn wrap_server_tcp(
        &self,
        tcp: TcpStream,
        server_tls: Option<Arc<ServerConfig>>,
    ) -> Result<BoxStream, TransportError> {
        configure_tcp_stream(&tcp);
        let stream: BoxStream = if self.tls_enable {
            let cfg = match server_tls {
                Some(c) => c,
                None => build_server_tls_config(
                    &self.domain,
                    self.tls_cert_path.as_deref(),
                    self.tls_key_path.as_deref(),
                    &[b"http/1.1"],
                )?,
            };
            wrap_tls_server(tcp, cfg).await?
        } else {
            Box::new(tcp)
        };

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
        let encrypt_hop = !self.outer_has_tls();
        let security = ChannelSecurity {
            bootstrap_secret: self.secret.clone(),
            keyring: self.e2e_keyring.clone(),
            hop_sealer: if encrypt_hop {
                Some(outcome.sealer)
            } else {
                None
            },
            hop_opener: if encrypt_hop {
                Some(outcome.opener)
            } else {
                None
            },
            peer_identity_pub: outcome.peer_identity_pub,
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
            passive_handshake_with_m1(&mut stream, &self.secret, &self.handshake_auth, Some(m1))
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
                let outcome = passive_handshake_with_m1(
                    &mut stream,
                    &self.secret,
                    &self.handshake_auth,
                    None,
                )
                .await?;
                Ok(self.spawn_channel_with_outcome(stream, &local_uuid, outcome))
            }
            #[cfg(feature = "quic")]
            AcceptedConn::Quic(mut bi, _) => {
                let outcome =
                    passive_handshake_with_m1(&mut bi, &self.secret, &self.handshake_auth, None)
                        .await?;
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
}
