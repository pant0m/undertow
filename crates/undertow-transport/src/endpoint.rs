use std::sync::Arc;

use rustls::{ClientConfig, ServerConfig};
use tokio::io::ReadHalf;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::channel::{spawn_frame_channel_with_mode, FrameReader, FrameSender};
use crate::listener::configure_tcp_stream;
use crate::preauth::{active_preauth, passive_preauth};
use crate::proxy::{dial_via_http_connect, dial_via_socks5};
use crate::tls::{
    build_self_signed_client_config, build_self_signed_server_config, wrap_tls_client,
    wrap_tls_server,
};
use crate::ws::{ws_client_negotiate, ws_server_negotiate};
use crate::{BoxStream, TransportError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireMode {
    #[default]
    Raw,
    Ws,
    Http,
}

impl WireMode {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("ws") {
            Self::Ws
        } else if s.eq_ignore_ascii_case("http") {
            Self::Http
        } else {
            Self::Raw
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Ws => "ws",
            Self::Http => "http",
        }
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
    /// Builds an `UpstreamProxy` from standard CLI flags (`--socks5-proxy*` / `--http-proxy`).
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

#[derive(Debug, Clone)]
pub struct EndpointConfig {
    pub wire_mode: WireMode,
    pub tls_enable: bool,
    pub domain: String,
    pub secret: String,
    pub proxy: UpstreamProxy,
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            wire_mode: WireMode::Raw,
            tls_enable: false,
            domain: "localhost".into(),
            secret: String::new(),
            proxy: UpstreamProxy::Direct,
        }
    }
}

impl EndpointConfig {
    /// When TLS is active, transport confidentiality/authenticity is handled by TLS,
    /// so inner frame AES-GCM key is cleared while PreAuth still uses `self.secret`.
    pub fn effective_frame_secret(&self) -> &str {
        if self.tls_enable {
            ""
        } else {
            &self.secret
        }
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

        let local_uuid: String = local_uuid.into();
        let mut stream = self.wrap_client_tcp(tcp, client_tls).await?;
        active_preauth(&mut stream, &self.secret).await?;
        Ok(self.spawn_channel(stream, &local_uuid))
    }

    pub async fn wrap_client_tcp(
        &self,
        tcp: TcpStream,
        client_tls: Option<Arc<ClientConfig>>,
    ) -> Result<BoxStream, TransportError> {
        configure_tcp_stream(&tcp);
        let mut stream: BoxStream = if self.tls_enable {
            let cfg = match client_tls {
                Some(c) => c,
                None => build_self_signed_client_config()?,
            };
            wrap_tls_client(tcp, cfg, &self.domain).await?
        } else {
            Box::new(tcp)
        };

        if self.wire_mode == WireMode::Ws {
            ws_client_negotiate(&mut stream, &self.domain, None).await?;
        }
        Ok(stream)
    }

    pub async fn wrap_server_tcp(
        &self,
        tcp: TcpStream,
        server_tls: Option<Arc<ServerConfig>>,
    ) -> Result<BoxStream, TransportError> {
        configure_tcp_stream(&tcp);
        let mut stream: BoxStream = if self.tls_enable {
            let cfg = match server_tls {
                Some(c) => c,
                None => build_self_signed_server_config(&self.domain)?,
            };
            wrap_tls_server(tcp, cfg).await?
        } else {
            Box::new(tcp)
        };

        if self.wire_mode == WireMode::Ws {
            ws_server_negotiate(&mut stream).await?;
        }
        Ok(stream)
    }

    pub fn spawn_channel(
        &self,
        stream: BoxStream,
        local_uuid: &str,
    ) -> (
        FrameReader<ReadHalf<BoxStream>>,
        FrameSender,
        JoinHandle<Result<(), TransportError>>,
    ) {
        spawn_frame_channel_with_mode(
            stream,
            local_uuid.to_string(),
            self.effective_frame_secret(),
            128,
            self.wire_mode == WireMode::Http,
        )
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
        let local_uuid: String = local_uuid.into();
        let mut stream = self.wrap_server_tcp(tcp, server_tls).await?;
        passive_preauth(&mut stream, &self.secret).await?;
        Ok(self.spawn_channel(stream, &local_uuid))
    }
}
