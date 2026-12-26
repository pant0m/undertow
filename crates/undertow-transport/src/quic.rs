use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use crate::listener::resolve_socket_addr;
use crate::tls::{build_client_tls_config, build_server_tls_config};
use crate::{BoxStream, TransportError};

pub const QUIC_ALPN: &[u8] = b"h3";
const QUIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn build_quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
    ));
    tc.keep_alive_interval(Some(Duration::from_secs(15)));
    tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(64));
    tc.max_concurrent_uni_streams(quinn::VarInt::from_u32(256));
    tc.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    tc.receive_window(quinn::VarInt::from_u32(32 * 1024 * 1024));
    tc.send_window(32 * 1024 * 1024);
    tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    tc.datagram_send_buffer_size(4 * 1024 * 1024);
    Arc::new(tc)
}

/// Adapts a native UDP QUIC bidirectional TLS 1.3 stream (`quinn::SendStream` + `RecvStream`)
/// into `BoxStream` while keeping the owning `quinn::Connection` and client `Endpoint` alive.
pub struct QuicBiStream {
    recv: Option<quinn::RecvStream>,
    send: Option<quinn::SendStream>,
    conn: Option<quinn::Connection>,
    client_endpoint: Option<quinn::Endpoint>,
    graceful_fin: bool,
}

impl QuicBiStream {
    /// Extracts the underlying primary QUIC bi-stream, connection, and optional client endpoint
    /// so `quic_mux` can promote the authenticated connection to full multi-stream + Datagram mode.
    pub fn into_parts(
        mut self,
    ) -> (
        quinn::RecvStream,
        quinn::SendStream,
        Option<quinn::Connection>,
        Option<quinn::Endpoint>,
    ) {
        self.graceful_fin = false;
        (
            self.recv.take().expect("QuicBiStream recv present"),
            self.send.take().expect("QuicBiStream send present"),
            self.conn.take(),
            self.client_endpoint.take(),
        )
    }
}

impl Drop for QuicBiStream {
    fn drop(&mut self) {
        if self.graceful_fin {
            let conn_opt = self.conn.take();
            let ep_opt = self.client_endpoint.take();
            if let (Some(conn), Ok(rt)) = (conn_opt, tokio::runtime::Handle::try_current()) {
                rt.spawn(async move {
                    let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                    drop(conn);
                    drop(ep_opt);
                });
            }
        }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.recv.as_mut() {
            Some(r) => Pin::new(r).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.send.as_mut() {
            Some(s) => AsyncWrite::poll_write(Pin::new(s), cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QuicBiStream moved",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.send.as_mut() {
            Some(s) => AsyncWrite::poll_flush(Pin::new(s), cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.graceful_fin = true;
        if let Some(s) = self.send.as_mut() {
            let _ = s.finish();
        }
        let _ = cx;
        Poll::Ready(Ok(()))
    }
}

/// Standalone UDP QUIC TLS 1.3 server listener (`--up quic` / `--down quic`).
#[derive(Clone)]
pub struct QuicListener {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
}

impl QuicListener {
    pub fn bind(
        spec: &str,
        domain: &str,
        cert_pem: Option<&Path>,
        key_pem: Option<&Path>,
    ) -> Result<Self, TransportError> {
        let addr = resolve_socket_addr(spec)?;
        let rustls_srv = build_server_tls_config(domain, cert_pem, key_pem, &[QUIC_ALPN])?;
        let quic_crypto = QuicServerConfig::try_from(rustls_srv)
            .map_err(|e| TransportError::TlsConfig(format!("QUIC server TLS config: {e}")))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.transport_config(build_quic_transport_config());

        let endpoint = quinn::Endpoint::server(server_config, addr)?;
        let local_addr = endpoint.local_addr()?;
        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&self) -> io::Result<(QuicBiStream, SocketAddr)> {
        loop {
            let incoming =
                self.endpoint.accept().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "QUIC listener closed")
                })?;
            let remote = incoming.remote_address();
            let connecting = match incoming.accept() {
                Ok(c) => c,
                Err(_) => continue,
            };
            let conn = match timeout(QUIC_CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(c)) => c,
                _ => continue,
            };
            let (send, recv) = match timeout(QUIC_CONNECT_TIMEOUT, conn.accept_bi()).await {
                Ok(Ok(bi)) => bi,
                _ => continue,
            };
            return Ok((
                QuicBiStream {
                    recv: Some(recv),
                    send: Some(send),
                    conn: Some(conn),
                    client_endpoint: None,
                    graceful_fin: false,
                },
                remote,
            ));
        }
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
    }
}

/// Dials a standalone UDP QUIC TLS 1.3 connection to `target_addr` and opens its primary bi-stream.
pub async fn quic_connect_bi(
    target_addr: &str,
    domain: &str,
    pin_sha256_hex: Option<&str>,
) -> Result<QuicBiStream, TransportError> {
    let remote = resolve_socket_addr(target_addr)?;
    let bind_unspecified: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };

    let rustls_cli = build_client_tls_config(pin_sha256_hex, &[QUIC_ALPN])?;
    let quic_crypto = QuicClientConfig::try_from(rustls_cli)
        .map_err(|e| TransportError::TlsConfig(format!("QUIC client TLS config: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_quic_transport_config());

    let mut endpoint = quinn::Endpoint::client(bind_unspecified)?;
    endpoint.set_default_client_config(client_cfg);

    let trimmed = domain.trim().trim_start_matches('[').trim_end_matches(']');
    let sni = if trimmed.is_empty() {
        "localhost"
    } else {
        trimmed
    };
    let connecting = endpoint
        .connect(remote, sni)
        .map_err(|e| TransportError::TlsConfig(format!("QUIC connect error: {e}")))?;

    let conn = timeout(QUIC_CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e))?;

    let (send, recv) = timeout(QUIC_CONNECT_TIMEOUT, conn.open_bi())
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;

    Ok(QuicBiStream {
        recv: Some(recv),
        send: Some(send),
        conn: Some(conn),
        client_endpoint: Some(endpoint),
        graceful_fin: false,
    })
}

pub async fn quic_connect(
    target_addr: &str,
    domain: &str,
    pin_sha256_hex: Option<&str>,
) -> Result<BoxStream, TransportError> {
    let bi = quic_connect_bi(target_addr, domain, pin_sha256_hex).await?;
    Ok(Box::new(bi))
}
