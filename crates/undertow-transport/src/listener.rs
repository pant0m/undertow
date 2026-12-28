use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, timeout_at, Instant};

#[cfg(feature = "dns")]
use crate::dns::{DnsListener, DnsStream};
#[cfg(feature = "icmp")]
use crate::icmp::{IcmpListener, IcmpStream};
use crate::preauth::{validate_m1_prefix, HANDSHAKE_M1_LEN};
#[cfg(feature = "quic")]
use crate::quic::{QuicBiStream, QuicListener};

pub const REUSE_PREAUTH_PEEK_TIMEOUT: Duration = Duration::from_secs(2);
const PREAUTH_FRAGMENT_COALESCE_TIMEOUT: Duration = Duration::from_millis(80);
pub const FALLBACK_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Protocol-agnostic passive listener supporting TCP (`raw`, `ws`, `grpc`, `http`), UDP (`quic`),
/// and ICMPv4 Echo (`icmp`).
#[derive(Clone)]
pub enum TransportListener {
    Tcp(Arc<TcpListener>),
    #[cfg(feature = "quic")]
    Quic(QuicListener),
    #[cfg(feature = "icmp")]
    Icmp(IcmpListener),
    #[cfg(feature = "dns")]
    Dns(DnsListener),
}

pub enum AcceptedConn {
    Tcp(TcpStream, SocketAddr),
    #[cfg(feature = "quic")]
    Quic(QuicBiStream, SocketAddr),
    #[cfg(feature = "icmp")]
    Icmp(IcmpStream, SocketAddr),
    #[cfg(feature = "dns")]
    Dns(DnsStream, SocketAddr),
}

impl AcceptedConn {
    pub fn peer_addr(&self) -> SocketAddr {
        match self {
            Self::Tcp(_, addr) => *addr,
            #[cfg(feature = "quic")]
            Self::Quic(_, addr) => *addr,
            #[cfg(feature = "icmp")]
            Self::Icmp(_, addr) => *addr,
            #[cfg(feature = "dns")]
            Self::Dns(_, addr) => *addr,
        }
    }
}

impl TransportListener {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(l) => l.local_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(q) => Ok(q.local_addr()),
            #[cfg(feature = "icmp")]
            Self::Icmp(i) => Ok(i.local_addr()),
            #[cfg(feature = "dns")]
            Self::Dns(d) => Ok(d.local_addr()),
        }
    }

    pub async fn accept(&self) -> io::Result<AcceptedConn> {
        match self {
            Self::Tcp(l) => {
                let (tcp, addr) = l.accept().await?;
                Ok(AcceptedConn::Tcp(tcp, addr))
            }
            #[cfg(feature = "quic")]
            Self::Quic(q) => {
                let (bi, addr) = q.accept().await?;
                Ok(AcceptedConn::Quic(bi, addr))
            }
            #[cfg(feature = "icmp")]
            Self::Icmp(i) => {
                let (s, addr) = i.accept().await?;
                Ok(AcceptedConn::Icmp(s, addr))
            }
            #[cfg(feature = "dns")]
            Self::Dns(d) => {
                let (s, addr) = d.accept().await?;
                Ok(AcceptedConn::Dns(s, addr))
            }
        }
    }

    pub fn as_tcp(&self) -> Option<&Arc<TcpListener>> {
        match self {
            Self::Tcp(l) => Some(l),
            #[cfg(feature = "quic")]
            Self::Quic(_) => None,
            #[cfg(feature = "icmp")]
            Self::Icmp(_) => None,
            #[cfg(feature = "dns")]
            Self::Dns(_) => None,
        }
    }
}

/// Applies `TCP_NODELAY` and kernel TCP keepalive probes so silent NAT/WAN drops on long-lived
/// device connections are detected and cleaned up automatically.
pub fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let ka = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = SockRef::from(stream).set_tcp_keepalive(&ka);
}

pub fn resolve_socket_addr(spec: &str) -> io::Result<SocketAddr> {
    if let Ok(sa) = spec.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let full = if spec.contains(':') {
        spec.to_string()
    } else {
        format!("0.0.0.0:{spec}")
    };
    full.to_socket_addrs()?.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot resolve address {spec}"),
        )
    })
}

pub fn build_tcp_socket(
    addr: SocketAddr,
    reuse_addr: bool,
    reuse_port: bool,
) -> io::Result<TcpListener> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if reuse_addr {
        socket.set_reuse_address(true)?;
    }
    if reuse_port {
        #[cfg(all(
            unix,
            not(any(
                target_os = "solaris",
                target_os = "illumos",
                target_os = "cygwin",
                target_os = "nuttx",
                target_os = "wasi"
            ))
        ))]
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

pub async fn bind_reuse_tcp_listener(spec: &str, reuse_port: bool) -> io::Result<TcpListener> {
    let addr = resolve_socket_addr(spec)?;
    build_tcp_socket(addr, true, reuse_port)
}

pub async fn proxy_stream_with_prefix<S>(
    inbound: S,
    prefix: &[u8],
    fallback_addr: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    proxy_stream_with_prefix_timeout(inbound, prefix, fallback_addr, FALLBACK_DIAL_TIMEOUT).await
}

pub async fn proxy_stream_with_prefix_timeout<S>(
    mut inbound: S,
    prefix: &[u8],
    fallback_addr: &str,
    dial_timeout: Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut backend = timeout(dial_timeout, TcpStream::connect(fallback_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fallback dial timed out"))??;
    let _ = backend.set_nodelay(true);
    if !prefix.is_empty() {
        let mut initial = Vec::with_capacity(prefix.len() + 4096);
        initial.extend_from_slice(prefix);
        let mut extra = [0u8; 4096];
        if let Ok(Ok(n)) = timeout(Duration::ZERO, inbound.read(&mut extra)).await {
            if n > 0 {
                initial.extend_from_slice(&extra[..n]);
            }
        }
        backend.write_all(&initial).await?;
    }
    tokio::io::copy_bidirectional(&mut inbound, &mut backend).await?;
    Ok(())
}

pub enum PreauthPeekOutcome<S> {
    Matched {
        stream: S,
        m1: [u8; HANDSHAKE_M1_LEN],
    },
    Fallback {
        stream: S,
        prefix: Vec<u8>,
    },
    Closed,
}

/// Sniffs the initial 64-byte X25519+HMAC handshake prefix (`m1`) on a port-reuse listener.
/// Legitimate clients proceed straight into Message 2 & 3 of the mutual handshake (`Matched`),
/// while regular HTTP/TCP visitors are transparently proxied to the local fallback service.
pub async fn peek_or_proxy_preauth<S>(stream: S, secret: &str) -> PreauthPeekOutcome<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    peek_or_proxy_preauth_mode(stream, secret, false).await
}

/// Like `peek_or_proxy_preauth`, but when `accept_cert` is true also accepts the V3
/// certificate (`UT3C`) and enrollment (`U3E1`) magic prefixes into the handshake path.
pub async fn peek_or_proxy_preauth_mode<S>(
    mut stream: S,
    secret: &str,
    accept_cert: bool,
) -> PreauthPeekOutcome<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; HANDSHAKE_M1_LEN];
    let mut read_total = 0usize;
    let deadline = Instant::now() + REUSE_PREAUTH_PEEK_TIMEOUT;

    while read_total < HANDSHAKE_M1_LEN {
        let step_deadline = if read_total == 0 {
            deadline
        } else {
            (Instant::now() + PREAUTH_FRAGMENT_COALESCE_TIMEOUT).min(deadline)
        };
        match timeout_at(step_deadline, stream.read(&mut buf[read_total..])).await {
            Ok(Ok(0)) => {
                return if read_total == 0 {
                    PreauthPeekOutcome::Closed
                } else {
                    PreauthPeekOutcome::Fallback {
                        stream,
                        prefix: buf[..read_total].to_vec(),
                    }
                };
            }
            Ok(Ok(n)) => {
                read_total += n;
            }
            Ok(Err(_)) => return PreauthPeekOutcome::Closed,
            Err(_) => {
                return PreauthPeekOutcome::Fallback {
                    stream,
                    prefix: buf[..read_total].to_vec(),
                };
            }
        }
    }

    let is_cert_or_enroll = accept_cert
        && (buf.starts_with(&crate::cert_hs::CERT_HS_MAGIC)
            || buf.starts_with(&crate::cert_hs::ENROLL_MAGIC));
    if is_cert_or_enroll || validate_m1_prefix(&buf, secret) {
        PreauthPeekOutcome::Matched { stream, m1: buf }
    } else {
        PreauthPeekOutcome::Fallback {
            stream,
            prefix: buf.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preauth::{active_preauth, passive_handshake_with_m1, HandshakeAuth};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn reuse_listener_two_sockets_bind_same_port() {
        let l1 = bind_reuse_tcp_listener("127.0.0.1:0", true).await.unwrap();
        let addr = l1.local_addr().unwrap();
        let l2 = bind_reuse_tcp_listener(&addr.to_string(), true)
            .await
            .unwrap();
        assert_eq!(l2.local_addr().unwrap(), addr);
    }

    #[tokio::test]
    async fn preauth_peek_matches_x25519_handshake_and_falls_back_on_http() {
        let (mut c, s) = tokio::io::duplex(4096);
        let s_task = tokio::spawn(async move {
            match peek_or_proxy_preauth(s, "topsecret").await {
                PreauthPeekOutcome::Matched { mut stream, m1 } => {
                    passive_handshake_with_m1(
                        &mut stream,
                        "topsecret",
                        &HandshakeAuth::default(),
                        Some(m1),
                    )
                    .await
                    .unwrap();
                    stream.write_all(b"OK").await.unwrap();
                    true
                }
                _ => false,
            }
        });
        active_preauth(&mut c, "topsecret").await.unwrap();
        let mut ok = [0u8; 2];
        c.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"OK");
        assert!(s_task.await.unwrap());

        let (mut c2, s2) = tokio::io::duplex(4096);
        let s2_task = tokio::spawn(async move {
            match peek_or_proxy_preauth(s2, "topsecret").await {
                PreauthPeekOutcome::Fallback { stream, prefix } => {
                    proxy_stream_with_prefix(stream, &prefix, "127.0.0.1:1").await
                }
                _ => Err(io::Error::other("unexpected outcome")),
            }
        });
        c2.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let _ = s2_task.await;
    }

    #[tokio::test]
    async fn fallback_forwards_short_prefix_and_bidirectional_traffic() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"HELLO_FRONT");
            sock.write_all(b"BACKEND_REPLY").await.unwrap();
        });

        let (mut client, server_side) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(async move {
            match peek_or_proxy_preauth(server_side, "topsecret").await {
                PreauthPeekOutcome::Fallback { stream, prefix } => {
                    proxy_stream_with_prefix(stream, &prefix, &backend_addr.to_string()).await
                }
                _ => Err(io::Error::other("expected fallback")),
            }
        });

        client.write_all(b"HELLO_FRONT").await.unwrap();
        let mut reply = [0u8; 13];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"BACKEND_REPLY");
        drop(client);
        backend_task.await.unwrap();
        proxy_task.await.unwrap().unwrap();
    }
}
