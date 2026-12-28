//! RFC 8484 DNS-over-HTTPS (DoH) `POST /dns-query` client & server over HTTP/1.1 + TLS 1.3.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::endpoint::UpstreamProxy;
use crate::listener::{bind_reuse_tcp_listener, configure_tcp_stream};
use crate::proxy::dial_via_upstream_proxy;
use crate::tls::{
    build_client_tls_config, build_client_tls_config_webpki, build_server_tls_config,
    wrap_tls_client, wrap_tls_client_strict,
};
use crate::{BoxStream, TransportError};

use super::arq::DnsSessionTable;
use super::wire::MAX_DNS_MSG_LEN;

pub const DEFAULT_DOH_PATH: &str = "/dns-query";
const MAX_HTTP_HEAD_BYTES: usize = 8192;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DOH_CONNS: usize = 256;

pub(super) struct DohClientConfig {
    pub target_addr: String,
    pub host_header: String,
    pub path: String,
    pub tls_enable: bool,
    pub tls_webpki: bool,
    pub tls_pin_sha256: Option<String>,
    pub proxy: UpstreamProxy,
}

pub(super) struct DohClient {
    cfg: DohClientConfig,
    stream: Option<BoxStream>,
}

impl DohClient {
    pub fn new(cfg: DohClientConfig) -> Self {
        Self { cfg, stream: None }
    }

    async fn ensure_connected(&mut self) -> io::Result<()> {
        if self.stream.is_some() {
            return Ok(());
        }
        let tcp = dial_via_upstream_proxy(&self.cfg.proxy, &self.cfg.target_addr)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        configure_tcp_stream(&tcp);
        let stream: BoxStream = if self.cfg.tls_enable {
            let tls_cfg = if self.cfg.tls_webpki {
                build_client_tls_config_webpki(&[b"http/1.1"])
            } else {
                build_client_tls_config(self.cfg.tls_pin_sha256.as_deref(), &[b"http/1.1"])
            }
            .map_err(|e| io::Error::other(e.to_string()))?;
            if self.cfg.tls_webpki {
                wrap_tls_client_strict(tcp, tls_cfg, &self.cfg.host_header).await
            } else {
                wrap_tls_client(tcp, tls_cfg, &self.cfg.host_header).await
            }
            .map_err(|e| io::Error::other(e.to_string()))?
        } else {
            Box::new(tcp)
        };
        self.stream = Some(stream);
        Ok(())
    }

    pub async fn exchange(&mut self, query: &[u8], timeout_dur: Duration) -> io::Result<Vec<u8>> {
        // Try once on cached keep-alive connection; on EOF/broken pipe reconnect once seamlessly.
        for attempt in 0..2 {
            self.ensure_connected().await?;
            let res = timeout(timeout_dur, self.exchange_on_active(query)).await;
            match res {
                Ok(Ok(body)) => return Ok(body),
                Ok(Err(e)) => {
                    self.stream = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
                Err(_) => {
                    self.stream = None;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "doh request timed out",
                    ));
                }
            }
        }
        Err(io::Error::other("doh exchange failed"))
    }

    async fn exchange_on_active(&mut self, query: &[u8]) -> io::Result<Vec<u8>> {
        let s = self
            .stream
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "doh not connected"))?;
        let head = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\r\n",
            self.cfg.path,
            self.cfg.host_header,
            query.len()
        );
        s.write_all(head.as_bytes()).await?;
        s.write_all(query).await?;
        s.flush().await?;

        let (status, content_len, close_after, mut body) = read_http_message(s, false).await?;
        if status != 200 {
            self.stream = None;
            return Err(io::Error::other(format!("doh server returned HTTP {status}")));
        }
        while body.len() < content_len {
            let need = content_len - body.len();
            let mut tmp = vec![0u8; need.min(4096)];
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                self.stream = None;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated doh response body",
                ));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        if close_after {
            self.stream = None;
        }
        Ok(body)
    }
}

/// Spawns an RFC 8484 HTTP/1.1 (+ optional TLS 1.3) DoH server feeding `table`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn bind_doh_server(
    spec: &str,
    path: String,
    domain: &str,
    tls_enable: bool,
    tls_cert_path: Option<&Path>,
    tls_key_path: Option<&Path>,
    table: Arc<DnsSessionTable>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), TransportError> {
    let listener: TcpListener = bind_reuse_tcp_listener(spec, false).await?;
    let local_addr = listener.local_addr()?;
    let tls_acceptor = if tls_enable {
        let cfg = build_server_tls_config(domain, tls_cert_path, tls_key_path, &[b"http/1.1"])?;
        Some(TlsAcceptor::from(cfg))
    } else {
        None
    };

    let task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DOH_CONNS));
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, peer)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    let table = table.clone();
                    let acceptor = tls_acceptor.clone();
                    let path = path.clone();
                    let stop_conn = stop_rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        serve_doh_conn(tcp, peer, acceptor, &path, table, stop_conn).await;
                    });
                }
            }
        }
        drop(listener);
    });
    Ok((local_addr, task))
}

async fn serve_doh_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: Option<TlsAcceptor>,
    expected_path: &str,
    table: Arc<DnsSessionTable>,
    mut stop_rx: watch::Receiver<bool>,
) {
    configure_tcp_stream(&tcp);
    let mut stream: BoxStream = match acceptor {
        Some(acc) => match timeout(HTTP_IO_TIMEOUT, acc.accept(tcp)).await {
            Ok(Ok(s)) => Box::new(s),
            _ => return,
        },
        None => Box::new(tcp),
    };

    let mut leftover: Vec<u8> = Vec::new();
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let req_res = tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            r = timeout(HTTP_IO_TIMEOUT, read_doh_request(&mut stream, &mut leftover)) => r,
        };
        let Ok(Ok(Some(req))) = req_res else {
            break;
        };
        if req.method != "POST" {
            let _ = write_http_error(&mut stream, "405 Method Not Allowed").await;
            break;
        }
        let req_path = req.path.split('?').next().unwrap_or(&req.path);
        if req_path != expected_path {
            let _ = write_http_error(&mut stream, "404 Not Found").await;
            break;
        }
        if !req
            .content_type
            .to_ascii_lowercase()
            .starts_with("application/dns-message")
        {
            let _ = write_http_error(&mut stream, "415 Unsupported Media Type").await;
            break;
        }
        let Some(resp_dns) = table.handle_raw_query(peer, &req.body) else {
            let _ = write_http_error(&mut stream, "400 Bad Request").await;
            break;
        };
        let conn_hdr = if req.close_after { "close" } else { "keep-alive" };
        let head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/dns-message\r\n\
             Cache-Control: no-store\r\n\
             Content-Length: {}\r\n\
             Connection: {conn_hdr}\r\n\r\n",
            resp_dns.len()
        );
        if stream.write_all(head.as_bytes()).await.is_err()
            || stream.write_all(&resp_dns).await.is_err()
            || stream.flush().await.is_err()
        {
            break;
        }
        if req.close_after {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

struct DohHttpRequest {
    method: String,
    path: String,
    content_type: String,
    close_after: bool,
    body: Vec<u8>,
}

async fn read_doh_request(
    stream: &mut BoxStream,
    buf: &mut Vec<u8>,
) -> io::Result<Option<DohHttpRequest>> {
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "doh request headers too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 headers"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?
        .to_string();

    let mut content_len: usize = 0;
    let mut content_type = String::new();
    let mut close_after = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_len = vl.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid content-length")
                })?;
                if content_len > MAX_DNS_MSG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "doh body exceeds max DNS message size",
                    ));
                }
            } else if kl == "content-type" {
                content_type = vl.to_string();
            } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
                close_after = true;
            }
        }
    }

    let body_start = head_end + 4;
    let total_needed = body_start + content_len;
    while buf.len() < total_needed {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated doh body",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..total_needed].to_vec();
    buf.drain(..total_needed);
    Ok(Some(DohHttpRequest {
        method,
        path,
        content_type,
        close_after,
        body,
    }))
}

async fn read_http_message(
    stream: &mut BoxStream,
    _is_request: bool,
) -> io::Result<(u16, usize, bool, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "doh response headers too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof reading doh response",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 response"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut content_len = 0usize;
    let mut close_after = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_len = vl.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid response content-length")
                })?;
                if content_len > MAX_DNS_MSG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "doh response exceeds max DNS message size",
                    ));
                }
            } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
                close_after = true;
            }
        }
    }
    let body = buf[head_end + 4..].to_vec();
    Ok((status, content_len, close_after, body))
}

async fn write_http_error(stream: &mut BoxStream, status: &str) -> io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(msg.as_bytes()).await?;
    stream.flush().await
}
