//! DNS (UDP 53) and DNS-over-HTTPS (RFC 8484 DoH) fallback control tunnel transport.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`), zero extra dependencies.

mod arq;
mod doh;
pub mod wire;

#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;

use crate::endpoint::EndpointConfig;
use crate::listener::resolve_socket_addr;
use crate::{BoxStream, TransportError};

pub use arq::DnsStream;
pub use doh::DEFAULT_DOH_PATH;
pub use wire::{normalize_dns_zone, DEFAULT_DNS_ZONE};

use arq::{connect_dns_stream, ClientCarrier, DnsSessionTable};
use doh::{bind_doh_server, DohClient, DohClientConfig};

struct DnsListenerInner {
    local_addr: SocketAddr,
    accept_rx: Mutex<mpsc::Receiver<(DnsStream, SocketAddr)>>,
    table: Arc<DnsSessionTable>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Drop for DnsListenerInner {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.table.clear_all();
        self.task.abort();
    }
}

/// Passive listener serving either UDP DNS (`dns`) or RFC 8484 DoH (`doh`).
#[derive(Clone)]
pub struct DnsListener {
    inner: Arc<DnsListenerInner>,
}

impl DnsListener {
    /// Binds a UDP DNS tunnel listener (e.g. `"0.0.0.0:53"` or `"127.0.0.1:0"`).
    pub async fn bind_udp(spec: &str, zone: &str) -> Result<Self, TransportError> {
        let norm_zone = normalize_dns_zone(zone).map_err(TransportError::Dns)?;
        let addr = resolve_socket_addr(spec)?;
        let sock = UdpSocket::bind(addr).await?;
        let local_addr = sock.local_addr()?;

        let (accept_tx, accept_rx) = mpsc::channel(64);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let table = Arc::new(DnsSessionTable::new(
            norm_zone,
            accept_tx,
            stop_rx.clone(),
        ));
        let table_bg = table.clone();

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut reap_tick = tokio::time::interval(std::time::Duration::from_secs(10));
            reap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = reap_tick.tick() => {
                        table_bg.reap_idle();
                    }
                    res = sock.recv_from(&mut buf) => {
                        match res {
                            Ok((n, peer)) => {
                                if let Some(resp) = table_bg.handle_raw_query(peer, &buf[..n]) {
                                    let _ = sock.send_to(&resp, peer).await;
                                }
                            }
                            Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            inner: Arc::new(DnsListenerInner {
                local_addr,
                accept_rx: Mutex::new(accept_rx),
                table,
                stop_tx,
                task,
            }),
        })
    }

    /// Binds an RFC 8484 DoH (`POST /dns-query`) tunnel listener over TCP or TLS 1.3.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_doh(
        spec: &str,
        zone: &str,
        path: Option<&str>,
        domain: &str,
        tls_enable: bool,
        tls_cert_path: Option<&Path>,
        tls_key_path: Option<&Path>,
    ) -> Result<Self, TransportError> {
        let norm_zone = normalize_dns_zone(zone).map_err(TransportError::Dns)?;
        let doh_path = path
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or(DEFAULT_DOH_PATH)
            .to_string();
        let (accept_tx, accept_rx) = mpsc::channel(64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let table = Arc::new(DnsSessionTable::new(
            norm_zone,
            accept_tx,
            stop_rx.clone(),
        ));
        let (local_addr, task) = bind_doh_server(
            spec,
            doh_path,
            domain,
            tls_enable,
            tls_cert_path,
            tls_key_path,
            table.clone(),
            stop_rx,
        )
        .await?;

        Ok(Self {
            inner: Arc::new(DnsListenerInner {
                local_addr,
                accept_rx: Mutex::new(accept_rx),
                table,
                stop_tx,
                task,
            }),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    pub async fn accept(&self) -> io::Result<(DnsStream, SocketAddr)> {
        let mut rx = self.inner.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "dns listener closed"))
    }
}

/// Dials an active UDP DNS tunnel stream to `target_addr` (e.g. `"1.2.3.4:53"`).
pub async fn dns_connect_udp(target_addr: &str, zone: &str) -> Result<BoxStream, TransportError> {
    let norm_zone = normalize_dns_zone(zone).map_err(TransportError::Dns)?;
    let target = resolve_socket_addr(target_addr)?;
    let bind_ip = match target.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let stream = connect_dns_stream(ClientCarrier::Udp { sock, target }, norm_zone).await?;
    Ok(Box::new(stream))
}

/// Dials an active RFC 8484 DoH tunnel stream using `EndpointConfig` (honors TLS, SNI, pinning, WebPKI, and `--proxy`!).
pub async fn dns_connect_doh(
    cfg: &EndpointConfig,
    target_addr: &str,
) -> Result<BoxStream, TransportError> {
    let norm_zone = normalize_dns_zone(&cfg.dns_zone).map_err(TransportError::Dns)?;
    let path = cfg
        .ws_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_DOH_PATH)
        .to_string();
    let host_header = if cfg.domain.trim().is_empty() {
        "localhost".to_string()
    } else {
        cfg.domain.trim().to_string()
    };
    let client = DohClient::new(DohClientConfig {
        target_addr: target_addr.to_string(),
        host_header,
        path,
        tls_enable: cfg.tls_enable,
        tls_webpki: cfg.tls_webpki,
        tls_pin_sha256: cfg.tls_pin_sha256.clone(),
        proxy: cfg.proxy.clone(),
    })?;
    let stream = connect_dns_stream(ClientCarrier::Doh(Box::new(client)), norm_zone).await?;
    Ok(Box::new(stream))
}
