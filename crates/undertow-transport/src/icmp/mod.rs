//! Reliable full-duplex ICMP Echo tunnel transport (RFC 792 + Selective-Repeat ARQ).
//!
//! Designed for extreme restricted intranets where all TCP/UDP egress ports are blocked and only
//! `ping` (ICMP Echo Request/Reply) is permitted:
//! - Pure safe Rust (`#![forbid(unsafe_code)]`) using `socket2` -> `tokio::net::UdpSocket`.
//! - Automatic kernel Echo-Reply reflection suppression (`UT4>` vs `UT4<` direction magics) so
//!   ordinary `ping` keeps working and zero `sysctl` tweaks are required on any OS.
//! - Stateful NAT / cloud firewall friendly: server replies reuse the client's recent `(icmp_id,
//!   icmp_seq)` Echo Request tokens, and client sends adaptive keepalive/reply-replenishing polls.
//! - 32-packet Selective-Repeat ARQ with 32-bit SACK bitmask, exponential RTO backoff, graceful
//!   FIN flush (supports V3 online cert enrollment cleanly), and dead-peer timeout detection.

mod arq;
#[cfg(test)]
mod tests;
pub mod wire;

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{interval, timeout};
use undertow_crypto::fill_random;

pub use arq::IcmpStream;
use arq::{spawn_session_driver, PacketSender, SessionDriverArgs, SessionRole};
use wire::{
    decode_icmp_packet, encode_icmp_packet, open_async_icmp_socket, parse_icmp_bind_ipv4,
    resolve_icmp_target_ipv4, IcmpTunnelPacket, FLAG_ACK, FLAG_RST, FLAG_SYN,
    ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S, MAGIC_S2C, MAX_ICMP_PACKET_BUF,
};

use crate::{BoxStream, TransportError};

const MAX_ICMP_SESSIONS: usize = 256;
const MAX_ICMP_SESSIONS_PER_IP: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

struct AbortOnDrop(AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type SessionTx = mpsc::Sender<(Ipv4Addr, IcmpTunnelPacket)>;
type SessionTable = Arc<Mutex<HashMap<(Ipv4Addr, u64), SessionTx>>>;

struct OsIcmpSender(Arc<tokio::net::UdpSocket>);

impl PacketSender for OsIcmpSender {
    fn send_packet(
        &self,
        dst: Ipv4Addr,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>> {
        let sock = self.0.clone();
        Box::pin(async move {
            let sa = SocketAddr::V4(SocketAddrV4::new(dst, 0));
            sock.send_to(&bytes, sa).await.map(|_| ())
        })
    }
}

struct IcmpListenerInner {
    local_addr: SocketAddr,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<(IcmpStream, SocketAddr)>>,
    stop_tx: watch::Sender<bool>,
    demux_abort: AbortHandle,
}

impl Drop for IcmpListenerInner {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.demux_abort.abort();
    }
}

/// Passive ICMPv4 Echo listener multiplexing arbitrary client sessions by `(peer_ip, conn_id)`.
#[derive(Clone)]
pub struct IcmpListener {
    inner: Arc<IcmpListenerInner>,
}

impl IcmpListener {
    pub fn bind(spec: &str) -> Result<Self, TransportError> {
        let bind_ip = parse_icmp_bind_ipv4(spec)?;
        let sock = Arc::new(open_async_icmp_socket(bind_ip, false)?);
        let local_addr = SocketAddr::V4(SocketAddrV4::new(bind_ip, 0));
        let sender: Arc<dyn PacketSender> = Arc::new(OsIcmpSender(sock.clone()));
        let (accept_tx, accept_rx) = mpsc::channel::<(IcmpStream, SocketAddr)>(64);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let sessions: SessionTable = Arc::new(Mutex::new(HashMap::new()));
        let sessions_for_loop = sessions.clone();

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_ICMP_PACKET_BUF];
            let mut err_streak: u32 = 0;
            loop {
                let recv = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    r = sock.recv_from(&mut buf) => r,
                };
                let (n, src_sa) = match recv {
                    Ok(pair) => {
                        err_streak = 0;
                        pair
                    }
                    Err(_) => {
                        err_streak = err_streak.saturating_add(1);
                        if err_streak > 4 {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        continue;
                    }
                };
                let SocketAddr::V4(src_v4) = src_sa else {
                    continue;
                };
                let src_ip = *src_v4.ip();
                let Some(pkt) = decode_icmp_packet(&buf[..n], ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S)
                else {
                    continue;
                };
                dispatch_server_packet(
                    &sessions_for_loop,
                    &sender,
                    &accept_tx,
                    src_ip,
                    pkt,
                )
                .await;
            }
        });

        Ok(Self {
            inner: Arc::new(IcmpListenerInner {
                local_addr,
                accept_rx: tokio::sync::Mutex::new(accept_rx),
                stop_tx,
                demux_abort: handle.abort_handle(),
            }),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    pub async fn accept(&self) -> io::Result<(IcmpStream, SocketAddr)> {
        let mut guard = self.inner.accept_rx.lock().await;
        guard
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "ICMP listener closed"))
    }
}

pub(crate) async fn dispatch_server_packet(
    sessions: &SessionTable,
    sender: &Arc<dyn PacketSender>,
    accept_tx: &mpsc::Sender<(IcmpStream, SocketAddr)>,
    src_ip: Ipv4Addr,
    pkt: IcmpTunnelPacket,
) {
    let key = (src_ip, pkt.conn_id);
    let existing = sessions.lock().unwrap().get(&key).cloned();
    if let Some(tx) = existing {
        let _ = tx.try_send((src_ip, pkt));
        return;
    }

    if (pkt.flags & FLAG_SYN) == 0 || accept_tx.capacity() == 0 {
        return;
    }

    // Create new session under global and per-IP session caps (mitigates SYN-flood DoS).
    let (in_tx, in_rx) = mpsc::channel::<(Ipv4Addr, IcmpTunnelPacket)>(256);
    let tx_ident = in_tx.clone();
    {
        let mut map = sessions.lock().unwrap();
        if map.contains_key(&key) {
            if let Some(tx) = map.get(&key) {
                let _ = tx.try_send((src_ip, pkt));
            }
            return;
        }
        if map.len() >= MAX_ICMP_SESSIONS {
            return;
        }
        let per_ip_count = map.keys().filter(|(ip, _)| *ip == src_ip).count();
        if per_ip_count >= MAX_ICMP_SESSIONS_PER_IP {
            return;
        }
        map.insert(key, in_tx);
    }

    // Send SYN-ACK immediately echoing the client's `(icmp_id, icmp_seq)`.
    let syn_ack = encode_icmp_packet(&IcmpTunnelPacket {
        icmp_type: ICMP_TYPE_ECHO_REPLY,
        icmp_id: pkt.icmp_id,
        icmp_seq: pkt.icmp_seq,
        magic: MAGIC_S2C,
        conn_id: pkt.conn_id,
        flags: FLAG_SYN | FLAG_ACK,
        seq: 0,
        ack: 1,
        sack_bits: 0,
        payload: Bytes::new(),
    });
    let _ = sender.send_packet(src_ip, syn_ack).await;

    let sessions_weak = Arc::downgrade(sessions);
    let stream = spawn_session_driver(SessionDriverArgs {
        role: SessionRole {
            is_client: false,
            conn_id: pkt.conn_id,
            client_icmp_id: pkt.icmp_id,
        },
        peer_ip: src_ip,
        initial_token: (pkt.icmp_id, pkt.icmp_seq),
        sender: sender.clone(),
        inbound_rx: in_rx,
        on_close: Some(Box::new(move || {
            if let Some(sessions_strong) = sessions_weak.upgrade() {
                let mut map = sessions_strong.lock().unwrap();
                if map.get(&key).is_some_and(|cur| cur.same_channel(&tx_ident)) {
                    map.remove(&key);
                }
            }
        })),
    });

    let peer_sa = SocketAddr::V4(SocketAddrV4::new(src_ip, 0));
    if accept_tx.try_send((stream, peer_sa)).is_err() {
        sessions.lock().unwrap().remove(&key);
    }
}

/// Establishes a client ICMP Echo tunnel session to `target_addr` (`ip` or `ip:0` or `hostname`).
pub async fn icmp_connect(target_addr: &str) -> Result<BoxStream, TransportError> {
    let dst_ip = resolve_icmp_target_ipv4(target_addr).await?;
    let sock = Arc::new(open_async_icmp_socket(Ipv4Addr::UNSPECIFIED, true)?);
    let sender: Arc<dyn PacketSender> = Arc::new(OsIcmpSender(sock.clone()));
    let (in_tx, in_rx) = mpsc::channel::<(Ipv4Addr, IcmpTunnelPacket)>(256);

    let mut rnd = [0u8; 10];
    fill_random(&mut rnd).map_err(|_| TransportError::InvalidSecret)?;
    let conn_id = u64::from_le_bytes([
        rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7],
    ]);
    let mut client_icmp_id = u16::from_le_bytes([rnd[8], rnd[9]]);
    if client_icmp_id == 0 {
        client_icmp_id = 0x5554;
    }

    let reader_sock = sock.clone();
    let reader_handle = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_ICMP_PACKET_BUF];
        let mut err_streak: u32 = 0;
        loop {
            let (n, src_sa) = match reader_sock.recv_from(&mut buf).await {
                Ok(pair) => {
                    err_streak = 0;
                    pair
                }
                Err(_) => {
                    // Tolerate Windows WSAEMSGSIZE on unrelated large pings without killing tunnel.
                    err_streak = err_streak.saturating_add(1);
                    if err_streak > 4 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    continue;
                }
            };
            let SocketAddr::V4(src_v4) = src_sa else {
                continue;
            };
            if *src_v4.ip() != dst_ip {
                continue;
            }
            let Some(pkt) = decode_icmp_packet(&buf[..n], ICMP_TYPE_ECHO_REPLY, MAGIC_S2C) else {
                continue;
            };
            if pkt.conn_id != conn_id {
                continue;
            }
            if in_tx.send((*src_v4.ip(), pkt)).await.is_err() {
                break;
            }
        }
    });
    let reader_guard = AbortOnDrop(reader_handle.abort_handle());

    let stream = connect_over_channel(
        dst_ip,
        conn_id,
        client_icmp_id,
        sender,
        in_rx,
        Some(Box::new(move || drop(reader_guard))),
    )
    .await?;
    Ok(Box::new(stream))
}

pub(crate) async fn connect_over_channel(
    dst_ip: Ipv4Addr,
    conn_id: u64,
    client_icmp_id: u16,
    sender: Arc<dyn PacketSender>,
    mut inbound_rx: mpsc::Receiver<(Ipv4Addr, IcmpTunnelPacket)>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> Result<IcmpStream, TransportError> {
    let mut seq_num: u16 = 1;
    let syn_result = timeout(CONNECT_TIMEOUT, async {
        let mut resend = interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = resend.tick() => {
                    let pkt = encode_icmp_packet(&IcmpTunnelPacket {
                        icmp_type: ICMP_TYPE_ECHO_REQUEST,
                        icmp_id: client_icmp_id,
                        icmp_seq: seq_num,
                        magic: MAGIC_C2S,
                        conn_id,
                        flags: FLAG_SYN,
                        seq: 0,
                        ack: 0,
                        sack_bits: 0,
                        payload: Bytes::new(),
                    });
                    seq_num = seq_num.wrapping_add(1);
                    let _ = sender.send_packet(dst_ip, pkt).await;
                }
                maybe_pkt = inbound_rx.recv() => {
                    let Some((src_ip, pkt)) = maybe_pkt else {
                        return Err(TransportError::Icmp("ICMP socket closed during SYN".into()));
                    };
                    if (pkt.flags & (FLAG_SYN | FLAG_ACK)) == (FLAG_SYN | FLAG_ACK) {
                        return Ok(src_ip);
                    }
                    if (pkt.flags & FLAG_RST) != 0 {
                        return Err(TransportError::Icmp("ICMP peer reset connection".into()));
                    }
                }
            }
        }
    })
    .await;

    let peer_ip = match syn_result {
        Ok(Ok(ip)) => ip,
        Ok(Err(e)) => {
            if let Some(cb) = on_close {
                cb();
            }
            return Err(e);
        }
        Err(_) => {
            if let Some(cb) = on_close {
                cb();
            }
            return Err(TransportError::Timeout);
        }
    };

    Ok(spawn_session_driver(SessionDriverArgs {
        role: SessionRole {
            is_client: true,
            conn_id,
            client_icmp_id,
        },
        peer_ip,
        initial_token: (client_icmp_id, seq_num),
        sender,
        inbound_rx,
        on_close,
    }))
}

