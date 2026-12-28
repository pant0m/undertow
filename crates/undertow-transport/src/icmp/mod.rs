//! Reliable full-duplex ICMPv4 & ICMPv6 Echo tunnel transport (RFC 792 / RFC 4443 + SR-ARQ).
//!
//! Designed for extreme restricted intranets where all TCP/UDP egress ports are blocked and only
//! `ping` (ICMPv4 / ICMPv6 Echo Request/Reply) is permitted:
//! - Pure safe Rust (`#![forbid(unsafe_code)]`) using `socket2` -> `tokio::net::UdpSocket`.
//! - Automatic kernel Echo-Reply reflection suppression (`UT4>` vs `UT4<` direction magics) so
//!   ordinary `ping`/`ping6` keep working and zero `sysctl` tweaks are required on any OS.
//! - Stateful NAT / cloud firewall friendly: server replies reuse the client's recent `(icmp_id,
//!   icmp_seq)` Echo Request tokens, and client sends adaptive keepalive/reply-replenishing polls.
//! - AIMD dynamic congestion window (4..=32) + RFC 6298 SRTT/RTTVAR adaptive RTO + 32-bit SACK
//!   Fast Retransmit + graceful FIN flush + immediate session reclamation when a listener stops.

mod arq;
mod cc;
#[cfg(test)]
mod tests;
pub mod wire;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
    decode_icmp_packet_for, echo_types_for_family, encode_icmp_packet_for,
    open_async_icmp_socket_ip, parse_icmp_bind_ip, resolve_icmp_target_ip, IcmpTunnelPacket,
    FLAG_ACK, FLAG_RST, FLAG_SYN, MAGIC_C2S, MAGIC_S2C, MAX_ICMP_PACKET_BUF,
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

type SessionTx = mpsc::Sender<(IpAddr, IcmpTunnelPacket)>;
type SessionTable = Arc<Mutex<HashMap<(IpAddr, u64), SessionTx>>>;

struct OsIcmpSender(Arc<tokio::net::UdpSocket>);

impl PacketSender for OsIcmpSender {
    fn send_packet(
        &self,
        dst: IpAddr,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>> {
        let sock = self.0.clone();
        Box::pin(async move {
            let sa = SocketAddr::new(dst, 0);
            sock.send_to(&bytes, sa).await.map(|_| ())
        })
    }
}

struct IcmpListenerInner {
    local_addr: SocketAddr,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<(IcmpStream, SocketAddr)>>,
    stop_tx: watch::Sender<bool>,
    sessions: SessionTable,
    demux_abort: AbortHandle,
}

impl Drop for IcmpListenerInner {
    fn drop(&mut self) {
        // Immediately notify every active child session to RST & exit, and clear session map.
        let _ = self.stop_tx.send(true);
        self.demux_abort.abort();
        self.sessions.lock().unwrap().clear();
    }
}

/// Passive dual-stack ICMPv4 / ICMPv6 Echo listener multiplexing sessions by `(peer_ip, conn_id)`.
#[derive(Clone)]
pub struct IcmpListener {
    inner: Arc<IcmpListenerInner>,
}

impl IcmpListener {
    pub fn bind(spec: &str) -> Result<Self, TransportError> {
        let bind_ip = parse_icmp_bind_ip(spec)?;
        let is_ipv6 = bind_ip.is_ipv6();
        let (req_type, _) = echo_types_for_family(is_ipv6);
        let sock = Arc::new(open_async_icmp_socket_ip(bind_ip, false)?);
        let local_addr = SocketAddr::new(bind_ip, 0);
        let sender: Arc<dyn PacketSender> = Arc::new(OsIcmpSender(sock.clone()));
        let (accept_tx, accept_rx) = mpsc::channel::<(IcmpStream, SocketAddr)>(64);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let sessions: SessionTable = Arc::new(Mutex::new(HashMap::new()));
        let sessions_for_loop = sessions.clone();
        let stop_tx_for_sessions = stop_tx.clone();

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
                let src_ip = src_sa.ip();
                if src_ip.is_ipv6() != is_ipv6 {
                    continue;
                }
                let Some(pkt) = decode_icmp_packet_for(&buf[..n], req_type, MAGIC_C2S, is_ipv6)
                else {
                    continue;
                };
                dispatch_server_packet(
                    &sessions_for_loop,
                    &sender,
                    &accept_tx,
                    Some(&stop_tx_for_sessions),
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
                sessions,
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
    listener_stop_tx: Option<&watch::Sender<bool>>,
    src_ip: IpAddr,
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

    let is_ipv6 = src_ip.is_ipv6();
    let (_, reply_type) = echo_types_for_family(is_ipv6);

    // Create new session under global and per-IP session caps (mitigates SYN-flood DoS).
    let (in_tx, in_rx) = mpsc::channel::<(IpAddr, IcmpTunnelPacket)>(256);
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
    let syn_ack = encode_icmp_packet_for(
        &IcmpTunnelPacket {
            icmp_type: reply_type,
            icmp_id: pkt.icmp_id,
            icmp_seq: pkt.icmp_seq,
            magic: MAGIC_S2C,
            conn_id: pkt.conn_id,
            flags: FLAG_SYN | FLAG_ACK,
            seq: 0,
            ack: 1,
            sack_bits: 0,
            payload: Bytes::new(),
        },
        is_ipv6,
    );
    let _ = sender.send_packet(src_ip, syn_ack).await;

    let sessions_weak = Arc::downgrade(sessions);
    let stream = spawn_session_driver(SessionDriverArgs {
        role: SessionRole {
            is_client: false,
            is_ipv6,
            conn_id: pkt.conn_id,
            client_icmp_id: pkt.icmp_id,
        },
        peer_ip: src_ip,
        initial_token: (pkt.icmp_id, pkt.icmp_seq),
        sender: sender.clone(),
        inbound_rx: in_rx,
        listener_stop: listener_stop_tx.map(watch::Sender::subscribe),
        on_close: Some(Box::new(move || {
            if let Some(sessions_strong) = sessions_weak.upgrade() {
                let mut map = sessions_strong.lock().unwrap();
                if map.get(&key).is_some_and(|cur| cur.same_channel(&tx_ident)) {
                    map.remove(&key);
                }
            }
        })),
    });

    let peer_sa = SocketAddr::new(src_ip, 0);
    if accept_tx.try_send((stream, peer_sa)).is_err() {
        sessions.lock().unwrap().remove(&key);
    }
}

/// Establishes a client ICMPv4 or ICMPv6 Echo tunnel session to `target_addr`.
pub async fn icmp_connect(target_addr: &str) -> Result<BoxStream, TransportError> {
    let dst_ip = resolve_icmp_target_ip(target_addr).await?;
    let is_ipv6 = dst_ip.is_ipv6();
    let (_, reply_type) = echo_types_for_family(is_ipv6);
    let bind_unspec = if is_ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let sock = Arc::new(open_async_icmp_socket_ip(bind_unspec, true)?);
    let sender: Arc<dyn PacketSender> = Arc::new(OsIcmpSender(sock.clone()));
    let (in_tx, in_rx) = mpsc::channel::<(IpAddr, IcmpTunnelPacket)>(256);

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
            let src_ip = src_sa.ip();
            if src_ip != dst_ip {
                continue;
            }
            let Some(pkt) = decode_icmp_packet_for(&buf[..n], reply_type, MAGIC_S2C, is_ipv6)
            else {
                continue;
            };
            if pkt.conn_id != conn_id {
                continue;
            }
            if in_tx.send((src_ip, pkt)).await.is_err() {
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
    dst_ip: IpAddr,
    conn_id: u64,
    client_icmp_id: u16,
    sender: Arc<dyn PacketSender>,
    mut inbound_rx: mpsc::Receiver<(IpAddr, IcmpTunnelPacket)>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> Result<IcmpStream, TransportError> {
    let is_ipv6 = dst_ip.is_ipv6();
    let (req_type, _) = echo_types_for_family(is_ipv6);
    let mut seq_num: u16 = 1;
    let syn_result = timeout(CONNECT_TIMEOUT, async {
        let mut resend = interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = resend.tick() => {
                    let pkt = encode_icmp_packet_for(&IcmpTunnelPacket {
                        icmp_type: req_type,
                        icmp_id: client_icmp_id,
                        icmp_seq: seq_num,
                        magic: MAGIC_C2S,
                        conn_id,
                        flags: FLAG_SYN,
                        seq: 0,
                        ack: 0,
                        sack_bits: 0,
                        payload: Bytes::new(),
                    }, is_ipv6);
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
            is_ipv6,
            conn_id,
            client_icmp_id,
        },
        peer_ip,
        initial_token: (client_icmp_id, seq_num),
        sender,
        inbound_rx,
        listener_stop: None,
        on_close,
    }))
}
