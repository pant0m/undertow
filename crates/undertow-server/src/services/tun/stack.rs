//! Controller-side userspace L3 TCP/IP stack (`smoltcp`) bridging TUN packets over
//! Undertow `SocksTcpData` / `SocksUdpData` streams with zero node privileges.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, IpVersion, Ipv4Packet,
    Ipv6Cidr, Ipv6Packet, TcpPacket, UdpPacket,
};
use tokio::sync::{mpsc, watch, Notify};
use undertow_protocol::{Header, Message, CONTROLLER_UUID};

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::http_proxy::{drive_node_socks5_request, encode_socks_addr};

use super::routes::{TunRouteTable, TunRouteTarget};
use super::udp::{handle_ipv4_udp, ActiveUdpSession, UDP_SESSION_IDLE};

const MAX_TUN_TCP_CONNS: usize = 512;
const TCP_RING_BYTES: usize = 32 * 1024;

/// Bidirectional raw L3 IP packet channel connecting `smoltcp` to either an OS TUN or virtual test peer.
pub struct PacketBridge {
    pub in_rx: mpsc::Receiver<Vec<u8>>,
    pub out_tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Default)]
pub(crate) struct TunMetrics {
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub active_tcp: AtomicU64,
    pub total_tcp: AtomicU64,
    pub active_udp: AtomicU64,
    pub acl_denied: AtomicU64,
    pub unrouted_drops: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

struct MemoryPhy {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl MemoryPhy {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for MemTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for MemoryPhy {
    type RxToken<'a>
        = MemRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = MemTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct ActiveTcpFlow {
    key: FlowKey,
    handle: SocketHandle,
    up_tx: Option<mpsc::Sender<Bytes>>,
    down_rx: mpsc::Receiver<Bytes>,
    pending_down: Vec<u8>,
    down_pos: usize,
    remote_closed: bool,
}

pub(super) fn resolve_target_node(
    inner: &ControllerInner,
    target: &TunRouteTarget,
) -> Option<String> {
    match target {
        TunRouteTarget::Node { node_uuid } => {
            if inner.route_and_sender(node_uuid).is_some() {
                Some(node_uuid.clone())
            } else {
                None
            }
        }
        TunRouteTarget::Pool { pool_id } => inner.proxy_pools.select_online_node(pool_id, inner),
    }
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

/// Runs the userspace `smoltcp` L3 router event loop until `stop_rx` signals `true` or `in_rx` closes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_tun_stack(
    inner: Arc<ControllerInner>,
    iface_name: String,
    local_ip: Ipv4Addr,
    prefix: u8,
    mtu: u16,
    routes: Arc<TunRouteTable>,
    mut bridge: PacketBridge,
    metrics: Arc<TunMetrics>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let start = StdInstant::now();
    let now_smol =
        |s: StdInstant| -> SmolInstant { SmolInstant::from_micros(s.elapsed().as_micros() as i64) };

    let mut phy = MemoryPhy::new(mtu as usize);
    let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
    let mut seed_bytes = [0u8; 8];
    let _ = undertow_transport::fill_random(&mut seed_bytes);
    cfg.random_seed = u64::from_le_bytes(seed_bytes);
    let mut iface = Interface::new(cfg, &mut phy, now_smol(start));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_ip), prefix));
        let _ = addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            64,
        )));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(local_ip);
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<FlowKey, ActiveTcpFlow> = HashMap::new();
    let mut udp_sessions: HashMap<(Ipv4Addr, u16, String), ActiveUdpSession> = HashMap::new();
    let wake = Arc::new(Notify::new());

    loop {
        if *stop_rx.borrow() {
            break;
        }

        while let Ok(pkt) = bridge.in_rx.try_recv() {
            handle_inbound_ip_packet(
                &inner,
                &iface_name,
                &routes,
                &metrics,
                &mut phy,
                &mut sockets,
                &mut tcp_flows,
                &mut udp_sessions,
                &bridge.out_tx,
                &wake,
                &stop_rx,
                pkt,
            );
        }

        for _ in 0..8 {
            let ts = now_smol(start);
            iface.poll(ts, &mut phy, &mut sockets);
            let progressed = pump_tcp_flows(&mut sockets, &mut tcp_flows, &metrics);
            flush_phy_tx(&mut phy, &bridge.out_tx, &metrics);
            if !progressed && phy.rx_queue.is_empty() {
                break;
            }
        }

        let now_std = StdInstant::now();
        udp_sessions.retain(|_, s| {
            !s.tx.is_closed() && now_std.saturating_duration_since(s.last_used) < UDP_SESSION_IDLE
        });
        metrics
            .active_udp
            .store(udp_sessions.len() as u64, Ordering::Relaxed);

        let delay = iface
            .poll_delay(now_smol(start), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(50)))
            .unwrap_or(Duration::from_millis(50));

        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = bridge.in_rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        handle_inbound_ip_packet(
                            &inner,
                            &iface_name,
                            &routes,
                            &metrics,
                            &mut phy,
                            &mut sockets,
                            &mut tcp_flows,
                            &mut udp_sessions,
                            &bridge.out_tx,
                            &wake,
                            &stop_rx,
                            pkt,
                        );
                    }
                    None => break,
                }
            }
            _ = wake.notified() => {}
            _ = tokio::time::sleep(delay) => {}
        }
    }

    metrics.active_tcp.store(0, Ordering::Relaxed);
    metrics.active_udp.store(0, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_ip_packet(
    inner: &Arc<ControllerInner>,
    iface_name: &str,
    routes: &TunRouteTable,
    metrics: &Arc<TunMetrics>,
    phy: &mut MemoryPhy,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, ActiveTcpFlow>,
    udp_sessions: &mut HashMap<(Ipv4Addr, u16, String), ActiveUdpSession>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    wake: &Arc<Notify>,
    stop_rx: &watch::Receiver<bool>,
    pkt: Vec<u8>,
) {
    if pkt.is_empty() {
        return;
    }
    metrics.rx_packets.fetch_add(1, Ordering::Relaxed);
    metrics
        .rx_bytes
        .fetch_add(pkt.len() as u64, Ordering::Relaxed);

    match IpVersion::of_packet(&pkt) {
        Ok(IpVersion::Ipv4) => {
            let Ok(ip4) = Ipv4Packet::new_checked(&pkt) else {
                return;
            };
            let src_v4 = ip4.src_addr();
            let dst_v4 = ip4.dst_addr();
            match ip4.next_header() {
                IpProtocol::Tcp => {
                    let Ok(tcp) = TcpPacket::new_checked(ip4.payload()) else {
                        return;
                    };
                    maybe_accept_tcp_syn(
                        inner,
                        iface_name,
                        routes,
                        metrics,
                        sockets,
                        tcp_flows,
                        wake,
                        stop_rx,
                        IpAddr::V4(src_v4),
                        tcp.src_port(),
                        IpAddr::V4(dst_v4),
                        tcp.dst_port(),
                        tcp.syn() && !tcp.ack(),
                    );
                    phy.rx_queue.push_back(pkt);
                }
                IpProtocol::Udp => {
                    let Ok(udp) = UdpPacket::new_checked(ip4.payload()) else {
                        return;
                    };
                    handle_ipv4_udp(
                        inner,
                        iface_name,
                        routes,
                        metrics,
                        udp_sessions,
                        out_tx,
                        stop_rx,
                        src_v4,
                        udp.src_port(),
                        dst_v4,
                        udp.dst_port(),
                        udp.payload().to_vec(),
                    );
                }
                _ => {}
            }
        }
        Ok(IpVersion::Ipv6) => {
            let Ok(ip6) = Ipv6Packet::new_checked(&pkt) else {
                return;
            };
            let src_v6 = ip6.src_addr();
            let dst_v6 = ip6.dst_addr();
            if ip6.next_header() == IpProtocol::Tcp {
                let Ok(tcp) = TcpPacket::new_checked(ip6.payload()) else {
                    return;
                };
                maybe_accept_tcp_syn(
                    inner,
                    iface_name,
                    routes,
                    metrics,
                    sockets,
                    tcp_flows,
                    wake,
                    stop_rx,
                    IpAddr::V6(src_v6),
                    tcp.src_port(),
                    IpAddr::V6(dst_v6),
                    tcp.dst_port(),
                    tcp.syn() && !tcp.ack(),
                );
                phy.rx_queue.push_back(pkt);
            }
        }
        Err(_) => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_accept_tcp_syn(
    inner: &Arc<ControllerInner>,
    iface_name: &str,
    routes: &TunRouteTable,
    metrics: &Arc<TunMetrics>,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, ActiveTcpFlow>,
    wake: &Arc<Notify>,
    stop_rx: &watch::Receiver<bool>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    is_syn: bool,
) {
    if !is_syn {
        return;
    }
    let key = FlowKey {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
    };
    if tcp_flows.contains_key(&key) || tcp_flows.len() >= MAX_TUN_TCP_CONNS {
        return;
    }
    let Some(target) = routes.match_ip(dst_ip) else {
        metrics.unrouted_drops.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if let Err(reason) = inner.proxy_acl.check_target(&dst_ip.to_string(), dst_port) {
        metrics.acl_denied.fetch_add(1, Ordering::Relaxed);
        inner.audit_event(
            AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                .with_subject(format!("{dst_ip}:{dst_port}"))
                .with_detail(&format!("tun_tcp_acl:{iface_name}:{reason}")),
        );
        return;
    }
    let Some(node_uuid) = resolve_target_node(inner, &target) else {
        metrics.unrouted_drops.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let mut sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; TCP_RING_BYTES]),
        TcpSocketBuffer::new(vec![0u8; TCP_RING_BYTES]),
    );
    // Bound half-open SYN floods and idle/stalled flows so socket slots cannot leak indefinitely.
    sock.set_timeout(Some(SmolDuration::from_secs(30)));
    sock.set_keep_alive(Some(SmolDuration::from_secs(15)));
    let ep = IpListenEndpoint {
        addr: Some(to_smol_ip(dst_ip)),
        port: dst_port,
    };
    if sock.listen(ep).is_err() {
        return;
    }
    let handle = sockets.add(sock);
    let (up_tx, up_rx) = mpsc::channel::<Bytes>(128);
    let (down_tx, down_rx) = mpsc::channel::<Bytes>(128);

    tcp_flows.insert(
        key,
        ActiveTcpFlow {
            key,
            handle,
            up_tx: Some(up_tx),
            down_rx,
            pending_down: Vec::new(),
            down_pos: 0,
            remote_closed: false,
        },
    );
    metrics.total_tcp.fetch_add(1, Ordering::Relaxed);
    metrics
        .active_tcp
        .store(tcp_flows.len() as u64, Ordering::Relaxed);

    tokio::spawn(drive_tun_tcp_bridge(
        inner.clone(),
        node_uuid,
        dst_ip,
        dst_port,
        up_rx,
        down_tx,
        wake.clone(),
        stop_rx.clone(),
    ));
}

fn pump_tcp_flows(
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, ActiveTcpFlow>,
    metrics: &TunMetrics,
) -> bool {
    let mut progressed = false;
    let mut dead_keys = Vec::new();

    for flow in tcp_flows.values_mut() {
        let sock = sockets.get_mut::<TcpSocket>(flow.handle);

        if sock.can_recv() {
            let mut up_closed = false;
            if let Some(ref up_tx) = flow.up_tx {
                let mut sent_any = false;
                let _ = sock.recv(|data| {
                    if data.is_empty() {
                        return (0, ());
                    }
                    let take = data.len().min(16_384);
                    match up_tx.try_send(Bytes::copy_from_slice(&data[..take])) {
                        Ok(()) => {
                            sent_any = true;
                            (take, ())
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => (0, ()),
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            up_closed = true;
                            (0, ())
                        }
                    }
                });
                if sent_any {
                    progressed = true;
                }
            }
            if up_closed {
                flow.up_tx.take();
                flow.remote_closed = true;
                progressed = true;
            }
        }
        if matches!(
            sock.state(),
            TcpState::CloseWait
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait
                | TcpState::Closed
        ) && flow.up_tx.is_some()
        {
            flow.up_tx.take();
            progressed = true;
        }

        if flow.down_pos >= flow.pending_down.len() && !flow.remote_closed {
            match flow.down_rx.try_recv() {
                Ok(chunk) => {
                    flow.pending_down = chunk.to_vec();
                    flow.down_pos = 0;
                    progressed = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    flow.remote_closed = true;
                    progressed = true;
                }
            }
        }

        if flow.down_pos < flow.pending_down.len() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&flow.pending_down[flow.down_pos..]) {
                if n > 0 {
                    flow.down_pos += n;
                    progressed = true;
                    if flow.down_pos >= flow.pending_down.len() {
                        flow.pending_down.clear();
                        flow.down_pos = 0;
                    }
                }
            }
        }

        if flow.remote_closed && flow.down_pos >= flow.pending_down.len() {
            if sock.state() == TcpState::SynReceived {
                sock.abort();
                progressed = true;
            } else if sock.may_send() {
                sock.close();
                progressed = true;
            } else if flow.up_tx.is_none() && sock.state() == TcpState::FinWait2 {
                sock.abort();
                progressed = true;
            }
        }

        if !sock.is_active() {
            dead_keys.push(flow.key);
        }
    }

    for k in dead_keys {
        if let Some(flow) = tcp_flows.remove(&k) {
            sockets.remove(flow.handle);
        }
    }
    metrics
        .active_tcp
        .store(tcp_flows.len() as u64, Ordering::Relaxed);
    progressed
}

fn flush_phy_tx(phy: &mut MemoryPhy, out_tx: &mpsc::Sender<Vec<u8>>, metrics: &TunMetrics) {
    // Non-blocking L3 packet transmit: drop under TX backpressure rather than stalling the stack.
    while let Some(pkt) = phy.tx_queue.pop_front() {
        let len = pkt.len() as u64;
        if out_tx.try_send(pkt).is_ok() {
            metrics.tx_packets.fetch_add(1, Ordering::Relaxed);
            metrics.tx_bytes.fetch_add(len, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_tun_tcp_bridge(
    inner: Arc<ControllerInner>,
    node_uuid: String,
    dst_ip: IpAddr,
    dst_port: u16,
    mut up_rx: mpsc::Receiver<Bytes>,
    down_tx: mpsc::Sender<Bytes>,
    wake: Arc<Notify>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let Some((route, tx)) = inner.route_and_sender(&node_uuid) else {
        wake.notify_one();
        return;
    };
    let Ok(addr_bytes) = encode_socks_addr(&dst_ip.to_string(), dst_port) else {
        wake.notify_one();
        return;
    };
    let (node_user, node_pass) = inner.socks.node_wire_creds(&node_uuid);
    let seq = inner.next_global_seq();
    let rx = inner.socks_tcp_mux.register_stream(seq, &node_uuid, 1024);
    let mut close_rx = inner.socks_tcp_mux.close_watch(seq);
    inner.fin_tracker.register(seq);
    inner.socks.bind_seq(
        seq,
        node_uuid.clone(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
    );

    let established = drive_node_socks5_request(
        &tx,
        rx,
        &node_uuid,
        &route,
        seq,
        &node_user,
        &node_pass,
        0x01,
        &addr_bytes,
        &inner.fin_tracker,
    )
    .await;

    let (mut node_rx, leftover) = match established {
        Ok((rx, leftover, reply)) if reply.get(1).copied().unwrap_or(1) == 0x00 => (rx, leftover),
        _ => {
            cleanup_tun_seq(&inner, seq, &node_uuid, &route, &tx).await;
            wake.notify_one();
            return;
        }
    };

    if !leftover.is_empty() {
        if down_tx.send(leftover).await.is_err() {
            cleanup_tun_seq(&inner, seq, &node_uuid, &route, &tx).await;
            wake.notify_one();
            return;
        }
        wake.notify_one();
    }

    loop {
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = async {
                if let Some(w) = close_rx.as_mut() {
                    undertow_core::wait_closed(w).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            maybe_down = node_rx.recv() => {
                match maybe_down {
                    Some(data) => {
                        if down_tx.send(data).await.is_err() {
                            break;
                        }
                        wake.notify_one();
                    }
                    None => break,
                }
            }
            maybe_up = up_rx.recv() => {
                match maybe_up {
                    Some(data) => {
                        let Ok(hdr) = Header::new(
                            CONTROLLER_UUID,
                            &node_uuid,
                            undertow_protocol::msg_type::SOCKS_TCP_DATA,
                            route.clone(),
                        ) else {
                            break;
                        };
                        if tx.send_message(hdr, &Message::SocksTcpData { seq, data }).await.is_err() {
                            break;
                        }
                        inner.fin_tracker.mark_remote_started(seq);
                    }
                    None => break,
                }
            }
        }
    }

    cleanup_tun_seq(&inner, seq, &node_uuid, &route, &tx).await;
    drop(down_tx);
    wake.notify_one();
}

pub(super) async fn cleanup_tun_seq(
    inner: &ControllerInner,
    seq: u64,
    node_uuid: &str,
    route: &str,
    tx: &undertow_transport::channel::FrameSender,
) {
    inner.socks_tcp_mux.remove(seq);
    if inner.fin_tracker.bridge_exit_claim_fin(seq) {
        if let Ok(hdr) = Header::new(
            CONTROLLER_UUID,
            node_uuid,
            undertow_protocol::msg_type::SOCKS_TCP_FIN,
            route.to_string(),
        ) {
            let _ = tx.send_message(hdr, &Message::SocksTcpFin { seq }).await;
        }
    }
    inner.socks.unbind_seq_and_abort_udp(seq);
}
