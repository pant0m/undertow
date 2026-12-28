//! Controller-side L3 TUN IPv4 UDP NAT bridging raw UDP datagrams over Undertow `SocksUdpData`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
use tokio::sync::{mpsc, watch};
use undertow_protocol::{socks5, Message};

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::http_proxy::drive_node_socks5_request;

use super::routes::TunRouteTable;
use super::stack::{cleanup_tun_seq, resolve_target_node, TunMetrics};

const MAX_TUN_UDP_SESSIONS: usize = 256;
pub(super) const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);

pub(super) struct ActiveUdpSession {
    pub tx: mpsc::Sender<(SocketAddr, Bytes)>,
    pub last_used: StdInstant,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_ipv4_udp(
    inner: &Arc<ControllerInner>,
    iface_name: &str,
    routes: &TunRouteTable,
    metrics: &Arc<TunMetrics>,
    udp_sessions: &mut HashMap<(Ipv4Addr, u16, String), ActiveUdpSession>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    stop_rx: &watch::Receiver<bool>,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: Vec<u8>,
) {
    let Some(target) = routes.match_ip(IpAddr::V4(dst_ip)) else {
        metrics.unrouted_drops.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if let Err(reason) = inner.proxy_acl.check_target(&dst_ip.to_string(), dst_port) {
        metrics.acl_denied.fetch_add(1, Ordering::Relaxed);
        inner.audit_event(
            AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                .with_subject(format!("{dst_ip}:{dst_port}"))
                .with_detail(&format!("tun_udp_acl:{iface_name}:{reason}")),
        );
        return;
    }
    let Some(node_uuid) = resolve_target_node(inner, &target) else {
        metrics.unrouted_drops.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let key = (src_ip, src_port, node_uuid.clone());
    if let Some(sess) = udp_sessions.get_mut(&key) {
        if !sess.tx.is_closed() {
            sess.last_used = StdInstant::now();
            let _ = sess.tx.try_send((
                SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                Bytes::from(payload),
            ));
            return;
        }
        // Task exited (node disconnect / setup failure / idle timeout) -> evict and respawn cleanly.
        udp_sessions.remove(&key);
    }
    if udp_sessions.len() >= MAX_TUN_UDP_SESSIONS {
        return;
    }

    let (tx, rx) = mpsc::channel::<(SocketAddr, Bytes)>(64);
    let _ = tx.try_send((
        SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
        Bytes::from(payload),
    ));
    udp_sessions.insert(
        key,
        ActiveUdpSession {
            tx,
            last_used: StdInstant::now(),
        },
    );
    metrics
        .active_udp
        .store(udp_sessions.len() as u64, Ordering::Relaxed);

    tokio::spawn(drive_tun_udp_session(
        inner.clone(),
        node_uuid,
        src_ip,
        src_port,
        rx,
        out_tx.clone(),
        metrics.clone(),
        stop_rx.clone(),
    ));
}

#[allow(clippy::too_many_arguments)]
async fn drive_tun_udp_session(
    inner: Arc<ControllerInner>,
    node_uuid: String,
    client_ip: Ipv4Addr,
    client_port: u16,
    mut out_dgram_rx: mpsc::Receiver<(SocketAddr, Bytes)>,
    tun_out_tx: mpsc::Sender<Vec<u8>>,
    metrics: Arc<TunMetrics>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let Some((route, tx)) = inner.route_and_sender(&node_uuid) else {
        return;
    };
    let (node_user, node_pass) = inner.socks.node_wire_creds(&node_uuid);
    let seq = inner.next_global_seq();
    let rx = inner.socks_tcp_mux.register_stream(seq, &node_uuid, 128);
    let mut close_rx = inner.socks_tcp_mux.close_watch(seq);
    let (udp_in_tx, mut udp_in_rx) = mpsc::channel::<Bytes>(128);
    inner.fin_tracker.register(seq);
    inner
        .socks
        .bind_seq(seq, node_uuid.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST), None);
    inner.socks.install_virtual_udp_sink(seq, udp_in_tx);

    let zero_addr = [0x01u8, 0, 0, 0, 0, 0, 0];
    let _tcp_control_rx = match drive_node_socks5_request(
        &tx,
        rx,
        &node_uuid,
        &route,
        seq,
        &node_user,
        &node_pass,
        0x03, // CMD_UDP_ASSOCIATE
        &zero_addr,
        &inner.fin_tracker,
    )
    .await
    {
        Ok((tcp_rx, _, reply)) if reply.get(1).copied().unwrap_or(1) == 0x00 => tcp_rx,
        _ => {
            cleanup_tun_seq(&inner, seq, &node_uuid, &route, &tx).await;
            return;
        }
    };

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
            maybe_out = tokio::time::timeout(UDP_SESSION_IDLE, out_dgram_rx.recv()) => {
                match maybe_out {
                    Ok(Some((dst, payload))) => {
                        if let Ok(dgram) = socks5::encode_udp_datagram(
                            &socks5::SocksAddr::from_socket_addr(dst),
                            &payload,
                        ) {
                            if inner
                                .send_to_node(
                                    &node_uuid,
                                    &Message::SocksUdpData {
                                        seq,
                                        data: Bytes::from(dgram),
                                    },
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
            maybe_in = udp_in_rx.recv() => {
                match maybe_in {
                    Some(dgram) => {
                        if let Ok((src_socks, payload)) = socks5::decode_udp_datagram(&dgram) {
                            let parsed_v4 = match src_socks.host_string().parse::<IpAddr>() {
                                Ok(IpAddr::V4(v4)) => Some(v4),
                                Ok(IpAddr::V6(v6)) => v6.to_ipv4_mapped(),
                                Err(_) => None,
                            };
                            if let Some(remote_v4) = parsed_v4 {
                                if let Some(raw_ip) = build_ipv4_udp_packet(
                                    remote_v4,
                                    src_socks.port,
                                    client_ip,
                                    client_port,
                                    payload,
                                ) {
                                    let len = raw_ip.len() as u64;
                                    if tun_out_tx.try_send(raw_ip).is_ok() {
                                        metrics.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        metrics.tx_bytes.fetch_add(len, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }

    cleanup_tun_seq(&inner, seq, &node_uuid, &route, &tx).await;
}

/// Encapsulates a UDP payload into a complete IPv4 + UDP packet with valid RFC 791/768 checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > 65_000 {
        return None;
    }
    let src_addr = IpAddress::Ipv4(src_ip);
    let dst_addr = IpAddress::Ipv4(dst_ip);
    let udp_repr = UdpRepr {
        src_port,
        dst_port,
    };
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + payload.len(),
        hop_limit: 64,
    };
    let total_len = ip_repr.buffer_len() + udp_repr.header_len() + payload.len();
    let mut buf = vec![0u8; total_len];
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &src_addr,
        &dst_addr,
        payload.len(),
        |b| b.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    Some(buf)
}
