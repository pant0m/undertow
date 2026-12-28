use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tracing::debug;
use undertow_core::TunnelMetrics;
use undertow_protocol::Message;

use crate::app::ControllerInner;
use crate::config::SocksServiceInfo;

use super::common::{
    bridge_local_tcp, local_ip_of, normalize_local_bind, spawn_managed_listener, AckKind,
    BridgeParams, ServiceStopper, StreamKind,
};

struct SocksServiceEntry {
    local_addr: SocketAddr,
    username: String,
    password: String,
    stopper: Option<ServiceStopper>,
    seqs: Arc<Mutex<HashSet<u64>>>,
    metrics: Arc<TunnelMetrics>,
}

struct UdpRelayEntry {
    tx: mpsc::Sender<Bytes>,
    abort: Option<tokio::task::AbortHandle>,
    is_virtual: bool,
}

/// Cohesive owner of controller-side local SOCKS5 listeners, TCP seq ownership, and UDP relays.
#[derive(Default)]
pub(crate) struct SocksRegistry {
    op_lock: tokio::sync::Mutex<()>,
    services: Mutex<HashMap<String, SocksServiceEntry>>,
    /// Tracks the last SOCKS5 credentials pushed to each live node via `SocksStart`.
    /// Cleared only when the node actually disconnects so proxy pools / TUN streams
    /// keep authenticating cleanly even after a single-node `socks_stop`.
    last_node_creds: Mutex<HashMap<String, (String, String)>>,
    seq_owner: Mutex<HashMap<u64, String>>,
    seq_local_ip: Mutex<HashMap<u64, IpAddr>>,
    seq_peer_ip: Mutex<HashMap<u64, IpAddr>>,
    udp_relays: Mutex<HashMap<u64, UdpRelayEntry>>,
}

impl SocksRegistry {
    pub fn active_nodes(&self) -> Vec<String> {
        self.services.lock().unwrap().keys().cloned().collect()
    }

    fn ensure_not_running(&self, node_uuid: &str) -> anyhow::Result<()> {
        let services = self.services.lock().unwrap();
        anyhow::ensure!(
            !services.contains_key(node_uuid),
            "Socks has already running on current node! Use 'stopsocks' to stop the old one"
        );
        Ok(())
    }

    fn insert_service(&self, node_uuid: String, entry: SocksServiceEntry) {
        self.last_node_creds.lock().unwrap().insert(
            node_uuid.clone(),
            (entry.username.clone(), entry.password.clone()),
        );
        self.services.lock().unwrap().insert(node_uuid, entry);
    }

    pub(crate) fn node_wire_creds(&self, node_uuid: &str) -> (String, String) {
        if let Some(entry) = self.services.lock().unwrap().get(node_uuid) {
            return (entry.username.clone(), entry.password.clone());
        }
        self.last_node_creds
            .lock()
            .unwrap()
            .get(node_uuid)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn clear_node_wire_creds(&self, node_uuid: &str) {
        self.last_node_creds.lock().unwrap().remove(node_uuid);
    }

    fn remove_service(&self, node_uuid: &str) -> Option<SocksServiceEntry> {
        self.services.lock().unwrap().remove(node_uuid)
    }

    pub(crate) fn bind_seq(
        &self,
        seq: u64,
        node_uuid: String,
        local_ip: IpAddr,
        peer_ip: Option<IpAddr>,
    ) {
        self.seq_owner.lock().unwrap().insert(seq, node_uuid);
        self.seq_local_ip.lock().unwrap().insert(seq, local_ip);
        if let Some(pip) = peer_ip {
            self.seq_peer_ip.lock().unwrap().insert(seq, pip);
        }
    }

    pub(crate) fn unbind_seq_and_abort_udp(&self, seq: u64) {
        self.seq_owner.lock().unwrap().remove(&seq);
        self.seq_local_ip.lock().unwrap().remove(&seq);
        self.seq_peer_ip.lock().unwrap().remove(&seq);
        if let Some(udp) = self.udp_relays.lock().unwrap().remove(&seq) {
            if let Some(abort) = udp.abort {
                abort.abort();
            }
        }
    }

    fn owner_and_ips(&self, seq: u64) -> Option<(String, IpAddr, Option<IpAddr>)> {
        let owner = self.seq_owner.lock().unwrap().get(&seq).cloned()?;
        let ip = self
            .seq_local_ip
            .lock()
            .unwrap()
            .get(&seq)
            .copied()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let peer_ip = self.seq_peer_ip.lock().unwrap().get(&seq).copied();
        Some((owner, ip, peer_ip))
    }

    pub fn is_seq_owned_by(&self, seq: u64, sender_uuid: &str) -> bool {
        self.seq_owner
            .lock()
            .unwrap()
            .get(&seq)
            .is_some_and(|owner| owner == sender_uuid)
    }

    fn install_udp_relay(&self, seq: u64, entry: UdpRelayEntry) {
        if let Some(old) = self.udp_relays.lock().unwrap().insert(seq, entry) {
            if let Some(abort) = old.abort {
                abort.abort();
            }
        }
    }

    /// Registers an in-memory UDP sink (used by controller-side TUN UDP NAT) so `UdpAssStart`
    /// completes without binding a local OS UDP port.
    #[cfg(feature = "tun")]
    pub(crate) fn install_virtual_udp_sink(&self, seq: u64, tx: mpsc::Sender<Bytes>) {
        self.install_udp_relay(
            seq,
            UdpRelayEntry {
                tx,
                abort: None,
                is_virtual: true,
            },
        );
    }

    fn has_virtual_udp_sink(&self, seq: u64) -> bool {
        self.udp_relays
            .lock()
            .unwrap()
            .get(&seq)
            .is_some_and(|e| e.is_virtual)
    }

    fn udp_sender(&self, seq: u64) -> Option<mpsc::Sender<Bytes>> {
        self.udp_relays
            .lock()
            .unwrap()
            .get(&seq)
            .map(|e| e.tx.clone())
    }

    pub fn clear_all_relays_and_seqs(&self) {
        let relays: Vec<UdpRelayEntry> = self
            .udp_relays
            .lock()
            .unwrap()
            .drain()
            .map(|(_, e)| e)
            .collect();
        for relay in relays {
            if let Some(abort) = relay.abort {
                abort.abort();
            }
        }
        self.seq_owner.lock().unwrap().clear();
        self.seq_local_ip.lock().unwrap().clear();
        self.seq_peer_ip.lock().unwrap().clear();
        self.last_node_creds.lock().unwrap().clear();
    }

    pub fn info(&self, node_uuid: &str) -> Option<SocksServiceInfo> {
        let services = self.services.lock().unwrap();
        let entry = services.get(node_uuid)?;
        let active_conns = entry.seqs.lock().unwrap().len();
        Some(SocksServiceInfo {
            node_uuid: node_uuid.to_string(),
            listen_addr: entry.local_addr,
            username: entry.username.clone(),
            password: entry.password.clone(),
            active_conns,
            metrics: entry.metrics.snapshot(),
        })
    }

    pub fn all_info(&self) -> Vec<SocksServiceInfo> {
        let mut out: Vec<SocksServiceInfo> = self
            .active_nodes()
            .iter()
            .filter_map(|u| self.info(u))
            .collect();
        out.sort_by_key(|s| s.listen_addr.port());
        out
    }
}

pub(crate) async fn start_socks(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    bind_spec: &str,
    username: &str,
    password: &str,
) -> anyhow::Result<SocketAddr> {
    let _op = inner.socks.op_lock.lock().await;
    inner.ensure_node_online(node_uuid)?;
    inner.socks.ensure_not_running(node_uuid)?;

    let bind_addr = normalize_local_bind(bind_spec)?;
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind local socks listener on {bind_addr}"))?;

    let ready_rx = inner.acks.register(AckKind::SocksReady, node_uuid);
    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::SocksStart {
                username: username.to_string(),
                password: password.to_string(),
            },
        )
        .await
    {
        inner
            .acks
            .cancel_ticket(AckKind::SocksReady, node_uuid, ready_rx);
        return Err(e).context("failed to send SOCKSSTART to node");
    }

    if !inner
        .acks
        .await_ack(
            AckKind::SocksReady,
            node_uuid,
            ready_rx,
            Duration::from_secs(15),
        )
        .await
    {
        anyhow::bail!(
            "fail to start socks on node {node_uuid} (agent not ready or already running)"
        );
    }
    inner.ensure_node_online(node_uuid)?;

    let seqs: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
    let metrics = TunnelMetrics::new();
    let seqs_for_cb = seqs.clone();
    let metrics_for_cb = metrics.clone();
    let inner_cb = inner.clone();
    let node_for_cb = node_uuid.to_string();
    let user_for_cb = username.to_string();
    let pass_for_cb = password.to_string();

    let (local_addr, stopper) = spawn_managed_listener(
        listener,
        Arc::new(move |conn| {
            let inner = inner_cb.clone();
            let node_uuid = node_for_cb.clone();
            let seqs = seqs_for_cb.clone();
            let metrics = metrics_for_cb.clone();
            let username = user_for_cb.clone();
            let password = pass_for_cb.clone();
            tokio::spawn(async move {
                let mut user_traffic = None;
                if let Ok(peer) = conn.peer_addr() {
                    match inner.allowlist.authorize_and_owner(peer.ip()) {
                        Ok(Some(owner)) => {
                            inner.allowlist.record_conn_open(&owner, peer.ip());
                            user_traffic = Some((inner.allowlist.clone(), owner));
                        }
                        Ok(None) => {}
                        Err(()) => {
                            inner.audit_event(
                                crate::audit::AuditEvent::new(
                                    crate::audit::AuditAction::PolicyDenied,
                                    crate::audit::AuditOutcome::Denied,
                                )
                                .with_subject(peer.ip().to_string())
                                .with_detail("socks_allowlist_denied"),
                            );
                            return;
                        }
                    }
                }
                let peer_ip = conn.peer_addr().ok().map(|p| p.ip());
                let local_ip = local_ip_of(&conn);
                let seq = inner.next_global_seq();
                let rx = inner.socks_tcp_mux.register_stream(seq, &node_uuid, 1024);
                let close_rx = inner.socks_tcp_mux.close_watch(seq);
                inner.fin_tracker.register(seq);
                seqs.lock().unwrap().insert(seq);
                inner
                    .socks
                    .bind_seq(seq, node_uuid.clone(), local_ip, peer_ip);
                metrics.on_open();

                let Some((route, tx)) = inner.route_and_sender(&node_uuid) else {
                    inner.socks_tcp_mux.remove(seq);
                    inner.fin_tracker.bridge_exit_claim_fin(seq);
                    metrics.on_close();
                    if let Some((reg, owner)) = &user_traffic {
                        reg.record_conn_close(owner);
                    }
                    seqs.lock().unwrap().remove(&seq);
                    inner.socks.unbind_seq_and_abort_udp(seq);
                    return;
                };

                // Peek first byte: 0x05 -> SOCKS5 (direct or ACL-inspected), ASCII -> HTTP CONNECT / HTTP proxy.
                let mut first = [0u8; 1];
                let peek_res =
                    tokio::time::timeout(Duration::from_secs(10), conn.peek(&mut first)).await;
                let first_byte = match peek_res {
                    Ok(Ok(1)) => first[0],
                    _ => {
                        inner.socks_tcp_mux.remove(seq);
                        inner.fin_tracker.bridge_exit_claim_fin(seq);
                        metrics.on_close();
                        if let Some((reg, owner)) = &user_traffic {
                            reg.record_conn_close(owner);
                        }
                        seqs.lock().unwrap().remove(&seq);
                        inner.socks.unbind_seq_and_abort_udp(seq);
                        return;
                    }
                };

                let inspect_socks =
                    inner.proxy_acl.is_enabled() || inner.proxy_accounts.has_active_accounts();
                let negotiated = if super::http_proxy::looks_like_http(first_byte) {
                    super::http_proxy::negotiate_http_proxy(
                        &inner, conn, &tx, rx, &node_uuid, &route, seq, &username, &password,
                    )
                    .await
                } else if first_byte == 0x05 && inspect_socks {
                    super::http_proxy::negotiate_acl_socks5(
                        &inner, conn, &tx, rx, &node_uuid, &route, seq, &username, &password,
                    )
                    .await
                } else if inspect_socks {
                    None
                } else {
                    Some((conn, rx, Bytes::new(), Bytes::new(), false, None))
                };

                if let Some((conn, rx, pre_rx, pre_tx, client_tx_closed, account_lease)) =
                    negotiated
                {
                    let inner_for_acct = account_lease.map(|l| (inner.clone(), l));
                    bridge_local_tcp(
                        conn,
                        rx,
                        close_rx,
                        BridgeParams {
                            seq,
                            node_uuid: node_uuid.clone(),
                            route,
                            kind: StreamKind::SocksTcp,
                            tx,
                            mux: inner.socks_tcp_mux.clone(),
                            metrics: metrics.clone(),
                            fin_tracker: inner.fin_tracker.clone(),
                            initial_rx_to_client: pre_rx,
                            initial_tx_to_node: pre_tx,
                            client_tx_closed,
                            user_traffic,
                            account_lease: inner_for_acct,
                        },
                    )
                    .await;
                } else {
                    inner.socks_tcp_mux.remove(seq);
                    if inner.fin_tracker.bridge_exit_claim_fin(seq) {
                        if let Ok(hdr) = undertow_protocol::Header::new(
                            undertow_protocol::CONTROLLER_UUID,
                            &node_uuid,
                            undertow_protocol::msg_type::SOCKS_TCP_FIN,
                            route,
                        ) {
                            let _ = tx.send_message(hdr, &Message::SocksTcpFin { seq }).await;
                        }
                    }
                    metrics.on_close();
                    if let Some((reg, owner)) = &user_traffic {
                        reg.record_conn_close(owner);
                    }
                }

                seqs.lock().unwrap().remove(&seq);
                inner.socks.unbind_seq_and_abort_udp(seq);
            });
        }),
    );

    inner.socks.insert_service(
        node_uuid.to_string(),
        SocksServiceEntry {
            local_addr,
            username: username.to_string(),
            password: password.to_string(),
            stopper: Some(stopper),
            seqs,
            metrics,
        },
    );
    inner.bump_epoch();
    inner.audit_event(
        crate::audit::AuditEvent::new(
            crate::audit::AuditAction::TunnelOpened,
            crate::audit::AuditOutcome::Success,
        )
        .with_subject(format!("socks:{node_uuid}"))
        .with_detail(&format!(
            "listen={local_addr} auth={}",
            !username.is_empty()
        )),
    );
    Ok(local_addr)
}

pub(crate) async fn stop_socks(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
) -> anyhow::Result<bool> {
    let _op = inner.socks.op_lock.lock().await;
    stop_socks_inner(inner, node_uuid).await
}

pub(crate) async fn stop_socks_inner(
    inner: &ControllerInner,
    node_uuid: &str,
) -> anyhow::Result<bool> {
    let Some(mut entry) = inner.socks.remove_service(node_uuid) else {
        return Ok(false);
    };

    if let Some(stopper) = entry.stopper.take() {
        stopper.stop().await;
    }

    let seqs: Vec<u64> = entry.seqs.lock().unwrap().drain().collect();
    for seq in seqs {
        if inner.fin_tracker.claim_fin(seq) {
            let _ = inner
                .send_to_node(node_uuid, &Message::SocksTcpFin { seq })
                .await;
        }
        inner.socks_tcp_mux.remove(seq);
        inner.socks.unbind_seq_and_abort_udp(seq);
    }
    inner.socks_tcp_mux.remove_by_node(node_uuid);
    inner.bump_epoch();
    inner.audit_event(
        crate::audit::AuditEvent::new(
            crate::audit::AuditAction::TunnelClosed,
            crate::audit::AuditOutcome::Success,
        )
        .with_subject(format!("socks:{node_uuid}")),
    );
    Ok(true)
}

pub(crate) fn handle_udp_ass_start(inner: Arc<ControllerInner>, seq: u64, _source_addr: String) {
    tokio::spawn(async move {
        if let Err(e) = run_udp_ass_start(&inner, seq).await {
            debug!(seq, error = %e, "UDP associate relay setup failed");
        }
    });
}

async fn run_udp_ass_start(inner: &Arc<ControllerInner>, seq: u64) -> anyhow::Result<()> {
    let Some((node_uuid, local_ip, expected_peer_ip)) = inner.socks.owner_and_ips(seq) else {
        debug!(seq, "UDPASSSTART arrived for unknown TCP seq");
        return Ok(());
    };

    if inner.socks.has_virtual_udp_sink(seq) {
        inner
            .send_to_node(
                &node_uuid,
                &Message::UdpAssRes {
                    seq,
                    ok: 1,
                    addr: "127.0.0.1:1".to_string(),
                },
            )
            .await
            .context("failed to send virtual UDPASSRES to node")?;
        return Ok(());
    }

    let udp = match UdpSocket::bind(SocketAddr::new(local_ip, 0)).await {
        Ok(s) => s,
        Err(_) => {
            let _ = inner
                .send_to_node(
                    &node_uuid,
                    &Message::UdpAssRes {
                        seq,
                        ok: 0,
                        addr: String::new(),
                    },
                )
                .await;
            return Ok(());
        }
    };
    let bound_str = udp.local_addr()?.to_string();
    let (tx, mut rx) = mpsc::channel::<Bytes>(512);

    let inner_for_task = inner.clone();
    let node_for_task = node_uuid.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        let mut client_addr: Option<SocketAddr> = None;
        loop {
            tokio::select! {
                res = udp.recv_from(&mut buf) => {
                    match res {
                        Ok((n, from)) => {
                            // RFC 1928 §7 + P1-14: enforce source IP matches the authorized TCP control peer.
                            if let Some(exp_ip) = expected_peer_ip {
                                if from.ip() != exp_ip {
                                    continue;
                                }
                            }
                            if client_addr.is_none() {
                                client_addr = Some(from);
                            }
                            if inner_for_task.proxy_acl.is_enabled() {
                                // Fail-closed: drop truncated/malformed UDP headers when ACL is enabled.
                                if n <= 3 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                                    continue;
                                }
                                match undertow_protocol::socks5::SocksAddr::decode_from(&buf[3..n]) {
                                    Ok((dst, _)) => {
                                        let (host, port) = super::http_proxy::socks_addr_host_port(&dst);
                                        if let Err(reason) = inner_for_task.proxy_acl.check_target(&host, port) {
                                            inner_for_task.audit_event(
                                                crate::audit::AuditEvent::new(
                                                    crate::audit::AuditAction::PolicyDenied,
                                                    crate::audit::AuditOutcome::Denied,
                                                )
                                                .with_subject(format!("{host}:{port}"))
                                                .with_detail(&format!("socks5_udp_acl:{reason}")),
                                            );
                                            continue;
                                        }
                                    }
                                    Err(_) => continue,
                                }
                            }
                            if inner_for_task
                                .send_to_node(
                                    &node_for_task,
                                    &Message::SocksUdpData {
                                        seq,
                                        data: Bytes::copy_from_slice(&buf[..n]),
                                    },
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                maybe_dgram = rx.recv() => {
                    match maybe_dgram {
                        Some(data) => {
                            if let Some(ca) = client_addr {
                                let _ = udp.send_to(&data, ca).await;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    inner.socks.install_udp_relay(
        seq,
        UdpRelayEntry {
            tx,
            abort: Some(task.abort_handle()),
            is_virtual: false,
        },
    );

    inner
        .send_to_node(
            &node_uuid,
            &Message::UdpAssRes {
                seq,
                ok: 1,
                addr: bound_str,
            },
        )
        .await
        .context("failed to send UDPASSRES to node")?;
    Ok(())
}

pub(crate) fn handle_socks_udp_data(inner: &Arc<ControllerInner>, seq: u64, data: Bytes) {
    if let Some(tx) = inner.socks.udp_sender(seq) {
        let _ = tx.try_send(data);
    }
}

pub(crate) fn handle_socks_tcp_fin(inner: &Arc<ControllerInner>, seq: u64) {
    inner.fin_tracker.peer_fin(seq);
    inner.socks_tcp_mux.close_remote(seq);
    inner.socks.unbind_seq_and_abort_udp(seq);
}
