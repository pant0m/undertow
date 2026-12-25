use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::debug;
use undertow_core::TunnelMetrics;
use undertow_protocol::Message;

use crate::app::ControllerInner;
use crate::config::SocksServiceInfo;

use super::common::{
    bridge_local_tcp, local_ip_of, normalize_local_bind, spawn_managed_listener, BridgeParams,
    ServiceStopper, StreamKind,
};

pub struct SocksServiceEntry {
    pub local_addr: SocketAddr,
    pub username: String,
    pub password: String,
    pub stopper: Option<ServiceStopper>,
    pub seqs: Arc<Mutex<HashSet<u64>>>,
    pub metrics: Arc<TunnelMetrics>,
}

pub struct UdpRelayEntry {
    pub tx: mpsc::Sender<Bytes>,
    pub abort: tokio::task::AbortHandle,
}

pub async fn start_socks(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    bind_spec: &str,
    username: &str,
    password: &str,
) -> anyhow::Result<SocketAddr> {
    let _op = inner.socks_op_lock.lock().await;
    {
        let topo = inner.topology.read().unwrap();
        anyhow::ensure!(
            topo.node_by_uuid(node_uuid).is_some() && topo.get_route(node_uuid).is_some(),
            "node {node_uuid} is not online"
        );
    }
    {
        let services = inner.socks_services.lock().unwrap();
        anyhow::ensure!(
            !services.contains_key(node_uuid),
            "Socks has already running on current node! Use 'stopsocks' to stop the old one"
        );
    }

    let bind_addr = normalize_local_bind(bind_spec)?;
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind local socks listener on {bind_addr}"))?;

    // Register ack waiter BEFORE sending SocksStart to avoid fast reply race.
    let ready_rx = inner.socks_ready_acks.register(node_uuid);
    inner
        .send_to_node(
            node_uuid,
            &Message::SocksStart {
                username: username.to_string(),
                password: password.to_string(),
            },
        )
        .await
        .context("failed to send SOCKSSTART to node")?;

    let ready = match timeout(Duration::from_secs(15), ready_rx).await {
        Ok(Ok(ok)) => ok,
        _ => {
            inner.socks_ready_acks.cancel(node_uuid);
            false
        }
    };
    if !ready {
        anyhow::bail!(
            "fail to start socks on node {node_uuid} (agent not ready or already running)"
        );
    }

    let seqs: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
    let metrics = TunnelMetrics::new();
    let seqs_for_cb = seqs.clone();
    let metrics_for_cb = metrics.clone();
    let inner_cb = inner.clone();
    let node_for_cb = node_uuid.to_string();

    let (local_addr, stopper) = spawn_managed_listener(
        listener,
        Arc::new(move |conn| {
            let inner = inner_cb.clone();
            let node_uuid = node_for_cb.clone();
            let seqs = seqs_for_cb.clone();
            let metrics = metrics_for_cb.clone();
            tokio::spawn(async move {
                let local_ip = local_ip_of(&conn);
                let seq = inner.next_global_seq();
                let rx = inner.socks_tcp_mux.register_stream(seq, &node_uuid, 256);
                let close_rx = inner.socks_tcp_mux.close_watch(seq);
                inner.fin_tracker.register(seq);
                seqs.lock().unwrap().insert(seq);
                inner
                    .socks_seq_owner
                    .lock()
                    .unwrap()
                    .insert(seq, node_uuid.clone());
                inner
                    .socks_seq_local_ip
                    .lock()
                    .unwrap()
                    .insert(seq, local_ip);
                metrics.on_open();

                let route = inner.route_for(&node_uuid).unwrap_or_default();
                let Some(tx) = inner.upstream() else {
                    inner.socks_tcp_mux.remove(seq);
                    inner.fin_tracker.bridge_exit_claim_fin(seq);
                    metrics.on_close();
                    seqs.lock().unwrap().remove(&seq);
                    inner.socks_seq_owner.lock().unwrap().remove(&seq);
                    inner.socks_seq_local_ip.lock().unwrap().remove(&seq);
                    return;
                };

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
                    },
                )
                .await;

                seqs.lock().unwrap().remove(&seq);
                inner.socks_seq_owner.lock().unwrap().remove(&seq);
                inner.socks_seq_local_ip.lock().unwrap().remove(&seq);
                if let Some(udp) = inner.socks_udp_relays.lock().unwrap().remove(&seq) {
                    udp.abort.abort();
                }
            });
        }),
    );

    inner.socks_services.lock().unwrap().insert(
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
    Ok(local_addr)
}

pub async fn stop_socks(inner: &Arc<ControllerInner>, node_uuid: &str) -> anyhow::Result<bool> {
    let _op = inner.socks_op_lock.lock().await;
    stop_socks_inner(inner, node_uuid).await
}

pub async fn stop_socks_inner(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
) -> anyhow::Result<bool> {
    let entry = inner.socks_services.lock().unwrap().remove(node_uuid);
    let Some(mut entry) = entry else {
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
        inner.socks_seq_owner.lock().unwrap().remove(&seq);
        inner.socks_seq_local_ip.lock().unwrap().remove(&seq);
        if let Some(udp) = inner.socks_udp_relays.lock().unwrap().remove(&seq) {
            udp.abort.abort();
        }
    }
    inner.socks_tcp_mux.remove_by_node(node_uuid);
    inner.bump_epoch();
    Ok(true)
}

pub fn socks_info(inner: &ControllerInner, node_uuid: &str) -> Option<SocksServiceInfo> {
    let services = inner.socks_services.lock().unwrap();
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

pub fn all_socks_services(inner: &ControllerInner) -> Vec<SocksServiceInfo> {
    let node_uuids: Vec<String> = inner
        .socks_services
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let mut out: Vec<_> = node_uuids
        .iter()
        .filter_map(|u| socks_info(inner, u))
        .collect();
    out.sort_by_key(|s| s.listen_addr.port());
    out
}

pub fn handle_udp_ass_start(inner: Arc<ControllerInner>, seq: u64, _source_addr: String) {
    tokio::spawn(async move {
        if let Err(e) = run_udp_ass_start(&inner, seq).await {
            debug!(seq, error = %e, "UDP associate relay setup failed");
        }
    });
}

async fn run_udp_ass_start(inner: &Arc<ControllerInner>, seq: u64) -> anyhow::Result<()> {
    let node_uuid = inner.socks_seq_owner.lock().unwrap().get(&seq).cloned();
    let Some(node_uuid) = node_uuid else {
        debug!(seq, "UDPASSSTART arrived for unknown TCP seq");
        return Ok(());
    };
    let local_ip = inner
        .socks_seq_local_ip
        .lock()
        .unwrap()
        .get(&seq)
        .copied()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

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
    let _ = udp.local_addr()?;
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
                            if client_addr.is_none() {
                                client_addr = Some(from);
                            }
                            if inner_for_task
                                .send_to_node(&node_for_task, &Message::SocksUdpData {
                                    seq,
                                    data: buf[..n].to_vec(),
                                })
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

    if let Some(old) = inner.socks_udp_relays.lock().unwrap().insert(
        seq,
        UdpRelayEntry {
            tx,
            abort: task.abort_handle(),
        },
    ) {
        old.abort.abort();
    }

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

pub fn handle_socks_udp_data(inner: &Arc<ControllerInner>, seq: u64, data: Vec<u8>) {
    let tx = inner
        .socks_udp_relays
        .lock()
        .unwrap()
        .get(&seq)
        .map(|e| e.tx.clone());
    if let Some(tx) = tx {
        let _ = tx.try_send(Bytes::from(data));
    }
}

pub fn handle_socks_tcp_fin(inner: &Arc<ControllerInner>, seq: u64) {
    inner.fin_tracker.peer_fin(seq);
    inner.socks_tcp_mux.remove(seq);
    inner.socks_seq_owner.lock().unwrap().remove(&seq);
    inner.socks_seq_local_ip.lock().unwrap().remove(&seq);
    if let Some(udp) = inner.socks_udp_relays.lock().unwrap().remove(&seq) {
        udp.abort.abort();
    }
}
