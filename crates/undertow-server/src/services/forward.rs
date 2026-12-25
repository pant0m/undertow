use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_core::TunnelMetrics;

use undertow_protocol::Message;

use crate::app::ControllerInner;
use crate::config::ForwardServiceInfo;

use super::common::{
    bridge_local_tcp, normalize_local_bind, normalize_target_addr, spawn_managed_listener,
    BridgeParams, ServiceStopper, StreamKind,
};

pub struct ForwardServiceEntry {
    pub node_uuid: String,
    pub local_addr: SocketAddr,
    pub remote_addr: String,
    pub stopper: Option<ServiceStopper>,
    pub seqs: Arc<Mutex<HashSet<u64>>>,
    pub metrics: Arc<TunnelMetrics>,
}

pub async fn start_forward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    local_bind_spec: &str,
    remote_addr: &str,
) -> anyhow::Result<SocketAddr> {
    let _op = inner.forward_op_lock.lock().await;
    {
        let topo = inner.topology.read().unwrap();
        anyhow::ensure!(
            topo.node_by_uuid(node_uuid).is_some() && topo.get_route(node_uuid).is_some(),
            "node {node_uuid} is not online"
        );
    }

    let target_addr = normalize_target_addr(remote_addr)?;
    let bind_addr = normalize_local_bind(local_bind_spec)?;
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind local forward listener on {bind_addr}"))?;

    let ready_rx = inner.forward_test_acks.register(node_uuid);
    inner
        .send_to_node(
            node_uuid,
            &Message::ForwardTest {
                addr: target_addr.clone(),
            },
        )
        .await
        .context("failed to send FORWARDTEST to node")?;

    let ready = match timeout(Duration::from_secs(15), ready_rx).await {
        Ok(Ok(ok)) => ok,
        _ => {
            inner.forward_test_acks.cancel(node_uuid);
            false
        }
    };
    if !ready {
        anyhow::bail!(
            "fail to forward port {bind_addr} to remote addr {target_addr}, remote addr is not responding"
        );
    }

    let seqs: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
    let metrics = TunnelMetrics::new();
    let seqs_for_cb = seqs.clone();
    let metrics_for_cb = metrics.clone();
    let inner_cb = inner.clone();
    let node_for_cb = node_uuid.to_string();
    let remote_for_cb = target_addr.clone();

    let (local_addr, stopper) = spawn_managed_listener(
        listener,
        Arc::new(move |conn: TcpStream| {
            let inner = inner_cb.clone();
            let node_uuid = node_for_cb.clone();
            let remote_addr = remote_for_cb.clone();
            let seqs = seqs_for_cb.clone();
            let metrics = metrics_for_cb.clone();
            tokio::spawn(async move {
                let seq = inner.next_global_seq();
                let rx = inner.forward_mux.register_stream(seq, &node_uuid, 256);
                let close_rx = inner.forward_mux.close_watch(seq);
                inner.fin_tracker.register(seq);
                seqs.lock().unwrap().insert(seq);
                metrics.on_open();

                let route = inner.route_for(&node_uuid).unwrap_or_default();
                let started = if let Some(tx) = inner.upstream() {
                    let sent = inner
                        .send_to_node(
                            &node_uuid,
                            &Message::ForwardStart {
                                seq,
                                addr: remote_addr,
                            },
                        )
                        .await
                        .is_ok();
                    if sent {
                        inner.fin_tracker.mark_remote_started(seq);
                        bridge_local_tcp(
                            conn,
                            rx,
                            close_rx,
                            BridgeParams {
                                seq,
                                node_uuid: node_uuid.clone(),
                                route,
                                kind: StreamKind::Forward,
                                tx,
                                mux: inner.forward_mux.clone(),
                                metrics: metrics.clone(),
                                fin_tracker: inner.fin_tracker.clone(),
                            },
                        )
                        .await;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if !started {
                    inner.forward_mux.remove(seq);
                    inner.fin_tracker.bridge_exit_claim_fin(seq);
                    metrics.on_close();
                }
                seqs.lock().unwrap().remove(&seq);
            });
        }),
    );

    inner
        .forward_services
        .lock()
        .unwrap()
        .entry(node_uuid.to_string())
        .or_default()
        .push(ForwardServiceEntry {
            node_uuid: node_uuid.to_string(),
            local_addr,
            remote_addr: target_addr,
            stopper: Some(stopper),
            seqs,
            metrics,
        });
    inner.bump_epoch();
    Ok(local_addr)
}

pub async fn stop_forward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    choice: usize,
) -> anyhow::Result<usize> {
    let _op = inner.forward_op_lock.lock().await;
    stop_forward_inner(inner, node_uuid, choice).await
}

pub async fn stop_forward_inner(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    choice: usize,
) -> anyhow::Result<usize> {
    let removed: Vec<ForwardServiceEntry> = {
        let mut map = inner.forward_services.lock().unwrap();
        let Some(vec) = map.get_mut(node_uuid) else {
            return Ok(0);
        };
        if choice == 0 {
            let drained: Vec<_> = std::mem::take(vec);
            map.remove(node_uuid);
            drained
        } else if choice <= vec.len() {
            vec![vec.remove(choice - 1)]
        } else {
            let idx = vec
                .iter()
                .position(|e| e.local_addr.port() as usize == choice);
            match idx {
                Some(i) => vec![vec.remove(i)],
                None => Vec::new(),
            }
        }
    };

    let count = removed.len();
    let mut all_seqs = Vec::new();
    for mut entry in removed {
        if let Some(stopper) = entry.stopper.take() {
            stopper.stop().await;
        }
        let seqs: Vec<u64> = entry.seqs.lock().unwrap().drain().collect();
        all_seqs.extend(seqs);
    }

    for seq in all_seqs {
        if inner.fin_tracker.claim_fin(seq) {
            let _ = inner
                .send_to_node(node_uuid, &Message::ForwardFin { seq })
                .await;
        }
        inner.forward_mux.remove(seq);
    }
    if choice == 0 {
        inner.forward_mux.remove_by_node(node_uuid);
    }
    inner.bump_epoch();
    Ok(count)
}

pub fn forward_info(inner: &ControllerInner, node_uuid: &str) -> Vec<ForwardServiceInfo> {
    let map = inner.forward_services.lock().unwrap();
    let Some(vec) = map.get(node_uuid) else {
        return Vec::new();
    };
    vec.iter()
        .enumerate()
        .map(|(idx, e)| ForwardServiceInfo {
            choice: idx + 1,
            node_uuid: e.node_uuid.clone(),
            local_addr: e.local_addr,
            remote_addr: e.remote_addr.clone(),
            active_conns: e.seqs.lock().unwrap().len(),
            metrics: e.metrics.snapshot(),
        })
        .collect()
}

pub fn all_forward_services(inner: &ControllerInner) -> Vec<ForwardServiceInfo> {
    let uuids: Vec<String> = inner
        .forward_services
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let mut out = Vec::new();
    for u in uuids {
        out.extend(forward_info(inner, &u));
    }
    out
}
