use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_core::TunnelMetrics;
use undertow_protocol::{msg_type, Header, Message, CONTROLLER_UUID};

use crate::app::ControllerInner;
use crate::config::BackwardServiceInfo;

use super::common::{bridge_local_tcp, BridgeParams, StreamKind};

pub struct BackwardServiceEntry {
    pub node_uuid: String,
    pub lport: String,
    pub rport: String,
    pub metrics: Arc<TunnelMetrics>,
}

fn port_key(rport: &str) -> String {
    let raw = if let Some((_, p)) = rport.rsplit_once(':') {
        p
    } else {
        rport
    };
    match raw.parse::<u16>() {
        Ok(n) => n.to_string(),
        Err(_) => raw.to_string(),
    }
}

fn validate_port_spec(spec: &str) -> anyhow::Result<()> {
    let p = spec.rsplit_once(':').map(|(_, p)| p).unwrap_or(spec).trim();
    let port: u16 = p.parse().with_context(|| format!("invalid port {spec}"))?;
    anyhow::ensure!(port != 0, "port must be in 1..=65535");
    Ok(())
}

/// `lport` is the local target on the controller machine, `rport` is the port opened on the node.
pub async fn start_backward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    lport: &str,
    rport: &str,
) -> anyhow::Result<()> {
    let _op = inner.backward_op_lock.lock().await;
    {
        let topo = inner.topology.read().unwrap();
        anyhow::ensure!(
            topo.node_by_uuid(node_uuid).is_some() && topo.get_route(node_uuid).is_some(),
            "node {node_uuid} is not online"
        );
    }
    validate_port_spec(lport)?;
    validate_port_spec(rport)?;

    let ready_rx = inner.backward_test_acks.register(node_uuid);
    inner
        .send_to_node(
            node_uuid,
            &Message::BackwardTest {
                lport: lport.to_string(),
                rport: rport.to_string(),
            },
        )
        .await
        .context("failed to send BACKWARDTEST to node")?;

    let ready = match timeout(Duration::from_secs(15), ready_rx).await {
        Ok(Ok(ok)) => ok,
        _ => {
            inner.backward_test_acks.cancel(node_uuid);
            false
        }
    };
    if !ready {
        anyhow::bail!("fail to map remote port {rport} to local port {lport}: node cannot listen on port {rport}");
    }

    inner
        .backward_services
        .lock()
        .unwrap()
        .entry(node_uuid.to_string())
        .or_default()
        .push(BackwardServiceEntry {
            node_uuid: node_uuid.to_string(),
            lport: lport.to_string(),
            rport: rport.to_string(),
            metrics: TunnelMetrics::new(),
        });
    inner.bump_epoch();
    Ok(())
}

pub fn handle_backward_start(
    inner: Arc<ControllerInner>,
    sender_uuid: String,
    msg_uuid: String,
    lport: String,
    rport: String,
) {
    tokio::spawn(async move {
        let node_uuid = if msg_uuid.len() == 10 {
            msg_uuid
        } else {
            sender_uuid
        };
        let Some(route) = inner.route_for(&node_uuid) else {
            return;
        };
        let Some(tx) = inner.upstream() else {
            return;
        };

        let metrics = {
            let map = inner.backward_services.lock().unwrap();
            map.get(&node_uuid)
                .and_then(|vec| {
                    vec.iter()
                        .find(|e| port_key(&e.rport) == port_key(&rport))
                        .map(|e| e.metrics.clone())
                })
                .unwrap_or_default()
        };

        let seq = inner.next_global_seq();
        let rx = inner.backward_mux.register_stream(seq, &node_uuid, 256);
        let close_rx = inner.backward_mux.close_watch(seq);
        inner.fin_tracker.register(seq);
        inner
            .backward_seq_rport
            .lock()
            .unwrap()
            .insert(seq, port_key(&rport));
        metrics.on_open();

        let seq_hdr = match Header::new(
            CONTROLLER_UUID,
            &node_uuid,
            msg_type::BACKWARD_SEQ,
            route.clone(),
        ) {
            Ok(h) => h,
            Err(_) => {
                inner.backward_mux.remove(seq);
                metrics.on_close();
                return;
            }
        };
        if tx
            .send_message(
                seq_hdr,
                &Message::BackwardSeq {
                    seq,
                    rport: rport.clone(),
                },
            )
            .await
            .is_err()
        {
            inner.backward_mux.remove(seq);
            inner.fin_tracker.bridge_exit_claim_fin(seq);
            metrics.on_close();
            return;
        }
        inner.fin_tracker.mark_remote_started(seq);

        let target = if lport.contains(':') {
            lport.clone()
        } else {
            format!("127.0.0.1:{lport}")
        };
        match timeout(Duration::from_secs(10), TcpStream::connect(&target)).await {
            Ok(Ok(local_conn)) => {
                bridge_local_tcp(
                    local_conn,
                    rx,
                    close_rx,
                    BridgeParams {
                        seq,
                        node_uuid: node_uuid.clone(),
                        route,
                        kind: StreamKind::Backward,
                        tx,
                        mux: inner.backward_mux.clone(),
                        metrics: metrics.clone(),
                        fin_tracker: inner.fin_tracker.clone(),
                    },
                )
                .await;
            }
            _ => {
                inner.backward_mux.remove(seq);
                if inner.fin_tracker.claim_fin(seq) {
                    let _ = inner
                        .send_to_node(&node_uuid, &Message::BackwardFin { seq })
                        .await;
                }
                inner.fin_tracker.bridge_exit_claim_fin(seq);
                metrics.on_close();
            }
        }
        inner.backward_seq_rport.lock().unwrap().remove(&seq);
    });
}

pub async fn stop_backward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    choice: usize,
    rport_arg: Option<String>,
) -> anyhow::Result<usize> {
    let _op = inner.backward_op_lock.lock().await;
    {
        let topo = inner.topology.read().unwrap();
        anyhow::ensure!(
            topo.node_by_uuid(node_uuid).is_some() && topo.get_route(node_uuid).is_some(),
            "node {node_uuid} is not online"
        );
    }

    let (all, rport_str) = if let Some(rp) = rport_arg {
        (0u16, rp)
    } else if choice == 0 {
        (1u16, String::new())
    } else {
        let resolved = {
            let map = inner.backward_services.lock().unwrap();
            map.get(node_uuid).and_then(|v| {
                if choice <= v.len() {
                    Some(v[choice - 1].rport.clone())
                } else {
                    v.iter()
                        .find(|e| {
                            e.rport
                                .rsplit_once(':')
                                .map(|(_, p)| p == choice.to_string())
                                .unwrap_or(false)
                                || e.rport == choice.to_string()
                        })
                        .map(|e| e.rport.clone())
                }
            })
        };
        match resolved {
            Some(rp) => (0u16, rp),
            None => return Ok(0),
        }
    };

    let before = inner
        .backward_stop_seq
        .load(std::sync::atomic::Ordering::SeqCst);
    let mut epoch_rx = inner.subscribe_epoch();

    inner
        .send_to_node(
            node_uuid,
            &Message::BackwardStop {
                all,
                rport: rport_str.clone(),
            },
        )
        .await
        .context("failed to send BACKWARDSTOP to node")?;

    let wait_result = timeout(Duration::from_secs(10), async {
        loop {
            if inner
                .backward_stop_seq
                .load(std::sync::atomic::Ordering::SeqCst)
                > before
            {
                break;
            }
            if epoch_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await;

    if wait_result.is_err() {
        anyhow::bail!("timed out waiting for BACKWARDSTOPDONE from node {node_uuid}");
    }
    inner.bump_epoch();

    Ok(if all == 1 {
        1
    } else {
        let still_there = backward_info(inner, node_uuid)
            .iter()
            .any(|s| port_key(&s.rport) == port_key(&rport_str));
        if still_there {
            0
        } else {
            1
        }
    })
}

pub fn handle_backward_stop_done(
    inner: &Arc<ControllerInner>,
    all: u16,
    msg_uuid: &str,
    sender_uuid: &str,
    rport: &str,
) {
    let node_uuid = if msg_uuid.len() == 10 {
        msg_uuid
    } else {
        sender_uuid
    };

    if all == 1 {
        inner.backward_services.lock().unwrap().remove(node_uuid);
        inner.backward_mux.remove_by_node(node_uuid);
        let mut seq_map = inner.backward_seq_rport.lock().unwrap();
        seq_map.retain(|seq, _| inner.backward_mux.contains(*seq));
    } else {
        let key = port_key(rport);
        if let Some(vec) = inner.backward_services.lock().unwrap().get_mut(node_uuid) {
            vec.retain(|e| port_key(&e.rport) != key);
        }
        let seqs: Vec<u64> = inner
            .backward_seq_rport
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, rp)| **rp == key)
            .map(|(k, _)| *k)
            .collect();
        for seq in seqs {
            inner.backward_mux.remove(seq);
            inner.backward_seq_rport.lock().unwrap().remove(&seq);
        }
    }

    inner
        .backward_stop_seq
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    inner.bump_epoch();
}

pub fn backward_info(inner: &ControllerInner, node_uuid: &str) -> Vec<BackwardServiceInfo> {
    let map = inner.backward_services.lock().unwrap();
    let Some(vec) = map.get(node_uuid) else {
        return Vec::new();
    };
    vec.iter()
        .enumerate()
        .map(|(idx, e)| BackwardServiceInfo {
            choice: idx + 1,
            node_uuid: e.node_uuid.clone(),
            rport: e.rport.clone(),
            lport: e.lport.clone(),
            active_conns: e.metrics.snapshot().active_conns,
        })
        .collect()
}

pub fn all_backward_services(inner: &ControllerInner) -> Vec<BackwardServiceInfo> {
    let uuids: Vec<String> = inner
        .backward_services
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let mut out = Vec::new();
    for u in uuids {
        out.extend(backward_info(inner, &u));
    }
    out
}

pub fn cleanup_node_backward(inner: &ControllerInner, node_uuid: &str) {
    inner.backward_services.lock().unwrap().remove(node_uuid);
    inner.backward_mux.remove_by_node(node_uuid);
    inner
        .backward_seq_rport
        .lock()
        .unwrap()
        .retain(|seq, _| inner.backward_mux.contains(*seq));
}
