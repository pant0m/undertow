use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_core::{port_key, validate_nonzero_port_spec, StreamMux, TunnelMetrics};
use undertow_protocol::{msg_type, Header, Message, CONTROLLER_UUID};

use crate::app::ControllerInner;
use crate::config::BackwardServiceInfo;

use super::common::{bridge_local_tcp, AckKind, BridgeParams, StreamKind};

struct BackwardServiceEntry {
    node_uuid: String,
    lport: String,
    rport: String,
    metrics: Arc<TunnelMetrics>,
}

/// Cohesive owner of controller-side reverse port mappings and active sequence tracking.
#[derive(Default)]
pub(crate) struct BackwardRegistry {
    op_lock: tokio::sync::Mutex<()>,
    services: Mutex<HashMap<String, Vec<BackwardServiceEntry>>>,
    seq_rport: Mutex<HashMap<u64, String>>,
    stop_seq: AtomicU64,
}

impl BackwardRegistry {
    pub fn active_nodes(&self) -> Vec<String> {
        self.services.lock().unwrap().keys().cloned().collect()
    }

    fn push(&self, node_uuid: String, entry: BackwardServiceEntry) {
        self.services
            .lock()
            .unwrap()
            .entry(node_uuid)
            .or_default()
            .push(entry);
    }

    fn metrics_for(&self, node_uuid: &str, rport: &str) -> Arc<TunnelMetrics> {
        self.services
            .lock()
            .unwrap()
            .get(node_uuid)
            .and_then(|vec| {
                vec.iter()
                    .find(|e| port_key(&e.rport) == port_key(rport))
                    .map(|e| e.metrics.clone())
            })
            .unwrap_or_default()
    }

    fn bind_seq(&self, seq: u64, key: String) {
        self.seq_rport.lock().unwrap().insert(seq, key);
    }

    pub fn unbind_seq(&self, seq: u64) {
        self.seq_rport.lock().unwrap().remove(&seq);
    }

    pub fn clear_seqs(&self) {
        self.seq_rport.lock().unwrap().clear();
    }

    fn resolve_choice_rport(&self, node_uuid: &str, choice: usize) -> Option<String> {
        let choice_str = choice.to_string();
        self.services.lock().unwrap().get(node_uuid).and_then(|v| {
            if choice <= v.len() {
                Some(v[choice - 1].rport.clone())
            } else {
                v.iter()
                    .find(|e| {
                        e.rport
                            .rsplit_once(':')
                            .map(|(_, p)| p == choice_str)
                            .unwrap_or(false)
                            || e.rport == choice_str
                    })
                    .map(|e| e.rport.clone())
            }
        })
    }

    fn remove_all_for_node(&self, node_uuid: &str, mux: &StreamMux) {
        self.services.lock().unwrap().remove(node_uuid);
        mux.remove_by_node(node_uuid);
        self.seq_rport
            .lock()
            .unwrap()
            .retain(|seq, _| mux.contains(*seq));
    }

    fn remove_port_for_node(&self, node_uuid: &str, rport: &str, mux: &StreamMux) {
        let key = port_key(rport);
        if let Some(vec) = self.services.lock().unwrap().get_mut(node_uuid) {
            vec.retain(|e| port_key(&e.rport) != key);
        }
        let seqs: Vec<u64> = {
            let mut seq_map = self.seq_rport.lock().unwrap();
            let matched: Vec<u64> = seq_map
                .iter()
                .filter(|(_, rp)| rp.as_str() == key)
                .map(|(k, _)| *k)
                .collect();
            for s in &matched {
                seq_map.remove(s);
            }
            matched
        };
        for seq in seqs {
            mux.remove(seq);
        }
    }

    pub fn info(&self, node_uuid: &str) -> Vec<BackwardServiceInfo> {
        let map = self.services.lock().unwrap();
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

    pub fn all_info(&self) -> Vec<BackwardServiceInfo> {
        let mut out = Vec::new();
        for u in self.active_nodes() {
            out.extend(self.info(&u));
        }
        out
    }
}

/// `lport` is the local target on the controller machine, `rport` is the port opened on the node.
pub(crate) async fn start_backward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    lport: &str,
    rport: &str,
) -> anyhow::Result<()> {
    let _op = inner.backwards.op_lock.lock().await;
    inner.ensure_node_online(node_uuid)?;
    validate_nonzero_port_spec(lport).with_context(|| format!("invalid port {lport}"))?;
    validate_nonzero_port_spec(rport).with_context(|| format!("invalid port {rport}"))?;

    let ready_rx = inner.acks.register(AckKind::BackwardTest, node_uuid);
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

    if !inner
        .acks
        .await_ack(
            AckKind::BackwardTest,
            node_uuid,
            ready_rx,
            Duration::from_secs(15),
        )
        .await
    {
        anyhow::bail!(
            "fail to map remote port {rport} to local port {lport}: node cannot listen on port {rport}"
        );
    }

    inner.backwards.push(
        node_uuid.to_string(),
        BackwardServiceEntry {
            node_uuid: node_uuid.to_string(),
            lport: lport.to_string(),
            rport: rport.to_string(),
            metrics: TunnelMetrics::new(),
        },
    );
    inner.bump_epoch();
    Ok(())
}

pub(crate) fn handle_backward_start(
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

        let metrics = inner.backwards.metrics_for(&node_uuid, &rport);
        let seq = inner.next_global_seq();
        let rx = inner.backward_mux.register_stream(seq, &node_uuid, 256);
        let close_rx = inner.backward_mux.close_watch(seq);
        inner.fin_tracker.register(seq);
        inner.backwards.bind_seq(seq, port_key(&rport));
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
                inner.backwards.unbind_seq(seq);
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
            inner.backwards.unbind_seq(seq);
            inner.fin_tracker.bridge_exit_claim_fin(seq);
            metrics.on_close();
            return;
        }
        inner.fin_tracker.mark_remote_started(seq);

        let target = if lport.contains(':') {
            lport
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
        inner.backwards.unbind_seq(seq);
    });
}

pub(crate) async fn stop_backward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    choice: usize,
    rport_arg: Option<String>,
) -> anyhow::Result<usize> {
    let _op = inner.backwards.op_lock.lock().await;
    inner.ensure_node_online(node_uuid)?;

    let (all, rport_str) = if let Some(rp) = rport_arg {
        (0u16, rp)
    } else if choice == 0 {
        (1u16, String::new())
    } else {
        match inner.backwards.resolve_choice_rport(node_uuid, choice) {
            Some(rp) => (0u16, rp),
            None => return Ok(0),
        }
    };

    let before = inner.backwards.stop_seq.load(Ordering::SeqCst);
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
            if inner.backwards.stop_seq.load(Ordering::SeqCst) > before {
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
        let still_there = inner
            .backwards
            .info(node_uuid)
            .iter()
            .any(|s| port_key(&s.rport) == port_key(&rport_str));
        usize::from(!still_there)
    })
}

pub(crate) fn handle_backward_stop_done(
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
        inner
            .backwards
            .remove_all_for_node(node_uuid, &inner.backward_mux);
    } else {
        inner
            .backwards
            .remove_port_for_node(node_uuid, rport, &inner.backward_mux);
    }

    inner.backwards.stop_seq.fetch_add(1, Ordering::SeqCst);
    inner.bump_epoch();
}

pub(crate) fn cleanup_node_backward(inner: &ControllerInner, node_uuid: &str) {
    inner
        .backwards
        .remove_all_for_node(node_uuid, &inner.backward_mux);
}
