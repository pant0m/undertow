use std::collections::HashMap;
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
    seq_owner_rport: Mutex<HashMap<u64, (String, String)>>,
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

    /// Looks up the server-authorized local target (`lport`) and metrics for `(node_uuid, rport)`.
    /// Returns `None` if no `backward` mapping was registered by the operator on `(node_uuid, rport)`,
    /// preventing a compromised client from forging `BackwardStart` to SSRF into the server's LAN.
    fn authorized_target(
        &self,
        node_uuid: &str,
        rport: &str,
    ) -> Option<(String, Arc<TunnelMetrics>)> {
        let target_key = port_key(rport);
        self.services
            .lock()
            .unwrap()
            .get(node_uuid)
            .and_then(|vec| {
                vec.iter()
                    .find(|e| port_key(&e.rport) == target_key)
                    .map(|e| (e.lport.clone(), e.metrics.clone()))
            })
    }

    fn bind_seq(&self, seq: u64, node_uuid: String, key: String) {
        self.seq_owner_rport
            .lock()
            .unwrap()
            .insert(seq, (node_uuid, key));
    }

    pub fn unbind_seq(&self, seq: u64) {
        self.seq_owner_rport.lock().unwrap().remove(&seq);
    }

    pub fn clear_seqs(&self) {
        self.seq_owner_rport.lock().unwrap().clear();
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
        self.seq_owner_rport
            .lock()
            .unwrap()
            .retain(|seq, (owner, _)| owner != node_uuid && mux.contains(*seq));
    }

    fn remove_port_for_node(&self, node_uuid: &str, rport: &str, mux: &StreamMux) {
        let key = port_key(rport);
        if let Some(vec) = self.services.lock().unwrap().get_mut(node_uuid) {
            vec.retain(|e| port_key(&e.rport) != key);
        }
        // Strictly scope stream cleanup to `(node_uuid, rport)` (P0-06) so identical ports on
        // sibling nodes are never disrupted!
        let seqs: Vec<u64> = {
            let mut seq_map = self.seq_owner_rport.lock().unwrap();
            let matched: Vec<u64> = seq_map
                .iter()
                .filter(|(_, (owner, rp))| owner == node_uuid && rp.as_str() == key)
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

    pub fn totals(&self) -> (usize, u64, u64, u64) {
        let g = self.services.lock().unwrap();
        let mut count = 0usize;
        let mut conns = 0u64;
        let mut tx = 0u64;
        let mut rx = 0u64;
        for vec in g.values() {
            for e in vec {
                let s = e.metrics.snapshot();
                count += 1;
                conns = conns.saturating_add(s.active_conns as u64);
                tx = tx.saturating_add(s.tx_bytes);
                rx = rx.saturating_add(s.rx_bytes);
            }
        }
        (count, conns, tx, rx)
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
    inner.ensure_node_online(node_uuid)?;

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
    inner.audit_event(
        crate::audit::AuditEvent::new(
            crate::audit::AuditAction::TunnelOpened,
            crate::audit::AuditOutcome::Success,
        )
        .with_subject(format!("backward:{node_uuid}"))
        .with_detail(&format!("remote_port={rport}")),
    );
    Ok(())
}

pub(crate) fn handle_backward_start(
    inner: Arc<ControllerInner>,
    sender_uuid: String,
    _untrusted_msg_uuid: String,
    _untrusted_lport: String,
    rport: String,
) {
    tokio::spawn(async move {
        // Zero-Trust Untrusted-Client Enforcement:
        // 1. Bind strictly to authenticated `sender_uuid` (never trust client-supplied `msg_uuid`).
        // 2. Look up the server-registered `lport` for `(sender_uuid, rport)` and completely ignore
        //    client-supplied `lport` to eliminate reverse-SSRF attacks from compromised clients.
        let node_uuid = sender_uuid;
        let Some((authorized_lport, metrics)) =
            inner.backwards.authorized_target(&node_uuid, &rport)
        else {
            tracing::warn!(
                node = %node_uuid,
                %rport,
                "blocked unauthorized BackwardStart request from client"
            );
            return;
        };

        let Some((route, tx)) = inner.route_and_sender(&node_uuid) else {
            return;
        };

        let seq = inner.next_global_seq();
        let rx = inner.backward_mux.register_stream(seq, &node_uuid, 1024);
        let close_rx = inner.backward_mux.close_watch(seq);
        inner.fin_tracker.register(seq);
        inner
            .backwards
            .bind_seq(seq, node_uuid.clone(), port_key(&rport));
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

        let target = if authorized_lport.contains(':') {
            authorized_lport
        } else {
            format!("127.0.0.1:{authorized_lport}")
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
                        initial_rx_to_client: bytes::Bytes::new(),
                        initial_tx_to_node: bytes::Bytes::new(),
                        client_tx_closed: false,
                        user_traffic: None,
                        account_lease: None,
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

    let ticket = inner.acks.register(AckKind::BackwardStop, node_uuid);

    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::BackwardStop {
                all,
                rport: rport_str.clone(),
            },
        )
        .await
    {
        inner
            .acks
            .cancel_ticket(AckKind::BackwardStop, node_uuid, ticket);
        return Err(e).context("failed to send BACKWARDSTOP to node");
    }

    if !inner
        .acks
        .await_ack(
            AckKind::BackwardStop,
            node_uuid,
            ticket,
            Duration::from_secs(10),
        )
        .await
    {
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
    _untrusted_msg_uuid: &str,
    sender_uuid: &str,
    rport: &str,
) {
    let node_uuid = sender_uuid;

    if all == 1 {
        inner
            .backwards
            .remove_all_for_node(node_uuid, &inner.backward_mux);
    } else {
        inner
            .backwards
            .remove_port_for_node(node_uuid, rport, &inner.backward_mux);
    }

    inner.acks.complete(AckKind::BackwardStop, node_uuid, true);
    inner.bump_epoch();
    inner.audit_event(
        crate::audit::AuditEvent::new(
            crate::audit::AuditAction::TunnelClosed,
            crate::audit::AuditOutcome::Success,
        )
        .with_subject(format!("backward:{node_uuid}")),
    );
}

pub(crate) fn cleanup_node_backward(inner: &ControllerInner, node_uuid: &str) {
    inner
        .backwards
        .remove_all_for_node(node_uuid, &inner.backward_mux);
}
