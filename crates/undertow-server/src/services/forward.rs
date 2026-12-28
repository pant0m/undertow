use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use tokio::net::{TcpListener, TcpStream};
use undertow_core::TunnelMetrics;
use undertow_protocol::Message;

use crate::app::ControllerInner;
use crate::config::ForwardServiceInfo;

use super::common::{
    bridge_local_tcp, normalize_local_bind, normalize_target_addr, spawn_managed_listener, AckKind,
    BridgeParams, ServiceStopper, StreamKind,
};

struct ForwardServiceEntry {
    node_uuid: String,
    local_addr: SocketAddr,
    remote_addr: String,
    stopper: Option<ServiceStopper>,
    seqs: Arc<Mutex<HashSet<u64>>>,
    metrics: Arc<TunnelMetrics>,
}

/// Cohesive owner of controller-side local port-forwarding listeners and stream sets.
#[derive(Default)]
pub(crate) struct ForwardRegistry {
    op_lock: tokio::sync::Mutex<()>,
    services: Mutex<HashMap<String, Vec<ForwardServiceEntry>>>,
}

impl ForwardRegistry {
    pub fn active_nodes(&self) -> Vec<String> {
        self.services.lock().unwrap().keys().cloned().collect()
    }

    fn insert(&self, node_uuid: String, entry: ForwardServiceEntry) {
        self.services
            .lock()
            .unwrap()
            .entry(node_uuid)
            .or_default()
            .push(entry);
    }

    fn drain_matching(
        &self,
        node_uuid: &str,
        choice: usize,
        expected_addr: Option<&str>,
    ) -> anyhow::Result<Vec<ForwardServiceEntry>> {
        let mut map = self.services.lock().unwrap();
        let Some(vec) = map.get_mut(node_uuid) else {
            return Ok(Vec::new());
        };
        if let Some(exp) = expected_addr.map(str::trim).filter(|s| !s.is_empty()) {
            let Some(pos) = vec.iter().position(|e| e.local_addr.to_string() == exp) else {
                anyhow::bail!("forward_target_changed: target {exp} is no longer active");
            };
            return Ok(vec![vec.remove(pos)]);
        }
        if choice == 0 {
            let drained = std::mem::take(vec);
            map.remove(node_uuid);
            Ok(drained)
        } else if choice <= vec.len() {
            Ok(vec![vec.remove(choice - 1)])
        } else {
            match vec
                .iter()
                .position(|e| e.local_addr.port() as usize == choice)
            {
                Some(i) => Ok(vec![vec.remove(i)]),
                None => Ok(Vec::new()),
            }
        }
    }

    pub fn info(&self, node_uuid: &str) -> Vec<ForwardServiceInfo> {
        let map = self.services.lock().unwrap();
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

    pub fn all_info(&self) -> Vec<ForwardServiceInfo> {
        let mut out = Vec::new();
        for u in self.active_nodes() {
            out.extend(self.info(&u));
        }
        out
    }
}

pub(crate) async fn start_forward(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    local_bind_spec: &str,
    remote_addr: &str,
) -> anyhow::Result<SocketAddr> {
    let _op = inner.forwards.op_lock.lock().await;
    inner.ensure_node_online(node_uuid)?;

    let target_addr = normalize_target_addr(remote_addr)?;
    if inner.proxy_acl.is_enabled() {
        if let Some((host, port)) = target_addr
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|pn| (h, pn)))
        {
            if let Err(reason) = inner.proxy_acl.check_target(host, port) {
                inner.audit_event(
                    crate::audit::AuditEvent::new(
                        crate::audit::AuditAction::PolicyDenied,
                        crate::audit::AuditOutcome::Denied,
                    )
                    .with_subject(target_addr.clone())
                    .with_detail(&format!("forward_acl:{reason}")),
                );
                anyhow::bail!("forward target {target_addr} blocked by proxy ACL ({reason})");
            }
        }
    }
    let bind_addr = normalize_local_bind(local_bind_spec)?;
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind local forward listener on {bind_addr}"))?;

    let ready_rx = inner.acks.register(AckKind::ForwardTest, node_uuid);
    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::ForwardTest {
                addr: target_addr.clone(),
            },
        )
        .await
    {
        inner
            .acks
            .cancel_ticket(AckKind::ForwardTest, node_uuid, ready_rx);
        return Err(e).context("failed to send FORWARDTEST to node");
    }

    if !inner
        .acks
        .await_ack(
            AckKind::ForwardTest,
            node_uuid,
            ready_rx,
            Duration::from_secs(15),
        )
        .await
    {
        anyhow::bail!(
            "fail to forward port {bind_addr} to remote addr {target_addr}, remote addr is not responding"
        );
    }
    inner.ensure_node_online(node_uuid)?;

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
                                .with_detail("forward_allowlist_denied"),
                            );
                            return;
                        }
                    }
                }
                let seq = inner.next_global_seq();
                let rx = inner.forward_mux.register_stream(seq, &node_uuid, 1024);
                let close_rx = inner.forward_mux.close_watch(seq);
                inner.fin_tracker.register(seq);
                seqs.lock().unwrap().insert(seq);
                metrics.on_open();

                let started = if let Some((route, tx)) = inner.route_and_sender(&node_uuid) {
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
                                initial_rx_to_client: bytes::Bytes::new(),
                                initial_tx_to_node: bytes::Bytes::new(),
                                client_tx_closed: false,
                                user_traffic: user_traffic.clone(),
                                account_lease: None,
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
                    if let Some((reg, owner)) = &user_traffic {
                        reg.record_conn_close(owner);
                    }
                }
                seqs.lock().unwrap().remove(&seq);
            });
        }),
    );

    inner.forwards.insert(
        node_uuid.to_string(),
        ForwardServiceEntry {
            node_uuid: node_uuid.to_string(),
            local_addr,
            remote_addr: target_addr,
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
        .with_subject(format!("forward:{node_uuid}"))
        .with_detail(&format!("listen={local_addr}")),
    );
    Ok(local_addr)
}

pub(crate) async fn stop_forward_verified(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    choice: usize,
    expected_addr: Option<&str>,
) -> anyhow::Result<usize> {
    let _op = inner.forwards.op_lock.lock().await;
    stop_forward_inner_verified(inner, node_uuid, choice, expected_addr).await
}

pub(crate) async fn stop_forward_inner(
    inner: &ControllerInner,
    node_uuid: &str,
    choice: usize,
) -> anyhow::Result<usize> {
    stop_forward_inner_verified(inner, node_uuid, choice, None).await
}

async fn stop_forward_inner_verified(
    inner: &ControllerInner,
    node_uuid: &str,
    choice: usize,
    expected_addr: Option<&str>,
) -> anyhow::Result<usize> {
    let removed = inner
        .forwards
        .drain_matching(node_uuid, choice, expected_addr)?;
    let count = removed.len();
    if count == 0 && choice != 0 {
        return Ok(0);
    }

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
    if count > 0 {
        inner.audit_event(
            crate::audit::AuditEvent::new(
                crate::audit::AuditAction::TunnelClosed,
                crate::audit::AuditOutcome::Success,
            )
            .with_subject(format!("forward:{node_uuid}")),
        );
    }
    Ok(count)
}
