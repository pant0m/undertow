//! Per-connection routing and bridged forwarding for multi-node proxy pools.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::time::timeout;
use undertow_core::TunnelMetrics;

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::allowlist::ProxyAllowlistRegistry;
use crate::services::common::local_ip_of;
use crate::services::http_proxy::{drive_node_socks5_request, encode_socks_addr, looks_like_http};
use crate::services::proxy_accounts::ProxyAccountLease;

use super::bridge::{bridge_direct_tcp, bridge_pool_node_tcp, cleanup_failed_attempt};
use super::codec::{read_http_request, read_socks5_request, ClientRequest};
use super::router::{select_candidates, AsyncTokenBucket, PoolRouter, PoolStrategy, RouteAction};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct PoolRuntime {
    pool_id: String,
    strategy: PoolStrategy,
    members: Vec<String>,
    router: PoolRouter,
    username: String,
    password: String,
    rr_counter: AtomicU64,
    pub(super) metrics: Arc<TunnelMetrics>,
    pub(super) throttle: Option<Arc<AsyncTokenBucket>>,
    active_seqs: Mutex<HashSet<(u64, String)>>,
    per_member_hits: Mutex<HashMap<String, u64>>,
    pub(super) direct_hits: AtomicU64,
    pub(super) rejected_hits: AtomicU64,
    pub(super) rejected_conns: AtomicU64,
    pub(super) stop_rx: watch::Receiver<bool>,
}

impl PoolRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        pool_id: String,
        strategy: PoolStrategy,
        members: Vec<String>,
        router: PoolRouter,
        username: String,
        password: String,
        bandwidth_limit_bps: u64,
        stop_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            pool_id,
            strategy,
            members,
            router,
            username,
            password,
            rr_counter: AtomicU64::new(0),
            metrics: TunnelMetrics::new(),
            throttle: AsyncTokenBucket::new(bandwidth_limit_bps).map(Arc::new),
            active_seqs: Mutex::new(HashSet::new()),
            per_member_hits: Mutex::new(HashMap::new()),
            direct_hits: AtomicU64::new(0),
            rejected_hits: AtomicU64::new(0),
            rejected_conns: AtomicU64::new(0),
            stop_rx,
        }
    }

    #[cfg(feature = "tun")]
    pub(super) fn select_online_node(&self, inner: &ControllerInner) -> Option<String> {
        select_candidates(self.strategy, &self.members, &self.rr_counter, |uuid| {
            if inner.route_and_sender(uuid).is_some() {
                Some(inner.rtt.snapshot(uuid).0)
            } else {
                None
            }
        })
        .into_iter()
        .next()
    }

    fn record_member_hit(&self, node_uuid: &str) {
        let mut g = self.per_member_hits.lock().unwrap();
        *g.entry(node_uuid.to_string()).or_insert(0) += 1;
    }

    pub(super) fn member_hits_snapshot(&self) -> HashMap<String, u64> {
        self.per_member_hits.lock().unwrap().clone()
    }

    fn track_seq(&self, seq: u64, node_uuid: &str) {
        self.active_seqs
            .lock()
            .unwrap()
            .insert((seq, node_uuid.to_string()));
    }

    pub(super) fn untrack_seq(&self, seq: u64, node_uuid: &str) {
        self.active_seqs
            .lock()
            .unwrap()
            .remove(&(seq, node_uuid.to_string()));
    }

    pub(super) fn drain_seqs(&self) -> Vec<(u64, String)> {
        self.active_seqs.lock().unwrap().drain().collect()
    }
}

pub(crate) async fn handle_pool_connection(
    inner: Arc<ControllerInner>,
    rt: Arc<PoolRuntime>,
    mut conn: TcpStream,
    _permit: OwnedSemaphorePermit,
) {
    let mut user_traffic = None;
    let peer_ip = conn.peer_addr().ok().map(|p| p.ip());
    if let Some(ip) = peer_ip {
        match inner.allowlist.authorize_and_owner(ip) {
            Ok(Some(owner)) => {
                inner.allowlist.record_conn_open(&owner, ip);
                user_traffic = Some((inner.allowlist.clone(), owner));
            }
            Ok(None) => {}
            Err(()) => {
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(ip.to_string())
                        .with_detail(&format!("proxy_pool_allowlist_denied:{}", rt.pool_id)),
                );
                return;
            }
        }
    }
    rt.metrics.on_open();

    let mut first = [0u8; 1];
    let first_byte = match timeout(HANDSHAKE_TIMEOUT, conn.peek(&mut first)).await {
        Ok(Ok(1)) => first[0],
        _ => {
            finish_early(&rt, &user_traffic);
            return;
        }
    };

    let (req, account_lease) = if looks_like_http(first_byte) {
        match read_http_request(
            &inner,
            &rt.pool_id,
            &rt.members,
            &mut conn,
            &rt.username,
            &rt.password,
        )
        .await
        {
            Some(r) => r,
            None => {
                finish_early(&rt, &user_traffic);
                return;
            }
        }
    } else if first_byte == 0x05 {
        match read_socks5_request(
            &inner,
            &rt.pool_id,
            &rt.members,
            &mut conn,
            &rt.username,
            &rt.password,
        )
        .await
        {
            Some(r) => r,
            None => {
                finish_early(&rt, &user_traffic);
                return;
            }
        }
    } else {
        finish_early(&rt, &user_traffic);
        return;
    };

    let (host, port) = req.target();
    let is_udp_assoc = matches!(&req, ClientRequest::Socks5 { cmd: 0x03, .. });

    // Refuse SOCKS5 UDP ASSOCIATE when pool or tenant enforces Reject/CIDR rules or throttling/quotas.
    let lease_restricts_udp = account_lease
        .as_ref()
        .is_some_and(|l| l.has_cidr_scope() || l.has_throttle_or_quota());
    if is_udp_assoc
        && (rt.router.has_reject_rules() || rt.throttle.is_some() || lease_restricts_udp)
    {
        rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
        send_client_denied(&mut conn, true).await;
        finish_early(&rt, &user_traffic);
        return;
    }

    // Destination SSRF / ACL + per-account CIDR scope check BEFORE routing!
    let mut pinned_ip = None;
    if !is_udp_assoc {
        if let Err(reason) = inner.proxy_acl.check_target(host, port) {
            rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
            inner.audit_event(
                AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                    .with_subject(format!("{host}:{port}"))
                    .with_detail(&format!("proxy_pool_acl:{}:{reason}", rt.pool_id)),
            );
            send_client_denied(&mut conn, req.is_socks()).await;
            finish_early(&rt, &user_traffic);
            return;
        }
        if let Some(ref lease) = account_lease {
            match lease.check_target_scope(host, port, None).await {
                Ok(ip) => pinned_ip = ip,
                Err(reason) => {
                    rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                    inner.audit_event(
                        AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                            .with_subject(format!("{host}:{port}"))
                            .with_detail(&format!(
                                "proxy_account_scope:{}:{reason}",
                                lease.username()
                            )),
                    );
                    send_client_denied(&mut conn, req.is_socks()).await;
                    finish_early(&rt, &user_traffic);
                    return;
                }
            }
        }
    }

    let action = if is_udp_assoc {
        RouteAction::Pool
    } else {
        rt.router.evaluate(host)
    };

    match action {
        RouteAction::Reject => {
            rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
            inner.audit_event(
                AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                    .with_subject(format!("{host}:{port}"))
                    .with_detail(&format!("proxy_pool_rule_reject:{}", rt.pool_id)),
            );
            send_client_denied(&mut conn, req.is_socks()).await;
            finish_early(&rt, &user_traffic);
        }
        RouteAction::Direct => {
            if let Some(ref lease) = account_lease {
                if !lease.check_direct(&rt.pool_id) {
                    rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                    send_client_denied(&mut conn, req.is_socks()).await;
                    finish_early(&rt, &user_traffic);
                    return;
                }
            }
            rt.direct_hits.fetch_add(1, Ordering::Relaxed);
            handle_direct_route(&inner, &rt, conn, req, user_traffic, account_lease).await;
        }
        RouteAction::Node { node_uuid } => {
            if let Some(ref lease) = account_lease {
                let is_member = rt.members.iter().any(|m| m == &node_uuid);
                if !lease.check_egress_node(&node_uuid, &rt.pool_id, is_member) {
                    rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                    send_client_denied(&mut conn, req.is_socks()).await;
                    finish_early(&rt, &user_traffic);
                    return;
                }
            }
            handle_node_route(
                &inner,
                &rt,
                conn,
                req,
                vec![node_uuid],
                pinned_ip,
                peer_ip,
                user_traffic,
                account_lease,
            )
            .await;
        }
        RouteAction::Pool => {
            let mut candidates =
                select_candidates(rt.strategy, &rt.members, &rt.rr_counter, |uuid| {
                    if inner.route_and_sender(uuid).is_some() {
                        Some(inner.rtt.snapshot(uuid).0)
                    } else {
                        None
                    }
                });
            if let Some(ref lease) = account_lease {
                let before = candidates.len();
                candidates.retain(|u| lease.permits_egress_node(u, &rt.pool_id, true));
                if before > 0 && candidates.is_empty() {
                    lease.record_scope_denied();
                    rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                    send_client_denied(&mut conn, req.is_socks()).await;
                    finish_early(&rt, &user_traffic);
                    return;
                }
            }
            if candidates.is_empty() {
                send_client_unavailable(&mut conn, req.is_socks()).await;
                finish_early(&rt, &user_traffic);
                return;
            }
            handle_node_route(
                &inner,
                &rt,
                conn,
                req,
                candidates,
                pinned_ip,
                peer_ip,
                user_traffic,
                account_lease,
            )
            .await;
        }
    }
}

pub(super) fn finish_early(
    rt: &PoolRuntime,
    user_traffic: &Option<(Arc<ProxyAllowlistRegistry>, String)>,
) {
    rt.metrics.on_close();
    if let Some((reg, owner)) = user_traffic {
        reg.record_conn_close(owner);
    }
}

async fn send_client_denied(conn: &mut TcpStream, is_socks: bool) {
    if is_socks {
        let _ = conn
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
    } else {
        let _ = conn
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\nBlocked by Undertow Pool\r\n",
            )
            .await;
    }
}

async fn send_client_unavailable(conn: &mut TcpStream, is_socks: bool) {
    if is_socks {
        let _ = conn
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
    } else {
        let _ = conn
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
    }
}

async fn send_client_bad_gateway(conn: &mut TcpStream, is_socks: bool) {
    if is_socks {
        let _ = conn
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
    } else {
        let _ = conn
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
    }
}

async fn handle_direct_route(
    inner: &Arc<ControllerInner>,
    rt: &Arc<PoolRuntime>,
    mut conn: TcpStream,
    req: ClientRequest,
    user_traffic: Option<(Arc<ProxyAllowlistRegistry>, String)>,
    account_lease: Option<ProxyAccountLease>,
) {
    let (host, port) = req.target();
    let deadline = tokio::time::Instant::now() + DIRECT_CONNECT_TIMEOUT;
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(iter)) => iter.take(8).collect(),
            _ => {
                send_client_bad_gateway(&mut conn, req.is_socks()).await;
                finish_early(rt, &user_traffic);
                return;
            }
        };
    if addrs.is_empty() {
        send_client_bad_gateway(&mut conn, req.is_socks()).await;
        finish_early(rt, &user_traffic);
        return;
    }
    // Defense-in-depth against DNS rebinding:
    // 1) Re-evaluate explicit IP/CIDR pool routing rules on EVERY resolved IP (deny if any resolved
    //    IP explicitly matches Reject / Node / Pool rather than Direct, while preserving domain-based Direct rules!).
    // 2) Re-check EVERY resolved IP against proxy_acl SSRF/deny rules (without breaking domain allow_rules).
    for sa in &addrs {
        if let Some(ip_act) = rt.router.evaluate_ip_rules(sa.ip()) {
            if !matches!(ip_act, RouteAction::Direct) {
                rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(sa.to_string())
                        .with_detail(&format!("proxy_pool_direct_rebind_denied:{}", rt.pool_id)),
                );
                send_client_denied(&mut conn, req.is_socks()).await;
                finish_early(rt, &user_traffic);
                return;
            }
        }
        if inner.proxy_acl.is_enabled() {
            if let Err(reason) = inner.proxy_acl.check_resolved_ip(sa.ip(), sa.port()) {
                rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(sa.to_string())
                        .with_detail(&format!("proxy_pool_direct_acl:{}:{reason}", rt.pool_id)),
                );
                send_client_denied(&mut conn, req.is_socks()).await;
                finish_early(rt, &user_traffic);
                return;
            }
        }
        if let Some(ref lease) = account_lease {
            if let Err(reason) = lease.check_target_scope(host, port, Some(sa.ip())).await {
                rt.rejected_hits.fetch_add(1, Ordering::Relaxed);
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(sa.to_string())
                        .with_detail(&format!(
                            "proxy_account_direct_scope:{}:{reason}",
                            lease.username()
                        )),
                );
                send_client_denied(&mut conn, req.is_socks()).await;
                finish_early(rt, &user_traffic);
                return;
            }
        }
    }

    let mut upstream = None;
    for sa in addrs {
        if let Ok(Ok(s)) = tokio::time::timeout_at(deadline, TcpStream::connect(sa)).await {
            upstream = Some(s);
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        send_client_bad_gateway(&mut conn, req.is_socks()).await;
        finish_early(rt, &user_traffic);
        return;
    };

    let (initial_tx, client_tx_closed) = match req {
        ClientRequest::Socks5 { .. } => {
            if conn
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
            {
                finish_early(rt, &user_traffic);
                return;
            }
            (Bytes::new(), false)
        }
        ClientRequest::HttpConnect { trailing, .. } => {
            if conn
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                finish_early(rt, &user_traffic);
                return;
            }
            (trailing, false)
        }
        ClientRequest::HttpPlain { rewritten_req, .. } => (rewritten_req, true),
    };

    if !initial_tx.is_empty() {
        if let Some(ref tb) = rt.throttle {
            tb.consume(initial_tx.len()).await;
        }
        if let Some(ref lease) = account_lease {
            lease.throttle_bytes(initial_tx.len()).await;
            if !lease.consume_bytes(inner, initial_tx.len() as u64, 0) {
                finish_early(rt, &user_traffic);
                return;
            }
        }
        if upstream.write_all(&initial_tx).await.is_err() {
            finish_early(rt, &user_traffic);
            return;
        }
        rt.metrics.record_tx(initial_tx.len());
        if let Some((reg, owner)) = &user_traffic {
            reg.record_tx(owner, initial_tx.len());
        }
    }

    bridge_direct_tcp(
        inner,
        conn,
        upstream,
        rt,
        client_tx_closed,
        user_traffic,
        account_lease,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_node_route(
    inner: &Arc<ControllerInner>,
    rt: &Arc<PoolRuntime>,
    mut conn: TcpStream,
    req: ClientRequest,
    candidates: Vec<String>,
    pinned_ip: Option<std::net::IpAddr>,
    peer_ip: Option<std::net::IpAddr>,
    user_traffic: Option<(Arc<ProxyAllowlistRegistry>, String)>,
    account_lease: Option<ProxyAccountLease>,
) {
    let local_ip = local_ip_of(&conn);
    let (cmd, addr_bytes) = match &req {
        ClientRequest::Socks5 {
            cmd,
            port,
            raw_addr,
            ..
        } => {
            let bytes = if *cmd == 0x01 {
                if let Some(ip) = pinned_ip {
                    encode_socks_addr(&ip.to_string(), *port).unwrap_or_else(|_| raw_addr.clone())
                } else {
                    raw_addr.clone()
                }
            } else {
                raw_addr.clone()
            };
            (*cmd, bytes)
        }
        ClientRequest::HttpConnect { host, port, .. }
        | ClientRequest::HttpPlain { host, port, .. } => {
            let dial_host = pinned_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| host.clone());
            match encode_socks_addr(&dial_host, *port) {
                Ok(b) => (0x01u8, b),
                Err(_) => {
                    let _ = conn
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    finish_early(rt, &user_traffic);
                    return;
                }
            }
        }
    };

    let mut established = None;
    let mut last_socks_reply: Option<Vec<u8>> = None;
    for node_uuid in candidates {
        let Some((route, tx)) = inner.route_and_sender(&node_uuid) else {
            continue;
        };
        let (node_user, node_pass) = inner.socks.node_wire_creds(&node_uuid);
        let seq = inner.next_global_seq();
        let rx = inner.socks_tcp_mux.register_stream(seq, &node_uuid, 1024);
        let close_rx = inner.socks_tcp_mux.close_watch(seq);
        inner.fin_tracker.register(seq);
        inner
            .socks
            .bind_seq(seq, node_uuid.clone(), local_ip, peer_ip);
        rt.track_seq(seq, &node_uuid);

        match drive_node_socks5_request(
            &tx,
            rx,
            &node_uuid,
            &route,
            seq,
            &node_user,
            &node_pass,
            cmd,
            &addr_bytes,
            &inner.fin_tracker,
        )
        .await
        {
            Ok((rx, leftover, reply)) if reply.get(1).copied().unwrap_or(1) == 0x00 => {
                established = Some((node_uuid, route, tx, seq, rx, close_rx, leftover, reply));
                break;
            }
            Ok((_, _, reply)) => {
                cleanup_failed_attempt(inner, rt, seq, &node_uuid, &route, &tx).await;
                last_socks_reply = Some(reply);
                break;
            }
            Err(_) => {
                cleanup_failed_attempt(inner, rt, seq, &node_uuid, &route, &tx).await;
                continue;
            }
        }
    }

    let Some((node_uuid, route, tx, seq, rx, close_rx, pre_rx, reply)) = established else {
        if req.is_socks() {
            if let Some(rep) = last_socks_reply {
                let _ = conn.write_all(&rep).await;
            } else {
                send_client_unavailable(&mut conn, true).await;
            }
        } else {
            send_client_bad_gateway(&mut conn, false).await;
        }
        finish_early(rt, &user_traffic);
        return;
    };

    if rt.strategy == PoolStrategy::Failover
        && rt
            .members
            .first()
            .is_some_and(|primary| primary != &node_uuid)
    {
        inner.audit_event(
            AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
                .with_subject(&rt.pool_id)
                .with_detail(&format!("pool_failover:to={node_uuid}")),
        );
    }

    rt.record_member_hit(&node_uuid);

    let (pre_tx, client_tx_closed) = match req {
        ClientRequest::Socks5 { .. } => {
            if conn.write_all(&reply).await.is_err() {
                cleanup_failed_attempt(inner, rt, seq, &node_uuid, &route, &tx).await;
                finish_early(rt, &user_traffic);
                return;
            }
            (Bytes::new(), false)
        }
        ClientRequest::HttpConnect { trailing, .. } => {
            if conn
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                cleanup_failed_attempt(inner, rt, seq, &node_uuid, &route, &tx).await;
                finish_early(rt, &user_traffic);
                return;
            }
            (trailing, false)
        }
        ClientRequest::HttpPlain { rewritten_req, .. } => (rewritten_req, true),
    };

    bridge_pool_node_tcp(
        inner,
        rt,
        conn,
        rx,
        close_rx,
        seq,
        node_uuid,
        route,
        tx,
        pre_rx,
        pre_tx,
        client_tx_closed,
        user_traffic,
        account_lease,
    )
    .await;
}
