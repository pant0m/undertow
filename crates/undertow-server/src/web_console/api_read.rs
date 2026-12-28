//! Read-only V4 `/api/v1/*` projection endpoints (snapshot, nodes, tunnels, fleet, revocations, audit).

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::operators::OperatorRole;
use crate::services::desired_tunnels::DesiredTunnelKind;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;
use crate::web_console::views::{
    now_unix_ms, short_fingerprint, NodeView, SnapshotView, TunnelServiceView,
};

#[derive(Debug, Deserialize)]
pub struct NodesQuery {
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TunnelsQuery {
    pub node_id: Option<String>,
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<usize>,
}

pub async fn get_snapshot(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<SnapshotView>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let topo = st.controller.topology_snapshot();
    let mut fleet = st.controller.fleet_summary();
    let (ops_cfg, _rev, ops_healthy, ops_err) = st.operator_health();
    let socks_count = st.controller.all_socks_services().len();
    let forward_count = st.controller.all_forward_services().len();
    let backward_count = st.controller.all_backward_services().len();
    let desired_tunnels = st.controller.desired_tunnels();
    let all_desired_cascades = st.controller.desired_cascades();
    let cascades_load_error = st.controller.cascades_load_error();
    let all_listeners = st.controller.list_listeners();
    let all_dials = st.controller.list_active_dials();
    let listeners_count = all_listeners.len();
    let active_dials_count = all_dials.len();
    let listeners_load_error = st.controller.listeners_load_error();
    let all_pools = st.controller.list_proxy_pools();
    let proxy_pools_count = all_pools.len();
    let proxy_pools_load_error = st.controller.proxy_pools_load_error();
    let all_tuns = st.controller.list_tun_interfaces();
    let proxy_accounts_count = st.controller.list_proxy_accounts().len();
    let proxy_accounts_require_auth = st.controller.proxy_accounts_require_auth();
    let webhooks_count = st.controller.list_webhooks().len();
    let ha_status = st.controller.ha_status();
    let mut proxy_acl = st.controller.proxy_acl_view();
    // P1-05: redact detailed listener targets, fleet.listen_addr & custom ACL/pool/TUN route lists for read-only viewer/shared accounts.
    let is_viewer_only = p.is_shared || p.role == OperatorRole::Viewer;
    let (listeners, active_dials, desired_cascades, proxy_pools, tun_interfaces) = if is_viewer_only
    {
        fleet.listen_addr = None;
        proxy_acl.allow_rules.clear();
        proxy_acl.deny_rules.clear();
        let mut redacted_pools = all_pools;
        for pool in &mut redacted_pools {
            pool.rules.clear();
        }
        let mut redacted_tuns = all_tuns;
        for tun in &mut redacted_tuns {
            tun.routes.clear();
        }
        (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            redacted_pools,
            redacted_tuns,
        )
    } else {
        (
            all_listeners,
            all_dials,
            all_desired_cascades,
            all_pools,
            all_tuns,
        )
    };
    let audit_health = st.controller.audit_health();

    Ok(Json(SnapshotView {
        instance: st.instance_id.clone(),
        revision: st.current_event_rev().to_string(),
        as_of_ms: now_unix_ms(),
        mode: st.mode.as_str(),
        roots: topo.root_uuids(),
        node_count: topo.iter_nodes().count(),
        socks_count,
        forward_count,
        backward_count,
        desired_tunnels,
        desired_cascades,
        cascades_load_error,
        listeners_count,
        active_dials_count,
        listeners_load_error,
        listeners,
        active_dials,
        proxy_pools_count,
        proxy_pools_load_error,
        proxy_pools,
        tun_interfaces,
        proxy_accounts_count,
        proxy_accounts_require_auth,
        webhooks_count,
        ha_status,
        proxy_acl,
        fleet: fleet.clone(),
        audit_health,
        operators_configured: ops_cfg,
        operators_healthy: ops_healthy,
        operators_error: ops_err,
        capabilities: p.capabilities(
            st.mode,
            fleet.enabled,
            fleet.read_only,
            fleet.enroll_enabled,
        ),
    }))
}

pub async fn get_nodes(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Query(query): Query<NodesQuery>,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let topo = st.controller.topology_snapshot();
    let all_nodes: Vec<_> = topo.iter_nodes().cloned().collect();
    let needle = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut items = Vec::with_capacity(all_nodes.len());
    for n in &all_nodes {
        let obs = st.observations.touch(&n.uuid);
        if let Some(ref q) = needle {
            let hit = n.uuid.to_ascii_lowercase().contains(q)
                || n.current_hostname.to_ascii_lowercase().contains(q)
                || n.memo.to_ascii_lowercase().contains(q)
                || n.current_ip.to_ascii_lowercase().contains(q)
                || n.os.to_ascii_lowercase().contains(q)
                || n.lan_ips
                    .iter()
                    .any(|ip| ip.to_ascii_lowercase().contains(q));
            if !hit {
                continue;
            }
        }
        let descendants = all_nodes
            .iter()
            .filter(|other| other.uuid != n.uuid && topo.is_descendant_of(&other.uuid, &n.uuid))
            .count();
        let serial = st.controller.node_cert_serial(&n.uuid);
        let fp = st
            .controller
            .node_pubkey_hex(&n.uuid)
            .map(|h| short_fingerprint(&h));
        let parent_id = if n.parent_uuid == undertow_protocol::CONTROLLER_UUID {
            None
        } else {
            Some(n.parent_uuid.clone())
        };
        let (rtt_ms, reconnect_count) = st.controller.node_rtt(&n.uuid);
        items.push(NodeView {
            id: n.uuid.clone(),
            numeric_id: n.id_num,
            parent_id,
            ip: n.current_ip.clone(),
            os: n.os.clone(),
            arch: n.arch.clone(),
            lan_ips: n.lan_ips.clone(),
            user: n.current_user.clone(),
            hostname: n.current_hostname.clone(),
            memo: n.memo.clone(),
            memo_etag: format!("v{}", obs.memo_version),
            state: "on",
            auth_mode: if serial.is_some() {
                "v3_cert"
            } else {
                "legacy_psk"
            },
            e2e_ready: st.controller.has_e2e_session(&n.uuid),
            pubkey_fingerprint: fp,
            cert_serial: serial.map(|s| s.to_string()),
            connected_at_ms: obs.first_seen_ms,
            observed_ms: obs.last_observed_ms,
            descendants_count: descendants,
            session_busy: st.controller.is_node_session_active(&n.uuid),
            rtt_ms,
            reconnect_count,
        });
    }
    Ok(Json(json!({ "items": items })))
}

pub async fn get_node_detail(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<NodeView>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let topo = st.controller.topology_snapshot();
    let all_nodes: Vec<_> = topo.iter_nodes().cloned().collect();
    let n = all_nodes
        .iter()
        .find(|n| n.uuid == id)
        .ok_or_else(|| ApiError::not_found("未找到该在线节点。"))?;
    let obs = st.observations.touch(&n.uuid);
    let descendants = all_nodes
        .iter()
        .filter(|other| other.uuid != n.uuid && topo.is_descendant_of(&other.uuid, &n.uuid))
        .count();
    let serial = st.controller.node_cert_serial(&n.uuid);
    let fp = st
        .controller
        .node_pubkey_hex(&n.uuid)
        .map(|h| short_fingerprint(&h));
    let parent_id = if n.parent_uuid == undertow_protocol::CONTROLLER_UUID {
        None
    } else {
        Some(n.parent_uuid.clone())
    };
    let (rtt_ms, reconnect_count) = st.controller.node_rtt(&n.uuid);
    Ok(Json(NodeView {
        id: n.uuid.clone(),
        numeric_id: n.id_num,
        parent_id,
        ip: n.current_ip.clone(),
        os: n.os.clone(),
        arch: n.arch.clone(),
        lan_ips: n.lan_ips.clone(),
        user: n.current_user.clone(),
        hostname: n.current_hostname.clone(),
        memo: n.memo.clone(),
        memo_etag: format!("v{}", obs.memo_version),
        state: "on",
        auth_mode: if serial.is_some() {
            "v3_cert"
        } else {
            "legacy_psk"
        },
        e2e_ready: st.controller.has_e2e_session(&n.uuid),
        pubkey_fingerprint: fp,
        cert_serial: serial.map(|s| s.to_string()),
        connected_at_ms: obs.first_seen_ms,
        observed_ms: obs.last_observed_ms,
        descendants_count: descendants,
        session_busy: st.controller.is_node_session_active(&n.uuid),
        rtt_ms,
        reconnect_count,
    }))
}

pub async fn get_tunnels(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Query(query): Query<TunnelsQuery>,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let desired = st.controller.desired_tunnels();
    let mut items = Vec::new();

    for s in st.controller.all_socks_services() {
        let addr_s = s.listen_addr.to_string();
        let matched = desired
            .iter()
            .find(|d| d.node_uuid == s.node_uuid && d.kind == DesiredTunnelKind::Socks);
        items.push(TunnelServiceView {
            id: format!("socks:{}:{addr_s}", s.node_uuid),
            node_id: s.node_uuid,
            kind: "socks",
            choice: None,
            source_label: format!("控制端 {addr_s}"),
            target_label: "按请求目标决定".to_string(),
            active_conns: s.active_conns.to_string(),
            tx_bytes: Some(s.metrics.tx_bytes.to_string()),
            rx_bytes: Some(s.metrics.rx_bytes.to_string()),
            has_auth: !s.username.is_empty() || !s.password.is_empty(),
            auto_restore: matched.map(|d| d.auto_restore).unwrap_or(false),
            desired_rule_id: matched.map(|d| d.id.clone()),
            expires_at_ms: matched.and_then(|d| d.expires_at_ms),
            remaining_secs: matched.and_then(|d| d.remaining_secs),
            state: "on",
        });
    }
    for f in st.controller.all_forward_services() {
        let addr_s = f.local_addr.to_string();
        let matched = desired.iter().find(|d| {
            d.node_uuid == f.node_uuid
                && d.kind == DesiredTunnelKind::Forward
                && d.listen_addr == addr_s
        });
        items.push(TunnelServiceView {
            id: format!("forward:{}:{}", f.node_uuid, f.choice),
            node_id: f.node_uuid,
            kind: "forward",
            choice: Some(f.choice),
            source_label: format!("控制端 {addr_s}"),
            target_label: format!("节点内网 {}", f.remote_addr),
            active_conns: f.active_conns.to_string(),
            tx_bytes: Some(f.metrics.tx_bytes.to_string()),
            rx_bytes: Some(f.metrics.rx_bytes.to_string()),
            has_auth: false,
            auto_restore: matched.map(|d| d.auto_restore).unwrap_or(false),
            desired_rule_id: matched.map(|d| d.id.clone()),
            expires_at_ms: matched.and_then(|d| d.expires_at_ms),
            remaining_secs: matched.and_then(|d| d.remaining_secs),
            state: "on",
        });
    }
    for b in st.controller.all_backward_services() {
        let matched = desired.iter().find(|d| {
            d.node_uuid == b.node_uuid
                && d.kind == DesiredTunnelKind::Backward
                && d.listen_addr == b.rport
        });
        items.push(TunnelServiceView {
            id: format!("backward:{}:{}", b.node_uuid, b.choice),
            node_id: b.node_uuid,
            kind: "backward",
            choice: Some(b.choice),
            source_label: format!("节点侧监听 {}", b.rport),
            target_label: format!("控制端 {}", b.lport),
            active_conns: b.active_conns.to_string(),
            tx_bytes: None,
            rx_bytes: None,
            has_auth: false,
            auto_restore: matched.map(|d| d.auto_restore).unwrap_or(false),
            desired_rule_id: matched.map(|d| d.id.clone()),
            expires_at_ms: matched.and_then(|d| d.expires_at_ms),
            remaining_secs: matched.and_then(|d| d.remaining_secs),
            state: "on",
        });
    }

    if let Some(ref nid) = query.node_id {
        items.retain(|i| i.node_id == *nid);
    }
    if let Some(ref k) = query.kind {
        if k != "all" {
            items.retain(|i| i.kind == k.as_str());
        }
    }

    Ok(Json(json!({
        "items": items,
        "desired": desired,
    })))
}

pub async fn get_fleet_summary(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let mut summary = st.controller.fleet_summary();
    if p.is_shared || p.role == OperatorRole::Viewer {
        summary.listen_addr = None;
    }
    Ok(Json(json!(summary)))
}

pub async fn get_revocations(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    if p.is_shared || p.role != OperatorRole::Admin {
        return Err(ApiError::forbidden(
            "admin_required",
            "吊销明细仅限具名 admin 查看。",
        ));
    }
    let (uuids, pubkeys, serials) = st.controller.revocation_counts();
    let entries = st.controller.revoked_nodes();
    Ok(Json(json!({
        "counts": {
            "uuids": uuids,
            "pubkeys": pubkeys,
            "serials": serials,
        },
        "entries": entries,
    })))
}

pub async fn get_audit(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let limit = query.limit.unwrap_or(50).min(200);
    let (entries, health) = st.controller.audit_snapshot(limit);

    // Locked RBAC: viewer gets ONLY health summary; operator gets own attributed events; admin gets global projection.
    if p.is_shared || p.role == OperatorRole::Viewer {
        return Ok(Json(json!({
            "scope": "summary_only",
            "health": health,
            "items": [],
        })));
    }
    let filtered: Vec<_> = if p.role == OperatorRole::Admin {
        entries
    } else {
        entries
            .into_iter()
            .filter(|e| e.event.actor_id.as_deref() == Some(p.actor.as_str()))
            .collect()
    };
    Ok(Json(json!({
        "scope": if p.role == OperatorRole::Admin { "global" } else { "self" },
        "health": health,
        "items": filtered,
    })))
}
