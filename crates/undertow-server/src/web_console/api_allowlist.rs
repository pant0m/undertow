//! Isolated API-Key dynamic IP allowlist (`curl` knock) & OpenResty `stream_lua` integration APIs.
//!
//! Security properties:
//! - `POST /api/v1/allowlist/knock` accepts ONLY `Authorization: Bearer <api_key>` matched against
//!   `api_key_sha256` in `operators.toml` (NEVER accepts login `token_sha256`, NEVER accepts cookies).
//! - Client IP comes from real TCP `peer_addr`; `X-Real-IP` is trusted ONLY when `--web-trusted-proxy`
//!   is explicitly enabled AND the TCP peer is loopback.
//! - `GET /api/v1/allowlist/check` is loopback-only for co-located OpenResty `ngx_stream_lua`.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::allowlist::DEFAULT_ALLOWLIST_TTL_SECS;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

#[derive(Debug, Clone, Copy)]
pub struct PeerAddrExt(pub SocketAddr);

#[derive(Debug, Deserialize)]
pub struct KnockQuery {
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct CheckIpQuery {
    pub ip: String,
}

#[derive(Debug, Deserialize)]
pub struct PolicyUpdateReq {
    pub enforced: bool,
}

fn resolve_client_ip(st: &SharedWebState, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if st.origin.trusted_proxy && peer.ip().is_loopback() {
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return real_ip;
        }
    }
    peer.ip()
}

/// Active `curl` knock endpoint: authenticates strictly via isolated `api_key_sha256` Bearer key
/// and adds the caller's source IP to the controller's SOCKS5/Forward dynamic allowlist.
pub async fn post_allowlist_knock(
    State(st): State<SharedWebState>,
    Extension(PeerAddrExt(peer)): Extension<PeerAddrExt>,
    headers: HeaderMap,
    Query(query): Query<KnockQuery>,
) -> Result<Json<Value>, ApiError> {
    if st.extract_cookie_sid(&headers).is_some() {
        return Err(ApiError::forbidden(
            "api_key_only",
            "动态加白接口仅接受独立 API Key (Authorization: Bearer)，不接受浏览器会话 Cookie。",
        ));
    }
    let api_key = st.extract_bearer(&headers).ok_or_else(|| {
        ApiError::unauthorized("缺少独立代理加白 API Key（Authorization: Bearer <api_key>）。")
    })?;
    let Some(reg) = &st.operators else {
        return Err(ApiError::unavailable(
            "operators_required",
            "未配置 operators.toml，无法核验用户独立 api_key_sha256。",
        ));
    };
    let (_, healthy, _) = reg.state_snapshot();
    if !healthy {
        return Err(ApiError::unavailable(
            "operator_source_unavailable",
            "operators.toml 无法核验，已暂停动态加白。",
        ));
    }
    let Some(identity) = reg.authenticate_api_key(&api_key) else {
        st.controller.audit_event(
            AuditEvent::new(AuditAction::ControlAccessRejected, AuditOutcome::Denied)
                .with_subject(peer.ip().to_string())
                .with_detail("allowlist_invalid_api_key"),
        );
        return Err(ApiError::unauthorized(
            "API Key 无效（注意：登录令牌不能用于代理加白，请使用独立的 api_key_sha256）。",
        ));
    };

    let client_ip = resolve_client_ip(&st, &headers, peer);
    let ttl = query.ttl_secs.unwrap_or(DEFAULT_ALLOWLIST_TTL_SECS);
    let entry = st
        .controller
        .allowlist_grant(client_ip, &identity.name, ttl);
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&identity.name)
            .with_subject(client_ip.to_string())
            .with_detail("allowlist_knock_granted"),
    );

    Ok(Json(json!({
        "allowed": true,
        "enforced": st.controller.allowlist_enforced(),
        "entry": entry,
    })))
}

/// Loopback-only check endpoint for co-located OpenResty `ngx_stream_lua` edge gating.
pub async fn get_allowlist_check(
    State(st): State<SharedWebState>,
    Extension(PeerAddrExt(peer)): Extension<PeerAddrExt>,
    Query(query): Query<CheckIpQuery>,
) -> Result<Json<Value>, ApiError> {
    if !peer.ip().is_loopback() {
        return Err(ApiError::forbidden(
            "loopback_only",
            "allowlist check 接口仅限本机回环（如 OpenResty）调用。",
        ));
    }
    let ip: IpAddr = query
        .ip
        .trim()
        .parse()
        .map_err(|_| ApiError::bad_request("无效的 IP 地址参数。"))?;
    let enforced = st.controller.allowlist_enforced();
    let entry = st.controller.allowlist_check(ip);
    let allowed = !enforced || entry.is_some();
    Ok(Json(json!({
        "ip": ip.to_string(),
        "enforced": enforced,
        "allowed": allowed,
        "entry": entry,
    })))
}

pub async fn get_allowlist(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let enforced = st.controller.allowlist_enforced();
    let all = st.controller.allowlist_list();
    let all_stats = st.controller.allowlist_user_stats();
    if p.is_shared || p.role == OperatorRole::Viewer {
        return Ok(Json(json!({
            "enforced": enforced,
            "count": all.len(),
            "items": [],
            "user_stats": [],
        })));
    }
    let items: Vec<_> = if p.role == OperatorRole::Admin {
        all
    } else {
        all.into_iter().filter(|e| e.owner == p.actor).collect()
    };
    let user_stats: Vec<_> = if p.role == OperatorRole::Admin {
        all_stats
    } else {
        all_stats
            .into_iter()
            .filter(|s| s.owner == p.actor)
            .collect()
    };
    Ok(Json(json!({
        "enforced": enforced,
        "count": items.len(),
        "items": items,
        "user_stats": user_stats,
    })))
}

pub async fn put_allowlist_policy(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<PolicyUpdateReq>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    st.controller.set_allowlist_enforced(req.enforced);
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject("proxy_allowlist")
            .with_detail(if req.enforced {
                "allowlist_enforced_on"
            } else {
                "allowlist_enforced_off"
            }),
    );
    Ok(Json(json!({ "enforced": req.enforced })))
}

pub async fn delete_allowlist_ip(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(ip_raw): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let ip: IpAddr = ip_raw
        .trim()
        .parse()
        .map_err(|_| ApiError::bad_request("无效的 IP 地址。"))?;
    if p.role != OperatorRole::Admin {
        let owns = st
            .controller
            .allowlist_check(ip)
            .is_some_and(|e| e.owner == p.actor);
        if !owns {
            return Err(ApiError::forbidden(
                "not_owner",
                "仅可撤销本人加白的 IP，或由具名 admin 撤销。",
            ));
        }
    }
    let revoked = st.controller.allowlist_revoke(ip).is_some();
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(ip.to_string())
            .with_detail("allowlist_revoked"),
    );
    Ok(Json(json!({ "revoked": revoked, "ip": ip.to_string() })))
}
