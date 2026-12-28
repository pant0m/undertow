//! Cascade child node management APIs (`listen`, `connect`, `sshtunnel`).

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct ListenReqBody {
    #[serde(default)]
    pub method: u16,
    #[serde(default)]
    pub addr: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Deserialize)]
pub struct ConnectReqBody {
    pub addr: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Deserialize)]
pub struct SshTunnelReqBody {
    pub ssh_addr: String,
    pub agent_port: String,
    pub username: String,
    #[serde(default)]
    pub password: String,
}

pub async fn post_listen(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<ListenReqBody>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    if req.method > 2 {
        return Err(ApiError::bad_request(
            "listen method 仅支持 0（常规监听）、1（iptables 端口复用）或 2（SO_REUSEPORT 端口复用）。",
        ));
    }
    let rule_id = st
        .controller
        .listen_with_auto(&node_id, req.method, req.addr.trim(), req.auto_restore)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_node_listen"),
    );
    Ok(Json(json!({
        "ok": true,
        "node_id": node_id,
        "method": req.method,
        "addr": req.addr.trim(),
        "auto_restore": req.auto_restore && req.method == 0,
        "rule_id": rule_id,
    })))
}

pub async fn post_connect(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<ConnectReqBody>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let rule_id = st
        .controller
        .connect_node_with_auto(&node_id, req.addr.trim(), req.auto_restore)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_node_connect"),
    );
    Ok(Json(json!({
        "ok": true,
        "node_id": node_id,
        "auto_restore": req.auto_restore,
        "rule_id": rule_id,
    })))
}

pub async fn delete_desired_cascade(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let removed = st
        .controller
        .remove_desired_cascade(&rule_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !removed {
        return Err(ApiError::not_found("未找到该常驻级联规则"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&rule_id)
            .with_detail("web_desired_cascade_deleted"),
    );
    Ok(Json(json!({ "ok": true, "deleted": rule_id })))
}

pub async fn post_sshtunnel(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<SshTunnelReqBody>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    // Password-only via Web API (arbitrary server key paths are intentionally forbidden over HTTP).
    st.controller
        .ssh_tunnel(
            &node_id,
            0,
            req.ssh_addr.trim(),
            req.agent_port.trim(),
            req.username.trim(),
            &req.password,
            None,
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_sshtunnel"),
    );
    Ok(Json(json!({ "ok": true, "node_id": node_id })))
}
