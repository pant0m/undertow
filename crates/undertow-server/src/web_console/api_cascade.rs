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

#[derive(Debug, Deserialize)]
pub struct ListenReqBody {
    #[serde(default)]
    pub method: u16,
    #[serde(default)]
    pub addr: String,
}

#[derive(Debug, Deserialize)]
pub struct ConnectReqBody {
    pub addr: String,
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
    if req.method > 1 {
        return Err(ApiError::bad_request("listen method 仅支持 0（常规监听）或 1（端口复用）。"));
    }
    st.controller
        .listen(&node_id, req.method, req.addr.trim())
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
    })))
}

pub async fn post_connect(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<ConnectReqBody>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    st.controller
        .connect_node(&node_id, req.addr.trim())
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_node_connect"),
    );
    Ok(Json(json!({ "ok": true, "node_id": node_id })))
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
