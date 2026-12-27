//! SOCKS5, Forward, Backward, and Desired-Tunnel auto-restore management APIs.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::sessions::random_hex_32;
use crate::web_console::state::SharedWebState;

#[derive(Debug, Deserialize)]
pub struct StartSocksReq {
    #[serde(default)]
    pub bind: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub generate_password: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Deserialize)]
pub struct StartForwardReq {
    pub local_bind: String,
    pub remote_addr: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Deserialize)]
pub struct StartBackwardReq {
    pub rport: String,
    pub lport: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Deserialize)]
pub struct ToggleAutoRestoreReq {
    pub auto_restore: bool,
}

fn default_true() -> bool {
    true
}

pub async fn post_start_socks(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<StartSocksReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let bind_spec = if req.bind.trim().is_empty() {
        "127.0.0.1:0".to_string()
    } else {
        req.bind.trim().to_string()
    };
    let (username, password, generated_once) = if req.generate_password {
        let u = if req.username.trim().is_empty() {
            "ut".to_string()
        } else {
            req.username.trim().to_string()
        };
        let pw = random_hex_32()
            .map(|h| h[..20].to_string())
            .map_err(|_| ApiError::unavailable("csprng_failed", "随机数生成失败。"))?;
        (u, pw.clone(), Some(pw))
    } else {
        (req.username.trim().to_string(), req.password.clone(), None)
    };

    let (addr, rule_id) = st
        .controller
        .socks_start_with_meta(
            &node_id,
            &bind_spec,
            &username,
            &password,
            req.name.trim(),
            req.auto_restore,
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_socks_started"),
    );

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "node_id": node_id,
            "listen_addr": addr.to_string(),
            "desired_rule_id": rule_id,
            "auto_restore": req.auto_restore,
            "has_auth": !username.is_empty() || !password.is_empty(),
            "username": if username.is_empty() { Value::Null } else { json!(username) },
            "generated_password_once": generated_once,
        })),
    ))
}

pub async fn delete_stop_socks(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let stopped = st
        .controller
        .socks_stop(&node_id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_socks_stopped"),
    );
    Ok(Json(json!({ "stopped": stopped })))
}

pub async fn post_start_forward(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<StartForwardReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let (addr, rule_id) = st
        .controller
        .forward_start_with_meta(
            &node_id,
            req.local_bind.trim(),
            req.remote_addr.trim(),
            req.name.trim(),
            req.auto_restore,
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_forward_started"),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "node_id": node_id,
            "local_addr": addr.to_string(),
            "remote_addr": req.remote_addr.trim(),
            "desired_rule_id": rule_id,
            "auto_restore": req.auto_restore,
        })),
    ))
}

pub async fn delete_stop_forward(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path((node_id, choice)): Path<(String, usize)>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let removed = st
        .controller
        .forward_stop(&node_id, choice)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_forward_stopped"),
    );
    Ok(Json(json!({ "removed": removed })))
}

pub async fn post_start_backward(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<StartBackwardReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let rule_id = st
        .controller
        .backward_start_with_meta(
            &node_id,
            req.lport.trim(),
            req.rport.trim(),
            req.name.trim(),
            req.auto_restore,
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_backward_started"),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "node_id": node_id,
            "rport": req.rport.trim(),
            "lport": req.lport.trim(),
            "desired_rule_id": rule_id,
            "auto_restore": req.auto_restore,
        })),
    ))
}

pub async fn delete_stop_backward(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path((node_id, choice)): Path<(String, usize)>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let removed = st
        .controller
        .backward_stop(&node_id, choice, None)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_backward_stopped"),
    );
    Ok(Json(json!({ "removed": removed })))
}

pub async fn patch_desired_tunnel(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(req): Json<ToggleAutoRestoreReq>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let updated = st
        .controller
        .set_tunnel_auto_restore(&rule_id, req.auto_restore)
        .ok_or_else(|| ApiError::not_found("未找到该持久化隧道规则。"))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&updated.node_uuid)
            .with_detail(if req.auto_restore {
                "tunnel_auto_restore_on"
            } else {
                "tunnel_auto_restore_off"
            }),
    );
    Ok(Json(json!(updated)))
}
