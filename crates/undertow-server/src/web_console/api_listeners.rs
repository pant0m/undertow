//! Dynamic multi-protocol server listeners, active root dials, and proxy destination ACL APIs.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::listeners::{ActiveDialSpec, ListenerSpec};
use crate::services::proxy_acl::ProxyAclPolicy;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

#[derive(Debug, Deserialize)]
pub struct UpdateProxyAclReq {
    #[serde(default)]
    pub expected_version: Option<u64>,
    #[serde(flatten)]
    pub policy: ProxyAclPolicy,
}

pub async fn get_listeners(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let listeners = st.controller.list_listeners();
    let active_dials = st.controller.list_active_dials();
    let load_error = st.controller.listeners_load_error();
    if p.is_shared || p.role == OperatorRole::Viewer {
        return Ok(Json(json!({
            "scope": "summary_only",
            "listeners_count": listeners.len(),
            "active_dials_count": active_dials.len(),
            "load_error": load_error,
            "listeners": [],
            "active_dials": [],
        })));
    }
    Ok(Json(json!({
        "scope": "full",
        "listeners_count": listeners.len(),
        "active_dials_count": active_dials.len(),
        "load_error": load_error,
        "listeners": listeners,
        "active_dials": active_dials,
    })))
}

pub async fn post_add_listener(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(spec): Json<ListenerSpec>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let view = st
        .controller
        .add_listener(spec)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&view.local_addr)
            .with_detail(&format!("web_listener_added:{}", view.protocol)),
    );
    Ok((StatusCode::CREATED, Json(json!(view))))
}

pub async fn delete_listener(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let stopped = st
        .controller
        .remove_listener(&id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !stopped {
        return Err(ApiError::not_found("未找到该监听器，可能已被停止或删除。"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("web_listener_removed"),
    );
    Ok(Json(json!({ "stopped": true })))
}

pub async fn post_add_dial(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(spec): Json<ActiveDialSpec>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let view = st
        .controller
        .add_active_dial(spec)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&view.target_addr)
            .with_detail(&format!("web_active_dial_added:{}", view.protocol)),
    );
    Ok((StatusCode::CREATED, Json(json!(view))))
}

pub async fn delete_dial(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let stopped = st
        .controller
        .remove_active_dial(&id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !stopped {
        return Err(ApiError::not_found(
            "未找到该主动外连，可能已被断开或删除。",
        ));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("web_active_dial_removed"),
    );
    Ok(Json(json!({ "stopped": true })))
}

pub async fn get_proxy_acl(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let mut view = st.controller.proxy_acl_view();
    if p.is_shared || p.role == OperatorRole::Viewer {
        view.allow_rules.clear();
        view.deny_rules.clear();
    }
    Ok(Json(json!(view)))
}

pub async fn put_proxy_acl(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<UpdateProxyAclReq>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let view = st
        .controller
        .update_proxy_acl(req.policy, req.expected_version)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("acl_version_conflict") {
                ApiError::precondition_failed(
                    "acl_version_conflict",
                    "出口保护策略已被其他管理员修改，你的草稿还在；请刷新核对最新规则后再保存。",
                )
            } else {
                ApiError::bad_request(msg)
            }
        })?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject("proxy_acl")
            .with_detail(if view.enabled {
                "proxy_acl_updated_enabled"
            } else {
                "proxy_acl_updated_disabled"
            }),
    );
    Ok(Json(json!(view)))
}
