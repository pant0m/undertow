//! Multi-tenant proxy account pool & quota governance REST APIs (`/api/v1/proxy-accounts`).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::proxy_accounts::{CreateProxyAccountSpec, PatchProxyAccountSpec};
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

#[derive(Debug, Deserialize)]
pub struct ProxyAccountsPolicyReq {
    pub require_auth: bool,
}

pub async fn get_proxy_accounts(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let items = st.controller.list_proxy_accounts();
    let require_auth = st.controller.proxy_accounts_require_auth();
    let load_error = st.controller.proxy_accounts_load_error();
    let is_admin = !p.is_shared && p.role == OperatorRole::Admin;
    if !is_admin {
        return Ok(Json(json!({
            "scope": "summary_only",
            "require_auth": require_auth,
            "count": items.len(),
            "enabled_count": items.iter().filter(|a| a.enabled && !a.expired).count(),
            "load_error": load_error,
            "items": [],
        })));
    }
    Ok(Json(json!({
        "scope": "full",
        "require_auth": require_auth,
        "count": items.len(),
        "enabled_count": items.iter().filter(|a| a.enabled && !a.expired).count(),
        "load_error": load_error,
        "items": items,
    })))
}

pub async fn post_create_proxy_account(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(spec): Json<CreateProxyAccountSpec>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let (account, generated_once) = st
        .controller
        .create_proxy_account(spec)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&account.username)
            .with_detail(&format!("proxy_account_created:{}", account.id)),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "account": account,
            "generated_password_once": generated_once,
        })),
    ))
}

pub async fn patch_proxy_account(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(patch): Json<PatchProxyAccountSpec>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let updated = st
        .controller
        .update_proxy_account(&id, patch)
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("未找到指定的代理租户账号。"))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&updated.username)
            .with_detail(&format!("proxy_account_updated:{id}")),
    );
    Ok(Json(json!(updated)))
}

pub async fn delete_proxy_account(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let deleted = st
        .controller
        .delete_proxy_account(&id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !deleted {
        return Err(ApiError::not_found("未找到指定的代理租户账号。"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("proxy_account_deleted"),
    );
    Ok(Json(json!({ "deleted": true })))
}

pub async fn post_reset_proxy_account_usage(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let updated = st
        .controller
        .reset_proxy_account_usage(&id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("未找到指定的代理租户账号。"))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&updated.username)
            .with_detail(&format!("proxy_account_usage_reset:{id}")),
    );
    Ok(Json(json!(updated)))
}

pub async fn put_proxy_accounts_policy(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<ProxyAccountsPolicyReq>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    st.controller
        .set_proxy_accounts_require_auth(req.require_auth)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject("proxy_accounts")
            .with_detail(if req.require_auth {
                "proxy_accounts_require_auth_on"
            } else {
                "proxy_accounts_require_auth_off"
            }),
    );
    Ok(Json(json!({ "require_auth": req.require_auth })))
}
