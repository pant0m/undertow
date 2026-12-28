//! Observability, Prometheus `/metrics`, live trend series, and Webhook alerting REST APIs.

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::webhooks::{CreateWebhookSpec, PatchWebhookSpec};
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

/// Authenticated Prometheus text exposition endpoint (`GET /metrics`).
pub async fn get_prometheus_metrics(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let body = st.controller.render_prometheus_metrics();
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

/// Returns the 10-minute telemetry ring-buffer trend series (`GET /api/v1/telemetry/series`).
pub async fn get_telemetry_series(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let view = st.controller.telemetry_series();
    Ok(Json(json!(view)))
}

pub async fn get_webhooks(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let items = st.controller.list_webhooks();
    let load_error = st.controller.webhooks_load_error();
    let is_admin = !p.is_shared && p.role == OperatorRole::Admin;
    if !is_admin {
        return Ok(Json(json!({
            "scope": "summary_only",
            "count": items.len(),
            "enabled_count": items.iter().filter(|w| w.enabled).count(),
            "load_error": load_error,
            "items": [],
        })));
    }
    Ok(Json(json!({
        "scope": "full",
        "count": items.len(),
        "enabled_count": items.iter().filter(|w| w.enabled).count(),
        "load_error": load_error,
        "items": items,
    })))
}

pub async fn post_create_webhook(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(spec): Json<CreateWebhookSpec>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let view = st
        .controller
        .create_webhook(spec)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&view.id)
            .with_detail(&format!("webhook_created:{:?}", view.channel)),
    );
    Ok((StatusCode::CREATED, Json(json!(view))))
}

pub async fn patch_webhook(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(patch): Json<PatchWebhookSpec>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let updated = st
        .controller
        .update_webhook(&id, patch)
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("未找到指定的告警 Webhook。"))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("webhook_updated"),
    );
    Ok(Json(json!(updated)))
}

pub async fn delete_webhook(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let deleted = st
        .controller
        .delete_webhook(&id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !deleted {
        return Err(ApiError::not_found("未找到指定的告警 Webhook。"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("webhook_deleted"),
    );
    Ok(Json(json!({ "deleted": true })))
}

pub async fn post_test_webhook(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let res = st
        .controller
        .test_webhook(&id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("未找到指定的告警 Webhook。"))?;
    st.controller.audit_event(
        AuditEvent::new(
            AuditAction::OperatorCommand,
            if res.ok {
                AuditOutcome::Success
            } else {
                AuditOutcome::Error
            },
        )
        .with_actor(&p.actor)
        .with_subject(&id)
        .with_detail("webhook_tested"),
    );
    Ok(Json(json!(res)))
}
