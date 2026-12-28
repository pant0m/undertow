//! High-Availability (HA) primary/standby synchronization & failover promotion REST APIs.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::ha_sync::HaSyncBundle;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

pub async fn get_ha_status(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    Ok(Json(json!(st.controller.ha_status())))
}

/// Exports a root-signed, AEAD-encrypted replication bundle for Standby controllers (Admin-only).
pub async fn get_ha_bundle(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    if p.is_shared || p.role != OperatorRole::Admin {
        return Err(ApiError::forbidden(
            "ha_bundle_admin_only",
            "导出 HA 主备同步包仅限具名管理员。",
        ));
    }
    let bundle = st
        .controller
        .export_ha_bundle()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!(bundle)))
}

/// Triggers an immediate pull synchronization from the configured Primary controller (Admin-only).
pub async fn post_ha_sync_now(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_ha_mutation(&headers, OperatorRole::Admin)?;
    let summary = st
        .controller
        .ha_sync_once()
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject("ha_controller")
            .with_detail(&format!(
                "ha_manual_sync_ok:rev={}",
                summary.bundle_revision
            )),
    );
    Ok(Json(json!(summary)))
}

/// Applies an externally uploaded signed HA bundle onto a Standby controller (Admin-only).
pub async fn post_ha_apply_bundle(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(bundle): Json<HaSyncBundle>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_ha_mutation(&headers, OperatorRole::Admin)?;
    let summary = st
        .controller
        .apply_ha_bundle(&bundle)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject("ha_controller")
            .with_detail(&format!(
                "ha_bundle_applied:rev={}",
                summary.bundle_revision
            )),
    );
    Ok(Json(json!(summary)))
}

/// Promotes a Standby controller into an active writable Primary controller (Admin-only).
pub async fn post_ha_promote(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_ha_mutation(&headers, OperatorRole::Admin)?;
    let status = st
        .controller
        .promote_ha_to_primary(&format!("manual:{}", p.actor))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    Ok(Json(json!(status)))
}
