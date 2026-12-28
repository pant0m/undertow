//! Controller-side L3 TUN virtual NIC & CIDR routing REST APIs (`/api/v1/tun`).
//!
//! All mutating operations strictly require named `Admin` role (creating kernel virtual NICs and
//! routing subnets are host-level privileged operations).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::tun::{TunInterfaceSpec, TunRouteSpec};
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

pub async fn get_tuns(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let mut items = st.controller.list_tun_interfaces();
    let is_viewer_only = p.is_shared || p.role == OperatorRole::Viewer;
    if is_viewer_only {
        for item in &mut items {
            item.routes.clear();
        }
    }
    Ok(Json(json!({
        "scope": if is_viewer_only { "summary_only" } else { "full" },
        "count": items.len(),
        "items": items,
    })))
}

pub async fn post_create_tun(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(spec): Json<TunInterfaceSpec>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let view = st
        .controller
        .create_tun(spec)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&view.name)
            .with_detail(&format!(
                "web_tun_created cidr={} mtu={}",
                view.cidr, view.mtu
            )),
    );
    Ok((StatusCode::CREATED, Json(json!(view))))
}

pub async fn delete_tun(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let stopped = st
        .controller
        .delete_tun(&name)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !stopped {
        return Err(ApiError::not_found("未找到该 TUN 虚拟网卡，可能已被销毁。"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&name)
            .with_detail("web_tun_deleted"),
    );
    Ok(Json(json!({ "deleted": true })))
}

pub async fn post_add_tun_route(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(spec): Json<TunRouteSpec>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let route = st
        .controller
        .add_tun_route(&name, spec)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&name)
            .with_detail(&format!("web_tun_route_added cidr={}", route.cidr)),
    );
    Ok((StatusCode::CREATED, Json(json!(route))))
}

pub async fn delete_tun_route(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path((name, route_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let removed = st
        .controller
        .remove_tun_route(&name, &route_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !removed {
        return Err(ApiError::not_found("未找到该 CIDR 路由规则。"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&name)
            .with_detail(&format!("web_tun_route_removed id={route_id}")),
    );
    Ok(Json(json!({ "removed": true })))
}
