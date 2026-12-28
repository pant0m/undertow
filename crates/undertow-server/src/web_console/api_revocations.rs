//! Defensive admin-only node revocation (5-dimension report with If-Match + Idempotency)
//! and graceful shutdown endpoints.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::sessions::IdempotencyLookup;
use crate::web_console::state::SharedWebState;
use crate::web_console::views::short_fingerprint;

#[derive(Debug, Deserialize)]
struct RevokeConfirmReq {
    confirmed: bool,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
pub struct ShutdownConfirmReq {
    pub confirmed: bool,
}

fn compute_revocation_etag(
    st: &SharedWebState,
    node_id: &str,
) -> (String, Option<String>, Option<u64>, usize) {
    let topo = st.controller.topology_snapshot();
    let desc = topo
        .iter_nodes()
        .filter(|n| n.uuid != node_id && topo.is_descendant_of(&n.uuid, node_id))
        .count();
    let pk = st.controller.node_pubkey_hex(node_id);
    let serial = st.controller.node_cert_serial(node_id);
    let pk_tag = pk
        .as_deref()
        .map(|h| &h[..h.len().min(12)])
        .unwrap_or("none");
    let ser_tag = serial
        .map(|s| s.to_string())
        .unwrap_or_else(|| "none".into());
    let etag = format!("rev:{node_id}:{pk_tag}:{ser_tag}:{desc}");
    (etag, pk, serial, desc)
}

/// Zero-side-effect revocation preview returning fingerprint, descendant count, and strong ETag.
pub async fn get_revocation_preview(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    p.require_manage(st.mode, OperatorRole::Admin)?;
    let (etag, pk, serial, desc) = compute_revocation_etag(&st, &id);
    let fleet = st.controller.fleet_summary();
    let mut resp = Json(json!({
        "node_id": id,
        "etag": etag,
        "pubkey_fingerprint": pk.as_deref().map(short_fingerprint),
        "cert_serial": serial.map(|s| s.to_string()),
        "affected_descendants": desc,
        "fleet_state_configured": fleet.state_file_configured,
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&format!("\"{etag}\"")) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    Ok(resp)
}

pub async fn put_revoke_node(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;

    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|k| format!("revoke:{}:{}:{}", p.actor, id, k.trim()));
    if let Some(ref ck) = idem_key {
        match st.idempotency.check(ck, &body) {
            IdempotencyLookup::Hit(code, cached) => {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
                return Ok(
                    (status, [(header::CONTENT_TYPE, "application/json")], cached).into_response(),
                );
            }
            IdempotencyLookup::Conflict => {
                return Err(ApiError::conflict(
                    "idempotency_conflict",
                    "相同的幂等键被用于不同的吊销请求内容。",
                ));
            }
            IdempotencyLookup::Miss => {}
        }
    }

    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_matches('"').to_string())
        .ok_or_else(|| {
            ApiError::precondition_required("吊销操作必须先拉取预览并携带 If-Match 版本头。")
        })?;

    let req: RevokeConfirmReq =
        serde_json::from_slice(&body).map_err(|_| ApiError::bad_request("吊销请求体格式无效。"))?;
    if !req.confirmed {
        return Err(ApiError::bad_request("吊销身份必须显式 confirmed: true。"));
    }
    let _ = &req.reason;

    let (expected_etag, _, _, _) = compute_revocation_etag(&st, &id);
    if if_match != expected_etag {
        return Err(ApiError::precondition_failed(
            "target_changed",
            "这台设备的身份或下级拓扑已变化，原来的确认已失效，请重新核对指纹后再操作。",
        )
        .with_next("refresh_preview"));
    }

    let report = st.controller.revoke_node_report(&id, Some(&p.actor)).await;
    st.next_event_rev();
    let payload = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
    if let Some(ck) = idem_key {
        st.idempotency
            .store(ck, &body, StatusCode::OK.as_u16(), payload.clone());
    }
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        payload,
    )
        .into_response())
}

/// Admin-only graceful shutdown (locked A3). Honestly distinguishes "request sent" from remote exit.
pub async fn post_shutdown_node(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ShutdownConfirmReq>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    if !req.confirmed {
        return Err(ApiError::bad_request(
            "优雅下线必须显式确认 confirmed: true。",
        ));
    }
    st.controller
        .shutdown_node(&id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("web_node_shutdown_sent"),
    );
    Ok(Json(json!({
        "node_id": id,
        "delivery_state": "sent",
        "message": "下线指令已发出，不代表远端宿主机进程已确认退出，请观察节点离线状态。",
    })))
}
