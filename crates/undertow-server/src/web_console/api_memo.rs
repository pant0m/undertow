//! Node memo read/write endpoints with strong `If-Match` concurrency protection and idempotency.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::sessions::IdempotencyLookup;
use crate::web_console::state::SharedWebState;
use crate::web_console::views::now_unix_ms;

const MAX_MEMO_LEN: usize = 256;

#[derive(Debug, Deserialize)]
struct MemoUpdateReq {
    text: String,
}

pub async fn get_node_memo(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let topo = st.controller.topology_snapshot();
    let node = topo
        .iter_nodes()
        .find(|n| n.uuid == id)
        .ok_or_else(|| ApiError::not_found("未找到该在线节点。"))?;
    let ver = st.observations.memo_version(&id);
    let etag = format!("\"v{ver}\"");
    let mut resp = Json(json!({
        "node_id": id,
        "text": node.memo,
        "etag": format!("v{ver}"),
        "evidence": "controller_updated",
        "updated_ms": now_unix_ms(),
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    Ok(resp)
}

pub async fn put_node_memo(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;

    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|k| format!("memo:{}:{}:{}", p.actor, id, k.trim()));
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
                    "相同的幂等键被用于不同的请求内容。",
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
            ApiError::precondition_required("更新备注必须携带 If-Match 版本头以防止并发覆盖。")
        })?;

    let req: MemoUpdateReq = serde_json::from_slice(&body)
        .map_err(|_| ApiError::bad_request("备注请求 JSON 格式无效。"))?;
    let clean_text = req.text.trim().to_string();
    if clean_text.chars().count() > MAX_MEMO_LEN {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "memo_too_long",
            format!("备注长度不能超过 {MAX_MEMO_LEN} 个字符。"),
        ));
    }

    // Serialize If-Match check + remote add_memo + version bump (P0-11) so only one concurrent
    // writer against a given ETag can ever commit.
    let _memo_guard = st.lock_memo().await;
    let cur_ver = st.observations.memo_version(&id);
    if if_match != format!("v{cur_ver}") {
        return Err(ApiError::precondition_failed(
            "memo_changed",
            "备注已被其他人修改。你的草稿还在，请刷新核对最新内容后再保存。",
        )
        .with_next("compare_versions"));
    }

    st.controller
        .add_memo(&id, &clean_text)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "memo_send_failed", e.to_string()))?;

    let new_ver = st.observations.bump_memo_version(&id);
    drop(_memo_guard);
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&id)
            .with_detail("memo_updated"),
    );

    let payload = json!({
        "node_id": id,
        "text": clean_text,
        "etag": format!("v{new_ver}"),
        "evidence": "controller_updated",
        "updated_ms": now_unix_ms(),
    })
    .to_string();

    if let Some(ck) = idem_key {
        st.idempotency
            .store(ck, &body, StatusCode::OK.as_u16(), payload.clone());
    }

    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        payload,
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&format!("\"v{new_ver}\"")) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    Ok(resp)
}
