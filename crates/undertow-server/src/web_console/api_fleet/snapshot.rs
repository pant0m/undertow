//! Snapshot preview/import/export and single-use delivery download handlers for `api_fleet`.

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use undertow_protocol::Sha256Hasher;

use super::delivery_put_err;
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

/// Unified Web round-trip snapshot cap (12 MiB hex text fits comfortably inside the 16 MiB
/// route-specific JSON body limit; larger cold-standby snapshots should use CLI `fleet-snapshot`).
const MAX_SNAPSHOT_HEX_LEN: usize = 12 * 1024 * 1024;

fn sha256_hex_str(s: &str) -> String {
    let mut h = Sha256Hasher::new();
    h.update(s.as_bytes());
    hex::encode(h.finish())
}

#[derive(Debug, Deserialize)]
pub struct SnapshotHexReq {
    pub snapshot_hex: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_local_revision: Option<String>,
}

pub async fn post_preview_snapshot(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<SnapshotHexReq>,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let trimmed = req.snapshot_hex.trim();
    if trimmed.len() > MAX_SNAPSHOT_HEX_LEN {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "snapshot_too_large",
            "快照超过 Web 入口上限（12 MiB），请改用 CLI `fleet-snapshot` 命令恢复。",
        ));
    }
    let preview = st
        .controller
        .fleet_preview_snapshot_hex(trimmed)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let snapshot_sha256 = sha256_hex_str(trimmed);
    Ok(Json(json!({
        "preview": preview,
        "snapshot_sha256": snapshot_sha256,
        "confidential_warning": "FleetStateSnapshot 含节点 envelope_key 密钥材料，仅使用本机信任根验签，导入不会撤销任何现有吊销记录。",
    })))
}

pub async fn post_import_snapshot(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<SnapshotHexReq>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    if !req.confirmed {
        return Err(ApiError::bad_request(
            "导入冷备快照必须先核验预览并确认 confirmed: true。",
        ));
    }
    let trimmed = req.snapshot_hex.trim();
    if trimmed.len() > MAX_SNAPSHOT_HEX_LEN {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "snapshot_too_large",
            "快照超过 Web 入口上限（12 MiB），请改用 CLI `fleet-snapshot` 命令恢复。",
        ));
    }
    // P0-09: Bind confirmation strictly to the exact previewed SHA-256 and local revision.
    let actual_sha = sha256_hex_str(trimmed);
    let exp_sha = req
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("导入快照必须携带预览返回的 expected_sha256 校验摘要。")
        })?;
    if !exp_sha.eq_ignore_ascii_case(&actual_sha) {
        return Err(ApiError::conflict(
            "snapshot_content_changed",
            "提交的快照内容与已核验预览不一致，请重新点击「先验签预览」后再导入。",
        ));
    }
    let exp_rev = req
        .expected_local_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("导入快照必须携带预览返回的 expected_local_revision 版本号。")
        })?;
    let cur_rev = st.controller.fleet_summary().revision;
    if exp_rev != cur_rev {
        return Err(ApiError::conflict(
            "fleet_revision_changed",
            format!("本机集群状态已更新（v{exp_rev} -> v{cur_rev}），请重新预览差异后再确认导入。"),
        ));
    }
    let preview = st
        .controller
        .fleet_preview_snapshot_hex(trimmed)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if preview.binding_conflicts > 0 {
        return Err(ApiError::conflict(
            "binding_conflicts_detected",
            format!(
                "检测到 {} 处节点身份绑定冲突，已阻止导入以避免覆盖既有信任关系。",
                preview.binding_conflicts
            ),
        ));
    }
    let rev = st
        .controller
        .fleet_import_snapshot_hex(trimmed, Some(&p.actor))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    Ok(Json(json!({
        "imported_revision": rev.to_string(),
        "message": "冷备快照已验签并合并导入（已保留全部既有吊销记录）。",
    })))
}

pub async fn post_export_snapshot(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let (rev, node_count, snap_hex) = st
        .controller
        .fleet_export_snapshot_hex_mem(Some(&p.actor))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if snap_hex.len() > MAX_SNAPSHOT_HEX_LEN {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "snapshot_too_large",
            "冷备快照体积超过 Web 往返上限（12 MiB），请改用 CLI `fleet-snapshot` 命令导出与恢复。",
        ));
    }
    let delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            format!("fleet-snapshot-rev{rev}.hex"),
            "text/plain; charset=utf-8".to_string(),
            format!("{snap_hex}\n").into_bytes(),
        )
        .map_err(delivery_put_err)?;
    st.next_event_rev();
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "revision": rev.to_string(),
            "node_count": node_count,
            "snapshot_delivery_id": delivery_id,
            "confidential_warning": "此快照包含节点 envelope_key 密钥材料，属机密冷备资产！拉取后请立即设为 0600 离线妥善保管，严禁公开传输。",
        })),
    ))
}

/// Consumes a one-time delivery item (second fetch returns 404). Bound strictly to issuing actor.
/// P1-02: explicitly rejects HEAD so probing never silently consumes a one-time secret.
pub async fn get_one_time_delivery(
    State(st): State<SharedWebState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    if method != Method::GET {
        return Err(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "一次性交付接口仅支持 GET 拉取（禁止 HEAD 探测）。",
        ));
    }
    let p = st.authenticate_read(&headers, true)?;
    p.require_manage(st.mode, OperatorRole::Admin)?;
    let (filename, content_type, bytes) = st
        .deliveries
        .take_once(&id, &p.actor)
        .ok_or_else(|| ApiError::not_found("该一次性交付项不存在、已过期或已被拉取消耗。"))?;
    let disp = format!("attachment; filename=\"{filename}\"");
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disp),
        ],
        bytes,
    )
        .into_response())
}
