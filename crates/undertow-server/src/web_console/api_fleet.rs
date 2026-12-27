//! Admin-only Fleet onboarding, offline cert issuance, restore grants, snapshot verification/import,
//! and single-use delivery download endpoints.

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

const MAX_SNAPSHOT_HEX_LEN: usize = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct EnrollTokenReq {
    #[serde(default = "default_enroll_ttl")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub scene: String,
    #[serde(default)]
    pub connect_addr: String,
}

#[derive(Debug, Deserialize)]
pub struct IssueCertReq {
    pub node_pubkey: String,
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RestoreGrantReq {
    pub node_uuid: String,
    pub listen_addr: String,
    #[serde(default = "default_grant_ttl")]
    pub ttl_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct SnapshotHexReq {
    pub snapshot_hex: String,
    #[serde(default)]
    pub confirmed: bool,
}

fn default_enroll_ttl() -> u64 {
    600
}

fn default_grant_ttl() -> u64 {
    3600
}

pub async fn post_issue_enroll_token(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<EnrollTokenReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let (serial, expires_at, token_hex) = st
        .controller
        .fleet_issue_enroll_token_mem(req.ttl_secs, req.scopes, Some(&p.actor))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let summary = st.controller.fleet_summary();
    let up_wire = match req.scene.trim().to_ascii_lowercase().as_str() {
        "quic" => "quic",
        "wss" | "ws" => "ws",
        _ => "raw",
    };
    let tls_line = if up_wire == "ws" || summary.tls_enable {
        "tls_enable = true\n"
    } else {
        ""
    };
    let connect_target = if !req.connect_addr.trim().is_empty() {
        req.connect_addr.trim().to_string()
    } else {
        summary
            .listen_addr
            .unwrap_or_else(|| "<SERVER_HOST:PORT>".to_string())
    };
    // Locked A4: generated node.toml defaults to automatic reconnect (3s base, 30s backoff max).
    let node_toml = format!(
        "version = 2\n\n[network]\nconnect = {:?}\nup = {:?}\n{}reconnect = 3\n\n[security]\nserver_pubkey = {:?}\nenroll_token_file = \"enroll.token\"\nid_file = \"node.id\"\n\n[lifecycle]\nreconnect_base_secs = 3\nreconnect_max_secs = 30\n",
        connect_target, up_wire, tls_line, summary.server_pubkey
    );

    let token_delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            "enroll.token".to_string(),
            "text/plain; charset=utf-8".to_string(),
            format!("{token_hex}\n").into_bytes(),
        )
        .map_err(|_| ApiError::unavailable("csprng_failed", "生成一次性交付 ID 失败。"))?;
    let config_delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            "node.toml".to_string(),
            "application/toml; charset=utf-8".to_string(),
            node_toml.into_bytes(),
        )
        .map_err(|_| ApiError::unavailable("csprng_failed", "生成配置文件交付 ID 失败。"))?;

    st.next_event_rev();
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "serial": serial.to_string(),
            "expires_at_unix_secs": expires_at,
            "server_pubkey": summary.server_pubkey,
            "token_format": "signed_hex_not_encrypted",
            "token_delivery_id": token_delivery_id,
            "config_delivery_id": config_delivery_id,
            "bootstrap_hint": "chmod 600 enroll.token node.toml && undertow-node --config node.toml",
            "security_note": "EnrollTokenV1 为根签名十六进制一次性凭证（非加密），单次交付拉取后立即作废；请落地后确保 0600 权限且勿发群聊。",
        })),
    ))
}

pub async fn post_issue_cert(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<IssueCertReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let (uuid, serial, bundle_hex) = st
        .controller
        .fleet_issue_cert_bundle_mem(
            req.node_pubkey.trim(),
            req.ttl_secs,
            req.scopes,
            Some(&p.actor),
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            format!("node-{uuid}.bundle"),
            "text/plain; charset=utf-8".to_string(),
            format!("{bundle_hex}\n").into_bytes(),
        )
        .map_err(|_| ApiError::unavailable("csprng_failed", "生成交付 ID 失败。"))?;

    st.next_event_rev();
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "uuid": uuid,
            "serial": serial.to_string(),
            "bundle_delivery_id": delivery_id,
        })),
    ))
}

pub async fn post_issue_restore_grant(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<RestoreGrantReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let (expires_at, grant_hex) = st
        .controller
        .fleet_issue_restore_grant_mem(
            req.node_uuid.trim(),
            req.listen_addr.trim(),
            req.ttl_secs,
            Some(&p.actor),
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            format!("restore-grant-{}.txt", req.node_uuid.trim()),
            "text/plain; charset=utf-8".to_string(),
            format!("{grant_hex}\n").into_bytes(),
        )
        .map_err(|_| ApiError::unavailable("csprng_failed", "生成交付 ID 失败。"))?;
    st.next_event_rev();
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "node_uuid": req.node_uuid.trim(),
            "listen_addr": req.listen_addr.trim(),
            "expires_at_unix_secs": expires_at,
            "grant_delivery_id": delivery_id,
        })),
    ))
}

pub async fn post_preview_snapshot(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<SnapshotHexReq>,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    if req.snapshot_hex.len() > MAX_SNAPSHOT_HEX_LEN {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "snapshot_too_large",
            "快照超过最大允许体积。",
        ));
    }
    let preview = st
        .controller
        .fleet_preview_snapshot_hex(&req.snapshot_hex)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({
        "preview": preview,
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
        return Err(ApiError::bad_request("导入冷备快照必须先核验预览并确认 confirmed: true。"));
    }
    if req.snapshot_hex.len() > MAX_SNAPSHOT_HEX_LEN {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "snapshot_too_large",
            "快照超过最大允许体积。",
        ));
    }
    let rev = st
        .controller
        .fleet_import_snapshot_hex(&req.snapshot_hex, Some(&p.actor))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    Ok(Json(json!({
        "imported_revision": rev.to_string(),
        "message": "冷备快照已验签并合并导入（已保留全部既有吊销记录）。",
    })))
}

/// Consumes a one-time delivery item (second fetch returns 404). Bound strictly to issuing actor.
pub async fn get_one_time_delivery(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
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
