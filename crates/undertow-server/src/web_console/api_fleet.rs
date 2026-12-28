//! Admin-only Fleet onboarding, offline cert issuance, restore grants, snapshot verification/import,
//! and single-use delivery download endpoints.

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use undertow_protocol::Sha256Hasher;
use undertow_transport::profile::WireProfile;

use crate::operators::OperatorRole;
use crate::web_console::bootstrap::{
    env_default_bin_url, render_client_profile_toml, sanitize_client_profile,
    store_bootstrap_delivery, validate_connect_endpoints, validate_optional_bin_url,
    validate_optional_host_domain, validate_optional_ws_path, BootstrapContext,
};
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

fn delivery_put_err(e: anyhow::Error) -> ApiError {
    if e.to_string().contains("delivery_budget_exceeded") {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "delivery_budget_exceeded",
            "当前待领取的一次性交付项占用内存已达上限，请先领取旧文件或稍后重试。",
        )
    } else {
        ApiError::unavailable("csprng_failed", "生成一次性交付 ID 失败。")
    }
}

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
    #[serde(default)]
    pub connect_endpoints: Vec<String>,
    #[serde(default)]
    pub listener_id: Option<String>,
    #[serde(default)]
    pub tls_enable: Option<bool>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub wire_profile: Option<WireProfile>,
    #[serde(default)]
    pub bin_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct IssueCertReq {
    pub node_pubkey: String,
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub connect_addr: Option<String>,
    #[serde(default)]
    pub listen_addr: Option<String>,
    #[serde(default)]
    pub connect_endpoints: Vec<String>,
    #[serde(default)]
    pub scene: Option<String>,
    #[serde(default)]
    pub tls_enable: Option<bool>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub listener_id: Option<String>,
    #[serde(default)]
    pub wire_profile: Option<WireProfile>,
    #[serde(default)]
    pub bin_url: Option<String>,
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
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_local_revision: Option<String>,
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
    let summary = st.controller.fleet_summary();
    // P0-13: validate listener_id BEFORE minting any enroll token so stale references never
    // produce orphaned tokens or fall back silently to mismatched protocol defaults.
    let selected_listener = match req.listener_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(lid) => {
            let found = st
                .controller
                .list_listeners()
                .into_iter()
                .find(|l| l.id == lid);
            let Some(l) = found else {
                return Err(ApiError::not_found(
                    "所选监听器已不存在，请刷新列表后重新选择再签发凭证。",
                ));
            };
            Some(l)
        }
        None => None,
    };

    let connect_trimmed = req.connect_addr.trim();
    if connect_trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'"' | b'\''))
    {
        return Err(ApiError::bad_request(
            "节点连接地址不能包含空格或控制字符，请填写 host:port。",
        ));
    }
    let req_domain = validate_optional_host_domain(req.domain.as_deref())?;
    let req_ws_path = validate_optional_ws_path(req.ws_path.as_deref())?;
    let eff_bin_url = validate_optional_bin_url(req.bin_url.as_deref())?.or_else(env_default_bin_url);

    let (mut up_wire, mut tls_enable, mut ws_path_opt, mut domain_opt, mut profile_opt, default_addr) =
        if let Some(l) = selected_listener {
            let up = match l.protocol.as_str() {
                "quic" => "quic",
                "icmp" => "icmp",
                "ws" | "wss" => "ws",
                "grpc" | "grpcs" => "grpc",
                "http" | "https" => "http",
                _ => "raw",
            };
            (
                up,
                if up == "icmp" {
                    false
                } else {
                    l.tls_enable || l.protocol == "wss" || l.protocol == "grpcs" || l.protocol == "quic"
                },
                l.ws_path,
                if l.domain.is_empty() { None } else { Some(l.domain) },
                l.wire_profile,
                Some(l.local_addr),
            )
        } else {
            let scene_norm = req.scene.trim().to_ascii_lowercase();
            let up = match scene_norm.as_str() {
                "quic" => "quic",
                "icmp" => "icmp",
                "wss" | "ws" => "ws",
                "grpcs" | "grpc" => "grpc",
                "http" | "https" => "http",
                _ => "raw",
            };
            let tls = match scene_norm.as_str() {
                "wss" | "grpcs" | "quic" | "https" | "raw_tls" => true,
                "ws" | "grpc" | "icmp" | "raw" | "http" => false,
                _ => summary.tls_enable,
            };
            (up, tls, None, None, None, summary.listen_addr.clone())
        };
    if let Some(explicit_profile) = req.wire_profile {
        profile_opt = Some(explicit_profile);
    }
    if let Some(explicit_tls) = req.tls_enable {
        tls_enable = if up_wire == "quic" {
            true
        } else if up_wire == "icmp" {
            false
        } else {
            explicit_tls
        };
    }
    if let Some(d) = req_domain {
        domain_opt = Some(d);
    }
    if let Some(wp) = req_ws_path {
        ws_path_opt = Some(wp);
    }
    let profile_toml_block = if let Some(mut p) = profile_opt {
        up_wire = "ws";
        if let Some(d) = &domain_opt {
            p.host = d.clone();
        }
        if let Some(wp) = &ws_path_opt {
            p.path = wp.clone();
        }
        let clean = sanitize_client_profile(p)?;
        domain_opt = Some(clean.host.clone());
        ws_path_opt = Some(clean.path.clone());
        format!("\n{}", render_client_profile_toml(&clean)?)
    } else {
        String::new()
    };
    if up_wire == "ws" && ws_path_opt.is_none() {
        ws_path_opt = Some("/api/v1/stream".to_string());
    } else if up_wire == "grpc" && ws_path_opt.is_none() {
        ws_path_opt = Some("/undertow.v1.Tunnel/Stream".to_string());
    }
    let mut net_extra = String::new();
    if up_wire == "ws" || up_wire == "grpc" {
        net_extra.push_str(&format!("tls_enable = {}\n", tls_enable));
    } else if tls_enable {
        net_extra.push_str("tls_enable = true\n");
    }
    if let Some(wp) = &ws_path_opt {
        net_extra.push_str(&format!("ws_path = {:?}\n", wp));
    }
    if let Some(d) = &domain_opt {
        net_extra.push_str(&format!("domain = {:?}\n", d));
    }
    let connect_target = if !connect_trimmed.is_empty() {
        connect_trimmed.to_string()
    } else {
        default_addr.unwrap_or_else(|| "<SERVER_HOST:PORT>".to_string())
    };
    let backup_endpoints = validate_connect_endpoints(&req.connect_endpoints, &connect_target)?;
    if !backup_endpoints.is_empty() {
        let quoted: Vec<String> = backup_endpoints.iter().map(|e| format!("{e:?}")).collect();
        net_extra.push_str(&format!("connect_endpoints = [{}]\n", quoted.join(", ")));
    }
    // P0-13: `enroll_token_file` belongs under `[fleet]` (strict `NodeFileConfig` schema).
    // Locked A4: generated node.toml defaults to automatic reconnect (3s base, 30s backoff max).
    let node_toml = format!(
        "version = 2\n\n[network]\nconnect = {:?}\nup = {:?}\n{}reconnect = 3\n\n[security]\nserver_pubkey = {:?}\nid_file = \"node.id\"\n\n[fleet]\nenroll_token_file = \"enroll.token\"\n\n[lifecycle]\nreconnect_base_secs = 3\nreconnect_max_secs = 30\n{}",
        connect_target, up_wire, net_extra, summary.server_pubkey, profile_toml_block
    );

    let (serial, expires_at, token_hex) = st
        .controller
        .fleet_issue_enroll_token_mem(req.ttl_secs, req.scopes, Some(&p.actor))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let token_body = format!("{token_hex}\n");
    let token_delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            "enroll.token".to_string(),
            "text/plain; charset=utf-8".to_string(),
            token_body.as_bytes().to_vec(),
        )
        .map_err(delivery_put_err)?;
    let config_delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            "node.toml".to_string(),
            "application/toml; charset=utf-8".to_string(),
            node_toml.as_bytes().to_vec(),
        )
        .map_err(delivery_put_err)?;
    let (bootstrap_delivery_id, _grant_tok) = store_bootstrap_delivery(
        &st,
        &p.actor,
        &BootstrapContext {
            node_toml: &node_toml,
            cred_filename: "enroll.token",
            cred_content: &token_body,
            is_bundle: false,
            custom_bin_url: eff_bin_url.as_deref(),
            connect_target: &connect_target,
            up_wire,
            tls_enable,
            domain: domain_opt.as_deref(),
            ws_path: ws_path_opt.as_deref(),
            ttl_secs: req.ttl_secs,
        },
    )
    .await?;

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
            "bootstrap_delivery_id": bootstrap_delivery_id,
            "bootstrap_hint": "chmod 600 enroll.token node.toml && undertow-node --daemon",
            "security_note": "EnrollTokenV1 为根签名一次性凭证（非加密），单次交付拉取后立即作废；一键命令已内置 0600 / 仅当前用户可读权限保护，勿发群聊。",
        })),
    ))
}

pub async fn post_issue_cert(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<IssueCertReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let summary = st.controller.fleet_summary();
    let selected_listener = match req.listener_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(lid) => {
            let found = st
                .controller
                .list_listeners()
                .into_iter()
                .find(|l| l.id == lid);
            let Some(l) = found else {
                return Err(ApiError::not_found(
                    "所选监听器已不存在，请刷新列表后重新选择。",
                ));
            };
            Some(l)
        }
        None => None,
    };

    // Validate optional bin_url and node.toml fields BEFORE minting certificate so invalid requests never burn a serial.
    let eff_bin_url = validate_optional_bin_url(req.bin_url.as_deref())?.or_else(env_default_bin_url);
    struct CertCfgDraft {
        connect_target: String,
        listen_target: Option<String>,
        up_wire: &'static str,
        tls_enable: bool,
        domain: Option<String>,
        ws_path: Option<String>,
        net_extra: String,
        profile_block: String,
    }
    let mut cfg_toml_opt: Option<CertCfgDraft> = None;
    let raw_conn_opt = req.connect_addr.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let raw_listen_opt = req.listen_addr.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if raw_conn_opt.is_some() && raw_listen_opt.is_some() {
        return Err(ApiError::bad_request("connect_addr 与 listen_addr 不能同时填写。"));
    }
    if let Some(raw_listen) = raw_listen_opt {
        if raw_listen
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'"' | b'\''))
        {
            return Err(ApiError::bad_request(
                "被动节点监听地址不能包含空格或控制字符，请填写 ip:port 或端口。",
            ));
        }
        let scene_norm = req.scene.as_deref().unwrap_or("raw").trim().to_ascii_lowercase();
        let up_wire = match scene_norm.as_str() {
            "quic" => "quic",
            "ws" | "wss" => "ws",
            "grpc" | "grpcs" => "grpc",
            "http" | "https" => "http",
            _ => "raw",
        };
        let tls_enable = req.tls_enable.unwrap_or(matches!(
            scene_norm.as_str(),
            "wss" | "grpcs" | "quic" | "https" | "raw_tls"
        ));
        let mut net_extra = String::new();
        if tls_enable && up_wire != "quic" {
            net_extra.push_str("tls_enable = true\n");
        }
        cfg_toml_opt = Some(CertCfgDraft {
            connect_target: String::new(),
            listen_target: Some(raw_listen.to_string()),
            up_wire,
            tls_enable,
            domain: None,
            ws_path: None,
            net_extra,
            profile_block: String::new(),
        });
    } else if let Some(raw_conn) = raw_conn_opt {
        if raw_conn
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'"' | b'\''))
        {
            return Err(ApiError::bad_request(
                "节点连接地址不能包含空格或控制字符，请填写 host:port。",
            ));
        }
        let req_domain = validate_optional_host_domain(req.domain.as_deref())?;
        let req_ws_path = validate_optional_ws_path(req.ws_path.as_deref())?;
        let scene_norm = req
            .scene
            .as_deref()
            .unwrap_or("ws")
            .trim()
            .to_ascii_lowercase();
        let mut up_wire = match selected_listener.as_ref().map(|l| l.protocol.as_str()).unwrap_or(scene_norm.as_str()) {
            "quic" => "quic",
            "icmp" => "icmp",
            "ws" | "wss" => "ws",
            "grpc" | "grpcs" => "grpc",
            "http" | "https" => "http",
            _ => "raw",
        };
        let tls_enable = match req.tls_enable {
            Some(v) => if up_wire == "quic" { true } else if up_wire == "icmp" { false } else { v },
            None => selected_listener
                .as_ref()
                .map(|l| l.protocol != "icmp" && (l.tls_enable || l.protocol == "wss" || l.protocol == "grpcs" || l.protocol == "quic"))
                .unwrap_or_else(|| matches!(scene_norm.as_str(), "wss" | "grpcs" | "quic" | "https" | "raw_tls")),
        };
        let mut domain_opt = req_domain.or_else(|| {
            selected_listener
                .as_ref()
                .map(|l| l.domain.clone())
                .filter(|d| !d.is_empty())
        });
        let mut ws_path_opt = req_ws_path.or_else(|| selected_listener.as_ref().and_then(|l| l.ws_path.clone()));
        let profile_opt = req
            .wire_profile
            .or_else(|| selected_listener.as_ref().and_then(|l| l.wire_profile.clone()));
        let profile_toml_block = if let Some(mut wp) = profile_opt {
            up_wire = "ws";
            if let Some(d) = &domain_opt {
                wp.host = d.clone();
            }
            if let Some(path) = &ws_path_opt {
                wp.path = path.clone();
            }
            let clean = sanitize_client_profile(wp)?;
            domain_opt = Some(clean.host.clone());
            ws_path_opt = Some(clean.path.clone());
            format!("\n{}", render_client_profile_toml(&clean)?)
        } else {
            String::new()
        };
        if up_wire == "ws" && ws_path_opt.is_none() {
            ws_path_opt = Some("/api/v1/stream".to_string());
        } else if up_wire == "grpc" && ws_path_opt.is_none() {
            ws_path_opt = Some("/undertow.v1.Tunnel/Stream".to_string());
        }
        let mut net_extra = String::new();
        if up_wire == "ws" || up_wire == "grpc" {
            net_extra.push_str(&format!("tls_enable = {}\n", tls_enable));
        } else if tls_enable {
            net_extra.push_str("tls_enable = true\n");
        }
        if let Some(wp) = &ws_path_opt {
            net_extra.push_str(&format!("ws_path = {:?}\n", wp));
        }
        if let Some(d) = &domain_opt {
            net_extra.push_str(&format!("domain = {:?}\n", d));
        }
        let backup_endpoints = validate_connect_endpoints(&req.connect_endpoints, raw_conn)?;
        if !backup_endpoints.is_empty() {
            let quoted: Vec<String> = backup_endpoints.iter().map(|e| format!("{e:?}")).collect();
            net_extra.push_str(&format!("connect_endpoints = [{}]\n", quoted.join(", ")));
        }
        cfg_toml_opt = Some(CertCfgDraft {
            connect_target: raw_conn.to_string(),
            listen_target: None,
            up_wire,
            tls_enable,
            domain: domain_opt,
            ws_path: ws_path_opt,
            net_extra,
            profile_block: profile_toml_block,
        });
    }

    let (uuid, serial, bundle_hex) = st
        .controller
        .fleet_issue_cert_bundle_mem(
            req.node_pubkey.trim(),
            req.ttl_secs,
            req.scopes,
            Some(&p.actor),
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let bundle_filename = format!("node-{uuid}.bundle");
    let bundle_body = format!("{bundle_hex}\n");
    let delivery_id = st
        .deliveries
        .put(
            p.actor.clone(),
            bundle_filename.clone(),
            "text/plain; charset=utf-8".to_string(),
            bundle_body.as_bytes().to_vec(),
        )
        .map_err(delivery_put_err)?;

    let (config_delivery_id, bootstrap_delivery_id) = if let Some(d) = cfg_toml_opt {
        let (node_toml, b_id) = if let Some(listen_target) = &d.listen_target {
            (
                format!(
                    "version = 2\n\n[network]\nlisten = {:?}\nup = {:?}\n{}\n[security]\nserver_pubkey = {:?}\nid_file = \"node.id\"\n\n[fleet]\nbundle_file = {:?}\n",
                    listen_target, d.up_wire, d.net_extra, summary.server_pubkey, bundle_filename
                ),
                None,
            )
        } else {
            let nt = format!(
                "version = 2\n\n[network]\nconnect = {:?}\nup = {:?}\n{}reconnect = 3\n\n[security]\nserver_pubkey = {:?}\nid_file = \"node.id\"\n\n[fleet]\nbundle_file = {:?}\n\n[lifecycle]\nreconnect_base_secs = 3\nreconnect_max_secs = 30\n{}",
                d.connect_target, d.up_wire, d.net_extra, summary.server_pubkey, bundle_filename, d.profile_block
            );
            let (bid, _grant_tok) = store_bootstrap_delivery(
                &st,
                &p.actor,
                &BootstrapContext {
                    node_toml: &nt,
                    cred_filename: &bundle_filename,
                    cred_content: &bundle_body,
                    is_bundle: true,
                    custom_bin_url: eff_bin_url.as_deref(),
                    connect_target: &d.connect_target,
                    up_wire: d.up_wire,
                    tls_enable: d.tls_enable,
                    domain: d.domain.as_deref(),
                    ws_path: d.ws_path.as_deref(),
                    ttl_secs: req.ttl_secs.unwrap_or(3600),
                },
            )
            .await?;
            (nt, Some(bid))
        };
        let c_id = st
            .deliveries
            .put(
                p.actor.clone(),
                "node.toml".to_string(),
                "application/toml; charset=utf-8".to_string(),
                node_toml.as_bytes().to_vec(),
            )
            .map_err(delivery_put_err)?;
        (Some(c_id), b_id)
    } else {
        (None, None)
    };

    st.next_event_rev();
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "uuid": uuid,
            "serial": serial.to_string(),
            "server_pubkey": summary.server_pubkey,
            "bundle_filename": bundle_filename,
            "bundle_delivery_id": delivery_id,
            "config_delivery_id": config_delivery_id,
            "bootstrap_delivery_id": bootstrap_delivery_id,
            "bootstrap_hint": format!("chmod 600 node.id {bundle_filename} node.toml && undertow-node --daemon"),
            "security_note": "已签发离线 V3 节点证书包与隐蔽接入配置（单次交付拉取后立即作废，不含任何源站伪装目录信息）。",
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
        .map_err(delivery_put_err)?;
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
        return Err(ApiError::bad_request("导入冷备快照必须先核验预览并确认 confirmed: true。"));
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
            format!("检测到 {} 处节点身份绑定冲突，已阻止导入以避免覆盖既有信任关系。", preview.binding_conflicts),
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
