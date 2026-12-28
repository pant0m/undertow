//! Multi-node proxy pool & smart routing management REST APIs (`/api/v1/proxy-pools`).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::services::proxy_pool::{PoolStrategy, ProxyPoolSpec, RoutingRuleSpec};
use crate::web_console::error::ApiError;
use crate::web_console::sessions::random_hex_32;
use crate::web_console::state::SharedWebState;

fn default_true() -> bool {
    true
}

fn default_max_conns() -> usize {
    256
}

#[derive(Debug, Deserialize)]
pub struct CreateProxyPoolReq {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub listen_addr: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub strategy: PoolStrategy,
    #[serde(default)]
    pub rules: Vec<RoutingRuleSpec>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub generate_password: bool,
    #[serde(default = "default_max_conns")]
    pub max_conns: usize,
    #[serde(default)]
    pub bandwidth_limit_bps: u64,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

pub async fn get_proxy_pools(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let mut items = st.controller.list_proxy_pools();
    let load_error = st.controller.proxy_pools_load_error();
    let is_viewer_only = p.is_shared || p.role == OperatorRole::Viewer;
    if is_viewer_only {
        for item in &mut items {
            item.rules.clear();
        }
    }
    Ok(Json(json!({
        "scope": if is_viewer_only { "summary_only" } else { "full" },
        "count": items.len(),
        "load_error": load_error,
        "items": items,
    })))
}

pub async fn post_create_proxy_pool(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<CreateProxyPoolReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let has_direct = req
        .rules
        .iter()
        .any(|r| matches!(r.action, crate::services::proxy_pool::RouteAction::Direct));
    // Direct egress dials from the controller machine itself -> require Admin; node-only pools -> Operator.
    let min_role = if has_direct {
        OperatorRole::Admin
    } else {
        OperatorRole::Operator
    };
    let p = st.authenticate_mutation(&headers, min_role)?;

    let (username, password, generated_once) = if req.generate_password {
        let u = if req.username.trim().is_empty() {
            "ut".to_string()
        } else {
            req.username.trim().to_string()
        };
        let pw = random_hex_32()
            .map(|h| h[..20].to_string())
            .map_err(|_| ApiError::unavailable("csprng_failed", "随机数生成失败。"))?;
        (u, pw.clone(), Some(pw))
    } else {
        (req.username.trim().to_string(), req.password, None)
    };

    let spec = ProxyPoolSpec {
        name: req.name,
        listen_addr: req.listen_addr,
        members: req.members,
        strategy: req.strategy,
        rules: req.rules,
        username,
        password,
        max_conns: req.max_conns,
        bandwidth_limit_bps: req.bandwidth_limit_bps,
        auto_restore: req.auto_restore,
    };

    let view = st
        .controller
        .create_proxy_pool(spec)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&view.id)
            .with_detail(&format!(
                "web_proxy_pool_created listen={} strategy={} members={}",
                view.listen_addr,
                view.strategy.as_str(),
                view.members.len()
            )),
    );

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "pool": view,
            "generated_password_once": generated_once,
        })),
    ))
}

pub async fn delete_stop_proxy_pool(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(pool_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let stopped = st
        .controller
        .stop_proxy_pool(&pool_id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !stopped {
        return Err(ApiError::not_found("未找到该代理池，可能已被停止或删除。"));
    }
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&pool_id)
            .with_detail("web_proxy_pool_stopped"),
    );
    Ok(Json(json!({ "stopped": true })))
}
