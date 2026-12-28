//! Login, logout, root redirect, and `/api/v1/session` endpoints.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use undertow_transport::constant_time_eq;

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::assets::{index_response, login_fail_response};
use crate::web_console::error::ApiError;
use crate::web_console::sessions::SessionStore;
use crate::web_console::state::SharedWebState;
use crate::web_console::views::SessionView;

const MAX_LOGIN_BODY: usize = 4096;

pub async fn get_root(State(st): State<SharedWebState>, headers: HeaderMap) -> Response {
    if st.authenticate_read(&headers, false).is_ok() {
        index_response()
    } else {
        (StatusCode::SEE_OTHER, [(header::LOCATION, "/login")]).into_response()
    }
}

pub async fn post_login(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_LOGIN_BODY {
        return ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "登录请求体超过上限。",
        )
        .into_response();
    }
    let ct_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        });
    if !ct_ok || !st.origin.origin_allowed(&headers, false) {
        return ApiError::forbidden("csrf_or_origin", "非法的登录来源或请求类型。").into_response();
    }

    let source_key = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    if let Err(wait_secs) = st.rate_limiter.check_allowed(&source_key) {
        st.controller.audit_event(
            AuditEvent::new(AuditAction::ControlAccessRejected, AuditOutcome::Denied)
                .with_subject("web_login")
                .with_detail("rate_limited"),
        );
        return ApiError::rate_limited(wait_secs).into_response();
    }

    let body_str = String::from_utf8_lossy(&body);
    let mut provided_token: Option<String> = None;
    let mut intent_logout = false;
    for kv in body_str.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == "token" {
                provided_token = Some(percent_decode(v));
            } else if k == "intent" && v == "logout" {
                intent_logout = true;
            }
        }
    }

    // Monitor-mode compatible self-logout via POST /login?intent=logout without breaking 405 contract.
    if intent_logout && provided_token.is_none() {
        if let Some(sid) = st.extract_cookie_sid(&headers) {
            st.sessions.destroy(&sid);
        }
        return logout_redirect_response(&st);
    }

    let Some(token) = provided_token.filter(|s| !s.is_empty()) else {
        st.rate_limiter.record_failure(&source_key);
        tokio::time::sleep(Duration::from_millis(50)).await;
        return login_fail_response();
    };

    // Resolve credential: operators.toml takes precedence; fallback shared token is ALWAYS viewer.
    let auth_res: Option<(String, OperatorRole, bool, u64)> = if let Some(reg) = &st.operators {
        let (_, healthy, _) = reg.state_snapshot();
        if !healthy {
            return ApiError::unavailable(
                "operator_source_unavailable",
                "操作员配置文件无法核验（可能权限不是 0600 或格式损坏），已暂停登录。",
            )
            .into_response();
        }
        reg.authenticate_with_revision(&token)
            .map(|(id, rev)| (id.name, id.role, false, rev))
    } else if constant_time_eq(token.as_bytes(), st.fallback_token.as_bytes()) {
        Some(("shared-viewer".to_string(), OperatorRole::Viewer, true, 0))
    } else {
        None
    };

    let Some((actor, role, is_shared, rev)) = auth_res else {
        st.rate_limiter.record_failure(&source_key);
        st.controller.audit_event(
            AuditEvent::new(AuditAction::ControlAccessRejected, AuditOutcome::Denied)
                .with_subject("web_login")
                .with_detail("invalid_token"),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        return login_fail_response();
    };

    let Ok((sid, _rec)) = st.sessions.create(actor.clone(), role, is_shared, rev) else {
        return ApiError::unavailable("csprng_failed", "服务端随机数生成失败，拒绝创建会话。")
            .into_response();
    };

    st.controller.audit_event(
        AuditEvent::new(AuditAction::ControlAccessAccepted, AuditOutcome::Success)
            .with_actor(&actor)
            .with_subject("web_login")
            .with_detail(role.as_str()),
    );

    let cookie_val = if st.origin.is_secure_transport() {
        format!(
            "{}={sid}; Secure; HttpOnly; SameSite=Strict; Path=/",
            st.origin.cookie_name()
        )
    } else {
        format!(
            "{}={sid}; HttpOnly; SameSite=Strict; Path=/",
            st.origin.cookie_name()
        )
    };
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn post_logout(State(st): State<SharedWebState>, headers: HeaderMap) -> Response {
    if !st.mode.allows_manage() {
        return ApiError::read_only().into_response();
    }
    if !st.origin.origin_allowed(&headers, true) {
        return ApiError::forbidden("csrf_or_origin", "登出请求来源校验未通过。").into_response();
    }
    if let Some(sid) = st.extract_cookie_sid(&headers) {
        if let Some(rec) = st.sessions.lookup(&sid, false) {
            let csrf = headers.get("x-undertow-csrf").and_then(|v| v.to_str().ok());
            if !SessionStore::verify_csrf(&rec, csrf) {
                return ApiError::forbidden("csrf_token_mismatch", "CSRF 校验未通过。")
                    .into_response();
            }
            st.sessions.destroy(&sid);
        }
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let clear = clear_cookie_header(&st);
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn get_session(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<SessionView>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let (ops_cfg, _rev, ops_healthy, _) = st.operator_health();
    let fleet = st.controller.fleet_summary();
    Ok(Json(SessionView {
        actor: p.actor.clone(),
        role: p.role,
        is_shared: p.is_shared,
        mode: st.mode.as_str(),
        is_https: st.origin.is_secure_transport(),
        operators_configured: ops_cfg,
        operators_healthy: ops_healthy,
        auth_revision: p.auth_revision.to_string(),
        expires_ms: p.expires_unix_ms,
        csrf_token: p.csrf_token.clone(),
        capabilities: p.capabilities(
            st.mode,
            fleet.enabled,
            fleet.read_only,
            fleet.enroll_enabled,
        ),
    }))
}

fn clear_cookie_header(st: &SharedWebState) -> String {
    if st.origin.is_secure_transport() {
        format!(
            "{}=; Max-Age=0; Secure; HttpOnly; SameSite=Strict; Path=/",
            st.origin.cookie_name()
        )
    } else {
        format!(
            "{}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/",
            st.origin.cookie_name()
        )
    }
}

fn logout_redirect_response(st: &SharedWebState) -> Response {
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, "/login")]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie_header(st)) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&input[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
