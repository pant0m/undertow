//! Admin-only Web Console API for managing named `operators.toml` accounts and rotating
//! login tokens & isolated proxy-knock API keys without touching the server filesystem.

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

#[derive(Debug, Deserialize)]
pub struct CreateOperatorReq {
    pub name: String,
    pub role: String,
    #[serde(default)]
    pub with_api_key: bool,
}

#[derive(Debug, Deserialize)]
pub struct RotateOperatorReq {
    #[serde(default = "default_true")]
    pub rotate_token: bool,
    #[serde(default)]
    pub rotate_api_key: bool,
}

fn default_true() -> bool {
    true
}

pub async fn get_operators(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let Some(reg) = &st.operators else {
        return Ok(Json(json!({
            "configured": false,
            "file_backed": false,
            "scope": "summary_only",
            "count": 0,
            "items": [],
        })));
    };
    let details = reg.list_details();
    let count = details.len();
    if p.role != OperatorRole::Admin {
        return Ok(Json(json!({
            "configured": true,
            "file_backed": reg.is_file_backed(),
            "scope": "summary_only",
            "count": count,
            "items": [],
        })));
    }
    let items: Vec<Value> = details
        .into_iter()
        .map(|d| {
            json!({
                "name": d.name,
                "role": d.role.as_str(),
                "has_api_key": d.has_api_key,
                "is_current": d.name == p.actor,
            })
        })
        .collect();
    Ok(Json(json!({
        "configured": true,
        "file_backed": reg.is_file_backed(),
        "scope": "full",
        "count": count,
        "items": items,
    })))
}

pub async fn post_create_operator(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Json(req): Json<CreateOperatorReq>,
) -> Result<impl IntoResponse, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let Some(reg) = &st.operators else {
        return Err(ApiError::bad_request(
            "服务端尚未启用 operators.toml，无法在线管理操作员账号。",
        ));
    };
    let role = OperatorRole::parse(&req.role)
        .ok_or_else(|| ApiError::bad_request("角色必须为 viewer、operator 或 admin。"))?;
    let name = req.name.trim().to_string();
    let (token, api_key) = reg
        .create_operator(&name, role, req.with_api_key, |prev_rev, new_rev| {
            st.sessions
                .advance_for_operator_mutation(prev_rev, new_rev, None);
        })
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&name)
            .with_detail(&format!("operator_created:{}:{}", name, role.as_str())),
    );
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "name": name,
            "role": role.as_str(),
            "token_once": token,
            "api_key_once": api_key,
        })),
    ))
}

pub async fn post_rotate_operator(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<RotateOperatorReq>,
) -> Result<impl IntoResponse, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let Some(reg) = &st.operators else {
        return Err(ApiError::bad_request(
            "服务端尚未启用 operators.toml，无法在线轮换令牌。",
        ));
    };
    let target = name.trim().to_string();
    let exclude = if req.rotate_token {
        Some(target.as_str())
    } else {
        None
    };
    let (new_tok, new_ak) = reg
        .rotate_operator(
            &target,
            req.rotate_token,
            req.rotate_api_key,
            |prev_rev, new_rev| {
                st.sessions
                    .advance_for_operator_mutation(prev_rev, new_rev, exclude);
            },
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let self_rotated_login = target == p.actor && req.rotate_token;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&target)
            .with_detail(&format!("operator_rotated:{target}")),
    );
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "name": target,
            "token_once": new_tok,
            "api_key_once": new_ak,
            "self_rotated": self_rotated_login,
        })),
    ))
}

pub async fn delete_operator(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Admin)?;
    let Some(reg) = &st.operators else {
        return Err(ApiError::bad_request(
            "服务端尚未启用 operators.toml，无法在线删除操作员。",
        ));
    };
    let target = name.trim().to_string();
    reg.delete_operator(&target, &p.actor, |prev_rev, new_rev| {
        st.sessions
            .advance_for_operator_mutation(prev_rev, new_rev, Some(&target));
    })
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    st.next_event_rev();
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&target)
            .with_detail(&format!("operator_deleted:{target}")),
    );
    Ok(Json(json!({ "ok": true, "deleted": target })))
}
