//! Shared application state and unified request authentication helpers for `web_console`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::http::{header, HeaderMap};
use undertow_transport::constant_time_eq;

use crate::app::Controller;
use crate::operators::{OperatorRegistry, OperatorRole};
use crate::web_console::api_files::FileJobStore;
use crate::web_console::error::ApiError;
use crate::web_console::origin::OriginPolicy;
use crate::web_console::policy::{Principal, WebConsoleMode};
use crate::web_console::sessions::{
    IdempotencyStore, LoginRateLimiter, OneTimeDeliveryStore, SessionStore,
};
use crate::web_console::views::NodeObservationStore;

pub struct WebState {
    pub controller: Controller,
    pub mode: WebConsoleMode,
    pub origin: OriginPolicy,
    pub operators: Option<OperatorRegistry>,
    pub fallback_token: String,
    pub sessions: SessionStore,
    pub rate_limiter: LoginRateLimiter,
    pub idempotency: IdempotencyStore,
    pub deliveries: OneTimeDeliveryStore,
    pub observations: NodeObservationStore,
    pub file_jobs: FileJobStore,
    pub instance_id: String,
    pub file_root: Option<std::path::PathBuf>,
    pub staging_dir: std::path::PathBuf,
    pub staging_max_bytes: u64,
    pub(super) event_rev: AtomicU64,
    memo_lock: tokio::sync::Mutex<()>,
    view_tx: tokio::sync::watch::Sender<u64>,
}

impl WebState {
    pub(super) fn new_sync_primitives() -> (tokio::sync::Mutex<()>, tokio::sync::watch::Sender<u64>)
    {
        (
            tokio::sync::Mutex::new(()),
            tokio::sync::watch::channel(1).0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_parts(
        controller: Controller,
        mode: WebConsoleMode,
        origin: OriginPolicy,
        operators: Option<OperatorRegistry>,
        fallback_token: String,
        instance_id: String,
        file_root: Option<std::path::PathBuf>,
        staging_dir: std::path::PathBuf,
        staging_max_bytes: u64,
        memo_lock: tokio::sync::Mutex<()>,
        view_tx: tokio::sync::watch::Sender<u64>,
    ) -> Self {
        Self {
            controller,
            mode,
            origin,
            operators,
            fallback_token,
            sessions: SessionStore::default(),
            rate_limiter: LoginRateLimiter::default(),
            idempotency: IdempotencyStore::default(),
            deliveries: OneTimeDeliveryStore::default(),
            observations: NodeObservationStore::default(),
            file_jobs: FileJobStore::default(),
            instance_id,
            file_root,
            staging_dir,
            staging_max_bytes,
            event_rev: AtomicU64::new(1),
            memo_lock,
            view_tx,
        }
    }

    pub async fn lock_memo(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.memo_lock.lock().await
    }

    pub fn subscribe_view_rev(&self) -> tokio::sync::watch::Receiver<u64> {
        self.view_tx.subscribe()
    }

    pub fn next_event_rev(&self) -> u64 {
        let rev = self.event_rev.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.view_tx.send(rev);
        rev
    }

    pub fn current_event_rev(&self) -> u64 {
        self.event_rev.load(Ordering::Relaxed)
    }

    pub fn operator_health(&self) -> (bool, u64, bool, Option<String>) {
        match &self.operators {
            Some(reg) => {
                let (rev, healthy, err) = reg.state_snapshot();
                self.sessions.invalidate_for_revision(rev);
                (true, rev, healthy, err)
            }
            None => (false, 0, true, None),
        }
    }

    pub fn extract_cookie_sid(&self, headers: &HeaderMap) -> Option<String> {
        let want = self.origin.cookie_name();
        for hv in headers.get_all(header::COOKIE) {
            let Ok(s) = hv.to_str() else { continue };
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    let k = k.trim();
                    if k == want || k == "ut_session" {
                        let val = v.trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    pub fn extract_bearer(&self, headers: &HeaderMap) -> Option<String> {
        let mut found = None;
        for hv in headers.get_all(header::AUTHORIZATION) {
            let Ok(s) = hv.to_str() else { return None };
            if found.is_some() {
                // Reject duplicate Authorization headers.
                return None;
            }
            let (scheme, rest) = s.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                let t = rest.trim();
                if !t.is_empty() {
                    found = Some(t.to_string());
                }
            }
        }
        found
    }

    /// Authenticates a read/SSE/page request. Enforces cross-site fetch defense, rejects
    /// conflicting Cookie + Bearer headers, and validates operator revision on every call.
    pub fn authenticate_read(
        &self,
        headers: &HeaderMap,
        touch_session: bool,
    ) -> Result<Principal, ApiError> {
        if OriginPolicy::is_cross_site_fetch(headers) {
            return Err(ApiError::unauthorized("跨站读取请求已被拒绝。"));
        }
        let cookie_sid = self.extract_cookie_sid(headers);
        let bearer = self.extract_bearer(headers);
        if cookie_sid.is_some() && bearer.is_some() {
            return Err(ApiError::forbidden(
                "conflicting_auth",
                "禁止同时携带 Cookie 与 Bearer 认证头。",
            ));
        }
        if let Some(sid) = cookie_sid {
            let Some(rec) = self.sessions.lookup(&sid, touch_session) else {
                return Err(ApiError::unauthorized("会话已过期或无效，请重新登录。"));
            };
            if !rec.is_shared {
                let Some(reg) = &self.operators else {
                    self.sessions.destroy(&sid);
                    return Err(ApiError::unauthorized("操作员身份源已变更，请重新登录。"));
                };
                if !reg.verify_session_actor(&rec.actor, rec.role, rec.auth_revision) {
                    self.sessions.destroy(&sid);
                    return Err(ApiError::unauthorized(
                        "权限已变更或身份源不可用，请重新登录。",
                    ));
                }
            }
            return Ok(Principal {
                actor: rec.actor,
                role: rec.role,
                is_shared: rec.is_shared,
                auth_revision: rec.auth_revision,
                csrf_token: Some(rec.csrf_token),
                expires_unix_ms: Some(rec.expires_unix_ms),
                via_cookie: true,
            });
        }
        if let Some(tok) = bearer {
            if let Some(reg) = &self.operators {
                let (_, healthy, _) = reg.state_snapshot();
                if !healthy {
                    return Err(ApiError::unavailable(
                        "operator_source_unavailable",
                        "无法核验操作员配置文件，已暂停认证。",
                    ));
                }
                if let Some((id, rev)) = reg.authenticate_with_revision(&tok) {
                    return Ok(Principal {
                        actor: id.name,
                        role: id.role,
                        is_shared: false,
                        auth_revision: rev,
                        csrf_token: None,
                        expires_unix_ms: None,
                        via_cookie: false,
                    });
                }
                return Err(ApiError::unauthorized("无效的操作员令牌。"));
            }
            // Fallback shared `web.token` when no `operators.toml` is configured: ALWAYS viewer.
            if constant_time_eq(tok.as_bytes(), self.fallback_token.as_bytes()) {
                return Ok(Principal {
                    actor: "shared-viewer".to_string(),
                    role: OperatorRole::Viewer,
                    is_shared: true,
                    auth_revision: 0,
                    csrf_token: None,
                    expires_unix_ms: None,
                    via_cookie: false,
                });
            }
        }
        Err(ApiError::unauthorized("请先登录后再访问。"))
    }

    /// Authenticates a state-changing request (`POST`/`PUT`/`PATCH`/`DELETE`), enforcing mode gate,
    /// Origin/Fetch-Metadata, session CSRF token (for Cookie auth), and locked RBAC role.
    /// Rejects non-HA write mutations while controller is in `HaRole::Standby` (P0-4).
    pub fn authenticate_mutation(
        &self,
        headers: &HeaderMap,
        min_role: OperatorRole,
    ) -> Result<Principal, ApiError> {
        self.authenticate_mutation_inner(headers, min_role, false)
    }

    /// Same as `authenticate_mutation`, but allowed on `HaRole::Standby` for HA control-plane actions
    /// (`sync-now`, `apply-bundle`, `promote`).
    pub fn authenticate_ha_mutation(
        &self,
        headers: &HeaderMap,
        min_role: OperatorRole,
    ) -> Result<Principal, ApiError> {
        self.authenticate_mutation_inner(headers, min_role, true)
    }

    fn authenticate_mutation_inner(
        &self,
        headers: &HeaderMap,
        min_role: OperatorRole,
        allow_standby: bool,
    ) -> Result<Principal, ApiError> {
        if !self.mode.allows_manage() {
            return Err(ApiError::read_only());
        }
        let principal = self.authenticate_read(headers, true)?;
        if !self.origin.origin_allowed(headers, principal.via_cookie) {
            return Err(ApiError::forbidden(
                "csrf_or_origin",
                "请求来源校验未通过，已拦截潜在跨站写入。",
            ));
        }
        if principal.via_cookie {
            let sid = self
                .extract_cookie_sid(headers)
                .ok_or_else(|| ApiError::unauthorized("缺少会话 Cookie。"))?;
            let rec = self
                .sessions
                .lookup(&sid, true)
                .ok_or_else(|| ApiError::unauthorized("会话已失效。"))?;
            let provided_csrf = headers.get("x-undertow-csrf").and_then(|v| v.to_str().ok());
            if !SessionStore::verify_csrf(&rec, provided_csrf) {
                return Err(ApiError::forbidden(
                    "csrf_token_mismatch",
                    "CSRF 校验令牌缺失或不匹配，请刷新页面后重试。",
                ));
            }
        }
        principal.require_manage(self.mode, min_role)?;
        if !allow_standby && self.controller.ha_role() == crate::services::ha_sync::HaRole::Standby
        {
            return Err(ApiError::conflict(
                "ha_standby_readonly",
                "当前控制端处于 HA 热备只读模式，禁止直接修改配置；请先在主控修改或将本机提升为主控。",
            ));
        }
        Ok(principal)
    }

    pub fn authenticate_exec(&self, headers: &HeaderMap) -> Result<Principal, ApiError> {
        if !self.mode.allows_manage() {
            return Err(ApiError::read_only());
        }
        if !self.mode.allows_exec() {
            return Err(ApiError::forbidden(
                "exec_disabled",
                "Web 交互式终端未启用（需 --web-allow-exec）。",
            ));
        }
        let principal = self.authenticate_read(headers, true)?;
        if !self.origin.origin_allowed(headers, true) {
            return Err(ApiError::forbidden(
                "ws_origin_rejected",
                "WebSocket 来源校验未通过，已拒绝升级连接。",
            ));
        }
        principal.require_exec(self.mode)?;
        Ok(principal)
    }
}

pub type SharedWebState = Arc<WebState>;
