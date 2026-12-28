//! Progressive mode gating and locked A1/A2/A3 RBAC authorization policy.

use serde::Serialize;

use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebConsoleMode {
    Monitor,
    Manage,
    ManageExec,
}

impl WebConsoleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Manage => "manage",
            Self::ManageExec => "manage_exec",
        }
    }

    pub fn allows_manage(self) -> bool {
        matches!(self, Self::Manage | Self::ManageExec)
    }

    pub fn allows_exec(self) -> bool {
        matches!(self, Self::ManageExec)
    }
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub actor: String,
    pub role: OperatorRole,
    pub is_shared: bool,
    pub auth_revision: u64,
    pub csrf_token: Option<String>,
    pub expires_unix_ms: Option<u64>,
    pub via_cookie: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityItem {
    pub name: &'static str,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<&'static str>,
}

impl Principal {
    /// Enforces locked A1: shared `web.token` NEVER gains write privileges, even under `--web-manage`.
    pub fn require_manage(
        &self,
        mode: WebConsoleMode,
        min_role: OperatorRole,
    ) -> Result<(), ApiError> {
        if !mode.allows_manage() {
            return Err(ApiError::read_only());
        }
        if self.is_shared {
            return Err(ApiError::forbidden(
                "shared_token_readonly",
                "共享 web.token 仅限只读 viewer；请配置 operators.toml 并使用具名账号登录。",
            ));
        }
        if self.role.rank() < min_role.rank() {
            return Err(ApiError::forbidden(
                "insufficient_role",
                format!("此操作需要 {} 权限，当前账号权限不足。", min_role.as_str()),
            ));
        }
        Ok(())
    }

    /// Enforces locked A3: Web interactive terminal requires `--web-manage --web-allow-exec` AND named `admin`.
    pub fn require_exec(&self, mode: WebConsoleMode) -> Result<(), ApiError> {
        if !mode.allows_manage() {
            return Err(ApiError::read_only());
        }
        if !mode.allows_exec() {
            return Err(ApiError::forbidden(
                "exec_disabled",
                "Web 交互式终端默认关闭，需显式启用 --web-allow-exec。",
            ));
        }
        self.require_manage(mode, OperatorRole::Admin)
    }

    pub fn capabilities(
        &self,
        mode: WebConsoleMode,
        fleet_enabled: bool,
        fleet_read_only: bool,
        enroll_enabled: bool,
    ) -> Vec<CapabilityItem> {
        let cap = |name: &'static str, res: Result<(), ApiError>| match res {
            Ok(()) => CapabilityItem {
                name,
                allowed: true,
                reason_code: None,
            },
            Err(e) => CapabilityItem {
                name,
                allowed: false,
                reason_code: Some(e.code),
            },
        };
        let fleet_write = if !fleet_enabled {
            Err(ApiError::forbidden(
                "fleet_disabled",
                "当前未启用证书集群（--enable-fleet）。",
            ))
        } else if fleet_read_only {
            Err(ApiError::forbidden(
                "fleet_read_only",
                "当前处于冷备只读模式。",
            ))
        } else {
            self.require_manage(mode, OperatorRole::Admin)
        };
        let enroll_write = if fleet_read_only {
            Err(ApiError::forbidden(
                "fleet_read_only",
                "当前处于冷备只读模式。",
            ))
        } else if fleet_enabled && !enroll_enabled {
            Err(ApiError::forbidden(
                "enroll_disabled",
                "在线注册功能已关闭。",
            ))
        } else {
            self.require_manage(mode, OperatorRole::Admin)
        };
        let revoke_write = if fleet_read_only {
            Err(ApiError::forbidden(
                "fleet_read_only",
                "当前处于冷备/热备只读模式。",
            ))
        } else {
            self.require_manage(mode, OperatorRole::Admin)
        };
        vec![
            cap(
                "memo_write",
                self.require_manage(mode, OperatorRole::Operator),
            ),
            cap(
                "tunnels_write",
                self.require_manage(mode, OperatorRole::Operator),
            ),
            cap(
                "cascade_write",
                self.require_manage(mode, OperatorRole::Operator),
            ),
            cap(
                "files_transfer",
                self.require_manage(mode, OperatorRole::Operator),
            ),
            cap(
                "node_shutdown",
                self.require_manage(mode, OperatorRole::Admin),
            ),
            cap("node_revoke", revoke_write),
            cap(
                "listeners_admin",
                self.require_manage(mode, OperatorRole::Admin),
            ),
            cap(
                "proxy_acl_admin",
                self.require_manage(mode, OperatorRole::Admin),
            ),
            cap("enroll_admin", enroll_write),
            cap("fleet_admin", fleet_write),
            cap("web_terminal", self.require_exec(mode)),
            CapabilityItem {
                name: "audit_detail",
                allowed: !self.is_shared && self.role.rank() >= OperatorRole::Operator.rank(),
                reason_code: if self.is_shared || self.role == OperatorRole::Viewer {
                    Some("viewer_summary_only")
                } else {
                    None
                },
            },
        ]
    }
}
