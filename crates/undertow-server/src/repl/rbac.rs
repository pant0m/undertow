//! RBAC and operator authentication guard around `ReplSession::execute`.

use super::{ReplResult, ReplSession};
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::{required_role_for_command, OperatorIdentity};

impl ReplSession {
    pub fn set_operator_registry(&mut self, reg: Option<crate::operators::OperatorRegistry>) {
        self.operators = reg;
    }

    pub fn set_operator(&mut self, op: OperatorIdentity) {
        self.operator = Some(op);
    }

    pub fn operator_identity(&self) -> Option<&OperatorIdentity> {
        self.operator.as_ref()
    }

    pub fn set_require_operator_login(&mut self, require: bool) {
        self.require_operator_login = require;
    }

    pub(super) async fn handle_login_command(&mut self, line: &str) -> ReplResult {
        let Some(registry) = self.operators.clone() else {
            return ReplResult::err(vec![
                "[*] Operator accounts are not configured on this server (start with --operators-file)"
                    .to_string(),
            ]);
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 2 {
            return ReplResult::err(vec!["Usage: login token=<operator_token>".to_string()]);
        }
        let raw_arg = parts[1];
        let token = raw_arg.strip_prefix("token=").unwrap_or(raw_arg).trim();
        if token.is_empty() {
            return ReplResult::err(vec!["Usage: login token=<operator_token>".to_string()]);
        }

        match registry.authenticate(token) {
            Some(op) => {
                self.controller.audit_event(
                    AuditEvent::new(AuditAction::ControlAccessAccepted, AuditOutcome::Success)
                        .with_actor(op.name.clone())
                        .with_subject("operator_login"),
                );
                self.operator = Some(op.clone());
                self.require_operator_login = false;
                ReplResult::ok(vec![format!(
                    "[*] Authenticated as {} (role {})",
                    op.name,
                    op.role.as_str()
                )])
            }
            None => {
                self.controller.audit_event(
                    AuditEvent::new(AuditAction::ControlAccessRejected, AuditOutcome::Denied)
                        .with_subject("operator_login")
                        .with_detail("invalid_operator_token"),
                );
                ReplResult::err(vec!["[*] Invalid operator token".to_string()])
            }
        }
    }
}

pub(super) async fn run_guarded(
    session: &mut ReplSession,
    line: &str,
    was_session: bool,
) -> ReplResult {
    let cmd = line.split_whitespace().next().unwrap_or("").to_string();
    if cmd.is_empty() {
        return if was_session {
            session.execute_in_session(line).await
        } else {
            session.execute_inner(line).await
        };
    }

    // Operator login command.
    if !was_session && cmd == "login" {
        return session.handle_login_command(line).await;
    }

    if !was_session {
        if session.require_operator_login
            && !matches!(cmd.as_str(), "help" | "exit" | "quit" | "detach" | "back")
        {
            session.controller.audit_event(
                AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                    .with_subject(cmd.clone())
                    .with_detail("operator_login_required"),
            );
            return ReplResult::err(vec![
                "[*] Operator login required (run: login token=<operator_token>)".to_string(),
            ]);
        }

        if session.is_attached_mode() {
            if let Some(op) = session.operator.clone() {
                let required = required_role_for_command(&cmd);
                if op.role.rank() < required.rank() {
                    session.controller.audit_event(
                        AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                            .with_actor(op.name.clone())
                            .with_subject(cmd.clone())
                            .with_detail("rbac_role_insufficient"),
                    );
                    return ReplResult::err(vec![format!(
                        "[*] Permission denied: operator '{}' ({}) cannot run '{}'",
                        op.name,
                        op.role.as_str(),
                        cmd
                    )]);
                }
            }
        }
    }

    let res = if was_session {
        session.execute_in_session(line).await
    } else {
        session.execute_inner(line).await
    };

    // Audit attached non-interactive commands by verb ONLY (never raw arguments: avoids
    // logging login tokens, SSH passwords, file paths, or secret flags).
    if session.is_attached_mode() && !was_session {
        let actor = session
            .operator
            .as_ref()
            .map(|o| o.name.clone())
            .unwrap_or_else(|| "uds-owner".to_string());
        session.controller.audit_event(
            AuditEvent::new(
                AuditAction::OperatorCommand,
                if res.ok {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Error
                },
            )
            .with_actor(actor)
            .with_subject(cmd)
            .with_detail(if res.ok { "ok" } else { "error" }),
        );
    }

    res
}
