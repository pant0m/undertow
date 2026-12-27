use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use undertow_transport::validate_private_file;

use crate::app::{Controller, ControllerInner};

const AUDIT_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    NodeOnline,
    NodeReonline,
    NodeOffline,
    NodeRevoked,
    ControlAccessAccepted,
    ControlAccessRejected,
    TunnelOpened,
    TunnelClosed,
    PolicyDenied,
    FleetCertIssued,
    FleetTokenIssued,
    FleetIdentityRotated,
    FleetSnapshotExported,
    OperatorCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Denied,
    Error,
}

/// Structured audit event. Intentionally contains NO password, token, secret, private key,
/// or raw terminal input fields.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub schema_version: u16,
    pub timestamp_unix_ms: u64,
    pub action: AuditAction,
    pub outcome: AuditOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditEvent {
    pub fn new(action: AuditAction, outcome: AuditOutcome) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            schema_version: AUDIT_SCHEMA_VERSION,
            timestamp_unix_ms: ts,
            action,
            outcome,
            actor_id: None,
            subject_id: None,
            detail: None,
        }
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject_id = Some(sanitize_field(&subject.into()));
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor_id = Some(sanitize_field(&actor.into()));
        self
    }

    pub fn with_detail(mut self, detail: &str) -> Self {
        // Extra defense: redact any `pass=`/`token=` style fragments and cap field length.
        let redacted = crate::control::client::redact_credentials_line(detail);
        self.detail = Some(sanitize_field(&redacted));
        self
    }
}

fn sanitize_field(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Thread-safe append-only JSONL audit log writer (`0600` on Unix).
#[derive(Clone)]
pub struct AuditSink {
    inner: Arc<Mutex<File>>,
    path: Arc<PathBuf>,
}

impl std::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSink").finish_non_exhaustive()
    }
}

impl AuditSink {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if path.exists() {
            validate_private_file(path).map_err(anyhow::Error::new)?;
        } else if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !parent.exists() {
                std::fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }

        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new().create(true).append(true).open(path)?;

        // Ensure an already-existing empty file still gets tightened to 0600 if needed.
        if !file.metadata()?.permissions().readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            }
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(file)),
            path: Arc::new(path.to_path_buf()),
        })
    }

    /// Appends one JSON object per line (embedded control characters are JSON-escaped so a
    /// single record can never split across lines). Serializes whole write under one lock.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, event: &AuditEvent) -> anyhow::Result<()> {
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        let mut guard = self.inner.lock().unwrap();
        guard.write_all(&line)?;
        guard.flush()?;
        Ok(())
    }
}

impl ControllerInner {
    pub(crate) fn audit_event(&self, event: AuditEvent) {
        if let Some(sink) = &self.audit {
            if let Err(e) = sink.record(&event) {
                tracing::warn!(error = %e, "failed to write audit log record");
            }
        }
    }
}

impl Controller {
    pub(crate) fn audit_event(&self, event: AuditEvent) {
        self.inner.audit_event(event);
    }
}
