use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::broadcast;
use undertow_transport::validate_private_file;

use crate::app::{Controller, ControllerInner};

const AUDIT_SCHEMA_VERSION: u16 = 1;
const AUDIT_RING_MAX_EVENTS: usize = 500;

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
    SessionOpened,
    SessionClosed,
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

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub ref_id: String,
    #[serde(flatten)]
    pub event: AuditEvent,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditHealth {
    pub file_configured: bool,
    pub writable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub total_recorded: u64,
    pub ring_len: usize,
    pub ring_dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_start_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_end_ms: Option<u64>,
}

struct AuditRingState {
    next_seq: u64,
    entries: VecDeque<AuditEntry>,
    dropped: u64,
    writable: bool,
    last_error: Option<String>,
    coverage_start_ms: Option<u64>,
    coverage_end_ms: Option<u64>,
}

impl Default for AuditRingState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            entries: VecDeque::with_capacity(64),
            dropped: 0,
            writable: true,
            last_error: None,
            coverage_start_ms: None,
            coverage_end_ms: None,
        }
    }
}

/// Bounded in-memory audit projection ring + broadcast stream (used even when file sink is off,
/// while honestly reporting `file_configured: false` in health).
#[derive(Clone)]
pub struct AuditHub {
    file_configured: bool,
    ring: Arc<Mutex<AuditRingState>>,
    tx: broadcast::Sender<AuditEntry>,
}

impl AuditHub {
    pub fn new(file_configured: bool) -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            file_configured,
            ring: Arc::new(Mutex::new(AuditRingState {
                writable: file_configured,
                ..Default::default()
            })),
            tx,
        }
    }

    pub fn push(&self, event: AuditEvent, write_err: Option<String>) -> String {
        let entry = {
            let mut g = self.ring.lock().unwrap();
            let seq = g.next_seq;
            g.next_seq = seq.saturating_add(1);
            let ts = event.timestamp_unix_ms;
            if g.coverage_start_ms.is_none() {
                g.coverage_start_ms = Some(ts);
            }
            g.coverage_end_ms = Some(ts);
            if let Some(err) = write_err {
                g.writable = false;
                g.last_error = Some(err);
            } else if self.file_configured {
                g.writable = true;
                g.last_error = None;
            }
            let e = AuditEntry {
                ref_id: format!("audit_{seq}"),
                event,
            };
            if g.entries.len() >= AUDIT_RING_MAX_EVENTS {
                g.entries.pop_front();
                g.dropped = g.dropped.saturating_add(1);
            }
            g.entries.push_back(e.clone());
            e
        };
        let _ = self.tx.send(entry.clone());
        entry.ref_id
    }

    pub fn snapshot(&self, limit: usize) -> (Vec<AuditEntry>, AuditHealth) {
        let g = self.ring.lock().unwrap();
        let cap = limit.min(AUDIT_RING_MAX_EVENTS);
        let items: Vec<AuditEntry> = g.entries.iter().rev().take(cap).cloned().collect();
        let health = AuditHealth {
            file_configured: self.file_configured,
            writable: g.writable,
            last_error: g.last_error.clone(),
            total_recorded: g.next_seq.saturating_sub(1),
            ring_len: g.entries.len(),
            ring_dropped: g.dropped,
            coverage_start_ms: g.coverage_start_ms,
            coverage_end_ms: g.coverage_end_ms,
        };
        (items, health)
    }

    pub fn health(&self) -> AuditHealth {
        self.snapshot(0).1
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEntry> {
        self.tx.subscribe()
    }
}

impl ControllerInner {
    pub(crate) fn audit_event(&self, event: AuditEvent) {
        let _ = self.audit_event_with_ref(event);
    }

    pub(crate) fn audit_event_with_ref(&self, event: AuditEvent) -> (String, &'static str) {
        let (write_err, state) = match &self.audit {
            Some(sink) => match sink.record(&event) {
                Ok(()) => (None, "recorded"),
                Err(e) => {
                    tracing::warn!(error = %e, "failed to write audit log record");
                    (Some(e.to_string()), "degraded")
                }
            },
            None => (None, "disabled"),
        };
        self.telemetry.record_audit(&event);
        self.webhooks.dispatch_audit_event(&event);
        let ref_id = self.audit_hub.push(event, write_err);
        (ref_id, state)
    }
}

impl Controller {
    pub(crate) fn audit_event(&self, event: AuditEvent) {
        self.inner.audit_event(event);
    }

    pub fn audit_snapshot(&self, limit: usize) -> (Vec<AuditEntry>, AuditHealth) {
        self.inner.audit_hub.snapshot(limit)
    }

    pub fn audit_health(&self) -> AuditHealth {
        self.inner.audit_hub.health()
    }

    pub fn subscribe_audit(&self) -> broadcast::Receiver<AuditEntry> {
        self.inner.audit_hub.subscribe()
    }
}
