//! Server-managed persistent multi-hop cascade rules (`listen` / `connect`, `0600` persisted).
//!
//! Enables zero-touch multi-tier self-healing when an intermediate relay node restarts:
//! - When a verified, non-revoked relay reconnects and reports `MyInfo`, the controller replays
//!   its persisted `listen` (method 0) and `connect` cascade rules idempotently.
//! - Anti-split-brain takeover guard: if a passive child previously attached via a `connect` rule
//!   has already failed over to a healthy replacement parent, the stale rule is marked
//!   `Superseded` and NEVER replayed so a resurrected relay cannot fight the healthy parent.
//! - Fail-closed persistence: corrupt/unreadable state files surface `load_error` and refuse
//!   accidental overwrite; revoked nodes have all cascade rules purged immediately.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use undertow_core::parse_listen_addr;
use undertow_protocol::Message;
use undertow_transport::{fill_random, validate_private_file, write_private_file};

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::common::AckKind;

const CASCADES_STATE_VERSION: u32 = 1;
const MAX_DESIRED_CASCADES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesiredCascadeKind {
    Listen,
    Connect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CascadeRestoreStatus {
    Active,
    WaitingNode,
    Restoring,
    Restored,
    Superseded,
    Failed { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCascadeRule {
    id: String,
    node_uuid: String,
    kind: DesiredCascadeKind,
    addr: String,
    #[serde(default = "default_true")]
    auto_restore: bool,
    #[serde(default)]
    last_child_uuid: Option<String>,
    #[serde(default)]
    updated_at_ms: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredCascadeFile {
    version: u32,
    #[serde(default)]
    rules: Vec<StoredCascadeRule>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesiredCascadeView {
    pub id: String,
    pub node_uuid: String,
    pub kind: DesiredCascadeKind,
    pub addr: String,
    pub auto_restore: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_child_uuid: Option<String>,
    pub restore_status: CascadeRestoreStatus,
    pub updated_at_ms: u64,
}

#[derive(Clone)]
struct CascadeEntry {
    stored: StoredCascadeRule,
    status: CascadeRestoreStatus,
}

struct CascadeInner {
    rules: Vec<CascadeEntry>,
    in_flight_nodes: HashSet<String>,
    load_error: Option<String>,
}

pub(crate) struct DesiredCascadeRegistry {
    state_file: Option<PathBuf>,
    enabled: bool,
    inner: Mutex<CascadeInner>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_cascade_id() -> String {
    let mut b = [0u8; 6];
    let _ = fill_random(&mut b);
    format!("dc_{}", hex::encode(b))
}

impl DesiredCascadeRegistry {
    pub fn open(state_file: Option<PathBuf>, auto_restore_enabled: bool) -> Self {
        let mut rules = Vec::new();
        let mut load_error = None;
        if let Some(path) = &state_file {
            if path.exists() {
                match validate_private_file(path)
                    .map_err(|e| e.to_string())
                    .and_then(|_| std::fs::read_to_string(path).map_err(|e| e.to_string()))
                    .and_then(|raw| {
                        serde_json::from_str::<StoredCascadeFile>(&raw).map_err(|e| e.to_string())
                    }) {
                    Ok(doc) if doc.version == CASCADES_STATE_VERSION => {
                        for r in doc.rules.into_iter().take(MAX_DESIRED_CASCADES) {
                            if r.auto_restore {
                                rules.push(CascadeEntry {
                                    stored: r,
                                    status: CascadeRestoreStatus::WaitingNode,
                                });
                            }
                        }
                    }
                    Ok(doc) => {
                        let msg = format!(
                            "cascades_state.json 版本不受支持 ({})，已冻结原文件不覆盖",
                            doc.version
                        );
                        warn!("{msg}");
                        load_error = Some(msg);
                    }
                    Err(e) => {
                        let msg = format!("cascades_state.json 读取失败（已保留原文件）：{e}");
                        warn!(path = %path.display(), "{msg}");
                        load_error = Some(msg);
                    }
                }
            }
        }
        Self {
            state_file,
            enabled: auto_restore_enabled,
            inner: Mutex::new(CascadeInner {
                rules,
                in_flight_nodes: HashSet::new(),
                load_error,
            }),
        }
    }

    pub fn is_auto_restore_enabled(&self) -> bool {
        self.enabled
    }

    pub fn load_error(&self) -> Option<String> {
        self.inner.lock().unwrap().load_error.clone()
    }

    pub(crate) fn export_ha_json(&self) -> Result<String> {
        let g = self.inner.lock().unwrap();
        let rules = g
            .rules
            .iter()
            .filter(|e| e.stored.auto_restore)
            .map(|e| e.stored.clone())
            .collect();
        Ok(serde_json::to_string(&StoredCascadeFile {
            version: CASCADES_STATE_VERSION,
            rules,
        })?)
    }

    pub(crate) fn validate_ha_json(raw: &str) -> Result<()> {
        let doc: StoredCascadeFile = serde_json::from_str(raw)?;
        if doc.version != CASCADES_STATE_VERSION {
            anyhow::bail!("unsupported cascades HA payload version {}", doc.version);
        }
        Ok(())
    }

    pub(crate) fn import_ha_json(&self, raw: &str) -> Result<usize> {
        let doc: StoredCascadeFile = serde_json::from_str(raw)?;
        if doc.version != CASCADES_STATE_VERSION {
            anyhow::bail!("unsupported cascades HA payload version {}", doc.version);
        }
        let mut g = self.inner.lock().unwrap();
        let mut next = Vec::new();
        for r in doc.rules.into_iter().take(MAX_DESIRED_CASCADES) {
            if r.auto_restore {
                next.push(CascadeEntry {
                    stored: r,
                    status: CascadeRestoreStatus::WaitingNode,
                });
            }
        }
        let count = next.len();
        g.rules = next;
        g.load_error = None;
        self.persist_locked(&g)?;
        Ok(count)
    }

    fn persist_locked(&self, g: &CascadeInner) -> Result<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        if let Some(err) = &g.load_error {
            bail!("级联持久化文件异常，拒绝覆盖原文件：{err}");
        }
        let doc = StoredCascadeFile {
            version: CASCADES_STATE_VERSION,
            rules: g
                .rules
                .iter()
                .filter(|r| r.stored.auto_restore)
                .map(|r| r.stored.clone())
                .collect(),
        };
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        write_private_file(path, &bytes)
            .map_err(|e| anyhow::anyhow!("写入 {} 失败: {e}", path.display()))
    }

    pub fn record_rule(
        &self,
        node_uuid: &str,
        kind: DesiredCascadeKind,
        addr: &str,
        auto_restore: bool,
        child_uuid: Option<String>,
    ) -> Result<String> {
        let mut g = self.inner.lock().unwrap();
        let now = now_ms();
        if let Some(existing) = g.rules.iter_mut().find(|r| {
            r.stored.node_uuid == node_uuid && r.stored.kind == kind && r.stored.addr == addr
        }) {
            existing.stored.auto_restore = auto_restore;
            if child_uuid.is_some() {
                existing.stored.last_child_uuid = child_uuid;
            }
            existing.stored.updated_at_ms = now;
            existing.status = CascadeRestoreStatus::Active;
            let id = existing.stored.id.clone();
            self.persist_locked(&g)?;
            return Ok(id);
        }
        if g.rules.len() >= MAX_DESIRED_CASCADES {
            bail!("maximum desired cascade rules ({MAX_DESIRED_CASCADES}) reached");
        }
        let id = random_cascade_id();
        g.rules.push(CascadeEntry {
            stored: StoredCascadeRule {
                id: id.clone(),
                node_uuid: node_uuid.to_string(),
                kind,
                addr: addr.to_string(),
                auto_restore,
                last_child_uuid: child_uuid,
                updated_at_ms: now,
            },
            status: CascadeRestoreStatus::Active,
        });
        self.persist_locked(&g)?;
        Ok(id)
    }

    pub fn remove_rule(&self, rule_id: &str) -> Result<bool> {
        let mut g = self.inner.lock().unwrap();
        let before = g.rules.len();
        g.rules.retain(|r| r.stored.id != rule_id);
        let removed = g.rules.len() != before;
        if removed {
            self.persist_locked(&g)?;
        }
        Ok(removed)
    }

    /// Associates a newly connected/re-onlined child with matching `Connect` cascade rules and
    /// marks any previous parent's `Connect` rule for that same child as `Superseded`.
    pub fn note_child_attached(&self, parent_uuid: &str, child_uuid: &str, peer_addr: &str) {
        let mut g = self.inner.lock().unwrap();
        let mut dirty = false;
        for entry in &mut g.rules {
            if entry.stored.kind != DesiredCascadeKind::Connect {
                continue;
            }
            if entry.stored.node_uuid == parent_uuid && entry.stored.addr == peer_addr {
                if entry.stored.last_child_uuid.as_deref() != Some(child_uuid) {
                    entry.stored.last_child_uuid = Some(child_uuid.to_string());
                    entry.stored.updated_at_ms = now_ms();
                    dirty = true;
                }
                entry.status = CascadeRestoreStatus::Active;
            } else if entry.stored.node_uuid != parent_uuid
                && entry.stored.last_child_uuid.as_deref() == Some(child_uuid)
            {
                entry.status = CascadeRestoreStatus::Superseded;
            }
        }
        if dirty && g.load_error.is_none() {
            let _ = self.persist_locked(&g);
        }
    }

    pub fn mark_node_offline(&self, node_uuid: &str) {
        let mut g = self.inner.lock().unwrap();
        for entry in &mut g.rules {
            if entry.stored.node_uuid == node_uuid
                && entry.stored.auto_restore
                && matches!(
                    entry.status,
                    CascadeRestoreStatus::Active | CascadeRestoreStatus::Restored
                )
            {
                entry.status = CascadeRestoreStatus::WaitingNode;
            }
        }
    }

    pub fn purge_node(&self, node_uuid: &str) {
        let mut g = self.inner.lock().unwrap();
        let before = g.rules.len();
        g.rules.retain(|r| r.stored.node_uuid != node_uuid);
        if g.rules.len() != before && g.load_error.is_none() {
            let _ = self.persist_locked(&g);
        }
    }

    pub fn list_views(&self) -> Vec<DesiredCascadeView> {
        let g = self.inner.lock().unwrap();
        g.rules
            .iter()
            .map(|r| DesiredCascadeView {
                id: r.stored.id.clone(),
                node_uuid: r.stored.node_uuid.clone(),
                kind: r.stored.kind,
                addr: r.stored.addr.clone(),
                auto_restore: r.stored.auto_restore,
                last_child_uuid: r.stored.last_child_uuid.clone(),
                restore_status: r.status.clone(),
                updated_at_ms: r.stored.updated_at_ms,
            })
            .collect()
    }

    fn claim_pending_for_node(&self, node_uuid: &str) -> Vec<StoredCascadeRule> {
        let mut g = self.inner.lock().unwrap();
        if !g.in_flight_nodes.insert(node_uuid.to_string()) {
            return Vec::new();
        }
        let mut pending = Vec::new();
        for entry in &mut g.rules {
            if entry.stored.node_uuid == node_uuid
                && entry.stored.auto_restore
                && !matches!(entry.status, CascadeRestoreStatus::Superseded)
            {
                entry.status = CascadeRestoreStatus::Restoring;
                pending.push(entry.stored.clone());
            }
        }
        if pending.is_empty() {
            g.in_flight_nodes.remove(node_uuid);
        }
        pending
    }

    fn update_status(&self, rule_id: &str, status: CascadeRestoreStatus) {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.rules.iter_mut().find(|r| r.stored.id == rule_id) {
            e.status = status;
        }
    }

    fn finish_node_restore(&self, node_uuid: &str) {
        self.inner.lock().unwrap().in_flight_nodes.remove(node_uuid);
    }
}

pub(crate) async fn send_listen_to_node(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    method: u16,
    addr: &str,
) -> Result<String> {
    let final_addr = if method == 0 {
        parse_listen_addr(addr)
            .map_err(|_| anyhow::anyhow!("invalid listen address {addr}"))?
            .0
    } else {
        String::new()
    };
    let ticket = inner.acks.register(AckKind::Listen, node_uuid);
    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::ListenReq {
                method,
                addr: final_addr.clone(),
            },
        )
        .await
    {
        inner.acks.cancel_ticket(AckKind::Listen, node_uuid, ticket);
        return Err(e);
    }
    let ok = inner
        .acks
        .await_ack(AckKind::Listen, node_uuid, ticket, Duration::from_secs(15))
        .await;
    if !ok {
        if method == 0 {
            bail!("Node cannot listen on {addr}");
        } else {
            bail!("Node cannot reuse port; node was not started with matching --rehost/--report");
        }
    }
    Ok(final_addr)
}

pub(crate) async fn send_connect_to_node(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    addr: &str,
) -> Result<String> {
    let (normal, _) = parse_listen_addr(addr)
        .map_err(|_| anyhow::anyhow!("invalid target node address {addr}"))?;
    let ticket = inner.acks.register(AckKind::Connect, node_uuid);
    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::ConnectStart {
                addr: normal.clone(),
            },
        )
        .await
    {
        inner
            .acks
            .cancel_ticket(AckKind::Connect, node_uuid, ticket);
        return Err(e);
    }
    let ok = inner
        .acks
        .await_ack(AckKind::Connect, node_uuid, ticket, Duration::from_secs(35))
        .await;
    if !ok {
        bail!("Cannot connect to node {addr}");
    }
    Ok(normal)
}

/// Replays persisted cascade `listen` / `connect` rules when a non-revoked relay node comes back
/// online (`MyInfo`). Stale `connect` rules whose target child has already failed over to another
/// healthy parent are automatically marked `Superseded` and skipped.
pub(crate) fn maybe_restore_for_node(inner: Arc<ControllerInner>, node_uuid: String) {
    if !inner.desired_cascades.is_auto_restore_enabled()
        || inner.ha_sync.role() == crate::services::ha_sync::HaRole::Standby
    {
        return;
    }
    if inner.security.is_revoked(Some(&node_uuid), None) {
        inner.desired_cascades.purge_node(&node_uuid);
        return;
    }
    let pending = inner.desired_cascades.claim_pending_for_node(&node_uuid);
    if pending.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for rule in pending {
            if inner.is_shutdown() {
                break;
            }
            if inner.security.is_revoked(Some(&node_uuid), None) {
                inner.desired_cascades.purge_node(&node_uuid);
                break;
            }
            if rule.kind == DesiredCascadeKind::Connect {
                if let Some(ref child_u) = rule.last_child_uuid {
                    let topo = inner.topology_snapshot();
                    if let Some(child_rec) = topo.node_by_uuid(child_u) {
                        if child_rec.parent_uuid != node_uuid {
                            info!(
                                node = %node_uuid,
                                child = %child_u,
                                new_parent = %child_rec.parent_uuid,
                                "skipping superseded cascade connect; child already online under another parent"
                            );
                            inner
                                .desired_cascades
                                .update_status(&rule.id, CascadeRestoreStatus::Superseded);
                            inner.bump_epoch();
                            continue;
                        }
                        inner
                            .desired_cascades
                            .update_status(&rule.id, CascadeRestoreStatus::Active);
                        inner.bump_epoch();
                        continue;
                    }
                }
            }

            let res = match rule.kind {
                DesiredCascadeKind::Listen => {
                    send_listen_to_node(&inner, &node_uuid, 0, &rule.addr)
                        .await
                        .map(|_| ())
                }
                DesiredCascadeKind::Connect => send_connect_to_node(&inner, &node_uuid, &rule.addr)
                    .await
                    .map(|_| ()),
            };

            match res {
                Ok(()) => {
                    info!(node = %node_uuid, rule = %rule.id, kind = ?rule.kind, addr = %rule.addr, "auto-restored desired cascade rule");
                    inner
                        .desired_cascades
                        .update_status(&rule.id, CascadeRestoreStatus::Restored);
                    inner.audit_event(
                        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
                            .with_subject(&node_uuid)
                            .with_detail("cascade_auto_restored"),
                    );
                }
                Err(e) => {
                    warn!(node = %node_uuid, rule = %rule.id, error = %e, "failed to auto-restore desired cascade rule");
                    inner.desired_cascades.update_status(
                        &rule.id,
                        CascadeRestoreStatus::Failed {
                            reason: e.to_string(),
                        },
                    );
                }
            }
            inner.bump_epoch();
        }
        inner.desired_cascades.finish_node_restore(&node_uuid);
    });
}
