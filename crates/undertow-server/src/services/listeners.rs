//! Dynamic multi-protocol server listeners & active outbound root dials (`0600` persisted).
//!
//! Security & durability invariants (P0-03, P0-04, P1-04, P1-08):
//! - Existing `listeners_state.json` is NEVER overwritten during partial startup restore or when
//!   corrupt/unreadable (`load_error` stays visible and blocks accidental wipe).
//! - Removing a passive listener awaits real `TransportListener` drop confirmation (`done_rx`).
//! - Removing an active dial propagates `stop_rx` into `activate_and_serve_root` and awaits real
//!   reader/writer/subtree teardown confirmation (`done_rx`) before reporting stopped.
//! - Persistence write failures are returned explicitly to callers (never silently swallowed).

mod spec;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::sync::{oneshot, watch};
use tokio::task::AbortHandle;
use tracing::{info, warn};
use undertow_transport::endpoint::WireMode;
use undertow_transport::profile::WireProfile;
use undertow_transport::{validate_private_file, write_private_file};

use spec::{
    normalize_protocol, random_id, validate_dial_target_for_mode, validate_listener_wire_profile,
    validate_ws_path, ListenersStateFile, StoredActiveDial, StoredListener,
    LISTENERS_STATE_VERSION, MAX_MANAGED_DIALS, MAX_MANAGED_LISTENERS,
};
pub use spec::{ActiveDialSpec, ActiveDialView, ListenerSpec, ServerListenerView};

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::link;

const TEARDOWN_WAIT: Duration = Duration::from_secs(3);

struct ManagedListener {
    stored: StoredListener,
    local_addr: SocketAddr,
    is_primary: bool,
    stop_tx: Option<watch::Sender<bool>>,
    done_rx: Option<oneshot::Receiver<()>>,
    abort: Option<AbortHandle>,
}

struct ManagedDial {
    stored: StoredActiveDial,
    stop_tx: Option<watch::Sender<bool>>,
    done_rx: Option<oneshot::Receiver<()>>,
    abort: AbortHandle,
}

struct RegistryState {
    listeners: HashMap<String, ManagedListener>,
    dials: HashMap<String, ManagedDial>,
    pending_listeners: Vec<StoredListener>,
    pending_dials: Vec<StoredActiveDial>,
    failed_listeners: Vec<StoredListener>,
    failed_dials: Vec<StoredActiveDial>,
    load_error: Option<String>,
    shutting_down: bool,
}

pub(crate) struct ServerListenerRegistry {
    state_file: Option<PathBuf>,
    op_lock: tokio::sync::Mutex<()>,
    state: Mutex<RegistryState>,
}

impl Default for ServerListenerRegistry {
    fn default() -> Self {
        Self::open(None)
    }
}

impl ServerListenerRegistry {
    pub fn open(state_file: Option<PathBuf>) -> Self {
        let mut pending_listeners = Vec::new();
        let mut pending_dials = Vec::new();
        let mut load_error = None;
        if let Some(path) = &state_file {
            if path.exists() {
                match validate_private_file(path)
                    .map_err(|e| e.to_string())
                    .and_then(|_| std::fs::read_to_string(path).map_err(|e| e.to_string()))
                    .and_then(|raw| {
                        serde_json::from_str::<ListenersStateFile>(&raw).map_err(|e| e.to_string())
                    }) {
                    Ok(doc) if doc.version == LISTENERS_STATE_VERSION => {
                        pending_listeners = doc
                            .listeners
                            .into_iter()
                            .filter(|l| l.auto_restore)
                            .take(MAX_MANAGED_LISTENERS)
                            .collect();
                        pending_dials = doc
                            .active_dials
                            .into_iter()
                            .filter(|d| d.auto_restore)
                            .take(MAX_MANAGED_DIALS)
                            .collect();
                    }
                    Ok(doc) => {
                        let msg = format!(
                            "listeners_state.json 版本不受支持 ({})，已冻结原文件不覆盖",
                            doc.version
                        );
                        warn!("{msg}");
                        load_error = Some(msg);
                    }
                    Err(e) => {
                        let msg = format!("listeners_state.json 读取失败（已保留原文件）：{e}");
                        warn!(path = %path.display(), "{msg}");
                        load_error = Some(msg);
                    }
                }
            }
        }
        Self {
            state_file,
            op_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(RegistryState {
                listeners: HashMap::new(),
                dials: HashMap::new(),
                pending_listeners,
                pending_dials,
                failed_listeners: Vec::new(),
                failed_dials: Vec::new(),
                load_error,
                shutting_down: false,
            }),
        }
    }

    pub fn register_primary(
        &self,
        local_addr: SocketAddr,
        wire_mode: WireMode,
        tls_enable: bool,
        ws_path: Option<String>,
        domain: String,
        wire_profile: Option<WireProfile>,
    ) {
        let proto = match (wire_mode, tls_enable) {
            (WireMode::Raw, _) => "raw",
            (WireMode::Ws, true) => "wss",
            (WireMode::Ws, false) => "ws",
            (WireMode::Grpc, true) => "grpcs",
            (WireMode::Grpc, false) => "grpc",
            (WireMode::Quic, _) => "quic",
            (WireMode::Icmp, _) => "icmp",
            (WireMode::Dns, _) => "dns",
            (WireMode::Doh, _) => "doh",
            (WireMode::Http, true) => "https",
            (WireMode::Http, false) => "http",
        };
        let mut g = self.state.lock().unwrap();
        g.listeners.insert(
            "primary".to_string(),
            ManagedListener {
                stored: StoredListener {
                    id: "primary".to_string(),
                    name: "启动主监听".to_string(),
                    bind_addr: local_addr.to_string(),
                    protocol: proto.to_string(),
                    tls_enable,
                    ws_path,
                    domain,
                    wire_profile,
                    auto_restore: true,
                },
                local_addr,
                is_primary: true,
                stop_tx: None,
                done_rx: None,
                abort: None,
            },
        );
    }

    /// Writes full desired listener/dial config (including any pending/failed items so partial
    /// restore NEVER wipes entries from disk — P0-04). Refuses to overwrite if `load_error` is set.
    fn persist_locked(&self, g: &RegistryState) -> Result<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        if let Some(err) = &g.load_error {
            bail!("持久化文件状态异常，拒绝覆盖原文件：{err}");
        }
        let mut listeners: Vec<StoredListener> = g
            .listeners
            .values()
            .filter(|l| !l.is_primary && l.stored.auto_restore)
            .map(|l| l.stored.clone())
            .collect();
        listeners.extend(g.pending_listeners.iter().cloned());
        listeners.extend(g.failed_listeners.iter().cloned());

        let mut active_dials: Vec<StoredActiveDial> = g
            .dials
            .values()
            .filter(|d| d.stored.auto_restore)
            .map(|d| d.stored.clone())
            .collect();
        active_dials.extend(g.pending_dials.iter().cloned());
        active_dials.extend(g.failed_dials.iter().cloned());

        let doc = ListenersStateFile {
            version: LISTENERS_STATE_VERSION,
            listeners,
            active_dials,
        };
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        write_private_file(path, &bytes)
            .map_err(|e| anyhow::anyhow!("写入 {} 失败: {e}", path.display()))
    }

    pub fn load_error(&self) -> Option<String> {
        self.state.lock().unwrap().load_error.clone()
    }

    pub(crate) fn export_ha_json(&self) -> Result<String> {
        let g = self.state.lock().unwrap();
        let mut listeners: Vec<StoredListener> = g
            .listeners
            .values()
            .filter(|m| !m.is_primary && m.stored.auto_restore)
            .map(|m| m.stored.clone())
            .collect();
        listeners.extend(g.pending_listeners.iter().cloned());
        let mut active_dials: Vec<StoredActiveDial> = g
            .dials
            .values()
            .filter(|d| d.stored.auto_restore)
            .map(|d| d.stored.clone())
            .collect();
        active_dials.extend(g.pending_dials.iter().cloned());
        Ok(serde_json::to_string(&ListenersStateFile {
            version: LISTENERS_STATE_VERSION,
            listeners,
            active_dials,
        })?)
    }

    pub(crate) fn validate_ha_json(raw: &str) -> Result<()> {
        let doc: ListenersStateFile = serde_json::from_str(raw)?;
        if doc.version != LISTENERS_STATE_VERSION {
            anyhow::bail!("unsupported listeners HA payload version {}", doc.version);
        }
        Ok(())
    }

    /// Stages HA-synced dynamic listeners & dials on Standby until promotion.
    pub(crate) fn stage_ha_json(&self, raw: &str) -> Result<usize> {
        let doc: ListenersStateFile = serde_json::from_str(raw)?;
        if doc.version != LISTENERS_STATE_VERSION {
            anyhow::bail!("unsupported listeners HA payload version {}", doc.version);
        }
        let mut g = self.state.lock().unwrap();
        let listeners: Vec<StoredListener> = doc
            .listeners
            .into_iter()
            .filter(|l| l.auto_restore)
            .take(MAX_MANAGED_LISTENERS)
            .collect();
        let dials: Vec<StoredActiveDial> = doc
            .active_dials
            .into_iter()
            .filter(|d| d.auto_restore)
            .take(MAX_MANAGED_DIALS)
            .collect();
        let count = listeners.len() + dials.len();
        g.pending_listeners = listeners;
        g.pending_dials = dials;
        g.failed_listeners.clear();
        g.failed_dials.clear();
        g.load_error = None;
        self.persist_locked(&g)?;
        Ok(count)
    }

    pub fn list_listeners(&self) -> Vec<ServerListenerView> {
        let g = self.state.lock().unwrap();
        let mut out: Vec<ServerListenerView> = g
            .listeners
            .values()
            .map(|l| l.stored.to_view(l.local_addr, l.is_primary))
            .collect();
        out.sort_by(|a, b| {
            b.is_primary
                .cmp(&a.is_primary)
                .then_with(|| a.local_addr.cmp(&b.local_addr))
        });
        out
    }

    pub fn list_active_dials(&self) -> Vec<ActiveDialView> {
        let g = self.state.lock().unwrap();
        let mut out: Vec<ActiveDialView> = g.dials.values().map(|d| d.stored.to_view()).collect();
        out.sort_by(|a, b| a.target_addr.cmp(&b.target_addr));
        out
    }

    pub async fn stop_all_and_wait(&self) {
        let (listeners, dials): (Vec<ManagedListener>, Vec<ManagedDial>) = {
            let mut g = self.state.lock().unwrap();
            g.shutting_down = true;
            g.pending_listeners.clear();
            g.pending_dials.clear();
            (
                g.listeners.drain().map(|(_, v)| v).collect(),
                g.dials.drain().map(|(_, v)| v).collect(),
            )
        };
        for mut l in listeners {
            let _ = stop_and_await(l.stop_tx.take(), l.done_rx.take(), l.abort.take()).await;
        }
        for mut d in dials {
            let _ = stop_and_await(d.stop_tx.take(), d.done_rx.take(), Some(d.abort)).await;
        }
    }
}

async fn stop_and_await(
    stop_tx: Option<watch::Sender<bool>>,
    done_rx: Option<oneshot::Receiver<()>>,
    abort: Option<AbortHandle>,
) -> bool {
    if let Some(tx) = stop_tx {
        let _ = tx.send(true);
    }
    if let Some(rx) = done_rx {
        if tokio::time::timeout(TEARDOWN_WAIT, rx).await.is_err() {
            if let Some(ab) = abort {
                ab.abort();
            }
            return false;
        }
    }
    true
}

async fn add_listener_inner(
    inner: &Arc<ControllerInner>,
    spec: ListenerSpec,
    persist_after: bool,
) -> Result<ServerListenerView> {
    let (proto_label, wire_mode, tls_enable) = normalize_protocol(&spec.protocol, spec.tls_enable)?;
    let bind_spec = spec.bind_addr.trim().to_string();
    anyhow::ensure!(!bind_spec.is_empty(), "bind_addr must not be empty");
    let mut ws_path = validate_ws_path(spec.ws_path.as_deref())?;
    let mut domain = spec.domain.trim().to_string();
    let wire_profile = match spec.wire_profile {
        Some(p) => Some(validate_listener_wire_profile(
            wire_mode,
            p,
            &mut ws_path,
            &mut domain,
        )?),
        None => None,
    };

    {
        let g = inner.listeners.state.lock().unwrap();
        anyhow::ensure!(!g.shutting_down, "controller is shutting down");
        if persist_after && spec.auto_restore {
            if let Some(err) = &g.load_error {
                bail!("现有监听器持久化文件加载异常，无法持久化新增监听：{err}");
            }
        }
        let dynamic_count = g.listeners.values().filter(|l| !l.is_primary).count();
        anyhow::ensure!(
            dynamic_count < MAX_MANAGED_LISTENERS,
            "maximum managed listeners ({MAX_MANAGED_LISTENERS}) reached"
        );
    }

    let ep = inner.config.endpoint_for_override(
        wire_mode,
        tls_enable,
        ws_path.clone(),
        if domain.is_empty() {
            None
        } else {
            Some(domain.as_str())
        },
        wire_profile.clone(),
        None,
        inner.security.server_identity(),
        inner.security.e2e_keyring(),
    );
    let listener = ep
        .bind_listener(&bind_spec, false)
        .await
        .with_context(|| format!("failed to bind {proto_label} listener on {bind_spec}"))?;
    let local_addr = listener.local_addr()?;

    let id = random_id("lst");
    let name = if spec.name.trim().is_empty() {
        format!("{} · {}", proto_label.to_uppercase(), local_addr.port())
    } else {
        spec.name.trim().to_string()
    };
    let stored = StoredListener {
        id: id.clone(),
        name: name.clone(),
        bind_addr: bind_spec.clone(),
        protocol: proto_label.clone(),
        tls_enable,
        ws_path: ws_path.clone(),
        domain: domain.clone(),
        wire_profile,
        auto_restore: spec.auto_restore,
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let task_inner = inner.clone();
    let handle = tokio::spawn(async move {
        link::run_managed_passive_listener(task_inner, listener, ep, stop_rx).await;
        let _ = done_tx.send(());
    });

    let view = stored.to_view(local_addr, false);
    let persist_res = {
        let mut g = inner.listeners.state.lock().unwrap();
        if g.shutting_down {
            let _ = stop_tx.send(true);
            handle.abort();
            bail!("controller is shutting down");
        }
        g.listeners.insert(
            id.clone(),
            ManagedListener {
                stored,
                local_addr,
                is_primary: false,
                stop_tx: Some(stop_tx),
                done_rx: Some(done_rx),
                abort: Some(handle.abort_handle()),
            },
        );
        if persist_after && spec.auto_restore {
            inner.listeners.persist_locked(&g)
        } else {
            Ok(())
        }
    };
    if let Err(e) = persist_res {
        let _ = stop_listener_entry_by_id(inner, &id).await;
        return Err(e);
    }

    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_subject(format!("listener:{local_addr}"))
            .with_detail(&format!("server_listener_started:{proto_label}")),
    );
    Ok(view)
}

pub(crate) async fn add_listener(
    inner: &Arc<ControllerInner>,
    spec: ListenerSpec,
) -> Result<ServerListenerView> {
    let _op = inner.listeners.op_lock.lock().await;
    add_listener_inner(inner, spec, true).await
}

async fn stop_listener_entry_by_id(
    inner: &Arc<ControllerInner>,
    id: &str,
) -> Result<Option<SocketAddr>> {
    let removed = {
        let mut g = inner.listeners.state.lock().unwrap();
        if g.listeners.get(id).is_some_and(|e| e.is_primary) {
            bail!("启动参数创建的主监听不可在线删除，请改用动态监听器或调整 server.toml 后重启。");
        }
        g.listeners.remove(id)
    };
    let Some(mut entry) = removed else {
        return Ok(None);
    };
    if !stop_and_await(
        entry.stop_tx.take(),
        entry.done_rx.take(),
        entry.abort.take(),
    )
    .await
    {
        bail!("停止监听 {} 超时，端口释放未确认", entry.local_addr);
    }
    Ok(Some(entry.local_addr))
}

pub(crate) async fn remove_listener(inner: &Arc<ControllerInner>, id: &str) -> Result<bool> {
    let _op = inner.listeners.op_lock.lock().await;
    let Some(local_addr) = stop_listener_entry_by_id(inner, id).await? else {
        return Ok(false);
    };
    let persist_res = {
        let g = inner.listeners.state.lock().unwrap();
        inner.listeners.persist_locked(&g)
    };
    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_subject(format!("listener:{local_addr}"))
            .with_detail("server_listener_stopped"),
    );
    persist_res?;
    Ok(true)
}

async fn add_active_dial_inner(
    inner: &Arc<ControllerInner>,
    spec: ActiveDialSpec,
    persist_after: bool,
) -> Result<ActiveDialView> {
    let (proto_label, wire_mode, tls_enable) = normalize_protocol(&spec.protocol, spec.tls_enable)?;
    let target_addr = validate_dial_target_for_mode(&spec.target_addr, wire_mode)?;
    let ws_path = validate_ws_path(spec.ws_path.as_deref())?;
    let domain = spec.domain.trim().to_string();

    {
        let g = inner.listeners.state.lock().unwrap();
        anyhow::ensure!(!g.shutting_down, "controller is shutting down");
        if persist_after && spec.auto_restore {
            if let Some(err) = &g.load_error {
                bail!("现有监听器持久化文件加载异常，无法持久化主动外连：{err}");
            }
        }
        anyhow::ensure!(
            g.dials.len() < MAX_MANAGED_DIALS,
            "maximum managed active dials ({MAX_MANAGED_DIALS}) reached"
        );
    }

    let ep = inner.config.endpoint_for_override(
        wire_mode,
        tls_enable,
        ws_path.clone(),
        if domain.is_empty() {
            None
        } else {
            Some(domain.as_str())
        },
        None,
        Some(&target_addr),
        inner.security.server_identity(),
        inner.security.e2e_keyring(),
    );

    let id = random_id("dial");
    let stored = StoredActiveDial {
        id: id.clone(),
        target_addr: target_addr.clone(),
        protocol: proto_label.clone(),
        tls_enable,
        ws_path: ws_path.clone(),
        domain: domain.clone(),
        auto_restore: spec.auto_restore,
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let task_inner = inner.clone();
    let target_for_task = target_addr.clone();
    let handle = tokio::spawn(async move {
        link::run_managed_active_dial(task_inner, target_for_task, ep, stop_rx).await;
        let _ = done_tx.send(());
    });

    let view = stored.to_view();
    let persist_res = {
        let mut g = inner.listeners.state.lock().unwrap();
        if g.shutting_down {
            let _ = stop_tx.send(true);
            handle.abort();
            bail!("controller is shutting down");
        }
        g.dials.insert(
            id.clone(),
            ManagedDial {
                stored,
                stop_tx: Some(stop_tx),
                done_rx: Some(done_rx),
                abort: handle.abort_handle(),
            },
        );
        if persist_after && spec.auto_restore {
            inner.listeners.persist_locked(&g)
        } else {
            Ok(())
        }
    };
    if let Err(e) = persist_res {
        let _ = stop_dial_entry_by_id(inner, &id).await;
        return Err(e);
    }

    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_subject(format!("dial:{target_addr}"))
            .with_detail(&format!("server_active_dial_started:{proto_label}")),
    );
    Ok(view)
}

pub(crate) async fn add_active_dial(
    inner: &Arc<ControllerInner>,
    spec: ActiveDialSpec,
) -> Result<ActiveDialView> {
    let _op = inner.listeners.op_lock.lock().await;
    add_active_dial_inner(inner, spec, true).await
}

async fn stop_dial_entry_by_id(inner: &Arc<ControllerInner>, id: &str) -> Result<Option<String>> {
    let Some(mut entry) = inner.listeners.state.lock().unwrap().dials.remove(id) else {
        return Ok(None);
    };
    if !stop_and_await(
        entry.stop_tx.take(),
        entry.done_rx.take(),
        Some(entry.abort),
    )
    .await
    {
        bail!(
            "断开主动外连 {} 超时，连接回收未确认",
            entry.stored.target_addr
        );
    }
    Ok(Some(entry.stored.target_addr))
}

pub(crate) async fn remove_active_dial(inner: &Arc<ControllerInner>, id: &str) -> Result<bool> {
    let _op = inner.listeners.op_lock.lock().await;
    let Some(target) = stop_dial_entry_by_id(inner, id).await? else {
        return Ok(false);
    };
    let persist_res = {
        let g = inner.listeners.state.lock().unwrap();
        inner.listeners.persist_locked(&g)
    };
    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_subject(format!("dial:{target}"))
            .with_detail("server_active_dial_stopped"),
    );
    persist_res?;
    Ok(true)
}

/// Restores persisted listeners & active dials WITHOUT overwriting `listeners_state.json`
/// during partial recovery (P0-04). Failed items remain recorded so subsequent edits never wipe them.
pub(crate) fn spawn_restore_persisted(inner: Arc<ControllerInner>) {
    let has_pending = {
        let g = inner.listeners.state.lock().unwrap();
        !g.pending_listeners.is_empty() || !g.pending_dials.is_empty()
    };
    if !has_pending {
        return;
    }
    tokio::spawn(async move {
        let _op = inner.listeners.op_lock.lock().await;
        loop {
            let next_l = {
                let mut g = inner.listeners.state.lock().unwrap();
                if g.shutting_down || g.pending_listeners.is_empty() {
                    None
                } else {
                    Some(g.pending_listeners.remove(0))
                }
            };
            let Some(l) = next_l else { break };
            let spec = ListenerSpec {
                name: l.name.clone(),
                bind_addr: l.bind_addr.clone(),
                protocol: l.protocol.clone(),
                tls_enable: l.tls_enable,
                ws_path: l.ws_path.clone(),
                domain: l.domain.clone(),
                wire_profile: l.wire_profile.clone(),
                auto_restore: l.auto_restore,
            };
            let mut res = Err(anyhow::anyhow!("not attempted"));
            for attempt in 0..10 {
                res = add_listener_inner(&inner, spec.clone(), false).await;
                let retryable = match &res {
                    Err(e) => {
                        let s = format!("{e:#}");
                        (s.contains("Address already in use") || s.contains("AddrInUse"))
                            && attempt < 9
                            && !inner.is_shutdown()
                    }
                    Ok(_) => false,
                };
                if !retryable {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            match res {
                Ok(v) => {
                    info!(id = %v.id, addr = %v.local_addr, proto = %v.protocol, "restored dynamic server listener")
                }
                Err(e) => {
                    warn!(addr = %l.bind_addr, error = %e, "failed to restore persisted listener; keeping record");
                    inner
                        .listeners
                        .state
                        .lock()
                        .unwrap()
                        .failed_listeners
                        .push(l);
                }
            }
        }
        loop {
            let next_d = {
                let mut g = inner.listeners.state.lock().unwrap();
                if g.shutting_down || g.pending_dials.is_empty() {
                    None
                } else {
                    Some(g.pending_dials.remove(0))
                }
            };
            let Some(d) = next_d else { break };
            let spec = ActiveDialSpec {
                target_addr: d.target_addr.clone(),
                protocol: d.protocol.clone(),
                tls_enable: d.tls_enable,
                ws_path: d.ws_path.clone(),
                domain: d.domain.clone(),
                auto_restore: d.auto_restore,
            };
            if let Err(e) = add_active_dial_inner(&inner, spec, false).await {
                warn!(target = %d.target_addr, error = %e, "failed to restore persisted dial; keeping record");
                inner.listeners.state.lock().unwrap().failed_dials.push(d);
            }
        }
    });
}
