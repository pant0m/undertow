//! Multi-node SOCKS5/HTTP proxy pool with smart domain/CIDR routing, failover/RTT load-balancing,
//! concurrency & bandwidth limits, and AEAD-encrypted `0600` persistence.

mod bridge;
mod codec;
mod handler;
pub mod router;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tracing::{info, warn};
use undertow_protocol::{Message, Sha256Hasher};
use undertow_transport::{
    chacha_open_random_nonce, chacha_seal_random_nonce, fill_random, validate_private_file,
    write_private_file, IdentityKeyPair,
};
use zeroize::Zeroizing;

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::common::{normalize_local_bind, spawn_managed_listener, ServiceStopper};

use handler::{handle_pool_connection, PoolRuntime};
use router::PoolRouter;
pub use router::{PoolStrategy, RouteAction, RoutingRuleSpec};

const POOLS_STATE_VERSION: u32 = 1;
const MAX_PROXY_POOLS: usize = 64;
const MAX_POOL_MEMBERS: usize = 64;
const DEFAULT_MAX_CONNS: usize = 256;
const MAX_ALLOWED_CONNS: usize = 4096;

fn default_true() -> bool {
    true
}

fn default_max_conns() -> usize {
    DEFAULT_MAX_CONNS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyPoolSpec {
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
    #[serde(default = "default_max_conns")]
    pub max_conns: usize,
    #[serde(default)]
    pub bandwidth_limit_bps: u64,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

impl ProxyPoolSpec {
    pub fn has_direct_rule(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.action, RouteAction::Direct))
    }
}

/// Sanitized, secret-free JSON view of a running multi-node proxy pool.
#[derive(Debug, Clone, Serialize)]
pub struct ProxyPoolView {
    pub id: String,
    pub name: String,
    pub listen_addr: String,
    pub members: Vec<String>,
    pub online_members: Vec<String>,
    pub strategy: PoolStrategy,
    pub rules: Vec<RoutingRuleSpec>,
    pub has_auth: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub max_conns: usize,
    pub bandwidth_limit_bps: u64,
    pub auto_restore: bool,
    pub active_conns: u64,
    pub total_conns: u64,
    pub rejected_conns: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub direct_hits: u64,
    pub rejected_hits: u64,
    pub per_member_hits: HashMap<String, u64>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPool {
    id: String,
    #[serde(default)]
    name: String,
    listen_addr: String,
    members: Vec<String>,
    #[serde(default)]
    strategy: PoolStrategy,
    #[serde(default)]
    rules: Vec<RoutingRuleSpec>,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password_enc: String,
    #[serde(default = "default_max_conns")]
    max_conns: usize,
    #[serde(default)]
    bandwidth_limit_bps: u64,
    #[serde(default = "default_true")]
    auto_restore: bool,
    #[serde(default)]
    created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPoolsFile {
    version: u32,
    #[serde(default)]
    pools: Vec<StoredPool>,
}

struct ManagedPool {
    stored: StoredPool,
    local_addr: SocketAddr,
    runtime: Arc<PoolRuntime>,
    stop_tx: watch::Sender<bool>,
    stopper: Option<ServiceStopper>,
}

struct RegistryState {
    pools: HashMap<String, ManagedPool>,
    pending_restore: Vec<StoredPool>,
    failed_restore: Vec<StoredPool>,
    load_error: Option<String>,
}

pub(crate) struct ProxyPoolRegistry {
    state_file: Option<PathBuf>,
    seal_key: Zeroizing<[u8; 32]>,
    auto_restore_enabled: bool,
    op_lock: tokio::sync::Mutex<()>,
    state: Mutex<RegistryState>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_pool_id() -> String {
    let mut b = [0u8; 6];
    let _ = fill_random(&mut b);
    format!("pool_{}", hex::encode(b))
}

fn derive_seal_key(identity: &IdentityKeyPair) -> Zeroizing<[u8; 32]> {
    let pkcs8 = identity.to_pkcs8_hex();
    let mut h = Sha256Hasher::new();
    h.update(b"ut-v4-proxy-pools-seal-key-v1:");
    h.update(pkcs8.as_bytes());
    Zeroizing::new(h.finish())
}

fn aad_for_pool(pool_id: &str, listen_addr: &str) -> Vec<u8> {
    format!("ut-v4-pool-pw:{pool_id}:{listen_addr}").into_bytes()
}

fn seal_password(
    key: &[u8; 32],
    pool_id: &str,
    listen_addr: &str,
    password: &str,
) -> Result<String, String> {
    if password.is_empty() {
        return Ok(String::new());
    }
    let aad = aad_for_pool(pool_id, listen_addr);
    let ct = chacha_seal_random_nonce(password.as_bytes(), &aad, Some(key))
        .map_err(|e| e.to_string())?;
    Ok(hex::encode(ct))
}

fn open_password(
    key: &[u8; 32],
    pool_id: &str,
    listen_addr: &str,
    password_enc: &str,
) -> Result<String, String> {
    if password_enc.is_empty() {
        return Ok(String::new());
    }
    let ct = hex::decode(password_enc).map_err(|_| "invalid hex ciphertext".to_string())?;
    let aad = aad_for_pool(pool_id, listen_addr);
    let pt = chacha_open_random_nonce(&ct, &aad, Some(key)).map_err(|e| e.to_string())?;
    String::from_utf8(pt).map_err(|_| "invalid UTF-8 password".to_string())
}

fn validate_and_normalize_spec(
    spec: &ProxyPoolSpec,
) -> Result<(String, Vec<String>, PoolRouter, usize)> {
    let bind_raw = if spec.listen_addr.trim().is_empty() {
        "127.0.0.1:0"
    } else {
        spec.listen_addr.trim()
    };
    let bind_addr = normalize_local_bind(bind_raw)?;

    let mut seen = HashSet::new();
    let mut members = Vec::new();
    for m in &spec.members {
        let u = m.trim();
        if u.is_empty() {
            continue;
        }
        anyhow::ensure!(
            u.len() <= 64
                && !u
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
            "invalid member node_uuid {u:?}"
        );
        if seen.insert(u.to_string()) {
            members.push(u.to_string());
        }
    }
    anyhow::ensure!(
        !members.is_empty(),
        "proxy pool requires at least one member node"
    );
    anyhow::ensure!(
        members.len() <= MAX_POOL_MEMBERS,
        "proxy pool exceeds max {MAX_POOL_MEMBERS} members"
    );
    anyhow::ensure!(
        spec.username.len() <= 255 && spec.password.len() <= 255,
        "proxy pool credentials exceed 255 bytes"
    );
    anyhow::ensure!(spec.name.len() <= 128, "proxy pool name exceeds 128 bytes");
    let max_conns = if spec.max_conns == 0 {
        DEFAULT_MAX_CONNS
    } else {
        spec.max_conns
    };
    anyhow::ensure!(
        (1..=MAX_ALLOWED_CONNS).contains(&max_conns),
        "max_conns must be between 1 and {MAX_ALLOWED_CONNS}"
    );
    let router = PoolRouter::compile(&spec.rules).map_err(anyhow::Error::msg)?;
    Ok((bind_addr, members, router, max_conns))
}

impl ProxyPoolRegistry {
    pub fn open(
        identity: &IdentityKeyPair,
        state_file: Option<PathBuf>,
        auto_restore_enabled: bool,
    ) -> Self {
        let seal_key = derive_seal_key(identity);
        let mut pending_restore = Vec::new();
        let mut load_error = None;
        if let Some(path) = &state_file {
            if path.exists() {
                match validate_private_file(path)
                    .map_err(|e| e.to_string())
                    .and_then(|_| std::fs::read_to_string(path).map_err(|e| e.to_string()))
                    .and_then(|raw| {
                        serde_json::from_str::<StoredPoolsFile>(&raw).map_err(|e| e.to_string())
                    }) {
                    Ok(doc) if doc.version == POOLS_STATE_VERSION => {
                        if auto_restore_enabled {
                            pending_restore = doc
                                .pools
                                .into_iter()
                                .filter(|p| p.auto_restore)
                                .take(MAX_PROXY_POOLS)
                                .collect();
                        }
                    }
                    Ok(doc) => {
                        let msg = format!(
                            "pools_state.json 版本不受支持 ({})，已冻结原文件不覆盖",
                            doc.version
                        );
                        warn!("{msg}");
                        load_error = Some(msg);
                    }
                    Err(e) => {
                        let msg = format!("pools_state.json 读取失败（已保留原文件）：{e}");
                        warn!(path = %path.display(), "{msg}");
                        load_error = Some(msg);
                    }
                }
            }
        }
        Self {
            state_file,
            seal_key,
            auto_restore_enabled,
            op_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(RegistryState {
                pools: HashMap::new(),
                pending_restore,
                failed_restore: Vec::new(),
                load_error,
            }),
        }
    }

    pub fn load_error(&self) -> Option<String> {
        self.state.lock().unwrap().load_error.clone()
    }

    pub(crate) fn export_ha_json(&self) -> Result<String> {
        let st = self.state.lock().unwrap();
        let mut pools: Vec<StoredPool> = st
            .pools
            .values()
            .filter(|m| m.stored.auto_restore)
            .map(|m| m.stored.clone())
            .collect();
        pools.extend(st.pending_restore.iter().cloned());
        pools.sort_by_key(|p| p.created_at_ms);
        Ok(serde_json::to_string(&StoredPoolsFile {
            version: POOLS_STATE_VERSION,
            pools,
        })?)
    }

    pub(crate) fn validate_ha_json(raw: &str) -> Result<()> {
        let doc: StoredPoolsFile = serde_json::from_str(raw)?;
        if doc.version != POOLS_STATE_VERSION {
            bail!("unsupported proxy pools HA payload version {}", doc.version);
        }
        for p in doc.pools.iter().take(MAX_PROXY_POOLS) {
            let _ = PoolRouter::compile(&p.rules).map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }

    /// Stages HA-synced proxy pools on Standby without immediately binding conflicting ports.
    pub(crate) fn stage_ha_json(&self, raw: &str) -> Result<usize> {
        let doc: StoredPoolsFile = serde_json::from_str(raw)?;
        if doc.version != POOLS_STATE_VERSION {
            bail!("unsupported proxy pools HA payload version {}", doc.version);
        }
        let mut st = self.state.lock().unwrap();
        let incoming: Vec<StoredPool> = doc
            .pools
            .into_iter()
            .filter(|p| p.auto_restore)
            .take(MAX_PROXY_POOLS)
            .collect();
        let count = incoming.len();
        st.pending_restore = incoming;
        st.failed_restore.clear();
        st.load_error = None;
        self.persist_locked(&st)?;
        Ok(count)
    }

    fn persist_locked(&self, st: &RegistryState) -> Result<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        if st.load_error.is_some() {
            // Never overwrite a corrupt persisted state file until resolved.
            return Ok(());
        }
        let mut pools: Vec<StoredPool> = st
            .pools
            .values()
            .filter(|m| m.stored.auto_restore)
            .map(|m| m.stored.clone())
            .collect();
        pools.extend(st.pending_restore.iter().cloned());
        pools.extend(st.failed_restore.iter().cloned());
        pools.sort_by_key(|p| p.created_at_ms);
        let doc = StoredPoolsFile {
            version: POOLS_STATE_VERSION,
            pools,
        };
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        write_private_file(path, &bytes).map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }

    pub fn list_views(&self, inner: &ControllerInner) -> Vec<ProxyPoolView> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<ProxyPoolView> = st.pools.values().map(|m| build_view(m, inner)).collect();
        out.sort_by_key(|v| (v.created_at_ms, v.listen_addr.clone()));
        out
    }

    /// Picks the best currently-online member node for `pool_id` using the pool's active strategy.
    /// Used by L3 TUN CIDR routing when a subnet targets a multi-node proxy pool.
    #[cfg(feature = "tun")]
    pub fn select_online_node(&self, pool_id: &str, inner: &ControllerInner) -> Option<String> {
        let rt = {
            let st = self.state.lock().unwrap();
            st.pools.get(pool_id).map(|m| m.runtime.clone())
        }?;
        rt.select_online_node(inner)
    }
}

fn build_view(m: &ManagedPool, inner: &ControllerInner) -> ProxyPoolView {
    let snap = m.runtime.metrics.snapshot();
    let online_members: Vec<String> = m
        .stored
        .members
        .iter()
        .filter(|u| inner.route_and_sender(u).is_some())
        .cloned()
        .collect();
    ProxyPoolView {
        id: m.stored.id.clone(),
        name: m.stored.name.clone(),
        listen_addr: m.local_addr.to_string(),
        members: m.stored.members.clone(),
        online_members,
        strategy: m.stored.strategy,
        rules: m.stored.rules.clone(),
        has_auth: !m.stored.username.is_empty() || !m.stored.password_enc.is_empty(),
        username: if m.stored.username.is_empty() {
            None
        } else {
            Some(m.stored.username.clone())
        },
        max_conns: m.stored.max_conns,
        bandwidth_limit_bps: m.stored.bandwidth_limit_bps,
        auto_restore: m.stored.auto_restore,
        active_conns: snap.active_conns as u64,
        total_conns: snap.total_conns,
        rejected_conns: m.runtime.rejected_conns.load(Ordering::Relaxed),
        tx_bytes: snap.tx_bytes,
        rx_bytes: snap.rx_bytes,
        direct_hits: m.runtime.direct_hits.load(Ordering::Relaxed),
        rejected_hits: m.runtime.rejected_hits.load(Ordering::Relaxed),
        per_member_hits: m.runtime.member_hits_snapshot(),
        created_at_ms: m.stored.created_at_ms,
    }
}

pub(crate) async fn create_pool(
    inner: &Arc<ControllerInner>,
    spec: ProxyPoolSpec,
) -> Result<ProxyPoolView> {
    let _op = inner.proxy_pools.op_lock.lock().await;
    let pool_id = random_pool_id();
    let created_at_ms = now_ms();
    let (bind_addr, members, router, max_conns) = validate_and_normalize_spec(&spec)?;

    {
        let st = inner.proxy_pools.state.lock().unwrap();
        if st.pools.len() >= MAX_PROXY_POOLS {
            bail!("proxy pool limit ({MAX_PROXY_POOLS}) reached");
        }
        if spec.auto_restore && st.load_error.is_some() {
            bail!(
                "pools_state.json 存在加载错误，暂不能持久化 auto_restore=true 代理池；请先修复磁盘文件或将 auto_restore 设为 false"
            );
        }
    }

    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind proxy pool listener on {bind_addr}"))?;
    let local_addr = listener.local_addr()?;
    let listen_str = local_addr.to_string();

    let password_enc = seal_password(
        &inner.proxy_pools.seal_key,
        &pool_id,
        &listen_str,
        &spec.password,
    )
    .map_err(anyhow::Error::msg)?;

    let name = if spec.name.trim().is_empty() {
        format!("pool-{}", local_addr.port())
    } else {
        spec.name.trim().to_string()
    };

    let stored = StoredPool {
        id: pool_id.clone(),
        name,
        listen_addr: listen_str,
        members: members.clone(),
        strategy: spec.strategy,
        rules: spec.rules.clone(),
        username: spec.username.clone(),
        password_enc,
        max_conns,
        bandwidth_limit_bps: spec.bandwidth_limit_bps,
        auto_restore: spec.auto_restore,
        created_at_ms,
    };

    let managed = spawn_pool_listener(inner, listener, stored, router, spec.password);

    let persist_res: Result<ProxyPoolView, (anyhow::Error, Option<ManagedPool>)> = {
        let mut st = inner.proxy_pools.state.lock().unwrap();
        let view = build_view(&managed, inner);
        st.pools.insert(pool_id.clone(), managed);
        match inner.proxy_pools.persist_locked(&st) {
            Ok(()) => Ok(view),
            Err(e) => {
                let rolled = st.pools.remove(&pool_id);
                Err((e, rolled))
            }
        }
    };
    let view = match persist_res {
        Ok(v) => v,
        Err((e, rolled)) => {
            if let Some(mut m) = rolled {
                let _ = m.stop_tx.send(true);
                if let Some(stopper) = m.stopper.take() {
                    stopper.stop().await;
                }
            }
            return Err(e).context("failed to persist proxy pool state");
        }
    };

    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_subject(&pool_id)
            .with_detail(&format!(
                "proxy_pool listen={} strategy={} members={}",
                view.listen_addr,
                view.strategy.as_str(),
                view.members.len()
            )),
    );
    Ok(view)
}

fn spawn_pool_listener(
    inner: &Arc<ControllerInner>,
    listener: TcpListener,
    stored: StoredPool,
    router: PoolRouter,
    password: String,
) -> ManagedPool {
    let (stop_tx, stop_rx) = watch::channel(false);
    let sem = Arc::new(Semaphore::new(stored.max_conns));
    let runtime = Arc::new(PoolRuntime::new(
        stored.id.clone(),
        stored.strategy,
        stored.members.clone(),
        router,
        stored.username.clone(),
        password,
        stored.bandwidth_limit_bps,
        stop_rx,
    ));

    let inner_cb = inner.clone();
    let rt_cb = runtime.clone();
    let (local_addr, stopper) = spawn_managed_listener(
        listener,
        Arc::new(move |conn| {
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                rt_cb.rejected_conns.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let inner = inner_cb.clone();
            let rt = rt_cb.clone();
            tokio::spawn(async move {
                handle_pool_connection(inner, rt, conn, permit).await;
            });
        }),
    );

    ManagedPool {
        stored,
        local_addr,
        runtime,
        stop_tx,
        stopper: Some(stopper),
    }
}

pub(crate) async fn stop_pool(inner: &Arc<ControllerInner>, pool_id: &str) -> Result<bool> {
    let _op = inner.proxy_pools.op_lock.lock().await;
    let (removed, removed_failed) = {
        let mut st = inner.proxy_pools.state.lock().unwrap();
        let entry = st.pools.remove(pool_id);
        let prev_failed = st.failed_restore.clone();
        let had_failed = st.failed_restore.iter().any(|p| p.id == pool_id);
        st.failed_restore.retain(|p| p.id != pool_id);
        if entry.is_some() || had_failed {
            if let Err(e) = inner.proxy_pools.persist_locked(&st) {
                if let Some(m) = entry {
                    st.pools.insert(pool_id.to_string(), m);
                }
                st.failed_restore = prev_failed;
                return Err(e).context("failed to persist proxy pool removal");
            }
        }
        (entry, had_failed)
    };

    let Some(mut managed) = removed else {
        if removed_failed {
            inner.bump_epoch();
            return Ok(true);
        }
        return Ok(false);
    };
    teardown_managed_pool(inner, &mut managed).await;
    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
            .with_subject(pool_id)
            .with_detail("proxy_pool_stopped"),
    );
    Ok(true)
}

async fn teardown_managed_pool(inner: &ControllerInner, managed: &mut ManagedPool) {
    let _ = managed.stop_tx.send(true);
    if let Some(stopper) = managed.stopper.take() {
        stopper.stop().await;
    }
    let seqs = managed.runtime.drain_seqs();
    for (seq, node_uuid) in seqs {
        if inner.fin_tracker.claim_fin(seq) {
            let _ = inner
                .send_to_node(&node_uuid, &Message::SocksTcpFin { seq })
                .await;
        }
        inner.socks_tcp_mux.remove(seq);
        inner.socks.unbind_seq_and_abort_udp(seq);
    }
}

pub(crate) async fn stop_all_pools(inner: &ControllerInner) {
    let _op = inner.proxy_pools.op_lock.lock().await;
    let drained: Vec<ManagedPool> = {
        let mut st = inner.proxy_pools.state.lock().unwrap();
        st.pools.drain().map(|(_, m)| m).collect()
    };
    for mut managed in drained {
        teardown_managed_pool(inner, &mut managed).await;
    }
}

/// Restores persisted `auto_restore` proxy pools asynchronously after controller startup.
pub(crate) fn spawn_restore_persisted(inner: Arc<ControllerInner>) {
    if !inner.proxy_pools.auto_restore_enabled {
        return;
    }
    tokio::spawn(async move {
        let _op = inner.proxy_pools.op_lock.lock().await;
        let pending: Vec<StoredPool> = {
            let mut st = inner.proxy_pools.state.lock().unwrap();
            std::mem::take(&mut st.pending_restore)
        };
        if pending.is_empty() {
            return;
        }
        for stored in pending {
            if inner.is_shutdown() {
                break;
            }
            let password = match open_password(
                &inner.proxy_pools.seal_key,
                &stored.id,
                &stored.listen_addr,
                &stored.password_enc,
            ) {
                Ok(p) => p,
                Err(e) => {
                    warn!(pool = %stored.id, error = %e, "failed to decrypt persisted proxy pool password");
                    inner
                        .proxy_pools
                        .state
                        .lock()
                        .unwrap()
                        .failed_restore
                        .push(stored);
                    continue;
                }
            };
            let router = match PoolRouter::compile(&stored.rules) {
                Ok(r) => r,
                Err(e) => {
                    warn!(pool = %stored.id, error = %e, "failed to compile persisted proxy pool rules");
                    inner
                        .proxy_pools
                        .state
                        .lock()
                        .unwrap()
                        .failed_restore
                        .push(stored);
                    continue;
                }
            };
            let listener = match bind_pool_with_retry(&inner, &stored.listen_addr).await {
                Ok(l) => l,
                Err(e) => {
                    warn!(pool = %stored.id, addr = %stored.listen_addr, error = %e, "failed to rebind persisted proxy pool");
                    inner
                        .proxy_pools
                        .state
                        .lock()
                        .unwrap()
                        .failed_restore
                        .push(stored);
                    continue;
                }
            };
            let id = stored.id.clone();
            let addr = stored.listen_addr.clone();
            let managed = spawn_pool_listener(&inner, listener, stored, router, password);
            inner
                .proxy_pools
                .state
                .lock()
                .unwrap()
                .pools
                .insert(id.clone(), managed);
            info!(pool = %id, listen = %addr, "restored persisted multi-node proxy pool");
        }
        inner.bump_epoch();
    });
}

async fn bind_pool_with_retry(inner: &ControllerInner, addr: &str) -> std::io::Result<TcpListener> {
    let mut last_err = None;
    for attempt in 0..10 {
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && attempt < 9
                    && !inner.is_shutdown() =>
            {
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err
        .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrInUse, "address in use")))
}
