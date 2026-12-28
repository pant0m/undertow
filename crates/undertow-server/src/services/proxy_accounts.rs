//! Multi-tenant proxy account pool with PBKDF2-HMAC-SHA256 hashing, per-account concurrency,
//! bandwidth throttling, TX+RX byte quotas, expiry, node/pool & CIDR scopes, and AEAD `0600` persistence.

mod auth;
mod lease;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::time::sleep;
use undertow_transport::{
    chacha_open_random_nonce, chacha_seal_random_nonce, fill_random, hkdf_sha256,
    pbkdf2_hmac_sha256, validate_private_file, write_private_file, IdentityKeyPair,
};
use zeroize::Zeroizing;

use crate::services::telemetry::TelemetryRegistry;

pub(crate) use auth::{extract_basic_creds, ProxyAuthOutcome};
pub(crate) use lease::ProxyAccountLease;
use lease::{AccountRuntime, CompiledCidr};

const ACCOUNTS_STATE_VERSION: u32 = 1;
const MAX_PROXY_ACCOUNTS: usize = 256;
const PBKDF2_ITERATIONS: u32 = 100_000;
const AUTH_CACHE_MAX: usize = 256;
const DEFAULT_MAX_CONNS: usize = 64;
const MAX_ALLOWED_CONNS: usize = 4096;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn default_true() -> bool {
    true
}

fn default_max_conns() -> usize {
    DEFAULT_MAX_CONNS
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateProxyAccountSpec {
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub generate_password: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default = "default_max_conns")]
    pub max_conns: usize,
    #[serde(default)]
    pub bandwidth_limit_bps: u64,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PatchProxyAccountSpec {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<Option<u64>>,
    #[serde(default)]
    pub max_conns: Option<usize>,
    #[serde(default)]
    pub bandwidth_limit_bps: Option<u64>,
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    #[serde(default)]
    pub allowed_nodes: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Sanitized, secret-free JSON view of a proxy tenant account.
#[derive(Debug, Clone, Serialize)]
pub struct ProxyAccountView {
    pub id: String,
    pub username: String,
    pub enabled: bool,
    pub expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub max_conns: usize,
    pub bandwidth_limit_bps: u64,
    pub quota_bytes: u64,
    pub used_tx_bytes: u64,
    pub used_rx_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_bytes: Option<u64>,
    pub quota_exhausted: bool,
    pub allowed_nodes: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub note: String,
    pub active_conns: u64,
    pub total_conns: u64,
    pub denied_conns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<u64>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredProxyAccount {
    pub id: String,
    pub username: String,
    pub salt_hex: String,
    pub hash_hex: String,
    pub iterations: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default = "default_max_conns")]
    pub max_conns: usize,
    #[serde(default)]
    pub bandwidth_limit_bps: u64,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub used_tx_bytes: u64,
    #[serde(default)]
    pub used_rx_bytes: u64,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedProxyAccounts {
    pub version: u32,
    #[serde(default)]
    pub require_auth: bool,
    pub items: Vec<StoredProxyAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedAccountsFile {
    version: u32,
    ciphertext_hex: String,
}

struct AccountEntry {
    stored: StoredProxyAccount,
    runtime: Arc<AccountRuntime>,
}

struct AccountsState {
    require_auth: bool,
    by_id: HashMap<String, AccountEntry>,
    by_username: HashMap<String, String>,
    auth_cache: HashSet<[u8; 32]>,
    load_error: Option<String>,
}

/// Cohesive owner of multi-tenant proxy accounts, PBKDF2 verification cache, quotas & persistence.
pub struct ProxyAccountRegistry {
    state_path: Option<PathBuf>,
    aead_key: Zeroizing<[u8; 32]>,
    cache_key: Zeroizing<[u8; 32]>,
    pbkdf2_sem: Arc<Semaphore>,
    telemetry: Arc<TelemetryRegistry>,
    usage_dirty: AtomicBool,
    state: Mutex<AccountsState>,
}

impl ProxyAccountRegistry {
    pub fn open(
        server_identity: &IdentityKeyPair,
        state_path: Option<PathBuf>,
        telemetry: Arc<TelemetryRegistry>,
    ) -> Self {
        let aead_key = derive_accounts_aead_key(server_identity);
        let mut cache_raw = [0u8; 32];
        let _ = fill_random(&mut cache_raw);
        let (require_auth, loaded_items, load_error) = match &state_path {
            Some(path) if path.exists() => match load_encrypted(path, &aead_key) {
                Ok(p) => (p.require_auth, p.items, None),
                Err(e) => (
                    true, // fail-closed if account store is tampered/corrupted!
                    Vec::new(),
                    Some(format!(
                        "proxy accounts state load failed (fail-closed): {e}"
                    )),
                ),
            },
            _ => (false, Vec::new(), None),
        };
        let mut by_id = HashMap::new();
        let mut by_username = HashMap::new();
        for s in loaded_items {
            if let Ok(rt) = AccountRuntime::from_stored(&s) {
                by_username.insert(s.username.clone(), s.id.clone());
                by_id.insert(
                    s.id.clone(),
                    AccountEntry {
                        stored: s,
                        runtime: rt,
                    },
                );
            }
        }
        Self {
            state_path,
            aead_key,
            cache_key: Zeroizing::new(cache_raw),
            pbkdf2_sem: Arc::new(Semaphore::new(8)),
            telemetry,
            usage_dirty: AtomicBool::new(false),
            state: Mutex::new(AccountsState {
                require_auth,
                by_id,
                by_username,
                auth_cache: HashSet::new(),
                load_error,
            }),
        }
    }

    pub fn require_auth(&self) -> bool {
        self.state.lock().unwrap().require_auth
    }

    pub fn has_active_accounts(&self) -> bool {
        let g = self.state.lock().unwrap();
        g.require_auth || g.by_id.values().any(|e| e.stored.enabled)
    }

    pub fn load_error(&self) -> Option<String> {
        self.state.lock().unwrap().load_error.clone()
    }

    pub fn set_require_auth(&self, require_auth: bool) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("proxy accounts state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        let mut candidate = snapshot_persisted(&g);
        candidate.require_auth = require_auth;
        self.persist_snapshot(&candidate)?;
        g.require_auth = require_auth;
        Ok(())
    }

    pub fn list_views(&self) -> Vec<ProxyAccountView> {
        let g = self.state.lock().unwrap();
        let now = now_unix_ms();
        let mut out: Vec<ProxyAccountView> = g
            .by_id
            .values()
            .map(|e| to_view(&e.stored, &e.runtime, now))
            .collect();
        out.sort_by(|a, b| a.username.cmp(&b.username));
        out
    }

    pub(crate) fn export_persisted(&self) -> PersistedProxyAccounts {
        let g = self.state.lock().unwrap();
        snapshot_persisted(&g)
    }

    pub(crate) fn validate_import_persisted(
        &self,
        persisted: &PersistedProxyAccounts,
    ) -> Result<()> {
        if persisted.version != ACCOUNTS_STATE_VERSION {
            bail!(
                "unsupported proxy accounts HA payload version {}",
                persisted.version
            );
        }
        let mut usernames = HashSet::new();
        for s in persisted.items.iter().take(MAX_PROXY_ACCOUNTS) {
            let u = validate_username(&s.username)?;
            if !usernames.insert(u) {
                bail!(
                    "duplicate proxy account username {:?} in HA bundle",
                    s.username
                );
            }
            let _ = AccountRuntime::from_stored(s)?;
        }
        Ok(())
    }

    pub(crate) fn import_persisted(&self, persisted: PersistedProxyAccounts) -> Result<()> {
        self.validate_import_persisted(&persisted)?;
        let mut g = self.state.lock().unwrap();
        let mut by_id = HashMap::new();
        let mut by_username = HashMap::new();
        let mut items_out = Vec::new();
        for mut s in persisted.items.into_iter().take(MAX_PROXY_ACCOUNTS) {
            if let Some(existing) = g.by_id.get(&s.id) {
                s.used_tx_bytes = s
                    .used_tx_bytes
                    .max(existing.runtime.used_tx.load(Ordering::Relaxed));
                s.used_rx_bytes = s
                    .used_rx_bytes
                    .max(existing.runtime.used_rx.load(Ordering::Relaxed));
            }
            let rt = AccountRuntime::from_stored(&s)?;
            items_out.push(s.clone());
            by_username.insert(s.username.clone(), s.id.clone());
            by_id.insert(
                s.id.clone(),
                AccountEntry {
                    stored: s,
                    runtime: rt,
                },
            );
        }
        let candidate = PersistedProxyAccounts {
            version: ACCOUNTS_STATE_VERSION,
            require_auth: persisted.require_auth,
            items: items_out,
        };
        self.persist_snapshot(&candidate)?;
        for old in g.by_id.values() {
            old.runtime.revoked.store(true, Ordering::Release);
        }
        g.require_auth = persisted.require_auth;
        g.by_id = by_id;
        g.by_username = by_username;
        g.auth_cache.clear();
        g.load_error = None;
        Ok(())
    }

    pub fn create(
        &self,
        spec: CreateProxyAccountSpec,
    ) -> Result<(ProxyAccountView, Option<String>)> {
        let username = validate_username(&spec.username)?;
        let (password, generated_once) = if spec.generate_password {
            let mut raw = [0u8; 15];
            fill_random(&mut raw).map_err(|e| anyhow::anyhow!("csprng failed: {e}"))?;
            let pw = hex::encode(raw);
            (Zeroizing::new(pw.clone()), Some(pw))
        } else {
            let pw = spec.password.trim().to_string();
            if pw.len() < 6 || pw.len() > 128 {
                bail!("proxy account password must be 6..=128 characters");
            }
            (Zeroizing::new(pw), None)
        };
        let norm_cidrs = normalize_cidrs(&spec.allowed_cidrs)?;
        let norm_nodes = normalize_nodes(&spec.allowed_nodes);
        let mut salt = [0u8; 16];
        fill_random(&mut salt).map_err(|e| anyhow::anyhow!("csprng failed: {e}"))?;
        let hash = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
        let mut id_raw = [0u8; 6];
        fill_random(&mut id_raw).map_err(|e| anyhow::anyhow!("csprng failed: {e}"))?;
        let id = format!("acct_{}", hex::encode(id_raw));

        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("proxy accounts state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        if g.by_id.len() >= MAX_PROXY_ACCOUNTS {
            bail!("maximum proxy accounts ({MAX_PROXY_ACCOUNTS}) reached");
        }
        if g.by_username.contains_key(&username) {
            bail!("proxy account username {username:?} already exists");
        }
        let stored = StoredProxyAccount {
            id: id.clone(),
            username: username.clone(),
            salt_hex: hex::encode(salt),
            hash_hex: hex::encode(hash),
            iterations: PBKDF2_ITERATIONS,
            enabled: spec.enabled,
            expires_at_ms: spec.expires_at_ms,
            max_conns: spec.max_conns.clamp(1, MAX_ALLOWED_CONNS),
            bandwidth_limit_bps: spec.bandwidth_limit_bps,
            quota_bytes: spec.quota_bytes,
            used_tx_bytes: 0,
            used_rx_bytes: 0,
            allowed_nodes: norm_nodes,
            allowed_cidrs: norm_cidrs,
            note: spec.note.trim().chars().take(120).collect(),
            created_at_ms: now_unix_ms(),
        };
        let runtime = AccountRuntime::from_stored(&stored)?;
        let view = to_view(&stored, &runtime, now_unix_ms());
        let mut candidate = snapshot_persisted(&g);
        candidate.items.push(stored.clone());
        self.persist_snapshot(&candidate)?;
        g.by_username.insert(username, id.clone());
        g.by_id.insert(id, AccountEntry { stored, runtime });
        Ok((view, generated_once))
    }

    pub fn update(
        &self,
        id: &str,
        patch: PatchProxyAccountSpec,
    ) -> Result<Option<ProxyAccountView>> {
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("proxy accounts state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        let Some(existing) = g.by_id.get(id) else {
            return Ok(None);
        };
        let mut next = existing.stored.clone();
        next.used_tx_bytes = existing.runtime.used_tx.load(Ordering::Relaxed);
        next.used_rx_bytes = existing.runtime.used_rx.load(Ordering::Relaxed);
        if let Some(en) = patch.enabled {
            next.enabled = en;
        }
        if let Some(pw) = patch.password {
            let trimmed = pw.trim();
            if trimmed.len() < 6 || trimmed.len() > 128 {
                bail!("proxy account password must be 6..=128 characters");
            }
            let mut salt = [0u8; 16];
            fill_random(&mut salt).map_err(|e| anyhow::anyhow!("csprng failed: {e}"))?;
            let hash = pbkdf2_hmac_sha256(trimmed.as_bytes(), &salt, PBKDF2_ITERATIONS);
            next.salt_hex = hex::encode(salt);
            next.hash_hex = hex::encode(hash);
            next.iterations = PBKDF2_ITERATIONS;
        }
        if let Some(exp) = patch.expires_at_ms {
            next.expires_at_ms = exp;
        }
        if let Some(mc) = patch.max_conns {
            next.max_conns = mc.clamp(1, MAX_ALLOWED_CONNS);
        }
        if let Some(bps) = patch.bandwidth_limit_bps {
            next.bandwidth_limit_bps = bps;
        }
        if let Some(qb) = patch.quota_bytes {
            next.quota_bytes = qb;
        }
        if let Some(nodes) = patch.allowed_nodes {
            next.allowed_nodes = normalize_nodes(&nodes);
        }
        if let Some(cidrs) = patch.allowed_cidrs {
            next.allowed_cidrs = normalize_cidrs(&cidrs)?;
        }
        if let Some(note) = patch.note {
            next.note = note.trim().chars().take(120).collect();
        }
        let runtime = AccountRuntime::from_stored(&next)?;
        let view = to_view(&next, &runtime, now_unix_ms());
        let mut candidate = snapshot_persisted(&g);
        if let Some(slot) = candidate.items.iter_mut().find(|s| s.id == id) {
            *slot = next.clone();
        }
        self.persist_snapshot(&candidate)?;
        if let Some(entry) = g.by_id.get_mut(id) {
            // Revoke old runtime so active streams immediately reflect disable/quota/scope changes (P1-2).
            entry.runtime.revoked.store(true, Ordering::Release);
            entry.stored = next;
            entry.runtime = runtime;
        }
        g.auth_cache.clear();
        Ok(Some(view))
    }

    pub fn reset_usage(&self, id: &str) -> Result<Option<ProxyAccountView>> {
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("proxy accounts state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        if !g.by_id.contains_key(id) {
            return Ok(None);
        }
        let mut candidate = snapshot_persisted(&g);
        if let Some(slot) = candidate.items.iter_mut().find(|s| s.id == id) {
            slot.used_tx_bytes = 0;
            slot.used_rx_bytes = 0;
        }
        self.persist_snapshot(&candidate)?;
        let entry = g.by_id.get_mut(id).unwrap();
        entry.runtime.used_tx.store(0, Ordering::Relaxed);
        entry.runtime.used_rx.store(0, Ordering::Relaxed);
        entry.runtime.quota_alerted.store(false, Ordering::Relaxed);
        entry.stored.used_tx_bytes = 0;
        entry.stored.used_rx_bytes = 0;
        let view = to_view(&entry.stored, &entry.runtime, now_unix_ms());
        Ok(Some(view))
    }

    pub fn delete(&self, id: &str) -> Result<bool> {
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("proxy accounts state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        if !g.by_id.contains_key(id) {
            return Ok(false);
        }
        let mut candidate = snapshot_persisted(&g);
        candidate.items.retain(|s| s.id != id);
        self.persist_snapshot(&candidate)?;
        if let Some(removed) = g.by_id.remove(id) {
            removed.runtime.revoked.store(true, Ordering::Release);
            g.by_username.remove(&removed.stored.username);
        }
        g.auth_cache.clear();
        Ok(true)
    }

    pub fn flush_usage_if_dirty(&self) {
        if !self.usage_dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let g = self.state.lock().unwrap();
        if g.load_error.is_some() {
            return;
        }
        let snap = snapshot_persisted(&g);
        if self.persist_snapshot(&snap).is_err() {
            self.usage_dirty.store(true, Ordering::Relaxed);
        }
    }

    fn persist_snapshot(&self, persisted: &PersistedProxyAccounts) -> Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let plain = serde_json::to_vec(persisted)?;
        let ct =
            chacha_seal_random_nonce(&plain, b"undertow-proxy-accounts-v1", Some(&*self.aead_key))
                .map_err(|e| anyhow::anyhow!("encrypt proxy accounts failed: {e}"))?;
        let env = EncryptedAccountsFile {
            version: ACCOUNTS_STATE_VERSION,
            ciphertext_hex: hex::encode(ct),
        };
        write_private_file(path, &serde_json::to_vec_pretty(&env)?)
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }
}

pub(crate) fn spawn_usage_flusher(
    registry: Arc<ProxyAccountRegistry>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    registry.flush_usage_if_dirty();
                    break;
                }
                _ = sleep(Duration::from_secs(15)) => {
                    registry.flush_usage_if_dirty();
                }
            }
        }
    });
}

fn snapshot_persisted(g: &AccountsState) -> PersistedProxyAccounts {
    let mut items: Vec<StoredProxyAccount> = g
        .by_id
        .values()
        .map(|e| {
            let mut s = e.stored.clone();
            s.used_tx_bytes = e.runtime.used_tx.load(Ordering::Relaxed);
            s.used_rx_bytes = e.runtime.used_rx.load(Ordering::Relaxed);
            s
        })
        .collect();
    items.sort_by(|a, b| a.username.cmp(&b.username));
    PersistedProxyAccounts {
        version: ACCOUNTS_STATE_VERSION,
        require_auth: g.require_auth,
        items,
    }
}

fn to_view(s: &StoredProxyAccount, rt: &AccountRuntime, now_ms: u64) -> ProxyAccountView {
    let tx = rt.used_tx.load(Ordering::Relaxed);
    let rx = rt.used_rx.load(Ordering::Relaxed);
    let total = tx.saturating_add(rx);
    let remaining_bytes = (s.quota_bytes > 0).then(|| s.quota_bytes.saturating_sub(total));
    let expired = s.expires_at_ms.is_some_and(|exp| exp > 0 && now_ms >= exp);
    let last_used = rt.last_used_ms.load(Ordering::Relaxed);
    ProxyAccountView {
        id: s.id.clone(),
        username: s.username.clone(),
        enabled: s.enabled,
        expired,
        expires_at_ms: s.expires_at_ms,
        max_conns: s.max_conns,
        bandwidth_limit_bps: s.bandwidth_limit_bps,
        quota_bytes: s.quota_bytes,
        used_tx_bytes: tx,
        used_rx_bytes: rx,
        remaining_bytes,
        quota_exhausted: s.quota_bytes > 0 && total >= s.quota_bytes,
        allowed_nodes: s.allowed_nodes.clone(),
        allowed_cidrs: s.allowed_cidrs.clone(),
        note: s.note.clone(),
        active_conns: rt.active_conns.load(Ordering::Relaxed),
        total_conns: rt.total_conns.load(Ordering::Relaxed),
        denied_conns: rt.denied_conns.load(Ordering::Relaxed),
        last_used_ms: (last_used > 0).then_some(last_used),
        created_at_ms: s.created_at_ms,
    }
}

fn validate_username(raw: &str) -> Result<String> {
    let u = raw.trim();
    if u.is_empty() || u.len() > 64 {
        bail!("proxy account username must be 1..=64 characters");
    }
    if !u
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
    {
        bail!("proxy account username may only contain ASCII letters, digits, '-', '_', '.', '@'");
    }
    Ok(u.to_string())
}

fn normalize_nodes(nodes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for n in nodes {
        let t = n.trim();
        if !t.is_empty() && t.len() <= 64 && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

fn normalize_cidrs(cidrs: &[String]) -> Result<Vec<String>> {
    if cidrs.len() > 64 {
        bail!("maximum 64 allowed_cidrs per proxy account");
    }
    let mut out = Vec::with_capacity(cidrs.len());
    for c in cidrs {
        let t = c.trim();
        if t.is_empty() {
            continue;
        }
        let (_, norm) = CompiledCidr::parse(t)?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn derive_accounts_aead_key(id: &IdentityKeyPair) -> Zeroizing<[u8; 32]> {
    let pkcs8 = id.to_pkcs8_hex();
    hkdf_sha256(
        b"undertow-proxy-accounts-v1-salt",
        pkcs8.as_bytes(),
        b"undertow-proxy-accounts-aead-key",
    )
    .expect("hkdf-sha256")
}

fn load_encrypted(path: &PathBuf, key: &[u8; 32]) -> Result<PersistedProxyAccounts> {
    validate_private_file(path).map_err(anyhow::Error::new)?;
    let raw = std::fs::read_to_string(path)?;
    let env: EncryptedAccountsFile = serde_json::from_str(&raw)?;
    if env.version != ACCOUNTS_STATE_VERSION {
        bail!("unsupported proxy accounts file version {}", env.version);
    }
    let ct = hex::decode(env.ciphertext_hex.trim())?;
    let plain = chacha_open_random_nonce(&ct, b"undertow-proxy-accounts-v1", Some(key))
        .map_err(|e| anyhow::anyhow!("decrypt proxy accounts failed: {e}"))?;
    let parsed: PersistedProxyAccounts = serde_json::from_slice(&plain)?;
    if parsed.version != ACCOUNTS_STATE_VERSION {
        bail!(
            "unsupported proxy accounts payload version {}",
            parsed.version
        );
    }
    Ok(parsed)
}
