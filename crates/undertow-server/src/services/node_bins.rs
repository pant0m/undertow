//! Server-hosted `undertow-node` binary catalog and short-lived tokenized bootstrap download store.
//!
//! Enables true 1-command onboarding ("download undertow-node, verify SHA-256, write 0600 config,
//! and run") directly from `undertow-server`'s existing `ws`/`wss` listener (and CDN), requiring
//! zero extra open ports and leaving zero HTTP fingerprint for unauthorized scanners.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use undertow_protocol::Sha256Hasher;
use undertow_transport::fill_random;
use undertow_transport::http_hook::{HttpGetHook, HttpHookBody, HttpHookResponse};

const MAX_ACTIVE_GRANTS: usize = 64;
const MAX_BIN_BYTES: u64 = 64 * 1024 * 1024;
const SCRIPT_MAX_READS: u32 = 2;
const BIN_MAX_READS: u32 = 8;

pub const PLATFORM_KEYS: &[&str] = &[
    "linux-amd64",
    "linux-arm64",
    "darwin-arm64",
    "darwin-amd64",
    "windows-amd64",
];

#[derive(Debug, Clone)]
pub struct NodeBinEntry {
    pub platform: &'static str,
    pub path: PathBuf,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub is_archive: bool,
}

#[derive(Clone)]
struct CachedHash {
    mtime: SystemTime,
    len: u64,
    sha256_hex: String,
}

struct DownloadGrant {
    expires_at: Instant,
    scripts: HashMap<String, (Vec<u8>, u32)>,
    bins: HashMap<String, (PathBuf, u32)>,
}

/// Manages server-hosted `undertow-node` binaries and ephemeral 256-bit tokenized download grants.
pub struct BootstrapDownloadStore {
    search_dirs: Vec<PathBuf>,
    hash_cache: Mutex<HashMap<PathBuf, CachedHash>>,
    grants: Mutex<HashMap<String, DownloadGrant>>,
}

impl BootstrapDownloadStore {
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        let mut dirs = Vec::new();
        if let Ok(env_dir) = std::env::var("UNDERTOW_NODE_BIN_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                dirs.push(PathBuf::from(trimmed));
            }
        }
        if let Some(sd) = state_dir {
            dirs.push(sd.join("node-bins"));
        }
        #[cfg(unix)]
        {
            dirs.push(PathBuf::from("/etc/undertow/node-bins"));
            dirs.push(PathBuf::from("/usr/local/share/undertow/node-bins"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                dirs.push(parent.join("node-bins"));
            }
        }
        Self {
            search_dirs: dirs,
            hash_cache: Mutex::new(HashMap::new()),
            grants: Mutex::new(HashMap::new()),
        }
    }

    /// Scans search directories and host sibling binary, returning available platforms + SHA-256.
    pub fn scan_catalog(&self) -> HashMap<&'static str, NodeBinEntry> {
        let mut out: HashMap<&'static str, NodeBinEntry> = HashMap::new();
        for &plat in PLATFORM_KEYS {
            if let Some(entry) = self.find_platform_in_dirs(plat) {
                out.insert(plat, entry);
            }
        }
        if let Some(host_plat) = current_host_platform() {
            out.entry(host_plat).or_insert_with(|| {
                self.find_host_fallback_binary(host_plat)
                    .unwrap_or_else(|| NodeBinEntry {
                        platform: host_plat,
                        path: PathBuf::new(),
                        sha256_hex: String::new(),
                        size_bytes: 0,
                        is_archive: false,
                    })
            });
            if out.get(host_plat).is_some_and(|e| e.sha256_hex.is_empty()) {
                out.remove(host_plat);
            }
        }
        out
    }

    fn find_platform_in_dirs(&self, platform: &'static str) -> Option<NodeBinEntry> {
        let candidates = candidate_filenames(platform);
        for dir in &self.search_dirs {
            if !dir.is_dir() {
                continue;
            }
            for &name in candidates {
                let p = dir.join(name);
                if let Some(entry) = self.inspect_file(platform, &p) {
                    return Some(entry);
                }
            }
        }
        None
    }

    fn find_host_fallback_binary(&self, host_plat: &'static str) -> Option<NodeBinEntry> {
        let bin_name = if cfg!(windows) {
            "undertow-node.exe"
        } else {
            "undertow-node"
        };
        let mut paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                paths.push(parent.join(bin_name));
            }
        }
        #[cfg(unix)]
        paths.push(PathBuf::from("/usr/local/bin/undertow-node"));

        for p in paths {
            if let Some(entry) = self.inspect_file(host_plat, &p) {
                return Some(entry);
            }
        }
        None
    }

    fn inspect_file(&self, platform: &'static str, path: &Path) -> Option<NodeBinEntry> {
        // Refuse symlinks so a stray symlink in node-bins/ can never disclose server secrets.
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        if lmeta.file_type().is_symlink() || !lmeta.is_file() {
            return None;
        }
        let len = lmeta.len();
        if len == 0 || len > MAX_BIN_BYTES {
            return None;
        }
        let mtime = lmeta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let sha256_hex = {
            let guard = self.hash_cache.lock().unwrap();
            guard
                .get(path)
                .filter(|c| c.mtime == mtime && c.len == len)
                .map(|c| c.sha256_hex.clone())
        };
        let sha256_hex = match sha256_hex {
            Some(h) => h,
            None => {
                let computed = hash_file_sha256(path).ok()?;
                self.hash_cache.lock().unwrap().insert(
                    path.to_path_buf(),
                    CachedHash {
                        mtime,
                        len,
                        sha256_hex: computed.clone(),
                    },
                );
                computed
            }
        };
        let name_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_archive = name_lower.ends_with(".tar.gz")
            || name_lower.ends_with(".tgz")
            || name_lower.ends_with(".zip");
        Some(NodeBinEntry {
            platform,
            path: path.to_path_buf(),
            sha256_hex,
            size_bytes: len,
            is_archive,
        })
    }

    /// Issues a 256-bit random download token serving scripts built with that exact token + bins,
    /// returning `(token, script_sha256_by_kind)` without redundant script rendering.
    pub fn issue_grant_with<F>(
        &self,
        ttl_secs: u64,
        is_bundle: bool,
        catalog: &HashMap<&'static str, NodeBinEntry>,
        build_scripts: F,
    ) -> Result<(String, HashMap<String, String>), String>
    where
        F: FnOnce(&str) -> HashMap<String, Vec<u8>>,
    {
        let mut rnd = [0u8; 32];
        fill_random(&mut rnd).map_err(|e| e.to_string())?;
        let token = hex::encode(rnd);
        let scripts = build_scripts(&token);
        let mut hashes = HashMap::with_capacity(scripts.len());
        for (k, bytes) in &scripts {
            let mut h = Sha256Hasher::new();
            h.update(bytes);
            hashes.insert(k.clone(), hex::encode(h.finish()));
        }
        self.insert_grant(token.clone(), ttl_secs, is_bundle, scripts, catalog);
        Ok((token, hashes))
    }

    /// Removes an active grant (used to roll back if a subsequent delivery step fails),
    /// zeroing its sensitive script buffers in memory before drop.
    pub fn revoke_grant(&self, token: &str) {
        if let Some(mut grant) = self.grants.lock().unwrap().remove(token) {
            zeroize_grant(&mut grant);
        }
    }

    /// Reclaims all expired grants immediately and zeroes their script buffers in memory.
    pub fn purge_expired(&self) -> usize {
        self.purge_expired_at(Instant::now())
    }

    pub(crate) fn purge_expired_at(&self, now: Instant) -> usize {
        let mut g = self.grants.lock().unwrap();
        let expired_keys: Vec<String> = g
            .iter()
            .filter(|(_, v)| v.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired_keys.len();
        for k in expired_keys {
            if let Some(mut grant) = g.remove(&k) {
                zeroize_grant(&mut grant);
            }
        }
        count
    }

    /// Spawns a periodic background sweeper holding a `Weak` reference so expired bootstrap
    /// scripts are wiped and reclaimed during idle periods without requiring new requests.
    pub fn start_expiry_reaper(self: &Arc<Self>, interval: Duration) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(store) = weak.upgrade() else {
                    break;
                };
                store.purge_expired();
            }
        });
    }

    fn insert_grant(
        &self,
        token: String,
        ttl_secs: u64,
        is_bundle: bool,
        scripts: HashMap<String, Vec<u8>>,
        catalog: &HashMap<&'static str, NodeBinEntry>,
    ) {
        // Never extend an admin-requested short TTL; cap bundles (which embed envelope_key) to 15 min.
        let max_ttl = if is_bundle { 900 } else { 1800 };
        let ttl = Duration::from_secs(ttl_secs.clamp(60, max_ttl));
        let now = Instant::now();

        let script_map = scripts
            .into_iter()
            .map(|(k, v)| (k, (v, SCRIPT_MAX_READS)))
            .collect();
        let bin_map = catalog
            .iter()
            .map(|(&plat, e)| (plat.to_string(), (e.path.clone(), BIN_MAX_READS)))
            .collect();

        let mut g = self.grants.lock().unwrap();
        let expired_keys: Vec<String> = g
            .iter()
            .filter(|(_, v)| v.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_keys {
            if let Some(mut grant) = g.remove(&k) {
                zeroize_grant(&mut grant);
            }
        }
        while g.len() >= MAX_ACTIVE_GRANTS {
            if let Some(oldest_key) = g
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                if let Some(mut grant) = g.remove(&oldest_key) {
                    zeroize_grant(&mut grant);
                }
            } else {
                break;
            }
        }
        g.insert(
            token,
            DownloadGrant {
                expires_at: now + ttl,
                scripts: script_map,
                bins: bin_map,
            },
        );
    }

    /// Builds an `HttpGetHook` suitable for attaching to `EndpointConfig` on WS/HTTP listeners.
    pub fn http_get_hook(self: &Arc<Self>) -> HttpGetHook {
        let store = Arc::clone(self);
        Arc::new(move |uri: &str| store.resolve_request(uri))
    }

    fn resolve_request(&self, uri: &str) -> Option<HttpHookResponse> {
        let (_, query) = uri.split_once('?')?;
        let mut token: Option<&str> = None;
        let mut kind: Option<&str> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "_utb" {
                    token = Some(v);
                } else if k == "t" {
                    kind = Some(v);
                }
            }
        }
        let tok = token?;
        let target = kind?;
        if tok.len() != 64 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if target.is_empty()
            || target.len() > 24
            || !target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }

        let now = Instant::now();
        let mut g = self.grants.lock().unwrap();
        let expired = g.get(tok).is_some_and(|e| e.expires_at <= now);
        if expired {
            if let Some(mut grant) = g.remove(tok) {
                zeroize_grant(&mut grant);
            }
            return None;
        }
        let grant = g.get_mut(tok)?;

        if let Some((bytes, rem)) = grant.scripts.get_mut(target) {
            if *rem == 0 {
                return None;
            }
            *rem -= 1;
            let payload = bytes.clone();
            if *rem == 0 {
                bytes.fill(0);
                grant.scripts.remove(target);
            }
            return Some(HttpHookResponse {
                status_line: "200 OK",
                content_type: "application/octet-stream",
                body: HttpHookBody::Bytes(payload),
            });
        }
        if let Some((path, rem)) = grant.bins.get_mut(target) {
            if *rem == 0 {
                return None;
            }
            *rem -= 1;
            let file_path = path.clone();
            if *rem == 0 {
                grant.bins.remove(target);
            }
            return Some(HttpHookResponse {
                status_line: "200 OK",
                content_type: "application/octet-stream",
                body: HttpHookBody::FilePath(file_path),
            });
        }
        None
    }
}

fn zeroize_grant(grant: &mut DownloadGrant) {
    for (bytes, _) in grant.scripts.values_mut() {
        bytes.fill(0);
    }
    grant.scripts.clear();
    grant.bins.clear();
}

fn candidate_filenames(platform: &str) -> &'static [&'static str] {
    match platform {
        "linux-amd64" => &[
            "undertow-node-linux-amd64",
            "undertow-client-x86_64-unknown-linux-musl.tar.gz",
            "undertow-node-x86_64-linux",
        ],
        "linux-arm64" => &[
            "undertow-node-linux-arm64",
            "undertow-client-aarch64-unknown-linux-musl.tar.gz",
            "undertow-node-aarch64-linux",
        ],
        "darwin-arm64" => &[
            "undertow-node-darwin-arm64",
            "undertow-node-macos-arm64",
            "undertow-client-aarch64-apple-darwin.tar.gz",
        ],
        "darwin-amd64" => &[
            "undertow-node-darwin-amd64",
            "undertow-node-macos-amd64",
            "undertow-client-x86_64-apple-darwin.tar.gz",
        ],
        "windows-amd64" => &[
            "undertow-node-windows-amd64.exe",
            "undertow-client-x86_64-pc-windows-msvc.zip",
        ],
        _ => &[],
    }
}

fn current_host_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux-amd64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-amd64"),
        ("windows", "x86_64") => Some("windows-amd64"),
        _ => None,
    }
}

fn hash_file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_expired_at_reclaims_idle_grants_and_exhausted_scripts_are_removed() {
        let store = BootstrapDownloadStore::new(None);
        let mut scripts = HashMap::new();
        scripts.insert("sh".to_string(), b"#!/bin/sh\necho secret-token\n".to_vec());
        let catalog = HashMap::new();

        let (tok, _) = store
            .issue_grant_with(60, false, &catalog, |_| scripts)
            .expect("issue grant");
        assert_eq!(store.grants.lock().unwrap().len(), 1);

        // Before expiry: purge removes nothing.
        assert_eq!(store.purge_expired_at(Instant::now()), 0);
        assert_eq!(store.grants.lock().unwrap().len(), 1);

        // Exhaust SCRIPT_MAX_READS (2 reads) -> script entry removed immediately.
        let uri = format!("/api/v1/stream?_utb={tok}&t=sh");
        assert!(store.resolve_request(&uri).is_some());
        assert!(store.resolve_request(&uri).is_some());
        assert!(store.resolve_request(&uri).is_none());
        assert!(
            store
                .grants
                .lock()
                .unwrap()
                .get(&tok)
                .unwrap()
                .scripts
                .is_empty(),
            "exhausted script buffer must be wiped and removed"
        );

        // Advance simulated clock past TTL -> idle purge reclaims grant without any request.
        let future = Instant::now() + Duration::from_secs(120);
        assert_eq!(store.purge_expired_at(future), 1);
        assert!(store.grants.lock().unwrap().is_empty());
    }
}
