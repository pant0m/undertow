//! Dynamic per-user API-key IP allowlist (`curl` knock) for SOCKS5 and Forward listeners.
//!
//! Disabled by default (opt-in via `--proxy-require-allowlist` or admin toggle in Web Console).
//! When enabled, TCP connections from non-allowlisted source IPs are rejected immediately at
//! accept() before any SOCKS5 or Forward handshake bytes are processed.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

const MAX_ALLOWLIST_ENTRIES: usize = 2048;
pub const DEFAULT_ALLOWLIST_TTL_SECS: u64 = 4 * 3600;
const MIN_ALLOWLIST_TTL_SECS: u64 = 60;
const MAX_ALLOWLIST_TTL_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone)]
struct AllowEntry {
    owner: String,
    granted_at_ms: u64,
    expires_at: Instant,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AllowlistEntryView {
    pub ip: String,
    pub owner: String,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
    pub remaining_secs: u64,
}

pub(crate) struct ProxyAllowlistRegistry {
    enforced: AtomicBool,
    entries: Mutex<HashMap<IpAddr, AllowEntry>>,
}

impl Default for ProxyAllowlistRegistry {
    fn default() -> Self {
        Self::new(false)
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ProxyAllowlistRegistry {
    pub fn new(enforced: bool) -> Self {
        Self {
            enforced: AtomicBool::new(enforced),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_enforced(&self) -> bool {
        self.enforced.load(Ordering::Acquire)
    }

    pub fn set_enforced(&self, enabled: bool) {
        self.enforced.store(enabled, Ordering::Release);
    }

    /// Grants `ip` access to SOCKS5/Forward listeners on behalf of `owner` for `ttl_secs`.
    pub fn grant(&self, ip: IpAddr, owner: &str, ttl_secs: u64) -> AllowlistEntryView {
        let clamped = ttl_secs.clamp(MIN_ALLOWLIST_TTL_SECS, MAX_ALLOWLIST_TTL_SECS);
        let now = Instant::now();
        let now_ms = now_unix_ms();
        let exp_inst = now + Duration::from_secs(clamped);
        let exp_ms = now_ms.saturating_add(clamped.saturating_mul(1000));

        let mut g = self.entries.lock().unwrap();
        g.retain(|_, v| v.expires_at > now);
        if g.len() >= MAX_ALLOWLIST_ENTRIES && !g.contains_key(&ip) {
            if let Some(oldest) = g
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| *k)
            {
                g.remove(&oldest);
            }
        }
        g.insert(
            ip,
            AllowEntry {
                owner: owner.to_string(),
                granted_at_ms: now_ms,
                expires_at: exp_inst,
                expires_at_ms: exp_ms,
            },
        );
        AllowlistEntryView {
            ip: ip.to_string(),
            owner: owner.to_string(),
            granted_at_ms: now_ms,
            expires_at_ms: exp_ms,
            remaining_secs: clamped,
        }
    }

    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        if !self.is_enforced() {
            return true;
        }
        let now = Instant::now();
        let mut g = self.entries.lock().unwrap();
        match g.get(&ip) {
            Some(e) if e.expires_at > now => true,
            Some(_) => {
                g.remove(&ip);
                false
            }
            None => false,
        }
    }

    /// Returns whether `ip` currently has an active entry regardless of `enforced` flag
    /// (used by OpenResty `ngx_stream_lua` check endpoint).
    pub fn check_ip(&self, ip: IpAddr) -> Option<AllowlistEntryView> {
        let now = Instant::now();
        let mut g = self.entries.lock().unwrap();
        let e = g.get(&ip)?;
        if e.expires_at <= now {
            g.remove(&ip);
            return None;
        }
        Some(AllowlistEntryView {
            ip: ip.to_string(),
            owner: e.owner.clone(),
            granted_at_ms: e.granted_at_ms,
            expires_at_ms: e.expires_at_ms,
            remaining_secs: e.expires_at.saturating_duration_since(now).as_secs(),
        })
    }

    pub fn revoke_ip(&self, ip: IpAddr) -> Option<String> {
        self.entries
            .lock()
            .unwrap()
            .remove(&ip)
            .map(|e| e.owner)
    }

    pub fn list(&self) -> Vec<AllowlistEntryView> {
        let now = Instant::now();
        let mut g = self.entries.lock().unwrap();
        g.retain(|_, v| v.expires_at > now);
        let mut out: Vec<AllowlistEntryView> = g
            .iter()
            .map(|(ip, e)| AllowlistEntryView {
                ip: ip.to_string(),
                owner: e.owner.clone(),
                granted_at_ms: e.granted_at_ms,
                expires_at_ms: e.expires_at_ms,
                remaining_secs: e.expires_at.saturating_duration_since(now).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        out
    }
}
