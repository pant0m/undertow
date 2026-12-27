//! Dynamic per-user API-key IP allowlist (`curl` knock) & per-user proxy traffic accounting.
//!
//! Disabled by default (opt-in via `--proxy-require-allowlist` or admin toggle in Web Console).
//! When enabled, TCP connections from non-allowlisted source IPs are rejected immediately at
//! accept() before any SOCKS5, HTTP CONNECT, or Forward handshake bytes are processed.
//! Even when enforcement is off, allowlisted IPs still attribute TX/RX bytes and connections
//! to their knocked operator for team visibility.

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

#[derive(Debug, Default, Clone)]
struct UserTrafficAcc {
    tx_bytes: u64,
    rx_bytes: u64,
    total_conns: u64,
    active_conns: u64,
    last_seen_ms: u64,
    last_ip: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AllowlistEntryView {
    pub ip: String,
    pub owner: String,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AllowlistUserStatsView {
    pub owner: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub total_conns: u64,
    pub active_conns: u64,
    pub last_seen_ms: u64,
    pub last_ip: String,
    pub active_ips: usize,
}

pub(crate) struct ProxyAllowlistRegistry {
    enforced: AtomicBool,
    entries: Mutex<HashMap<IpAddr, AllowEntry>>,
    user_stats: Mutex<HashMap<String, UserTrafficAcc>>,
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
            user_stats: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_enforced(&self) -> bool {
        self.enforced.load(Ordering::Acquire)
    }

    pub fn set_enforced(&self, enabled: bool) {
        self.enforced.store(enabled, Ordering::Release);
    }

    /// Grants `ip` access to SOCKS5/HTTP/Forward listeners on behalf of `owner` for `ttl_secs`.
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
        drop(g);

        let mut st = self.user_stats.lock().unwrap();
        let acc = st.entry(owner.to_string()).or_default();
        acc.last_seen_ms = now_ms;
        acc.last_ip = ip.to_string();

        AllowlistEntryView {
            ip: ip.to_string(),
            owner: owner.to_string(),
            granted_at_ms: now_ms,
            expires_at_ms: exp_ms,
            remaining_secs: clamped,
        }
    }

    /// Checks whether `ip` is allowed and resolves its allowlisted owner (if any) for traffic stats.
    pub fn authorize_and_owner(&self, ip: IpAddr) -> Result<Option<String>, ()> {
        let now = Instant::now();
        let mut g = self.entries.lock().unwrap();
        let owner = match g.get(&ip) {
            Some(e) if e.expires_at > now => Some(e.owner.clone()),
            Some(_) => {
                g.remove(&ip);
                None
            }
            None => None,
        };
        if self.is_enforced() && owner.is_none() {
            return Err(());
        }
        Ok(owner)
    }

    pub fn record_conn_open(&self, owner: &str, peer_ip: IpAddr) {
        let mut st = self.user_stats.lock().unwrap();
        let acc = st.entry(owner.to_string()).or_default();
        acc.total_conns = acc.total_conns.saturating_add(1);
        acc.active_conns = acc.active_conns.saturating_add(1);
        acc.last_seen_ms = now_unix_ms();
        acc.last_ip = peer_ip.to_string();
    }

    pub fn record_tx(&self, owner: &str, bytes: usize) {
        if let Some(acc) = self.user_stats.lock().unwrap().get_mut(owner) {
            acc.tx_bytes = acc.tx_bytes.saturating_add(bytes as u64);
            acc.last_seen_ms = now_unix_ms();
        }
    }

    pub fn record_rx(&self, owner: &str, bytes: usize) {
        if let Some(acc) = self.user_stats.lock().unwrap().get_mut(owner) {
            acc.rx_bytes = acc.rx_bytes.saturating_add(bytes as u64);
            acc.last_seen_ms = now_unix_ms();
        }
    }

    pub fn record_conn_close(&self, owner: &str) {
        if let Some(acc) = self.user_stats.lock().unwrap().get_mut(owner) {
            acc.active_conns = acc.active_conns.saturating_sub(1);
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

    pub fn user_stats(&self) -> Vec<AllowlistUserStatsView> {
        let now = Instant::now();
        let active_counts = {
            let mut g = self.entries.lock().unwrap();
            g.retain(|_, v| v.expires_at > now);
            let mut counts: HashMap<String, usize> = HashMap::new();
            for e in g.values() {
                *counts.entry(e.owner.clone()).or_default() += 1;
            }
            counts
        };
        let st = self.user_stats.lock().unwrap();
        let mut out: Vec<AllowlistUserStatsView> = st
            .iter()
            .map(|(owner, acc)| AllowlistUserStatsView {
                owner: owner.clone(),
                tx_bytes: acc.tx_bytes,
                rx_bytes: acc.rx_bytes,
                total_conns: acc.total_conns,
                active_conns: acc.active_conns,
                last_seen_ms: acc.last_seen_ms,
                last_ip: acc.last_ip.clone(),
                active_ips: active_counts.get(owner).copied().unwrap_or(0),
            })
            .collect();
        out.sort_by(|a, b| {
            (b.tx_bytes + b.rx_bytes)
                .cmp(&(a.tx_bytes + a.rx_bytes))
                .then_with(|| a.owner.cmp(&b.owner))
        });
        out
    }
}
