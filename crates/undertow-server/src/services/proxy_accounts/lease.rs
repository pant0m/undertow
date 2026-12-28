//! Per-account runtime counters, CIDR scope matcher, and RAII connection lease.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::proxy_pool::router::AsyncTokenBucket;
use crate::services::telemetry::AccountDenyReason;

use super::{ProxyAccountRegistry, StoredProxyAccount, MAX_ALLOWED_CONNS};

#[derive(Debug, Clone)]
pub(super) enum CompiledCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl CompiledCidr {
    pub(super) fn parse(raw: &str) -> Result<(Self, String)> {
        let s = raw.trim();
        let Some((ip_s, p_s)) = s.split_once('/') else {
            bail!("invalid CIDR {raw:?}: expected ip/prefix");
        };
        let ip: IpAddr = ip_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid CIDR IP {ip_s:?}"))?;
        let prefix: u8 = p_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid CIDR prefix {p_s:?}"))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    bail!("IPv4 prefix {prefix} > 32");
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let net = u32::from(v4) & mask;
                Ok((
                    Self::V4 { net, mask },
                    format!("{}/{prefix}", Ipv4Addr::from(net)),
                ))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    bail!("IPv6 prefix {prefix} > 128");
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix < 96 {
                        bail!("IPv4-mapped CIDR prefix must be >= 96");
                    }
                    let p4 = prefix - 96;
                    let mask = if p4 == 0 { 0 } else { u32::MAX << (32 - p4) };
                    let net = u32::from(v4) & mask;
                    return Ok((
                        Self::V4 { net, mask },
                        format!("{}/{p4}", Ipv4Addr::from(net)),
                    ));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let net = u128::from(v6) & mask;
                Ok((
                    Self::V6 { net, mask },
                    format!("{}/{prefix}", Ipv6Addr::from(net)),
                ))
            }
        }
    }

    pub(super) fn matches(&self, ip: IpAddr) -> bool {
        let canon = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        match (self, canon) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

pub(crate) struct AccountRuntime {
    pub(super) username: String,
    pub(super) quota_bytes: u64,
    pub(super) allowed_nodes: HashSet<String>,
    pub(super) allowed_cidrs: Vec<CompiledCidr>,
    pub(super) sem: Arc<Semaphore>,
    pub(super) throttle: Option<Arc<AsyncTokenBucket>>,
    pub(super) used_tx: AtomicU64,
    pub(super) used_rx: AtomicU64,
    pub(super) active_conns: AtomicU64,
    pub(super) total_conns: AtomicU64,
    pub(super) denied_conns: AtomicU64,
    pub(super) last_used_ms: AtomicU64,
    pub(super) quota_alerted: AtomicBool,
}

impl AccountRuntime {
    pub(super) fn from_stored(s: &StoredProxyAccount) -> Result<Arc<Self>> {
        let mut cidrs = Vec::with_capacity(s.allowed_cidrs.len());
        for raw in &s.allowed_cidrs {
            let (c, _) = CompiledCidr::parse(raw)?;
            cidrs.push(c);
        }
        Ok(Arc::new(Self {
            username: s.username.clone(),
            quota_bytes: s.quota_bytes,
            allowed_nodes: s.allowed_nodes.iter().cloned().collect(),
            allowed_cidrs: cidrs,
            sem: Arc::new(Semaphore::new(s.max_conns.clamp(1, MAX_ALLOWED_CONNS))),
            throttle: AsyncTokenBucket::new(s.bandwidth_limit_bps).map(Arc::new),
            used_tx: AtomicU64::new(s.used_tx_bytes),
            used_rx: AtomicU64::new(s.used_rx_bytes),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            denied_conns: AtomicU64::new(0),
            last_used_ms: AtomicU64::new(0),
            quota_alerted: AtomicBool::new(
                s.quota_bytes > 0
                    && s.used_tx_bytes.saturating_add(s.used_rx_bytes) >= s.quota_bytes,
            ),
        }))
    }

    pub(super) fn total_used(&self) -> u64 {
        self.used_tx
            .load(Ordering::Relaxed)
            .saturating_add(self.used_rx.load(Ordering::Relaxed))
    }

    pub(super) fn is_quota_exhausted(&self) -> bool {
        self.quota_bytes > 0 && self.total_used() >= self.quota_bytes
    }

    pub(super) fn permits_node_or_pool(
        &self,
        node_uuid: Option<&str>,
        pool_id: Option<&str>,
    ) -> bool {
        if self.allowed_nodes.is_empty() {
            return true;
        }
        node_uuid.is_some_and(|u| self.allowed_nodes.contains(u))
            || pool_id.is_some_and(|p| self.allowed_nodes.contains(p))
    }

    pub(super) fn permits_ip(&self, ip: IpAddr) -> bool {
        if self.allowed_cidrs.is_empty() {
            return true;
        }
        self.allowed_cidrs.iter().any(|c| c.matches(ip))
    }
}

/// Active connection lease bound to an authenticated multi-tenant proxy account.
pub(crate) struct ProxyAccountLease {
    pub(super) runtime: Arc<AccountRuntime>,
    pub(super) registry: Arc<ProxyAccountRegistry>,
    pub(super) _permit: OwnedSemaphorePermit,
}

impl ProxyAccountLease {
    pub(crate) fn username(&self) -> &str {
        &self.runtime.username
    }

    pub(crate) fn has_cidr_scope(&self) -> bool {
        !self.runtime.allowed_cidrs.is_empty()
    }

    pub(crate) fn has_throttle_or_quota(&self) -> bool {
        self.runtime.throttle.is_some() || self.runtime.quota_bytes > 0
    }

    pub(crate) fn check_node_scope(&self, node_uuid: &str, pool_id: Option<&str>) -> bool {
        if self.runtime.permits_node_or_pool(Some(node_uuid), pool_id) {
            true
        } else {
            self.runtime.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.registry
                .telemetry
                .record_account_deny(AccountDenyReason::Scope);
            false
        }
    }

    /// Validates target host (and optional already-resolved IP) against per-account CIDR allowlist.
    pub(crate) async fn check_target_scope(
        &self,
        host: &str,
        port: u16,
        resolved_ip: Option<IpAddr>,
    ) -> Result<(), &'static str> {
        if self.runtime.allowed_cidrs.is_empty() {
            return Ok(());
        }
        if let Some(ip) = resolved_ip {
            if self.runtime.permits_ip(ip) {
                return Ok(());
            }
            self.runtime.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.registry
                .telemetry
                .record_account_deny(AccountDenyReason::Scope);
            return Err("target IP outside proxy account allowed_cidrs");
        }
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if self.runtime.permits_ip(ip) {
                return Ok(());
            }
            self.runtime.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.registry
                .telemetry
                .record_account_deny(AccountDenyReason::Scope);
            return Err("target IP outside proxy account allowed_cidrs");
        }
        let addrs: Vec<std::net::SocketAddr> = match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((clean, port)),
        )
        .await
        {
            Ok(Ok(it)) => it.take(8).collect(),
            _ => {
                self.runtime.denied_conns.fetch_add(1, Ordering::Relaxed);
                self.registry
                    .telemetry
                    .record_account_deny(AccountDenyReason::Scope);
                return Err("domain failed to resolve under proxy account allowed_cidrs");
            }
        };
        if addrs.is_empty() || addrs.iter().any(|a| !self.runtime.permits_ip(a.ip())) {
            self.runtime.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.registry
                .telemetry
                .record_account_deny(AccountDenyReason::Scope);
            return Err("resolved domain IP outside proxy account allowed_cidrs");
        }
        Ok(())
    }

    /// Records bytes transferred and returns `false` if the account's total byte quota is exceeded.
    pub(crate) fn consume_bytes(&self, inner: &ControllerInner, tx: u64, rx: u64) -> bool {
        let new_tx = self
            .runtime
            .used_tx
            .fetch_add(tx, Ordering::Relaxed)
            .saturating_add(tx);
        let new_rx = self
            .runtime
            .used_rx
            .fetch_add(rx, Ordering::Relaxed)
            .saturating_add(rx);
        self.registry.usage_dirty.store(true, Ordering::Relaxed);
        if self.runtime.quota_bytes > 0
            && new_tx.saturating_add(new_rx) > self.runtime.quota_bytes
        {
            if !self.runtime.quota_alerted.swap(true, Ordering::Relaxed) {
                self.registry
                    .telemetry
                    .record_account_deny(AccountDenyReason::Quota);
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(&self.runtime.username)
                        .with_detail(&format!(
                            "proxy_account_quota_exceeded:{}:limit={}",
                            self.runtime.username, self.runtime.quota_bytes
                        )),
                );
            }
            return false;
        }
        true
    }

    pub(crate) async fn throttle_bytes(&self, n: usize) {
        if let Some(tb) = &self.runtime.throttle {
            tb.consume(n).await;
        }
    }
}

impl Drop for ProxyAccountLease {
    fn drop(&mut self) {
        self.runtime.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}
