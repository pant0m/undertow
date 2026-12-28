//! Proxy destination ACL & SSRF protection policy (SOCKS5 TCP/UDP, HTTP CONNECT, Forward).
//!
//! Security properties:
//! - Persisted as `0600` JSON alongside server state files; fail-closed if an existing state file
//!   has unsafe permissions, corrupt JSON, or invalid rules (blocks proxy traffic until fixed).
//! - Updates are serialized under a single lock (disk write before in-memory publish) with
//!   optimistic concurrency version checks (`expected_version`) so memory and disk never diverge.
//! - IPv4-mapped IPv6 literals are canonicalized before evaluation. Note: domain targets are
//!   matched by domain rule on the controller; for strict resolved-IP enforcement on the exit
//!   node, combine with node-side `--sandbox`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use serde::{Deserialize, Serialize};
use tracing::warn;
use undertow_transport::{validate_private_file, write_private_file};

const MAX_ACL_RULES: usize = 256;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyAclPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub block_cloud_metadata: bool,
    #[serde(default)]
    pub block_loopback: bool,
    #[serde(default)]
    pub block_private_lan: bool,
    #[serde(default)]
    pub allow_rules: Vec<String>,
    #[serde(default)]
    pub deny_rules: Vec<String>,
}

impl Default for ProxyAclPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            block_cloud_metadata: true,
            block_loopback: false,
            block_private_lan: false,
            allow_rules: Vec::new(),
            deny_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyAclView {
    pub enabled: bool,
    pub block_cloud_metadata: bool,
    pub block_loopback: bool,
    pub block_private_lan: bool,
    pub allow_rules: Vec<String>,
    pub deny_rules: Vec<String>,
    pub denied_count: u64,
    pub version: u64,
    pub persistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_error: Option<String>,
}

#[derive(Debug, Clone)]
enum CompiledRule {
    CidrV4 { net: u32, mask: u32, raw: String },
    CidrV6 { net: u128, mask: u128, raw: String },
    DomainSuffix { suffix: String, raw: String },
    DomainExact { host: String, raw: String },
}

impl CompiledRule {
    fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() || s.len() > 255 {
            return Err(format!("invalid ACL rule {raw:?}"));
        }
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("invalid CIDR IP in ACL rule {raw:?}"))?;
            let prefix: u8 = prefix_str
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in ACL rule {raw:?}"))?;
            return match canonical_ip(ip) {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 CIDR prefix > 32 in {raw:?}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    let net = u32::from(v4) & mask;
                    Ok(Self::CidrV4 { net, mask, raw: s })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 CIDR prefix > 128 in {raw:?}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    let net = u128::from(v6) & mask;
                    Ok(Self::CidrV6 { net, mask, raw: s })
                }
            };
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return match canonical_ip(ip) {
                IpAddr::V4(v4) => Ok(Self::CidrV4 {
                    net: u32::from(v4),
                    mask: u32::MAX,
                    raw: s,
                }),
                IpAddr::V6(v6) => Ok(Self::CidrV6 {
                    net: u128::from(v6),
                    mask: u128::MAX,
                    raw: s,
                }),
            };
        }
        if let Some(rest) = s.strip_prefix("*.") {
            if rest.is_empty() || rest.contains('*') || rest.contains('/') {
                return Err(format!("invalid wildcard domain rule {raw:?}"));
            }
            return Ok(Self::DomainSuffix {
                suffix: rest.to_string(),
                raw: s,
            });
        }
        if s.contains('*') || s.contains(char::is_whitespace) {
            return Err(format!("invalid domain ACL rule {raw:?}"));
        }
        Ok(Self::DomainExact {
            host: s.clone(),
            raw: s,
        })
    }

    fn matches(&self, host_lower: &str, parsed_ip: Option<IpAddr>) -> bool {
        match self {
            Self::CidrV4 { net, mask, .. } => matches!(
                parsed_ip.map(canonical_ip),
                Some(IpAddr::V4(v4)) if (u32::from(v4) & *mask) == *net
            ),
            Self::CidrV6 { net, mask, .. } => matches!(
                parsed_ip.map(canonical_ip),
                Some(IpAddr::V6(v6)) if (u128::from(v6) & *mask) == *net
            ),
            Self::DomainExact { host, .. } => host_lower == host,
            Self::DomainSuffix { suffix, .. } => {
                host_lower == suffix
                    || (host_lower.len() > suffix.len()
                        && host_lower.ends_with(suffix)
                        && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.')
            }
        }
    }

    fn label(&self) -> &str {
        match self {
            Self::CidrV4 { raw, .. }
            | Self::CidrV6 { raw, .. }
            | Self::DomainSuffix { raw, .. }
            | Self::DomainExact { raw, .. } => raw,
        }
    }
}

struct CompiledPolicy {
    raw: ProxyAclPolicy,
    allow: Vec<CompiledRule>,
    deny: Vec<CompiledRule>,
    version: u64,
    load_error: Option<String>,
}

impl CompiledPolicy {
    fn compile(
        mut policy: ProxyAclPolicy,
        version: u64,
        load_error: Option<String>,
    ) -> Result<Self, String> {
        policy.allow_rules = policy
            .allow_rules
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        policy.deny_rules = policy
            .deny_rules
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if policy.allow_rules.len() > MAX_ACL_RULES || policy.deny_rules.len() > MAX_ACL_RULES {
            return Err(format!("ACL rule list exceeds max {MAX_ACL_RULES} entries"));
        }
        let allow = policy
            .allow_rules
            .iter()
            .map(|r| CompiledRule::parse(r))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = policy
            .deny_rules
            .iter()
            .map(|r| CompiledRule::parse(r))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            raw: policy,
            allow,
            deny,
            version,
            load_error,
        })
    }
}

pub(crate) struct ProxyAclRegistry {
    state_file: Option<PathBuf>,
    write_lock: Mutex<()>,
    policy: RwLock<CompiledPolicy>,
    denied_count: AtomicU64,
}

impl Default for ProxyAclRegistry {
    fn default() -> Self {
        Self::open(None)
    }
}

impl ProxyAclRegistry {
    pub fn open(state_file: Option<PathBuf>) -> Self {
        let mut initial = ProxyAclPolicy::default();
        let mut load_error: Option<String> = None;
        if let Some(path) = &state_file {
            if path.exists() {
                match validate_private_file(path)
                    .map_err(|e| e.to_string())
                    .and_then(|_| std::fs::read_to_string(path).map_err(|e| e.to_string()))
                    .and_then(|raw| {
                        serde_json::from_str::<ProxyAclPolicy>(&raw).map_err(|e| e.to_string())
                    })
                    .and_then(|p| CompiledPolicy::compile(p, 1, None).map(|c| c.raw))
                {
                    Ok(loaded) => initial = loaded,
                    Err(e) => {
                        // Fail-closed (P0-01): preserve corrupt file on disk and block proxy
                        // traffic until an admin fixes or explicitly replaces the policy.
                        warn!(path = %path.display(), error = %e, "proxy_acl.json failed to load; entering fail-closed block mode");
                        load_error = Some(format!(
                            "proxy_acl.json 加载失败（已故障封闭拦截代理）：{e}"
                        ));
                    }
                }
            }
        }
        let compiled = CompiledPolicy::compile(initial, 1, load_error)
            .expect("default ACL policy must compile");
        Self {
            state_file,
            write_lock: Mutex::new(()),
            policy: RwLock::new(compiled),
            denied_count: AtomicU64::new(0),
        }
    }

    pub fn validate_policy(policy: &ProxyAclPolicy) -> Result<(), String> {
        let _ = CompiledPolicy::compile(policy.clone(), 1, None)?;
        Ok(())
    }

    pub fn is_enabled(&self) -> bool {
        let g = self.policy.read().unwrap();
        g.raw.enabled || g.load_error.is_some()
    }

    pub fn view(&self) -> ProxyAclView {
        let g = self.policy.read().unwrap();
        ProxyAclView {
            enabled: g.raw.enabled,
            block_cloud_metadata: g.raw.block_cloud_metadata,
            block_loopback: g.raw.block_loopback,
            block_private_lan: g.raw.block_private_lan,
            allow_rules: g.raw.allow_rules.clone(),
            deny_rules: g.raw.deny_rules.clone(),
            denied_count: self.denied_count.load(Ordering::Relaxed),
            version: g.version,
            persistent: self.state_file.is_some(),
            load_error: g.load_error.clone(),
        }
    }

    pub fn update(
        &self,
        policy: ProxyAclPolicy,
        expected_version: Option<u64>,
    ) -> anyhow::Result<ProxyAclView> {
        let _w = self.write_lock.lock().unwrap();
        let cur_ver = self.policy.read().unwrap().version;
        if let Some(exp) = expected_version {
            if exp != cur_ver {
                anyhow::bail!("acl_version_conflict: expected v{exp}, current v{cur_ver}");
            }
        }
        let next_ver = cur_ver.saturating_add(1);
        let compiled =
            CompiledPolicy::compile(policy, next_ver, None).map_err(anyhow::Error::msg)?;
        if let Some(path) = &self.state_file {
            let mut bytes = serde_json::to_vec_pretty(&compiled.raw)?;
            bytes.push(b'\n');
            write_private_file(path, &bytes).map_err(|e| anyhow::anyhow!(e))?;
        }
        *self.policy.write().unwrap() = compiled;
        Ok(self.view())
    }

    /// Checks whether a destination `host` (IP literal or domain) is permitted.
    /// Returns `Ok(())` if allowed, or `Err(reason)` if blocked.
    pub fn check_target(&self, host: &str, _port: u16) -> Result<(), String> {
        let g = self.policy.read().unwrap();
        if g.load_error.is_some() {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("proxy_acl_load_failed".to_string());
        }
        if !g.raw.enabled {
            return Ok(());
        }
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let parsed_ip = clean.parse::<IpAddr>().ok().map(canonical_ip);

        if g.raw.block_cloud_metadata && is_cloud_metadata(&clean, parsed_ip) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("blocked_cloud_metadata".to_string());
        }
        if g.raw.block_loopback && is_loopback_target(&clean, parsed_ip) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("blocked_loopback".to_string());
        }
        if g.raw.block_private_lan && is_private_lan(parsed_ip) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("blocked_private_lan".to_string());
        }
        for rule in &g.deny {
            if rule.matches(&clean, parsed_ip) {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return Err(format!("denied_by_rule:{}", rule.label()));
            }
        }
        if !g.allow.is_empty() && !g.allow.iter().any(|r| r.matches(&clean, parsed_ip)) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("not_in_allow_rules".to_string());
        }
        Ok(())
    }

    /// Checks a post-DNS-resolution IP against SSRF/deny protections WITHOUT re-requiring
    /// domain-only `allow_rules` (the original hostname already satisfied `check_target`).
    pub fn check_resolved_ip(&self, ip: IpAddr, _port: u16) -> Result<(), String> {
        let g = self.policy.read().unwrap();
        if g.load_error.is_some() {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("proxy_acl_load_failed".to_string());
        }
        if !g.raw.enabled {
            return Ok(());
        }
        let canon = canonical_ip(ip);
        let ip_str = canon.to_string();
        if g.raw.block_cloud_metadata && is_cloud_metadata(&ip_str, Some(canon)) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("blocked_cloud_metadata".to_string());
        }
        if g.raw.block_loopback && is_loopback_target(&ip_str, Some(canon)) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("blocked_loopback".to_string());
        }
        if g.raw.block_private_lan && is_private_lan(Some(canon)) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err("blocked_private_lan".to_string());
        }
        for rule in &g.deny {
            if rule.matches(&ip_str, Some(canon)) {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return Err(format!("denied_by_rule:{}", rule.label()));
            }
        }
        Ok(())
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_cloud_metadata(host_lower: &str, ip: Option<IpAddr>) -> bool {
    if matches!(
        host_lower,
        "metadata.google.internal" | "metadata.goog" | "instance-data" | "metadata"
    ) {
        return true;
    }
    match ip {
        Some(IpAddr::V4(v4)) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 169, 253)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        Some(IpAddr::V6(v6)) => {
            let ec2: Ipv6Addr = "fd00:ec2::254".parse().unwrap();
            v6 == ec2
        }
        None => false,
    }
}

fn is_loopback_target(host_lower: &str, ip: Option<IpAddr>) -> bool {
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return true;
    }
    match ip {
        Some(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Some(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified(),
        None => false,
    }
}

fn is_private_lan(ip: Option<IpAddr>) -> bool {
    match ip {
        Some(IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local(),
        Some(IpAddr::V6(v6)) => {
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_blocks_ipv4_mapped_metadata_and_enforces_deny_over_allow() {
        let reg = ProxyAclRegistry::default();
        reg.update(
            ProxyAclPolicy {
                enabled: true,
                block_cloud_metadata: true,
                block_loopback: true,
                block_private_lan: false,
                allow_rules: vec!["10.0.0.0/8".into(), "*.corp.local".into()],
                deny_rules: vec!["10.99.0.0/16".into(), "secret.corp.local".into()],
            },
            Some(1),
        )
        .unwrap();

        assert_eq!(
            reg.check_target("169.254.169.254", 80).unwrap_err(),
            "blocked_cloud_metadata"
        );
        assert_eq!(
            reg.check_target("::ffff:169.254.169.254", 80).unwrap_err(),
            "blocked_cloud_metadata"
        );
        assert_eq!(
            reg.check_target("100.100.100.200", 80).unwrap_err(),
            "blocked_cloud_metadata"
        );
        assert_eq!(
            reg.check_target("metadata.google.internal", 80)
                .unwrap_err(),
            "blocked_cloud_metadata"
        );
        assert_eq!(
            reg.check_target("127.0.0.1", 8080).unwrap_err(),
            "blocked_loopback"
        );
        assert_eq!(
            reg.check_target("::ffff:127.0.0.1", 8080).unwrap_err(),
            "blocked_loopback"
        );
        assert!(reg.check_target("10.1.2.3", 5432).is_ok());
        assert_eq!(
            reg.check_target("10.99.1.5", 5432).unwrap_err(),
            "denied_by_rule:10.99.0.0/16"
        );
        assert!(reg.check_target("api.corp.local", 443).is_ok());
        assert_eq!(
            reg.check_target("secret.corp.local", 443).unwrap_err(),
            "denied_by_rule:secret.corp.local"
        );
        assert_eq!(
            reg.check_target("8.8.8.8", 53).unwrap_err(),
            "not_in_allow_rules"
        );
        // Stale version rejected (P1-01).
        assert!(reg.update(ProxyAclPolicy::default(), Some(1)).is_err());
    }

    #[test]
    fn corrupt_acl_file_fails_closed() {
        let dir = std::env::temp_dir().join(format!("ut-acl-fc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("proxy_acl.json");
        write_private_file(&p, b"{not-valid-json").unwrap();
        let reg = ProxyAclRegistry::open(Some(p.clone()));
        assert!(reg.is_enabled());
        assert!(reg.view().load_error.is_some());
        assert_eq!(
            reg.check_target("10.1.2.3", 80).unwrap_err(),
            "proxy_acl_load_failed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
