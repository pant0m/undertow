//! Multi-node proxy pool routing rules, load-balancing strategies, and bandwidth token bucket.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;

pub const MAX_POOL_RULES: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolStrategy {
    #[default]
    LowestRtt,
    Failover,
    RoundRobin,
}

impl PoolStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LowestRtt => "lowest_rtt",
            Self::Failover => "failover",
            Self::RoundRobin => "round_robin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RouteAction {
    Node { node_uuid: String },
    Pool,
    Direct,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRuleSpec {
    pub matcher: String,
    #[serde(flatten)]
    pub action: RouteAction,
}

#[derive(Debug, Clone)]
enum CompiledMatcher {
    Any,
    CidrV4 { net: u32, mask: u32 },
    CidrV6 { net: u128, mask: u128 },
    DomainSuffix(String),
    DomainExact(String),
}

impl CompiledMatcher {
    fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() || s.len() > 255 {
            return Err(format!("invalid routing rule matcher {raw:?}"));
        }
        if s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!(
                "routing rule matcher contains whitespace/control chars: {raw:?}"
            ));
        }
        if s == "*" {
            return Ok(Self::Any);
        }
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("invalid CIDR IP in routing rule {raw:?}"))?;
            let prefix: u8 = prefix_str
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in routing rule {raw:?}"))?;
            return match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 CIDR prefix > 32 in {raw:?}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Ok(Self::CidrV4 {
                        net: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 CIDR prefix > 128 in {raw:?}"));
                    }
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        if prefix < 96 {
                            return Err(format!(
                                "IPv4-mapped IPv6 CIDR prefix must be 96..=128 in {raw:?}"
                            ));
                        }
                        let p4 = prefix - 96;
                        let mask = if p4 == 0 { 0 } else { u32::MAX << (32 - p4) };
                        return Ok(Self::CidrV4 {
                            net: u32::from(v4) & mask,
                            mask,
                        });
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Ok(Self::CidrV6 {
                        net: u128::from(v6) & mask,
                        mask,
                    })
                }
            };
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return match canonical_ip(ip) {
                IpAddr::V4(v4) => Ok(Self::CidrV4 {
                    net: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Ok(Self::CidrV6 {
                    net: u128::from(v6),
                    mask: u128::MAX,
                }),
            };
        }
        if let Some(rest) = s.strip_prefix("*.") {
            if rest.is_empty() || rest.contains('*') || rest.contains('/') {
                return Err(format!("invalid wildcard domain rule {raw:?}"));
            }
            return Ok(Self::DomainSuffix(rest.to_string()));
        }
        if s.contains('*') || s.contains('/') {
            return Err(format!("invalid domain routing matcher {raw:?}"));
        }
        Ok(Self::DomainExact(s))
    }

    fn matches(&self, host_lower: &str, parsed_ip: Option<IpAddr>) -> bool {
        match self {
            Self::Any => true,
            Self::CidrV4 { net, mask } => matches!(
                parsed_ip.map(canonical_ip),
                Some(IpAddr::V4(v4)) if (u32::from(v4) & *mask) == *net
            ),
            Self::CidrV6 { net, mask } => matches!(
                parsed_ip.map(canonical_ip),
                Some(IpAddr::V6(v6)) if (u128::from(v6) & *mask) == *net
            ),
            Self::DomainExact(exact) => host_lower == exact,
            Self::DomainSuffix(suffix) => {
                host_lower == suffix
                    || (host_lower.len() > suffix.len()
                        && host_lower.ends_with(suffix)
                        && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.')
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    matcher: CompiledMatcher,
    action: RouteAction,
}

#[derive(Debug, Clone)]
pub(crate) struct PoolRouter {
    rules: Vec<CompiledRule>,
}

impl PoolRouter {
    pub fn compile(specs: &[RoutingRuleSpec]) -> Result<Self, String> {
        if specs.len() > MAX_POOL_RULES {
            return Err(format!("routing rules exceed limit of {MAX_POOL_RULES}"));
        }
        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            let matcher = CompiledMatcher::parse(&spec.matcher)?;
            if let RouteAction::Node { ref node_uuid } = spec.action {
                let trimmed = node_uuid.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 64
                    || trimmed
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(format!(
                        "invalid target node_uuid in routing rule: {node_uuid:?}"
                    ));
                }
            }
            rules.push(CompiledRule {
                matcher,
                action: spec.action.clone(),
            });
        }
        Ok(Self { rules })
    }

    /// Returns `true` if any rule uses `RouteAction::Reject`.
    pub fn has_reject_rules(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.action, RouteAction::Reject))
    }

    /// Evaluates ONLY explicit IP/CIDR rules (skipping domain and `*` rules) against a resolved IP.
    /// Returns `Some(action)` if an explicit IP/CIDR rule matched, or `None` if no IP rule applies.
    pub fn evaluate_ip_rules(&self, ip: IpAddr) -> Option<RouteAction> {
        let canon = canonical_ip(ip);
        for rule in &self.rules {
            if matches!(
                rule.matcher,
                CompiledMatcher::CidrV4 { .. } | CompiledMatcher::CidrV6 { .. }
            ) && rule.matcher.matches("", Some(canon))
            {
                return Some(rule.action.clone());
            }
        }
        None
    }

    /// Evaluates ordered routing rules for `host`; defaults to `RouteAction::Pool` if none match.
    pub fn evaluate(&self, host: &str) -> RouteAction {
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let parsed_ip = clean.parse::<IpAddr>().ok().map(canonical_ip);
        for rule in &self.rules {
            if rule.matcher.matches(&clean, parsed_ip) {
                return rule.action.clone();
            }
        }
        RouteAction::Pool
    }
}

/// Selects the ordered candidate list of online member UUIDs for one connection attempt.
/// Returns candidates in priority order so the caller can seamlessly fall back if the top
/// candidate drops concurrently during setup.
pub(crate) fn select_candidates<F>(
    strategy: PoolStrategy,
    members: &[String],
    rr_counter: &AtomicU64,
    mut probe: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Option<Option<u64>>, // Some(rtt_ms) if online, None if offline
{
    let mut online: Vec<(usize, String, Option<u64>)> = Vec::with_capacity(members.len());
    for (idx, uuid) in members.iter().enumerate() {
        if let Some(rtt) = probe(uuid) {
            online.push((idx, uuid.clone(), rtt));
        }
    }
    if online.is_empty() {
        return Vec::new();
    }
    match strategy {
        PoolStrategy::Failover => online.into_iter().map(|(_, u, _)| u).collect(),
        PoolStrategy::RoundRobin => {
            let n = online.len();
            let start = (rr_counter.fetch_add(1, Ordering::Relaxed) as usize) % n;
            let mut out = Vec::with_capacity(n);
            for offset in 0..n {
                out.push(online[(start + offset) % n].1.clone());
            }
            out
        }
        PoolStrategy::LowestRtt => {
            online.sort_by(|a, b| match (a.2, b.2) {
                (Some(ra), Some(rb)) => ra.cmp(&rb).then_with(|| a.0.cmp(&b.0)),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.0.cmp(&b.0),
            });
            online.into_iter().map(|(_, u, _)| u).collect()
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Lock-free-across-sleep token bucket enforcing a shared pool bandwidth cap (bytes/sec).
pub(crate) struct AsyncTokenBucket {
    rate_bps: f64,
    burst_bytes: f64,
    state: Mutex<BucketState>,
}

impl AsyncTokenBucket {
    pub fn new(limit_bps: u64) -> Option<Self> {
        if limit_bps == 0 {
            return None;
        }
        let rate_bps = limit_bps as f64;
        // Small burst (<= 250ms of rate, floor 8 KiB) prevents starving single frames
        // while keeping average throughput tightly bounded to `limit_bps`.
        let burst_bytes = (rate_bps * 0.25).clamp(8_192.0, 262_144.0);
        Some(Self {
            rate_bps,
            burst_bytes,
            state: Mutex::new(BucketState {
                tokens: burst_bytes,
                last_refill: Instant::now(),
            }),
        })
    }

    pub async fn consume(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        // Loop-wait for replenishment before deducting if already in deficit so high concurrency
        // never drives unbounded negative debt (prevents both cap bypass and post-burst starvation).
        let need = bytes as f64;
        loop {
            let wait = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
                st.last_refill = now;
                st.tokens = (st.tokens + elapsed * self.rate_bps).min(self.burst_bytes);
                if st.tokens >= 0.0 {
                    st.tokens -= need;
                    if st.tokens >= 0.0 {
                        return;
                    }
                    let secs = (-st.tokens) / self.rate_bps;
                    return {
                        drop(st);
                        tokio::time::sleep(Duration::from_secs_f64(secs.min(5.0))).await;
                    };
                }
                let recover_secs = ((-st.tokens) / self.rate_bps).clamp(0.005, 1.0);
                Duration::from_secs_f64(recover_secs)
            };
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_rules_match_domain_cidr_ipv4_mapped_and_default_pool() {
        let router = PoolRouter::compile(&[
            RoutingRuleSpec {
                matcher: "*.corp.internal".into(),
                action: RouteAction::Node {
                    node_uuid: "node-a".into(),
                },
            },
            RoutingRuleSpec {
                matcher: "10.20.0.0/16".into(),
                action: RouteAction::Node {
                    node_uuid: "node-b".into(),
                },
            },
            RoutingRuleSpec {
                matcher: "192.168.1.0/24".into(),
                action: RouteAction::Direct,
            },
            RoutingRuleSpec {
                matcher: "blocked.example".into(),
                action: RouteAction::Reject,
            },
        ])
        .unwrap();

        assert_eq!(
            router.evaluate("db.corp.internal"),
            RouteAction::Node {
                node_uuid: "node-a".into()
            }
        );
        assert_eq!(
            router.evaluate("corp.internal"),
            RouteAction::Node {
                node_uuid: "node-a".into()
            }
        );
        assert_eq!(router.evaluate("fakecorp.internal"), RouteAction::Pool);
        assert_eq!(
            router.evaluate("10.20.5.9"),
            RouteAction::Node {
                node_uuid: "node-b".into()
            }
        );
        assert_eq!(
            router.evaluate("::ffff:10.20.5.9"),
            RouteAction::Node {
                node_uuid: "node-b".into()
            }
        );
        assert_eq!(router.evaluate("192.168.1.44"), RouteAction::Direct);
        assert_eq!(router.evaluate("BLOCKED.EXAMPLE."), RouteAction::Reject);
        assert_eq!(router.evaluate("8.8.8.8"), RouteAction::Pool);
    }

    #[test]
    fn strategies_select_failover_round_robin_and_lowest_rtt() {
        let members = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        let rr = AtomicU64::new(0);

        // Failover: picks first online in order.
        let c1 = select_candidates(PoolStrategy::Failover, &members, &rr, |u| match u {
            "n1" => None,
            "n2" => Some(Some(50)),
            "n3" => Some(Some(10)),
            _ => None,
        });
        assert_eq!(c1, vec!["n2", "n3"]);

        // LowestRtt: measured lowest wins over higher RTT and over unmeasured None.
        let c2 = select_candidates(PoolStrategy::LowestRtt, &members, &rr, |u| match u {
            "n1" => Some(None),
            "n2" => Some(Some(42)),
            "n3" => Some(Some(12)),
            _ => None,
        });
        assert_eq!(c2, vec!["n3", "n2", "n1"]);

        // RoundRobin rotates cleanly across online nodes.
        let r1 = select_candidates(PoolStrategy::RoundRobin, &members, &rr, |_| Some(Some(10)));
        let r2 = select_candidates(PoolStrategy::RoundRobin, &members, &rr, |_| Some(Some(10)));
        let r3 = select_candidates(PoolStrategy::RoundRobin, &members, &rr, |_| Some(Some(10)));
        assert_eq!(r1[0], "n1");
        assert_eq!(r2[0], "n2");
        assert_eq!(r3[0], "n3");
    }
}
