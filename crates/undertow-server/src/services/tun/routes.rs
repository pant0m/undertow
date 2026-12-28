#![cfg_attr(not(feature = "tun"), allow(dead_code))]
//! Longest-prefix CIDR routing table for controller-side L3 TUN virtual interfaces.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use undertow_transport::fill_random;

pub const MAX_TUN_ROUTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TunRouteTarget {
    Node { node_uuid: String },
    Pool { pool_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunRouteSpec {
    pub cidr: String,
    #[serde(flatten)]
    pub target: TunRouteTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunRouteView {
    pub id: String,
    pub cidr: String,
    pub prefix_len: u8,
    #[serde(flatten)]
    pub target: TunRouteTarget,
}

#[derive(Debug, Clone)]
enum CompiledPrefix {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

impl CompiledPrefix {
    fn parse(raw: &str) -> Result<(Self, String, u8), String> {
        let s = raw.trim();
        let (ip_str, pref_str) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR {raw:?}: expected ip/prefix (e.g. 10.0.0.0/8)"))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid CIDR IP {ip_str:?}"))?;
        let prefix: u8 = pref_str
            .parse()
            .map_err(|_| format!("invalid CIDR prefix {pref_str:?}"))?;
        match ip {
            IpAddr::V4(v4) => {
                // Forbid /0../3 (including /1 pairs) to prevent accidental global route takeover.
                if prefix < 4 {
                    return Err(format!(
                        "refusing overly broad IPv4 route /{prefix} on TUN interface (minimum prefix is /4)"
                    ));
                }
                if prefix > 32 {
                    return Err(format!("IPv4 CIDR prefix {prefix} > 32"));
                }
                let mask = u32::MAX << (32 - prefix);
                let net = u32::from(v4) & mask;
                let norm = format!("{}/{prefix}", Ipv4Addr::from(net));
                Ok((Self::V4 { net, mask, prefix }, norm, prefix))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 CIDR prefix {prefix} > 128"));
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix < 100 {
                        return Err(format!(
                            "IPv4-mapped IPv6 CIDR prefix must be 100..=128 in {raw:?}"
                        ));
                    }
                    let p4 = prefix - 96;
                    let mask = u32::MAX << (32 - p4);
                    let net = u32::from(v4) & mask;
                    let norm = format!("{}/{p4}", Ipv4Addr::from(net));
                    return Ok((
                        Self::V4 {
                            net,
                            mask,
                            prefix: p4,
                        },
                        norm,
                        p4,
                    ));
                }
                if prefix < 16 {
                    return Err(format!(
                        "refusing overly broad IPv6 route /{prefix} on TUN interface (minimum prefix is /16)"
                    ));
                }
                let mask = u128::MAX << (128 - prefix);
                let net = u128::from(v6) & mask;
                let norm = format!("{}/{prefix}", Ipv6Addr::from(net));
                Ok((Self::V6 { net, mask, prefix }, norm, prefix))
            }
        }
    }

    fn matches(&self, ip: IpAddr) -> Option<u8> {
        match (self, canonical_ip(ip)) {
            (Self::V4 { net, mask, prefix }, IpAddr::V4(v4)) if (u32::from(v4) & *mask) == *net => {
                Some(*prefix)
            }
            (Self::V6 { net, mask, prefix }, IpAddr::V6(v6))
                if (u128::from(v6) & *mask) == *net =>
            {
                Some(*prefix)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRoute {
    id: String,
    cidr: String,
    prefix_len: u8,
    compiled: CompiledPrefix,
    target: TunRouteTarget,
}

#[derive(Default)]
pub(crate) struct TunRouteTable {
    routes: RwLock<Vec<CompiledRoute>>,
}

impl TunRouteTable {
    pub fn add_route(&self, spec: TunRouteSpec) -> Result<TunRouteView, String> {
        let (compiled, cidr, prefix_len) = CompiledPrefix::parse(&spec.cidr)?;
        match &spec.target {
            TunRouteTarget::Node { node_uuid } => {
                let u = node_uuid.trim();
                if u.is_empty()
                    || u.len() > 64
                    || u.bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(format!("invalid target node_uuid {node_uuid:?}"));
                }
            }
            TunRouteTarget::Pool { pool_id } => {
                let p = pool_id.trim();
                if p.is_empty()
                    || p.len() > 64
                    || p.bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(format!("invalid target pool_id {pool_id:?}"));
                }
            }
        }
        let mut g = self.routes.write().unwrap();
        if let Some(existing) = g.iter_mut().find(|r| r.cidr == cidr) {
            existing.target = spec.target;
            return Ok(TunRouteView {
                id: existing.id.clone(),
                cidr: existing.cidr.clone(),
                prefix_len: existing.prefix_len,
                target: existing.target.clone(),
            });
        }
        if g.len() >= MAX_TUN_ROUTES {
            return Err(format!("TUN route table limit ({MAX_TUN_ROUTES}) reached"));
        }
        let mut b = [0u8; 5];
        let _ = fill_random(&mut b);
        let id = format!("rt_{}", hex::encode(b));
        let entry = CompiledRoute {
            id: id.clone(),
            cidr: cidr.clone(),
            prefix_len,
            compiled,
            target: spec.target.clone(),
        };
        g.push(entry);
        // Keep longest prefix first so match_ip is an O(N) early-exit scan.
        g.sort_by(|a, b| {
            b.prefix_len
                .cmp(&a.prefix_len)
                .then_with(|| a.cidr.cmp(&b.cidr))
        });
        Ok(TunRouteView {
            id,
            cidr,
            prefix_len,
            target: spec.target,
        })
    }

    pub fn remove_route(&self, route_id: &str) -> bool {
        let mut g = self.routes.write().unwrap();
        let before = g.len();
        g.retain(|r| r.id != route_id);
        g.len() != before
    }

    pub fn match_ip(&self, ip: IpAddr) -> Option<TunRouteTarget> {
        let g = self.routes.read().unwrap();
        for r in g.iter() {
            if r.compiled.matches(ip).is_some() {
                return Some(r.target.clone());
            }
        }
        None
    }

    pub fn list_views(&self) -> Vec<TunRouteView> {
        let g = self.routes.read().unwrap();
        g.iter()
            .map(|r| TunRouteView {
                id: r.id.clone(),
                cidr: r.cidr.clone(),
                prefix_len: r.prefix_len,
                target: r.target.clone(),
            })
            .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_match_and_zero_prefix_rejection() {
        let tbl = TunRouteTable::default();
        assert!(tbl
            .add_route(TunRouteSpec {
                cidr: "0.0.0.0/0".into(),
                target: TunRouteTarget::Node {
                    node_uuid: "node-a".into(),
                },
            })
            .is_err());
        assert!(tbl
            .add_route(TunRouteSpec {
                cidr: "0.0.0.0/1".into(),
                target: TunRouteTarget::Node {
                    node_uuid: "node-a".into(),
                },
            })
            .is_err());
        assert!(tbl
            .add_route(TunRouteSpec {
                cidr: "::/1".into(),
                target: TunRouteTarget::Node {
                    node_uuid: "node-a".into(),
                },
            })
            .is_err());
        assert!(tbl
            .add_route(TunRouteSpec {
                cidr: "::ffff:10.0.0.0/8".into(),
                target: TunRouteTarget::Node {
                    node_uuid: "node-a".into(),
                },
            })
            .is_err());
        assert_eq!(
            tbl.add_route(TunRouteSpec {
                cidr: "::ffff:172.16.0.0/108".into(),
                target: TunRouteTarget::Node {
                    node_uuid: "node-m".into(),
                },
            })
            .unwrap()
            .cidr,
            "172.16.0.0/12"
        );

        tbl.add_route(TunRouteSpec {
            cidr: "10.0.0.0/8".into(),
            target: TunRouteTarget::Node {
                node_uuid: "node-a".into(),
            },
        })
        .unwrap();
        tbl.add_route(TunRouteSpec {
            cidr: "10.99.0.0/16".into(),
            target: TunRouteTarget::Pool {
                pool_id: "pool-b".into(),
            },
        })
        .unwrap();

        assert_eq!(
            tbl.match_ip("10.1.2.3".parse().unwrap()),
            Some(TunRouteTarget::Node {
                node_uuid: "node-a".into()
            })
        );
        assert_eq!(
            tbl.match_ip("10.99.4.5".parse().unwrap()),
            Some(TunRouteTarget::Pool {
                pool_id: "pool-b".into()
            })
        );
        assert_eq!(tbl.match_ip("192.168.1.1".parse().unwrap()), None);
    }
}
