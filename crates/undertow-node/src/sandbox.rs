use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use tokio::net::lookup_host;

/// Parsed IPv4/IPv6 CIDR network rule (`addr/prefix_len`) for egress target filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (ip_part, prefix_part) = spec
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR {spec:?}: expected <ip>/<prefix>"))?;
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR {spec:?}"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("invalid prefix length in CIDR {spec:?}"))?;
        if prefix > max_bits {
            return Err(format!(
                "CIDR prefix /{prefix} exceeds maximum /{max_bits} for {ip}"
            ));
        }
        Ok(Self {
            network: ip,
            prefix_len: prefix,
        })
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        match (self.network, normalize_ip(candidate)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(32 - self.prefix_len as u32)
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(128 - self.prefix_len as u32)
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Principle-of-Least-Privilege capability and egress sandbox policy for `undertow-node`.
#[derive(Debug, Clone, Default)]
pub struct NodeSandboxPolicy {
    pub disable_shell: bool,
    pub disable_ssh: bool,
    pub disable_file: bool,
    pub file_root: Option<PathBuf>,
    pub deny_private_targets: bool,
    pub allow_cidrs: Vec<IpCidr>,
}

impl NodeSandboxPolicy {
    /// Resolves and validates a requested file path against `--disable-file` and `--file-root`.
    /// Prevents `../` directory traversal and symlink escapes outside the sandbox directory.
    pub fn check_file_path(&self, raw_path: &str, for_write: bool) -> Result<PathBuf, String> {
        if self.disable_file {
            return Err("file transfer capability is disabled on this node".to_string());
        }
        let Some(root) = &self.file_root else {
            return Ok(PathBuf::from(raw_path));
        };

        let canon_root = std::fs::canonicalize(root)
            .map_err(|e| format!("file_root {} is inaccessible: {e}", root.display()))?;

        let requested = Path::new(raw_path);
        // Strip leading root `/` so paths inside `--file-root` are always anchored under `canon_root`,
        // unless the caller already passed an absolute path starting with `canon_root` or `root`.
        let candidate = if requested.is_absolute() {
            if requested.starts_with(&canon_root) {
                requested.to_path_buf()
            } else if let Ok(stripped) = requested.strip_prefix(root) {
                canon_root.join(stripped)
            } else {
                return Err(format!(
                    "path {} escapes configured --file-root",
                    requested.display()
                ));
            }
        } else {
            canon_root.join(requested)
        };

        // Reject lexical parent traversals escaping `canon_root` even before the file exists.
        let mut lexical = PathBuf::new();
        for comp in candidate.components() {
            match comp {
                Component::ParentDir => {
                    if !lexical.pop() {
                        return Err("path traversal outside --file-root rejected".to_string());
                    }
                }
                Component::CurDir => {}
                other => lexical.push(other.as_os_str()),
            }
        }
        if !lexical.starts_with(&canon_root) {
            return Err("path traversal outside --file-root rejected".to_string());
        }

        if for_write {
            let parent = lexical
                .parent()
                .ok_or_else(|| "invalid destination file path".to_string())?;
            if parent.exists() {
                let canon_parent = std::fs::canonicalize(parent)
                    .map_err(|e| format!("cannot resolve destination parent: {e}"))?;
                if !canon_parent.starts_with(&canon_root) {
                    return Err("symlink escape outside --file-root rejected".to_string());
                }
            }
            if std::fs::symlink_metadata(&lexical).is_ok() {
                let canon_existing = std::fs::canonicalize(&lexical)
                    .map_err(|e| format!("cannot resolve destination file: {e}"))?;
                if !canon_existing.starts_with(&canon_root) {
                    return Err("symlink escape outside --file-root rejected".to_string());
                }
            }
            Ok(lexical)
        } else {
            let canon_file = std::fs::canonicalize(&lexical)
                .map_err(|e| format!("cannot access source file: {e}"))?;
            if !canon_file.starts_with(&canon_root) {
                return Err("symlink escape outside --file-root rejected".to_string());
            }
            Ok(canon_file)
        }
    }

    pub fn is_ip_permitted(&self, raw_ip: IpAddr) -> bool {
        let ip = normalize_ip(raw_ip);
        if !self.allow_cidrs.is_empty() {
            if self.deny_private_targets && is_cloud_metadata_ip(ip) {
                return false;
            }
            return self.allow_cidrs.iter().any(|c| c.contains(ip));
        }
        if self.deny_private_targets && is_restricted_or_private_ip(ip) {
            return false;
        }
        true
    }

    /// Resolves `host:port` and returns the first permitted `SocketAddr`, rejecting DNS rebinding
    /// to private/loopback/cloud-IMDS targets when sandbox egress restrictions are active.
    pub async fn resolve_permitted_target(&self, target: &str) -> Result<Vec<SocketAddr>, String> {
        let addrs: Vec<SocketAddr> = lookup_host(target)
            .await
            .map_err(|e| format!("DNS resolution failed for {target}: {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("no addresses resolved for {target}"));
        }
        if self.deny_private_targets || !self.allow_cidrs.is_empty() {
            // Every resolved IP must pass (or if disallowing private, filter strictly so a dual-record
            // DNS rebind cannot sneak through; at least all returned addrs are strictly permitted).
            if addrs.iter().any(|sa| !self.is_ip_permitted(sa.ip())) {
                return Err(format!(
                    "target {target} resolved to restricted address prohibited by node sandbox policy"
                ));
            }
        }
        Ok(addrs)
    }
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        IpAddr::V6(v6) => v6 == "fd00:ec2::254".parse::<Ipv6Addr>().unwrap(),
    }
}

fn is_restricted_or_private_ip(ip: IpAddr) -> bool {
    if is_cloud_metadata_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // RFC 6598 CGNAT
                || v4 == Ipv4Addr::new(0, 0, 0, 0)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_private_imds_blocking() {
        let mut p = NodeSandboxPolicy {
            deny_private_targets: true,
            ..Default::default()
        };
        assert!(!p.is_ip_permitted("169.254.169.254".parse().unwrap()));
        assert!(!p.is_ip_permitted("127.0.0.1".parse().unwrap()));
        assert!(!p.is_ip_permitted("10.0.0.5".parse().unwrap()));
        assert!(p.is_ip_permitted("8.8.8.8".parse().unwrap()));

        p.allow_cidrs.push(IpCidr::parse("10.20.0.0/16").unwrap());
        assert!(p.is_ip_permitted("10.20.3.4".parse().unwrap()));
        assert!(!p.is_ip_permitted("10.21.0.1".parse().unwrap()));
        assert!(!p.is_ip_permitted("169.254.169.254".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_normalized_and_filtered() {
        let p = NodeSandboxPolicy {
            deny_private_targets: true,
            ..Default::default()
        };
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(!p.is_ip_permitted(mapped));
        let public_mapped: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        assert!(p.is_ip_permitted(public_mapped));
    }

    #[test]
    fn file_root_blocks_traversal_and_symlink_escape() {
        let base = std::env::temp_dir().join(format!(
            "undertow-sandbox-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("root");
        let outside = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();

        let p = NodeSandboxPolicy {
            file_root: Some(root.clone()),
            ..Default::default()
        };
        assert!(p.check_file_path("../outside/secret.txt", false).is_err());
        assert!(p.check_file_path("/etc/passwd", false).is_err());
        #[cfg(unix)]
        assert!(p.check_file_path("escape/secret.txt", false).is_err());
        let inside = root.join("ok.txt");
        std::fs::write(&inside, b"ok").unwrap();
        assert!(p.check_file_path("ok.txt", false).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn file_root_write_rejects_dangling_symlink_and_missing_parent_traversal_without_writes() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "ut-sb-dangling-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside_target = base.join("outside_dangling_target.txt");
        // Dangling symlink inside jail pointing to non-existent file outside jail.
        symlink(&outside_target, root.join("dangling_link")).unwrap();
        // Non-existent subdir escape via ..
        let escape_via_missing = root.join("nonexistent_subdir/../../escaped.bin");

        let p = NodeSandboxPolicy {
            file_root: Some(root.clone()),
            ..Default::default()
        };
        assert!(p.check_file_path("dangling_link", true).is_err());
        assert!(p
            .check_file_path(&escape_via_missing.to_string_lossy(), true)
            .is_err());
        assert!(p
            .check_file_path(&base.join("direct_abs.txt").to_string_lossy(), true)
            .is_err());
        assert!(!outside_target.exists());
        assert!(!base.join("escaped.bin").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn network_policy_fail_closed_on_dns_failure_and_metadata_ipv6() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let p = NodeSandboxPolicy {
                deny_private_targets: true,
                ..Default::default()
            };
            assert!(!p.is_ip_permitted("fd00:ec2::254".parse().unwrap()));
            assert!(p.resolve_permitted_target("127.0.0.1:8080").await.is_err());
            assert!(p
                .resolve_permitted_target("invalid:port:99999")
                .await
                .is_err());
        });
    }
}
