use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::Deserialize;
use undertow_transport::{parse_ed25519_pubkey_hex, validate_private_file};

use crate::{IpCidr, NodeSandboxPolicy};

pub const NODE_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSecuritySection {
    pub secret_file: Option<PathBuf>,
    pub id_file: Option<PathBuf>,
    pub server_pubkey: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeNetworkSection {
    pub listen: Option<String>,
    pub connect: Option<String>,
    pub reconnect: Option<u64>,
    pub up: Option<String>,
    pub down: Option<String>,
    pub ws_path: Option<String>,
    pub dns_zone: Option<String>,
    pub domain: Option<String>,
    pub tls_enable: Option<bool>,
    pub down_tls: Option<bool>,
    pub tls_webpki: Option<bool>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_pin_sha256: Option<String>,
    pub rehost: Option<String>,
    pub report: Option<String>,
    pub connect_endpoints: Option<Vec<String>>,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSandboxSection {
    pub disable_shell: Option<bool>,
    pub disable_ssh: Option<bool>,
    pub disable_file: Option<bool>,
    pub file_root: Option<PathBuf>,
    pub deny_private_targets: Option<bool>,
    pub allow_cidrs: Option<Vec<String>>,
    pub role_template: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHeartbeatSection {
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeFleetSection {
    pub bundle_file: Option<PathBuf>,
    pub enroll_token_file: Option<PathBuf>,
    pub trust_roots: Option<Vec<String>>,
    pub allow_legacy_psk: Option<bool>,
    pub revocation_file: Option<PathBuf>,
    pub rotation_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDaemonSection {
    pub enabled: Option<bool>,
    pub pid_file: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    pub log_level: Option<String>,
    pub log_max_size_mb: Option<u64>,
    pub log_rotate_keep: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeLifecycleSection {
    pub restore_listeners: Option<String>,
    pub reconnect_base_secs: Option<u64>,
    pub reconnect_max_secs: Option<u64>,
    pub max_retries: Option<u64>,
    pub ttl_secs: Option<u64>,
    pub state_file: Option<PathBuf>,
    pub restore_grants_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeTransferSection {
    pub staging_suffix: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeFileConfig {
    pub version: u32,
    pub security: Option<NodeSecuritySection>,
    pub network: Option<NodeNetworkSection>,
    pub sandbox: Option<NodeSandboxSection>,
    pub heartbeat: Option<NodeHeartbeatSection>,
    pub fleet: Option<NodeFleetSection>,
    pub profile: Option<undertow_transport::profile::WireProfile>,
    pub daemon: Option<NodeDaemonSection>,
    pub lifecycle: Option<NodeLifecycleSection>,
    pub transfer: Option<NodeTransferSection>,
}

pub fn load_node_config_file(path: &Path) -> anyhow::Result<NodeFileConfig> {
    validate_private_file(path)
        .map_err(anyhow::Error::new)
        .with_context(|| {
            format!(
                "invalid node --config file permissions: {} (fix with: chmod 600 {:?})",
                path.display(),
                path.display()
            )
        })?;
    let raw = std::fs::read_to_string(path)?;
    let cfg: NodeFileConfig = toml::from_str(&raw)
        .with_context(|| format!("invalid node TOML in --config {}", path.display()))?;
    if cfg.version != 1 && cfg.version != 2 {
        bail!(
            "unsupported node config version {} in {} (expected 1 or 2)",
            cfg.version,
            path.display(),
        );
    }

    if let Some(sec) = &cfg.security {
        if let Some(pk) = &sec.server_pubkey {
            parse_ed25519_pubkey_hex(pk.trim())
                .map_err(anyhow::Error::new)
                .context("invalid security.server_pubkey in --config (expected 64 hex chars)")?;
        }
    }
    if let Some(d) = &cfg.daemon {
        if let Some(l) = &d.log_level {
            let ok = l
                .split(',')
                .all(|part| !part.trim().is_empty() && !part.chars().any(char::is_whitespace));
            if !ok {
                bail!("invalid daemon.log_level {l:?}");
            }
        }
        if d.log_max_size_mb == Some(0) {
            bail!("daemon.log_max_size_mb must be > 0 when set");
        }
    }
    if let Some(lc) = &cfg.lifecycle {
        if let Some(r) = &lc.restore_listeners {
            if undertow_transport::lifecycle::RestoreMode::parse(r).is_none() {
                bail!("lifecycle.restore_listeners must be off, saved, or auto (got {r:?})");
            }
        }
    }
    if let Some(p) = &cfg.profile {
        p.validate()
            .map_err(|e| anyhow::anyhow!("invalid profile in node config: {e}"))?;
    }
    if let Some(tr) = &cfg.transfer {
        if let Some(ss) = &tr.staging_suffix {
            undertow_core::validate_staging_suffix(ss).map_err(|e| anyhow::anyhow!(e))?;
        }
    }
    if let Some(net) = &cfg.network {
        if let Some(ce) = &net.connect_endpoints {
            if ce
                .iter()
                .any(|e| e.trim().is_empty() || e.chars().any(char::is_whitespace))
            {
                bail!("network.connect_endpoints entries must be non-empty host:port strings");
            }
        }
        for mode in [&net.up, &net.down].into_iter().flatten() {
            if !matches!(
                mode.to_ascii_lowercase().as_str(),
                "raw"
                    | "ws"
                    | "wss"
                    | "grpc"
                    | "grpcs"
                    | "quic"
                    | "icmp"
                    | "dns"
                    | "doh"
                    | "http"
                    | "https"
            ) {
                bail!("unsupported up/down mode {mode:?} in node --config");
            }
        }
        if net.tls_key.is_some() != net.tls_cert.is_some() {
            bail!("network.tls_cert and network.tls_key must be provided together in --config");
        }
    }
    if let Some(fl) = &cfg.fleet {
        if let Some(roots) = &fl.trust_roots {
            for r in roots {
                parse_ed25519_pubkey_hex(r.trim())
                    .map_err(anyhow::Error::new)
                    .context("invalid fleet.trust_roots entry (expected 64 hex chars)")?;
            }
        }
    }
    if let Some(sb) = &cfg.sandbox {
        if let Some(rt) = &sb.role_template {
            if !matches!(rt.as_str(), "relay-edge" | "internal-node" | "full") {
                bail!("unsupported sandbox.role_template {rt:?} (expected relay-edge, internal-node, or full)");
            }
        }
        if let Some(cidrs) = &sb.allow_cidrs {
            for c in cidrs {
                IpCidr::parse(c).map_err(anyhow::Error::msg)?;
            }
        }
    }
    Ok(cfg)
}

impl NodeFileConfig {
    pub fn toml_secret_file(&self) -> Option<&Path> {
        self.security.as_ref()?.secret_file.as_deref()
    }

    pub fn build_sandbox_policy(&self) -> anyhow::Result<Option<NodeSandboxPolicy>> {
        let Some(sb) = &self.sandbox else {
            return Ok(None);
        };
        let mut policy = NodeSandboxPolicy::default();
        if let Some(v) = sb.disable_shell {
            policy.disable_shell = v;
        }
        if let Some(v) = sb.disable_ssh {
            policy.disable_ssh = v;
        }
        if let Some(v) = sb.disable_file {
            policy.disable_file = v;
        }
        policy.file_root = sb.file_root.clone();
        if let Some(v) = sb.deny_private_targets {
            policy.deny_private_targets = v;
        }
        if let Some(cidrs) = &sb.allow_cidrs {
            for c in cidrs {
                policy
                    .allow_cidrs
                    .push(IpCidr::parse(c).map_err(anyhow::Error::msg)?);
            }
        }
        Ok(Some(policy))
    }
}
