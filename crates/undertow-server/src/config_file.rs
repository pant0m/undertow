use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::Deserialize;
use undertow_transport::validate_private_file;

use crate::cli::CliArgs;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySection {
    pub identity_file: Option<PathBuf>,
    pub secret_file: Option<PathBuf>,
    pub revocation_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlSection {
    pub socket: Option<PathBuf>,
    pub addr: Option<String>,
    pub admin_token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    pub listen: Option<String>,
    pub connect: Option<Vec<String>>,
    pub down: Option<String>,
    pub domain: Option<String>,
    pub tls_enable: Option<bool>,
    pub ws_path: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_pin_sha256: Option<String>,
    pub heartbeat: Option<bool>,
    pub heartbeat_interval: Option<u64>,
    pub heartbeat_timeout: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSection {
    pub path: Option<PathBuf>,
}

/// Declarative TOML configuration (`version = 1`). Plaintext secrets are intentionally not
/// accepted — only references to `0600`-protected secret/admin-token files.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFileConfig {
    pub version: u32,
    pub security: Option<SecuritySection>,
    pub control: Option<ControlSection>,
    pub network: Option<NetworkSection>,
    pub audit: Option<AuditSection>,
}

pub fn load_server_config_file(path: &Path) -> anyhow::Result<ServerFileConfig> {
    validate_private_file(path)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("invalid --config file permissions: {}", path.display()))?;
    let raw = std::fs::read_to_string(path)?;
    let cfg: ServerFileConfig = toml::from_str(&raw)
        .with_context(|| format!("invalid TOML in --config {}", path.display()))?;
    if cfg.version != CONFIG_VERSION {
        bail!(
            "unsupported config version {} in {} (expected {})",
            cfg.version,
            path.display(),
            CONFIG_VERSION
        );
    }
    if let Some(net) = &cfg.network {
        if let Some(down) = &net.down {
            if !matches!(
                down.to_ascii_lowercase().as_str(),
                "raw" | "ws" | "wss" | "quic" | "http" | "https"
            ) {
                bail!(
                    "unsupported network.down {down:?} in --config (expected raw, ws, wss, quic, http, or https)"
                );
            }
        }
        if net.tls_key.is_some() != net.tls_cert.is_some() {
            bail!("network.tls_cert and network.tls_key must be provided together in --config");
        }
    }
    Ok(cfg)
}

impl ServerFileConfig {
    pub fn toml_secret_file(&self) -> Option<&Path> {
        self.security.as_ref()?.secret_file.as_deref()
    }

    pub fn toml_admin_token_file(&self) -> Option<&Path> {
        self.control.as_ref()?.admin_token_file.as_deref()
    }

    /// Merges non-secret TOML settings into `CliArgs` for flags the operator did NOT explicitly
    /// pass on the command line. Secret file paths are merged by `resolve_secret_with_toml` /
    /// `resolve_admin_token_with_toml` to preserve the strict CLI > ENV > TOML precedence.
    pub fn apply_to_cli(&self, args: &mut CliArgs, explicit: &BTreeSet<String>) {
        let has = |k: &str| explicit.contains(k);

        if let Some(sec) = &self.security {
            if let Some(p) = &sec.identity_file {
                if !has("id-file") {
                    args.id_file = Some(p.clone());
                }
            }
            if let Some(p) = &sec.revocation_file {
                if !has("revocation-file") {
                    args.revocation_file = Some(p.clone());
                }
            }
        }

        if let Some(ctl) = &self.control {
            if let Some(p) = &ctl.socket {
                if !has("control-socket") {
                    args.control_socket = Some(p.clone());
                }
            }
            if let Some(a) = &ctl.addr {
                if !has("control-addr") {
                    args.control_addr = Some(a.clone());
                }
            }
        }

        if let Some(net) = &self.network {
            if let Some(l) = &net.listen {
                if !has("listen") {
                    args.listen = Some(l.clone());
                }
            }
            if let Some(c) = &net.connect {
                if !has("connect") {
                    args.connect = c.clone();
                }
            }
            if let Some(d) = &net.down {
                if !has("down") {
                    args.down = d.clone();
                }
            }
            if let Some(dom) = &net.domain {
                if !has("domain") {
                    args.domain = dom.clone();
                }
            }
            if let Some(t) = net.tls_enable {
                if !has("tls-enable") {
                    args.tls_enable = t;
                }
            }
            if let Some(w) = &net.ws_path {
                if !has("ws-path") {
                    args.ws_path = Some(w.clone());
                }
            }
            if let Some(p) = &net.tls_cert {
                if !has("tls-cert") {
                    args.tls_cert = Some(p.clone());
                }
            }
            if let Some(p) = &net.tls_key {
                if !has("tls-key") {
                    args.tls_key = Some(p.clone());
                }
            }
            if let Some(p) = &net.tls_pin_sha256 {
                if !has("tls-pin-sha256") {
                    args.tls_pin_sha256 = Some(p.clone());
                }
            }
            if let Some(h) = net.heartbeat {
                if !has("heartbeat") {
                    args.heartbeat = h;
                }
            }
            if let Some(hi) = net.heartbeat_interval {
                if !has("heartbeat-interval") {
                    args.heartbeat_interval = Some(hi);
                }
            }
            if let Some(ht) = net.heartbeat_timeout {
                if !has("heartbeat-timeout") {
                    args.heartbeat_timeout = Some(ht);
                }
            }
        }

        if let Some(audit) = &self.audit {
            if let Some(p) = &audit.path {
                if !has("audit-log") {
                    args.audit_log = Some(p.clone());
                }
            }
        }
    }
}
