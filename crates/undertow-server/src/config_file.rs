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
    pub daemon: Option<bool>,
    pub socket: Option<PathBuf>,
    pub addr: Option<String>,
    pub admin_token_file: Option<PathBuf>,
    pub operators_file: Option<PathBuf>,
    pub web_console: Option<bool>,
    pub web_manage: Option<bool>,
    pub web_allow_exec: Option<bool>,
    pub web_bind: Option<String>,
    pub web_token_file: Option<PathBuf>,
    pub web_allow_nonloopback: Option<bool>,
    pub web_tls_cert: Option<PathBuf>,
    pub web_tls_key: Option<PathBuf>,
    pub web_trusted_proxy: Option<bool>,
    pub web_public_origin: Option<String>,
    pub web_file_root: Option<PathBuf>,
    pub tunnels_state_file: Option<PathBuf>,
    pub auto_restore_tunnels: Option<bool>,
    pub proxy_require_allowlist: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    pub listen: Option<String>,
    pub connect: Option<Vec<String>>,
    pub down: Option<String>,
    pub domain: Option<String>,
    pub tls_enable: Option<bool>,
    pub tls_webpki: Option<bool>,
    pub ws_path: Option<String>,
    pub dns_zone: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_pin_sha256: Option<String>,
    pub heartbeat: Option<bool>,
    pub heartbeat_interval: Option<u64>,
    pub heartbeat_timeout: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferSection {
    pub staging_suffix: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSection {
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSection {
    pub require_cert: Option<bool>,
    pub allow_legacy_psk: Option<bool>,
    pub state_file: Option<PathBuf>,
    pub snapshot_file: Option<PathBuf>,
    pub read_only: Option<bool>,
    pub enroll_enabled: Option<bool>,
    pub rotation_files: Option<Vec<PathBuf>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaSection {
    pub role: Option<String>,
    pub primary_url: Option<String>,
    pub sync_token_file: Option<PathBuf>,
    pub sync_interval_secs: Option<u64>,
    pub tls_pin_sha256: Option<String>,
    pub auto_promote_after_failures: Option<u32>,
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
    pub fleet: Option<FleetSection>,
    pub ha: Option<HaSection>,
    pub profile: Option<undertow_transport::profile::WireProfile>,
    pub transfer: Option<TransferSection>,
}

pub fn load_server_config_file(path: &Path) -> anyhow::Result<ServerFileConfig> {
    validate_private_file(path)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("invalid --config file permissions: {}", path.display()))?;
    let raw = std::fs::read_to_string(path)?;
    let mut cfg: ServerFileConfig = toml::from_str(&raw)
        .with_context(|| format!("invalid TOML in --config {}", path.display()))?;
    if let Some(tr) = &cfg.transfer {
        if let Some(ss) = &tr.staging_suffix {
            undertow_core::validate_staging_suffix(ss).map_err(anyhow::Error::msg)?;
        }
    }
    if cfg.version != 1 && cfg.version != 2 {
        bail!(
            "unsupported config version {} in {} (expected 1 or 2)",
            cfg.version,
            path.display(),
        );
    }
    if let Some(net) = &cfg.network {
        if let Some(down) = &net.down {
            if !matches!(
                down.to_ascii_lowercase().as_str(),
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
                bail!(
                    "unsupported network.down {down:?} in --config (expected raw, ws, wss, grpc, grpcs, quic, icmp, dns, doh, http, or https)"
                );
            }
        }
        if let Some(p) = &cfg.profile {
            p.validate().map_err(anyhow::Error::msg)?;
        }
        if net.tls_key.is_some() != net.tls_cert.is_some() {
            bail!("network.tls_cert and network.tls_key must be provided together in --config");
        }
    }
    if let Some(base_dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        cfg.resolve_relative_paths(base_dir);
    }
    Ok(cfg)
}

fn resolve_rel(base: &Path, slot: &mut Option<PathBuf>) {
    if let Some(p) = slot.as_mut() {
        if p.is_relative() {
            *p = base.join(&*p);
        }
    }
}

impl ServerFileConfig {
    fn resolve_relative_paths(&mut self, base: &Path) {
        if let Some(sec) = self.security.as_mut() {
            resolve_rel(base, &mut sec.identity_file);
            resolve_rel(base, &mut sec.secret_file);
            resolve_rel(base, &mut sec.revocation_file);
        }
        if let Some(ctl) = self.control.as_mut() {
            resolve_rel(base, &mut ctl.socket);
            resolve_rel(base, &mut ctl.admin_token_file);
            resolve_rel(base, &mut ctl.operators_file);
            resolve_rel(base, &mut ctl.web_token_file);
            resolve_rel(base, &mut ctl.web_tls_cert);
            resolve_rel(base, &mut ctl.web_tls_key);
            resolve_rel(base, &mut ctl.web_file_root);
            resolve_rel(base, &mut ctl.tunnels_state_file);
        }
        if let Some(net) = self.network.as_mut() {
            resolve_rel(base, &mut net.tls_cert);
            resolve_rel(base, &mut net.tls_key);
        }
        if let Some(audit) = self.audit.as_mut() {
            resolve_rel(base, &mut audit.path);
        }
        if let Some(fl) = self.fleet.as_mut() {
            resolve_rel(base, &mut fl.state_file);
            resolve_rel(base, &mut fl.snapshot_file);
            if let Some(list) = fl.rotation_files.as_mut() {
                for p in list.iter_mut() {
                    if p.is_relative() {
                        *p = base.join(&*p);
                    }
                }
            }
        }
        if let Some(ha) = self.ha.as_mut() {
            resolve_rel(base, &mut ha.sync_token_file);
        }
    }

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
            if let Some(v) = ctl.daemon {
                if !has("daemon") && args.exec.is_empty() {
                    args.daemon = v;
                }
            }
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
            if let Some(p) = &ctl.operators_file {
                if !has("operators-file") {
                    args.operators_file = Some(p.clone());
                }
            }
            if let Some(v) = ctl.web_console {
                if !has("web-console") && !has("web-manage") {
                    args.web_console = v;
                }
            }
            if let Some(v) = ctl.web_manage {
                if !has("web-manage") && !has("web-console") {
                    args.web_manage = v;
                }
            }
            if let Some(v) = ctl.web_allow_exec {
                if !has("web-allow-exec") {
                    args.web_allow_exec = v;
                }
            }
            if let Some(b) = &ctl.web_bind {
                if !has("web-bind") {
                    args.web_bind = b.clone();
                    if !args.web_manage {
                        args.web_console = true;
                    }
                }
            }
            if let Some(p) = &ctl.web_token_file {
                if !has("web-token-file") {
                    args.web_token_file = Some(p.clone());
                }
            }
            if let Some(v) = ctl.web_allow_nonloopback {
                if !has("web-allow-nonloopback") {
                    args.web_allow_nonloopback = v;
                }
            }
            if let Some(p) = &ctl.web_tls_cert {
                if !has("web-tls-cert") {
                    args.web_tls_cert = Some(p.clone());
                }
            }
            if let Some(p) = &ctl.web_tls_key {
                if !has("web-tls-key") {
                    args.web_tls_key = Some(p.clone());
                }
            }
            if let Some(v) = ctl.web_trusted_proxy {
                if !has("web-trusted-proxy") {
                    args.web_trusted_proxy = v;
                }
            }
            if let Some(o) = &ctl.web_public_origin {
                if !has("web-public-origin") {
                    args.web_public_origin = Some(o.clone());
                }
            }
            if let Some(p) = &ctl.web_file_root {
                if !has("web-file-root") {
                    args.web_file_root = Some(p.clone());
                }
            }
            if let Some(p) = &ctl.tunnels_state_file {
                if !has("tunnels-state") {
                    args.tunnels_state = Some(p.clone());
                }
            }
            if let Some(v) = ctl.auto_restore_tunnels {
                if !has("no-auto-restore-tunnels") {
                    args.no_auto_restore_tunnels = !v;
                }
            }
            if let Some(v) = ctl.proxy_require_allowlist {
                if !has("proxy-require-allowlist") {
                    args.proxy_require_allowlist = v;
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
            if let Some(t) = net.tls_webpki {
                if !has("tls-webpki") {
                    args.tls_webpki = t;
                }
            }
            if let Some(w) = &net.ws_path {
                if !has("ws-path") {
                    args.ws_path = Some(w.clone());
                }
            }
            if let Some(z) = &net.dns_zone {
                if !has("dns-zone") {
                    args.dns_zone = z.clone();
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

        if let Some(tr) = &self.transfer {
            if let Some(ss) = &tr.staging_suffix {
                if !has("staging-suffix") {
                    args.staging_suffix = Some(ss.clone());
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

        if let Some(fl) = &self.fleet {
            if let Some(v) = fl.require_cert {
                if !has("require-cert") {
                    args.require_cert = v;
                }
            }
            if let Some(v) = fl.allow_legacy_psk {
                if !has("no-legacy-psk") && !v {
                    args.no_legacy_psk = true;
                }
            }
            if let Some(p) = &fl.state_file {
                if !has("fleet-state") {
                    args.fleet_state = Some(p.clone());
                }
            }
            if let Some(p) = &fl.snapshot_file {
                if !has("fleet-snapshot") {
                    args.fleet_snapshot = Some(p.clone());
                }
            }
            if let Some(v) = fl.read_only {
                if !has("fleet-read-only") {
                    args.fleet_read_only = v;
                }
            }
            if let Some(v) = fl.enroll_enabled {
                if !has("disable-enroll") && !v {
                    args.disable_enroll = true;
                }
            }
            if let Some(rfs) = &fl.rotation_files {
                if !has("rotation-file") {
                    args.rotation_file = rfs.clone();
                }
            }
        }
        if let Some(ha) = &self.ha {
            if let Some(r) = &ha.role {
                if !has("ha-role") {
                    args.ha_role = r.clone();
                }
            }
            if let Some(u) = &ha.primary_url {
                if !has("ha-primary-url") {
                    args.ha_primary_url = Some(u.clone());
                }
            }
            if let Some(p) = &ha.sync_token_file {
                if !has("ha-sync-token-file") {
                    args.ha_sync_token_file = Some(p.clone());
                }
            }
            if let Some(i) = ha.sync_interval_secs {
                if !has("ha-sync-interval") {
                    args.ha_sync_interval = i;
                }
            }
            if let Some(pin) = &ha.tls_pin_sha256 {
                if !has("ha-tls-pin-sha256") {
                    args.ha_tls_pin_sha256 = Some(pin.clone());
                }
            }
            if let Some(n) = ha.auto_promote_after_failures {
                if !has("ha-auto-promote") {
                    args.ha_auto_promote = n;
                }
            }
        }
    }
}
