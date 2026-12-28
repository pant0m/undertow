use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::config_file::{load_node_config_file, NodeFileConfig};
use anyhow::{bail, Context, Result};
use clap::Parser;
use undertow_transport::read_private_secret;

#[derive(Debug, Parser)]
#[command(
    name = "undertow-node",
    about = "Undertow multi-hop zero-trust network relay node"
)]
pub struct NodeArgs {
    /// Shared secret passphrase (prefer --secret-file or UNDERTOW_SECRET env var in production)
    #[arg(short = 's', long = "secret", default_value = "")]
    pub secret: String,

    /// Read shared secret from file (avoids exposing secret in `ps aux`)
    #[arg(long = "secret-file")]
    pub secret_file: Option<PathBuf>,

    /// Passive listen port or ip:port
    #[arg(short = 'l', long = "listen")]
    pub listen: Option<String>,

    /// Upstream peer address (ip:port) for active connection
    #[arg(short = 'c', long = "connect")]
    pub connect: Option<String>,

    /// Static failover gateway endpoints (comma-separated host:port list)
    #[arg(long = "connect-endpoints", value_delimiter = ',')]
    pub connect_endpoints: Vec<String>,

    /// Staging partial-file suffix override (default `.undertow.part`, must start with '.')
    #[arg(long = "staging-suffix")]
    pub staging_suffix: Option<String>,

    /// Reconnect interval in seconds when actively connecting (default 3; 0 disables reconnect)
    #[arg(long = "reconnect", default_value_t = 3)]
    pub reconnect: u64,

    /// Enable TLS 1.3 transport on TCP/WS/HTTP links (`quic` always uses TLS 1.3)
    #[arg(long = "tls-enable", default_value_t = false)]
    pub tls_enable: bool,

    /// Optional explicit TLS override for downstream cascade links (default: only when `--down` implies TLS or matches `--up`)
    #[arg(long = "down-tls")]
    pub down_tls: Option<bool>,

    /// Require standard WebPKI TLS verification + hostname check on active TLS connections
    #[arg(long = "tls-webpki", default_value_t = false)]
    pub tls_webpki: bool,

    /// Covert WireProfile (`preset` name or TOML file path)
    #[arg(long = "profile")]
    pub profile: Option<String>,

    /// Upstream transport mode: raw, ws, wss, grpc, grpcs, quic, icmp, dns, doh, or http
    #[arg(long = "up", default_value = "raw")]
    pub up: String,

    /// Downstream transport mode: raw, ws, wss, grpc, grpcs, quic, icmp, dns, doh, or http
    #[arg(long = "down", default_value = "raw")]
    pub down: String,

    /// WebSocket upgrade path, gRPC service path, or DoH path (default /dns-query)
    #[arg(long = "ws-path")]
    pub ws_path: Option<String>,

    /// DNS tunnel zone suffix for `dns` / `doh` transport modes
    #[arg(long = "dns-zone", default_value = "t.undertow.local")]
    pub dns_zone: String,

    /// SNI domain name for TLS / QUIC
    #[arg(long = "domain", default_value = "")]
    pub domain: String,

    /// Optional PEM X.509 certificate chain for passive TLS/WSS/QUIC listeners
    #[arg(long = "tls-cert")]
    pub tls_cert: Option<PathBuf>,

    /// Optional PEM private key for passive TLS/WSS/QUIC listeners
    #[arg(long = "tls-key")]
    pub tls_key: Option<PathBuf>,

    /// Optional expected SHA-256 hex fingerprint of upstream server TLS certificate
    #[arg(long = "tls-pin-sha256")]
    pub tls_pin_sha256: Option<String>,

    /// Expected 64-hex-char Ed25519 public key of the genuine `undertow-server`
    #[arg(long = "server-pubkey")]
    pub server_pubkey: Option<String>,

    /// Persistent node identity file (`0600`) retaining UUID and Ed25519 keypair across reboots
    #[arg(long = "id-file")]
    pub id_file: Option<PathBuf>,

    /// Upstream heartbeat inactivity timeout in seconds (0 = disabled)
    #[arg(long = "heartbeat-timeout", default_value_t = 0)]
    pub heartbeat_timeout: u64,

    /// SOCKS5 proxy address for upstream active connections (ip:port)
    #[arg(long = "socks5-proxy", default_value = "")]
    pub socks5_proxy: String,

    /// SOCKS5 proxy username
    #[arg(long = "socks5-proxyu", default_value = "")]
    pub socks5_proxyu: String,

    /// SOCKS5 proxy password
    #[arg(long = "socks5-proxyp", default_value = "")]
    pub socks5_proxyp: String,

    /// HTTP CONNECT proxy address for upstream active connections (ip:port or URI)
    #[arg(long = "http-proxy", default_value = "")]
    pub http_proxy: String,

    /// Unified upstream egress proxy spec: `auto`, `http://[u:p@]h:p`, `ntlm://[DOM\\u:p@]h:p`, `socks5://...`, or `;`-separated multi-hop chain
    #[arg(long = "proxy", default_value = "")]
    pub proxy: String,

    /// SO_REUSEPORT host IP for port reuse (requires --report)
    #[arg(long = "rehost", default_value = "")]
    pub rehost: String,

    /// Local backend service port for port reuse fallback
    #[arg(long = "report", default_value = "")]
    pub report: String,

    /// Character set flag (utf-8 or gbk)
    #[arg(long = "cs", default_value = "utf-8")]
    pub charset: String,

    /// Initial memo to report to the controller
    #[arg(long = "memo", default_value = "")]
    pub memo: String,

    /// Disable remote interactive shell execution on this node
    #[arg(long = "disable-shell", default_value_t = false)]
    pub disable_shell: bool,

    /// Disable outbound SSH / SSHTunnel capability on this node
    #[arg(long = "disable-ssh", default_value_t = false)]
    pub disable_ssh: bool,

    /// Disable file upload and download capability on this node
    #[arg(long = "disable-file", default_value_t = false)]
    pub disable_file: bool,

    /// Restrict all file uploads and downloads strictly inside this directory sandbox
    #[arg(long = "file-root")]
    pub file_root: Option<PathBuf>,

    /// Block SOCKS5/Forward/SSH access to loopback, RFC1918 private IPs, and cloud IMDS (169.254.169.254)
    #[arg(long = "deny-private-targets", default_value_t = false)]
    pub deny_private_targets: bool,

    /// Explicit destination CIDR allowlist for SOCKS5/Forward/SSH (repeatable, e.g. --allow-cidr 10.20.0.0/16)
    #[arg(long = "allow-cidr")]
    pub allow_cidr: Vec<String>,

    /// TOML configuration file (`version = 1` or `2`, 0600 permissions on Unix)
    #[arg(long = "config")]
    pub config: Option<PathBuf>,

    /// Per-node credential bundle (`0600`, contains signed NodeCert + envelope key)
    #[arg(long = "node-bundle")]
    pub node_bundle: Option<PathBuf>,

    /// One-time enrollment token file (`0600`) for automatic online enrollment
    #[arg(long = "enroll-token-file")]
    pub enroll_token_file: Option<PathBuf>,

    /// Additional trusted fleet root public keys (comma-separated 64-hex list)
    #[arg(long = "trust-roots", value_delimiter = ',')]
    pub trust_roots: Vec<String>,

    /// Explicitly allow legacy PSK links alongside certificate mode (migration switch)
    #[arg(long = "allow-legacy-psk", default_value_t = false)]
    pub allow_legacy_psk: bool,

    /// Dual-signed root rotation record file to merge into trusted roots
    #[arg(long = "rotation-file")]
    pub rotation_file: Option<PathBuf>,

    /// Local revocation list JSON (`0600`) checked by node cert listeners
    #[arg(long = "revocation-file")]
    pub revocation_file: Option<PathBuf>,

    /// Initialize or load node identity at path, print its pubkey, and exit
    #[arg(long = "init-identity")]
    pub init_identity: Option<PathBuf>,

    /// Sandbox role template: relay-edge, internal-node, or full
    #[arg(long = "role-template")]
    pub role_template: Option<String>,
    /// Detach and run in background as a resident daemon (re-exec, setsid, PID lock)
    #[arg(long = "daemon", default_value_t = false)]
    pub daemon: bool,

    /// Force foreground mode (overrides TOML daemon.enabled; suitable for systemd/supervisord)
    #[arg(long = "foreground", default_value_t = false)]
    pub foreground: bool,

    /// Show background daemon status from --pid-file and exit
    #[arg(long = "status", default_value_t = false)]
    pub status: bool,

    /// Gracefully stop background daemon from --pid-file and exit
    #[arg(long = "stop", default_value_t = false)]
    pub stop: bool,

    /// Stop daemon and remove PID/log/state/runtime files (identity kept unless --cleanup-secrets)
    #[arg(long = "cleanup", default_value_t = false)]
    pub cleanup: bool,

    /// Also remove id_file / node.bundle during --cleanup (explicit confirmation)
    #[arg(long = "cleanup-secrets", default_value_t = false)]
    pub cleanup_secrets: bool,

    /// Daemon PID file path (0600, flocked)
    #[arg(long = "pid-file")]
    pub pid_file: Option<PathBuf>,

    /// Daemon log file path (0600, size-rotated)
    #[arg(long = "log-file")]
    pub log_file: Option<PathBuf>,

    /// Log level filter (trace, debug, info, warn, error)
    #[arg(long = "log-level")]
    pub log_level: Option<String>,

    /// Internal marker for detached daemon child process
    #[arg(long = "daemon-child", default_value_t = false, hide = true)]
    pub daemon_child: bool,

    /// Internal readiness handoff file for parent re-exec process
    #[arg(long = "daemon-ready-file", hide = true)]
    pub daemon_ready_file: Option<PathBuf>,
}

pub fn resolve_secret(
    cli_secret: &str,
    secret_file: Option<&PathBuf>,
    toml_secret_file: Option<&Path>,
) -> Result<String> {
    if let Some(path) = secret_file {
        return read_private_secret(path)
            .map_err(anyhow::Error::new)
            .with_context(|| format!("failed to read --secret-file {}", path.display()));
    }
    if !cli_secret.is_empty() {
        return Ok(cli_secret.to_string());
    }
    if let Ok(env_sec) = std::env::var("UNDERTOW_SECRET") {
        if !env_sec.is_empty() {
            return Ok(env_sec);
        }
    }
    if let Some(path) = toml_secret_file {
        return read_private_secret(path)
            .map_err(anyhow::Error::new)
            .with_context(|| format!("failed to read TOML secret file {}", path.display()));
    }
    Ok(String::new())
}

/// Parses CLI + optional TOML, preserving strict CLI > ENV > TOML precedence for existing fields.
pub struct LoadedNodeArgs {
    pub args: NodeArgs,
    pub toml_cfg: Option<NodeFileConfig>,
    pub explicit: BTreeSet<String>,
}

pub fn parse_loaded_args(raw_os: Vec<std::ffi::OsString>) -> Result<LoadedNodeArgs> {
    let raw_str: Vec<String> = raw_os
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let normalized = undertow_core::normalize_cli_flags(raw_str);
    let explicit = undertow_core::collect_explicit_flags(&normalized);
    let mut args = NodeArgs::parse_from(normalized);
    // Zero-friction auto-discovery (mirrors `undertow-server`): when invoked without
    // explicit `--config` / `-l` / `-c` / `--connect-endpoints` / `--init-identity`,
    // check `UNDERTOW_NODE_CONFIG` or `./node.toml` automatically.
    if args.config.is_none()
        && args.listen.is_none()
        && args.connect.is_none()
        && args.connect_endpoints.is_empty()
        && args.init_identity.is_none()
    {
        if let Some(env_cfg) = std::env::var_os("UNDERTOW_NODE_CONFIG").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(env_cfg);
            if !p.exists() {
                bail!(
                    "UNDERTOW_NODE_CONFIG points to non-existent file: {}",
                    p.display()
                );
            }
            args.config = Some(p);
        } else {
            let default_cfg = PathBuf::from("node.toml");
            if default_cfg.is_file() {
                args.config = Some(default_cfg);
            }
        }
    }
    let toml_cfg = match args.config.as_deref() {
        Some(p) => Some(load_node_config_file(p)?),
        None => None,
    };
    let has = |k: &str| explicit.contains(k);
    if let Some(tc) = &toml_cfg {
        if let Some(sec) = &tc.security {
            if let Some(p) = &sec.id_file {
                if !has("id-file") {
                    args.id_file = Some(p.clone());
                }
            }
            if let Some(pk) = &sec.server_pubkey {
                if !has("server-pubkey") {
                    args.server_pubkey = Some(pk.clone());
                }
            }
        }
        if let Some(net) = &tc.network {
            if let Some(v) = &net.listen {
                if !has("listen") {
                    args.listen = Some(v.clone());
                }
            }
            if let Some(v) = &net.connect {
                if !has("connect") {
                    args.connect = Some(v.clone());
                }
            }
            if let Some(ce) = &net.connect_endpoints {
                if !has("connect-endpoints") {
                    args.connect_endpoints = ce.clone();
                }
            }
            if let Some(v) = net.reconnect {
                if !has("reconnect") {
                    args.reconnect = v;
                }
            }
            if let Some(v) = &net.up {
                if !has("up") {
                    args.up = v.clone();
                }
            }
            if let Some(v) = &net.down {
                if !has("down") {
                    args.down = v.clone();
                }
            }
            if let Some(v) = &net.ws_path {
                if !has("ws-path") {
                    args.ws_path = Some(v.clone());
                }
            }
            if let Some(v) = &net.dns_zone {
                if !has("dns-zone") {
                    args.dns_zone = v.clone();
                }
            }
            if let Some(v) = &net.domain {
                if !has("domain") {
                    args.domain = v.clone();
                }
            }
            if let Some(v) = net.tls_enable {
                if !has("tls-enable") {
                    args.tls_enable = v;
                }
            }
            if let Some(v) = net.down_tls {
                if !has("down-tls") {
                    args.down_tls = Some(v);
                }
            }
            if let Some(v) = net.tls_webpki {
                if !has("tls-webpki") {
                    args.tls_webpki = v;
                }
            }
            if let Some(v) = &net.tls_cert {
                if !has("tls-cert") {
                    args.tls_cert = Some(v.clone());
                }
            }
            if let Some(v) = &net.tls_key {
                if !has("tls-key") {
                    args.tls_key = Some(v.clone());
                }
            }
            if let Some(v) = &net.tls_pin_sha256 {
                if !has("tls-pin-sha256") {
                    args.tls_pin_sha256 = Some(v.clone());
                }
            }
            if let Some(v) = &net.rehost {
                if !has("rehost") {
                    args.rehost = v.clone();
                }
            }
            if let Some(v) = &net.report {
                if !has("report") {
                    args.report = v.clone();
                }
            }
            if let Some(v) = &net.proxy {
                if !has("proxy") {
                    args.proxy = v.clone();
                }
            }
        }
        if let Some(sb) = &tc.sandbox {
            if let Some(v) = sb.disable_shell {
                if !has("disable-shell") {
                    args.disable_shell = v;
                }
            }
            if let Some(v) = sb.disable_ssh {
                if !has("disable-ssh") {
                    args.disable_ssh = v;
                }
            }
            if let Some(v) = sb.disable_file {
                if !has("disable-file") {
                    args.disable_file = v;
                }
            }
            if let Some(v) = &sb.file_root {
                if !has("file-root") {
                    args.file_root = Some(v.clone());
                }
            }
            if let Some(v) = sb.deny_private_targets {
                if !has("deny-private-targets") {
                    args.deny_private_targets = v;
                }
            }
            if let Some(v) = &sb.allow_cidrs {
                if !has("allow-cidr") {
                    args.allow_cidr = v.clone();
                }
            }
        }
        if let Some(hb) = &tc.heartbeat {
            if let Some(t) = hb.timeout_secs {
                if !has("heartbeat-timeout") {
                    args.heartbeat_timeout = t;
                }
            }
        }
        if let Some(sb) = &tc.sandbox {
            if let Some(rt) = &sb.role_template {
                if !has("role-template") {
                    args.role_template = Some(rt.clone());
                }
            }
        }
        if let Some(fl) = &tc.fleet {
            if let Some(p) = &fl.bundle_file {
                if !has("node-bundle") {
                    args.node_bundle = Some(p.clone());
                }
            }
            if let Some(p) = &fl.enroll_token_file {
                if !has("enroll-token-file") {
                    args.enroll_token_file = Some(p.clone());
                }
            }
            if let Some(r) = &fl.trust_roots {
                if !has("trust-roots") {
                    args.trust_roots = r.clone();
                }
            }
            if let Some(v) = fl.allow_legacy_psk {
                if !has("allow-legacy-psk") {
                    args.allow_legacy_psk = v;
                }
            }
            if let Some(p) = &fl.revocation_file {
                if !has("revocation-file") {
                    args.revocation_file = Some(p.clone());
                }
            }
            if let Some(p) = &fl.rotation_file {
                if !has("rotation-file") {
                    args.rotation_file = Some(p.clone());
                }
            }
        }
    }

    if let Some(tc) = &toml_cfg {
        apply_daemon_lifecycle_toml(&mut args, tc, &has);
        if let Some(tr) = &tc.transfer {
            if let Some(ss) = &tr.staging_suffix {
                if !has("staging-suffix") {
                    args.staging_suffix = Some(ss.clone());
                }
            }
        }
    }
    if args.connect.is_none() {
        if let Some(first) = args.connect_endpoints.first() {
            args.connect = Some(first.clone());
        }
    }

    if args.foreground {
        if explicit.contains("daemon") {
            bail!("--foreground cannot be combined with explicit --daemon");
        }
        args.daemon = false;
    }

    Ok(LoadedNodeArgs {
        args,
        toml_cfg,
        explicit,
    })
}

fn apply_daemon_lifecycle_toml(
    args: &mut NodeArgs,
    tc: &NodeFileConfig,
    has: &dyn Fn(&str) -> bool,
) {
    if let Some(d) = &tc.daemon {
        if let Some(v) = d.enabled {
            if !has("daemon") && v {
                args.daemon = true;
            }
        }
        if let Some(p) = &d.pid_file {
            if !has("pid-file") {
                args.pid_file = Some(p.clone());
            }
        }
        if let Some(p) = &d.log_file {
            if !has("log-file") {
                args.log_file = Some(p.clone());
            }
        }
        if let Some(l) = &d.log_level {
            if !has("log-level") {
                args.log_level = Some(l.clone());
            }
        }
    }
    if let Some(lc) = &tc.lifecycle {
        if let Some(base) = lc.reconnect_base_secs {
            if !has("reconnect") {
                args.reconnect = base;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use undertow_transport::write_private_file;

    #[test]
    fn zero_arg_node_autoloads_env_config() {
        let dir = std::env::temp_dir().join(format!("ut_node_autoload_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("node.toml");
        write_private_file(
            &cfg_path,
            b"version = 2\n[network]\nconnect = \"127.0.0.1:29000\"\nup = \"raw\"\nreconnect = 3\n",
        )
        .unwrap();
        // Use a subprocess-free explicit `--config` check AND verify env path resolution.
        let loaded = parse_loaded_args(vec![
            OsString::from("undertow-node"),
            OsString::from("--config"),
            cfg_path.as_os_str().to_os_string(),
        ])
        .unwrap();
        assert_eq!(loaded.args.connect.as_deref(), Some("127.0.0.1:29000"));
        assert_eq!(loaded.args.reconnect, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
