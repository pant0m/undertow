use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use undertow_core::{collect_explicit_flags, normalize_cli_flags, resolve_tls_domain};
use undertow_node::config_file::load_node_config_file;
use undertow_node::{spawn_node, IpCidr, NodeConfig, NodeMode, NodeSandboxPolicy};
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};
use undertow_transport::{parse_ed25519_pubkey_hex, read_private_secret};

#[derive(Debug, Parser)]
#[command(
    name = "undertow-node",
    about = "Undertow multi-hop zero-trust network relay node"
)]
struct NodeArgs {
    /// Shared secret passphrase (prefer --secret-file or UNDERTOW_SECRET env var in production)
    #[arg(short = 's', long = "secret", default_value = "")]
    secret: String,

    /// Read shared secret from file (avoids exposing secret in `ps aux`)
    #[arg(long = "secret-file")]
    secret_file: Option<PathBuf>,

    /// Passive listen port or ip:port
    #[arg(short = 'l', long = "listen")]
    listen: Option<String>,

    /// Upstream peer address (ip:port) for active connection
    #[arg(short = 'c', long = "connect")]
    connect: Option<String>,

    /// Reconnect interval in seconds when actively connecting (0 disables reconnect)
    #[arg(long = "reconnect", default_value_t = 0)]
    reconnect: u64,

    /// Enable TLS 1.3 transport on TCP/WS/HTTP links (`quic` always uses TLS 1.3)
    #[arg(long = "tls-enable", default_value_t = false)]
    tls_enable: bool,

    /// Require standard WebPKI TLS verification + hostname check on active TLS connections
    #[arg(long = "tls-webpki", default_value_t = false)]
    tls_webpki: bool,

    /// Covert WireProfile (`preset` name or TOML file path)
    #[arg(long = "profile")]
    profile: Option<String>,

    /// Upstream transport mode: raw, ws, quic or http
    #[arg(long = "up", default_value = "raw")]
    up: String,

    /// Downstream transport mode: raw, ws, quic or http
    #[arg(long = "down", default_value = "raw")]
    down: String,

    /// WebSocket upgrade URI path when using `ws`
    #[arg(long = "ws-path")]
    ws_path: Option<String>,

    /// SNI domain name for TLS / QUIC
    #[arg(long = "domain", default_value = "")]
    domain: String,

    /// Optional PEM X.509 certificate chain for passive TLS/WSS/QUIC listeners
    #[arg(long = "tls-cert")]
    tls_cert: Option<PathBuf>,

    /// Optional PEM private key for passive TLS/WSS/QUIC listeners
    #[arg(long = "tls-key")]
    tls_key: Option<PathBuf>,

    /// Optional expected SHA-256 hex fingerprint of upstream server TLS certificate
    #[arg(long = "tls-pin-sha256")]
    tls_pin_sha256: Option<String>,

    /// Expected 64-hex-char Ed25519 public key of the genuine `undertow-server`
    #[arg(long = "server-pubkey")]
    server_pubkey: Option<String>,

    /// Persistent node identity file (`0600`) retaining UUID and Ed25519 keypair across reboots
    #[arg(long = "id-file")]
    id_file: Option<PathBuf>,

    /// Upstream heartbeat inactivity timeout in seconds (0 = disabled)
    #[arg(long = "heartbeat-timeout", default_value_t = 0)]
    heartbeat_timeout: u64,

    /// SOCKS5 proxy address for upstream active connections (ip:port)
    #[arg(long = "socks5-proxy", default_value = "")]
    socks5_proxy: String,

    /// SOCKS5 proxy username
    #[arg(long = "socks5-proxyu", default_value = "")]
    socks5_proxyu: String,

    /// SOCKS5 proxy password
    #[arg(long = "socks5-proxyp", default_value = "")]
    socks5_proxyp: String,

    /// HTTP CONNECT proxy address for upstream active connections (ip:port)
    #[arg(long = "http-proxy", default_value = "")]
    http_proxy: String,

    /// SO_REUSEPORT host IP for port reuse (requires --report)
    #[arg(long = "rehost", default_value = "")]
    rehost: String,

    /// Local backend service port for port reuse fallback
    #[arg(long = "report", default_value = "")]
    report: String,

    /// Character set flag (utf-8 or gbk)
    #[arg(long = "cs", default_value = "utf-8")]
    charset: String,

    /// Initial memo to report to the controller
    #[arg(long = "memo", default_value = "")]
    memo: String,

    /// Disable remote interactive shell execution on this node
    #[arg(long = "disable-shell", default_value_t = false)]
    disable_shell: bool,

    /// Disable outbound SSH / SSHTunnel capability on this node
    #[arg(long = "disable-ssh", default_value_t = false)]
    disable_ssh: bool,

    /// Disable file upload and download capability on this node
    #[arg(long = "disable-file", default_value_t = false)]
    disable_file: bool,

    /// Restrict all file uploads and downloads strictly inside this directory sandbox
    #[arg(long = "file-root")]
    file_root: Option<PathBuf>,

    /// Block SOCKS5/Forward/SSH access to loopback, RFC1918 private IPs, and cloud IMDS (169.254.169.254)
    #[arg(long = "deny-private-targets", default_value_t = false)]
    deny_private_targets: bool,

    /// Explicit destination CIDR allowlist for SOCKS5/Forward/SSH (repeatable, e.g. --allow-cidr 10.20.0.0/16)
    #[arg(long = "allow-cidr")]
    allow_cidr: Vec<String>,

    /// TOML configuration file (`version = 1` or `2`, 0600 permissions on Unix)
    #[arg(long = "config")]
    config: Option<PathBuf>,

    /// Per-node credential bundle (`0600`, contains signed NodeCert + envelope key)
    #[arg(long = "node-bundle")]
    node_bundle: Option<PathBuf>,

    /// One-time enrollment token file (`0600`) for automatic online enrollment
    #[arg(long = "enroll-token-file")]
    enroll_token_file: Option<PathBuf>,

    /// Additional trusted fleet root public keys (comma-separated 64-hex list)
    #[arg(long = "trust-roots", value_delimiter = ',')]
    trust_roots: Vec<String>,

    /// Explicitly allow legacy PSK links alongside certificate mode (migration switch)
    #[arg(long = "allow-legacy-psk", default_value_t = false)]
    allow_legacy_psk: bool,

    /// Dual-signed root rotation record file to merge into trusted roots
    #[arg(long = "rotation-file")]
    rotation_file: Option<PathBuf>,

    /// Local revocation list JSON (`0600`) checked by node cert listeners
    #[arg(long = "revocation-file")]
    revocation_file: Option<PathBuf>,

    /// Initialize or load node identity at path, print its pubkey, and exit
    #[arg(long = "init-identity")]
    init_identity: Option<PathBuf>,

    /// Sandbox role template: relay-edge, internal-node, or full
    #[arg(long = "role-template")]
    role_template: Option<String>,
}

fn resolve_secret(
    cli_secret: &str,
    secret_file: Option<&PathBuf>,
    toml_secret_file: Option<&std::path::Path>,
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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let raw_argv = normalize_cli_flags(std::env::args());
    let explicit = collect_explicit_flags(&raw_argv);
    let mut args = NodeArgs::parse_from(raw_argv);
    let toml_cfg = match args.config.as_deref() {
        Some(p) => Some(load_node_config_file(p)?),
        None => None,
    };
    let has = |k: &str| explicit.contains(k);
    if let Some(id_path) = args.init_identity.as_deref() {
        let hint = undertow_core::generate_node_uuid();
        let kp = undertow_node::fleet::load_or_init_identity(Some(id_path), &hint)
            .context("failed to initialize node identity")?;
        let uuid = std::fs::read_to_string(id_path)
            .ok()
            .and_then(|s| s.split(':').next().map(|u| u.trim().to_string()))
            .filter(|u| u.len() == 10)
            .unwrap_or(hint);
        println!("uuid={uuid}");
        println!("pubkey={}", kp.public_key_hex());
        return Ok(());
    }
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

    if args.charset != "utf-8" && args.charset != "gbk" {
        anyhow::bail!("charset must be 'utf-8' or 'gbk'");
    }

    let secret = resolve_secret(
        &args.secret,
        args.secret_file.as_ref(),
        toml_cfg.as_ref().and_then(|tc| tc.toml_secret_file()),
    )?;
    let server_pubkey = match args
        .server_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(hex_str) => Some(
            parse_ed25519_pubkey_hex(hex_str)
                .context("invalid --server-pubkey: expected 64 hex characters")?,
        ),
        None => match std::env::var("UNDERTOW_SERVER_PUBKEY") {
            Ok(v) if !v.trim().is_empty() => Some(
                parse_ed25519_pubkey_hex(v.trim())
                    .context("invalid UNDERTOW_SERVER_PUBKEY: expected 64 hex characters")?,
            ),
            _ => None,
        },
    };

    let mut allow_cidrs = Vec::with_capacity(args.allow_cidr.len());
    for raw_cidr in &args.allow_cidr {
        let parsed = IpCidr::parse(raw_cidr).map_err(|e| anyhow::anyhow!(e))?;
        allow_cidrs.push(parsed);
    }

    let mode = match (
        &args.listen,
        &args.connect,
        args.rehost.is_empty(),
        args.report.is_empty(),
    ) {
        (None, None, false, false) => NodeMode::ReusePassive {
            listen_addr: format!("{}:{}", args.rehost, args.report),
            fallback_port: args.report.clone(),
        },
        (Some(l), None, _, _) => NodeMode::Passive {
            listen_addr: l.clone(),
        },
        (None, Some(c), _, _) => NodeMode::Active {
            connect_addr: c.clone(),
            reconnect_secs: args.reconnect,
        },
        _ => anyhow::bail!(
            "specify --listen/-l <port> or --connect/-c <ip:port>, or --rehost <ip> with --report <port>"
        ),
    };

    let domain = resolve_tls_domain(&args.domain, args.connect.as_deref());
    let proxy = UpstreamProxy::from_cli_options(
        &args.socks5_proxy,
        &args.socks5_proxyu,
        &args.socks5_proxyp,
        &args.http_proxy,
    );

    let upstream = EndpointConfig {
        wire_mode: WireMode::parse(&args.up),
        tls_enable: args.tls_enable || WireMode::implies_tls(&args.up),
        domain: domain.clone(),
        secret: secret.clone(),
        proxy,
        ws_path: args.ws_path.clone(),
        tls_cert_path: args.tls_cert.clone(),
        tls_key_path: args.tls_key.clone(),
        tls_pin_sha256: args.tls_pin_sha256.clone(),
        ..Default::default()
    };
    let downstream = EndpointConfig {
        wire_mode: WireMode::parse(&args.down),
        tls_enable: args.tls_enable || WireMode::implies_tls(&args.down),
        domain,
        secret,
        proxy: UpstreamProxy::Direct,
        ws_path: args.ws_path,
        tls_cert_path: args.tls_cert,
        tls_key_path: args.tls_key,
        tls_pin_sha256: None,
        ..Default::default()
    };

    let mut upstream = upstream;
    let mut downstream = downstream;
    let mut node_bundle = None;
    if args.node_bundle.is_some() || args.enroll_token_file.is_some() {
        let identity = undertow_node::fleet::load_or_init_identity(
            args.id_file.as_deref(),
            &undertow_core::generate_node_uuid(),
        )?;
        let mut trust_roots = undertow_node::fleet::parse_trust_roots_hex(&args.trust_roots)?;
        if let Some(pk) = server_pubkey {
            if !trust_roots.contains(&pk) {
                trust_roots.push(pk);
            }
        }
        if let Some(rf) = args.rotation_file.as_deref() {
            undertow_node::fleet::merge_rotation_file(rf, &mut trust_roots)?;
        }
        let mut enroll_ep = upstream.clone();
        enroll_ep.handshake_auth.trust_roots = trust_roots.clone();
        enroll_ep.handshake_auth.expected_peer_pubkey = server_pubkey;

        let connect_hint = args.connect.as_deref().map(str::to_string);
        let enrolled = undertow_node::fleet::load_or_enroll_bundle(
            args.node_bundle.as_deref(),
            args.enroll_token_file.as_deref(),
            args.id_file.as_deref(),
            connect_hint.as_deref(),
            &enroll_ep,
            &identity,
        )
        .await?;
        if let Some(bundle) = enrolled {
            let rev_path = args.revocation_file.clone().or_else(|| {
                undertow_node::fleet::default_revocation_path(
                    args.node_bundle.as_deref(),
                    args.id_file.as_deref(),
                )
            });
            let rev_src = undertow_node::fleet::load_revocation_source(rev_path.as_deref())?;
            undertow_node::fleet::apply_bundle_to_endpoints(
                &bundle,
                &mut upstream,
                &mut downstream,
                trust_roots,
                rev_src,
                args.allow_legacy_psk,
            );
            node_bundle = Some(bundle);
        }
    }

    if args.tls_webpki {
        args.tls_enable = true;
    }
    upstream.tls_webpki = args.tls_webpki;
    downstream.tls_webpki = args.tls_webpki;
    let profile_opt = match args.profile.as_deref() {
        Some(spec) => Some(
            undertow_transport::profile::WireProfile::resolve(spec)
                .map_err(|e| anyhow::anyhow!("invalid --profile: {e}"))?,
        ),
        None => toml_cfg.as_ref().and_then(|tc| tc.profile.clone()),
    };
    if let Some(prof) = profile_opt {
        let legacy_ok = args.allow_legacy_psk && node_bundle.is_none();
        undertow_node::fleet::apply_profile_to_endpoints(
            &mut upstream,
            &mut downstream,
            prof.clone(),
            legacy_ok,
        )?;
        let use_webpki = args.tls_webpki || prof.tls_webpki;
        upstream.tls_webpki = use_webpki;
        downstream.tls_webpki = use_webpki;
        upstream.tls_enable = args.tls_enable || use_webpki;
        downstream.tls_enable = args.tls_enable || use_webpki;
    }

    let mut config = NodeConfig::basic(mode, upstream, downstream);
    if let Some(bundle) = &node_bundle {
        if config.server_pubkey.is_none() {
            config.server_pubkey = Some(bundle.cert.issuer_pub);
        }
    }
    config.initial_memo = args.memo;
    config.reuse_host = (!args.rehost.is_empty()).then_some(args.rehost);
    config.report_port = (!args.report.is_empty()).then_some(args.report);
    config.charset = args.charset;
    config.id_file = args.id_file;
    config.server_pubkey = server_pubkey;
    config.heartbeat_timeout_secs = args.heartbeat_timeout;
    let mut sandbox = NodeSandboxPolicy {
        disable_shell: args.disable_shell,
        disable_ssh: args.disable_ssh,
        disable_file: args.disable_file,
        file_root: args.file_root,
        deny_private_targets: args.deny_private_targets,
        allow_cidrs,
    };
    if let Some(rt) = &args.role_template {
        let toml_sb = toml_cfg.as_ref().and_then(|t| t.sandbox.as_ref());
        match rt.as_str() {
            "relay-edge" => {
                if !has("disable-shell") && toml_sb.and_then(|s| s.disable_shell).is_none() {
                    sandbox.disable_shell = true;
                }
                if !has("disable-file") && toml_sb.and_then(|s| s.disable_file).is_none() {
                    sandbox.disable_file = true;
                }
            }
            "internal-node" => {
                if !has("disable-shell") && toml_sb.and_then(|s| s.disable_shell).is_none() {
                    sandbox.disable_shell = true;
                }
            }
            "full" => {}
            other => anyhow::bail!("unknown role template {other:?}"),
        }
    }
    config.sandbox = sandbox;

    let handle = spawn_node(config).await.context("failed to spawn node")?;
    if let Some(addr) = handle.listen_addr() {
        println!("node listening on {addr}");
    }
    tracing::info!(uuid = %handle.uuid(), "node started");

    let ctx = handle.context();
    tokio::select! {
        res = handle.wait() => res.context("node runtime failed")?,
        _ = tokio::signal::ctrl_c() => {
            ctx.trigger_shutdown();
        }
    }
    Ok(())
}
