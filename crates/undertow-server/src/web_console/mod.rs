//! Undertow V4 Web Admin & Monitoring Console (`--web-console`, `--web-manage`, `--web-allow-exec`).
//!
//! Enforced security invariants:
//! - Default `--web-console` stays strictly read-only (`405` on all non-login mutating methods).
//! - Non-loopback binds REQUIRE either native TLS (`--web-tls-cert`/`--web-tls-key`) or an
//!   explicit trusted local reverse proxy (`--web-trusted-proxy` + `--web-public-origin https://...`).
//! - Shared `web.token` fallback (when `operators.toml` is unset) ALWAYS maps to read-only `viewer`.
//! - Static tokens are NEVER placed in cookies; login issues ephemeral 256-bit random SIDs + CSRF tokens.
//! - Strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'`), zero inline scripts/styles.

mod api_allowlist;
mod api_cascade;
mod api_files;
mod api_fleet;
mod api_memo;
mod api_read;
mod api_revocations;
mod api_terminal;
mod api_tunnels;
mod assets;
mod auth;
mod error;
mod events;
mod legacy;
pub mod origin;
pub mod policy;
mod runtime;
mod sessions;
mod state;
mod views;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Result};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use undertow_transport::{read_private_secret, tls::build_server_tls_config, write_private_file};

use crate::app::Controller;
use crate::operators::OperatorRegistry;
use crate::web_console::api_files::FileJobStore;
use crate::web_console::origin::OriginPolicy;
pub use crate::web_console::policy::WebConsoleMode;
use crate::web_console::sessions::{
    random_hex_32, IdempotencyStore, LoginRateLimiter, OneTimeDeliveryStore, SessionStore,
};
use crate::web_console::state::WebState;
use crate::web_console::views::NodeObservationStore;

const DEFAULT_STAGING_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

/// Legacy 3-field configuration kept for backward compatibility with existing callers/tests.
#[derive(Debug, Clone)]
pub struct WebConsoleConfig {
    pub bind: SocketAddr,
    pub token_file: Option<PathBuf>,
    pub allow_non_loopback: bool,
}

impl Default for WebConsoleConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 7070),
            token_file: None,
            allow_non_loopback: false,
        }
    }
}

/// Full V4 web console configuration supporting progressive modes, RBAC, HTTPS/proxy, and staging.
#[derive(Clone)]
pub struct WebConsoleOptions {
    pub bind: SocketAddr,
    pub mode: WebConsoleMode,
    pub token_file: Option<PathBuf>,
    pub operators: Option<OperatorRegistry>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub trusted_proxy: bool,
    pub public_origin: Option<String>,
    pub file_root: Option<PathBuf>,
    pub staging_dir: Option<PathBuf>,
    pub staging_max_bytes: u64,
}

impl WebConsoleOptions {
    pub fn monitor(bind: SocketAddr, token_file: Option<PathBuf>) -> Self {
        Self {
            bind,
            mode: WebConsoleMode::Monitor,
            token_file,
            operators: None,
            tls_cert: None,
            tls_key: None,
            trusted_proxy: false,
            public_origin: None,
            file_root: None,
            staging_dir: None,
            staging_max_bytes: DEFAULT_STAGING_MAX_BYTES,
        }
    }
}

pub struct WebConsoleHandle {
    pub local_addr: SocketAddr,
    pub token_file: Option<PathBuf>,
    pub session_token: String,
    pub mode: WebConsoleMode,
    pub is_https: bool,
    task: JoinHandle<()>,
}

impl Drop for WebConsoleHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn spawn_web_console(
    controller: Controller,
    cfg: WebConsoleConfig,
) -> Result<WebConsoleHandle> {
    if !cfg.bind.ip().is_loopback() {
        bail!(
            "web console binds loopback-only without HTTPS (got {}); configure --web-tls-cert/--web-tls-key or --web-trusted-proxy with --web-public-origin https://...",
            cfg.bind.ip()
        );
    }
    let _ = cfg.allow_non_loopback;
    spawn_web_console_v4(controller, WebConsoleOptions::monitor(cfg.bind, cfg.token_file)).await
}

pub async fn spawn_web_console_v4(
    controller: Controller,
    opts: WebConsoleOptions,
) -> Result<WebConsoleHandle> {
    let has_tls = match (&opts.tls_cert, &opts.tls_key) {
        (Some(_), Some(_)) => true,
        (None, None) => false,
        _ => bail!("--web-tls-cert and --web-tls-key must be specified together"),
    };

    if opts.trusted_proxy && opts.public_origin.is_none() {
        bail!("--web-trusted-proxy requires an explicit --web-public-origin https://...");
    }

    // Locked A2: Refuse plaintext non-loopback in ALL modes.
    if !opts.bind.ip().is_loopback() && !has_tls && !opts.trusted_proxy {
        bail!(
            "refusing plaintext non-loopback web console on {}: provide --web-tls-cert/--web-tls-key or --web-trusted-proxy with --web-public-origin https://...",
            opts.bind
        );
    }

    let tls_acceptor = if let (Some(cp), Some(kp)) = (&opts.tls_cert, &opts.tls_key) {
        let srv_cfg = build_server_tls_config(
            &opts.bind.ip().to_string(),
            Some(cp),
            Some(kp),
            &[b"http/1.1"],
        )
        .map_err(|e| anyhow::anyhow!("web TLS setup failed: {e}"))?;
        Some(TlsAcceptor::from(srv_cfg))
    } else {
        None
    };

    let token_file = opts.token_file.clone();
    let fallback_token = if let Some(tf) = &token_file {
        if tf.exists() {
            let t = read_private_secret(tf).map_err(|e| anyhow::anyhow!(e))?;
            if t.trim().is_empty() {
                bail!("web console token file {} is empty", tf.display());
            }
            t.trim().to_string()
        } else {
            let t = random_hex_32()?;
            write_private_file(tf, format!("{t}\n").as_bytes()).map_err(|e| anyhow::anyhow!(e))?;
            t
        }
    } else {
        random_hex_32()?
    };

    let listener = TcpListener::bind(opts.bind).await?;
    let local_addr = listener.local_addr()?;
    let origin = OriginPolicy::validate_and_build(
        local_addr,
        has_tls,
        opts.trusted_proxy,
        opts.public_origin.clone(),
    )?;

    let instance_id = format!("ut_{}", &random_hex_32()?[..12]);
    let staging_dir = opts.staging_dir.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("undertow-web-staging-{}", std::process::id()))
    });

    let state = Arc::new(WebState {
        controller,
        mode: opts.mode,
        origin,
        operators: opts.operators,
        fallback_token: fallback_token.clone(),
        sessions: SessionStore::default(),
        rate_limiter: LoginRateLimiter::default(),
        idempotency: IdempotencyStore::default(),
        deliveries: OneTimeDeliveryStore::default(),
        observations: NodeObservationStore::default(),
        file_jobs: FileJobStore::default(),
        instance_id,
        file_root: opts.file_root,
        staging_dir,
        staging_max_bytes: opts.staging_max_bytes.max(1024 * 1024),
        event_rev: std::sync::atomic::AtomicU64::new(1),
    });

    let router = runtime::build_router(state.clone());
    let task = runtime::spawn_http_server(listener, router, state, tls_acceptor);

    Ok(WebConsoleHandle {
        local_addr,
        token_file,
        session_token: fallback_token,
        mode: opts.mode,
        is_https: has_tls,
        task,
    })
}

pub fn default_web_token_file(
    explicit: Option<&Path>,
    id_file: Option<&Path>,
    control_socket: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    for anchor in [id_file, control_socket].into_iter().flatten() {
        if let Some(dir) = anchor.parent().filter(|d| !d.as_os_str().is_empty()) {
            return Some(dir.join("web.token"));
        }
    }
    Some(PathBuf::from("web.token"))
}

/// CLI helper that resolves progressive mode gating (`--web-console` / `--web-manage` / `--web-allow-exec`)
/// and starts the web console without inflating `main.rs`.
pub async fn spawn_web_console_from_cli(
    controller: Controller,
    args: &crate::cli::CliArgs,
    explicit_flags: &std::collections::BTreeSet<String>,
    operators: Option<OperatorRegistry>,
) -> Result<Option<WebConsoleHandle>> {
    if args.web_allow_exec && !args.web_manage {
        bail!("--web-allow-exec requires explicit --web-manage");
    }
    if explicit_flags.contains("web-console") && explicit_flags.contains("web-manage") {
        bail!("conflicting flags: specify either --web-console (read-only) or --web-manage (read/write), not both");
    }

    let enabled = args.web_console
        || args.web_manage
        || explicit_flags.contains("web-bind");
    if !enabled {
        return Ok(None);
    }

    let mode = if args.web_allow_exec {
        WebConsoleMode::ManageExec
    } else if args.web_manage {
        WebConsoleMode::Manage
    } else {
        WebConsoleMode::Monitor
    };

    let bind: SocketAddr = args
        .web_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid --web-bind {:?}: {e}", args.web_bind))?;
    let token_file = default_web_token_file(
        args.web_token_file.as_deref(),
        args.id_file.as_deref(),
        args.control_socket.as_deref(),
    );

    if mode.allows_manage() && operators.is_none() {
        eprintln!(
            "[!] --web-manage enabled without --operators-file: shared web.token is restricted to read-only viewer."
        );
        eprintln!(
            "[!] To enable named admin management, run: undertow-server operator-token --name admin --role admin --out admin.token"
        );
    }

    let handle = spawn_web_console_v4(
        controller,
        WebConsoleOptions {
            bind,
            mode,
            token_file,
            operators,
            tls_cert: args.web_tls_cert.clone(),
            tls_key: args.web_tls_key.clone(),
            trusted_proxy: args.web_trusted_proxy,
            public_origin: args.web_public_origin.clone(),
            file_root: args.web_file_root.clone(),
            staging_dir: None,
            staging_max_bytes: DEFAULT_STAGING_MAX_BYTES,
        },
    )
    .await?;

    let scheme = if handle.is_https { "https" } else { "http" };
    println!(
        "[*] web console ({}) listening on {}://{} (token: {} mode 0600)",
        handle.mode.as_str(),
        scheme,
        handle.local_addr,
        handle
            .token_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<in-memory>".into())
    );
    Ok(Some(handle))
}
