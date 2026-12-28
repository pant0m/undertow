//! Node runtime assembly, lifecycle supervision (signals/TTL/SIGHUP), and daemon entry.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::time::{sleep, timeout};
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};
use undertow_transport::parse_ed25519_pubkey_hex;

use crate::cli::{resolve_secret, NodeArgs};
use crate::config_file::NodeFileConfig;
#[cfg(unix)]
use crate::config_file::load_node_config_file;
use crate::daemon::{
    acquire_pid_lock, cleanup_files, daemon_status, default_log_file, default_pid_file,
    spawn_daemon_child, stop_daemon, write_ready_file, DaemonLock,
};
use crate::log_file::{init_file_subscriber, LogLevelReload};
use crate::{spawn_node, IpCidr, NodeConfig, NodeMode, NodeSandboxPolicy};
use undertow_core::resolve_tls_domain;

pub async fn build_node_config(
    mut args: NodeArgs,
    toml_cfg: Option<NodeFileConfig>,
    explicit: &BTreeSet<String>,
) -> Result<NodeConfig> {
    let has = |k: &str| explicit.contains(k);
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

    let mut mode = match (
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
    let proxy = if !args.proxy.trim().is_empty() {
        UpstreamProxy::parse_spec(&args.proxy)
            .map_err(|e| anyhow::anyhow!("invalid --proxy spec: {e}"))?
    } else {
        UpstreamProxy::from_cli_options(
            &args.socks5_proxy,
            &args.socks5_proxyu,
            &args.socks5_proxyp,
            &args.http_proxy,
        )
    };

    let upstream = EndpointConfig {
        wire_mode: WireMode::parse(&args.up),
        tls_enable: args.tls_enable || WireMode::implies_tls(&args.up),
        domain: domain.clone(),
        secret: secret.clone(),
        proxy,
        ws_path: args.ws_path.clone(),
        dns_zone: args.dns_zone.clone(),
        tls_cert_path: args.tls_cert.clone(),
        tls_key_path: args.tls_key.clone(),
        tls_pin_sha256: args.tls_pin_sha256.clone(),
        ..Default::default()
    };
    let downstream = EndpointConfig {
        wire_mode: WireMode::parse(&args.down),
        tls_enable: resolve_downstream_tls(&args.up, &args.down, args.tls_enable, args.down_tls),
        domain,
        secret,
        proxy: UpstreamProxy::Direct,
        ws_path: args.ws_path,
        dns_zone: args.dns_zone,
        tls_cert_path: args.tls_cert,
        tls_key_path: args.tls_key,
        tls_pin_sha256: None,
        ..Default::default()
    };

    let mut upstream = upstream;
    upstream.connect_endpoints = args.connect_endpoints.clone();
    if let Some(ss) = args.staging_suffix.as_deref() {
        undertow_core::set_staging_suffix_override(ss).map_err(anyhow::Error::msg)?;
    }
    let mut downstream = downstream;
    let mut node_bundle = None;
    if args.node_bundle.is_some() || args.enroll_token_file.is_some() {
        let identity = crate::fleet::load_or_init_identity(
            args.id_file.as_deref(),
            &undertow_core::generate_node_uuid(),
        )?;
        let mut trust_roots = crate::fleet::parse_trust_roots_hex(&args.trust_roots)?;
        if let Some(pk) = server_pubkey {
            if !trust_roots.contains(&pk) {
                trust_roots.push(pk);
            }
        }
        if let Some(rf) = args.rotation_file.as_deref() {
            crate::fleet::merge_rotation_file(rf, &mut trust_roots)?;
        }
        let mut enroll_ep = upstream.clone();
        enroll_ep.handshake_auth.trust_roots = trust_roots.clone();
        enroll_ep.handshake_auth.expected_peer_pubkey = server_pubkey;

        let connect_hint = args.connect.as_deref().map(str::to_string);
        let enrolled = crate::fleet::load_or_enroll_bundle(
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
                crate::fleet::default_revocation_path(
                    args.node_bundle.as_deref(),
                    args.id_file.as_deref(),
                )
            });
            let rev_src = crate::fleet::load_revocation_source(rev_path.as_deref())?;
            crate::fleet::apply_bundle_to_endpoints(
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
        crate::fleet::apply_profile_to_endpoints(
            &mut upstream,
            &mut downstream,
            prof.clone(),
            legacy_ok,
        )?;
        let use_webpki = args.tls_webpki || prof.tls_webpki;
        upstream.tls_webpki = use_webpki;
        downstream.tls_webpki = use_webpki;
        upstream.tls_enable = args.tls_enable || use_webpki;
        downstream.tls_enable = args.down_tls.unwrap_or(args.tls_enable || use_webpki);
    }

    if (args.daemon || args.daemon_child) && !explicit.contains("reconnect") {
        if let NodeMode::Active { reconnect_secs, .. } = &mut mode {
            if *reconnect_secs == 0 {
                *reconnect_secs = 3;
            }
        }
    }
    if let NodeMode::Active { reconnect_secs, .. } = &mode {
        if *reconnect_secs > 0 && upstream.reconnect_backoff_max_secs == 0 {
            upstream.reconnect_backoff_max_secs = 30;
        }
    }
    if let Some(lc) = toml_cfg.as_ref().and_then(|t| t.lifecycle.as_ref()) {
        if let Some(max_s) = lc.reconnect_max_secs {
            upstream.reconnect_backoff_max_secs = max_s;
        }
        upstream.reconnect_max_retries = lc.max_retries.unwrap_or(0);
        let rmode = lc
            .restore_listeners
            .as_deref()
            .and_then(undertow_transport::lifecycle::RestoreMode::parse)
            .unwrap_or_default();
        downstream.restore_listeners = rmode;
        let state_path = lc.state_file.clone().or_else(|| {
            default_pid_file(
                args.pid_file.as_deref(),
                args.id_file.as_deref(),
                args.config.as_deref(),
            )
            .map(|p| p.with_extension("state"))
        });
        upstream.state_file = state_path.clone();
        downstream.state_file = state_path;
        upstream.restore_grants_file = lc.restore_grants_file.clone();
        downstream.restore_grants_file = lc.restore_grants_file.clone();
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

    Ok(config)
}

fn resolve_daemon_paths(
    args: &NodeArgs,
    toml_cfg: Option<&NodeFileConfig>,
) -> (Option<PathBuf>, Option<PathBuf>, u64, usize, String) {
    let dm = toml_cfg.and_then(|t| t.daemon.as_ref());
    let pid_file = default_pid_file(
        args.pid_file.as_deref(),
        args.id_file.as_deref(),
        args.config.as_deref(),
    );
    let log_file = default_log_file(
        pid_file.as_deref(),
        args.log_file
            .as_deref()
            .or(dm.and_then(|d| d.log_file.as_deref())),
    );
    let max_mb = dm.and_then(|d| d.log_max_size_mb).unwrap_or(20);
    let keep = dm.and_then(|d| d.log_rotate_keep).unwrap_or(5);
    let level = args
        .log_level
        .clone()
        .or_else(|| dm.and_then(|d| d.log_level.clone()))
        .unwrap_or_else(|| "info".to_string());
    (pid_file, log_file, max_mb, keep, level)
}

/// Synchronous binary entry shared by `undertow-node` `main.rs` and tests.
pub fn binary_entry() -> Result<()> {
    let raw_os: Vec<OsString> = std::env::args_os().collect();
    let loaded = crate::cli::parse_loaded_args(raw_os.clone())?;
    let args = loaded.args;
    if let Some(id_path) = args.init_identity.as_deref() {
        let hint = undertow_core::generate_node_uuid();
        let kp = crate::fleet::load_or_init_identity(Some(id_path), &hint)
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
    let toml_cfg = loaded.toml_cfg;
    let explicit = loaded.explicit;
    let (pid_file, log_file, max_mb, keep, level) = resolve_daemon_paths(&args, toml_cfg.as_ref());

    let wants_control = args.status || args.stop || args.cleanup;
    if wants_control {
        if args.daemon || args.daemon_child {
            bail!("--status/--stop/--cleanup cannot be combined with --daemon");
        }
        let Some(pf) = pid_file.as_deref() else {
            bail!("--pid-file <path> (or --id-file/--config to derive one) is required");
        };
        if args.status {
            let st = daemon_status(pf);
            println!("{}", st.message);
            std::process::exit(if st.running { 0 } else { 1 });
        }
        if args.stop {
            let msg = stop_daemon(pf, 5).map_err(anyhow::Error::msg)?;
            println!("[*] {msg}");
            return Ok(());
        }
        // --cleanup
        if daemon_status(pf).running {
            let msg = stop_daemon(pf, 5).map_err(anyhow::Error::msg)?;
            println!("[*] {msg}");
        }
        let state_file = toml_cfg
            .as_ref()
            .and_then(|t| t.lifecycle.as_ref())
            .and_then(|l| l.state_file.clone())
            .or_else(|| Some(pf.with_extension("state")));
        let removed = cleanup_files(
            pf,
            log_file.as_deref(),
            state_file.as_deref(),
            args.id_file.as_deref(),
            args.node_bundle.as_deref(),
            args.cleanup_secrets,
        );
        println!("[*] cleanup complete ({} files removed)", removed.len());
        return Ok(());
    }

    // Parent re-exec mode: spawn detached child and return.
    if args.daemon && !args.daemon_child {
        let Some(pf) = pid_file.as_deref() else {
            bail!("--daemon requires --pid-file (or --id-file/--config to derive a PID file path)");
        };
        if !args.secret.is_empty()
            || explicit_flag_present(&raw_os, "-s", "--secret", "--socks5-proxyp")
        {
            bail!(
                "plaintext -s/--secret/--socks5-proxyp on command line is forbidden in --daemon mode; use --secret-file or TOML"
            );
        }
        let raw_strings: Vec<String> = raw_os
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let child_pid =
            spawn_daemon_child(raw_strings, pf, log_file.as_deref()).map_err(anyhow::Error::msg)?;
        println!("[*] node daemon started in background (pid {child_pid})");
        return Ok(());
    }

    if args.daemon_child {
        // Detached daemon child: setsid BEFORE creating Tokio runtime threads.
        crate::daemon::detach_session();
        let Some(pf) = pid_file.clone() else {
            write_ready_file(
                args.daemon_ready_file.as_deref(),
                "err:missing pid file in daemon child",
            );
            bail!("daemon child missing pid file");
        };
        let lock = match acquire_pid_lock(&pf) {
            Ok(l) => l,
            Err(e) => {
                write_ready_file(args.daemon_ready_file.as_deref(), &format!("err:{e}"));
                return Err(anyhow::anyhow!(e));
            }
        };
        let reload = if let Some(lp) = &log_file {
            Some(init_file_subscriber(lp, &level, max_mb, keep)?)
        } else {
            Some(init_stderr_subscriber(&level))
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()?;
        let ready_for_child = args.daemon_ready_file.clone();
        return rt.block_on(run_configured(
            args,
            toml_cfg,
            explicit,
            Some((lock, ready_for_child)),
            reload,
        ));
    }

    // Normal foreground mode.
    let reload = Some(init_stderr_subscriber(
        args.log_level.as_deref().unwrap_or("warn"),
    ));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()?;
    rt.block_on(run_configured(args, toml_cfg, explicit, None, reload))
}

fn explicit_flag_present(raw_os: &[OsString], a: &str, b: &str, c: &str) -> bool {
    raw_os.iter().skip(1).any(|s| {
        let t = s.to_string_lossy();
        let name = t.split('=').next().unwrap_or("");
        name == a || name == b || name == c
    })
}

fn init_stderr_subscriber(level: &str) -> LogLevelReload {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let filter = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| tracing_subscriber::EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| {
            tracing_subscriber::EnvFilter::try_new(level)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"))
        });
    let (layer, handle) = tracing_subscriber::reload::Layer::new(filter);
    tracing_subscriber::registry()
        .with(layer)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();
    handle
}

pub async fn run_configured(
    args: NodeArgs,
    toml_cfg: Option<NodeFileConfig>,
    explicit: BTreeSet<String>,
    daemon_guard: Option<(DaemonLock, Option<PathBuf>)>,
    reload_handle: Option<LogLevelReload>,
) -> Result<()> {
    let mut ready_file = daemon_guard.as_ref().and_then(|(_, rf)| rf.clone());
    let res = run_inner(args, toml_cfg, explicit, reload_handle, &mut ready_file).await;
    if let Err(e) = &res {
        if let Some(rf) = ready_file.take() {
            write_ready_file(Some(&rf), &format!("err:{e:#}"));
        }
    }
    // `daemon_guard` drops here, releasing flock and removing pid file cleanly.
    drop(daemon_guard);
    res
}

async fn run_inner(
    args: NodeArgs,
    toml_cfg: Option<NodeFileConfig>,
    explicit: BTreeSet<String>,
    reload_handle: Option<LogLevelReload>,
    ready_file: &mut Option<PathBuf>,
) -> Result<()> {
    #[cfg(not(unix))]
    let _ = &reload_handle;
    let ttl_secs = toml_cfg
        .as_ref()
        .and_then(|t| t.lifecycle.as_ref())
        .and_then(|l| l.ttl_secs)
        .unwrap_or(0);
    #[cfg(unix)]
    let cfg_path_for_sighup = args.config.clone();
    let is_daemon = args.daemon || args.daemon_child;
    let ready_file_arg = args.daemon_ready_file.clone();
    #[cfg(unix)]
    let default_level_for_sighup = args
        .log_level
        .clone()
        .or_else(|| {
            toml_cfg
                .as_ref()
                .and_then(|t| t.daemon.as_ref())
                .and_then(|d| d.log_level.clone())
        })
        .unwrap_or_else(|| "info".to_string());
    let config = build_node_config(args, toml_cfg, &explicit).await?;
    let handle = spawn_node(config).await.context("failed to spawn node")?;
    if let Some(addr) = handle.listen_addr() {
        println!("node listening on {addr}");
    }
    tracing::info!(uuid = %handle.uuid(), "node started");

    if is_daemon {
        let pid = std::process::id();
        if let Some(rf) = ready_file.take() {
            write_ready_file(Some(&rf), &format!("ok:{pid}"));
        } else {
            write_ready_file(ready_file_arg.as_deref(), &format!("ok:{pid}"));
        }
    }

    let ctx = handle.context();
    // SIGHUP transactional reload (Unix): parse fresh TOML; if invalid keep previous config.
    #[cfg(unix)]
    let sighup_task = {
        let cfg_path = cfg_path_for_sighup;
        let default_level = default_level_for_sighup;
        let rh = reload_handle.clone();
        tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while sig.recv().await.is_some() {
                let Some(path) = &cfg_path else {
                    tracing::debug!("SIGHUP received without --config file; log level unchanged");
                    continue;
                };
                match load_node_config_file(path) {
                    Ok(tc) => {
                        let new_level = tc
                            .daemon
                            .as_ref()
                            .and_then(|d| d.log_level.clone())
                            .unwrap_or_else(|| default_level.clone());
                        if let Ok(f) = tracing_subscriber::EnvFilter::try_new(&new_level) {
                            if let Some(h) = &rh {
                                if let Err(e) = h.reload(f) {
                                    tracing::warn!(error = %e, "failed to apply reloaded log filter");
                                } else {
                                    tracing::info!(level = %new_level, "SIGHUP reloaded log level");
                                }
                            }
                        } else {
                            tracing::warn!(
                                "SIGHUP ignored invalid log_level in TOML; keeping old level"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "SIGHUP config parse failed; keeping previous config");
                    }
                }
            }
        })
    };

    let mut wait_fut = std::pin::pin!(handle.wait());

    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let mut exit_err: Option<anyhow::Error> = None;

    tokio::select! {
        res = &mut wait_fut => {
            if let Err(e) = res {
                if !ctx.is_shutting_down() {
                    tracing::error!(error = %e, "node runtime exited with error");
                    exit_err = Some(e.into());
                }
            }
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("SIGINT received; shutting down node gracefully");
            ctx.trigger_shutdown();
            let _ = timeout(Duration::from_secs(5), &mut wait_fut).await;
        }
        _ = async {
            #[cfg(unix)]
            {
                sigterm.recv().await;
            }
            #[cfg(not(unix))]
            {
                std::future::pending::<()>().await;
            }
        } => {
            tracing::info!("SIGTERM received; shutting down node gracefully");
            ctx.trigger_shutdown();
            let _ = timeout(Duration::from_secs(5), &mut wait_fut).await;
        }
        _ = sleep(Duration::from_secs(ttl_secs)), if ttl_secs > 0 => {
            tracing::info!(ttl_secs, "node lifecycle TTL expired; shutting down");
            ctx.trigger_shutdown();
            let _ = timeout(Duration::from_secs(5), &mut wait_fut).await;
        }
    }

    #[cfg(unix)]
    sighup_task.abort();
    if let Some(e) = exit_err {
        return Err(e);
    }
    Ok(())
}

pub(crate) fn resolve_downstream_tls(
    up: &str,
    down: &str,
    tls_enable: bool,
    down_tls: Option<bool>,
) -> bool {
    match down_tls {
        Some(v) => v,
        None => {
            WireMode::implies_tls(down)
                || (tls_enable && WireMode::parse(up) == WireMode::parse(down))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_downstream_tls;

    #[test]
    fn downstream_tls_does_not_leak_from_wss_or_grpcs_to_raw_cascade() {
        assert!(!resolve_downstream_tls("ws", "raw", true, None));
        assert!(!resolve_downstream_tls("wss", "raw", true, None));
        assert!(!resolve_downstream_tls("grpc", "raw", true, None));
        assert!(!resolve_downstream_tls("grpcs", "raw", true, None));
        // Homogeneous raw+TLS or explicit downstream TLS still enables TLS.
        assert!(resolve_downstream_tls("raw", "raw", true, None));
        assert!(resolve_downstream_tls("ws", "wss", false, None));
        assert!(resolve_downstream_tls("ws", "raw", false, Some(true)));
        assert!(!resolve_downstream_tls("raw", "wss", true, Some(false)));
    }
}
