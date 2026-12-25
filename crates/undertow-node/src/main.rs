use anyhow::{Context, Result};
use clap::Parser;
use undertow_core::normalize_cli_flags;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};

#[derive(Debug, Parser)]
#[command(
    name = "undertow-node",
    about = "Undertow multi-hop network relay node"
)]
struct NodeArgs {
    /// Shared secret for frame encryption and pre-authentication
    #[arg(short = 's', long = "secret", default_value = "")]
    secret: String,

    /// Passive listen port or ip:port
    #[arg(short = 'l', long = "listen")]
    listen: Option<String>,

    /// Upstream peer address (ip:port) for active connection
    #[arg(short = 'c', long = "connect")]
    connect: Option<String>,

    /// Reconnect interval in seconds when actively connecting (0 disables reconnect)
    #[arg(long = "reconnect", default_value_t = 0)]
    reconnect: u64,

    /// Enable TLS transport on both upstream and downstream links
    #[arg(long = "tls-enable", default_value_t = false)]
    tls_enable: bool,

    /// Upstream transport mode: raw, ws or http
    #[arg(long = "up", default_value = "raw")]
    up: String,

    /// Downstream transport mode: raw, ws or http
    #[arg(long = "down", default_value = "raw")]
    down: String,

    /// SNI domain name for TLS
    #[arg(long = "domain", default_value = "")]
    domain: String,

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

    /// Character set compatibility flag (utf-8 or gbk; accepted for parity)
    #[arg(long = "cs", default_value = "utf-8")]
    charset: String,

    /// Initial memo to report to the controller
    #[arg(long = "memo", default_value = "")]
    memo: String,
}

fn proxy_from_args(socks: &str, user: &str, pass: &str, http: &str) -> UpstreamProxy {
    if !socks.is_empty() {
        UpstreamProxy::Socks5 {
            proxy_addr: socks.to_string(),
            username: user.to_string(),
            password: pass.to_string(),
        }
    } else if !http.is_empty() {
        UpstreamProxy::HttpConnect {
            proxy_addr: http.to_string(),
        }
    } else {
        UpstreamProxy::Direct
    }
}

fn host_from_addr(addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once(']') {
            return h.to_string();
        }
    }
    addr.rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| addr.to_string())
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

    let args = NodeArgs::parse_from(normalize_cli_flags(std::env::args()));

    if args.charset != "utf-8" && args.charset != "gbk" {
        anyhow::bail!("charset must be 'utf-8' or 'gbk'");
    }

    let mode = match (&args.listen, &args.connect, args.rehost.is_empty(), args.report.is_empty()) {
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

    let domain = if !args.domain.is_empty() {
        args.domain.clone()
    } else if let Some(c) = &args.connect {
        host_from_addr(c)
    } else {
        "localhost".to_string()
    };
    let proxy = proxy_from_args(
        &args.socks5_proxy,
        &args.socks5_proxyu,
        &args.socks5_proxyp,
        &args.http_proxy,
    );

    let upstream = EndpointConfig {
        wire_mode: WireMode::parse(&args.up),
        tls_enable: args.tls_enable,
        domain: domain.clone(),
        secret: args.secret.clone(),
        proxy,
    };
    let downstream = EndpointConfig {
        wire_mode: WireMode::parse(&args.down),
        tls_enable: args.tls_enable,
        domain,
        secret: args.secret,
        proxy: UpstreamProxy::Direct,
    };

    let config = NodeConfig {
        mode,
        upstream,
        downstream,
        initial_memo: args.memo,
        reuse_host: if args.rehost.is_empty() {
            None
        } else {
            Some(args.rehost.clone())
        },
        report_port: if args.report.is_empty() {
            None
        } else {
            Some(args.report.clone())
        },
        charset: args.charset.clone(),
    };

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
