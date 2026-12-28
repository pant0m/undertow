//! Zero-friction `undertow-server init` generator and default `server.toml` auto-discovery.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use undertow_transport::{fill_random, write_private_file, IdentityKeyPair};

use crate::cli::InitCliArgs;
use crate::operators::OperatorRegistry;

pub const DEFAULT_DATA_DIR: &str = "undertow-data";
pub const DEFAULT_CONFIG_FILENAME: &str = "server.toml";

/// Auto-discovers a default `server.toml` when the user invokes `undertow-server` with no
/// explicit `--config`, `-l/--listen`, `-c/--connect`, or subcommand.
///
/// Precedence:
/// 1. `UNDERTOW_CONFIG` environment variable (if set and non-empty; errors if missing/invalid)
/// 2. `./server.toml`
/// 3. `./undertow-data/server.toml`
pub fn discover_default_config() -> Result<Option<PathBuf>> {
    if let Some(env_val) = std::env::var_os("UNDERTOW_CONFIG") {
        if !env_val.is_empty() {
            let p = PathBuf::from(env_val);
            if !p.exists() {
                bail!(
                    "UNDERTOW_CONFIG points to non-existent file: {}",
                    p.display()
                );
            }
            return Ok(Some(p));
        }
    }
    let cwd_cfg = PathBuf::from(DEFAULT_CONFIG_FILENAME);
    if cwd_cfg.is_file() {
        return Ok(Some(cwd_cfg));
    }
    let nested_cfg = PathBuf::from(DEFAULT_DATA_DIR).join(DEFAULT_CONFIG_FILENAME);
    if nested_cfg.is_file() {
        return Ok(Some(nested_cfg));
    }
    Ok(None)
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

fn validate_admin_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || name.contains("..")
    {
        bail!("invalid --admin-name {name:?} (use 1..64 ASCII letters, digits, '_', '-', '.')");
    }
    Ok(())
}

fn random_hex_32() -> Result<String> {
    let mut raw = [0u8; 32];
    fill_random(&mut raw).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    Ok(hex::encode(raw))
}

fn toml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}"))
}

fn shell_quote(p: &Path) -> String {
    let s = p.display().to_string();
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
    {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn protocol_summary(down: &str, tls_enable: bool) -> &'static str {
    match (down, tls_enable) {
        ("raw", false) => "raw TCP (V3 证书双向认证 + ChaCha20-Poly1305 AEAD + E2E 加密)",
        ("raw", true) => "raw + TLS 1.3 (TCP 外层 TLS + V3 证书 + E2E 加密)",
        ("ws", false) => "WebSocket over TCP (RFC 6455 + V3 证书 + E2E 加密)",
        ("ws", true) | ("wss", _) => "WSS (WebSocket over TLS 1.3 + V3 证书 + E2E 加密)",
        ("grpc", false) => "gRPC over HTTP/2 h2c (RFC 9113 + V3 证书 + E2E 加密)",
        ("grpc", true) | ("grpcs", _) => {
            "gRPCS (gRPC over HTTP/2 + TLS 1.3 ALPN h2 + V3 证书 + E2E 加密)"
        }
        ("quic", _) => "QUIC over UDP (TLS 1.3 原生多路复用 + V3 证书 + E2E 加密)",
        ("icmp", _) => {
            "ICMP Echo 隧道 (Selective-Repeat ARQ + V3 证书 + Hop AEAD + E2E，服务端需 root)"
        }
        _ => "custom",
    }
}

pub fn run_init(args: &InitCliArgs) -> Result<()> {
    validate_admin_name(&args.admin_name)?;

    let down = args.down.trim().to_ascii_lowercase();
    if !matches!(
        down.as_str(),
        "raw" | "ws" | "wss" | "grpc" | "grpcs" | "quic" | "icmp"
    ) {
        bail!("unsupported --down {down:?} (choose one of: raw, ws, wss, grpc, grpcs, quic, icmp)");
    }
    let tls_enable = if down == "icmp" {
        false
    } else {
        args.tls_enable || matches!(down.as_str(), "wss" | "grpcs" | "quic")
    };

    let web_bind: SocketAddr = args
        .web_bind
        .parse()
        .with_context(|| format!("invalid --web-bind {:?}", args.web_bind))?;
    let has_web_tls = match (&args.web_tls_cert, &args.web_tls_key) {
        (Some(_), Some(_)) => true,
        (None, None) => false,
        _ => bail!("--web-tls-cert and --web-tls-key must be specified together"),
    };
    let public_origin = match args.web_public_origin.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim().trim_end_matches('/').to_ascii_lowercase();
            let rest = trimmed
                .strip_prefix("https://")
                .ok_or_else(|| anyhow::anyhow!("--web-public-origin must start with https://"))?;
            if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
                bail!("--web-public-origin must be a bare origin like https://panel.example.com");
            }
            Some(trimmed)
        }
        None => None,
    };
    if !web_bind.ip().is_loopback() && !has_web_tls && public_origin.is_none() {
        bail!(
            "non-loopback --web-bind {} requires --web-tls-cert/--web-tls-key or --web-public-origin https://...",
            web_bind
        );
    }

    ensure_private_dir(&args.dir)?;
    let cfg_path = args.dir.join(DEFAULT_CONFIG_FILENAME);
    if cfg_path.exists() && !args.force {
        bail!(
            "{} already exists; pass --force to overwrite (existing server.id will be preserved)",
            cfg_path.display()
        );
    }

    // 1. Server Ed25519 root identity (preserved if already present)
    let id_path = args.dir.join("server.id");
    let root = IdentityKeyPair::load_or_generate_file(&id_path)
        .map_err(|e| anyhow::anyhow!("failed to initialize {}: {e}", id_path.display()))?;

    // 2. Named admin login token + strictly isolated proxy allowlist knock API key (0600)
    let admin_tok = random_hex_32()?;
    let admin_proxy_key = random_hex_32()?;
    let tok_file = args.dir.join(format!("{}.token", args.admin_name));
    let key_file = args.dir.join(format!("{}_proxy.key", args.admin_name));
    write_private_file(&tok_file, format!("{admin_tok}\n").as_bytes())
        .map_err(|e| anyhow::anyhow!("write {} failed: {e}", tok_file.display()))?;
    write_private_file(&key_file, format!("{admin_proxy_key}\n").as_bytes())
        .map_err(|e| anyhow::anyhow!("write {} failed: {e}", key_file.display()))?;

    // 3. operators.toml (0600, SHA-256 hashes only)
    let ops_path = args.dir.join("operators.toml");
    let ops_toml = format!(
        "# Undertow named operators (RBAC, 0600). Add more via `undertow-server operator-token`.\n\
version = 1\n\n\
[[operators]]\n\
name = {}\n\
role = \"admin\"\n\
token_sha256 = {}\n\
api_key_sha256 = {}\n",
        toml_quote(&args.admin_name),
        toml_quote(&OperatorRegistry::hash_token(&admin_tok)),
        toml_quote(&OperatorRegistry::hash_token(&admin_proxy_key)),
    );
    write_private_file(&ops_path, ops_toml.as_bytes())
        .map_err(|e| anyhow::anyhow!("write {} failed: {e}", ops_path.display()))?;

    // 4. server.toml (0600, portable relative paths resolved from server.toml's directory)
    let mut web_extra = String::new();
    if let (Some(c), Some(k)) = (&args.web_tls_cert, &args.web_tls_key) {
        web_extra.push_str(&format!(
            "web_tls_cert = {}\nweb_tls_key = {}\n",
            toml_quote(&c.display().to_string()),
            toml_quote(&k.display().to_string()),
        ));
    }
    if let Some(po) = &public_origin {
        web_extra.push_str(&format!(
            "web_trusted_proxy = true\nweb_public_origin = {}\n",
            toml_quote(po),
        ));
    }

    let server_toml = format!(
        "# Undertow Server Configuration (generated by `undertow-server init`, mode 0600)\n\
# Relative paths below resolve relative to this file's directory.\n\
version = 1\n\n\
[security]\n\
identity_file = \"server.id\"\n\
revocation_file = \"revocations.json\"\n\n\
[fleet]\n\
require_cert = true\n\
state_file = \"fleet_state.json\"\n\
enroll_enabled = true\n\n\
[network]\n\
# Node data-plane listener. Supported `down` protocols:\n\
#   \"raw\"  - TCP binary frames (V3 cert + ChaCha20-Poly1305 AEAD + E2E; fastest default)\n\
#   \"ws\"    - WebSocket over TCP (RFC 6455)\n\
#   \"wss\"   - WebSocket over TLS 1.3 (ideal behind reverse proxy / CDN / firewall)\n\
#   \"grpc\"  - HTTP/2 gRPC (h2c, ideal behind Nginx grpc_pass / Caddy)\n\
#   \"grpcs\" - gRPC over HTTP/2 + TLS 1.3 (ALPN h2, ideal behind Cloudflare / CDN)\n\
#   \"quic\"  - QUIC over UDP (TLS 1.3, low latency & mobile/lossy links)\n\
#   \"icmp\"  - ICMPv4 Echo SR-ARQ tunnel (for ping-only isolated intranets; requires root)\n\
listen = {}\n\
down = {}\n\
tls_enable = {}\n\
heartbeat = true\n\n\
[control]\n\
daemon = true\n\
operators_file = \"operators.toml\"\n\
web_manage = true\n\
web_allow_exec = {}\n\
web_bind = {}\n\
{web_extra}\
tunnels_state_file = \"desired_tunnels.json\"\n\
auto_restore_tunnels = true\n\
proxy_require_allowlist = {}\n\n\
[audit]\n\
path = \"audit.jsonl\"\n",
        toml_quote(&args.listen),
        toml_quote(&down),
        tls_enable,
        args.web_exec,
        toml_quote(&args.web_bind),
        args.allowlist,
    );
    write_private_file(&cfg_path, server_toml.as_bytes())
        .map_err(|e| anyhow::anyhow!("write {} failed: {e}", cfg_path.display()))?;

    let web_url = if let Some(po) = &public_origin {
        po.clone()
    } else if has_web_tls {
        format!("https://{}", web_bind)
    } else {
        format!("http://{}", web_bind)
    };
    let is_auto_dir = args.dir == Path::new(DEFAULT_DATA_DIR)
        || args.dir == Path::new("./undertow-data")
        || args.dir == Path::new(".");

    println!("[*] Undertow 服务端初始化完成 ({})", args.dir.display());
    println!("    服务端根公钥 : {}", root.public_key_hex());
    println!(
        "    节点监听协议 : {} · {}",
        args.listen,
        protocol_summary(&down, tls_enable)
    );
    println!(
        "    管理后台地址 : {} (模式: {})",
        web_url,
        if args.web_exec {
            "管理 + Web 终端"
        } else {
            "管理（无 Web 终端，可加 --web-exec 开启）"
        }
    );
    println!("    配置文件     : {} (0600)", cfg_path.display());
    println!("    管理员令牌   : {} (0600)", tok_file.display());
    println!("    独立代理 Key : {} (0600)", key_file.display());
    if is_auto_dir {
        println!("\n下一步（2 步即用）：");
        println!("  1) 零参数启动服务（自动加载 {}）：", cfg_path.display());
        println!("       undertow-server");
        println!(
            "  2) 浏览器打开 {}，从本机受保护文件 {} 读取令牌登录（勿在公共终端或群聊粘贴）：",
            web_url,
            shell_quote(&tok_file)
        );
        println!("       cat {}", shell_quote(&tok_file));
    } else {
        println!("\n下一步（2 步即用）：");
        println!("  1) 启动服务：");
        println!("       undertow-server --config {}", shell_quote(&cfg_path));
        println!(
            "  2) 浏览器打开 {}，从本机受保护文件 {} 读取令牌登录（勿在公共终端或群聊粘贴）：",
            web_url,
            shell_quote(&tok_file)
        );
        println!("       cat {}", shell_quote(&tok_file));
    }
    Ok(())
}
