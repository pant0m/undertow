//! Cross-OS one-click "download undertow-node + verify SHA-256 + configure + run" generator.
//!
//! Two seamlessly selected delivery modes:
//! 1. **Server-hosted (`download_source = "server"`)**: When `undertow-server` has local node
//!    binaries (in `node-bins/` or sibling `undertow-node`) and an active `ws`/`wss` listener
//!    (including behind CDN), mints a 256-bit short-lived download token and emits a compact
//!    1-line `curl|sh` / PowerShell command verifying BOTH script SHA-256 AND binary SHA-256.
//! 2. **Self-contained fallback (`"custom_url"` or `"local_only"`)**: Embeds Base64 `node.toml` +
//!    credential directly (works even on pure-`raw`/`quic`/`icmp` servers or custom release URLs).

mod scripts;
mod scripts_win;

use std::collections::HashMap;

use serde::Serialize;
use undertow_transport::profile::{DecoyConfig, DecoyKind, WireProfile};

use crate::services::node_bins::{BootstrapDownloadStore, NodeBinEntry, PLATFORM_KEYS};
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

use scripts::{
    build_hosted_unix_script, build_unix_setup, format_unix_curl_oneliner, linux_systemd_tail,
    macos_launchd_tail, uninstall_linux_cmd, uninstall_macos_cmd, ServerHttpTarget,
};
use scripts_win::{
    build_hosted_windows_script, build_windows_script, format_ps_oneliner, uninstall_windows_cmd,
};

const MAX_BIN_URL_LEN: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapBundle {
    pub default_os: &'static str,
    pub download_source: &'static str,
    pub hosted_platforms: Vec<String>,
    pub cred_filename: String,
    pub is_bundle: bool,
    pub bin_url: Option<String>,
    pub linux_daemon: String,
    pub linux_service: String,
    pub macos_daemon: String,
    pub macos_service: String,
    pub windows_daemon: String,
    pub windows_service: String,
    pub uninstall_linux: String,
    pub uninstall_macos: String,
    pub uninstall_windows: String,
}

pub struct BootstrapContext<'a> {
    pub node_toml: &'a str,
    pub cred_filename: &'a str,
    pub cred_content: &'a str,
    pub is_bundle: bool,
    pub custom_bin_url: Option<&'a str>,
    pub connect_target: &'a str,
    pub up_wire: &'a str,
    pub tls_enable: bool,
    pub domain: Option<&'a str>,
    pub ws_path: Option<&'a str>,
    pub ttl_secs: u64,
}

#[derive(Serialize)]
struct ClientProfileSection<'a> {
    profile: &'a WireProfile,
}

pub fn sanitize_client_profile(mut p: WireProfile) -> Result<WireProfile, ApiError> {
    p.mode = "ws".to_string();
    if p.name.trim().is_empty() {
        p.name = "web-covert".to_string();
    }
    p.decoy = DecoyConfig {
        kind: DecoyKind::Static,
        upstream: None,
        root: None,
    };
    p.validate()
        .map_err(|e| ApiError::bad_request(format!("隐蔽伪装配置无效：{e}")))?;
    Ok(p)
}

pub fn render_client_profile_toml(profile: &WireProfile) -> Result<String, ApiError> {
    toml::to_string_pretty(&ClientProfileSection { profile })
        .map_err(|e| ApiError::bad_request(format!("生成隐蔽伪装配置失败：{e}")))
}

pub fn validate_optional_host_domain(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > 253
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'"' | b'\''))
    {
        return Err(ApiError::bad_request(
            "CDN 绑定域名（Host / SNI）格式无效，请填写纯域名（如 edge.example.com），不要包含空格、斜杠或协议前缀。",
        ));
    }
    Ok(Some(s.to_string()))
}

fn is_safe_url_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 256
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b':')
        })
}

pub fn validate_optional_ws_path(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_safe_url_path(s) {
        return Err(ApiError::bad_request(
            "服务路径（WS / gRPC Path）必须以 / 开头，且仅允许字母、数字及 / - _ . ~ :（如 /api/v1/stream）。",
        ));
    }
    Ok(Some(s.to_string()))
}

pub fn validate_connect_endpoints(
    raw_list: &[String],
    primary: &str,
) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::new();
    for item in raw_list {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > 255
            || !s.contains(':')
            || s.bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'"' | b'\''))
            || undertow_core::parse_listen_addr(s).is_err()
        {
            return Err(ApiError::bad_request(format!(
                "备用上级地址格式无效（{s}），请填写 host:port，每行或逗号分隔。"
            )));
        }
        if s != primary && !out.iter().any(|x| x == s) {
            if out.len() >= 8 {
                return Err(ApiError::bad_request("备用上级地址最多配置 8 个。"));
            }
            out.push(s.to_string());
        }
    }
    Ok(out)
}

/// Validates an optional external binary/release URL (`https://` or `http://`) against a strict
/// shell-safe character allowlist.
pub fn validate_optional_bin_url(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > MAX_BIN_URL_LEN {
        return Err(ApiError::bad_request(
            "节点程序下载地址过长（最多 256 个字符）。",
        ));
    }
    if !(s.starts_with("https://") || s.starts_with("http://")) {
        return Err(ApiError::bad_request(
            "节点程序下载地址必须以 https:// 或 http:// 开头。",
        ));
    }
    let after_scheme = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or("");
    if after_scheme.is_empty() || after_scheme.starts_with('/') {
        return Err(ApiError::bad_request("节点程序下载地址缺少有效主机名。"));
    }
    let valid_chars = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b':' | b'/' | b'?' | b'=' | b'%' | b'+'
            )
    });
    if !valid_chars {
        return Err(ApiError::bad_request(
            "节点程序下载地址包含非法字符（禁止空格、引号及 Shell 控制符）。",
        ));
    }
    Ok(Some(s.to_string()))
}

pub fn env_default_bin_url() -> Option<String> {
    let raw = std::env::var("UNDERTOW_NODE_BIN_URL").ok()?;
    validate_optional_bin_url(Some(&raw)).ok().flatten()
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn validate_cred_filename(name: &str) -> Result<&str, ApiError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(ApiError::bad_request("无效的节点凭据文件名。"));
    }
    Ok(name)
}

fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let s = addr.trim();
    if s.is_empty() || s.starts_with('<') {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((format!("[{h}]"), p.parse::<u16>().ok()?));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.is_empty() {
            return Some((h.to_string(), p.parse::<u16>().ok()?));
        }
    }
    Some((s.to_string(), 0))
}

fn sanitize_host_header(raw: Option<&str>) -> Option<String> {
    let s = raw.map(str::trim).filter(|d| !d.is_empty())?;
    if s.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        Some(s.to_string())
    } else {
        None
    }
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn resolve_server_http_target(
    st: &SharedWebState,
    ctx: &BootstrapContext<'_>,
) -> Option<ServerHttpTarget> {
    let (host, port) = split_host_port(ctx.connect_target)?;
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }
    let bare_is_ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    if ctx.up_wire == "ws" && port > 0 {
        let path = ctx
            .ws_path
            .filter(|p| is_safe_url_path(p))
            .unwrap_or("/api/v1/stream")
            .to_string();
        let host_header = sanitize_host_header(ctx.domain);
        // Keep strict TLS verification for CA-signed domain direct connects; allow self-signed
        // certs on IP-literal connections (both script & binary remain SHA-256 pinned).
        let allow_insecure_tls = ctx.tls_enable && bare_is_ip;
        return Some(ServerHttpTarget {
            scheme: if ctx.tls_enable { "https" } else { "http" },
            connect_host: host,
            port,
            path,
            host_header,
            allow_insecure_tls,
        });
    }
    // Never cross-pair a CDN edge IP (domain present) with an unrelated origin WS port!
    if ctx.domain.map(str::trim).is_some_and(|d| !d.is_empty()) {
        return None;
    }
    let target_is_loop = is_loopback_host(&host);
    // Non-WS protocol (raw/quic/grpc/icmp/http): reuse a reachable active ws/wss listener on server.
    let http_ls = st.controller.list_listeners().into_iter().find(|l| {
        if !matches!(l.protocol.as_str(), "wss" | "ws") {
            return false;
        }
        if !target_is_loop {
            if let Some((ls_host, _)) = split_host_port(&l.local_addr) {
                if is_loopback_host(&ls_host) {
                    return false;
                }
            }
        }
        true
    })?;
    let (_, ls_port) = split_host_port(&http_ls.local_addr)?;
    if ls_port == 0 {
        return None;
    }
    let tls = http_ls.tls_enable || http_ls.protocol == "wss";
    Some(ServerHttpTarget {
        scheme: if tls { "https" } else { "http" },
        connect_host: host,
        port: ls_port,
        path: http_ls
            .ws_path
            .filter(|p| is_safe_url_path(p))
            .unwrap_or_else(|| "/api/v1/stream".to_string()),
        host_header: sanitize_host_header(if http_ls.domain.is_empty() {
            None
        } else {
            Some(http_ls.domain.as_str())
        }),
        allow_insecure_tls: tls && bare_is_ip,
    })
}

/// Builds a cross-OS one-click bootstrap bundle (hashing local binaries on a blocking pool) and
/// stores it as a single-use JSON delivery, returning `(delivery_id, optional_grant_token)`.
pub async fn store_bootstrap_delivery(
    st: &SharedWebState,
    actor: &str,
    ctx: &BootstrapContext<'_>,
) -> Result<(String, Option<String>), ApiError> {
    let cred_file = validate_cred_filename(ctx.cred_filename)?;
    let custom_url = validate_optional_bin_url(ctx.custom_bin_url)?;
    let dl_store = st.controller.bootstrap_download_store();
    let dl_store_scan = dl_store.clone();
    let catalog = tokio::task::spawn_blocking(move || dl_store_scan.scan_catalog())
        .await
        .map_err(|_| ApiError::unavailable("scan_failed", "扫描服务端托管节点程序失败。"))?;
    let hosted_platforms: Vec<String> = PLATFORM_KEYS
        .iter()
        .filter(|&&k| catalog.contains_key(k))
        .map(|&k| k.to_string())
        .collect();

    let (bundle, grant_token) = if custom_url.is_none() && !catalog.is_empty() {
        if let Some(http_target) = resolve_server_http_target(st, ctx) {
            let (b, tok) = build_server_hosted_bundle(
                &dl_store,
                &http_target,
                &catalog,
                hosted_platforms,
                ctx,
                cred_file,
            )?;
            (b, Some(tok))
        } else {
            (
                build_self_contained_bundle(ctx, cred_file, None, hosted_platforms)?,
                None,
            )
        }
    } else {
        (
            build_self_contained_bundle(ctx, cred_file, custom_url, hosted_platforms)?,
            None,
        )
    };

    let bytes = serde_json::to_vec(&bundle).map_err(|_| {
        if let Some(tok) = &grant_token {
            dl_store.revoke_grant(tok);
        }
        ApiError::unavailable("serialize_failed", "序列化一键安装命令失败。")
    })?;
    let delivery_id = st
        .deliveries
        .put(
            actor.to_string(),
            "undertow-bootstrap.json".to_string(),
            "application/json; charset=utf-8".to_string(),
            bytes,
        )
        .map_err(|e| {
            if let Some(tok) = &grant_token {
                dl_store.revoke_grant(tok);
            }
            if e.to_string().contains("delivery_budget_exceeded") {
                ApiError::new(
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    "delivery_budget_exceeded",
                    "当前待领取的一次性交付项占用内存已达上限，请先领取旧文件或稍后重试。",
                )
            } else {
                ApiError::unavailable("csprng_failed", "生成一次性交付 ID 失败。")
            }
        })?;
    Ok((delivery_id, grant_token))
}

fn build_server_hosted_bundle(
    store: &BootstrapDownloadStore,
    target: &ServerHttpTarget,
    catalog: &HashMap<&'static str, NodeBinEntry>,
    hosted_platforms: Vec<String>,
    ctx: &BootstrapContext<'_>,
    cred_file: &str,
) -> Result<(BootstrapBundle, String), ApiError> {
    let cfg_b64 = base64_encode(ctx.node_toml.as_bytes());
    let cred_b64 = base64_encode(ctx.cred_content.as_bytes());

    let (token, hashes) = store
        .issue_grant_with(ctx.ttl_secs, ctx.is_bundle, catalog, |tok| {
            let mut m = HashMap::new();
            for (kind, is_mac, is_svc) in [
                ("sh", false, false),
                ("sh-svc", false, true),
                ("mac", true, false),
                ("mac-svc", true, true),
            ] {
                let script = build_hosted_unix_script(
                    is_mac,
                    is_svc,
                    ctx.is_bundle,
                    cred_file,
                    &cfg_b64,
                    &cred_b64,
                    target,
                    tok,
                    catalog,
                );
                m.insert(kind.to_string(), script.into_bytes());
            }
            for (kind, is_svc) in [("ps1", false), ("ps1-svc", true)] {
                let script = build_hosted_windows_script(
                    is_svc,
                    ctx.is_bundle,
                    cred_file,
                    &cfg_b64,
                    &cred_b64,
                    target,
                    tok,
                    catalog,
                );
                m.insert(kind.to_string(), script.into_bytes());
            }
            m
        })
        .map_err(|_| ApiError::unavailable("csprng_failed", "签发节点下载令牌失败。"))?;

    let h = |k: &str| hashes.get(k).map(String::as_str).unwrap_or("");
    Ok((
        BootstrapBundle {
            default_os: "linux",
            download_source: "server",
            hosted_platforms,
            cred_filename: cred_file.to_string(),
            is_bundle: ctx.is_bundle,
            bin_url: None,
            linux_daemon: format_unix_curl_oneliner(target, &token, "sh", h("sh")),
            linux_service: format_unix_curl_oneliner(target, &token, "sh-svc", h("sh-svc")),
            macos_daemon: format_unix_curl_oneliner(target, &token, "mac", h("mac")),
            macos_service: format_unix_curl_oneliner(target, &token, "mac-svc", h("mac-svc")),
            windows_daemon: format_ps_oneliner(target, &token, "ps1", h("ps1")),
            windows_service: format_ps_oneliner(target, &token, "ps1-svc", h("ps1-svc")),
            uninstall_linux: uninstall_linux_cmd(),
            uninstall_macos: uninstall_macos_cmd(),
            uninstall_windows: uninstall_windows_cmd(),
        },
        token,
    ))
}

fn build_self_contained_bundle(
    ctx: &BootstrapContext<'_>,
    cred_file: &str,
    validated_url: Option<String>,
    hosted_platforms: Vec<String>,
) -> Result<BootstrapBundle, ApiError> {
    let url_str = validated_url.as_deref().unwrap_or("");
    let cfg_b64 = base64_encode(ctx.node_toml.as_bytes());
    let cred_b64 = base64_encode(ctx.cred_content.as_bytes());

    let linux_common = build_unix_setup(
        false,
        ctx.is_bundle,
        cred_file,
        &cfg_b64,
        &cred_b64,
        url_str,
    );
    let macos_common =
        build_unix_setup(true, ctx.is_bundle, cred_file, &cfg_b64, &cred_b64, url_str);
    let windows_daemon = build_windows_script(
        false,
        ctx.is_bundle,
        cred_file,
        &cfg_b64,
        &cred_b64,
        url_str,
    );
    let windows_service =
        build_windows_script(true, ctx.is_bundle, cred_file, &cfg_b64, &cred_b64, url_str);

    Ok(BootstrapBundle {
        default_os: "linux",
        download_source: if validated_url.is_some() {
            "custom_url"
        } else {
            "local_only"
        },
        hosted_platforms,
        cred_filename: cred_file.to_string(),
        is_bundle: ctx.is_bundle,
        bin_url: validated_url,
        linux_daemon: format!(
            " sh -c '{linux_common} cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] undertow-node running (dir=$D)\" && \"$B\" --config \"$D/node.toml\" --status'"
        ),
        linux_service: format!(" sh -c '{linux_common} {}'", linux_systemd_tail()),
        macos_daemon: format!(
            " sh -c '{macos_common} cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] undertow-node running (dir=$D)\" && \"$B\" --config \"$D/node.toml\" --status'"
        ),
        macos_service: format!(" sh -c '{macos_common} {}'", macos_launchd_tail()),
        windows_daemon,
        windows_service,
        uninstall_linux: uninstall_linux_cmd(),
        uninstall_macos: uninstall_macos_cmd(),
        uninstall_windows: uninstall_windows_cmd(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn bin_url_validation_blocks_injection_and_bad_schemes() {
        assert_eq!(validate_optional_bin_url(None).unwrap(), None);
        assert_eq!(validate_optional_bin_url(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_optional_bin_url(Some(
                "https://github.com/pant0m/Stowaway/releases/latest/download"
            ))
            .unwrap()
            .as_deref(),
            Some("https://github.com/pant0m/Stowaway/releases/latest/download")
        );
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://example.com/a;id",
            "https://example.com/$(whoami)",
            "https://example.com/a'b",
            "https://example.com/a\"b",
            "https://example.com/a b",
            "https://",
        ] {
            assert!(
                validate_optional_bin_url(Some(bad)).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn self_contained_scripts_are_quote_safe_and_contain_permissions() {
        let toml = "version = 2\n[network]\nconnect = \"1.2.3.4:443\"\nup = \"ws\"\n";
        let ctx = BootstrapContext {
            node_toml: toml,
            cred_filename: "enroll.token",
            cred_content: "deadbeef0123456789\n",
            is_bundle: false,
            custom_bin_url: Some("https://dl.example.com/releases"),
            connect_target: "1.2.3.4:443",
            up_wire: "ws",
            tls_enable: true,
            domain: None,
            ws_path: None,
            ttl_secs: 600,
        };
        let b = build_self_contained_bundle(
            &ctx,
            "enroll.token",
            Some("https://dl.example.com/releases".into()),
            Vec::new(),
        )
        .unwrap();

        for (label, cmd) in [
            ("linux_daemon", &b.linux_daemon),
            ("linux_service", &b.linux_service),
            ("macos_daemon", &b.macos_daemon),
            ("macos_service", &b.macos_service),
            ("uninstall_linux", &b.uninstall_linux),
            ("uninstall_macos", &b.uninstall_macos),
        ] {
            assert_eq!(
                cmd.chars().filter(|&c| c == '\'').count(),
                2,
                "{label}: {cmd}"
            );
            assert!(
                cmd.contains(".undertow-managed"),
                "{label} missing ownership marker"
            );
            assert!(!cmd.contains('\n'), "{label} must be single-line");
        }
        assert!(b.linux_daemon.contains("umask 077"));
        assert!(b.linux_daemon.contains("chmod 600"));
        assert!(b.macos_daemon.contains("com.apple.quarantine"));
        // Uninstall must NEVER recursively wipe `$D`
        assert!(!b.uninstall_linux.contains("rm -rf"));
        assert!(!b.uninstall_macos.contains("rm -rf"));
        assert!(!b.uninstall_windows.contains("-Recurse"));
        assert!(!b
            .uninstall_windows
            .contains("SilentlyContinue'; Stop-ScheduledTask"));
        assert!(b.uninstall_windows.contains("-LiteralPath"));
        assert!(b.uninstall_windows.contains(".undertow-managed"));
        assert!(b.uninstall_windows.contains("ReparsePoint"));
        // Windows install verifies ACL inheritance & explicit SIDs on both dir and secret files,
        // avoids PowerShell `$curSid:$suf` drive/scope ambiguity, and matches ScheduledTask strictly.
        assert!(b.windows_daemon.contains("icacls $p /inheritance:r"));
        assert!(b.windows_daemon.contains("Get-Acl -LiteralPath $p"));
        assert!(b.windows_daemon.contains("AreAccessRulesProtected"));
        assert!(b.windows_daemon.contains(".undertow-managed"));
        assert!(!b.windows_daemon.contains("$curSid:$suf"));
        assert!(!b.windows_service.contains("$curSid:$suf"));
        assert!(!b.windows_daemon.contains("-like"));
        assert!(!b.uninstall_windows.contains("-like"));
        assert!(b.windows_daemon.contains("GetRandomFileName()"));
        assert!(b.windows_service.contains("Register-ScheduledTask"));
    }

    #[test]
    fn server_hosted_curl_and_ps_oneliners_verify_sha256_and_quote_balance() {
        let target = ServerHttpTarget {
            scheme: "https",
            connect_host: "120.26.130.166".into(),
            port: 443,
            path: "/api/v1/stream".into(),
            host_header: Some("zj.qichacha.com".into()),
            allow_insecure_tls: true,
        };
        let sh = format_unix_curl_oneliner(&target, &"a".repeat(64), "sh", &"b".repeat(64));
        assert_eq!(sh.chars().filter(|&c| c == '\'').count(), 2, "{sh}");
        assert!(
            sh.contains("--resolve \"zj.qichacha.com:443:120.26.130.166\""),
            "{sh}"
        );
        assert!(sh.contains("EXIT INT TERM HUP"), "{sh}");
        assert!(sh.contains(&"b".repeat(64)), "{sh}");

        // HTTPS + IP + host_header uses curl.exe --resolve for exact TLS SNI on Windows!
        let ps = format_ps_oneliner(&target, &"a".repeat(64), "ps1", &"c".repeat(64));
        assert!(ps.starts_with("& {") && ps.ends_with('}'), "{ps}");
        assert!(
            ps.contains("curl.exe")
                && ps.contains("--resolve 'zj.qichacha.com:443:120.26.130.166'"),
            "{ps}"
        );
        assert!(ps.contains(&"c".repeat(64)), "{ps}");

        // Direct HTTPS without host_header supports BOTH PowerShell 5.1 & PowerShell 7+
        let direct = ServerHttpTarget {
            scheme: "https",
            connect_host: "120.26.130.166".into(),
            port: 443,
            path: "/api/v1/stream".into(),
            host_header: None,
            allow_insecure_tls: true,
        };
        let ps_direct = format_ps_oneliner(&direct, &"a".repeat(64), "ps1", &"d".repeat(64));
        assert!(ps_direct.contains("SkipCertificateCheck"), "{ps_direct}");
        assert!(ps_direct.contains("-bor 3072"), "{ps_direct}");

        // ws_path injection regression check (P0-1)
        for bad in [
            "/$(id)",
            "/`id`",
            "/a';id;'",
            "/api?v=1",
            "/api#frag",
            "/a b",
        ] {
            assert!(
                validate_optional_ws_path(Some(bad)).is_err(),
                "must reject {bad:?}"
            );
        }
    }
}
