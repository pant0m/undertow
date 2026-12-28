//! Upstream proxy URI parsing, multi-hop chain specs, `NO_PROXY` CIDR/suffix matching, and
//! cross-platform system proxy auto-detection (env vars + macOS `scutil` + Windows Registry).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::TransportError;

use super::ntlm::split_domain_user;

pub const MAX_PROXY_CHAIN_HOPS: usize = 4;

/// Authentication mode for an upstream HTTP `CONNECT` proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HttpProxyAuth {
    #[default]
    None,
    Basic {
        username: String,
        password: String,
    },
    Ntlm {
        domain: String,
        username: String,
        password: String,
    },
}

/// One hop in a single or chained upstream egress proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHop {
    Socks5 {
        proxy_addr: String,
        username: String,
        password: String,
    },
    HttpConnect {
        proxy_addr: String,
        auth: HttpProxyAuth,
    },
}

impl ProxyHop {
    pub fn proxy_addr(&self) -> &str {
        match self {
            Self::Socks5 { proxy_addr, .. } | Self::HttpConnect { proxy_addr, .. } => proxy_addr,
        }
    }
}

/// Parses a single proxy URI:
/// - `socks5://[user[:pass]@]host:port` (or `socks5h://`)
/// - `http://[user[:pass]@]host:port` (Basic auth when credentials present)
/// - `ntlm://[DOMAIN\user[:pass]@]host:port` (NTLMv2 auth)
/// - bare `host:port` (defaults to HTTP CONNECT without auth)
pub fn parse_proxy_uri(raw: &str) -> Result<ProxyHop, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) || trimmed.len() > 1024
    {
        return Err(TransportError::Proxy(format!(
            "invalid proxy URI {raw:?}: empty, too long, or contains whitespace/control chars"
        )));
    }

    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), trimmed),
    };
    // Split userinfo `@` BEFORE `/` so `ntlm://DOMAIN/user:pass@host:8080` works cleanly.
    let (userinfo_opt, host_and_path) = match rest.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, rest),
    };
    let hostport = host_and_path.split('/').next().unwrap_or("");

    let hostport = validate_proxy_hostport(hostport, &scheme)?;
    let (user_raw, pass_raw) = match userinfo_opt {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (percent_decode(u)?, percent_decode(p)?),
            None => (percent_decode(ui)?, String::new()),
        },
        None => (String::new(), String::new()),
    };

    match scheme.as_str() {
        "socks5" | "socks5h" | "socks" => Ok(ProxyHop::Socks5 {
            proxy_addr: hostport,
            username: user_raw,
            password: pass_raw,
        }),
        "http" | "https" => {
            let auth = if user_raw.is_empty() && pass_raw.is_empty() {
                HttpProxyAuth::None
            } else {
                HttpProxyAuth::Basic {
                    username: user_raw,
                    password: pass_raw,
                }
            };
            Ok(ProxyHop::HttpConnect {
                proxy_addr: hostport,
                auth,
            })
        }
        "ntlm" | "http+ntlm" => {
            let (dom, usr) = split_domain_user(&user_raw);
            if usr.is_empty() {
                return Err(TransportError::Proxy(
                    "NTLM proxy URI requires username (e.g. ntlm://DOMAIN\\user:pass@host:8080)"
                        .into(),
                ));
            }
            Ok(ProxyHop::HttpConnect {
                proxy_addr: hostport,
                auth: HttpProxyAuth::Ntlm {
                    domain: dom.to_string(),
                    username: usr.to_string(),
                    password: pass_raw,
                },
            })
        }
        other => Err(TransportError::Proxy(format!(
            "unsupported proxy scheme {other:?} (use http://, ntlm://, or socks5://)"
        ))),
    }
}

/// Parses a semicolon- or comma-separated multi-hop proxy chain (`1..=4` hops).
pub fn parse_proxy_chain(raw: &str) -> Result<Vec<ProxyHop>, TransportError> {
    let sep = if raw.contains(';') { ';' } else { ',' };
    let mut hops = Vec::new();
    for part in raw.split(sep).map(str::trim).filter(|s| !s.is_empty()) {
        if hops.len() >= MAX_PROXY_CHAIN_HOPS {
            return Err(TransportError::Proxy(format!(
                "proxy chain exceeds maximum {MAX_PROXY_CHAIN_HOPS} hops"
            )));
        }
        hops.push(parse_proxy_uri(part)?);
    }
    if hops.is_empty() {
        return Err(TransportError::Proxy("empty proxy chain".into()));
    }
    Ok(hops)
}

fn validate_proxy_hostport(raw: &str, scheme: &str) -> Result<String, TransportError> {
    if raw.is_empty() {
        return Err(TransportError::Proxy("proxy URI missing host:port".into()));
    }
    let def_port = match scheme {
        "socks5" | "socks5h" | "socks" => 1080,
        _ => 8080,
    };
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return Err(TransportError::Proxy(format!(
                "unclosed IPv6 bracket in proxy URI {raw:?}"
            )));
        };
        if h.is_empty() {
            return Err(TransportError::Proxy("empty IPv6 host in proxy URI".into()));
        }
        let port = if tail.is_empty() {
            def_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| TransportError::Proxy(format!("invalid proxy port in {raw:?}")))?
        } else {
            return Err(TransportError::Proxy(format!(
                "invalid IPv6 proxy host:port {raw:?}"
            )));
        };
        (format!("[{h}]"), port)
    } else {
        let colons = raw.matches(':').count();
        if colons > 1 {
            return Err(TransportError::Proxy(format!(
                "unbracketed IPv6 host in proxy URI {raw:?}: wrap in [ipv6]:port"
            )));
        }
        if let Some((h, p_str)) = raw.rsplit_once(':') {
            if h.is_empty() {
                return Err(TransportError::Proxy(format!(
                    "empty host in proxy URI {raw:?}"
                )));
            }
            let p = p_str
                .parse::<u16>()
                .map_err(|_| TransportError::Proxy(format!("invalid proxy port in {raw:?}")))?;
            (h.to_string(), p)
        } else {
            (raw.to_string(), def_port)
        }
    };
    if port == 0 {
        return Err(TransportError::Proxy("proxy port must be 1..=65535".into()));
    }
    Ok(format!("{host}:{port}"))
}

fn percent_decode(s: &str) -> Result<String, TransportError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(TransportError::Proxy(
                    "truncated percent-encoding in proxy credentials".into(),
                ));
            }
            let hi = from_hex(bytes[i + 1])?;
            let lo = from_hex(bytes[i + 2])?;
            let ch = (hi << 4) | lo;
            if ch == b'\r' || ch == b'\n' || ch == 0 {
                return Err(TransportError::Proxy(
                    "control character forbidden in proxy credentials".into(),
                ));
            }
            out.push(ch);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| TransportError::Proxy("non-UTF-8 proxy credentials".into()))
}

fn from_hex(b: u8) -> Result<u8, TransportError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TransportError::Proxy(
            "invalid hex escape in proxy credentials".into(),
        )),
    }
}

fn split_host_and_optional_port(spec: &str) -> (&str, Option<u16>) {
    let t = spec.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (h, port);
        }
        return (t, None);
    }
    if t.matches(':').count() == 1 {
        if let Some((h, p)) = t.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (t, None)
}

/// Extracts host (stripped of brackets and `:port`) from a `target_addr`.
pub fn extract_host(target_addr: &str) -> &str {
    split_host_and_optional_port(target_addr).0
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Checks whether `target_addr` matches a comma/semicolon-separated `NO_PROXY` / `ProxyOverride`
/// exclusion list (supports `*`, exact host, `.suffix` / `*.suffix`, exact IP, optional `:port`, and IPv4/IPv6 CIDR).
pub fn matches_no_proxy(target_addr: &str, no_proxy: &str) -> bool {
    let (raw_host, target_port) = split_host_and_optional_port(target_addr);
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let target_ip = host.parse::<IpAddr>().ok().map(canonical_ip);
    for raw_rule in no_proxy.split([',', ';']).map(str::trim) {
        if raw_rule.is_empty() {
            continue;
        }
        let rule = raw_rule.to_ascii_lowercase();
        if rule == "*" {
            return true;
        }
        if rule == "<local>" {
            if !host.contains('.') && target_ip.is_none() {
                return true;
            }
            continue;
        }
        if let (Some(ip), Some((net_raw, plen_str))) = (target_ip, rule.split_once('/')) {
            let net_str = net_raw.trim_start_matches('[').trim_end_matches(']');
            if ip_in_cidr(ip, net_str, plen_str) {
                return true;
            }
            continue;
        }
        let (rule_host_raw, rule_port) = split_host_and_optional_port(&rule);
        if let Some(rp) = rule_port {
            if target_port != Some(rp) {
                continue;
            }
        }
        let rule_host = rule_host_raw
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if rule_host.is_empty() {
            continue;
        }
        if let Some(t_ip) = target_ip {
            if let Ok(r_ip) = rule_host.parse::<IpAddr>() {
                if canonical_ip(r_ip) == t_ip {
                    return true;
                }
            }
            continue;
        }
        if host == rule_host || host.ends_with(&format!(".{rule_host}")) {
            return true;
        }
    }
    false
}

fn ip_in_cidr(ip: IpAddr, net_str: &str, plen_str: &str) -> bool {
    let Ok(plen) = plen_str.parse::<u8>() else {
        return false;
    };
    let Ok(raw_net) = net_str.parse::<IpAddr>() else {
        return false;
    };
    match (canonical_ip(ip), raw_net) {
        (IpAddr::V4(t), IpAddr::V4(net)) if plen <= 32 => {
            let mask = if plen == 0 {
                0u32
            } else {
                !0u32 << (32 - plen)
            };
            (u32::from(t) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V4(t), IpAddr::V6(net6)) if (96..=128).contains(&plen) => {
            let Some(net4) = net6.to_ipv4_mapped() else {
                return false;
            };
            let p4 = plen - 96;
            let mask = if p4 == 0 { 0u32 } else { !0u32 << (32 - p4) };
            (u32::from(t) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(net)) if plen <= 128 => {
            let mask = if plen == 0 {
                0u128
            } else {
                !0u128 << (128 - plen)
            };
            (u128::from(t) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

/// Auto-detects an egress proxy for `target_addr` using standard environment variables
/// (`NO_PROXY`, `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`) with OS-native system proxy fallback.
pub fn detect_system_proxy(target_addr: &str) -> Option<ProxyHop> {
    let no_proxy = env_any(&["NO_PROXY", "no_proxy"]).unwrap_or_default();
    if matches_no_proxy(target_addr, &no_proxy) {
        return None;
    }
    for var in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let v = val.trim();
            if !v.is_empty() {
                if let Ok(hop) = parse_proxy_uri(v) {
                    return Some(hop);
                }
            }
        }
    }
    detect_os_native_proxy(target_addr)
}

fn env_any(names: &[&str]) -> Option<String> {
    for &n in names {
        if let Ok(v) = std::env::var(n) {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_os_native_proxy(target_addr: &str) -> Option<ProxyHop> {
    let out = std::process::Command::new("scutil")
        .arg("--proxy")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_macos_scutil_proxy(&String::from_utf8_lossy(&out.stdout), target_addr)
}

#[cfg(target_os = "windows")]
fn detect_os_native_proxy(target_addr: &str) -> Option<ProxyHop> {
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_windows_inet_settings(&String::from_utf8_lossy(&out.stdout), target_addr)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn detect_os_native_proxy(_target_addr: &str) -> Option<ProxyHop> {
    None
}

/// Parses `scutil --proxy` output (macOS) into an upstream `ProxyHop` respecting `ExceptionsList`.
pub fn parse_macos_scutil_proxy(output: &str, target_addr: &str) -> Option<ProxyHop> {
    let mut kv = std::collections::HashMap::<String, String>::new();
    let mut exceptions = Vec::new();
    let mut in_exceptions = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.starts_with("ExceptionsList") && line.contains('<') {
            in_exceptions = true;
            continue;
        }
        if in_exceptions {
            if line == "}" {
                in_exceptions = false;
                continue;
            }
            if let Some((_, val)) = line.split_once(':') {
                let v = val.trim();
                if !v.is_empty() {
                    exceptions.push(v.to_string());
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    if !exceptions.is_empty() && matches_no_proxy(target_addr, &exceptions.join(",")) {
        return None;
    }
    for (en_key, host_key, port_key, scheme) in [
        ("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "socks5"),
        ("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "http"),
        ("HTTPEnable", "HTTPProxy", "HTTPPort", "http"),
    ] {
        if kv.get(en_key).map(String::as_str) == Some("1") {
            if let (Some(h), Some(p)) = (kv.get(host_key), kv.get(port_key)) {
                let uri = format!("{scheme}://{h}:{p}");
                if let Ok(hop) = parse_proxy_uri(&uri) {
                    return Some(hop);
                }
            }
        }
    }
    None
}

/// Parses Windows `reg query HKCU\...\Internet Settings` output (`ProxyEnable`/`ProxyServer`/`ProxyOverride`).
pub fn parse_windows_inet_settings(output: &str, target_addr: &str) -> Option<ProxyHop> {
    let mut enabled = false;
    let mut server = String::new();
    let mut overrides = String::new();

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        match parts[0].to_ascii_lowercase().as_str() {
            "proxyenable" => {
                enabled = parts[2] == "0x1" || parts[2] == "1";
            }
            "proxyserver" => {
                server = parts[2..].join(" ");
            }
            "proxyoverride" => {
                overrides = parts[2..].join(" ");
            }
            _ => {}
        }
    }
    if !enabled || server.trim().is_empty() {
        return None;
    }
    if !overrides.is_empty() && matches_no_proxy(target_addr, &overrides) {
        return None;
    }
    // Windows ProxyServer can be `host:port` or `http=h:p;https=h:p;socks=h:p`
    if server.contains('=') {
        let mut by_scheme = std::collections::HashMap::<String, String>::new();
        for item in server.split(';') {
            if let Some((k, v)) = item.split_once('=') {
                by_scheme.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        for (k, scheme) in [("socks", "socks5"), ("https", "http"), ("http", "http")] {
            if let Some(hp) = by_scheme.get(k) {
                if let Ok(hop) = parse_proxy_uri(&format!("{scheme}://{hp}")) {
                    return Some(hop);
                }
            }
        }
        None
    } else {
        parse_proxy_uri(server.trim()).ok()
    }
}

/// Keeps `Ipv4Addr`/`Ipv6Addr` imports explicitly used for clarity across targets.
#[allow(dead_code)]
fn _ip_type_anchor(_: Ipv4Addr, _: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_basic_ntlm_socks5_and_chains_safely() {
        assert_eq!(
            parse_proxy_uri("socks5://alice:s%3Aecret@10.0.0.1:1080").unwrap(),
            ProxyHop::Socks5 {
                proxy_addr: "10.0.0.1:1080".into(),
                username: "alice".into(),
                password: "s:ecret".into(),
            }
        );
        assert_eq!(
            parse_proxy_uri("http://bob:pw@proxy.corp:3128").unwrap(),
            ProxyHop::HttpConnect {
                proxy_addr: "proxy.corp:3128".into(),
                auth: HttpProxyAuth::Basic {
                    username: "bob".into(),
                    password: "pw".into(),
                },
            }
        );
        assert_eq!(
            parse_proxy_uri("ntlm://CORP\\carol:p4ss@10.1.2.3:8080").unwrap(),
            ProxyHop::HttpConnect {
                proxy_addr: "10.1.2.3:8080".into(),
                auth: HttpProxyAuth::Ntlm {
                    domain: "CORP".into(),
                    username: "carol".into(),
                    password: "p4ss".into(),
                },
            }
        );
        // Support `ntlm://DOMAIN/user:pass@host:8080` and reject malformed host/port specs
        assert_eq!(
            parse_proxy_uri("ntlm://CORP/dave:pw@10.1.2.4:8080").unwrap(),
            ProxyHop::HttpConnect {
                proxy_addr: "10.1.2.4:8080".into(),
                auth: HttpProxyAuth::Ntlm {
                    domain: "CORP".into(),
                    username: "dave".into(),
                    password: "pw".into(),
                },
            }
        );
        assert!(parse_proxy_uri("http://:8080").is_err());
        assert!(parse_proxy_uri("http://[::1").is_err());
        assert!(parse_proxy_uri("http://::1").is_err());
        // Reject CRLF injection in credentials or proxy address
        assert!(parse_proxy_uri("http://u:p%0d%0aInjected@1.2.3.4:8080").is_err());
        assert!(parse_proxy_uri("http://1.2.3.4:8080\r\nX").is_err());

        let chain = parse_proxy_chain("http://u:p@10.0.0.1:3128;socks5://10.0.0.2:1080").unwrap();
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn matches_no_proxy_and_os_system_proxy_parsers() {
        assert!(matches_no_proxy(
            "10.20.30.40:443",
            "localhost,10.0.0.0/8,.corp.local"
        ));
        assert!(matches_no_proxy("[::ffff:10.20.30.40]:443", "10.0.0.0/8"));
        assert!(matches_no_proxy("[0:0:0:0:0:0:0:1]:443", "::1"));
        assert!(matches_no_proxy("127.0.0.1:8080", "127.0.0.1:8080"));
        assert!(!matches_no_proxy("127.0.0.1:443", "127.0.0.1:8080"));
        assert!(matches_no_proxy("api.corp.local.:443", ".corp.local"));
        assert!(!matches_no_proxy("192.168.1.1:443", "1.1"));
        assert!(matches_no_proxy("api.corp.local:443", ".corp.local"));
        assert!(!matches_no_proxy("evilcorp.local:443", ".corp.local"));
        assert!(matches_no_proxy("intranet:443", "<local>"));
        assert!(!matches_no_proxy(
            "external.example.com:443",
            "10.0.0.0/8,<local>"
        ));

        let scutil = r#"
<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254.0.0/16
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
"#;
        assert_eq!(
            parse_macos_scutil_proxy(scutil, "1.1.1.1:443"),
            Some(ProxyHop::Socks5 {
                proxy_addr: "127.0.0.1:7891".into(),
                username: String::new(),
                password: String::new(),
            })
        );
        assert_eq!(parse_macos_scutil_proxy(scutil, "printer.local:443"), None);

        let win_reg = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    http=10.1.1.1:8080;https=10.1.1.2:8443
    ProxyOverride    REG_SZ    *.internal;<local>
"#;
        assert_eq!(
            parse_windows_inet_settings(win_reg, "example.com:443"),
            Some(ProxyHop::HttpConnect {
                proxy_addr: "10.1.1.2:8443".into(),
                auth: HttpProxyAuth::None,
            })
        );
        assert_eq!(
            parse_windows_inet_settings(win_reg, "db.internal:443"),
            None
        );
    }
}
