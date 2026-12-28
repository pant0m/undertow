//! Host, Origin, Fetch-Metadata, CSRF, and strict security header enforcement.

use std::net::{IpAddr, SocketAddr};

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;

pub const STRICT_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

#[derive(Debug, Clone)]
pub struct OriginPolicy {
    pub local_addr: SocketAddr,
    pub is_https: bool,
    pub trusted_proxy: bool,
    pub public_origin: Option<String>,
    pub public_host: Option<String>,
}

impl OriginPolicy {
    pub fn validate_and_build(
        local_addr: SocketAddr,
        is_https: bool,
        trusted_proxy: bool,
        public_origin: Option<String>,
    ) -> anyhow::Result<Self> {
        let mut norm_origin = None;
        let mut pub_host = None;
        if let Some(raw) = public_origin {
            let trimmed = raw.trim().trim_end_matches('/').to_ascii_lowercase();
            let rest = trimmed
                .strip_prefix("https://")
                .ok_or_else(|| anyhow::anyhow!("--web-public-origin must start with https://"))?;
            if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
                anyhow::bail!(
                    "--web-public-origin must be a bare origin like https://panel.example.com"
                );
            }
            let host_str = rest.to_string();
            norm_origin = Some(trimmed);
            pub_host = Some(host_str);
        }
        Ok(Self {
            local_addr,
            is_https,
            trusted_proxy,
            public_origin: norm_origin,
            public_host: pub_host,
        })
    }

    pub fn is_secure_transport(&self) -> bool {
        self.is_https || (self.trusted_proxy && self.public_origin.is_some())
    }

    pub fn cookie_name(&self) -> &'static str {
        if self.is_secure_transport() {
            "__Host-ut_session"
        } else {
            "ut_session"
        }
    }

    pub fn host_allowed(&self, headers: &HeaderMap) -> bool {
        let Some(host_hdr) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let h = host_hdr.trim().to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        if let Some(ph) = &self.public_host {
            if h == *ph {
                return true;
            }
            if let Some(stripped) = h.strip_suffix(":443") {
                if stripped == *ph {
                    return true;
                }
            }
        }
        let (host_only, port_part) = parse_host_port(&h);
        let Some(host_only) = host_only else {
            return false;
        };
        let default_port = if self.is_https { 443 } else { 80 };
        let expected_port = self.local_addr.port();
        if let Some(p) = port_part {
            if p != expected_port {
                return false;
            }
        } else if expected_port != default_port {
            return false;
        }
        if host_only == "127.0.0.1" || host_only == "localhost" || host_only == "::1" {
            return true;
        }
        self.is_https && host_only == self.local_addr.ip().to_string()
    }

    pub fn allowed_origins(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(po) = &self.public_origin {
            out.push(po.clone());
        }
        let scheme = if self.is_https { "https" } else { "http" };
        let port = self.local_addr.port();
        let default_port = if self.is_https { 443 } else { 80 };
        for h in ["127.0.0.1", "localhost", "[::1]"] {
            out.push(format!("{scheme}://{h}:{port}"));
            if port == default_port {
                out.push(format!("{scheme}://{h}"));
            }
        }
        if !self.local_addr.ip().is_loopback() && self.is_https {
            match self.local_addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(format!("https://{ip}:{port}"));
                    if port == 443 {
                        out.push(format!("https://{ip}"));
                    }
                }
                IpAddr::V6(ip) => {
                    out.push(format!("https://[{ip}]:{port}"));
                    if port == 443 {
                        out.push(format!("https://[{ip}]"));
                    }
                }
            }
        }
        out
    }

    pub fn is_cross_site_fetch(headers: &HeaderMap) -> bool {
        headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("cross-site"))
    }

    /// Strict same-origin validation for login, mutations, and WebSocket upgrades.
    pub fn origin_allowed(&self, headers: &HeaderMap, require_origin: bool) -> bool {
        if Self::is_cross_site_fetch(headers) {
            return false;
        }
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                return false;
            }
        }
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_end_matches('/').to_ascii_lowercase());
        match origin {
            Some(o) => {
                if o == "null" || o.is_empty() {
                    return false;
                }
                self.allowed_origins().iter().any(|allowed| allowed == &o)
            }
            None => !require_origin,
        }
    }
}

fn parse_host_port(h: &str) -> (Option<String>, Option<u16>) {
    if h.starts_with('[') {
        if let Some(end) = h.find(']') {
            let ip = h[1..end].to_string();
            let rest = &h[end + 1..];
            if rest.is_empty() {
                return (Some(ip), None);
            }
            if let Some(p) = rest.strip_prefix(':').and_then(|s| s.parse::<u16>().ok()) {
                return (Some(ip), Some(p));
            }
        }
        return (None, None);
    }
    if let Some((hs, ps)) = h.rsplit_once(':') {
        if let Ok(p) = ps.parse::<u16>() {
            return (Some(hs.to_string()), Some(p));
        }
        return (None, None);
    }
    (Some(h.to_string()), None)
}

/// Applies strict security headers to EVERY HTTP response (pages, assets, JSON, redirects, errors).
/// Sets `Connection: close` on short non-SSE/non-WS responses so raw HTTP/1.1 clients finish promptly.
pub fn apply_security_headers(resp: &mut Response, is_https_transport: bool) {
    let status = resp.status();
    let is_sse = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/event-stream"));
    let is_upgrade = status == StatusCode::SWITCHING_PROTOCOLS;

    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // Use `same-origin` rather than `no-referrer`: cross-origin destinations still receive no
    // Referer, while Chromium preserves the real `Origin` header (instead of `Origin: null`) on
    // same-origin `<form method="post">` submissions such as `/login`.
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if is_https_transport {
        hdrs.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    if !is_sse && !is_upgrade {
        hdrs.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}
