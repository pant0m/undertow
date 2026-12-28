//! SSRF-hardened HTTP/1.1 + WebPKI TLS 1.3 webhook delivery engine and channel payload builders.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_transport::hmac_sha256;
use undertow_transport::tls::{build_client_tls_config_webpki, wrap_tls_client_strict};

use crate::services::telemetry::TelemetryRegistry;

use super::{AlertPayload, StoredWebhook, WebhookChannel, WebhookDeliveryResult};

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub(crate) struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

pub fn redact_webhook_url(raw: &str) -> String {
    let Ok(parsed) = parse_url_parts(raw) else {
        return "<invalid-url>".to_string();
    };
    let path_only = parsed.path_and_query.split('?').next().unwrap_or("/");
    let path_lower = path_only.to_ascii_lowercase();
    let redacted_path = if let Some(idx) = path_lower.find("/bot") {
        let rest = &path_only[idx + 4..];
        if let Some(slash) = rest.find('/') {
            format!("{}/bot***{}", &path_only[..idx], &rest[slash..])
        } else {
            format!("{}/bot***", &path_only[..idx])
        }
    } else if let Some(idx) = path_lower.find("/services/") {
        format!("{}/services/***", &path_only[..idx])
    } else {
        let segs: Vec<&str> = path_only.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            format!("/{}/***", segs[..segs.len() - 1].join("/"))
        } else if segs.len() == 1 {
            "/***".to_string()
        } else {
            "/".to_string()
        }
    };
    let has_q = parsed.path_and_query.contains('?');
    let port_part = match (parsed.is_https, parsed.port) {
        (true, 443) | (false, 80) => String::new(),
        (_, p) => format!(":{p}"),
    };
    format!(
        "{}://{}{}{}{}",
        if parsed.is_https { "https" } else { "http" },
        parsed.host,
        port_part,
        redacted_path,
        if has_q { "?***" } else { "" }
    )
}

pub(crate) fn parse_url_parts(raw: &str) -> Result<ParsedUrl> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 2048
        || s.contains('#')
        || s.bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid URL characters, fragment, or length");
    }
    let (is_https, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("URL must start with https://");
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        bail!("URL authority must not be empty or embed credentials");
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some(end) = inner.find(']') else {
            bail!("unclosed IPv6 host bracket");
        };
        let h = &inner[..end];
        let after = &inner[end + 1..];
        let p = if after.is_empty() {
            if is_https {
                443
            } else {
                80
            }
        } else if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().context("invalid URL port")?
        } else {
            bail!("invalid IPv6 URL authority");
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().context("invalid URL port")?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };
    if host.is_empty() || port == 0 {
        bail!("invalid URL host or port");
    }
    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

pub(super) fn parse_and_validate_url(raw: &str, allow_private_for_test: bool) -> Result<ParsedUrl> {
    let parsed = parse_url_parts(raw)?;
    if !parsed.is_https && !allow_private_for_test {
        bail!("webhook URL must use https:// (plaintext http:// is forbidden)");
    }
    if !allow_private_for_test {
        let lower = parsed.host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".internal") {
            bail!("webhook URL host {lower:?} is blocked by SSRF policy");
        }
        if let Ok(ip) = parsed.host.parse::<IpAddr>() {
            if is_forbidden_webhook_ip(ip) {
                bail!("webhook IP {ip} is blocked by SSRF policy");
            }
        }
    }
    Ok(parsed)
}

pub fn is_forbidden_webhook_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] <= 1) // NAT64 64:ff9b::/96 & 64:ff9b:1::/48
        || (seg[0..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible ::/96
        || (seg[0..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0) // IPv4-translated ::ffff:0:0:0/96
        || seg[0] == 0x2002 // 6to4
        || (seg[0] == 0x2001 && seg[1] == 0x0000) // Teredo
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // Discard 100::/64
}

fn build_channel_request(
    wh: &StoredWebhook,
    parsed: &ParsedUrl,
    payload: &AlertPayload,
) -> (String, Vec<(String, String)>, Vec<u8>) {
    let mut path = parsed.path_and_query.clone();
    let mut extra_headers = Vec::new();
    let body_json = match wh.channel {
        WebhookChannel::Generic => {
            let v = serde_json::json!({
                "event": payload.kind.as_str(),
                "severity": payload.kind.severity(),
                "title": payload.title,
                "message": payload.message,
                "subject": payload.subject,
                "detail": payload.detail,
                "timestamp_unix_ms": payload.timestamp_unix_ms,
            });
            let body = serde_json::to_vec(&v).unwrap_or_default();
            if !wh.secret.is_empty() {
                let tag = hmac_sha256(wh.secret.as_bytes(), &body);
                extra_headers.push((
                    "X-Undertow-Signature-256".to_string(),
                    format!("sha256={}", hex::encode(tag)),
                ));
            }
            return (path, extra_headers, body);
        }
        WebhookChannel::Feishu => {
            let ts_secs = (payload.timestamp_unix_ms / 1000).to_string();
            let mut obj = serde_json::json!({
                "msg_type": "text",
                "content": { "text": payload.message },
            });
            if !wh.secret.is_empty() {
                let key = format!("{ts_secs}\n{}", wh.secret);
                let tag = hmac_sha256(key.as_bytes(), b"");
                let sign = base64::engine::general_purpose::STANDARD.encode(tag);
                obj["timestamp"] = serde_json::Value::String(ts_secs);
                obj["sign"] = serde_json::Value::String(sign);
            }
            obj
        }
        WebhookChannel::Dingtalk => {
            if !wh.secret.is_empty() {
                let ts_ms = payload.timestamp_unix_ms;
                let string_to_sign = format!("{ts_ms}\n{}", wh.secret);
                let tag = hmac_sha256(wh.secret.as_bytes(), string_to_sign.as_bytes());
                let sign_b64 = base64::engine::general_purpose::STANDARD.encode(tag);
                let sign_enc = percent_encode_component(&sign_b64);
                let sep = if path.contains('?') { '&' } else { '?' };
                path = format!("{path}{sep}timestamp={ts_ms}&sign={sign_enc}");
            }
            serde_json::json!({
                "msgtype": "text",
                "text": { "content": payload.message },
            })
        }
        WebhookChannel::Telegram => serde_json::json!({
            "chat_id": wh.chat_id,
            "text": payload.message,
        }),
        WebhookChannel::Slack => serde_json::json!({
            "text": payload.message,
        }),
    };
    (
        path,
        extra_headers,
        serde_json::to_vec(&body_json).unwrap_or_default(),
    )
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(super) async fn deliver_once(
    wh: &StoredWebhook,
    payload: &AlertPayload,
    allow_private_for_test: bool,
    telemetry: &TelemetryRegistry,
) -> WebhookDeliveryResult {
    let started = Instant::now();
    let parsed = match parse_and_validate_url(&wh.url, allow_private_for_test) {
        Ok(p) => p,
        Err(e) => {
            telemetry.record_webhook_ssrf_blocked();
            return WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms: started.elapsed().as_millis() as u64,
                error: Some(e.to_string()),
            };
        }
    };

    let addrs: Vec<SocketAddr> = match timeout(
        DELIVERY_TIMEOUT,
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => {
            telemetry.record_webhook_err();
            return WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms: started.elapsed().as_millis() as u64,
                error: Some(format!("DNS resolve failed: {e}")),
            };
        }
        Err(_) => {
            telemetry.record_webhook_err();
            return WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms: started.elapsed().as_millis() as u64,
                error: Some("DNS resolve timed out".to_string()),
            };
        }
    };

    if addrs.is_empty() {
        telemetry.record_webhook_err();
        return WebhookDeliveryResult {
            ok: false,
            status_code: None,
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some("DNS returned no addresses".to_string()),
        };
    }

    if !allow_private_for_test && addrs.iter().any(|a| is_forbidden_webhook_ip(a.ip())) {
        telemetry.record_webhook_ssrf_blocked();
        return WebhookDeliveryResult {
            ok: false,
            status_code: None,
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(
                "webhook target resolved to private/loopback/reserved IP (SSRF blocked)"
                    .to_string(),
            ),
        };
    }

    let pinned_addr = addrs[0];
    let (path, extra_headers, body) = build_channel_request(wh, &parsed, payload);
    let host_hdr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else if (parsed.is_https && parsed.port == 443) || (!parsed.is_https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let mut req_buf = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Undertow-Alert/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req_buf.push_str(&format!("{k}: {v}\r\n"));
    }
    req_buf.push_str("\r\n");

    let mut req_bytes = req_buf.into_bytes();
    req_bytes.extend_from_slice(&body);

    let send_res: Result<u16> = timeout(DELIVERY_TIMEOUT, async {
        let tcp = TcpStream::connect(pinned_addr).await?;
        let code = if parsed.is_https {
            let tls_cfg = build_client_tls_config_webpki(&[b"http/1.1"])?;
            let mut tls = wrap_tls_client_strict(tcp, tls_cfg, &parsed.host).await?;
            tls.write_all(&req_bytes).await?;
            tls.flush().await?;
            read_http_status_code(&mut tls).await?
        } else {
            let mut tcp = tcp;
            tcp.write_all(&req_bytes).await?;
            tcp.flush().await?;
            read_http_status_code(&mut tcp).await?
        };
        Ok(code)
    })
    .await
    .map_err(|_| anyhow::anyhow!("webhook HTTP delivery timed out"))
    .and_then(|r| r);

    let latency_ms = started.elapsed().as_millis() as u64;
    match send_res {
        Ok(code) if (200..300).contains(&code) => {
            telemetry.record_webhook_ok();
            WebhookDeliveryResult {
                ok: true,
                status_code: Some(code),
                latency_ms,
                error: None,
            }
        }
        Ok(code) => {
            telemetry.record_webhook_err();
            WebhookDeliveryResult {
                ok: false,
                status_code: Some(code),
                latency_ms,
                error: Some(format!("webhook returned HTTP {code}")),
            }
        }
        Err(e) => {
            telemetry.record_webhook_err();
            WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms,
                error: Some(e.to_string()),
            }
        }
    }
}

async fn read_http_status_code<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<u16> {
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 512];
    while buf.len() < MAX_RESPONSE_BYTES {
        let cap = (MAX_RESPONSE_BYTES - buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..cap]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.contains(&b'\n') {
            break;
        }
    }
    let line_end = buf
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(buf.len());
    let status_line = std::str::from_utf8(&buf[..line_end])
        .map_err(|_| anyhow::anyhow!("non-UTF8 webhook HTTP status line"))?;
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("malformed webhook HTTP response"))
}
