//! Pure-Rust HTTPS / loopback-HTTP pull client for Standby -> Primary HA bundle replication.

use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_transport::tls::{
    build_client_tls_config, build_client_tls_config_webpki, wrap_tls_client,
    wrap_tls_client_strict,
};

use crate::services::webhooks::parse_url_parts;

use super::HaSyncBundle;

const HA_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HA_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

pub(super) async fn fetch_remote_bundle(
    primary_base_url: &str,
    bearer_token: &str,
    tls_pin_sha256: Option<&str>,
) -> Result<HaSyncBundle> {
    let base = primary_base_url.trim().trim_end_matches('/');
    if base.contains('?') || base.contains('#') {
        bail!("HA primary URL must not contain query string or fragment");
    }
    let full_url = format!("{base}/api/v1/ha/bundle");
    let parsed = parse_url_parts(&full_url)?;

    let tok = bearer_token.trim();
    if tok.is_empty()
        || tok
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ')
    {
        bail!("HA sync token contains invalid characters or is empty");
    }

    let addrs: Vec<std::net::SocketAddr> = timeout(
        HA_HTTP_TIMEOUT,
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("HA primary DNS resolve timed out"))??
    .collect();
    if addrs.is_empty() {
        bail!("HA primary DNS returned no addresses");
    }
    if !parsed.is_https && addrs.iter().any(|a| !a.ip().is_loopback()) {
        bail!(
            "refusing plaintext HTTP HA sync to non-loopback primary {:?}; configure https://",
            parsed.host
        );
    }

    let host_hdr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else if (parsed.is_https && parsed.port == 443) || (!parsed.is_https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {tok}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        parsed.path_and_query,
    );

    let raw_resp = timeout(HA_HTTP_TIMEOUT, async {
        let mut last_err = None;
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = match connected {
            Some(s) => s,
            None => {
                return Err(anyhow::anyhow!(
                    "failed to connect to HA primary: {}",
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "no reachable address".to_string())
                ));
            }
        };
        let mut resp = Vec::with_capacity(8192);
        if parsed.is_https {
            let mut stream = if let Some(pin) = tls_pin_sha256.filter(|p| !p.trim().is_empty()) {
                let cfg = build_client_tls_config(Some(pin), &[b"http/1.1"])?;
                wrap_tls_client(tcp, cfg, &parsed.host).await?
            } else {
                let cfg = build_client_tls_config_webpki(&[b"http/1.1"])?;
                wrap_tls_client_strict(tcp, cfg, &parsed.host).await?
            };
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            read_bounded(&mut stream, &mut resp).await?;
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes()).await?;
            tcp.flush().await?;
            read_bounded(&mut tcp, &mut resp).await?;
        }
        Ok::<Vec<u8>, anyhow::Error>(resp)
    })
    .await
    .map_err(|_| anyhow::anyhow!("HA bundle fetch timed out"))??;

    let Some(split_pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        bail!("malformed HTTP response from HA primary");
    };
    let head = std::str::from_utf8(&raw_resp[..split_pos])?;
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_raw = &raw_resp[split_pos + 4..];
    let is_chunked = head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = if is_chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };

    if code != 200 {
        let preview = String::from_utf8_lossy(&body[..body.len().min(200)]);
        bail!("HA primary returned HTTP {code}: {preview}");
    }
    let bundle: HaSyncBundle = serde_json::from_slice(&body)?;
    Ok(bundle)
}

async fn read_bounded<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    out: &mut Vec<u8>,
) -> Result<()> {
    let mut tmp = [0u8; 8192];
    loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_HA_BUNDLE_BYTES {
            bail!("HA bundle response exceeded {MAX_HA_BUNDLE_BYTES} bytes");
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

fn decode_chunked(mut raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = raw.windows(2).position(|w| w == b"\r\n") else {
            bail!("truncated chunked HA response");
        };
        let size_str = std::str::from_utf8(&raw[..crlf])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(size_str, 16)
            .map_err(|_| anyhow::anyhow!("invalid chunk size in HA response"))?;
        raw = &raw[crlf + 2..];
        if len == 0 {
            break;
        }
        let Some(chunk_end) = len.checked_add(2) else {
            bail!("chunk size overflow in HA response");
        };
        if raw.len() < chunk_end || &raw[len..chunk_end] != b"\r\n" {
            bail!("malformed chunked HA body");
        }
        out.extend_from_slice(&raw[..len]);
        raw = &raw[chunk_end..];
    }
    Ok(out)
}
