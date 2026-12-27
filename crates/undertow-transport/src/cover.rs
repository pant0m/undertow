//! Covert RFC 6455 upgrade client/server with decoy fallback and profile-driven headers.
//!
//! Unlike `ws.rs` (which returns a fixed 404 and uses `x-ut-ticket`), this module:
//! - Sends standard `Cookie` / `Authorization: Bearer` / `Sec-WebSocket-Protocol` auth headers;
//! - Mints short-TTL Ed25519-signed Ticket v3 tokens;
//! - Routes ALL unauthenticated or malformed requests (wrong path, wrong Host, bad token,
//!   missing Upgrade, non-GET) into the configured decoy (reverse proxy to a real HTTP
//!   site or static directory), returning zero protocol-specific error signatures;
//! - Fails closed: authenticated tunnels never fall back to plaintext TCP.

use std::io;
use std::path::Path;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::WebSocketStream;
use undertow_crypto::fill_random;

use crate::preauth::PrefixedStream;
use crate::profile::{DecoyKind, ProfileAuthKind, WireProfile};
use crate::ticket::{
    extract_ticket_candidates, format_auth_header, mint_ticket_v3, verify_ticket_v3,
};
use crate::ws::WsByteStream;
use crate::{BoxStream, TransportError};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEAD: usize = 32 * 1024;
const DECOY_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DECOY_PROXY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub fn ws_accept_value(key: &str) -> String {
    let mut buf = Vec::with_capacity(key.len() + WS_GUID.len());
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(WS_GUID.as_bytes());
    let d = digest(&SHA1_FOR_LEGACY_USE_ONLY, &buf);
    STANDARD.encode(d.as_ref())
}

struct ParsedHttpHead {
    method: String,
    uri: String,
    /// `(lowercase_name, value)`
    headers: Vec<(String, String)>,
}

impl ParsedHttpHead {
    fn values(&self, name_lower: &str) -> Vec<String> {
        self.headers
            .iter()
            .filter(|(k, _)| k == name_lower)
            .map(|(_, v)| v.clone())
            .collect()
    }

    fn first(&self, name_lower: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k == name_lower)
            .map(|(_, v)| v.clone())
    }

    fn request_path(&self) -> &str {
        self.uri.split('?').next().unwrap_or("")
    }
}

fn parse_http_head(raw: &[u8]) -> Option<ParsedHttpHead> {
    let text = std::str::from_utf8(raw).ok()?;
    let end = text.find("\r\n\r\n")? + 4;
    let head = &text[..end];
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let uri = parts.next()?.to_string();
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Some(ParsedHttpHead {
        method,
        uri,
        headers,
    })
}

async fn read_http_head_until_delim<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout_dur: Duration,
) -> Result<(Vec<u8>, Vec<u8>), TransportError> {
    timeout(timeout_dur, async {
        let mut buf = Vec::with_capacity(4096);
        let mut scratch = [0u8; 2048];
        loop {
            if let Some(pos) = find_double_crlf(&buf) {
                let rest = buf.split_off(pos);
                return Ok((buf, rest));
            }
            if buf.len() >= MAX_HTTP_HEAD {
                return Err(TransportError::HttpFraming("HTTP head too large".into()));
            }
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(TransportError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed before HTTP request",
                    )));
                }
                return Err(TransportError::HttpFraming("incomplete HTTP head".into()));
            }
            buf.extend_from_slice(&scratch[..n]);
        }
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn apply_cover_padding(stream: BoxStream, profile: &WireProfile) -> BoxStream {
    if profile.padding_enabled() {
        Box::new(crate::padding::PaddingStream::new(
            stream,
            profile.padding.buckets.clone(),
            profile.padding.max_pad,
        ))
    } else {
        stream
    }
}

pub async fn client_cover_upgrade(
    stream: BoxStream,
    identity: &crate::IdentityKeyPair,
    profile: &WireProfile,
    host_override: Option<&str>,
) -> Result<BoxStream, TransportError> {
    profile.validate()?;
    if profile.padding.jitter_ms > 0 {
        let mut r = [0u8; 2];
        let _ = fill_random(&mut r);
        let ms = u16::from_be_bytes(r) as u64 % (profile.padding.jitter_ms + 1);
        if ms > 0 {
            sleep(Duration::from_millis(ms)).await;
        }
    }

    let token = mint_ticket_v3(identity, &profile.path)?;
    let mut key_raw = [0u8; 16];
    fill_random(&mut key_raw).map_err(|_| TransportError::InvalidSecret)?;
    let key = STANDARD.encode(key_raw);
    let want_accept = ws_accept_value(&key);
    let host_hdr = host_override.unwrap_or(&profile.host);

    let mut req = String::with_capacity(512);
    req.push_str(&format!("GET {} HTTP/1.1\r\n", profile.expected_uri()));
    req.push_str(&format!("Host: {host_hdr}\r\n"));
    req.push_str("Upgrade: websocket\r\nConnection: Upgrade\r\n");
    req.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
    req.push_str("Sec-WebSocket-Version: 13\r\n");
    for (k, v) in &profile.headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    let (auth_name, auth_val) = format_auth_header(profile, &token);
    req.push_str(&format!("{auth_name}: {auth_val}\r\n"));
    req.push_str("\r\n");

    let mut s = stream;
    timeout(Duration::from_secs(10), async {
        s.write_all(req.as_bytes()).await?;
        s.flush().await?;
        Ok::<(), TransportError>(())
    })
    .await
    .map_err(|_| TransportError::Timeout)??;

    let (head, leftover) = read_http_head_until_delim(&mut s, Duration::from_secs(10)).await?;
    let first_line = text_first_line(&head);
    if !first_line.starts_with("HTTP/1.1 101 ") && first_line.trim() != "HTTP/1.1 101" {
        return Err(TransportError::CoverAuthFailed);
    }
    let got_accept = parse_response_header(&head, "sec-websocket-accept");
    if got_accept.as_deref() != Some(want_accept.as_str()) {
        return Err(TransportError::CoverAuthFailed);
    }

    let wrapped: BoxStream = if leftover.is_empty() {
        s
    } else {
        Box::new(PrefixedStream::new(s, &leftover))
    };
    let ws = WebSocketStream::from_raw_socket(wrapped, Role::Client, None).await;
    let boxed: BoxStream = Box::new(WsByteStream::new(ws));
    Ok(apply_cover_padding(boxed, profile))
}

fn text_first_line(raw: &[u8]) -> &str {
    std::str::from_utf8(raw)
        .unwrap_or("")
        .split("\r\n")
        .next()
        .unwrap_or("")
}

fn parse_response_header(raw: &[u8], name_lower: &str) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name_lower) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub async fn server_cover_upgrade(
    stream: BoxStream,
    profile: &WireProfile,
    replay_cache: &crate::ratelimit::NonceReplayCache,
    ticket_verifier: Option<&crate::ticket::TicketVerifier>,
) -> Result<BoxStream, TransportError> {
    profile.validate()?;
    let mut s = stream;
    let (head, leftover) = match read_http_head_until_delim(&mut s, Duration::from_secs(5)).await {
        Ok(v) => v,
        Err(TransportError::Timeout) => return Err(TransportError::Timeout),
        Err(e) => return Err(e),
    };

    let authenticated = authenticate_upgrade(&head, profile, replay_cache, ticket_verifier);
    let Some(sec_key) = authenticated else {
        // All non-authenticated traffic goes to decoy — never returns a tunnel stream.
        serve_decoy(s, &head, &profile.decoy).await;
        return Err(TransportError::DecoyHandled);
    };

    let mut resp = String::with_capacity(256);
    resp.push_str(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
    );
    resp.push_str(&format!(
        "Sec-WebSocket-Accept: {}\r\n",
        ws_accept_value(&sec_key)
    ));
    if matches!(profile.auth_kind, ProfileAuthKind::Subprotocol) {
        resp.push_str(&format!(
            "Sec-WebSocket-Protocol: {}\r\n",
            profile.subprotocol_first()
        ));
    }
    resp.push_str("\r\n");

    let prefix = leftover;

    s.write_all(resp.as_bytes()).await?;
    s.flush().await?;

    let wrapped: BoxStream = if prefix.is_empty() {
        s
    } else {
        Box::new(PrefixedStream::new(s, &prefix))
    };
    let ws = WebSocketStream::from_raw_socket(wrapped, Role::Server, None).await;
    let boxed: BoxStream = Box::new(WsByteStream::new(ws));
    Ok(apply_cover_padding(boxed, profile))
}

/// Returns `Some((Sec-WebSocket-Key, extra_auth_bytes))` only if fully authenticated.
/// `extra_auth_bytes` is always empty (kept separate from `leftover` clarity).
fn authenticate_upgrade(
    head: &[u8],
    profile: &WireProfile,
    replay_cache: &crate::ratelimit::NonceReplayCache,
    ticket_verifier: Option<&crate::ticket::TicketVerifier>,
) -> Option<String> {
    let parsed = parse_http_head(head)?;
    if !parsed.method.eq_ignore_ascii_case("GET") {
        return None;
    }
    if parsed.uri != profile.expected_uri() && parsed.request_path() != profile.path {
        return None;
    }
    if !profile.host_matches(&parsed.first("host")?) {
        return None;
    }
    let upgrade = parsed.first("upgrade")?;
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return None;
    }
    let key = parsed.first("sec-websocket-key")?;
    if key.is_empty() || key.len() > 128 || !key.is_ascii() {
        return None;
    }
    let ver = parsed.first("sec-websocket-version")?;
    if ver.trim() != "13" {
        return None;
    }

    let vals = parsed.values(&profile.auth_header_name());
    if vals.is_empty() {
        return None;
    }
    let candidates = extract_ticket_candidates(profile, &vals);
    for token in candidates {
        let Ok(payload) =
            verify_ticket_v3(&token, &profile.path, profile.ticket_ttl_secs, replay_cache)
        else {
            continue;
        };
        if let Some(v) = ticket_verifier {
            if !v(&payload) {
                continue;
            }
        }
        return Some(key);
    }
    None
}

pub async fn serve_decoy(stream: BoxStream, head: &[u8], decoy: &crate::profile::DecoyConfig) {
    match decoy.kind {
        DecoyKind::Proxy => {
            if let Some(up) = &decoy.upstream {
                if let Ok(Ok(mut backend)) =
                    timeout(DECOY_CONNECT_TIMEOUT, TcpStream::connect(up)).await
                {
                    let _ = backend.set_nodelay(true);
                    let mut inbound = stream;
                    if backend.write_all(head).await.is_ok() {
                        let _ = timeout(
                            DECOY_PROXY_IDLE_TIMEOUT,
                            tokio::io::copy_bidirectional(&mut inbound, &mut backend),
                        )
                        .await;
                    }
                }
            }
        }
        DecoyKind::Static => {
            serve_static_decoy(stream, head, decoy.root.as_deref()).await;
        }
    }
}

async fn write_simple_http<W: AsyncWrite + Unpin>(
    w: &mut W,
    status_line: &str,
    content_type: &str,
    body: &[u8],
) {
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n",
        body.len()
    );
    let _ = w.write_all(resp.as_bytes()).await;
    let _ = w.write_all(body).await;
    let _ = w.flush().await;
}

async fn serve_static_decoy(mut stream: BoxStream, head: &[u8], root: Option<&Path>) {
    let Some(parsed) = parse_http_head(head) else {
        write_simple_http(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"400 Bad Request\n",
        )
        .await;
        return;
    };
    let Some(root) = root else {
        write_simple_http(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            b"<!doctype html><html><body><h1>OK</h1></body></html>\n",
        )
        .await;
        return;
    };

    let uri_path = parsed.request_path();
    if uri_path.split('/').any(|seg| seg == "..") {
        write_simple_http(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"404 Not Found\n",
        )
        .await;
        return;
    }
    let rel = uri_path.trim_start_matches('/');
    let candidate = if rel.is_empty() {
        root.join("index.html")
    } else {
        root.join(rel)
    };

    if let Some(file_bytes) = read_static_file_bounded(&candidate, root) {
        let ct = content_type_for(&candidate);
        write_simple_http(&mut stream, "200 OK", ct, &file_bytes).await;
    } else {
        write_simple_http(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"404 Not Found\n",
        )
        .await;
    }
}

fn read_static_file_bounded(path: &Path, root: &Path) -> Option<Vec<u8>> {
    let canon_root = root.canonicalize().ok()?;
    let canon = path.canonicalize().ok()?;
    if !canon.starts_with(&canon_root) {
        return None;
    }
    let meta = std::fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return None;
    }
    std::fs::read(&canon).ok()
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}
