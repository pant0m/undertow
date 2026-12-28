//! Stealth authenticated HTTP GET hook for `ws`/`wss` listeners.
//!
//! Only activates when an incoming HTTP/1.x `GET` request has NO `Upgrade: websocket` header AND
//! matches an explicit high-entropy short-lived token via `HttpGetHook`. Every other request
//! (including WebSocket upgrades, Covert tickets, and unauthorized probes) is replayed verbatim
//! via `PrefixedStream` so passive/active scanners observe zero behavioral difference.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::preauth::PrefixedStream;
use crate::{BoxStream, TransportError};

const HOOK_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const HOOK_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const MAX_HOOK_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONCURRENT_HOOK_TRANSFERS: usize = 24;

static HOOK_TRANSFER_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn transfer_semaphore() -> Arc<Semaphore> {
    HOOK_TRANSFER_SEM
        .get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_HOOK_TRANSFERS)))
        .clone()
}

#[derive(Debug, Clone)]
pub enum HttpHookBody {
    Bytes(Vec<u8>),
    FilePath(PathBuf),
}

#[derive(Debug, Clone)]
pub struct HttpHookResponse {
    pub status_line: &'static str,
    pub content_type: &'static str,
    pub body: HttpHookBody,
}

pub type HttpGetHook = Arc<dyn Fn(&str) -> Option<HttpHookResponse> + Send + Sync>;

fn parse_non_upgrade_get_uri(head: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(head).ok()?;
    let end = text.find("\r\n\r\n")?;
    let mut lines = text[..end].split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    let version = parts.next()?;
    if method != "GET" || parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("upgrade")
                && v.to_ascii_lowercase().contains("websocket")
            {
                return None;
            }
        }
    }
    Some(uri)
}

/// Peeks the incoming HTTP/1.x request head on `stream`. If it is a plain `GET` (non-WebSocket)
/// matching `hook`, spawns bounded streaming delivery and returns `Err(TransportError::HttpHookServed)`.
/// Otherwise replays all read bytes intact inside a `PrefixedStream` for normal WS/Covert handling.
pub async fn maybe_serve_http_hook(
    mut stream: BoxStream,
    hook: &HttpGetHook,
) -> Result<BoxStream, TransportError> {
    let mut buf = Vec::with_capacity(2048);
    let mut scratch = [0u8; 1024];

    let read_res = timeout(HOOK_HEAD_TIMEOUT, async {
        loop {
            if buf.len() >= MAX_HTTP_HEAD_BYTES {
                return Ok::<bool, io::Error>(false);
            }
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                return Ok(false);
            }
            let prev_len = buf.len();
            buf.extend_from_slice(&scratch[..n]);
            if buf.len() >= 4 && !buf.starts_with(b"GET ") {
                return Ok(false);
            }
            let scan_from = prev_len.saturating_sub(3);
            if buf[scan_from..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(true);
            }
        }
    })
    .await;

    let head_complete = match read_res {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => return Err(TransportError::Io(e)),
        Err(_) => return Err(TransportError::Timeout),
    };

    if head_complete {
        if let Some(uri) = parse_non_upgrade_get_uri(&buf) {
            if let Some(resp) = hook(uri) {
                let permit = transfer_semaphore()
                    .try_acquire_owned()
                    .map_err(|_| TransportError::RateLimited)?;
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = timeout(HOOK_TRANSFER_TIMEOUT, write_hook_response(stream, resp)).await;
                });
                return Err(TransportError::HttpHookServed);
            }
        }
    }

    Ok(Box::new(PrefixedStream::new(stream, &buf)))
}

async fn write_hook_response(mut stream: BoxStream, resp: HttpHookResponse) -> io::Result<()> {
    match resp.body {
        HttpHookBody::Bytes(data) => {
            let hdr = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                resp.status_line,
                resp.content_type,
                data.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(&data).await?;
            stream.flush().await?;
            let _ = stream.shutdown().await;
            Ok(())
        }
        HttpHookBody::FilePath(path) => {
            let lmeta = tokio::fs::symlink_metadata(&path).await?;
            if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing non-regular or symlink file",
                ));
            }
            let file = tokio::fs::File::open(&path).await?;
            let meta = file.metadata().await?;
            if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_HOOK_FILE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "hosted binary size out of bounds",
                ));
            }
            let len = meta.len();
            let hdr = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                resp.status_line, resp.content_type, len
            );
            stream.write_all(hdr.as_bytes()).await?;
            let mut bounded = file.take(len);
            tokio::io::copy(&mut bounded, &mut stream).await?;
            stream.flush().await?;
            let _ = stream.shutdown().await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_only_plain_http_get_and_skips_websocket_upgrades() {
        assert_eq!(
            parse_non_upgrade_get_uri(
                b"GET /api/v1/stream?_utb=abc&t=sh HTTP/1.1\r\nHost: a\r\n\r\n"
            ),
            Some("/api/v1/stream?_utb=abc&t=sh")
        );
        assert_eq!(
            parse_non_upgrade_get_uri(
                b"GET /api/v1/stream HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            ),
            None
        );
        assert_eq!(
            parse_non_upgrade_get_uri(b"POST /api/v1/stream HTTP/1.1\r\nHost: a\r\n\r\n"),
            None
        );
    }
}
