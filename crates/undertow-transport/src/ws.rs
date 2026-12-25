use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::TransportError;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const WS_DEFAULT_PATH: &str = "/deadbeef";
const WS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 8192;

pub fn compute_ws_accept(sec_ws_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_ws_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    BASE64.encode(hasher.finalize())
}

/// Reads an HTTP/1.1 header block byte-by-byte up to `\r\n\r\n` so zero trailing protocol
/// bytes (such as the subsequent PreAuth token) are accidentally consumed into a read buffer.
async fn read_http_headers<S>(stream: &mut S) -> Result<String, TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(TransportError::WebSocketUpgrade(
                "peer closed connection during HTTP upgrade".into(),
            ));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(TransportError::WebSocketUpgrade(
                "HTTP upgrade header exceeded 8KB".into(),
            ));
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
    }
}

pub async fn ws_client_negotiate<S>(
    stream: &mut S,
    host: &str,
    path: Option<&str>,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw_nonce);
    let nonce = BASE64.encode(raw_nonce);
    let expected_accept = compute_ws_accept(&nonce);
    let host_hdr = if host.is_empty() { "localhost" } else { host };
    let uri_path = path.unwrap_or(WS_DEFAULT_PATH);

    let req = format!(
        "GET {uri_path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {nonce}\r\n\
         Origin: https://google.com\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );

    timeout(WS_TIMEOUT, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let resp = read_http_headers(stream).await?;
        let mut status_ok = false;
        let mut has_upgrade = false;
        let mut accept_ok = false;

        for (idx, line) in resp.lines().enumerate() {
            let line = line.trim();
            if idx == 0 && line.contains("101") {
                status_ok = true;
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
                    has_upgrade = true;
                } else if key.eq_ignore_ascii_case("sec-websocket-accept") && val == expected_accept
                {
                    accept_ok = true;
                }
            }
        }

        if status_ok && has_upgrade && accept_ok {
            Ok(())
        } else {
            Err(TransportError::WebSocketUpgrade(
                "invalid 101 Switching Protocols response".into(),
            ))
        }
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

pub async fn ws_server_negotiate<S>(stream: &mut S) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(WS_TIMEOUT, async {
        let req = read_http_headers(stream).await?;
        let mut client_key = None;
        for line in req.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    client_key = Some(v.trim().to_string());
                    break;
                }
            }
        }

        let Some(key) = client_key else {
            return Err(TransportError::WebSocketUpgrade(
                "missing Sec-WebSocket-Key header".into(),
            ));
        };
        let accept = compute_ws_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}
