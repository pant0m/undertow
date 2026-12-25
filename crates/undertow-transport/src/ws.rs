use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{Response as HttpResponse, StatusCode};
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;
use undertow_crypto::{derive_psk, fill_random, hmac_sha256, verify_hmac_sha256};

use crate::ratelimit::NonceReplayCache;
use crate::{BoxStream, TransportError};

pub const WS_DEFAULT_PATH: &str = "/api/v1/stream";
const WS_AUTH_HEADER: &str = "x-ut-ticket";
const WS_TIMEOUT: Duration = Duration::from_secs(10);

fn normalize_ws_path(path: Option<&str>) -> String {
    match path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) if p.starts_with('/') => p.to_string(),
        Some(p) => format!("/{p}"),
        None => WS_DEFAULT_PATH.to_string(),
    }
}

fn build_ws_ticket(secret: &str, path: &str) -> Result<String, TransportError> {
    let psk = derive_psk(secret).map_err(|_| TransportError::InvalidSecret)?;
    let mut nonce = [0u8; 16];
    fill_random(&mut nonce).map_err(|_| TransportError::InvalidSecret)?;
    let mac = compute_ws_ticket_mac(&psk, path, &nonce);
    Ok(format!("{}.{}", hex::encode(nonce), hex::encode(mac)))
}

fn compute_ws_ticket_mac(psk: &[u8; 32], path: &str, nonce: &[u8; 16]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(16 + path.len() + 16);
    msg.extend_from_slice(b"ut-v2-ws-ticket:");
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(nonce);
    hmac_sha256(psk, &msg)
}

fn verify_ws_ticket(
    secret: &str,
    path: &str,
    ticket: &str,
    replay_cache: &NonceReplayCache,
) -> bool {
    let Ok(psk) = derive_psk(secret) else {
        return false;
    };
    let Some((nonce_hex, mac_hex)) = ticket.split_once('.') else {
        return false;
    };
    let (Ok(nonce_vec), Ok(mac_vec)) = (hex::decode(nonce_hex), hex::decode(mac_hex)) else {
        return false;
    };
    if nonce_vec.len() != 16 || mac_vec.len() != 32 {
        return false;
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let mut msg = Vec::with_capacity(16 + path.len() + 16);
    msg.extend_from_slice(b"ut-v2-ws-ticket:");
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(&nonce);

    if !verify_hmac_sha256(&*psk, &msg, &mac_vec) {
        return false;
    }
    replay_cache.check_and_record(nonce)
}

fn not_found_response() -> ErrorResponse {
    HttpResponse::builder()
        .status(StatusCode::NOT_FOUND)
        .header("Connection", "close")
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(Some("404 Not Found\n".to_string()))
        .unwrap_or_else(|_| HttpResponse::new(Some("404 Not Found".to_string())))
}

/// Adapts a full RFC 6455 `WebSocketStream<S>` (`Message::Binary` frames with compliant masking,
/// fragmentation, and Ping/Pong handling) into an `AsyncRead + AsyncWrite` byte stream.
pub struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: BytesMut,
    eof: bool,
}

impl<S> WsByteStream<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: BytesMut::with_capacity(32 * 1024),
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let to_copy = self.read_buf.len().min(buf.remaining());
                let chunk = self.read_buf.split_to(to_copy);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(WsMessage::Binary(data)))) => {
                    if !data.is_empty() {
                        self.read_buf.extend_from_slice(&data);
                    }
                }
                Poll::Ready(Some(Ok(WsMessage::Text(text)))) => {
                    let b = text.as_bytes();
                    if !b.is_empty() {
                        self.read_buf.extend_from_slice(b);
                    }
                }
                Poll::Ready(Some(Ok(WsMessage::Close(_)))) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(WsMessage::Ping(_)))) => {
                    // Flush tungstenite's auto-queued Pong immediately so idle reverse proxies
                    // (Nginx / Caddy / Cloudflare) never time out waiting for an outbound write.
                    let _ = Pin::new(&mut self.ws).poll_flush(cx);
                    continue;
                }
                Poll::Ready(Some(Ok(WsMessage::Pong(_) | WsMessage::Frame(_)))) => continue,
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let msg = WsMessage::Binary(Bytes::copy_from_slice(buf));
        if let Err(e) = Pin::new(&mut self.ws).start_send(msg) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
        }
        // Eagerly drive underlying flush so standalone request-response handshakes never stall.
        let _ = Pin::new(&mut self.ws).poll_flush(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}

/// Performs a full RFC 6455 client WebSocket upgrade over `stream` (compatible with Nginx, Caddy,
/// Cloudflare, and enterprise WebSocket proxies) with a one-time HMAC anti-probe ticket.
pub async fn ws_client_upgrade(
    stream: BoxStream,
    host: &str,
    path: Option<&str>,
    secret: &str,
) -> Result<BoxStream, TransportError> {
    let uri_path = normalize_ws_path(path);
    let bare_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let host_hdr = if bare_host.is_empty() {
        "localhost".to_string()
    } else if bare_host.contains(':') {
        format!("[{bare_host}]")
    } else {
        bare_host.to_string()
    };
    let ticket = build_ws_ticket(secret, &uri_path)?;

    let req = tokio_tungstenite::tungstenite::http::Request::builder()
        .method("GET")
        .uri(format!("ws://{host_hdr}{uri_path}"))
        .header("Host", &host_hdr)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header(WS_AUTH_HEADER, ticket)
        .body(())
        .map_err(|e| TransportError::WebSocketUpgrade(e.to_string()))?;

    let (ws_stream, _) = timeout(WS_TIMEOUT, tokio_tungstenite::client_async(req, stream))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| TransportError::WebSocketUpgrade(e.to_string()))?;

    Ok(Box::new(WsByteStream::new(ws_stream)))
}

/// Accepts an RFC 6455 WebSocket connection. Unauthorized scanners or wrong paths receive a
/// silent standard `HTTP/1.1 404 Not Found` response with zero private protocol leakage.
pub async fn ws_server_upgrade(
    stream: BoxStream,
    expected_path: Option<&str>,
    secret: &str,
    replay_cache: &NonceReplayCache,
) -> Result<BoxStream, TransportError> {
    let want_path = normalize_ws_path(expected_path);
    let sec_owned = secret.to_string();
    let cache = replay_cache.clone();

    let callback = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let actual_path = req.uri().path();
        if actual_path != want_path {
            return Err(not_found_response());
        }
        let Some(ticket_val) = req
            .headers()
            .get(WS_AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
        else {
            return Err(not_found_response());
        };
        if !verify_ws_ticket(&sec_owned, actual_path, ticket_val, &cache) {
            return Err(not_found_response());
        }
        Ok(resp)
    };

    let ws_stream = timeout(
        WS_TIMEOUT,
        tokio_tungstenite::accept_hdr_async(stream, callback),
    )
    .await
    .map_err(|_| TransportError::Timeout)?
    .map_err(|e| TransportError::WebSocketUpgrade(e.to_string()))?;

    Ok(Box::new(WsByteStream::new(ws_stream)))
}
