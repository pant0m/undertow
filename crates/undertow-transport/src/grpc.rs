//! Standard RFC 9113 HTTP/2 + gRPC-over-HTTP/2 bidirectional streaming transport.
//!
//! Wire format is 100% compatible with Cloudflare gRPC, Nginx `grpc_pass`, Caddy `h2c`/`https`,
//! Envoy, and AWS/Aliyun ALB gRPC proxies:
//! - TLS mode (`grpcs`): TLS 1.3 with ALPN `h2`.
//! - Plaintext mode (`grpc`): HTTP/2 prior-knowledge (`h2c`).
//! - Request: `POST <path>` (`content-type: application/grpc`, `te: trailers`, `x-ut-ticket`).
//! - Body framing: 5-byte gRPC message header (`0x00 || u32_be(len)`) wrapping standard Protobuf
//!   field #1 (`message Chunk { bytes data = 1; }` -> `0x0a || varint(n) || payload`).
//! - Unauthorized probes receive a standard gRPC `200 OK` Trailers-Only response with
//!   `grpc-status: 12` (`UNIMPLEMENTED`) and zero private protocol leakage.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::timeout;
use undertow_crypto::{derive_psk, fill_random, hmac_sha256, verify_hmac_sha256};

use crate::ratelimit::NonceReplayCache;
use crate::{BoxStream, TransportError};

pub const GRPC_DEFAULT_PATH: &str = "/undertow.v1.Tunnel/Stream";
const GRPC_AUTH_HEADER: &str = "x-ut-ticket";
const GRPC_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap raw payload per gRPC message so the entire encoded frame (`5 + 1 + 2 + payload`) fits
/// cleanly inside a single default 16 KiB HTTP/2 DATA frame.
const MAX_WRITE_CHUNK: usize = 16 * 1024 - 16;
/// Upper bound on any single incoming gRPC message length to prevent allocation DoS.
const MAX_GRPC_MSG_LEN: usize = 4 * 1024 * 1024;
const H2_STREAM_WINDOW: u32 = 1024 * 1024;
const H2_CONN_WINDOW: u32 = 2 * 1024 * 1024;

pub fn normalize_grpc_path(path: Option<&str>) -> String {
    match path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) if p.starts_with('/') => p.to_string(),
        Some(p) => format!("/{p}"),
        None => GRPC_DEFAULT_PATH.to_string(),
    }
}

fn normalize_authority(host: &str) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        "localhost".to_string()
    } else if bare.matches(':').count() > 1 {
        format!("[{bare}]")
    } else {
        bare.to_string()
    }
}

fn build_grpc_ticket(secret: &str, path: &str) -> Result<String, TransportError> {
    let psk = derive_psk(secret).map_err(|_| TransportError::InvalidSecret)?;
    let mut nonce = [0u8; 16];
    fill_random(&mut nonce).map_err(|_| TransportError::InvalidSecret)?;
    let mut msg = Vec::with_capacity(20 + path.len() + 16);
    msg.extend_from_slice(b"ut-v2-grpc-ticket:");
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(&nonce);
    let mac = hmac_sha256(&*psk, &msg);
    Ok(format!("{}.{}", hex::encode(nonce), hex::encode(mac)))
}

fn verify_grpc_ticket(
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

    let mut msg = Vec::with_capacity(20 + path.len() + 16);
    msg.extend_from_slice(b"ut-v2-grpc-ticket:");
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(&nonce);

    if !verify_hmac_sha256(&*psk, &msg, &mac_vec) {
        return false;
    }
    replay_cache.check_and_record(nonce)
}

fn encode_varint(mut v: usize, out: &mut BytesMut) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.put_u8(byte);
        } else {
            out.put_u8(byte);
            break;
        }
    }
}

fn decode_varint(mut slice: &[u8]) -> Result<(usize, usize), io::Error> {
    let mut result: usize = 0;
    let mut shift: u32 = 0;
    let mut consumed = 0usize;
    while !slice.is_empty() {
        let b = slice[0];
        slice = &slice[1..];
        consumed += 1;
        if shift >= usize::BITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protobuf varint overflow",
            ));
        }
        result |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, consumed));
        }
        shift += 7;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "truncated protobuf varint",
    ))
}

/// Encodes `payload` into a standard gRPC length-prefixed Protobuf message (`field 1: bytes`).
fn encode_grpc_chunk(payload: &[u8], out: &mut BytesMut) {
    let mut varint_buf = BytesMut::with_capacity(5);
    encode_varint(payload.len(), &mut varint_buf);
    let body_len = 1 + varint_buf.len() + payload.len();
    out.reserve(5 + body_len);
    out.put_u8(0x00); // uncompressed gRPC message
    out.put_u32(body_len as u32);
    out.put_u8(0x0a); // protobuf field #1, wire type 2 (length-delimited)
    out.extend_from_slice(&varint_buf);
    out.extend_from_slice(payload);
}

fn decode_protobuf_chunk(body: &[u8], out: &mut BytesMut) -> io::Result<()> {
    if body.is_empty() {
        return Ok(());
    }
    if body[0] != 0x0a {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected protobuf tag 0x{:02x}", body[0]),
        ));
    }
    let (len, varint_bytes) = decode_varint(&body[1..])?;
    let start = 1 + varint_bytes;
    if body.len() != start + len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protobuf chunk length mismatch",
        ));
    }
    out.extend_from_slice(&body[start..]);
    Ok(())
}

fn unimplemented_response() -> Response<()> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", "12")
        .header("grpc-message", "unknown service")
        .body(())
        .unwrap_or_else(|_| Response::new(()))
}

fn ok_grpc_response() -> Response<()> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-encoding", "identity")
        .body(())
        .unwrap_or_else(|_| Response::new(()))
}

fn broken_pipe(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())
}

/// Adapts a full-duplex HTTP/2 gRPC bidirectional stream (`SendStream` + `RecvStream`) into
/// an `AsyncRead + AsyncWrite` byte stream with automatic flow-control window release.
pub struct GrpcByteStream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    wire_rx: BytesMut,
    plain_rx: BytesMut,
    pending_tx: BytesMut,
    eof: bool,
    is_server: bool,
    shutdown_sent: bool,
    /// Dropped when stream finishes so the server H2 connection driver triggers graceful shutdown.
    _driver_shutdown: Option<oneshot::Sender<()>>,
}

impl GrpcByteStream {
    fn new(
        send: SendStream<Bytes>,
        recv: RecvStream,
        is_server: bool,
        driver_shutdown: Option<oneshot::Sender<()>>,
    ) -> Self {
        Self {
            send,
            recv,
            wire_rx: BytesMut::with_capacity(32 * 1024),
            plain_rx: BytesMut::with_capacity(32 * 1024),
            pending_tx: BytesMut::new(),
            eof: false,
            is_server,
            shutdown_sent: false,
            _driver_shutdown: driver_shutdown,
        }
    }

    fn decode_wire_frames(&mut self) -> io::Result<()> {
        while self.wire_rx.len() >= 5 {
            let compressed = self.wire_rx[0];
            if compressed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported gRPC compression flag {compressed}"),
                ));
            }
            let msg_len = u32::from_be_bytes([
                self.wire_rx[1],
                self.wire_rx[2],
                self.wire_rx[3],
                self.wire_rx[4],
            ]) as usize;
            if msg_len > MAX_GRPC_MSG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("gRPC message length {msg_len} exceeds cap"),
                ));
            }
            if self.wire_rx.len() < 5 + msg_len {
                break;
            }
            self.wire_rx.advance(5);
            let body = self.wire_rx.split_to(msg_len);
            decode_protobuf_chunk(&body, &mut self.plain_rx)?;
        }
        Ok(())
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_tx.is_empty() {
            let need = self.pending_tx.len();
            self.send.reserve_capacity(need);
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Err(broken_pipe("gRPC stream closed"))),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(broken_pipe(e))),
                Poll::Ready(Some(Ok(0))) => return Poll::Pending,
                Poll::Ready(Some(Ok(cap))) => {
                    let take = cap.min(self.pending_tx.len());
                    let chunk = self.pending_tx.split_to(take).freeze();
                    self.send.send_data(chunk, false).map_err(broken_pipe)?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for GrpcByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain_rx.is_empty() {
                let to_copy = this.plain_rx.len().min(buf.remaining());
                let chunk = this.plain_rx.split_to(to_copy);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    if !this.wire_rx.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated gRPC message at stream EOF",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        // Release flow-control window immediately so large transfers never stall.
                        let _ = this.recv.flow_control().release_capacity(chunk.len());
                        this.wire_rx.extend_from_slice(&chunk);
                        if let Err(e) = this.decode_wire_frames() {
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(broken_pipe(e)));
                }
            }
        }
    }
}

impl AsyncWrite for GrpcByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;

        // First finish flushing any leftover tail from a tiny-window write.
        match this.poll_drain_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        let want_plain = buf.len().min(MAX_WRITE_CHUNK);
        // Reserve room for full encoded frame (`<= want_plain + 8`).
        this.send.reserve_capacity(want_plain + 8);
        let cap = match this.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(Err(broken_pipe("gRPC stream closed"))),
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(broken_pipe(e))),
            Poll::Ready(Some(Ok(0))) => return Poll::Pending,
            Poll::Ready(Some(Ok(c))) => c,
        };

        if cap >= 9 {
            // Fast path: encode exactly what fits into the already-granted HTTP/2 window and send
            // atomically without buffering, so callers that skip `flush()` never stall.
            let n = want_plain.min(cap - 8);
            let mut frame = BytesMut::with_capacity(n + 8);
            encode_grpc_chunk(&buf[..n], &mut frame);
            this.send
                .send_data(frame.freeze(), false)
                .map_err(broken_pipe)?;
            return Poll::Ready(Ok(n));
        }

        // Rare tiny-window path (1..=8 bytes remaining before next WINDOW_UPDATE): consume `cap`
        // bytes immediately so HTTP/2 window drops to 0 and cleanly awaits WINDOW_UPDATE.
        let n = want_plain.min(64);
        encode_grpc_chunk(&buf[..n], &mut this.pending_tx);
        let first = this.pending_tx.split_to(cap).freeze();
        this.send.send_data(first, false).map_err(broken_pipe)?;
        if let Poll::Ready(Err(e)) = this.poll_drain_pending(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drain_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            if this.is_server {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                let _ = this.send.send_trailers(trailers);
            } else {
                let _ = this.send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Establishes an RFC 9113 HTTP/2 gRPC bidirectional stream over `stream` (`h2c` when `is_tls` is
/// false, TLS 1.3 ALPN `h2` when `is_tls` is true).
pub async fn grpc_client_upgrade(
    stream: BoxStream,
    host: &str,
    path: Option<&str>,
    secret: &str,
    is_tls: bool,
) -> Result<BoxStream, TransportError> {
    let uri_path = normalize_grpc_path(path);
    let authority = normalize_authority(host);
    let scheme = if is_tls { "https" } else { "http" };
    let uri: Uri = format!("{scheme}://{authority}{uri_path}")
        .parse()
        .map_err(|e| TransportError::Grpc(format!("invalid gRPC URI: {e}")))?;
    let ticket = build_grpc_ticket(secret, &uri_path)?;

    let (send_req, conn) = timeout(
        GRPC_TIMEOUT,
        h2::client::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW)
            .handshake(stream),
    )
    .await
    .map_err(|_| TransportError::Timeout)?
    .map_err(|e| TransportError::Grpc(format!("HTTP/2 client handshake failed: {e}")))?;

    // Drive HTTP/2 connection I/O concurrently before awaiting request readiness/response.
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut ready_req = timeout(GRPC_TIMEOUT, send_req.ready())
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| TransportError::Grpc(format!("HTTP/2 client not ready: {e}")))?;

    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-encoding", "identity")
        .header("user-agent", "grpc-go/1.64.0")
        .header(GRPC_AUTH_HEADER, ticket)
        .body(())
        .map_err(|e| TransportError::Grpc(e.to_string()))?;

    let (resp_fut, send_stream) = ready_req
        .send_request(req, false)
        .map_err(|e| TransportError::Grpc(format!("gRPC send_request failed: {e}")))?;
    drop(ready_req);

    let resp = timeout(GRPC_TIMEOUT, resp_fut)
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| TransportError::Grpc(format!("gRPC response failed: {e}")))?;

    if resp.status() != StatusCode::OK {
        return Err(TransportError::Grpc(format!(
            "unexpected HTTP/2 status {}",
            resp.status()
        )));
    }
    let ct_ok = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/grpc"));
    if !ct_ok {
        return Err(TransportError::Grpc(
            "peer response is not application/grpc".to_string(),
        ));
    }
    if let Some(status) = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
    {
        if status.trim() != "0" {
            return Err(TransportError::Grpc(format!(
                "peer rejected gRPC stream with grpc-status={status}"
            )));
        }
    }

    let recv_stream = resp.into_body();
    Ok(Box::new(GrpcByteStream::new(
        send_stream,
        recv_stream,
        false,
        None,
    )))
}

/// Accepts an RFC 9113 HTTP/2 gRPC bidirectional stream over `stream`. Unauthorized requests or
/// wrong service paths receive a standard gRPC `UNIMPLEMENTED` (`grpc-status: 12`) response.
pub async fn grpc_server_upgrade(
    stream: BoxStream,
    expected_path: Option<&str>,
    secret: &str,
    replay_cache: &NonceReplayCache,
) -> Result<BoxStream, TransportError> {
    let want_path = normalize_grpc_path(expected_path);

    let mut conn = timeout(
        GRPC_TIMEOUT,
        h2::server::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW)
            .max_concurrent_streams(4)
            .handshake(stream),
    )
    .await
    .map_err(|_| TransportError::Timeout)?
    .map_err(|e| TransportError::Grpc(format!("HTTP/2 server handshake failed: {e}")))?;

    let first = timeout(GRPC_TIMEOUT, conn.accept())
        .await
        .map_err(|_| TransportError::Timeout)?;
    let (req, mut respond) = match first {
        Some(Ok(pair)) => pair,
        Some(Err(e)) => {
            return Err(TransportError::Grpc(format!("HTTP/2 accept error: {e}")));
        }
        None => {
            return Err(TransportError::Grpc(
                "HTTP/2 connection closed before gRPC request".to_string(),
            ));
        }
    };

    let method_ok = req.method() == Method::POST;
    let path_ok = req.uri().path() == want_path;
    let ct_ok = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/grpc"));
    let ticket_ok = req
        .headers()
        .get(GRPC_AUTH_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| verify_grpc_ticket(secret, req.uri().path(), t, replay_cache));

    if !(method_ok && path_ok && ct_ok && ticket_ok) {
        let _ = respond.send_response(unimplemented_response(), true);
        conn.graceful_shutdown();
        let _ = timeout(Duration::from_millis(500), async {
            while let Some(next) = conn.accept().await {
                if let Ok((_, mut r)) = next {
                    let _ = r.send_response(unimplemented_response(), true);
                } else {
                    break;
                }
            }
        })
        .await;
        return Err(TransportError::Grpc(
            "unauthorized gRPC request rejected with UNIMPLEMENTED".to_string(),
        ));
    }

    let send_stream = respond
        .send_response(ok_grpc_response(), false)
        .map_err(|e| TransportError::Grpc(format!("gRPC send_response failed: {e}")))?;
    let recv_stream = req.into_body();

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut shutting_down = false;
        loop {
            if shutting_down {
                let _ = timeout(Duration::from_secs(2), async {
                    while let Some(res) = conn.accept().await {
                        match res {
                            Ok((_, mut resp)) => {
                                let _ = resp.send_response(unimplemented_response(), true);
                            }
                            Err(_) => break,
                        }
                    }
                })
                .await;
                break;
            }
            tokio::select! {
                biased;
                _ = &mut shutdown_rx => {
                    conn.graceful_shutdown();
                    shutting_down = true;
                }
                next = conn.accept() => {
                    match next {
                        Some(Ok((_, mut resp))) => {
                            let _ = resp.send_response(unimplemented_response(), true);
                        }
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }
    });

    Ok(Box::new(GrpcByteStream::new(
        send_stream,
        recv_stream,
        true,
        Some(shutdown_tx),
    )))
}
