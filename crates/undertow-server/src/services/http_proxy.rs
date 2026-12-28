//! Single-port HTTP CONNECT / plain HTTP proxy adapter & ACL-inspected SOCKS5 handler.
//!
//! Runs completely on the controller side and speaks standard RFC 1928 SOCKS5 to the target
//! node over existing `SocksTcpData` / `SocksTcpFin` messages — zero wire protocol changes!

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use undertow_protocol::socks5::{self, SocksAddr};
use undertow_protocol::{Header, Message, CONTROLLER_UUID};
use undertow_transport::channel::FrameSender;

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::common::FinTracker;
use crate::services::proxy_accounts::{extract_basic_creds, ProxyAccountLease, ProxyAuthOutcome};

pub(crate) type NegotiatedProxy = (
    TcpStream,
    mpsc::Receiver<Bytes>,
    Bytes,
    Bytes,
    bool,
    Option<ProxyAccountLease>,
);

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

struct NodeSocksReader {
    buf: BytesMut,
    rx: mpsc::Receiver<Bytes>,
}

impl NodeSocksReader {
    async fn take_exact(&mut self, n: usize) -> anyhow::Result<Vec<u8>> {
        while self.buf.len() < n {
            let chunk = timeout(HANDSHAKE_TIMEOUT, self.rx.recv())
                .await
                .map_err(|_| anyhow::anyhow!("node socks5 handshake timed out"))?
                .ok_or_else(|| anyhow::anyhow!("node socks5 stream closed early"))?;
            self.buf.extend_from_slice(&chunk);
        }
        Ok(self.buf.split_to(n).to_vec())
    }
}

async fn send_socks_data(
    tx: &FrameSender,
    node_uuid: &str,
    route: &str,
    seq: u64,
    data: Vec<u8>,
    fin_tracker: &FinTracker,
) -> anyhow::Result<()> {
    let hdr = Header::new(
        CONTROLLER_UUID,
        node_uuid,
        undertow_protocol::msg_type::SOCKS_TCP_DATA,
        route.to_string(),
    )?;
    tx.send_message(
        hdr,
        &Message::SocksTcpData {
            seq,
            data: Bytes::from(data),
        },
    )
    .await?;
    fin_tracker.mark_remote_started(seq);
    Ok(())
}

/// Encodes a SOCKS5 `ATYP + ADDR + PORT` suffix for `host:port`.
pub(crate) fn encode_socks_addr(host: &str, port: u16) -> anyhow::Result<Vec<u8>> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let mut out = Vec::with_capacity(clean.len() + 8);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        anyhow::ensure!(
            !clean.is_empty() && clean.len() <= 255,
            "invalid target domain length"
        );
        out.push(0x03);
        out.push(clean.len() as u8);
        out.extend_from_slice(clean.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Drives an RFC 1928 client handshake against the remote node's SOCKS5 handler over `(tx, rx)`.
/// Returns `(rx_rest, buffered_downstream_bytes, raw_socks_reply_from_node)`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn drive_node_socks5_request(
    tx: &FrameSender,
    rx: mpsc::Receiver<Bytes>,
    node_uuid: &str,
    route: &str,
    seq: u64,
    username: &str,
    password: &str,
    cmd: u8,
    addr_bytes: &[u8],
    fin_tracker: &FinTracker,
) -> anyhow::Result<(mpsc::Receiver<Bytes>, Bytes, Vec<u8>)> {
    let mut nr = NodeSocksReader {
        buf: BytesMut::new(),
        rx,
    };
    let has_creds = !username.is_empty() || !password.is_empty();
    let greeting = if has_creds {
        vec![0x05, 0x02, 0x00, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };
    send_socks_data(tx, node_uuid, route, seq, greeting, fin_tracker).await?;
    let sel = nr.take_exact(2).await?;
    anyhow::ensure!(sel[0] == 0x05, "invalid socks5 greeting version");
    let chosen = sel[1];
    anyhow::ensure!(
        chosen == 0x00 || (has_creds && chosen == 0x02),
        "node rejected internal socks5 method {chosen:#x}"
    );

    if chosen == 0x02 {
        anyhow::ensure!(
            username.len() <= 255 && password.len() <= 255,
            "socks creds too long"
        );
        let mut auth = Vec::with_capacity(3 + username.len() + password.len());
        auth.push(0x01);
        auth.push(username.len() as u8);
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        send_socks_data(tx, node_uuid, route, seq, auth, fin_tracker).await?;
        let ar = nr.take_exact(2).await?;
        anyhow::ensure!(
            ar[0] == 0x01 && ar[1] == 0x00,
            "node internal socks5 auth failed"
        );
    }

    let mut req = Vec::with_capacity(3 + addr_bytes.len());
    req.extend_from_slice(&[0x05, cmd, 0x00]);
    req.extend_from_slice(addr_bytes);
    send_socks_data(tx, node_uuid, route, seq, req, fin_tracker).await?;

    let rep_head = nr.take_exact(4).await?;
    anyhow::ensure!(rep_head[0] == 0x05, "invalid socks5 reply version");
    let atyp = rep_head[3];
    let mut full_reply = rep_head;
    match socks5::fixed_tail_len_for_atyp(atyp) {
        Ok(Some(tail)) => {
            full_reply.extend_from_slice(&nr.take_exact(tail).await?);
        }
        Ok(None) => {
            let dlen = nr.take_exact(1).await?;
            full_reply.push(dlen[0]);
            full_reply.extend_from_slice(&nr.take_exact(dlen[0] as usize + 2).await?);
        }
        Err(_) => anyhow::bail!("invalid socks5 reply atyp {atyp}"),
    }

    Ok((nr.rx, nr.buf.freeze(), full_reply))
}

/// Checks whether the first byte indicates an ASCII HTTP proxy request (`CONNECT`, `GET`, etc.).
pub(crate) fn looks_like_http(first_byte: u8) -> bool {
    matches!(first_byte, b'C' | b'G' | b'P' | b'H' | b'D' | b'O')
}

/// Handles HTTP CONNECT tunnels and single-shot (non-keep-alive) bodyless plain HTTP proxy
/// requests over the node's SOCKS5 tunnel.
///
/// Security (P0-02 / RFC 9110 §11.7.2):
/// - Plain HTTP proxy requests strip `Proxy-Authorization` / `Connection` / `Keep-Alive` /
///   `Proxy-Connection`, force `Connection: close`, reject request bodies/chunking (use `CONNECT`),
///   and return `client_tx_closed = true` so subsequent pipelined/keep-alive client bytes can
///   NEVER leak `Proxy-Authorization` headers to the origin server.
///
/// Returns `Some((conn, rx, pre_rx_from_node, pre_tx_to_node, client_tx_closed))`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn negotiate_http_proxy(
    inner: &Arc<ControllerInner>,
    mut conn: TcpStream,
    tx: &FrameSender,
    rx: mpsc::Receiver<Bytes>,
    node_uuid: &str,
    route: &str,
    seq: u64,
    username: &str,
    password: &str,
) -> Option<NegotiatedProxy> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = conn
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )
                .await;
            return None;
        }
        match timeout(HANDSHAKE_TIMEOUT, conn.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
        }
    };

    let head_bytes = &buf[..header_end];
    let trailing = Bytes::copy_from_slice(&buf[header_end + 4..]);
    let head_str = std::str::from_utf8(head_bytes).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?.trim();
    if req_line.contains('\n') || req_line.contains('\r') || req_line.contains('\0') {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let target_raw = parts.next()?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    if parts.next().is_some()
        || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return None;
    }

    let mut proxy_auth_header: Option<&str> = None;
    let mut has_plain_body = false;
    let mut kept_headers: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // Reject bare CR/LF/NUL, obs-fold, and malformed header lines to defeat HTTP smuggling (P1-4).
        if line.contains('\n')
            || line.contains('\r')
            || line.contains('\0')
            || line.starts_with(' ')
            || line.starts_with('\t')
        {
            return None;
        }
        let (k, v) = line.split_once(':')?;
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() || kl.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        if kl == "proxy-authorization" {
            proxy_auth_header = Some(v.trim());
            continue;
        }
        if matches!(
            kl.as_str(),
            "proxy-connection" | "connection" | "keep-alive"
        ) {
            continue;
        }
        if kl == "transfer-encoding" {
            has_plain_body = true;
        }
        if kl == "content-length" && v.trim().parse::<u64>().unwrap_or(1) > 0 {
            has_plain_body = true;
        }
        kept_headers.push(line);
    }

    let parsed_creds = extract_basic_creds(proxy_auth_header);
    let provided = parsed_creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    let account_lease = match inner
        .proxy_accounts
        .authenticate_connection(
            inner,
            username,
            password,
            provided,
            Some(node_uuid),
            None,
            &[],
        )
        .await
    {
        ProxyAuthOutcome::StaticOrAnonymous => None,
        ProxyAuthOutcome::Tenant(lease) => Some(lease),
        ProxyAuthOutcome::AuthRequired => {
            let _ = conn
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"Undertow\"\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return None;
        }
        ProxyAuthOutcome::Denied(reason) => {
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
                reason.len()
            );
            let _ = conn.write_all(resp.as_bytes()).await;
            return None;
        }
    };

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    if !is_connect && (has_plain_body || !trailing.is_empty()) {
        // Reject plain HTTP bodies / pipelined requests so proxy credentials can never cross
        // a keep-alive request boundary to origin; clients with bodies should use CONNECT.
        let _ = conn
            .write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return None;
    }
    let (host, port, rewritten_http): (String, u16, Option<Vec<u8>>) = if is_connect {
        let (h, p) = parse_host_port_strict(target_raw, 443)?;
        (h, p, None)
    } else {
        let (h, p, origin_path) = parse_http_proxy_url(target_raw)?;
        let mut rebuilt = format!("{method} {origin_path} {version}\r\n");
        let mut has_host = false;
        for hl in &kept_headers {
            if hl.to_ascii_lowercase().starts_with("host:") {
                has_host = true;
            }
            rebuilt.push_str(hl);
            rebuilt.push_str("\r\n");
        }
        if !has_host {
            if p == 80 {
                rebuilt.push_str(&format!("Host: {h}\r\n"));
            } else {
                rebuilt.push_str(&format!("Host: {h}:{p}\r\n"));
            }
        }
        rebuilt.push_str("Connection: close\r\n\r\n");
        (h, p, Some(rebuilt.into_bytes()))
    };

    // Destination ACL + per-account CIDR scope check before dialing target on node!
    if let Err(reason) = inner.proxy_acl.check_target(&host, port) {
        inner.audit_event(
            AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                .with_subject(format!("{host}:{port}"))
                .with_detail(&format!("http_proxy_acl:{reason}")),
        );
        let _ = conn
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 25\r\nConnection: close\r\n\r\nBlocked by Undertow ACL\r\n",
            )
            .await;
        return None;
    }
    let mut pinned_ip = None;
    if let Some(ref lease) = account_lease {
        match lease.check_target_scope(&host, port, None).await {
            Ok(ip) => pinned_ip = ip,
            Err(reason) => {
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(format!("{host}:{port}"))
                        .with_detail(&format!(
                            "proxy_account_scope:{}:{reason}",
                            lease.username()
                        )),
                );
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nBlocked by Undertow Scope\r\n",
                    )
                    .await;
                return None;
            }
        }
    }

    let dial_host = pinned_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| host.clone());
    let addr_bytes = match encode_socks_addr(&dial_host, port) {
        Ok(b) => b,
        Err(_) => {
            let _ = conn
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return None;
        }
    };

    let (rx, node_leftover, reply) = match drive_node_socks5_request(
        tx,
        rx,
        node_uuid,
        route,
        seq,
        username,
        password,
        0x01, // CMD_CONNECT
        &addr_bytes,
        &inner.fin_tracker,
    )
    .await
    {
        Ok(v) => v,
        Err(_) => {
            let _ = conn
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return None;
        }
    };

    if reply.get(1).copied().unwrap_or(1) != 0x00 {
        let _ = conn
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return None;
    }

    if is_connect {
        if conn
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return None;
        }
        Some((conn, rx, node_leftover, trailing, false, account_lease))
    } else {
        let req_bytes = Bytes::from(rewritten_http.unwrap_or_default());
        // Single-shot plain HTTP: stop reading client bytes after forwarding the rewritten request!
        Some((conn, rx, node_leftover, req_bytes, true, account_lease))
    }
}

/// Controller-side SOCKS5 handshake inspector used when Proxy Destination ACL or multi-tenant
/// proxy accounts are enabled.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn negotiate_acl_socks5(
    inner: &Arc<ControllerInner>,
    mut conn: TcpStream,
    tx: &FrameSender,
    rx: mpsc::Receiver<Bytes>,
    node_uuid: &str,
    route: &str,
    seq: u64,
    username: &str,
    password: &str,
) -> Option<NegotiatedProxy> {
    let mut h2 = [0u8; 2];
    timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut h2))
        .await
        .ok()?
        .ok()?;
    if h2[0] != 0x05 || h2[1] == 0 || h2[1] > 64 {
        let _ = conn.write_all(&[0x05, 0xFF]).await;
        return None;
    }
    let mut methods = vec![0u8; h2[1] as usize];
    timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut methods))
        .await
        .ok()?
        .ok()?;

    let has_static = !username.is_empty() || !password.is_empty();
    let require_acct = inner.proxy_accounts.require_auth();
    let has_accts = inner.proxy_accounts.has_active_accounts();
    let chosen = if has_static || require_acct {
        if methods.contains(&0x02) {
            0x02
        } else {
            0xFF
        }
    } else if has_accts && methods.contains(&0x02) {
        0x02
    } else if methods.contains(&0x00) {
        0x00
    } else {
        0xFF
    };
    conn.write_all(&[0x05, chosen]).await.ok()?;
    if chosen == 0xFF {
        return None;
    }

    let mut account_lease = None;
    if chosen == 0x02 {
        let mut ah = [0u8; 2];
        timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut ah))
            .await
            .ok()?
            .ok()?;
        if ah[0] != 0x01 {
            let _ = conn.write_all(&[0x01, 0x01]).await;
            return None;
        }
        let mut u = vec![0u8; ah[1] as usize];
        timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut u))
            .await
            .ok()?
            .ok()?;
        let mut pl = [0u8; 1];
        timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut pl))
            .await
            .ok()?
            .ok()?;
        let mut p = vec![0u8; pl[0] as usize];
        timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut p))
            .await
            .ok()?
            .ok()?;
        let provided = match (std::str::from_utf8(&u).ok(), std::str::from_utf8(&p).ok()) {
            (Some(us), Some(ps)) => Some((us, ps)),
            _ => None,
        };
        match inner
            .proxy_accounts
            .authenticate_connection(
                inner,
                username,
                password,
                provided,
                Some(node_uuid),
                None,
                &[],
            )
            .await
        {
            ProxyAuthOutcome::StaticOrAnonymous => {}
            ProxyAuthOutcome::Tenant(lease) => account_lease = Some(lease),
            ProxyAuthOutcome::AuthRequired | ProxyAuthOutcome::Denied(_) => {
                let _ = conn.write_all(&[0x01, 0x01]).await;
                return None;
            }
        }
        conn.write_all(&[0x01, 0x00]).await.ok()?;
    }

    let mut rq = [0u8; 4];
    timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut rq))
        .await
        .ok()?
        .ok()?;
    if rq[0] != 0x05 {
        let _ = conn
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return None;
    }
    let cmd = rq[1];
    let atyp = rq[3];
    let mut raw_addr = vec![atyp];
    match socks5::fixed_tail_len_for_atyp(atyp) {
        Ok(Some(tail)) => {
            let mut tb = vec![0u8; tail];
            timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut tb))
                .await
                .ok()?
                .ok()?;
            raw_addr.extend_from_slice(&tb);
        }
        Ok(None) => {
            let mut dl = [0u8; 1];
            timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut dl))
                .await
                .ok()?
                .ok()?;
            raw_addr.push(dl[0]);
            let mut db = vec![0u8; dl[0] as usize + 2];
            timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut db))
                .await
                .ok()?
                .ok()?;
            raw_addr.extend_from_slice(&db);
        }
        Err(_) => {
            let _ = conn
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return None;
        }
    }

    let (target, _) = SocksAddr::decode_from(&raw_addr).ok()?;
    if cmd != 0x01 && cmd != 0x03 {
        // RFC 1928 REP = 0x07: Command not supported.
        let _ = conn
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return None;
    }
    if cmd == 0x03
        && account_lease
            .as_ref()
            .is_some_and(|l| l.has_cidr_scope() || l.has_throttle_or_quota())
    {
        let _ = conn
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return None;
    }
    let mut forward_addr = raw_addr;
    if cmd == 0x01 {
        let (host, port) = socks_addr_host_port(&target);
        if let Err(reason) = inner.proxy_acl.check_target(&host, port) {
            inner.audit_event(
                AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                    .with_subject(format!("{host}:{port}"))
                    .with_detail(&format!("socks5_acl:{reason}")),
            );
            // RFC 1928 REP = 0x02: Connection not allowed by ruleset.
            let _ = conn
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return None;
        }
        if let Some(ref lease) = account_lease {
            match lease.check_target_scope(&host, port, None).await {
                Ok(Some(pinned_ip)) => {
                    if let Ok(pinned_bytes) = encode_socks_addr(&pinned_ip.to_string(), port) {
                        forward_addr = pinned_bytes;
                    }
                }
                Ok(None) => {}
                Err(reason) => {
                    inner.audit_event(
                        AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                            .with_subject(format!("{host}:{port}"))
                            .with_detail(&format!(
                                "proxy_account_scope:{}:{reason}",
                                lease.username()
                            )),
                    );
                    let _ = conn
                        .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return None;
                }
            }
        }
    }

    let (rx, node_leftover, reply) = match drive_node_socks5_request(
        tx,
        rx,
        node_uuid,
        route,
        seq,
        username,
        password,
        cmd,
        &forward_addr,
        &inner.fin_tracker,
    )
    .await
    {
        Ok(v) => v,
        Err(_) => {
            let _ = conn
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return None;
        }
    };
    conn.write_all(&reply).await.ok()?;
    if reply.get(1).copied().unwrap_or(1) != 0x00 {
        return None;
    }
    Some((conn, rx, node_leftover, Bytes::new(), false, account_lease))
}

pub(crate) fn socks_addr_host_port(addr: &SocksAddr) -> (String, u16) {
    (addr.host_string(), addr.port)
}

pub(crate) fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn parse_host_port_strict(spec: &str, default_port: u16) -> Option<(String, u16)> {
    let s = spec.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if tail.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host, port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        if !h.is_empty() {
            return Some((h.to_string(), port));
        }
        return None;
    }
    if !s.is_empty() {
        Some((s.to_string(), default_port))
    } else {
        None
    }
}

pub(crate) fn parse_http_proxy_url(raw: &str) -> Option<(String, u16, String)> {
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_host_port_strict(authority, 80)?;
    Some((host, port, path.to_string()))
}
