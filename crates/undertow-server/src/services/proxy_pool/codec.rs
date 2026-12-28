//! Client-side SOCKS5 and HTTP CONNECT / plain HTTP request parsers for proxy pools.

use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_protocol::socks5::{self, SocksAddr};

use crate::app::ControllerInner;
use crate::services::http_proxy::{
    find_double_crlf, parse_host_port_strict, parse_http_proxy_url, socks_addr_host_port,
};
use crate::services::proxy_accounts::{extract_basic_creds, ProxyAccountLease, ProxyAuthOutcome};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

pub(super) enum ClientRequest {
    Socks5 {
        cmd: u8,
        host: String,
        port: u16,
        raw_addr: Vec<u8>,
    },
    HttpConnect {
        host: String,
        port: u16,
        trailing: Bytes,
    },
    HttpPlain {
        host: String,
        port: u16,
        rewritten_req: Bytes,
    },
}

impl ClientRequest {
    pub(super) fn target(&self) -> (&str, u16) {
        match self {
            Self::Socks5 { host, port, .. }
            | Self::HttpConnect { host, port, .. }
            | Self::HttpPlain { host, port, .. } => (host, *port),
        }
    }

    pub(super) fn is_socks(&self) -> bool {
        matches!(self, Self::Socks5 { .. })
    }
}

pub(super) async fn read_socks5_request(
    inner: &ControllerInner,
    pool_id: &str,
    pool_members: &[String],
    conn: &mut TcpStream,
    username: &str,
    password: &str,
) -> Option<(ClientRequest, Option<ProxyAccountLease>)> {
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
        let u_str = std::str::from_utf8(&u).ok();
        let p_str = std::str::from_utf8(&p).ok();
        let provided = match (u_str, p_str) {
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
                None,
                Some(pool_id),
                pool_members,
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
    if cmd != 0x01 && cmd != 0x03 {
        let _ = conn
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return None;
    }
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
    let (host, port) = socks_addr_host_port(&target);
    Some((
        ClientRequest::Socks5 {
            cmd,
            host,
            port,
            raw_addr,
        },
        account_lease,
    ))
}

pub(super) async fn read_http_request(
    inner: &ControllerInner,
    pool_id: &str,
    pool_members: &[String],
    conn: &mut TcpStream,
    username: &str,
    password: &str,
) -> Option<(ClientRequest, Option<ProxyAccountLease>)> {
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
            None,
            Some(pool_id),
            pool_members,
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

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port_strict(target_raw, 443)?;
        Some((
            ClientRequest::HttpConnect {
                host,
                port,
                trailing,
            },
            account_lease,
        ))
    } else {
        if has_plain_body || !trailing.is_empty() {
            let _ = conn
                .write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return None;
        }
        let (host, port, origin_path) = parse_http_proxy_url(target_raw)?;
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
            if port == 80 {
                rebuilt.push_str(&format!("Host: {host}\r\n"));
            } else {
                rebuilt.push_str(&format!("Host: {host}:{port}\r\n"));
            }
        }
        rebuilt.push_str("Connection: close\r\n\r\n");
        Some((
            ClientRequest::HttpPlain {
                host,
                port,
                rewritten_req: Bytes::from(rebuilt.into_bytes()),
            },
            account_lease,
        ))
    }
}
