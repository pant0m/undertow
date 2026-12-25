use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::TransportError;

const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

async fn dial_proxy_tcp(proxy_addr: &str) -> Result<TcpStream, TransportError> {
    let stream = timeout(PROXY_DIAL_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| TransportError::Timeout)??;
    Ok(stream)
}

const MAX_HTTP_CONNECT_RESP: usize = 40_960;

/// Connects to `target_addr` (`host:port`) through an upstream SOCKS5 proxy.
pub async fn dial_via_socks5(
    proxy_addr: &str,
    target_addr: &str,
    credentials: Option<(&str, &str)>,
) -> Result<TcpStream, TransportError> {
    let (host, port_str) = target_addr
        .rsplit_once(':')
        .ok_or_else(|| TransportError::Proxy(format!("invalid target address: {target_addr}")))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_str
        .parse()
        .map_err(|_| TransportError::Proxy(format!("invalid target port: {port_str}")))?;

    let mut conn = dial_proxy_tcp(proxy_addr).await?;

    match credentials {
        None | Some(("", "")) => {
            conn.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        Some(_) => {
            conn.write_all(&[0x05, 0x01, 0x02]).await?;
        }
    }

    let mut method_resp = [0u8; 2];
    conn.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(TransportError::Proxy("invalid SOCKS5 version".into()));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let (user, pass) = credentials.unwrap_or(("", ""));
            if user.len() > 255 || pass.len() > 255 {
                return Err(TransportError::Proxy(
                    "username/password exceeds 255 bytes".into(),
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            conn.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            conn.read_exact(&mut auth_resp).await?;
            if auth_resp != [0x01, 0x00] {
                return Err(TransportError::Proxy("SOCKS5 authentication failed".into()));
            }
        }
        0xff => {
            return Err(TransportError::Proxy(
                "no acceptable SOCKS5 auth method".into(),
            ))
        }
        other => {
            return Err(TransportError::Proxy(format!(
                "unsupported SOCKS5 auth method: {other:#x}"
            )))
        }
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(TransportError::Proxy(
                    "domain name exceeds 255 bytes".into(),
                ));
            }
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&req).await?;

    let mut resp_head = [0u8; 4];
    conn.read_exact(&mut resp_head).await?;
    if resp_head[0] != 0x05 || resp_head[1] != 0x00 {
        return Err(TransportError::Proxy(format!(
            "SOCKS5 CONNECT failed with status {:#x}",
            resp_head[1]
        )));
    }

    match resp_head[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            conn.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            conn.read_exact(&mut skip).await?;
        }
        0x03 => {
            let dlen = conn.read_u8().await? as usize;
            let mut skip = vec![0u8; dlen + 2];
            conn.read_exact(&mut skip).await?;
        }
        atyp => {
            return Err(TransportError::Proxy(format!(
                "unknown SOCKS5 address type {atyp:#x}"
            )))
        }
    }

    Ok(conn)
}

/// Connects to `target_addr` (`host:port`) through an upstream HTTP `CONNECT` proxy.
pub async fn dial_via_http_connect(
    proxy_addr: &str,
    target_addr: &str,
) -> Result<TcpStream, TransportError> {
    let mut conn = dial_proxy_tcp(proxy_addr).await?;
    let payload = format!(
        "CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\nContent-Length: 0\r\n\r\n"
    );
    conn.write_all(payload.as_bytes()).await?;

    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        let n = conn.read(&mut chunk).await?;
        if n == 0 {
            return Err(TransportError::Proxy(
                "HTTP proxy closed connection before completing CONNECT".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() >= MAX_HTTP_CONNECT_RESP {
            return Err(TransportError::Proxy(
                "HTTP CONNECT response exceeded 40KB".into(),
            ));
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf);
            if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
                return Ok(conn);
            }
            return Err(TransportError::Proxy(format!(
                "HTTP CONNECT rejected: {}",
                head.lines().next().unwrap_or_default()
            )));
        }
    }
}
