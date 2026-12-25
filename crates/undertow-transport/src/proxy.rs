use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_protocol::socks5::{
    self, SocksAddr, AUTH_NO_ACCEPTABLE, AUTH_NO_AUTH, AUTH_USERPASS, CMD_CONNECT, REP_SUCCEEDED,
    SOCKS5_VERSION, USERPASS_VERSION,
};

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
    let target =
        SocksAddr::parse_target(target_addr).map_err(|e| TransportError::Proxy(e.to_string()))?;

    let mut conn = dial_proxy_tcp(proxy_addr).await?;

    let offered_method = match credentials {
        None | Some(("", "")) => AUTH_NO_AUTH,
        Some(_) => AUTH_USERPASS,
    };
    conn.write_all(&[SOCKS5_VERSION, 0x01, offered_method])
        .await?;

    let mut method_resp = [0u8; 2];
    conn.read_exact(&mut method_resp).await?;
    if method_resp[0] != SOCKS5_VERSION {
        return Err(TransportError::Proxy("invalid SOCKS5 version".into()));
    }

    match method_resp[1] {
        AUTH_NO_AUTH => {}
        AUTH_USERPASS => {
            let (user, pass) = credentials.unwrap_or(("", ""));
            let auth_req = socks5::encode_userpass_request(user, pass)
                .map_err(|e| TransportError::Proxy(e.to_string()))?;
            conn.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            conn.read_exact(&mut auth_resp).await?;
            if auth_resp != [USERPASS_VERSION, REP_SUCCEEDED] {
                return Err(TransportError::Proxy("SOCKS5 authentication failed".into()));
            }
        }
        AUTH_NO_ACCEPTABLE => {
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

    let req = socks5::encode_request(CMD_CONNECT, &target)
        .map_err(|e| TransportError::Proxy(e.to_string()))?;
    conn.write_all(&req).await?;

    let mut resp_head = [0u8; 4];
    conn.read_exact(&mut resp_head).await?;
    if resp_head[0] != SOCKS5_VERSION || resp_head[1] != REP_SUCCEEDED {
        return Err(TransportError::Proxy(format!(
            "SOCKS5 CONNECT failed with status {:#x}",
            resp_head[1]
        )));
    }

    match socks5::fixed_tail_len_for_atyp(resp_head[3])
        .map_err(|e| TransportError::Proxy(e.to_string()))?
    {
        Some(len) => {
            let mut skip = [0u8; 18];
            conn.read_exact(&mut skip[..len]).await?;
        }
        None => {
            let dlen = conn.read_u8().await? as usize;
            let mut skip = vec![0u8; dlen + 2];
            conn.read_exact(&mut skip).await?;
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
