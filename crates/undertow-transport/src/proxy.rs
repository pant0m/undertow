//! Upstream egress proxy dialing: SOCKS5 (NO_AUTH / USERPASS), HTTP CONNECT (None / Basic /
//! pure-safe-Rust NTLMv2), automatic system proxy detection (`--proxy auto`), and multi-hop chains.

pub mod ntlm;
pub mod system;

use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_crypto::fill_random;
use undertow_protocol::socks5::{
    self, SocksAddr, AUTH_NO_ACCEPTABLE, AUTH_NO_AUTH, AUTH_USERPASS, CMD_CONNECT, REP_SUCCEEDED,
    SOCKS5_VERSION, USERPASS_VERSION,
};

use crate::endpoint::UpstreamProxy;
use crate::TransportError;

pub use system::{
    detect_system_proxy, matches_no_proxy, parse_proxy_chain, parse_proxy_uri, HttpProxyAuth,
    ProxyHop,
};

const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_CONNECT_HEAD: usize = 16 * 1024;
const MAX_407_BODY_DRAIN: usize = 64 * 1024;

async fn dial_proxy_tcp(proxy_addr: &str) -> Result<TcpStream, TransportError> {
    let stream = timeout(PROXY_DIAL_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| TransportError::Timeout)??;
    Ok(stream)
}

fn validate_connect_target(target_addr: &str) -> Result<(), TransportError> {
    if target_addr.is_empty()
        || target_addr.len() > 300
        || target_addr.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(TransportError::Proxy(format!(
            "invalid CONNECT target {target_addr:?}"
        )));
    }
    Ok(())
}

/// Unified upstream dialer honoring Direct, SOCKS5, HTTP CONNECT (Basic/NTLMv2), Auto, and Chains.
pub async fn dial_via_upstream_proxy(
    proxy: &UpstreamProxy,
    target_addr: &str,
) -> Result<TcpStream, TransportError> {
    match proxy {
        UpstreamProxy::Direct => timeout(PROXY_DIAL_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(Into::into),
        UpstreamProxy::Socks5 {
            proxy_addr,
            username,
            password,
        } => {
            let creds = if username.is_empty() && password.is_empty() {
                None
            } else {
                Some((username.as_str(), password.as_str()))
            };
            dial_via_socks5(proxy_addr, target_addr, creds).await
        }
        UpstreamProxy::HttpConnect { proxy_addr } => {
            dial_via_http_connect(proxy_addr, target_addr).await
        }
        UpstreamProxy::HttpConnectAuth { proxy_addr, auth } => {
            dial_via_http_connect_auth(proxy_addr, target_addr, auth).await
        }
        UpstreamProxy::Auto => match detect_system_proxy(target_addr) {
            Some(hop) => dial_via_proxy_chain(&[hop], target_addr).await,
            None => timeout(PROXY_DIAL_TIMEOUT, TcpStream::connect(target_addr))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(Into::into),
        },
        UpstreamProxy::Chain(hops) => dial_via_proxy_chain(hops, target_addr).await,
    }
}

/// Dials `target_addr` through a chain of `1..=4` upstream SOCKS5/HTTP/NTLM proxies.
pub async fn dial_via_proxy_chain(
    hops: &[ProxyHop],
    target_addr: &str,
) -> Result<TcpStream, TransportError> {
    if hops.is_empty() {
        return timeout(PROXY_DIAL_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(Into::into);
    }
    let mut conn = dial_proxy_tcp(hops[0].proxy_addr()).await?;
    for (idx, hop) in hops.iter().enumerate() {
        let next_target = hops
            .get(idx + 1)
            .map(ProxyHop::proxy_addr)
            .unwrap_or(target_addr);
        match hop {
            ProxyHop::Socks5 {
                username, password, ..
            } => {
                let creds = if username.is_empty() && password.is_empty() {
                    None
                } else {
                    Some((username.as_str(), password.as_str()))
                };
                negotiate_socks5_over(&mut conn, next_target, creds).await?;
            }
            ProxyHop::HttpConnect { auth, .. } => {
                negotiate_http_connect_over(&mut conn, next_target, auth).await?;
            }
        }
    }
    Ok(conn)
}

/// Connects to `target_addr` (`host:port`) through an upstream SOCKS5 proxy.
pub async fn dial_via_socks5(
    proxy_addr: &str,
    target_addr: &str,
    credentials: Option<(&str, &str)>,
) -> Result<TcpStream, TransportError> {
    let mut conn = dial_proxy_tcp(proxy_addr).await?;
    negotiate_socks5_over(&mut conn, target_addr, credentials).await?;
    Ok(conn)
}

/// Negotiates SOCKS5 CONNECT on an already-open stream (usable in multi-hop proxy chains).
pub async fn negotiate_socks5_over<S>(
    conn: &mut S,
    target_addr: &str,
    credentials: Option<(&str, &str)>,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let target =
        SocksAddr::parse_target(target_addr).map_err(|e| TransportError::Proxy(e.to_string()))?;

    let offered_method = match credentials {
        None | Some(("", "")) => AUTH_NO_AUTH,
        Some(_) => AUTH_USERPASS,
    };
    timeout(PROXY_DIAL_TIMEOUT, async {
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
                ));
            }
            other => {
                return Err(TransportError::Proxy(format!(
                    "unsupported SOCKS5 auth method: {other:#x}"
                )));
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
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Connects to `target_addr` (`host:port`) through an upstream HTTP `CONNECT` proxy (unauthenticated).
pub async fn dial_via_http_connect(
    proxy_addr: &str,
    target_addr: &str,
) -> Result<TcpStream, TransportError> {
    dial_via_http_connect_auth(proxy_addr, target_addr, &HttpProxyAuth::None).await
}

/// Connects to `target_addr` through an HTTP `CONNECT` proxy supporting None, Basic, or NTLMv2 auth.
pub async fn dial_via_http_connect_auth(
    proxy_addr: &str,
    target_addr: &str,
    auth: &HttpProxyAuth,
) -> Result<TcpStream, TransportError> {
    let mut conn = dial_proxy_tcp(proxy_addr).await?;
    negotiate_http_connect_over(&mut conn, target_addr, auth).await?;
    Ok(conn)
}

/// Negotiates HTTP `CONNECT` on an open stream without over-reading past `\r\n\r\n`.
pub async fn negotiate_http_connect_over<S>(
    conn: &mut S,
    target_addr: &str,
    auth: &HttpProxyAuth,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_connect_target(target_addr)?;
    timeout(PROXY_DIAL_TIMEOUT, async {
        match auth {
            HttpProxyAuth::None => {
                send_connect_request(conn, target_addr, None).await?;
                let (status, head) = read_http_response_head(conn).await?;
                if status == 200 {
                    Ok(())
                } else {
                    Err(TransportError::Proxy(format!(
                        "HTTP CONNECT rejected ({status}): {}",
                        head.lines().next().unwrap_or_default()
                    )))
                }
            }
            HttpProxyAuth::Basic { username, password } => {
                let b64 = base64::engine::general_purpose::STANDARD
                    .encode(format!("{username}:{password}"));
                let hdr = format!("Basic {b64}");
                send_connect_request(conn, target_addr, Some(&hdr)).await?;
                let (status, head) = read_http_response_head(conn).await?;
                if status == 200 {
                    Ok(())
                } else {
                    Err(TransportError::Proxy(format!(
                        "HTTP CONNECT Basic auth rejected ({status}): {}",
                        head.lines().next().unwrap_or_default()
                    )))
                }
            }
            HttpProxyAuth::Ntlm {
                domain,
                username,
                password,
            } => {
                // Round 1: Send Type 1 Negotiate on keep-alive connection.
                let t1 = base64::engine::general_purpose::STANDARD
                    .encode(ntlm::build_negotiate_type1());
                send_connect_request(conn, target_addr, Some(&format!("NTLM {t1}"))).await?;
                let (status1, head1) = read_http_response_head(conn).await?;
                if status1 == 200 {
                    return Ok(());
                }
                if status1 != 407 {
                    return Err(TransportError::Proxy(format!(
                        "HTTP CONNECT NTLM Type 1 unexpected status ({status1}): {}",
                        head1.lines().next().unwrap_or_default()
                    )));
                }
                let challenge_b64 = extract_ntlm_challenge_header(&head1).ok_or_else(|| {
                    TransportError::Proxy(
                        "HTTP 407 response missing `Proxy-Authenticate: NTLM <challenge>`".into(),
                    )
                })?;
                drain_407_body(conn, &head1).await?;

                let challenge_raw = base64::engine::general_purpose::STANDARD
                    .decode(challenge_b64)
                    .map_err(|_| {
                        TransportError::Proxy("invalid base64 in NTLM Type 2 challenge".into())
                    })?;
                let challenge = ntlm::parse_challenge_type2(&challenge_raw)?;

                let mut client_chal = [0u8; 8];
                fill_random(&mut client_chal)
                    .map_err(|_| TransportError::Proxy("CSPRNG failure for NTLM nonce".into()))?;
                let t3_bytes = ntlm::build_authenticate_type3(
                    domain,
                    username,
                    password,
                    "WORKSTATION",
                    &challenge,
                    client_chal,
                    ntlm::current_windows_filetime(),
                );
                let t3 = base64::engine::general_purpose::STANDARD.encode(&t3_bytes);

                // Round 2: Send Type 3 Authenticate on the exact same TCP connection.
                send_connect_request(conn, target_addr, Some(&format!("NTLM {t3}"))).await?;
                let (status2, head2) = read_http_response_head(conn).await?;
                if status2 == 200 {
                    Ok(())
                } else {
                    Err(TransportError::Proxy(format!(
                        "HTTP CONNECT NTLMv2 auth rejected ({status2}): {}",
                        head2.lines().next().unwrap_or_default()
                    )))
                }
            }
        }
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn send_connect_request<S>(
    conn: &mut S,
    target_addr: &str,
    proxy_auth: Option<&str>,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin,
{
    let mut payload = format!(
        "CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = proxy_auth {
        payload.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    payload.push_str("Content-Length: 0\r\n\r\n");
    conn.write_all(payload.as_bytes()).await?;
    conn.flush().await?;
    Ok(())
}

/// Reads an HTTP response header block stopping strictly at `\r\n\r\n` so zero tunnel bytes are lost.
async fn read_http_response_head<S>(conn: &mut S) -> Result<(u16, String), TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = conn.read(&mut byte).await?;
        if n == 0 {
            return Err(TransportError::Proxy(
                "HTTP proxy closed connection before completing CONNECT".into(),
            ));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HTTP_CONNECT_HEAD {
            return Err(TransportError::Proxy(
                "HTTP CONNECT response header exceeded 16KB".into(),
            ));
        }
        if buf.ends_with(b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf).into_owned();
            let status = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            return Ok((status, head));
        }
    }
}

fn extract_ntlm_challenge_header(head: &str) -> Option<&str> {
    for line in head.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("proxy-authenticate") {
            let val = v.trim();
            if val.len() > 5 && val[..5].eq_ignore_ascii_case("ntlm ") {
                let tok = val[5..].trim();
                if !tok.is_empty() {
                    return Some(tok);
                }
            }
        }
    }
    None
}

async fn drain_407_body<S>(conn: &mut S, head: &str) -> Result<(), TransportError>
where
    S: AsyncRead + Unpin,
{
    for line in head.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("content-length") {
            let len: usize = v.trim().parse().unwrap_or(0);
            if len > MAX_407_BODY_DRAIN {
                return Err(TransportError::Proxy(
                    "HTTP 407 response body exceeds drain limit".into(),
                ));
            }
            if len > 0 {
                let mut sink = vec![0u8; len];
                conn.read_exact(&mut sink).await?;
            }
            return Ok(());
        }
    }
    Ok(())
}
