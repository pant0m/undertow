//! Local read-only HTTP monitoring console (`--web-console`).
//!
//! Hardening properties:
//! - Loopback-only by default; non-loopback bind rejected unless explicitly allowed;
//! - Token stored in `0600` file (never in argv or URL query strings);
//! - Strict `Host` header validation (blocks DNS rebinding) and `Origin` / `Sec-Fetch-Site`
//!   checks on POST `/login` (blocks CSRF);
//! - Session cookie `HttpOnly; SameSite=Strict; Path=/` or `Authorization: Bearer` for API;
//! - Strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'`), nosniff, DENY framing;
//! - Read-only by design: every route other than `GET` pages/assets/`GET /api/*` and
//!   `POST /login` returns `405` — no port mapping, shell, or credential mutation API exists;
//! - Never serializes SOCKS passwords, tokens, or private keys.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use undertow_transport::{constant_time_eq, fill_random, read_private_secret, write_private_file};

use crate::app::Controller;

const MAX_WEB_HEAD: usize = 16 * 1024;
const MAX_WEB_BODY: usize = 4096;

#[derive(Debug, Clone)]
pub struct WebConsoleConfig {
    pub bind: SocketAddr,
    pub token_file: Option<PathBuf>,
    pub allow_non_loopback: bool,
}

impl Default for WebConsoleConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 7070),
            token_file: None,
            allow_non_loopback: false,
        }
    }
}

pub struct WebConsoleHandle {
    pub local_addr: SocketAddr,
    pub token_file: Option<PathBuf>,
    pub session_token: String,
    task: JoinHandle<()>,
}

impl Drop for WebConsoleHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn random_token_hex() -> String {
    let mut raw = [0u8; 32];
    let _ = fill_random(&mut raw);
    hex::encode(raw)
}

pub async fn spawn_web_console(
    controller: Controller,
    cfg: WebConsoleConfig,
) -> Result<WebConsoleHandle> {
    if !cfg.bind.ip().is_loopback() && !cfg.allow_non_loopback {
        bail!(
            "web console binds loopback-only by default (got {}); pass --web-allow-nonloopback only on a trusted management network",
            cfg.bind.ip()
        );
    }

    let token_file = cfg.token_file.clone();
    let session_token = if let Some(tf) = &token_file {
        if tf.exists() {
            let t = read_private_secret(tf).map_err(|e| anyhow::anyhow!(e))?;
            if t.trim().is_empty() {
                bail!("web console token file {} is empty", tf.display());
            }
            t.trim().to_string()
        } else {
            let t = random_token_hex();
            write_private_file(tf, format!("{t}\n").as_bytes()).map_err(|e| anyhow::anyhow!(e))?;
            t
        }
    } else {
        random_token_hex()
    };

    let listener = TcpListener::bind(cfg.bind).await?;
    let local_addr = listener.local_addr()?;
    let allow_non_loopback = cfg.allow_non_loopback;

    let token_for_task = session_token.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = controller.wait_until_shutdown() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    let ctrl = controller.clone();
                    let tok = token_for_task.clone();
                    tokio::spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(10),
                            handle_web_conn(stream, ctrl, tok, local_addr, allow_non_loopback),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(WebConsoleHandle {
        local_addr,
        token_file,
        session_token,
        task,
    })
}

struct Req {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
    }

    fn cookie_token(&self) -> Option<&str> {
        for hv in self
            .headers
            .iter()
            .filter(|(k, _)| k == "cookie")
            .map(|(_, v)| v.as_str())
        {
            for part in hv.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "ut_session" {
                        return Some(v.trim());
                    }
                }
            }
        }
        None
    }

    fn bearer_token(&self) -> Option<&str> {
        let h = self.header("authorization")?;
        let (scheme, rest) = h.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("bearer") {
            Some(rest.trim())
        } else {
            None
        }
    }
}

async fn read_web_request(stream: &mut TcpStream) -> Result<Req, String> {
    let mut raw = Vec::with_capacity(2048);
    let mut scratch = [0u8; 1024];
    loop {
        if let Some(end_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) {
            let head_bytes = raw[..end_pos].to_vec();
            let mut leftover = raw[end_pos..].to_vec();
            let text = std::str::from_utf8(&head_bytes).map_err(|_| "non-utf8 headers")?;
            let mut lines = text.split("\r\n");
            let first = lines.next().ok_or("missing request line")?;
            let mut parts = first.split_whitespace();
            let method = parts.next().ok_or("missing method")?.to_string();
            let target = parts.next().ok_or("missing target")?.to_string();
            if parts.next().is_none() {
                return Err("bad request line".into());
            }
            let mut headers = Vec::new();
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                let (k, v) = line.split_once(':').ok_or("bad header line")?;
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
            let clen = headers
                .iter()
                .find(|(k, _)| k == "content-length")
                .and_then(|(_, v)| v.parse::<usize>().ok())
                .unwrap_or(0);
            if clen > MAX_WEB_BODY {
                return Err("body too large".into());
            }
            while leftover.len() < clen {
                let n = stream.read(&mut scratch).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("eof in body".into());
                }
                leftover.extend_from_slice(&scratch[..n]);
            }
            leftover.truncate(clen);
            return Ok(Req {
                method,
                target,
                headers,
                body: leftover,
            });
        }
        if raw.len() >= MAX_WEB_HEAD {
            return Err("headers too large".into());
        }
        let n = stream.read(&mut scratch).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("eof before headers".into());
        }
        raw.extend_from_slice(&scratch[..n]);
    }
}

fn host_allowed(
    host_hdr: &str,
    bound_port: u16,
    allow_non_loopback: bool,
    bind_ip: IpAddr,
) -> bool {
    let h = host_hdr.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let (host_only, port_part): (String, Option<u16>) = if h.starts_with('[') {
        if let Some(end) = h.find(']') {
            let ip = h[1..end].to_string();
            let p = h[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok());
            (ip, p)
        } else {
            return false;
        }
    } else if let Some((hs, ps)) = h.rsplit_once(':') {
        if ps.parse::<u16>().is_ok() {
            (hs.to_string(), ps.parse().ok())
        } else {
            return false;
        }
    } else {
        (h.clone(), None)
    };

    if let Some(p) = port_part {
        if p != bound_port {
            return false;
        }
    } else if bound_port != 80 {
        return false;
    }

    let loopback_ok = host_only == "127.0.0.1" || host_only == "localhost" || host_only == "::1";
    if loopback_ok {
        return true;
    }
    allow_non_loopback && host_only == bind_ip.to_string()
}

fn origin_allowed(origin: Option<&str>, sec_fetch_site: Option<&str>, bound_port: u16) -> bool {
    if let Some(sfs) = sec_fetch_site {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    let Some(o) = origin.map(str::trim).map(str::to_ascii_lowercase) else {
        // Non-browser API callers may omit Origin, but Sec-Fetch-Site cross-site already blocked.
        return true;
    };
    let valid_hosts = [
        format!("http://127.0.0.1:{bound_port}"),
        format!("http://localhost:{bound_port}"),
        format!("http://[::1]:{bound_port}"),
    ];
    valid_hosts.iter().any(|v| v == &o)
}

fn is_authed(req: &Req, expected_token: &str) -> bool {
    let exp = expected_token.as_bytes();
    if let Some(ct) = req.cookie_token() {
        if constant_time_eq(ct.as_bytes(), exp) {
            return true;
        }
    }
    if let Some(bt) = req.bearer_token() {
        if constant_time_eq(bt.as_bytes(), exp) {
            return true;
        }
    }
    false
}

fn security_headers(resp_head: &mut String, content_type: &str, extra: &str) {
    resp_head.push_str(&format!("Content-Type: {content_type}\r\n"));
    resp_head.push_str("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n");
    resp_head.push_str("X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\n");
    if !extra.is_empty() {
        resp_head.push_str(extra);
    }
    resp_head.push_str("Connection: close\r\n\r\n");
}

async fn send_web(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra: &str,
) {
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    security_headers(&mut head, content_type, extra);
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&input[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_web_conn(
    mut stream: TcpStream,
    ctrl: Controller,
    token: String,
    local_addr: SocketAddr,
    allow_non_loopback: bool,
) -> Result<(), String> {
    let req = match read_web_request(&mut stream).await {
        Ok(r) => r,
        Err(_) => {
            send_web(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"bad request",
                "",
            )
            .await;
            return Ok(());
        }
    };

    // Host header check (DNS rebinding defense) — applied to EVERY route.
    let host_hdr = req.header("host").unwrap_or("");
    if !host_allowed(
        host_hdr,
        local_addr.port(),
        allow_non_loopback,
        local_addr.ip(),
    ) {
        send_web(
            &mut stream,
            "403 Forbidden",
            "application/json",
            b"{\"error\":\"forbidden_host\"}",
            "",
        )
        .await;
        return Ok(());
    }

    match (
        req.method.as_str(),
        req.target.split('?').next().unwrap_or(""),
    ) {
        ("GET", "/login") => {
            send_web(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                LOGIN_HTML.as_bytes(),
                "",
            )
            .await;
        }
        ("POST", "/login") => {
            let ct_ok = req.header("content-type").is_some_and(|v| {
                v.to_ascii_lowercase()
                    .starts_with("application/x-www-form-urlencoded")
            });
            if !ct_ok
                || !origin_allowed(
                    req.header("origin"),
                    req.header("sec-fetch-site"),
                    local_addr.port(),
                )
            {
                send_web(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    b"{\"error\":\"csrf_or_origin\"}",
                    "",
                )
                .await;
                return Ok(());
            }
            let body_str = String::from_utf8_lossy(&req.body);
            let provided = body_str.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                if k == "token" {
                    Some(percent_decode(v))
                } else {
                    None
                }
            });
            let ok = provided
                .as_deref()
                .is_some_and(|p| constant_time_eq(p.as_bytes(), token.as_bytes()));
            if ok {
                let cookie = format!(
                    "Set-Cookie: ut_session={token}; HttpOnly; SameSite=Strict; Path=/\r\nLocation: /\r\n"
                );
                send_web(
                    &mut stream,
                    "303 See Other",
                    "text/plain; charset=utf-8",
                    b"",
                    &cookie,
                )
                .await;
            } else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                send_web(
                    &mut stream,
                    "401 Unauthorized",
                    "text/html; charset=utf-8",
                    LOGIN_FAIL_HTML.as_bytes(),
                    "",
                )
                .await;
            }
        }
        ("GET", "/") => {
            if is_authed(&req, &token) {
                send_web(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                    "",
                )
                .await;
            } else {
                send_web(
                    &mut stream,
                    "303 See Other",
                    "text/plain; charset=utf-8",
                    b"",
                    "Location: /login\r\n",
                )
                .await;
            }
        }
        ("GET", "/style.css") => {
            send_web(
                &mut stream,
                "200 OK",
                "text/css; charset=utf-8",
                CSS.as_bytes(),
                "",
            )
            .await;
        }
        ("GET", "/app.js") => {
            send_web(
                &mut stream,
                "200 OK",
                "application/javascript; charset=utf-8",
                JS.as_bytes(),
                "",
            )
            .await;
        }
        ("GET", path) if path.starts_with("/api/") => {
            if !is_authed(&req, &token)
                || req
                    .header("sec-fetch-site")
                    .is_some_and(|s| s.eq_ignore_ascii_case("cross-site"))
            {
                send_web(
                    &mut stream,
                    "401 Unauthorized",
                    "application/json",
                    b"{\"error\":\"unauthorized\"}",
                    "",
                )
                .await;
                return Ok(());
            }
            match build_api_json(&ctrl, path) {
                Some(body) => {
                    send_web(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        body.as_bytes(),
                        "",
                    )
                    .await;
                }
                None => {
                    send_web(
                        &mut stream,
                        "404 Not Found",
                        "application/json",
                        b"{\"error\":\"not_found\"}",
                        "",
                    )
                    .await;
                }
            }
        }
        _ => {
            // Read-only guarantee: any mutating method or unknown route returns 405.
            send_web(
                &mut stream,
                "405 Method Not Allowed",
                "application/json",
                b"{\"error\":\"read_only_console\"}",
                "Allow: GET, POST\r\n",
            )
            .await;
        }
    }
    Ok(())
}

fn build_api_json(ctrl: &Controller, path: &str) -> Option<String> {
    let topo = ctrl.topology_snapshot();
    match path {
        "/api/status" => {
            let v = serde_json::json!({
                "read_only": true,
                "server_pubkey": ctrl.server_pubkey_hex(),
                "node_count": topo.iter_nodes().count(),
                "roots": topo.root_uuids(),
            });
            Some(v.to_string())
        }
        "/api/nodes" => {
            let nodes: Vec<serde_json::Value> = topo
                .iter_nodes()
                .map(|n| {
                    serde_json::json!({
                        "id": n.id_num,
                        "uuid": n.uuid,
                        "parent_uuid": n.parent_uuid,
                        "ip": n.current_ip,
                        "user": n.current_user,
                        "hostname": n.current_hostname,
                        "memo": n.memo,
                    })
                })
                .collect();
            Some(serde_json::json!({ "nodes": nodes }).to_string())
        }
        "/api/tunnels" => {
            let socks: Vec<serde_json::Value> = ctrl
                .all_socks_services()
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "node_uuid": s.node_uuid,
                        "listen_addr": s.listen_addr.to_string(),
                        "active_conns": s.active_conns,
                    })
                })
                .collect();
            let forwards: Vec<serde_json::Value> = ctrl
                .all_forward_services()
                .into_iter()
                .map(|f| {
                    serde_json::json!({
                        "node_uuid": f.node_uuid,
                        "local_addr": f.local_addr.to_string(),
                        "remote_addr": f.remote_addr,
                        "active_conns": f.active_conns,
                    })
                })
                .collect();
            Some(serde_json::json!({ "socks": socks, "forwards": forwards }).to_string())
        }
        _ => None,
    }
}

const CSS: &str = r#"body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem}h1{font-size:1.25rem;color:#38bdf8}.card{background:#1e293b;padding:1rem;border-radius:8px;margin-bottom:1rem}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.5rem;border-bottom:1px solid #334155;font-size:.85rem}input,button{padding:.5rem;font-size:.9rem}button{background:#0284c7;color:#fff;border:0;border-radius:4px;cursor:pointer}.note{color:#94a3b8;font-size:.8rem}"#;

const LOGIN_HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8"><title>Undertow 监控登录</title><link rel="stylesheet" href="/style.css"></head><body><div class="card"><h1>Undertow 只读监控控制台</h1><form method="post" action="/login"><div><input type="password" name="token" placeholder="访问令牌（0600 token 文件内容）" size="52" autofocus></div><p><button type="submit">登录</button></p></form><p class="note">令牌文件由服务端 --web-token-file 指定，请勿通过 URL 传递。</p></div></body></html>"#;

const LOGIN_FAIL_HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8"><title>登录失败</title><link rel="stylesheet" href="/style.css"></head><body><div class="card"><h1>令牌无效</h1><p><a href="/login" style="color:#38bdf8">返回登录</a></p></div></body></html>"#;

const INDEX_HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8"><title>Undertow 只读监控</title><link rel="stylesheet" href="/style.css"></head><body><h1>Undertow 只读监控控制台</h1><div class="card" id="status">加载中…</div><div class="card"><table><thead><tr><th>ID</th><th>UUID</th><th>上级</th><th>IP</th><th>用户@主机</th><th>备注</th></tr></thead><tbody id="rows"></tbody></table></div><p class="note">本页面严格只读（所有写请求返回 405）。端口映射 / SOCKS5 / 文件收发请通过本机 UDS `undertow-server attach` 执行。每 2 秒自动刷新。</p><script src="/app.js"></script></body></html>"#;

const JS: &str = r#"function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function refresh(){try{const r=await fetch('/api/status',{credentials:'same-origin'});if(r.status===401){location.href='/login';return;}const st=await r.json();const nr=await fetch('/api/nodes',{credentials:'same-origin'}).then(x=>x.json());document.getElementById('status').textContent='在线节点: '+st.node_count+' | 根链路: '+st.roots.length+' | 模式: 只读';const tb=document.getElementById('rows');tb.innerHTML=nr.nodes.map(n=>'<tr><td>'+esc(n.id)+'</td><td>'+esc(n.uuid)+'</td><td>'+esc(n.parent_uuid)+'</td><td>'+esc(n.ip)+'</td><td>'+esc(n.user)+'@'+esc(n.hostname)+'</td><td>'+esc(n.memo)+'</td></tr>').join('');}catch(e){}}
refresh();setInterval(refresh,2000);"#;

pub fn default_web_token_file(
    explicit: Option<&std::path::Path>,
    id_file: Option<&std::path::Path>,
    control_socket: Option<&std::path::Path>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    for anchor in [id_file, control_socket].into_iter().flatten() {
        if let Some(dir) = anchor.parent().filter(|d| !d.as_os_str().is_empty()) {
            return Some(dir.join("web.token"));
        }
    }
    Some(PathBuf::from("web.token"))
}

/// CLI helper to start web console from resolved server arguments.
pub async fn spawn_web_console_from_options(
    controller: Controller,
    enabled: bool,
    bind_spec: &str,
    token_file: Option<PathBuf>,
    allow_non_loopback: bool,
) -> Result<Option<WebConsoleHandle>> {
    if !enabled {
        return Ok(None);
    }
    let bind: SocketAddr = bind_spec
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid --web-bind {bind_spec:?}: {e}"))?;
    let handle = spawn_web_console(
        controller,
        WebConsoleConfig {
            bind,
            token_file,
            allow_non_loopback,
        },
    )
    .await?;
    println!(
        "[*] read-only web console listening on http://{} (token: {} mode 0600)",
        handle.local_addr,
        handle
            .token_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<in-memory>".into())
    );
    Ok(Some(handle))
}
