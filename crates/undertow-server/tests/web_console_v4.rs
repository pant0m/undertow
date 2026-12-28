mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::config::{ControllerConfig, ControllerMode};
use undertow_server::operators::OperatorRegistry;
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::Controller;
use undertow_transport::endpoint::EndpointConfig;

async fn http_req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    s.flush().await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
        .await
        .expect("http response timeout")
        .unwrap();
    let txt = String::from_utf8_lossy(&raw).into_owned();
    let (h, b) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let status = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, h.to_string(), b.to_string())
}

fn extract_cookie(resp_head: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for line in resp_head.lines() {
        let low = line.to_ascii_lowercase();
        if low.starts_with("set-cookie:") {
            let val = line.split_once(':')?.1.trim();
            if let Some(rest) = val.strip_prefix(&prefix) {
                return Some(rest.split(';').next()?.trim().to_string());
            }
        }
    }
    None
}

async fn login_cookie_and_csrf(port: u16, token: &str) -> (String, String) {
    let body = format!("token={token}");
    let origin = format!("http://127.0.0.1:{port}");
    let (st, head, _) = http_req(
        port,
        "POST",
        "/login",
        &[
            ("Origin", &origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        body.as_bytes(),
    )
    .await;
    assert_eq!(st, 303, "login failed: {head}");
    let sid = extract_cookie(&head, "ut_session").expect("missing ut_session cookie");
    assert_ne!(sid, token, "cookie SID must be decoupled from static token");
    let cookie_hdr = format!("ut_session={sid}");
    let (st2, _, b2) = http_req(
        port,
        "GET",
        "/api/v1/session",
        &[("Cookie", &cookie_hdr)],
        &[],
    )
    .await;
    assert_eq!(st2, 200, "session endpoint failed: {b2}");
    let v: Value = serde_json::from_str(&b2).unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_string();
    (sid, csrf)
}

async fn spawn_echo_srv() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn write_ops_file(path: &std::path::Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v4_a1_a2_nonloopback_https_and_shared_token_readonly_enforcement() {
    let dir = TestDir::new("v4-a1-a2");
    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".into(),
        },
        "s",
    );
    scfg.identity_file = Some(dir.path.join("srv.id"));
    let ctrl = Controller::start(scfg).await.unwrap();

    // A2: Direct non-loopback without TLS or trusted proxy must be refused in ALL modes.
    let bad = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions::monitor("0.0.0.0:0".parse().unwrap(), None),
    )
    .await;
    assert!(bad.is_err(), "plaintext non-loopback must be rejected");

    // A2: Trusted proxy without public origin must be refused.
    let mut bad_proxy = WebConsoleOptions::monitor("127.0.0.1:0".parse().unwrap(), None);
    bad_proxy.trusted_proxy = true;
    assert!(spawn_web_console_v4(ctrl.clone(), bad_proxy).await.is_err());

    // A1: --web-manage WITHOUT operators.toml keeps shared web.token strictly viewer (read-only).
    let mut opts = WebConsoleOptions::monitor(
        "127.0.0.1:0".parse().unwrap(),
        Some(dir.path.join("web.token")),
    );
    opts.mode = WebConsoleMode::Manage;
    let h = spawn_web_console_v4(ctrl.clone(), opts).await.unwrap();
    let port = h.local_addr.port();
    let (sid, csrf) = login_cookie_and_csrf(port, &h.session_token).await;
    let origin = format!("http://127.0.0.1:{port}");
    let cookie = format!("ut_session={sid}");

    let (st, _, body) = http_req(
        port,
        "PUT",
        "/api/v1/nodes/abcdef0123/memo",
        &[
            ("Cookie", &cookie),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &csrf),
            ("If-Match", "v1"),
            ("Content-Type", "application/json"),
        ],
        br#"{"text":"should-fail"}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "shared web.token must NEVER gain write access: {body}"
    );
    assert!(body.contains("shared_token_readonly"), "{body}");

    // Verify GET /login sends Referrer-Policy: same-origin (so Chromium preserves Origin on form POST)
    // and strict CSP without inline script/style allowances.
    let (lst, lhead, _) = http_req(port, "GET", "/login", &[], &[]).await;
    assert_eq!(lst, 200);
    let lhead_low = lhead.to_ascii_lowercase();
    assert!(
        lhead_low.contains("referrer-policy: same-origin"),
        "expected same-origin referrer policy for Chromium form POST Origin preservation: {lhead}"
    );
    assert!(lhead_low.contains("content-security-policy:"), "{lhead}");

    // Rate limiting: 5 bad login attempts -> 429 + Retry-After.
    for _ in 0..5 {
        let (code, _, _) = http_req(
            port,
            "POST",
            "/login",
            &[
                ("Origin", &origin),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"token=wrong-token-value",
        )
        .await;
        assert_eq!(code, 401);
    }
    let (rl_code, rl_head, _) = http_req(
        port,
        "POST",
        "/login",
        &[
            ("Origin", &origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        b"token=wrong-token-value",
    )
    .await;
    assert_eq!(
        rl_code, 429,
        "6th login failure must trigger 429 rate limit"
    );
    assert!(
        rl_head.to_ascii_lowercase().contains("retry-after:"),
        "429 must include Retry-After: {rl_head}"
    );

    drop(h);
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v4_full_rw_rbac_allowlist_files_revoke_and_gated_ws_terminal() {
    let dir = TestDir::new("v4-full-rw");
    let ops_path = dir.path.join("operators.toml");
    let audit_path = dir.path.join("audit.jsonl");

    let admin_tok = "admin-login-secret-token-0001";
    let op_tok = "oper-login-secret-token-0002";
    let viewer_tok = "view-login-secret-token-0003";
    let op_api_key = "isolated-proxy-knock-apikey-9999";

    // Verify operators.toml rejects identical token_sha256 and api_key_sha256!
    let bad_ops_path = dir.path.join("bad_ops.toml");
    write_ops_file(
        &bad_ops_path,
        &format!(
            "version = 1\n[[operators]]\nname = \"dup\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\napi_key_sha256 = \"{}\"\n",
            OperatorRegistry::hash_token(admin_tok),
            OperatorRegistry::hash_token(admin_tok),
        ),
    );
    assert!(
        OperatorRegistry::from_file(&bad_ops_path).is_err(),
        "api_key_sha256 must be strictly distinct from token_sha256"
    );

    write_ops_file(
        &ops_path,
        &format!(
            "version = 1\n\
             [[operators]]\nname = \"alice\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n\
             [[operators]]\nname = \"bob\"\nrole = \"operator\"\ntoken_sha256 = \"{}\"\napi_key_sha256 = \"{}\"\n\
             [[operators]]\nname = \"carol\"\nrole = \"viewer\"\ntoken_sha256 = \"{}\"\n",
            OperatorRegistry::hash_token(admin_tok),
            OperatorRegistry::hash_token(op_tok),
            OperatorRegistry::hash_token(op_api_key),
            OperatorRegistry::hash_token(viewer_tok),
        ),
    );
    let ops = OperatorRegistry::from_file(&ops_path).unwrap();

    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".into(),
        },
        "v4-secret",
    );
    scfg.identity_file = Some(dir.path.join("srv.id"));
    scfg.revocation_file = Some(dir.path.join("revocations.json"));
    scfg.audit_log = Some(audit_path.clone());
    scfg.fleet_enabled = true;
    let ctrl = Controller::start(scfg).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap();

    let up = EndpointConfig {
        secret: "v4-secret".into(),
        ..Default::default()
    };
    let ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: srv_addr.to_string(),
            reconnect_secs: 1,
        },
        up.clone(),
        up,
    );
    let node = spawn_node(ncfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let node_uuid = ctrl.root_uuid().unwrap();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| {
        t.iter_nodes()
            .any(|n| n.uuid == node_uuid && !n.current_hostname.is_empty())
    })
    .await
    .unwrap();

    let mut wopts = WebConsoleOptions::monitor("127.0.0.1:0".parse().unwrap(), None);
    wopts.mode = WebConsoleMode::ManageExec;
    wopts.operators = Some(ops);
    wopts.staging_dir = Some(dir.path.join("staging"));
    let wh = spawn_web_console_v4(ctrl.clone(), wopts).await.unwrap();
    let port = wh.local_addr.port();
    let origin = format!("http://127.0.0.1:{port}");

    let (admin_sid, admin_csrf) = login_cookie_and_csrf(port, admin_tok).await;
    let (op_sid, op_csrf) = login_cookie_and_csrf(port, op_tok).await;
    let (view_sid, view_csrf) = login_cookie_and_csrf(port, viewer_tok).await;
    let admin_ck = format!("ut_session={admin_sid}");
    let op_ck = format!("ut_session={op_sid}");
    let view_ck = format!("ut_session={view_sid}");

    // 1) Isolated API key cannot log into Web Console or read APIs; login token cannot knock allowlist!
    let (st, _, _) = http_req(
        port,
        "GET",
        "/api/v1/nodes",
        &[("Authorization", &format!("Bearer {op_api_key}"))],
        &[],
    )
    .await;
    assert_eq!(st, 401, "isolated API key must not access management APIs");

    let (st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &format!("Bearer {op_tok}"))],
        &[],
    )
    .await;
    assert_eq!(st, 401, "login token must not knock proxy allowlist");

    // 2) Memo with CSRF check, If-Match (428/412/200), and Idempotency (200 replay / 409 conflict).
    let memo_path = format!("/api/v1/nodes/{node_uuid}/memo");
    let (st, _, _) = http_req(
        port,
        "PUT",
        &memo_path,
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("If-Match", "v1"),
            ("Content-Type", "application/json"),
        ],
        br#"{"text":"no-csrf"}"#,
    )
    .await;
    assert_eq!(st, 403, "missing CSRF header must be blocked");

    let (st, _, _) = http_req(
        port,
        "PUT",
        &memo_path,
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"text":"no-if-match"}"#,
    )
    .await;
    assert_eq!(st, 428, "missing If-Match must return 428");

    let (st, _, _) = http_req(
        port,
        "PUT",
        &memo_path,
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("If-Match", "v99"),
            ("Content-Type", "application/json"),
        ],
        br#"{"text":"stale"}"#,
    )
    .await;
    assert_eq!(st, 412, "stale If-Match must return 412");

    let (st, _, mb) = http_req(
        port,
        "PUT",
        &memo_path,
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("If-Match", "v1"),
            ("Idempotency-Key", "k-memo-1"),
            ("Content-Type", "application/json"),
        ],
        br#"{"text":"prod-gateway"}"#,
    )
    .await;
    assert_eq!(st, 200, "valid memo update failed: {mb}");
    assert!(mb.contains("prod-gateway"));

    // Idempotent replay with different body -> 409 conflict.
    let (st, _, _) = http_req(
        port,
        "PUT",
        &memo_path,
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("If-Match", "v2"),
            ("Idempotency-Key", "k-memo-1"),
            ("Content-Type", "application/json"),
        ],
        br#"{"text":"different-body"}"#,
    )
    .await;
    assert_eq!(
        st, 409,
        "reusing idempotency key with different body must return 409"
    );

    // 3) Start SOCKS5, Forward, Backward via V4 API + test Dynamic IP Allowlist enforcement!
    let echo = spawn_echo_srv().await;
    let (st, _, sb) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/socks"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"bind":"127.0.0.1:0","generate_password":true,"auto_restore":true}"#,
    )
    .await;
    assert_eq!(st, 201, "start socks failed: {sb}");
    let sv: Value = serde_json::from_str(&sb).unwrap();
    let socks_addr: std::net::SocketAddr = sv["listen_addr"].as_str().unwrap().parse().unwrap();
    let socks_pw = sv["generated_password_once"].as_str().unwrap().to_string();
    assert!(!socks_pw.is_empty());

    // GET /api/v1/tunnels must NEVER leak SOCKS5 password!
    let (st, _, tb) = http_req(port, "GET", "/api/v1/tunnels", &[("Cookie", &view_ck)], &[]).await;
    assert_eq!(st, 200);
    assert!(
        !tb.contains(&socks_pw),
        "SOCKS5 password must never leak into /api/v1/tunnels"
    );

    // Create Forward + Backward.
    let (st, _, _) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/forwards"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        format!(r#"{{"local_bind":"127.0.0.1:0","remote_addr":"{echo}"}}"#).as_bytes(),
    )
    .await;
    assert_eq!(st, 201);
    let bwd_port = free_port();
    let (st, _, _) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/backwards"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        format!(r#"{{"rport":"{bwd_port}","lport":"{echo}"}}"#).as_bytes(),
    )
    .await;
    assert_eq!(st, 201);

    // Enable dynamic IP allowlist via admin API -> un-knocked SOCKS5 connection rejected immediately!
    let (st, _, _) = http_req(
        port,
        "PUT",
        "/api/v1/allowlist/policy",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"enforced":true}"#,
    )
    .await;
    assert_eq!(st, 200);

    {
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        let _ = s.write_all(&[0x05, 0x01, 0x02]).await;
        let mut buf = [0u8; 2];
        let r = timeout(Duration::from_secs(2), s.read_exact(&mut buf))
            .await
            .unwrap();
        assert!(
            r.is_err(),
            "un-allowlisted SOCKS5 client must be dropped before handshake"
        );
    }

    // Knock with isolated API key -> OpenResty check returns allowed:true -> SOCKS5 handshake succeeds!
    let (st, _, kb) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock?ttl_secs=300",
        &[("Authorization", &format!("Bearer {op_api_key}"))],
        &[],
    )
    .await;
    assert_eq!(st, 200, "knock failed: {kb}");

    let (st, _, cb) = http_req(
        port,
        "GET",
        "/api/v1/allowlist/check?ip=127.0.0.1",
        &[],
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert!(cb.contains("\"allowed\":true"), "check endpoint: {cb}");

    {
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut buf = [0u8; 2];
        timeout(Duration::from_secs(2), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            buf,
            [0x05, 0x02],
            "allowlisted SOCKS5 client must complete handshake"
        );
    }

    // Revoke IP from allowlist -> blocked again!
    let (st, _, _) = http_req(
        port,
        "DELETE",
        "/api/v1/allowlist/127.0.0.1",
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st, 200);

    // 4) One-time enroll token delivery: first fetch 200 (with reconnect=3), second fetch 404!
    let (st, _, eb) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"ttl_secs":300,"scene":"quic","connect_addr":"127.0.0.1:9000"}"#,
    )
    .await;
    assert_eq!(st, 201, "enroll-token issue failed: {eb}");
    let ev: Value = serde_json::from_str(&eb).unwrap();
    let cfg_dlv = ev["config_delivery_id"].as_str().unwrap();
    let (st1, _, cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st1, 200);
    assert!(
        cfg_txt.contains("reconnect = 3"),
        "generated node.toml must default to auto-reconnect"
    );
    let (st2, _, _) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(
        st2, 404,
        "one-time delivery must be consumed after first download"
    );

    // 4b) CDN onboarding: edge IP + bound Host domain + ws:80 (tls_enable=false) & invalid domain/path rejection!
    let (st, _, cdn_eb) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"ws","tls_enable":false,"connect_addr":"122.228.223.14:80","domain":"edge.example.com","ws_path":"/api/v1/stream"}"#,
    )
    .await;
    assert_eq!(st, 201, "cdn enroll-token issue failed: {cdn_eb}");
    let cdn_ev: Value = serde_json::from_str(&cdn_eb).unwrap();
    let cdn_cfg_dlv = cdn_ev["config_delivery_id"].as_str().unwrap();
    let (st_cdn_dl, _, cdn_cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{cdn_cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_cdn_dl, 200);
    assert!(
        cdn_cfg_txt.contains("connect = \"122.228.223.14:80\""),
        "cdn node.toml connect: {cdn_cfg_txt}"
    );
    assert!(
        cdn_cfg_txt.contains("up = \"ws\""),
        "cdn node.toml up: {cdn_cfg_txt}"
    );
    assert!(
        cdn_cfg_txt.contains("tls_enable = false"),
        "cdn node.toml tls_enable=false: {cdn_cfg_txt}"
    );
    assert!(
        cdn_cfg_txt.contains("domain = \"edge.example.com\""),
        "cdn node.toml domain: {cdn_cfg_txt}"
    );
    assert!(
        cdn_cfg_txt.contains("ws_path = \"/api/v1/stream\""),
        "cdn node.toml ws_path: {cdn_cfg_txt}"
    );

    let (st_bad_dom, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"ws","connect_addr":"122.228.223.14:80","domain":"https://bad/host"}"#,
    )
    .await;
    assert_eq!(
        st_bad_dom, 400,
        "invalid CDN domain must be rejected with 400"
    );

    let (st_bad_wp, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"ws","connect_addr":"122.228.223.14:80","domain":"edge.example.com","ws_path":"no-leading-slash"}"#,
    )
    .await;
    assert_eq!(
        st_bad_wp, 400,
        "ws_path without leading / must be rejected with 400"
    );

    // 4c) Dynamic Covert WireProfile listener + one-click offline bundle+node.toml (decoy stripped!)
    let (st_cov_ls, _, cov_ls_body) = http_req(
        port,
        "POST",
        "/api/v1/listeners",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"name":"covert-edge","bind_addr":"127.0.0.1:0","protocol":"wss","tls_enable":true,"domain":"covert.example.com","ws_path":"/api/v2/feed","auto_restore":false,"wire_profile":{"name":"covert-edge","mode":"ws","host":"covert.example.com","path":"/api/v2/feed","auth_kind":"cookie","auth_name":"ut_sid","decoy":{"kind":"proxy","upstream":"127.0.0.1:18881"},"padding":{"buckets":[256,1024],"max_pad":256,"jitter_ms":5},"tls_webpki":false,"ticket_ttl_secs":60}}"#,
    )
    .await;
    assert_eq!(
        st_cov_ls, 201,
        "dynamic covert listener failed: {cov_ls_body}"
    );
    let cov_ls: Value = serde_json::from_str(&cov_ls_body).unwrap();
    let cov_ls_id = cov_ls["id"].as_str().unwrap();
    assert_eq!(cov_ls["wire_profile"]["auth_kind"].as_str(), Some("cookie"));

    let offline_node_id = undertow_transport::IdentityKeyPair::generate().unwrap();
    let issue_payload = serde_json::json!({
        "node_pubkey": offline_node_id.public_key_hex(),
        "ttl_secs": 3600,
        "scopes": ["relay"],
        "listener_id": cov_ls_id,
        "connect_addr": "122.228.223.14:80",
        "tls_enable": false
    });
    let (st_ic, _, ic_body) = http_req(
        port,
        "POST",
        "/api/v1/fleet/issue-cert",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        issue_payload.to_string().as_bytes(),
    )
    .await;
    assert_eq!(
        st_ic, 201,
        "issue-cert with covert node.toml failed: {ic_body}"
    );
    let ic_v: Value = serde_json::from_str(&ic_body).unwrap();
    let ic_cfg_dlv = ic_v["config_delivery_id"].as_str().unwrap();
    let (st_ic_cfg, _, ic_cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{ic_cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_ic_cfg, 200);
    assert!(
        ic_cfg_txt.contains("[profile]"),
        "must embed [profile]: {ic_cfg_txt}"
    );
    assert!(
        ic_cfg_txt.contains("auth_kind = \"cookie\""),
        "must preserve auth_kind: {ic_cfg_txt}"
    );
    assert!(
        ic_cfg_txt.contains("tls_enable = false"),
        "must honor explicit ws:80 tls_enable=false: {ic_cfg_txt}"
    );
    assert!(
        !ic_cfg_txt.contains("18881"),
        "must NEVER leak server-side decoy upstream into node.toml: {ic_cfg_txt}"
    );
    let parsed_cfg: undertow_node::config_file::NodeFileConfig =
        toml::from_str(&ic_cfg_txt).expect("generated covert node.toml must parse cleanly");
    parsed_cfg
        .profile
        .as_ref()
        .expect("parsed node.toml must contain profile")
        .validate()
        .expect("sanitized client profile must pass WireProfile::validate()");

    let (st_del_cov, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/listeners/{cov_ls_id}"),
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st_del_cov, 200);

    // 4d) Dynamic gRPCS (HTTP/2 + TLS 1.3 ALPN h2) listener + CDN gRPC enroll-token node.toml
    let (st_grpc_ls, _, grpc_ls_body) = http_req(
        port,
        "POST",
        "/api/v1/listeners",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"name":"grpc-edge","bind_addr":"127.0.0.1:0","protocol":"grpcs","tls_enable":true,"domain":"grpc.example.com","ws_path":"/corp.v1.Sync/Stream","auto_restore":false}"#,
    )
    .await;
    assert_eq!(
        st_grpc_ls, 201,
        "dynamic grpcs listener failed: {grpc_ls_body}"
    );
    let grpc_ls: Value = serde_json::from_str(&grpc_ls_body).unwrap();
    let grpc_ls_id = grpc_ls["id"].as_str().unwrap();
    assert_eq!(grpc_ls["protocol"].as_str(), Some("grpcs"));
    assert_eq!(grpc_ls["tls_enable"].as_bool(), Some(true));

    let (st_grpc_tok, _, grpc_tok_body) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"grpcs","tls_enable":true,"connect_addr":"122.228.223.14:443","domain":"grpc.example.com","ws_path":"/corp.v1.Sync/Stream"}"#,
    )
    .await;
    assert_eq!(
        st_grpc_tok, 201,
        "grpcs enroll-token failed: {grpc_tok_body}"
    );
    let grpc_tok: Value = serde_json::from_str(&grpc_tok_body).unwrap();
    let grpc_cfg_dlv = grpc_tok["config_delivery_id"].as_str().unwrap();
    let (st_grpc_cfg, _, grpc_cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{grpc_cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_grpc_cfg, 200);
    assert!(grpc_cfg_txt.contains("up = \"grpc\""), "{grpc_cfg_txt}");
    assert!(grpc_cfg_txt.contains("tls_enable = true"), "{grpc_cfg_txt}");
    assert!(
        grpc_cfg_txt.contains("ws_path = \"/corp.v1.Sync/Stream\""),
        "{grpc_cfg_txt}"
    );
    assert!(
        grpc_cfg_txt.contains("domain = \"grpc.example.com\""),
        "{grpc_cfg_txt}"
    );
    let parsed_grpc_cfg: undertow_node::config_file::NodeFileConfig =
        toml::from_str(&grpc_cfg_txt).expect("generated grpcs node.toml must parse cleanly");
    assert_eq!(
        parsed_grpc_cfg
            .network
            .as_ref()
            .and_then(|n| n.up.as_deref()),
        Some("grpc")
    );

    let (st_del_grpc, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/listeners/{grpc_ls_id}"),
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st_del_grpc, 200);

    // 4e) Multi-upstream failover `connect_endpoints` + server-managed `desired_cascades` API
    let (st_bak, _, bak_body) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"raw","connect_addr":"10.0.0.1:9000","connect_endpoints":["10.0.0.2:9000","backup.example.com:9000"]}"#,
    )
    .await;
    assert_eq!(
        st_bak, 201,
        "connect_endpoints enroll-token failed: {bak_body}"
    );
    let bak_v: Value = serde_json::from_str(&bak_body).unwrap();
    let bak_cfg_dlv = bak_v["config_delivery_id"].as_str().unwrap();
    let (st_bak_cfg, _, bak_cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{bak_cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_bak_cfg, 200);
    assert!(
        bak_cfg_txt
            .contains("connect_endpoints = [\"10.0.0.2:9000\", \"backup.example.com:9000\"]"),
        "{bak_cfg_txt}"
    );
    let parsed_bak: undertow_node::config_file::NodeFileConfig =
        toml::from_str(&bak_cfg_txt).expect("generated connect_endpoints node.toml must parse");
    assert_eq!(
        parsed_bak
            .network
            .as_ref()
            .and_then(|n| n.connect_endpoints.as_ref())
            .map(|v| v.len()),
        Some(2)
    );

    let (st_bad_bak, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"raw","connect_addr":"10.0.0.1:9000","connect_endpoints":["443"]}"#,
    )
    .await;
    assert_eq!(
        st_bad_bak, 400,
        "bare port without host must be rejected with 400"
    );

    let cas_port = free_port();
    let (st_cas_l, _, cas_l_body) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/listen"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        format!(r#"{{"method":0,"addr":"127.0.0.1:{cas_port}","auto_restore":true}}"#).as_bytes(),
    )
    .await;
    assert_eq!(
        st_cas_l, 200,
        "cascade listen with auto_restore failed: {cas_l_body}"
    );
    let cas_v: Value = serde_json::from_str(&cas_l_body).unwrap();
    let cas_rule_id = cas_v["rule_id"].as_str().expect("rule_id returned");

    // Viewer snapshot must redact desired_cascades; operator/admin sees it.
    let (_, _, vsnap_cas) = http_req(
        port,
        "GET",
        "/api/v1/snapshot",
        &[("Cookie", &view_ck)],
        &[],
    )
    .await;
    let vsnap_v: Value = serde_json::from_str(&vsnap_cas).unwrap();
    assert_eq!(vsnap_v["desired_cascades"].as_array().unwrap().len(), 0);
    let (_, _, asnap_cas) = http_req(
        port,
        "GET",
        "/api/v1/snapshot",
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    let asnap_v: Value = serde_json::from_str(&asnap_cas).unwrap();
    assert!(asnap_v["desired_cascades"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"].as_str() == Some(cas_rule_id)));

    let (st_del_cas, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/desired-cascades/{cas_rule_id}"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st_del_cas, 200);

    // Invalid cascade listen method (> 2) must be rejected with 400 (0=normal, 1=iptables, 2=SO_REUSEPORT).
    let (st_bad_method, _, _) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/listen"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"method":3,"addr":"127.0.0.1:9999","auto_restore":false}"#,
    )
    .await;
    assert_eq!(st_bad_method, 400, "listen method > 2 must return 400");

    // Passive child node offline V3 cert issuance (`listen_addr`) generates passive `node.toml`.
    let passive_kp = undertow_transport::IdentityKeyPair::generate().unwrap();
    let passive_pub = passive_kp.public_key_hex();
    let (st_pas_ic, _, pas_ic_body) = http_req(
        port,
        "POST",
        "/api/v1/fleet/issue-cert",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({
            "node_pubkey": passive_pub,
            "ttl_secs": 3600,
            "scopes": ["relay"],
            "scene": "raw",
            "listen_addr": "0.0.0.0:9009",
            "tls_enable": false
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(st_pas_ic, 201, "passive issue-cert failed: {pas_ic_body}");
    let pas_ic: Value = serde_json::from_str(&pas_ic_body).unwrap();
    let pas_cfg_id = pas_ic["config_delivery_id"]
        .as_str()
        .expect("passive config_delivery_id");
    let (st_pas_cfg, _, pas_cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{pas_cfg_id}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_pas_cfg, 200);
    assert!(
        pas_cfg_txt.contains("listen = \"0.0.0.0:9009\""),
        "{pas_cfg_txt}"
    );
    assert!(!pas_cfg_txt.contains("connect ="), "{pas_cfg_txt}");
    assert!(!pas_cfg_txt.contains("tls_enable = true"), "{pas_cfg_txt}");

    // Both connect_addr and listen_addr together must be rejected with 400 without burning a cert serial.
    let (st_both_ic, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/issue-cert",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({
            "node_pubkey": passive_pub,
            "connect_addr": "10.0.0.1:9009",
            "listen_addr": "0.0.0.0:9009"
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(
        st_both_ic, 400,
        "connect_addr + listen_addr together must return 400"
    );

    // 4f) ICMP Ping-tunnel onboarding config generation (`up = "icmp"`, zero TLS)
    let (st_icmp_tok, _, icmp_tok_body) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"ttl_secs":300,"scene":"icmp","connect_addr":"120.26.130.166:0"}"#,
    )
    .await;
    assert_eq!(
        st_icmp_tok, 201,
        "icmp enroll-token failed: {icmp_tok_body}"
    );
    let icmp_tok: Value = serde_json::from_str(&icmp_tok_body).unwrap();
    let icmp_cfg_dlv = icmp_tok["config_delivery_id"].as_str().unwrap();
    let (st_icmp_cfg, _, icmp_cfg_txt) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{icmp_cfg_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_icmp_cfg, 200);
    assert!(icmp_cfg_txt.contains("up = \"icmp\""), "{icmp_cfg_txt}");
    assert!(
        !icmp_cfg_txt.contains("tls_enable = true"),
        "{icmp_cfg_txt}"
    );
    let parsed_icmp: undertow_node::config_file::NodeFileConfig =
        toml::from_str(&icmp_cfg_txt).expect("generated icmp node.toml must parse cleanly");
    assert_eq!(
        parsed_icmp.network.as_ref().and_then(|n| n.up.as_deref()),
        Some("icmp")
    );

    // 4g) Cross-OS one-click install & run command delivery (`bootstrap_delivery_id`) + `bin_url` safety
    let bs_dlv = icmp_tok["bootstrap_delivery_id"]
        .as_str()
        .expect("bootstrap_delivery_id must be returned");
    let (st_bs1, _, bs_body) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{bs_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(
        st_bs1, 200,
        "first fetch of bootstrap_delivery_id failed: {bs_body}"
    );
    let bs_json: Value = serde_json::from_str(&bs_body).expect("bootstrap JSON");
    for field in [
        "linux_daemon",
        "linux_service",
        "macos_daemon",
        "macos_service",
        "windows_daemon",
        "windows_service",
        "uninstall_linux",
        "uninstall_macos",
        "uninstall_windows",
    ] {
        assert!(
            bs_json[field].as_str().is_some_and(|s| !s.is_empty()),
            "missing bootstrap field {field}: {bs_body}"
        );
    }
    let (st_bs2, _, _) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{bs_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(
        st_bs2, 404,
        "bootstrap_delivery_id must be strictly one-time"
    );

    let (st_bad_bin, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"ttl_secs":300,"scene":"raw","connect_addr":"10.0.0.1:9000","bin_url":"https://evil.example/x;rm -rf /"}"#,
    )
    .await;
    assert_eq!(
        st_bad_bin, 400,
        "shell-injection bin_url must be rejected with 400"
    );

    // 4h) Server-hosted 1-command download + dual SHA-256 verification directly over WS listener port!
    let fake_node_bins = dir.path.join("node-bins");
    std::fs::create_dir_all(&fake_node_bins).unwrap();
    let fake_bin_bytes = b"UNDERTOW-NODE-HOSTED-BINARY-TEST-PAYLOAD-V1";
    std::fs::write(
        fake_node_bins.join("undertow-node-linux-amd64"),
        fake_bin_bytes,
    )
    .unwrap();
    let mut exp_bin_h = undertow_protocol::Sha256Hasher::new();
    exp_bin_h.update(fake_bin_bytes);
    let exp_bin_sha = hex::encode(exp_bin_h.finish());

    let (st_ws_ls, _, ws_ls_body) = http_req(
        port,
        "POST",
        "/api/v1/listeners",
        &[("Cookie", &admin_ck), ("Origin", &origin), ("X-Undertow-CSRF", &admin_csrf), ("Content-Type", "application/json")],
        br#"{"name":"hosted-ws","bind_addr":"127.0.0.1:0","protocol":"ws","tls_enable":false,"auto_restore":false}"#,
    )
    .await;
    assert_eq!(st_ws_ls, 201, "create ws listener failed: {ws_ls_body}");
    let ws_ls: Value = serde_json::from_str(&ws_ls_body).unwrap();
    let ws_ls_id = ws_ls["id"].as_str().unwrap();
    let ws_port: u16 = ws_ls["local_addr"]
        .as_str()
        .unwrap()
        .rsplit_once(':')
        .unwrap()
        .1
        .parse()
        .unwrap();

    let (st_htok, _, htok_body) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        format!(
            r#"{{"ttl_secs":300,"listener_id":"{ws_ls_id}","connect_addr":"127.0.0.1:{ws_port}"}}"#
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(st_htok, 201, "hosted enroll-token failed: {htok_body}");
    let htok: Value = serde_json::from_str(&htok_body).unwrap();
    let hbs_dlv = htok["bootstrap_delivery_id"].as_str().unwrap();
    let (st_hbs, _, hbs_body) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{hbs_dlv}"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st_hbs, 200);
    let hbs: Value = serde_json::from_str(&hbs_body).unwrap();
    assert_eq!(
        hbs["download_source"].as_str(),
        Some("server"),
        "expected server-hosted bootstrap when node-bins + ws listener exist: {hbs_body}"
    );
    let cmd = hbs["linux_daemon"].as_str().unwrap();
    let tok_start = cmd.find("?_utb=").expect("hosted cmd must carry ?_utb=") + 6;
    let dl_tok = &cmd[tok_start..tok_start + 64];

    // Valid token serves installer script (HTTP 200) whose SHA-256 matches the pinned digest!
    let (st_sh, _, sh_body) = http_req(
        ws_port,
        "GET",
        &format!("/api/v1/stream?_utb={dl_tok}&t=sh"),
        &[],
        &[],
    )
    .await;
    assert_eq!(st_sh, 200, "hosted script fetch failed");
    assert!(sh_body.contains("node.toml") && sh_body.contains(&exp_bin_sha));
    let mut sh_h = undertow_protocol::Sha256Hasher::new();
    sh_h.update(sh_body.as_bytes());
    let actual_sha = hex::encode(sh_h.finish());
    assert!(cmd.contains(&actual_sha), "pinned script SHA-256 mismatch");

    // Valid token serves exact binary payload bytes directly over the WS listener port!
    let (st_bin, _, bin_body) = http_req(
        ws_port,
        "GET",
        &format!("/api/v1/stream?_utb={dl_tok}&t=linux-amd64"),
        &[],
        &[],
    )
    .await;
    assert_eq!(st_bin, 200, "hosted binary fetch failed");
    assert_eq!(
        bin_body.as_bytes(),
        fake_bin_bytes,
        "hosted binary payload mismatch"
    );

    // Invalid token on the exact same WS listener MUST be indistinguishable from an unknown path!
    let (st_bad_tok, _, bad_tok_body) = http_req(
        ws_port,
        "GET",
        &format!("/api/v1/stream?_utb={}&t=sh", "0".repeat(64)),
        &[],
        &[],
    )
    .await;
    let (st_plain_probe, _, plain_probe_body) =
        http_req(ws_port, "GET", "/unrelated-probe-path", &[], &[]).await;
    assert_ne!(st_bad_tok, 200, "bad _utb token must never return 200");
    assert_eq!(
        (st_bad_tok, bad_tok_body),
        (st_plain_probe, plain_probe_body),
        "bad _utb token must be behaviorally indistinguishable from an unrelated probe"
    );

    // P3-B) Hosted binary catalog API & one-click direct push to online node (catalog file preserved!)
    let (st_nb, _, nb_body) =
        http_req(port, "GET", "/api/v1/node-bins", &[("Cookie", &op_ck)], &[]).await;
    assert_eq!(st_nb, 200, "GET /api/v1/node-bins failed: {nb_body}");
    let nb_json: Value = serde_json::from_str(&nb_body).unwrap();
    assert!(
        nb_json["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["platform"].as_str() == Some("linux-amd64")
                && i["sha256_hex"].as_str() == Some(exp_bin_sha.as_str())),
        "expected linux-amd64 in /api/v1/node-bins: {nb_body}"
    );
    // Viewer forbidden from pushing binary; bad platform returns 400.
    let (st_vpush, _, _) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/push-binary"),
        &[
            ("Cookie", &view_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &view_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"platform":"linux-amd64","remote_path":"/tmp/x"}"#,
    )
    .await;
    assert_eq!(st_vpush, 403, "viewer must be forbidden from push-binary");
    let (st_badplat, _, _) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/push-binary"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"platform":"../etc/passwd","remote_path":"/tmp/x"}"#,
    )
    .await;
    assert_eq!(
        st_badplat, 400,
        "invalid platform traversal must return 400"
    );
    let pushed_dest = dir.path.join("pushed_node_bin");
    let (st_push, _, push_body) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/push-binary"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({
            "platform": "linux-amd64",
            "remote_path": pushed_dest.to_string_lossy()
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(st_push, 202, "push-binary failed: {push_body}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(got) = std::fs::read(&pushed_dest) {
            if got == fake_bin_bytes {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pushed node binary to land on node"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        fake_node_bins.join("undertow-node-linux-amd64").exists(),
        "catalog binary on server must NEVER be deleted after push completes"
    );

    let (st_del_ws, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/listeners/{ws_ls_id}"),
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st_del_ws, 200);

    // 5) Role-scoped audit visibility: viewer summary_only, operator self, admin global.
    let (st, _, av) = http_req(port, "GET", "/api/v1/audit", &[("Cookie", &view_ck)], &[]).await;
    assert_eq!(st, 200);
    assert!(
        av.contains("\"scope\":\"summary_only\"") && av.contains("\"items\":[]"),
        "{av}"
    );

    // 6) A3: operator cannot call shutdown or open WebSocket terminal; REPL occupancy blocks WS with 409;
    //    admin WebSocket terminal executes command and NEVER logs terminal output to audit.jsonl!
    let (st, _, _) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/shutdown"),
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"confirmed":true}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "operator must not call node shutdown (admin-only per A3)"
    );

    // Hold active REPL shell -> Web terminal returns 409 session_busy (no silent takeover!).
    let repl_shell = ctrl.shell_start(&node_uuid).await.unwrap();
    let mut busy_req =
        format!("ws://127.0.0.1:{port}/api/v1/nodes/{node_uuid}/terminal?kind=shell")
            .into_client_request()
            .unwrap();
    busy_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    busy_req
        .headers_mut()
        .insert("Cookie", admin_ck.parse().unwrap());
    let busy_res = tokio_tungstenite::connect_async(busy_req).await;
    assert!(
        busy_res.is_err(),
        "active REPL shell must block Web terminal takeover"
    );
    repl_shell.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Cross-site Origin WebSocket upgrade must be rejected (CSWSH defense).
    let mut bad_ws_req =
        format!("ws://127.0.0.1:{port}/api/v1/nodes/{node_uuid}/terminal?kind=shell")
            .into_client_request()
            .unwrap();
    bad_ws_req
        .headers_mut()
        .insert("Origin", "http://evil.example".parse().unwrap());
    bad_ws_req
        .headers_mut()
        .insert("Cookie", admin_ck.parse().unwrap());
    assert!(tokio_tungstenite::connect_async(bad_ws_req).await.is_err());

    // Legitimate admin WebSocket terminal runs real command cleanly!
    let mut ws_req = format!("ws://127.0.0.1:{port}/api/v1/nodes/{node_uuid}/terminal?kind=shell")
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    ws_req
        .headers_mut()
        .insert("Cookie", admin_ck.parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let ready_msg = timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(ready_msg.to_text().unwrap().contains("\"type\":\"ready\""));

    ws.send(WsMsg::Text(
        r#"{"type":"input","data":"echo ut-v4-ws-secret-marker\n"}"#.into(),
    ))
    .await
    .unwrap();
    let mut saw_marker = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(WsMsg::Text(t)))) = timeout(Duration::from_millis(500), ws.next()).await {
            if t.contains("ut-v4-ws-secret-marker") {
                saw_marker = true;
                break;
            }
        }
    }
    assert!(
        saw_marker,
        "WebSocket terminal must return live shell output"
    );
    let _ = ws.send(WsMsg::Text(r#"{"type":"close"}"#.into())).await;
    drop(ws);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let audit_disk = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_disk.contains("web_shell_session_opened"));
    assert!(
        !audit_disk.contains("ut-v4-ws-secret-marker"),
        "terminal stdin/stdout must NEVER be written to audit.jsonl"
    );

    // 7) 5-dimension Revoke preview + confirmed PUT.
    let (st, _, pvb) = http_req(
        port,
        "GET",
        &format!("/api/v1/nodes/{node_uuid}/revocation"),
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st, 200, "revoke preview failed: {pvb}");
    let pvv: Value = serde_json::from_str(&pvb).unwrap();
    let rev_etag = pvv["etag"].as_str().unwrap();

    let (st, _, rb) = http_req(
        port,
        "PUT",
        &format!("/api/v1/nodes/{node_uuid}/revocation"),
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("If-Match", rev_etag),
            ("Idempotency-Key", "rev-1"),
            ("Content-Type", "application/json"),
        ],
        br#"{"confirmed":true,"reason":"test_revoke"}"#,
    )
    .await;
    assert_eq!(st, 200, "revoke PUT failed: {rb}");
    let rv: Value = serde_json::from_str(&rb).unwrap();
    assert_eq!(rv["enforcement"], "blocked");
    assert_eq!(rv["durability"]["identity_store"], "saved");
    assert_eq!(rv["disconnect"]["state"], "confirmed");
    assert_eq!(rv["audit"]["state"], "recorded");

    node.context().trigger_shutdown();
    let _ = node.wait().await;
    drop(wh);
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v4_file_staging_upload_download_https_and_operator_reload_revocation() {
    let dir = TestDir::new("v4-files-https");
    let ops_path = dir.path.join("operators.toml");
    let admin_tok = "admin-files-https-secret-0001";
    write_ops_file(
        &ops_path,
        &format!(
            "version = 1\n[[operators]]\nname = \"alice\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n",
            OperatorRegistry::hash_token(admin_tok)
        ),
    );
    let ops = OperatorRegistry::from_file(&ops_path).unwrap();

    // Start controller + node for real file staging roundtrip.
    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".into(),
        },
        "v4-file-sec",
    );
    scfg.identity_file = Some(dir.path.join("srv.id"));
    let ctrl = Controller::start(scfg).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap();
    let up = EndpointConfig {
        secret: "v4-file-sec".into(),
        ..Default::default()
    };
    let ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: srv_addr.to_string(),
            reconnect_secs: 1,
        },
        up.clone(),
        up,
    );
    let node = spawn_node(ncfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let node_uuid = ctrl.root_uuid().unwrap();

    let mut wopts = WebConsoleOptions::monitor("127.0.0.1:0".parse().unwrap(), None);
    wopts.mode = WebConsoleMode::Manage;
    wopts.operators = Some(ops.clone());
    wopts.staging_dir = Some(dir.path.join("staging"));
    let wh = spawn_web_console_v4(ctrl.clone(), wopts).await.unwrap();
    let port = wh.local_addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let (sid, csrf) = login_cookie_and_csrf(port, admin_tok).await;
    let ck = format!("ut_session={sid}");

    // 1) Multipart browser upload -> node remote file -> browser download roundtrip!
    let remote_dest = dir.path.join("uploaded_on_node.txt");
    let boundary = "----UtV4Boundary999";
    let payload_bytes = b"hello-undertow-v4-staging-roundtrip-data-0123456789";
    let mut mp = Vec::new();
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"remote_path\"\r\n\r\n{}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"demo.txt\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            remote_dest.display()
        )
        .as_bytes(),
    );
    mp.extend_from_slice(payload_bytes);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let ct_hdr = format!("multipart/form-data; boundary={boundary}");
    let (st, _, ub) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/files/upload"),
        &[
            ("Cookie", &ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &csrf),
            ("Content-Type", &ct_hdr),
        ],
        &mp,
    )
    .await;
    assert_eq!(st, 202, "multipart upload failed: {ub}");

    // Poll until node receives uploaded file.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if remote_dest.exists() && std::fs::read(&remote_dest).unwrap_or_default() == payload_bytes
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "uploaded file did not arrive on node"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // Download back from node into controlled staging -> download attachment via HTTP!
    let (st, _, db) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/files/download"),
        &[
            ("Cookie", &ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &csrf),
            ("Content-Type", "application/json"),
        ],
        format!(r#"{{"remote_path":"{}"}}"#, remote_dest.display()).as_bytes(),
    )
    .await;
    assert_eq!(st, 202, "download start failed: {db}");
    let dv: Value = serde_json::from_str(&db).unwrap();
    let job_id = dv["id"].as_str().unwrap();

    let dl_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let (jst, _, jb) = http_req(port, "GET", "/api/v1/jobs", &[("Cookie", &ck)], &[]).await;
        assert_eq!(jst, 200);
        let jv: Value = serde_json::from_str(&jb).unwrap();
        let ready = jv["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["id"] == job_id && j["ready_for_browser_download"] == true);
        if ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < dl_deadline,
            "download job never became ready: {jb}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let (dst, dhead, dbody) = http_req(
        port,
        "GET",
        &format!("/api/v1/jobs/{job_id}/download"),
        &[("Cookie", &ck)],
        &[],
    )
    .await;
    assert_eq!(dst, 200);
    assert!(dhead
        .to_ascii_lowercase()
        .contains("content-disposition: attachment"));
    assert_eq!(dbody.as_bytes(), payload_bytes);

    // 2) Operator config permission widening (0644) immediately invalidates active session!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ops_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (st_inv, _, _) = http_req(port, "GET", "/api/v1/nodes", &[("Cookie", &ck)], &[]).await;
        assert_eq!(
            st_inv, 401,
            "widening operators.toml permissions to 0644 must invalidate active cookie session"
        );
        std::fs::set_permissions(&ops_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3) Native HTTPS listener (--web-tls-cert + --web-tls-key) works cleanly on non-loopback check
    //    and emits HSTS + __Host-ut_session Secure cookie!
    let cert_key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_p = dir.path.join("web.crt");
    let key_p = dir.path.join("web.key");
    std::fs::write(&cert_p, cert_key.cert.pem()).unwrap();
    std::fs::write(&key_p, cert_key.key_pair.serialize_pem()).unwrap();

    let mut tls_opts = WebConsoleOptions::monitor("127.0.0.1:0".parse().unwrap(), None);
    tls_opts.mode = WebConsoleMode::Manage;
    tls_opts.operators = Some(ops);
    tls_opts.tls_cert = Some(cert_p);
    tls_opts.tls_key = Some(key_p);
    let th = spawn_web_console_v4(ctrl.clone(), tls_opts).await.unwrap();
    assert!(th.is_https);
    let tport = th.local_addr.port();
    let tls_client =
        undertow_transport::tls::build_client_tls_config(None, &[b"http/1.1"]).unwrap();
    let raw_tcp = TcpStream::connect(("127.0.0.1", tport)).await.unwrap();
    let mut tls_s =
        undertow_transport::tls::wrap_tls_client_strict(raw_tcp, tls_client, "127.0.0.1")
            .await
            .unwrap();
    let login_body = format!("token={admin_tok}");
    let req = format!(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{tport}\r\nOrigin: https://127.0.0.1:{tport}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{login_body}",
        login_body.len()
    );
    tls_s.write_all(req.as_bytes()).await.unwrap();
    tls_s.flush().await.unwrap();
    let mut out = Vec::new();
    timeout(Duration::from_secs(5), tls_s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    let out_txt = String::from_utf8_lossy(&out);
    assert!(out_txt.starts_with("HTTP/1.1 303"), "{out_txt}");
    assert!(
        out_txt.contains("Set-Cookie: __Host-ut_session="),
        "{out_txt}"
    );
    assert!(
        out_txt.contains("Secure; HttpOnly; SameSite=Strict"),
        "{out_txt}"
    );
    assert!(out_txt.contains("Strict-Transport-Security:"), "{out_txt}");

    drop(th);
    drop(wh);
    node.context().trigger_shutdown();
    let _ = node.wait().await;
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v4_operators_crud_rotation_session_isolation_and_permissions() {
    let dir = TestDir::new("v4-ops-crud");
    let ops_path = dir.path.join("operators.toml");
    let admin_tok = "admin-ops-crud-secret-0001";
    let op_tok = "op-ops-crud-secret-0002";
    let view_tok = "view-ops-crud-secret-0003";
    write_ops_file(
        &ops_path,
        &format!(
            "version = 1\n\
             [[operators]]\nname = \"alice\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n\
             [[operators]]\nname = \"bob\"\nrole = \"operator\"\ntoken_sha256 = \"{}\"\n\
             [[operators]]\nname = \"eve\"\nrole = \"viewer\"\ntoken_sha256 = \"{}\"\n",
            OperatorRegistry::hash_token(admin_tok),
            OperatorRegistry::hash_token(op_tok),
            OperatorRegistry::hash_token(view_tok),
        ),
    );
    let ops = OperatorRegistry::from_file(&ops_path).unwrap();

    // Last-admin protection check at registry layer (even when called by a different acting actor).
    assert!(
        ops.delete_operator("alice", "external-actor", |_, _| {})
            .is_err(),
        "last admin must never be deletable"
    );

    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".into(),
        },
        "v4-ops-sec",
    );
    scfg.identity_file = Some(dir.path.join("srv.id"));
    let ctrl = Controller::start(scfg).await.unwrap();

    let mut wopts = WebConsoleOptions::monitor("127.0.0.1:0".parse().unwrap(), None);
    wopts.mode = WebConsoleMode::Manage;
    wopts.operators = Some(ops);
    let wh = spawn_web_console_v4(ctrl.clone(), wopts).await.unwrap();
    let port = wh.local_addr.port();
    let origin = format!("http://127.0.0.1:{port}");

    let (admin_sid, admin_csrf) = login_cookie_and_csrf(port, admin_tok).await;
    let (op_sid, op_csrf) = login_cookie_and_csrf(port, op_tok).await;
    let (view_sid, _) = login_cookie_and_csrf(port, view_tok).await;
    let admin_ck = format!("ut_session={admin_sid}");
    let op_ck = format!("ut_session={op_sid}");
    let view_ck = format!("ut_session={view_sid}");

    // 1) Non-admin sees summary_only and is forbidden (403) from creating/rotating/deleting.
    let (st, _, ob) = http_req(port, "GET", "/api/v1/operators", &[("Cookie", &op_ck)], &[]).await;
    assert_eq!(st, 200);
    assert!(
        ob.contains("\"scope\":\"summary_only\"") && ob.contains("\"items\":[]"),
        "{ob}"
    );
    let (st, _, vb) = http_req(
        port,
        "GET",
        "/api/v1/operators",
        &[("Cookie", &view_ck)],
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert!(vb.contains("\"scope\":\"summary_only\""), "{vb}");
    let (st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/operators",
        &[
            ("Cookie", &op_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &op_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"name":"unauth","role":"viewer","with_api_key":false}"#,
    )
    .await;
    assert_eq!(st, 403);

    // 2) Admin lists full details & opens live SSE stream (must NOT receive auth.expired on create/other-rotate!).
    let (st, _, ab) = http_req(
        port,
        "GET",
        "/api/v1/operators",
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let av: Value = serde_json::from_str(&ab).unwrap();
    assert_eq!(av["scope"].as_str(), Some("full"));
    assert_eq!(av["file_backed"].as_bool(), Some(true));
    assert_eq!(av["items"].as_array().unwrap().len(), 3);

    let mut admin_sse = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sse_req = format!(
        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {admin_ck}\r\nAccept: text/event-stream\r\n\r\n"
    );
    admin_sse.write_all(sse_req.as_bytes()).await.unwrap();
    admin_sse.flush().await.unwrap();
    let mut sse_buf = [0u8; 4096];
    let n0 = timeout(Duration::from_secs(3), admin_sse.read(&mut sse_buf))
        .await
        .unwrap()
        .unwrap();
    let init_sse = String::from_utf8_lossy(&sse_buf[..n0]);
    assert!(
        init_sse.contains("200 OK"),
        "SSE connect failed: {init_sse}"
    );

    // 3) Admin creates `charlie` (operator + isolated API key): 201 + Cache-Control: no-store + 0600 kept!
    let (st, hdrs, cb) = http_req(
        port,
        "POST",
        "/api/v1/operators",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"name":"charlie","role":"operator","with_api_key":true}"#,
    )
    .await;
    assert_eq!(st, 201, "create operator failed: {cb}");
    assert!(
        hdrs.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{hdrs}"
    );
    let cv: Value = serde_json::from_str(&cb).unwrap();
    let ch_tok = cv["token_once"].as_str().unwrap().to_string();
    let ch_ak = cv["api_key_once"].as_str().unwrap().to_string();
    assert_ne!(ch_tok, ch_ak);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ops_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "operators.toml must remain 0600 after atomic write"
        );
    }

    // Calling admin AND unaffected bob remain authenticated, AND admin's live SSE receives view.changed (NOT auth.expired)!
    let n1 = timeout(Duration::from_secs(3), admin_sse.read(&mut sse_buf))
        .await
        .unwrap()
        .unwrap();
    let post_create_sse = String::from_utf8_lossy(&sse_buf[..n1]);
    assert!(
        !post_create_sse.contains("auth.expired"),
        "admin's live SSE must NEVER receive auth.expired after creating an operator: {post_create_sse}"
    );
    let (st, _, _) = http_req(
        port,
        "GET",
        "/api/v1/session",
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st, 200, "admin session must survive creating operator");
    let (st, _, _) = http_req(port, "GET", "/api/v1/session", &[("Cookie", &op_ck)], &[]).await;
    assert_eq!(
        st, 200,
        "unaffected operator session must survive creating another operator"
    );

    // charlie logs in with token_once, knocks with api_key_once, and cannot knock with login token!
    let (ch_sid, _) = login_cookie_and_csrf(port, &ch_tok).await;
    let ch_ck = format!("ut_session={ch_sid}");
    let (st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &format!("Bearer {ch_tok}"))],
        &[],
    )
    .await;
    assert_eq!(
        st, 401,
        "login token must never be accepted for allowlist knock"
    );
    let (st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &format!("Bearer {ch_ak}"))],
        &[],
    )
    .await;
    assert_eq!(
        st, 200,
        "issued api_key_once must succeed for allowlist knock"
    );

    // 4) Rotate ONLY charlie's api_key -> charlie's console session survives, old key fails, new key works!
    let (st, hdrs, r1b) = http_req(
        port,
        "POST",
        "/api/v1/operators/charlie/rotate",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"rotate_token":false,"rotate_api_key":true}"#,
    )
    .await;
    assert_eq!(st, 200, "api_key rotate failed: {r1b}");
    assert!(hdrs
        .to_ascii_lowercase()
        .contains("cache-control: no-store"));
    let r1v: Value = serde_json::from_str(&r1b).unwrap();
    assert!(r1v["token_once"].is_null());
    let ch_ak2 = r1v["api_key_once"].as_str().unwrap().to_string();
    let (st, _, _) = http_req(port, "GET", "/api/v1/session", &[("Cookie", &ch_ck)], &[]).await;
    assert_eq!(
        st, 200,
        "rotating only api_key must not disrupt console session"
    );
    let (st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &format!("Bearer {ch_ak}"))],
        &[],
    )
    .await;
    assert_eq!(st, 401, "old api_key must be rejected after rotation");
    let (st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &format!("Bearer {ch_ak2}"))],
        &[],
    )
    .await;
    assert_eq!(st, 200, "new api_key must work immediately");

    // 5) Rotate charlie's login token -> charlie's open SSE gets auth.expired & session returns 401, admin SSE stays alive!
    let mut ch_sse = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ch_sse_req = format!(
        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {ch_ck}\r\nAccept: text/event-stream\r\n\r\n"
    );
    ch_sse.write_all(ch_sse_req.as_bytes()).await.unwrap();
    ch_sse.flush().await.unwrap();
    let _ = timeout(Duration::from_secs(3), ch_sse.read(&mut sse_buf)).await;

    let (st, _, r2b) = http_req(
        port,
        "POST",
        "/api/v1/operators/charlie/rotate",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"rotate_token":true,"rotate_api_key":false}"#,
    )
    .await;
    assert_eq!(st, 200, "login token rotate failed: {r2b}");
    let r2v: Value = serde_json::from_str(&r2b).unwrap();
    let ch_tok2 = r2v["token_once"].as_str().unwrap().to_string();
    assert_eq!(r2v["self_rotated"].as_bool(), Some(false));
    let mut saw_ch_expired = false;
    let sse_dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < sse_dl {
        match timeout(Duration::from_millis(400), ch_sse.read(&mut sse_buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if String::from_utf8_lossy(&sse_buf[..n]).contains("auth.expired") {
                    saw_ch_expired = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        saw_ch_expired,
        "charlie's open SSE must immediately receive auth.expired on login token rotation"
    );
    let (st, _, _) = http_req(port, "GET", "/api/v1/session", &[("Cookie", &ch_ck)], &[]).await;
    assert_eq!(
        st, 401,
        "rotated operator session must be immediately invalidated"
    );
    let (st, _, _) = http_req(
        port,
        "GET",
        "/api/v1/session",
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st, 200, "calling admin must remain logged in");
    drop(admin_sse);
    drop(ch_sse);
    let (ch_sid2, _) = login_cookie_and_csrf(port, &ch_tok2).await;
    let ch_ck2 = format!("ut_session={ch_sid2}");

    // 6) Self-deletion rejected (400).
    let (st, _, _) = http_req(
        port,
        "DELETE",
        "/api/v1/operators/alice",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st, 400, "self-deletion must be rejected");

    // 7) Delete charlie -> charlie's active session immediately invalidated (401), admin stays logged in!
    let (st, _, _) = http_req(
        port,
        "DELETE",
        "/api/v1/operators/charlie",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
        ],
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _) = http_req(port, "GET", "/api/v1/session", &[("Cookie", &ch_ck2)], &[]).await;
    assert_eq!(
        st, 401,
        "deleted operator session must be immediately invalidated"
    );
    let (st, _, _) = http_req(
        port,
        "GET",
        "/api/v1/session",
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(st, 200);

    // 8) Admin rotates own login token -> self_rotated=true, old session invalidated (401), new token logs in!
    let (st, _, rsb) = http_req(
        port,
        "POST",
        "/api/v1/operators/alice/rotate",
        &[
            ("Cookie", &admin_ck),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &admin_csrf),
            ("Content-Type", "application/json"),
        ],
        br#"{"rotate_token":true,"rotate_api_key":false}"#,
    )
    .await;
    assert_eq!(st, 200, "self rotate failed: {rsb}");
    let rsv: Value = serde_json::from_str(&rsb).unwrap();
    assert_eq!(rsv["self_rotated"].as_bool(), Some(true));
    let new_admin_tok = rsv["token_once"].as_str().unwrap();
    let (st, _, _) = http_req(
        port,
        "GET",
        "/api/v1/session",
        &[("Cookie", &admin_ck)],
        &[],
    )
    .await;
    assert_eq!(
        st, 401,
        "self-rotated admin's old session must be immediately invalidated"
    );
    let (new_asid, _) = login_cookie_and_csrf(port, new_admin_tok).await;
    let new_ack = format!("ut_session={new_asid}");
    let (st, _, _) = http_req(
        port,
        "GET",
        "/api/v1/operators",
        &[("Cookie", &new_ack)],
        &[],
    )
    .await;
    assert_eq!(st, 200, "new admin token must authenticate immediately");

    drop(wh);
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}
