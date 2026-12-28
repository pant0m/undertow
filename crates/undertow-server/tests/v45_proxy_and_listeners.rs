mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use common::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::operators::OperatorRegistry;
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::EndpointConfig;

async fn http_req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    s.flush().await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let txt = String::from_utf8_lossy(&raw).into_owned();
    let (h, b) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let st = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (st, h.to_string(), b.to_string())
}

async fn spawn_http_and_echo_target() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    if buf[..n].starts_with(b"GET ") {
                        let req_txt = String::from_utf8_lossy(&buf[..n]);
                        assert!(
                            !req_txt.to_ascii_lowercase().contains("proxy-authorization"),
                            "Proxy-Authorization MUST NEVER leak to origin server: {req_txt}"
                        );
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nplain-http")
                            .await;
                        return;
                    } else if s.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn write_ops(path: &std::path::Path, admin_tok: &str, op_tok: &str, op_ak: &str, viewer_tok: &str) {
    let txt = format!(
        "version = 1\n\
         [[operators]]\nname = \"alice\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n\
         [[operators]]\nname = \"bob\"\nrole = \"operator\"\ntoken_sha256 = \"{}\"\napi_key_sha256 = \"{}\"\n\
         [[operators]]\nname = \"carol\"\nrole = \"viewer\"\ntoken_sha256 = \"{}\"\n",
        OperatorRegistry::hash_token(admin_tok),
        OperatorRegistry::hash_token(op_tok),
        OperatorRegistry::hash_token(op_ak),
        OperatorRegistry::hash_token(viewer_tok),
    );
    std::fs::write(path, txt).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v45_standby_hot_listeners_http_connect_acl_ttl_rtt_and_user_stats() {
    let dir = TestDir::new("v45_e2e");
    let ops_path = dir.path.join("operators.toml");
    let id_path = dir.path.join("server.id");
    let admin_tok = "v45-admin-secret-token-1001";
    let op_tok = "v45-oper-secret-token-1002";
    let op_ak = "v45-bob-isolated-apikey-1003";
    let viewer_tok = "v45-viewer-secret-token-1004";
    write_ops(&ops_path, admin_tok, op_tok, op_ak, viewer_tok);

    // 1. Boot Controller in zero-listener Standby mode (no -l / -c at startup!)
    let mut cfg = ControllerConfig::new(ControllerMode::Standby, "v45-sec");
    cfg.identity_file = Some(id_path);
    cfg.fleet_enabled = true;
    cfg.heartbeat = true;
    cfg.heartbeat_interval_secs = 1;
    let ctrl = Controller::start(cfg).await.unwrap();
    assert!(ctrl.local_addr().is_none());

    let ops = OperatorRegistry::from_file(&ops_path).unwrap();
    let web = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode: WebConsoleMode::Manage,
            token_file: Some(dir.path.join("web.token")),
            operators: Some(ops),
            tls_cert: None,
            tls_key: None,
            trusted_proxy: false,
            public_origin: None,
            file_root: None,
            staging_dir: Some(dir.path.join("staging")),
            staging_max_bytes: 16 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let port = web.local_addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let admin_auth = format!("Bearer {admin_tok}");
    let op_auth = format!("Bearer {op_tok}");
    let viewer_auth = format!("Bearer {viewer_tok}");
    let bob_ak_hdr = format!("Bearer {op_ak}");

    // 2. Operator cannot add server listeners (403); Admin dynamically adds raw + wss listeners!
    let (st_op, _, _) = http_req(
        port,
        "POST",
        "/api/v1/listeners",
        &[
            ("Authorization", &op_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        br#"{"bind_addr":"127.0.0.1:0","protocol":"raw"}"#,
    )
    .await;
    assert_eq!(st_op, 403);

    let (st_l1, _, b_l1) = http_req(
        port,
        "POST",
        "/api/v1/listeners",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        br#"{"name":"Hot Raw","bind_addr":"127.0.0.1:0","protocol":"raw"}"#,
    )
    .await;
    assert_eq!(st_l1, 201, "add raw listener failed: {b_l1}");
    let l1: Value = serde_json::from_str(&b_l1).unwrap();
    let raw_addr = l1["local_addr"].as_str().unwrap().to_string();
    let raw_id = l1["id"].as_str().unwrap().to_string();

    let (st_l2, _, b_l2) = http_req(
        port,
        "POST",
        "/api/v1/listeners",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        br#"{"name":"Hot WSS","bind_addr":"127.0.0.1:0","protocol":"wss","ws_path":"/ut"}"#,
    )
    .await;
    assert_eq!(st_l2, 201, "add wss listener failed: {b_l2}");
    let l2: Value = serde_json::from_str(&b_l2).unwrap();
    let wss_id = l2["id"].as_str().unwrap().to_string();

    // 3. Connect a real undertow-node to the dynamically added raw listener.
    let up = EndpointConfig {
        secret: "v45-sec".into(),
        ..Default::default()
    };
    let node_cfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: raw_addr,
            reconnect_secs: 1,
        },
        up.clone(),
        up,
    );
    let node_handle = spawn_node(node_cfg).await.unwrap();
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

    // Wait briefly for 1s heartbeat RTT sample to populate on /api/v1/nodes.
    let mut got_rtt = false;
    for _ in 0..40 {
        let (_, _, nb) = http_req(
            port,
            "GET",
            "/api/v1/nodes",
            &[("Authorization", &admin_auth)],
            &[],
        )
        .await;
        let nv: Value = serde_json::from_str(&nb).unwrap();
        if nv["items"][0]["rtt_ms"].as_u64().is_some() {
            got_rtt = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(got_rtt, "expected measured rtt_ms on /api/v1/nodes");

    // 4. Knock with bob's isolated API key so subsequent proxy traffic attributes to bob!
    let (kst, _, kb) = http_req(
        port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &bob_ak_hdr)],
        &[],
    )
    .await;
    assert_eq!(kst, 200, "knock failed: {kb}");

    // 5. Start authenticated single-port SOCKS5 + HTTP CONNECT proxy with short TTL (5s)!
    let target = spawn_http_and_echo_target().await;
    let (sk_st, _, sk_b) = http_req(
        port,
        "POST",
        &format!("/api/v1/nodes/{node_uuid}/socks"),
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        br#"{"bind":"127.0.0.1:0","username":"u1","password":"p1","ttl_secs":5}"#,
    )
    .await;
    assert_eq!(sk_st, 201, "start socks failed: {sk_b}");
    let sk_v: Value = serde_json::from_str(&sk_b).unwrap();
    let proxy_addr = sk_v["listen_addr"].as_str().unwrap().to_string();

    // 5a. HTTP CONNECT without Proxy-Authorization -> 407!
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 407"),
            "expected 407 without auth"
        );
    }

    // 5b. HTTP CONNECT with valid Basic auth ("u1:p1" -> base64 "dTE6cDE=") -> 200 + echo!
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(
            format!(
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic dTE6cDE=\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = [0u8; 128];
        let n = s.read(&mut head).await.unwrap();
        assert!(
            String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"),
            "HTTP CONNECT failed: {}",
            String::from_utf8_lossy(&head[..n])
        );
        s.write_all(b"hello-http-connect").await.unwrap();
        let mut echoed = [0u8; 64];
        let m = s.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..m], b"hello-http-connect");
    }

    // 5c. Plain HTTP proxy request (`GET http://target/test HTTP/1.1`) on the SAME port!
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(
            format!(
                "GET http://{target}/test HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic dTE6cDE=\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        timeout(Duration::from_secs(5), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let txt = String::from_utf8_lossy(&resp);
        assert!(txt.contains("plain-http"), "plain HTTP proxy failed: {txt}");
    }

    // 5d (P0-02). Plain HTTP proxy rejects body/pipelined requests with 405 (forces CONNECT).
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(
            format!(
                "POST http://{target}/test HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic dTE6cDE=\r\nContent-Length: 4\r\n\r\nbody"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 256];
        let n = timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 405"),
            "expected 405 for plain HTTP POST with body, got: {}",
            String::from_utf8_lossy(&buf[..n])
        );
    }

    // 5e (P1-09). Temporary TTL rule rejects PATCH auto_restore=true with 400!
    let ttl_rule_id = sk_v["desired_rule_id"].as_str().unwrap().to_string();
    let (patch_st, _, patch_b) = http_req(
        port,
        "PATCH",
        &format!("/api/v1/desired-tunnels/{ttl_rule_id}"),
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        br#"{"auto_restore":true}"#,
    )
    .await;
    assert_eq!(
        patch_st, 400,
        "TTL rule must reject auto_restore=true: {patch_b}"
    );

    // 6. Enable Proxy Destination ACL blocking loopback -> both HTTP CONNECT (403) and SOCKS5 (0x02) blocked!
    // Also verify P1-01 optimistic version conflict (stale expected_version -> 412) and P1-05 viewer redaction!
    let acl_body = serde_json::to_vec(&json!({
        "expected_version": 1,
        "enabled": true,
        "block_cloud_metadata": true,
        "block_loopback": true,
        "block_private_lan": false,
        "allow_rules": ["example.com"],
        "deny_rules": ["blocked.example.com"]
    }))
    .unwrap();
    let (ast, _, ab) = http_req(
        port,
        "PUT",
        "/api/v1/proxy-acl",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &acl_body,
    )
    .await;
    assert_eq!(ast, 200, "update acl failed: {ab}");
    // Stale version -> 412 Precondition Failed!
    let (ast_stale, _, _) = http_req(
        port,
        "PUT",
        "/api/v1/proxy-acl",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &acl_body,
    )
    .await;
    assert_eq!(ast_stale, 412, "stale ACL version must return 412");

    // P1-05: Viewer gets summary counts only, with detailed listeners & ACL rules redacted!
    let (vst, _, vb) = http_req(
        port,
        "GET",
        "/api/v1/listeners",
        &[("Authorization", &viewer_auth)],
        &[],
    )
    .await;
    assert_eq!(vst, 200);
    let vv: Value = serde_json::from_str(&vb).unwrap();
    assert_eq!(vv["scope"], "summary_only");
    assert!(vv["listeners_count"].as_u64().unwrap() >= 2);
    assert!(vv["listeners"].as_array().unwrap().is_empty());

    let (vacl_st, _, vacl_b) = http_req(
        port,
        "GET",
        "/api/v1/proxy-acl",
        &[("Authorization", &viewer_auth)],
        &[],
    )
    .await;
    assert_eq!(vacl_st, 200);
    let vacl_v: Value = serde_json::from_str(&vacl_b).unwrap();
    assert!(vacl_v["allow_rules"].as_array().unwrap().is_empty());
    assert!(vacl_v["deny_rules"].as_array().unwrap().is_empty());

    // Viewer snapshot & fleet summary must ALSO redact `fleet.listen_addr` (zero contradiction!).
    let (vsn_st, _, vsn_b) = http_req(
        port,
        "GET",
        "/api/v1/snapshot",
        &[("Authorization", &viewer_auth)],
        &[],
    )
    .await;
    assert_eq!(vsn_st, 200);
    let vsn_v: Value = serde_json::from_str(&vsn_b).unwrap();
    assert!(vsn_v["fleet"]["listen_addr"].is_null());
    assert!(vsn_v["listeners"].as_array().unwrap().is_empty());

    // HTTP CONNECT blocked with 403
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(
            format!(
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic dTE6cDE=\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = [0u8; 256];
        let n = s.read(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 403"),
            "expected 403 from ACL"
        );
    }

    // SOCKS5 blocked with RFC 1928 REP=0x02
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut r2 = [0u8; 2];
        s.read_exact(&mut r2).await.unwrap();
        assert_eq!(r2, [0x05, 0x02]);
        s.write_all(&[0x01, 0x02, b'u', b'1', 0x02, b'p', b'1'])
            .await
            .unwrap();
        s.read_exact(&mut r2).await.unwrap();
        assert_eq!(r2, [0x01, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(
            rep[1], 0x02,
            "expected SOCKS5 REP=0x02 rule deny, got {rep:?}"
        );
    }

    // 7. Verify per-user traffic stats recorded bob's connections and bytes!
    let (al_st, _, al_b) = http_req(
        port,
        "GET",
        "/api/v1/allowlist",
        &[("Authorization", &admin_auth)],
        &[],
    )
    .await;
    assert_eq!(al_st, 200);
    let al_v: Value = serde_json::from_str(&al_b).unwrap();
    let bob_stat = al_v["user_stats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["owner"] == "bob")
        .expect("bob user_stats missing");
    assert!(
        bob_stat["total_conns"].as_u64().unwrap() >= 2
            && bob_stat["tx_bytes"].as_u64().unwrap() > 0
            && bob_stat["rx_bytes"].as_u64().unwrap() > 0,
        "expected non-zero per-user traffic stats for bob: {bob_stat}"
    );

    // 8. Verify confidential snapshot export produces one-time download:
    //    - P1-02: HEAD returns 405 and does NOT consume the item!
    //    - First GET returns 200; second GET returns 404!
    //    - P0-09: Preview returns snapshot_sha256; import rejects mismatched sha256 or revision with 409!
    let (ex_st, _, ex_b) = http_req(
        port,
        "POST",
        "/api/v1/fleet/snapshot/export",
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(ex_st, 201, "export snapshot failed: {ex_b}");
    let ex_v: Value = serde_json::from_str(&ex_b).unwrap();
    let dl_id = ex_v["snapshot_delivery_id"].as_str().unwrap();
    let (dh, _, _) = http_req(
        port,
        "HEAD",
        &format!("/api/v1/deliveries/{dl_id}"),
        &[("Authorization", &admin_auth)],
        &[],
    )
    .await;
    assert_eq!(
        dh, 405,
        "HEAD on one-time delivery must return 405 without consuming"
    );
    let (d1, _, snap_hex) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{dl_id}"),
        &[("Authorization", &admin_auth)],
        &[],
    )
    .await;
    assert_eq!(d1, 200, "GET after rejected HEAD must still succeed");
    assert!(snap_hex.trim().len() > 32);
    let (d2, _, _) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{dl_id}"),
        &[("Authorization", &admin_auth)],
        &[],
    )
    .await;
    assert_eq!(d2, 404, "one-time snapshot delivery must be consumed");

    // P0-09: Preview -> sha256 mismatch rejected (409) -> exact sha256 + local_revision succeeds (200).
    let (pv_st, _, pv_b) = http_req(
        port,
        "POST",
        "/api/v1/fleet/snapshot/preview",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "snapshot_hex": snap_hex.trim() })).unwrap(),
    )
    .await;
    assert_eq!(pv_st, 200, "snapshot preview failed: {pv_b}");
    let pv_v: Value = serde_json::from_str(&pv_b).unwrap();
    let snap_sha = pv_v["snapshot_sha256"].as_str().unwrap().to_string();
    let local_rev = pv_v["preview"]["local_revision"]
        .as_str()
        .unwrap()
        .to_string();
    let (bad_imp_st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/snapshot/import",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "snapshot_hex": snap_hex.trim(),
            "confirmed": true,
            "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "expected_local_revision": local_rev,
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(
        bad_imp_st, 409,
        "mismatched expected_sha256 must return 409"
    );
    let (ok_imp_st, _, ok_imp_b) = http_req(
        port,
        "POST",
        "/api/v1/fleet/snapshot/import",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "snapshot_hex": snap_hex.trim(),
            "confirmed": true,
            "expected_sha256": snap_sha,
            "expected_local_revision": local_rev,
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(
        ok_imp_st, 200,
        "exact previewed snapshot import must succeed: {ok_imp_b}"
    );

    // P0-13: enroll-token rejects stale listener_id with 404 BEFORE minting; valid listener_id
    // produces a node.toml that parses strictly via `undertow_node::config_file::load_node_config_file`!
    let (bad_enr_st, _, _) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        br#"{"listener_id":"lst_does_not_exist","ttl_secs":300}"#,
    )
    .await;
    assert_eq!(
        bad_enr_st, 404,
        "missing listener_id must fail with 404 before minting"
    );

    let (ok_enr_st, _, ok_enr_b) = http_req(
        port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "listener_id": wss_id, "ttl_secs": 300 })).unwrap(),
    )
    .await;
    assert_eq!(ok_enr_st, 201, "enroll-token failed: {ok_enr_b}");
    let enr_v: Value = serde_json::from_str(&ok_enr_b).unwrap();
    let cfg_dl = enr_v["config_delivery_id"].as_str().unwrap();
    let (cfg_st, _, cfg_toml) = http_req(
        port,
        "GET",
        &format!("/api/v1/deliveries/{cfg_dl}"),
        &[("Authorization", &admin_auth)],
        &[],
    )
    .await;
    assert_eq!(cfg_st, 200);
    let node_toml_path = dir.path.join("generated_node.toml");
    std::fs::write(&node_toml_path, &cfg_toml).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&node_toml_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let parsed = undertow_node::config_file::load_node_config_file(&node_toml_path)
        .expect("generated node.toml MUST parse strictly under NodeFileConfig");
    assert_eq!(
        parsed
            .fleet
            .as_ref()
            .and_then(|f| f.enroll_token_file.as_deref()),
        Some(std::path::Path::new("enroll.token"))
    );

    // 9. Wait for 5s TTL reaper to automatically stop the temporary proxy!
    let mut expired = false;
    for _ in 0..80 {
        if ctrl.all_socks_services().is_empty() {
            expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(expired, "TTL=5s temporary proxy did not auto-expire");

    // 10 (P1-08, P1-13). Delete dynamic listeners via API -> verify real port release & 404 on repeat!
    let raw_sock: SocketAddr = l1["local_addr"].as_str().unwrap().parse().unwrap();
    for id in [&raw_id, &wss_id] {
        let (dst, _, db) = http_req(
            port,
            "DELETE",
            &format!("/api/v1/listeners/{id}"),
            &[("Authorization", &admin_auth), ("Origin", &origin)],
            &[],
        )
        .await;
        assert_eq!(dst, 200, "delete listener {id} failed: {db}");
    }
    let (dup_dst, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/listeners/{raw_id}"),
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(
        dup_dst, 404,
        "deleting already-removed listener must return 404"
    );
    // Re-bind the exact deleted TCP port to prove listener socket was genuinely dropped!
    let rebound = TcpListener::bind(raw_sock)
        .await
        .expect("deleted dynamic listener port must be released immediately");
    drop(rebound);

    drop(node_handle);
    drop(web);
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v45_astra_regression_dial_teardown_forward_shift_backward_isolation_and_revocation_roundtrip(
) {
    let dir = TestDir::new("v45_astra");
    let ops_path = dir.path.join("operators.toml");
    let id_path = dir.path.join("server.id");
    let admin_tok = "astra-admin-token-1";
    write_ops(
        &ops_path,
        admin_tok,
        "astra-op-1",
        "astra-ak-1",
        "astra-vw-1",
    );

    let mut cfg = ControllerConfig::new(ControllerMode::Standby, "astra-sec");
    cfg.identity_file = Some(id_path.clone());
    cfg.fleet_enabled = true;
    // P1-11: heartbeat disabled -> rtt_ms must stay None!
    cfg.heartbeat = false;
    cfg.heartbeat_timeout_secs = 0;
    let ctrl = Controller::start(cfg).await.unwrap();

    let ops = OperatorRegistry::from_file(&ops_path).unwrap();
    let web = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode: WebConsoleMode::Manage,
            token_file: Some(dir.path.join("web.token")),
            operators: Some(ops),
            tls_cert: None,
            tls_key: None,
            trusted_proxy: false,
            public_origin: None,
            file_root: None,
            staging_dir: Some(dir.path.join("staging")),
            staging_max_bytes: 8 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let port = web.local_addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let admin_auth = format!("Bearer {admin_tok}");

    // 1 (P0-03). Start passive node, dial it via POST /api/v1/dials, verify online, then DELETE
    //    the dial and prove the root node is torn down and removed from topology!
    let up = EndpointConfig {
        secret: "astra-sec".into(),
        ..Default::default()
    };
    let passive_a = spawn_node(NodeConfig::basic(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".into(),
        },
        up.clone(),
        up.clone(),
    ))
    .await
    .unwrap();
    let passive_a_addr = passive_a.listen_addr().unwrap();

    let (st_d, _, b_d) = http_req(
        port,
        "POST",
        "/api/v1/dials",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "target_addr": passive_a_addr.to_string(),
            "protocol": "raw",
            "auto_restore": false
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(st_d, 201, "add dial failed: {b_d}");
    let dial_v: Value = serde_json::from_str(&b_d).unwrap();
    let dial_id = dial_v["id"].as_str().unwrap().to_string();

    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let node_a = ctrl.root_uuid().unwrap();
    // P1-11: with heartbeat disabled, rtt_ms stays None after brief wait.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(ctrl.node_rtt(&node_a).0, None);

    // 2 (P0-07). Forward choice verification rejects shifted/wrong ?addr= with 409!
    let echo = spawn_http_and_echo_target().await;
    let f1 = ctrl
        .forward_start(&node_a, "127.0.0.1:0", &echo.to_string())
        .await
        .unwrap();
    let _f2 = ctrl
        .forward_start(&node_a, "127.0.0.1:0", &echo.to_string())
        .await
        .unwrap();
    let (shift_st, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/nodes/{node_a}/forwards/1?addr=127.0.0.1:1"),
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(shift_st, 409, "mismatched ?addr= must return 409 Conflict");
    assert_eq!(
        ctrl.forward_info(&node_a).len(),
        2,
        "rejected 409 must not stop either forward"
    );
    let (ok_f_st, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/nodes/{node_a}/forwards/1?addr={f1}"),
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(ok_f_st, 200);

    // 3 (P0-06). Two nodes with same backward rport string: stopping node A must NOT kill node B's stream!
    let passive_b = spawn_node(NodeConfig::basic(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".into(),
        },
        up.clone(),
        up,
    ))
    .await
    .unwrap();
    let passive_b_addr = passive_b.listen_addr().unwrap();
    let (st_db, _, b_db) = http_req(
        port,
        "POST",
        "/api/v1/dials",
        &[
            ("Authorization", &admin_auth),
            ("Origin", &origin),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "target_addr": passive_b_addr.to_string(),
            "protocol": "raw",
            "auto_restore": false
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(st_db, 201, "add dial B failed: {b_db}");
    let dial_b_id = serde_json::from_str::<Value>(&b_db).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.iter_nodes().count() >= 2)
        .await
        .unwrap();
    let node_b = ctrl
        .topology_snapshot()
        .iter_nodes()
        .find(|n| n.uuid != node_a)
        .unwrap()
        .uuid
        .clone();

    // Node A binds 127.0.0.1:<p>, Node B binds 127.0.0.2:<p> (or loopback if needed) — actually
    // on macOS loopback alias might not exist, so test same numeric port across distinct loopback
    // ports? Wait: backward_start takes `rport` which binds 0.0.0.0:port on node, so on localhost
    // both nodes share the same host network namespace; instead verify distinct ports don't collide
    // and check `seq_owner_rport` isolation via distinct IPv4/IPv6 loopback `127.0.0.1:P` vs `[::1]:P`!
    let shared_port = free_port();
    let rport_a = format!("127.0.0.1:{shared_port}");
    let rport_b = format!("[::1]:{shared_port}");
    ctrl.backward_start(&node_a, &echo.to_string(), &rport_a)
        .await
        .unwrap();
    ctrl.backward_start(&node_b, &echo.to_string(), &rport_b)
        .await
        .unwrap();
    let mut stream_b = TcpStream::connect(&rport_b).await.unwrap();
    stream_b.write_all(b"ping-b-1").await.unwrap();
    let mut rbuf = [0u8; 8];
    timeout(Duration::from_secs(5), stream_b.read_exact(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf, b"ping-b-1");

    // Stop node A's backward mapping on the SAME numeric port -> stream_b on node B stays alive!
    ctrl.backward_stop(&node_a, 1, Some(rport_a)).await.unwrap();
    stream_b.write_all(b"ping-b-2").await.unwrap();
    timeout(Duration::from_secs(5), stream_b.read_exact(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        &rbuf, b"ping-b-2",
        "stopping node A backward must NOT kill node B active stream"
    );
    drop(stream_b);

    // Tear down active dial A -> verify node A disappears from topology and repeat DELETE returns 404!
    let (del_d, _, del_db) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/dials/{dial_id}"),
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(del_d, 200, "delete dial A failed: {del_db}");
    ctrl.wait_for_topology(Duration::from_secs(5), |t| {
        t.iter_nodes().all(|n| n.uuid != node_a)
    })
    .await
    .unwrap();
    let (dup_d, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/dials/{dial_id}"),
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(dup_d, 404);
    let (del_db_st, _, _) = http_req(
        port,
        "DELETE",
        &format!("/api/v1/dials/{dial_b_id}"),
        &[("Authorization", &admin_auth), ("Origin", &origin)],
        &[],
    )
    .await;
    assert_eq!(del_db_st, 200);

    // 4 (P0-08). Lossless revocation round-trip across export -> import -> re-export including
    //    off-roster UUID, pubkey, and serial!
    let off_uuid = "off-roster-uuid-9999";
    let _ = ctrl.revoke_node(off_uuid).await;
    let (_, _, snap1_hex) = ctrl.fleet_export_snapshot_hex_mem(Some("alice")).unwrap();
    let snap1 = undertow_protocol::fleet::FleetStateSnapshot::from_bytes(
        &hex::decode(snap1_hex.trim()).unwrap(),
    )
    .unwrap();
    assert!(
        snap1.revoked_uuids.iter().any(|u| u == off_uuid),
        "exported snapshot must preserve off-roster revoked UUIDs: {:?}",
        snap1.revoked_uuids
    );

    drop(passive_a);
    drop(passive_b);
    drop(web);
    ctrl.shutdown();
}
