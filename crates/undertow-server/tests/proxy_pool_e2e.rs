mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::config::{ControllerConfig, ControllerMode};
use undertow_server::operators::{OperatorRegistry, OperatorRole};
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::{
    Controller, PoolStrategy, ProxyAclPolicy, ProxyPoolSpec, RouteAction, RoutingRuleSpec,
};
use undertow_transport::endpoint::WireMode;

async fn spawn_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn socks5_connect_and_echo(
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
    payload: &[u8],
) -> Result<Vec<u8>, u8> {
    let mut s = TcpStream::connect(proxy_addr).await.map_err(|_| 0xFEu8)?;
    let _ = s.set_nodelay(true);
    if let Some((u, p)) = auth {
        s.write_all(&[0x05, 0x01, 0x02]).await.map_err(|_| 0xFEu8)?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.map_err(|_| 0xFEu8)?;
        assert_eq!(r, [0x05, 0x02]);
        let mut a = vec![0x01, u.len() as u8];
        a.extend_from_slice(u.as_bytes());
        a.push(p.len() as u8);
        a.extend_from_slice(p.as_bytes());
        s.write_all(&a).await.map_err(|_| 0xFEu8)?;
        let mut ar = [0u8; 2];
        s.read_exact(&mut ar).await.map_err(|_| 0xFEu8)?;
        if ar != [0x01, 0x00] {
            return Err(0xFD);
        }
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await.map_err(|_| 0xFEu8)?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.map_err(|_| 0xFEu8)?;
        assert_eq!(r, [0x05, 0x00]);
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(0x03);
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.map_err(|_| 0xFEu8)?;

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.map_err(|_| 0xFEu8)?;
    if rep[1] != 0x00 {
        return Err(rep[1]);
    }
    s.write_all(payload).await.map_err(|_| 0xFEu8)?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).await.map_err(|_| 0xFEu8)?;
    Ok(out)
}

async fn http_connect_echo(
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
    basic_b64: Option<&str>,
    payload: &[u8],
) -> Result<Vec<u8>, u16> {
    let mut s = TcpStream::connect(proxy_addr).await.map_err(|_| 0u16)?;
    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    );
    if let Some(b64) = basic_b64 {
        req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.map_err(|_| 0u16)?;
    let mut head = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = s.read(&mut tmp).await.map_err(|_| 0u16)?;
        if n == 0 {
            return Err(0);
        }
        head.extend_from_slice(&tmp[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let status_line = String::from_utf8_lossy(&head[..pos]);
            let code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            if code != 200 {
                return Err(code);
            }
            break;
        }
    }
    s.write_all(payload).await.map_err(|_| 0u16)?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).await.map_err(|_| 0u16)?;
    Ok(out)
}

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
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
        .await
        .expect("http timeout")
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_pool_failover_round_robin_routing_limits_persistence_and_rbac() {
    init_test_tracing();
    let dir = TestDir::new("proxy_pool_e2e");
    let id_file = dir.join("server.id");
    let (echo_addr, _echo_task) = spawn_tcp_echo().await;

    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "pool-secret",
    );
    cfg.identity_file = Some(id_file.clone());
    cfg.auto_restore_tunnels = true;
    let ctrl = Controller::start(cfg.clone()).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap();

    // Spawn 3 independent root nodes connected to controller.
    let spawn_root = || {
        let ncfg = NodeConfig::basic(
            NodeMode::Active {
                connect_addr: srv_addr.to_string(),
                reconnect_secs: 0,
            },
            make_endpoint(WireMode::Raw, false, "pool-secret"),
            make_endpoint(WireMode::Raw, false, "pool-secret"),
        );
        spawn_node(ncfg)
    };
    let node_a = spawn_root().await.unwrap();
    let node_b = spawn_root().await.unwrap();
    let node_c = spawn_root().await.unwrap();
    let uuid_a = wait_assigned_uuid(&node_a).await;
    let uuid_b = wait_assigned_uuid(&node_b).await;
    let uuid_c = wait_assigned_uuid(&node_c).await;
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.iter_nodes().count() == 3)
        .await
        .unwrap();

    // 1. Failover pool with auth (HTTP CONNECT + SOCKS5), verifying primary -> backup failover on kill!
    let failover_pool = ctrl
        .create_proxy_pool(ProxyPoolSpec {
            name: "ha-failover".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![uuid_a.clone(), uuid_b.clone()],
            strategy: PoolStrategy::Failover,
            rules: vec![RoutingRuleSpec {
                matcher: "*.blocked.local".into(),
                action: RouteAction::Reject,
            }],
            username: "alice".into(),
            password: "super-secret-pool-pw".into(),
            max_conns: 16,
            bandwidth_limit_bps: 0,
            auto_restore: true,
        })
        .await
        .unwrap();
    let pool_addr: SocketAddr = failover_pool.listen_addr.parse().unwrap();
    assert_eq!(failover_pool.online_members.len(), 2);

    // Wrong password rejected; right password works via both SOCKS5 and HTTP CONNECT -> hits node_a.
    assert_eq!(
        socks5_connect_and_echo(
            pool_addr,
            "127.0.0.1",
            echo_addr.port(),
            Some(("alice", "wrong")),
            b"x"
        )
        .await,
        Err(0xFD)
    );
    let out1 = socks5_connect_and_echo(
        pool_addr,
        "127.0.0.1",
        echo_addr.port(),
        Some(("alice", "super-secret-pool-pw")),
        b"via-primary-socks5",
    )
    .await
    .unwrap();
    assert_eq!(out1, b"via-primary-socks5");

    // HTTP CONNECT Basic ("alice:super-secret-pool-pw" base64 = YWxpY2U6c3VwZXItc2VjcmV0LXBvb2wtcHc=)
    let out2 = http_connect_echo(
        pool_addr,
        "127.0.0.1",
        echo_addr.port(),
        Some("YWxpY2U6c3VwZXItc2VjcmV0LXBvb2wtcHc="),
        b"via-primary-http",
    )
    .await
    .unwrap();
    assert_eq!(out2, b"via-primary-http");

    // Reject rule blocks `api.blocked.local` with SOCKS5 0x02 / HTTP 403.
    assert_eq!(
        socks5_connect_and_echo(
            pool_addr,
            "api.blocked.local",
            443,
            Some(("alice", "super-secret-pool-pw")),
            b"no",
        )
        .await,
        Err(0x02)
    );
    assert_eq!(
        http_connect_echo(
            pool_addr,
            "api.blocked.local",
            443,
            Some("YWxpY2U6c3VwZXItc2VjcmV0LXBvb2wtcHc="),
            b"no",
        )
        .await,
        Err(403)
    );

    let snap_before = ctrl
        .list_proxy_pools()
        .into_iter()
        .find(|p| p.id == failover_pool.id)
        .unwrap();
    assert_eq!(snap_before.per_member_hits.get(&uuid_a).copied(), Some(2));
    assert_eq!(snap_before.per_member_hits.get(&uuid_b).copied(), None);

    // Kill primary node_a -> seamless failover to node_b on the exact same pool port!
    node_a.shutdown();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.iter_nodes().count() == 2)
        .await
        .unwrap();
    let out3 = socks5_connect_and_echo(
        pool_addr,
        "127.0.0.1",
        echo_addr.port(),
        Some(("alice", "super-secret-pool-pw")),
        b"failover-to-node-b",
    )
    .await
    .unwrap();
    assert_eq!(out3, b"failover-to-node-b");
    let snap_after = ctrl
        .list_proxy_pools()
        .into_iter()
        .find(|p| p.id == failover_pool.id)
        .unwrap();
    assert_eq!(snap_after.per_member_hits.get(&uuid_b).copied(), Some(1));

    // 2. RoundRobin pool across [node_b, node_c] + pinned CIDR override + max_conns=1 + bandwidth limit!
    let rr_pool = ctrl
        .create_proxy_pool(ProxyPoolSpec {
            name: "rr-pool".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![uuid_b.clone(), uuid_c.clone()],
            strategy: PoolStrategy::RoundRobin,
            rules: vec![],
            username: String::new(),
            password: String::new(),
            max_conns: 1,
            bandwidth_limit_bps: 64 * 1024, // 64 KiB/s
            auto_restore: false,
        })
        .await
        .unwrap();
    let rr_addr: SocketAddr = rr_pool.listen_addr.parse().unwrap();

    for i in 0..4u8 {
        let msg = [b'A' + i; 32];
        let got = socks5_connect_and_echo(rr_addr, "127.0.0.1", echo_addr.port(), None, &msg)
            .await
            .unwrap();
        assert_eq!(got, msg);
    }
    let rr_snap = ctrl
        .list_proxy_pools()
        .into_iter()
        .find(|p| p.id == rr_pool.id)
        .unwrap();
    assert_eq!(rr_snap.per_member_hits.get(&uuid_b).copied(), Some(2));
    assert_eq!(rr_snap.per_member_hits.get(&uuid_c).copied(), Some(2));

    // Verify max_conns=1 rejects concurrent 2nd connection cleanly.
    let mut held = TcpStream::connect(rr_addr).await.unwrap();
    held.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    held.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [0x05, 0x00]);
    // 2nd connection gets closed immediately when semaphore is full.
    if let Ok(mut extra) = TcpStream::connect(rr_addr).await {
        let _ = extra.write_all(&[0x05, 0x01, 0x00]).await;
        let mut r2 = [0u8; 2];
        assert!(extra.read_exact(&mut r2).await.is_err());
    }
    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let rr_snap2 = ctrl
        .list_proxy_pools()
        .into_iter()
        .find(|p| p.id == rr_pool.id)
        .unwrap();
    assert!(rr_snap2.rejected_conns >= 1, "expected rejected_conns >= 1");

    // Verify bandwidth throttle (64 KiB/s): 96 KiB round-trip (192 KiB total tx+rx) takes > 500ms!
    let big = vec![0x5Au8; 48 * 1024];
    let t0 = Instant::now();
    let echoed = socks5_connect_and_echo(rr_addr, "127.0.0.1", echo_addr.port(), None, &big)
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(echoed, big);
    assert!(
        elapsed >= Duration::from_millis(500),
        "expected bandwidth throttling >= 500ms, got {elapsed:?}"
    );
    assert!(ctrl.stop_proxy_pool(&rr_pool.id).await.unwrap());

    // 3. Direct routing rule + SSRF ACL enforcement on Direct egress!
    let direct_pool = ctrl
        .create_proxy_pool(ProxyPoolSpec {
            name: "direct-check".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![uuid_b.clone()],
            strategy: PoolStrategy::LowestRtt,
            rules: vec![RoutingRuleSpec {
                matcher: "127.0.0.0/8".into(),
                action: RouteAction::Direct,
            }],
            username: String::new(),
            password: String::new(),
            max_conns: 8,
            bandwidth_limit_bps: 0,
            auto_restore: false,
        })
        .await
        .unwrap();
    let direct_addr: SocketAddr = direct_pool.listen_addr.parse().unwrap();
    let d_out = socks5_connect_and_echo(
        direct_addr,
        "127.0.0.1",
        echo_addr.port(),
        None,
        b"direct-ok",
    )
    .await
    .unwrap();
    assert_eq!(d_out, b"direct-ok");
    // Enable proxy_acl block_loopback -> Direct route to 127.0.0.1 is now blocked with 0x02!
    ctrl.update_proxy_acl(
        ProxyAclPolicy {
            enabled: true,
            block_cloud_metadata: true,
            block_loopback: true,
            block_private_lan: false,
            allow_rules: vec![],
            deny_rules: vec![],
        },
        None,
    )
    .unwrap();
    assert_eq!(
        socks5_connect_and_echo(direct_addr, "127.0.0.1", echo_addr.port(), None, b"no").await,
        Err(0x02)
    );
    ctrl.update_proxy_acl(ProxyAclPolicy::default(), None)
        .unwrap();
    assert!(ctrl.stop_proxy_pool(&direct_pool.id).await.unwrap());

    // 4. Web V4 REST API RBAC check (Operator can create normal pool, NOT Direct; Viewer gets 403 + redacted rules).
    let op_tok = "op_token_secret_value_1234567890";
    let adm_tok = "adm_token_secret_value_1234567890";
    let vw_tok = "vw_token_secret_value_1234567890";
    let operators = OperatorRegistry::from_entries(&[
        (
            "op1".to_string(),
            OperatorRole::Operator,
            op_tok.to_string(),
        ),
        ("adm1".to_string(), OperatorRole::Admin, adm_tok.to_string()),
        ("vw1".to_string(), OperatorRole::Viewer, vw_tok.to_string()),
    ])
    .unwrap();
    let web = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions {
            bind: "127.0.0.1:0".parse().unwrap(),
            mode: WebConsoleMode::Manage,
            token_file: None,
            operators: Some(operators),
            tls_cert: None,
            tls_key: None,
            trusted_proxy: false,
            public_origin: None,
            file_root: None,
            staging_dir: None,
            staging_max_bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let wport = web.local_addr.port();

    // Viewer gets redacted rules and 403 on POST.
    let (st_vget, _, b_vget) = http_req(
        wport,
        "GET",
        "/api/v1/proxy-pools",
        &[("Authorization", &format!("Bearer {vw_tok}"))],
        &[],
    )
    .await;
    assert_eq!(st_vget, 200);
    let vj: Value = serde_json::from_str(&b_vget).unwrap();
    assert_eq!(vj["scope"], "summary_only");
    assert_eq!(vj["items"][0]["rules"].as_array().unwrap().len(), 0);

    // Operator cannot create a pool with a `direct` rule (403 Admin required).
    let direct_body = serde_json::json!({
        "name": "op-direct",
        "members": [uuid_b],
        "rules": [{"matcher": "10.0.0.0/8", "action": "direct"}]
    })
    .to_string();
    let (st_od, _, _) = http_req(
        wport,
        "POST",
        "/api/v1/proxy-pools",
        &[
            ("Authorization", &format!("Bearer {op_tok}")),
            ("Content-Type", "application/json"),
        ],
        direct_body.as_bytes(),
    )
    .await;
    assert_eq!(
        st_od, 403,
        "operator must not be allowed to create direct egress rule"
    );

    // Operator CAN create a normal node pool with generated password, then delete it.
    let norm_body = serde_json::json!({
        "name": "op-pool",
        "members": [uuid_b, uuid_c],
        "strategy": "lowest_rtt",
        "generate_password": true,
        "auto_restore": false
    })
    .to_string();
    let (st_ok, _, b_ok) = http_req(
        wport,
        "POST",
        "/api/v1/proxy-pools",
        &[
            ("Authorization", &format!("Bearer {op_tok}")),
            ("Content-Type", "application/json"),
        ],
        norm_body.as_bytes(),
    )
    .await;
    assert_eq!(st_ok, 201, "create pool failed: {b_ok}");
    let created: Value = serde_json::from_str(&b_ok).unwrap();
    assert!(created["generated_password_once"].as_str().unwrap().len() >= 16);
    let created_id = created["pool"]["id"].as_str().unwrap().to_string();
    let (st_del, _, _) = http_req(
        wport,
        "DELETE",
        &format!("/api/v1/proxy-pools/{created_id}"),
        &[("Authorization", &format!("Bearer {op_tok}"))],
        &[],
    )
    .await;
    assert_eq!(st_del, 200);
    drop(web);

    // 5. Persistence & AEAD password encryption across controller restart!
    let pools_file = dir.join("server.pools_state.json");
    let raw_disk = std::fs::read_to_string(&pools_file).expect("pools_state.json should exist");
    assert!(
        !raw_disk.contains("super-secret-pool-pw"),
        "plaintext pool password must NEVER be persisted on disk!"
    );

    // Shut down controller 1 cleanly -> port is released, persisted file remains intact.
    ctrl.shutdown();
    assert!(ctrl.wait_stopped(Duration::from_secs(5)).await);
    node_b.shutdown();
    node_c.shutdown();

    // Start controller 2 with same identity_file -> persisted `ha-failover` pool auto-restores on exact port!
    let ctrl2 = Controller::start(cfg).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if ctrl2
            .list_proxy_pools()
            .iter()
            .any(|p| p.id == failover_pool.id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "persisted pool did not auto-restore"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let srv2_addr = ctrl2.local_addr().unwrap();
    let n2cfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: srv2_addr.to_string(),
            reconnect_secs: 0,
        },
        make_endpoint(WireMode::Raw, false, "pool-secret"),
        make_endpoint(WireMode::Raw, false, "pool-secret"),
    );
    // Verify password decryption via auth check on restored pool (wrong password -> 0xFD, right password -> 0x04 host unreachable since old members offline)!
    let _n_fresh = spawn_node(n2cfg).await.unwrap();
    assert_eq!(
        socks5_connect_and_echo(
            pool_addr,
            "127.0.0.1",
            echo_addr.port(),
            Some(("alice", "wrong")),
            b"x"
        )
        .await,
        Err(0xFD)
    );
    assert_eq!(
        socks5_connect_and_echo(
            pool_addr,
            "127.0.0.1",
            echo_addr.port(),
            Some(("alice", "super-secret-pool-pw")),
            b"x",
        )
        .await,
        Err(0x04),
        "restored pool must decrypt saved password and reach member lookup"
    );

    ctrl2.shutdown();
    assert!(ctrl2.wait_stopped(Duration::from_secs(5)).await);
}
