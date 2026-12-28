mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::operators::{OperatorRegistry, OperatorRole};
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::{
    Controller, ControllerConfig, ControllerMode, PoolStrategy, ProxyPoolSpec, RouteAction,
    RoutingRuleSpec,
};
use undertow_transport::endpoint::WireMode;
use undertow_transport::IdentityKeyPair;

async fn spawn_echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn api_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n",
        addr.port()
    );
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("\r\n");
    }
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let txt = String::from_utf8_lossy(&raw).to_string();
    let (head, resp_body) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, resp_body.to_string())
}

async fn http_connect_echo(
    proxy: SocketAddr,
    target: SocketAddr,
    creds: Option<(&str, &str)>,
    payload: &[u8],
) -> Result<Vec<u8>, u16> {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((u, p)) = creds {
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = s.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return Err(0);
        }
        head.extend_from_slice(&tmp[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    let code = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if code != 200 {
        return Err(code);
    }
    s.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    if s.read_exact(&mut got).await.is_err() {
        return Err(599);
    }
    Ok(got)
}

async fn socks5_auth_echo(
    proxy: SocketAddr,
    target: SocketAddr,
    creds: (&str, &str),
    payload: &[u8],
) -> Result<Vec<u8>, u8> {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.map_err(|_| 0xFFu8)?;
    if m != [0x05, 0x02] {
        return Err(m[1]);
    }
    let mut auth = vec![0x01, creds.0.len() as u8];
    auth.extend_from_slice(creds.0.as_bytes());
    auth.push(creds.1.len() as u8);
    auth.extend_from_slice(creds.1.as_bytes());
    s.write_all(&auth).await.unwrap();
    let mut ar = [0u8; 2];
    s.read_exact(&mut ar).await.map_err(|_| 0xFFu8)?;
    if ar != [0x01, 0x00] {
        return Err(0xFE);
    }
    let IpAddr::V4(v4) = target.ip() else {
        panic!("ipv4 only");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.map_err(|_| 0xFFu8)?;
    if rep[1] != 0x00 {
        return Err(rep[1]);
    }
    s.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got).await.map_err(|_| 0xFDu8)?;
    Ok(got)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_proxy_accounts_quota_expiry_scope_conns_persistence_and_rbac_e2e() {
    let dir = TestDir::new("p2_accts");
    let id_path = dir.path.join("server.id");
    let _ = IdentityKeyPair::load_or_generate_file(&id_path).unwrap();
    let echo_addr = spawn_echo_server().await;

    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "acct-sec",
    );
    cfg.identity_file = Some(id_path.clone());
    let ctrl = Controller::start(cfg).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap();

    let n1 = spawn_node(NodeConfig::basic(
        NodeMode::Active {
            connect_addr: srv_addr.to_string(),
            reconnect_secs: 0,
        },
        make_endpoint(WireMode::Raw, false, "acct-sec"),
        make_endpoint(WireMode::Raw, false, "acct-sec"),
    ))
    .await
    .unwrap();
    let n1_uuid = wait_assigned_uuid(&n1).await;
    ctrl.wait_for_topology(Duration::from_secs(5), |t| t.iter_nodes().count() == 1)
        .await
        .unwrap();

    let socks_addr = ctrl
        .socks_start(&n1_uuid, "127.0.0.1:0", "", "")
        .await
        .unwrap();
    let pool = ctrl
        .create_proxy_pool(ProxyPoolSpec {
            name: "acct-pool".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![n1_uuid.clone()],
            strategy: PoolStrategy::LowestRtt,
            rules: vec![],
            username: String::new(),
            password: String::new(),
            max_conns: 32,
            bandwidth_limit_bps: 0,
            auto_restore: false,
        })
        .await
        .unwrap();
    let pool_addr: SocketAddr = pool.listen_addr.parse().unwrap();

    let adm_tok = "adm_acct_tok_11111111111111111111";
    let op_tok = "op_acct_tok_22222222222222222222";
    let ops = OperatorRegistry::from_entries(&[
        ("adm1".into(), OperatorRole::Admin, adm_tok.into()),
        ("op1".into(), OperatorRole::Operator, op_tok.into()),
    ])
    .unwrap();
    let web = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode: WebConsoleMode::Manage,
            operators: Some(ops),
            ..WebConsoleOptions::monitor(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
        },
    )
    .await
    .unwrap();

    // 1. RBAC: Operator cannot create accounts (403)
    let create_alice = serde_json::json!({
        "username": "alice",
        "generate_password": true,
        "max_conns": 1,
        "quota_bytes": 1024,
        "allowed_nodes": [n1_uuid, pool.id],
        "allowed_cidrs": ["127.0.0.0/8"],
        "note": "CI tenant"
    })
    .to_string();
    let (c_op, _) = api_req(
        web.local_addr,
        "POST",
        "/api/v1/proxy-accounts",
        op_tok,
        Some(&create_alice),
    )
    .await;
    assert_eq!(c_op, 403);

    // 2. Admin creates alice (one-time password) and enforces require_auth
    let (c_a, b_a) = api_req(
        web.local_addr,
        "POST",
        "/api/v1/proxy-accounts",
        adm_tok,
        Some(&create_alice),
    )
    .await;
    assert_eq!(c_a, 201, "create alice failed: {b_a}");
    let ja: serde_json::Value = serde_json::from_str(&b_a).unwrap();
    let alice_id = ja["account"]["id"].as_str().unwrap().to_string();
    let alice_pw = ja["generated_password_once"].as_str().unwrap().to_string();
    assert!(!alice_pw.is_empty());

    let (c_pol, _) = api_req(
        web.local_addr,
        "PUT",
        "/api/v1/proxy-accounts/policy",
        adm_tok,
        Some(r#"{"require_auth":true}"#),
    )
    .await;
    assert_eq!(c_pol, 200);

    // Anonymous rejected with 407 on BOTH single-node HTTP proxy and multi-node Proxy Pool!
    assert_eq!(
        http_connect_echo(socks_addr, echo_addr, None, b"hi").await,
        Err(407)
    );
    assert_eq!(
        http_connect_echo(pool_addr, echo_addr, None, b"hi").await,
        Err(407)
    );
    // Wrong password -> 407
    assert_eq!(
        http_connect_echo(pool_addr, echo_addr, Some(("alice", "wrongpw")), b"hi").await,
        Err(407)
    );

    // 3. Valid tenant auth works on BOTH SOCKS5 (single-node) and HTTP CONNECT (pool)
    let got_s5 = socks5_auth_echo(
        socks_addr,
        echo_addr,
        ("alice", &alice_pw),
        b"hello-socks5-tenant",
    )
    .await
    .unwrap();
    assert_eq!(got_s5, b"hello-socks5-tenant");
    let got_pool = http_connect_echo(
        pool_addr,
        echo_addr,
        Some(("alice", &alice_pw)),
        b"hello-pool-tenant",
    )
    .await
    .unwrap();
    assert_eq!(got_pool, b"hello-pool-tenant");

    // 4. Exhaust alice's 1024-byte quota mid-stream / across requests -> next connection gets 403!
    let chunk600 = vec![b'X'; 600];
    let _ = http_connect_echo(pool_addr, echo_addr, Some(("alice", &alice_pw)), &chunk600).await;
    let denied_quota = http_connect_echo(
        pool_addr,
        echo_addr,
        Some(("alice", &alice_pw)),
        b"after-quota",
    )
    .await;
    assert_eq!(
        denied_quota,
        Err(403),
        "expected 403 after quota exhaustion"
    );

    // Reset usage restores access immediately!
    let (c_rst, _) = api_req(
        web.local_addr,
        "POST",
        &format!("/api/v1/proxy-accounts/{alice_id}/reset-usage"),
        adm_tok,
        None,
    )
    .await;
    assert_eq!(c_rst, 200);
    let after_rst = http_connect_echo(
        pool_addr,
        echo_addr,
        Some(("alice", &alice_pw)),
        b"restored",
    )
    .await
    .unwrap();
    assert_eq!(after_rst, b"restored");

    // 5. Expired account & out-of-scope CIDR account blocked (403)
    let past_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        - 60_000;
    let create_bob = serde_json::json!({
        "username": "bob_expired",
        "password": "bobpassword123",
        "expires_at_ms": past_ms,
    })
    .to_string();
    let (c_b, _) = api_req(
        web.local_addr,
        "POST",
        "/api/v1/proxy-accounts",
        adm_tok,
        Some(&create_bob),
    )
    .await;
    assert_eq!(c_b, 201);
    assert_eq!(
        http_connect_echo(
            pool_addr,
            echo_addr,
            Some(("bob_expired", "bobpassword123")),
            b"hi"
        )
        .await,
        Err(403)
    );

    let create_cidr = serde_json::json!({
        "username": "cidr_only",
        "password": "cidrpassword123",
        "allowed_cidrs": ["10.99.0.0/16"],
    })
    .to_string();
    let (c_c, _) = api_req(
        web.local_addr,
        "POST",
        "/api/v1/proxy-accounts",
        adm_tok,
        Some(&create_cidr),
    )
    .await;
    assert_eq!(c_c, 201);
    assert_eq!(
        http_connect_echo(
            pool_addr,
            echo_addr,
            Some(("cidr_only", "cidrpassword123")),
            b"hi"
        )
        .await,
        Err(403)
    );
    assert_eq!(
        socks5_auth_echo(
            socks_addr,
            echo_addr,
            ("cidr_only", "cidrpassword123"),
            b"hi"
        )
        .await,
        Err(0x02) // RFC 1928 REP=0x02 Connection not allowed by ruleset
    );

    // 5b. P0-3 regression: allowed_nodes=[pool_id, "other_node"] MUST NOT allow egress via n1!
    let create_scoped = serde_json::json!({
        "username": "pool_node_scoped",
        "password": "scopedpassword123",
        "allowed_nodes": [pool.id, "deadbeef00"],
    })
    .to_string();
    let (c_sc, _) = api_req(
        web.local_addr,
        "POST",
        "/api/v1/proxy-accounts",
        adm_tok,
        Some(&create_scoped),
    )
    .await;
    assert_eq!(c_sc, 201);
    assert_eq!(
        http_connect_echo(
            pool_addr,
            echo_addr,
            Some(("pool_node_scoped", "scopedpassword123")),
            b"hi"
        )
        .await,
        Err(403),
        "explicit node allowlist must restrict pool egress even when pool_id is listed"
    );

    // 5c. NEW-P1-1 regression: explicit pool rule blocks unauthorized second pool AND explicit node rule blocks Direct egress!
    let direct_pool = ctrl
        .create_proxy_pool(ProxyPoolSpec {
            name: "direct-pool".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![n1_uuid.clone()],
            strategy: PoolStrategy::Failover,
            rules: vec![RoutingRuleSpec {
                matcher: "127.0.0.0/8".into(),
                action: RouteAction::Direct,
            }],
            username: String::new(),
            password: String::new(),
            max_conns: 16,
            bandwidth_limit_bps: 0,
            auto_restore: false,
        })
        .await
        .unwrap();
    let direct_pool_addr: SocketAddr = direct_pool.listen_addr.parse().unwrap();
    // alice has allowed_nodes=[n1_uuid, pool.id] -> must be denied on direct_pool (not in explicit pool list)!
    assert_eq!(
        http_connect_echo(
            direct_pool_addr,
            echo_addr,
            Some(("alice", &alice_pw)),
            b"hi"
        )
        .await,
        Err(403),
        "explicit pool allowlist must deny entry into another pool sharing a member"
    );
    // node_only has allowed_nodes=[n1_uuid] -> can enter direct_pool, but RouteAction::Direct MUST be denied!
    let create_node_only = serde_json::json!({
        "username": "node_only_no_direct",
        "password": "nodeonlypassword123",
        "allowed_nodes": [n1_uuid],
    })
    .to_string();
    let (c_no, _) = api_req(
        web.local_addr,
        "POST",
        "/api/v1/proxy-accounts",
        adm_tok,
        Some(&create_node_only),
    )
    .await;
    assert_eq!(c_no, 201);
    assert_eq!(
        http_connect_echo(
            direct_pool_addr,
            echo_addr,
            Some(("node_only_no_direct", "nodeonlypassword123")),
            b"hi"
        )
        .await,
        Err(403),
        "explicit node allowlist must never allow controller-host Direct egress"
    );

    // 6. Persistence across restart: flush, stop controller, restart with same server.id -> accounts & policy survive!
    n1.shutdown();
    ctrl.shutdown();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut cfg2 = ControllerConfig::new(ControllerMode::Standby, "acct-sec");
    cfg2.identity_file = Some(id_path);
    let ctrl2 = Controller::start(cfg2).await.unwrap();
    assert!(ctrl2.proxy_accounts_require_auth());
    let loaded = ctrl2.list_proxy_accounts();
    assert_eq!(loaded.len(), 5);
    assert!(loaded.iter().any(|a| a.username == "alice"));
    ctrl2.shutdown();
}
