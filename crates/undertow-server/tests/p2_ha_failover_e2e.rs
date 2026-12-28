mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_protocol::fleet::NodeIdentityBundle;
use undertow_server::operators::{OperatorRegistry, OperatorRole};
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::{
    Controller, ControllerConfig, ControllerMode, CreateProxyAccountSpec, HaConfig, HaRole,
    HaSyncBundle, PoolStrategy, ProxyPoolSpec,
};
use undertow_transport::endpoint::WireMode;
use undertow_transport::{write_private_file, IdentityKeyPair};
use zeroize::Zeroizing;

async fn spawn_echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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

async fn socks5_auth_echo(
    proxy: SocketAddr,
    target: SocketAddr,
    creds: (&str, &str),
    payload: &[u8],
) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x02]);
    let mut auth = vec![0x01, creds.0.len() as u8];
    auth.extend_from_slice(creds.0.as_bytes());
    auth.push(creds.1.len() as u8);
    auth.extend_from_slice(creds.1.as_bytes());
    s.write_all(&auth).await.unwrap();
    let mut ar = [0u8; 2];
    s.read_exact(&mut ar).await.unwrap();
    assert_eq!(ar, [0x01, 0x00]);
    let IpAddr::V4(v4) = target.ip() else {
        panic!("ipv4 only");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    s.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got).await.unwrap();
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_ha_primary_standby_live_sync_antidowngrade_and_failover_promotion_e2e() {
    let dir = TestDir::new("p2_ha");
    let primary_dir = dir.path.join("primary");
    let standby_dir = dir.path.join("standby");
    std::fs::create_dir_all(&primary_dir).unwrap();
    std::fs::create_dir_all(&standby_dir).unwrap();

    // Shared Fleet Root Identity (`server.id`) deployed on both Primary and Standby.
    let shared_root = IdentityKeyPair::generate().unwrap();
    let primary_id = primary_dir.join("server.id");
    let standby_id = standby_dir.join("server.id");
    let id_hex = format!("{}\n", shared_root.to_pkcs8_hex().as_str());
    write_private_file(&primary_id, id_hex.as_bytes()).unwrap();
    write_private_file(&standby_id, id_hex.as_bytes()).unwrap();

    let echo_addr = spawn_echo_server().await;
    let ha_admin_tok = "ha_admin_sync_token_999999999999999999";
    let ops = OperatorRegistry::from_entries(&[(
        "ha-admin".into(),
        OperatorRole::Admin,
        ha_admin_tok.into(),
    )])
    .unwrap();

    // 1. Start Primary Controller (Fleet cert mode + HA Primary + Web Console)
    let mut p_cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    p_cfg.identity_file = Some(primary_id);
    p_cfg.fleet_enabled = true;
    p_cfg.require_cert = true;
    p_cfg.allow_legacy_psk = false;
    p_cfg.ha = HaConfig {
        role: HaRole::Primary,
        ..HaConfig::default()
    };
    let primary = Controller::start(p_cfg).await.unwrap();
    let primary_data_addr = primary.local_addr().unwrap();

    let primary_web = spawn_web_console_v4(
        primary.clone(),
        WebConsoleOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode: WebConsoleMode::Manage,
            operators: Some(ops.clone()),
            ..WebConsoleOptions::monitor(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
        },
    )
    .await
    .unwrap();

    // 2. Start Standby Controller (Fleet read-only + HA Standby pointing at Primary Web API)
    let mut s_cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    s_cfg.identity_file = Some(standby_id);
    s_cfg.fleet_enabled = true;
    s_cfg.require_cert = true;
    s_cfg.allow_legacy_psk = false;
    s_cfg.ha = HaConfig {
        role: HaRole::Standby,
        primary_url: Some(format!("http://{}", primary_web.local_addr)),
        sync_token: Some(Zeroizing::new(ha_admin_tok.to_string())),
        sync_interval_secs: 60,
        tls_pin_sha256: None,
        auto_promote_after_failures: 0,
    };
    let standby = Controller::start(s_cfg).await.unwrap();
    let standby_data_addr = standby.local_addr().unwrap();
    assert!(
        standby.fleet_summary().read_only,
        "Standby must start read-only"
    );

    // 3. Issue a V3 node cert on Primary, create a Proxy Account & a desired Proxy Pool on Primary!
    let node_id = IdentityKeyPair::generate().unwrap();
    let (node_uuid, _serial, bundle_hex) = primary
        .fleet_issue_cert_bundle_mem(
            &node_id.public_key_hex(),
            Some(3600),
            vec!["relay".into()],
            Some("ha-test"),
        )
        .unwrap();
    let bundle = NodeIdentityBundle::from_bytes(&hex::decode(&bundle_hex).unwrap()).unwrap();
    let (acct, _) = primary
        .create_proxy_account(CreateProxyAccountSpec {
            username: "ha_tenant".into(),
            password: "ha_tenant_pass_123".into(),
            generate_password: false,
            enabled: true,
            expires_at_ms: None,
            max_conns: 16,
            bandwidth_limit_bps: 0,
            quota_bytes: 0,
            allowed_nodes: vec![],
            allowed_cidrs: vec![],
            note: "replicated tenant".into(),
        })
        .unwrap();
    assert_eq!(acct.username, "ha_tenant");
    primary.set_proxy_accounts_require_auth(true).unwrap();

    // Connect real V3-cert node with failover endpoints [primary, standby]!
    let node_id_file = dir.path.join("node1.id");
    write_private_file(
        &node_id_file,
        format!("{}:{}\n", bundle.uuid(), node_id.to_pkcs8_hex().as_str()).as_bytes(),
    )
    .unwrap();
    let mut up = make_endpoint(WireMode::Raw, false, "");
    let mut down = make_endpoint(WireMode::Raw, false, "");
    undertow_node::fleet::apply_bundle_to_endpoints(
        &bundle,
        &mut up,
        &mut down,
        vec![shared_root.public_key_bytes()],
        None,
        false,
    );
    up.connect_endpoints = vec![primary_data_addr.to_string(), standby_data_addr.to_string()];
    let mut ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: primary_data_addr.to_string(),
            reconnect_secs: 1,
        },
        up,
        down,
    );
    ncfg.id_file = Some(node_id_file);
    let node = spawn_node(ncfg).await.unwrap();
    primary
        .wait_for_topology(Duration::from_secs(10), |t| t.iter_nodes().count() == 1)
        .await
        .unwrap();

    // Create a persistent Proxy Pool (`listen_addr = 127.0.0.1:0` so Standby won't collide when promoted)
    let _p_pool = primary
        .create_proxy_pool(ProxyPoolSpec {
            name: "ha-core-pool".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![node_uuid.clone()],
            strategy: PoolStrategy::Failover,
            rules: vec![],
            username: String::new(),
            password: String::new(),
            max_conns: 32,
            bandwidth_limit_bps: 0,
            auto_restore: true,
        })
        .await
        .unwrap();

    // 4. Live pull sync Standby <- Primary + Standby read-only API guard (P0-4) + revision persistence (P0-5)!
    let standby_web = spawn_web_console_v4(
        standby.clone(),
        WebConsoleOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode: WebConsoleMode::Manage,
            operators: Some(ops.clone()),
            ..WebConsoleOptions::monitor(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
        },
    )
    .await
    .unwrap();
    {
        // Non-HA write mutation on Standby MUST return 409 Conflict (`ha_standby_readonly`)
        let mut s = TcpStream::connect(standby_web.local_addr).await.unwrap();
        let body = r#"{"username":"bad_standby","password":"password123"}"#;
        let req = format!(
            "POST /api/v1/proxy-accounts HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {ha_admin_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            standby_web.local_addr.port(),
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 409 "),
            "Standby must reject non-HA writes with 409, got: {resp}"
        );
    }

    let summary = standby.ha_sync_once().await.unwrap();
    assert!(!summary.already_current);
    assert!(summary.fleet_merged);
    assert_eq!(summary.staged_pools_count, 1);
    assert_eq!(summary.accounts_count, 1);
    assert!(standby.proxy_accounts_require_auth());
    assert_eq!(standby.fleet_summary().known_nodes, 1);
    // Standby must NOT have bound the pool port yet!
    assert_eq!(standby.list_proxy_pools().len(), 0);
    // P0-5: Persisted HA revision file must exist beside server.id
    assert!(
        standby_dir.join("server.ha_state.json").exists(),
        "Standby must persist applied_revision in server.ha_state.json"
    );
    drop(standby_web);

    // 5. Security check: forged signature & revision downgrade MUST be rejected!
    let mut forged: HaSyncBundle = primary.export_ha_bundle().unwrap();
    forged.signature_hex = "00".repeat(64);
    assert!(
        standby.apply_ha_bundle(&forged).is_err(),
        "forged HA bundle signature must be rejected"
    );
    let mut downgraded = primary.export_ha_bundle().unwrap();
    downgraded.bundle_revision = summary.bundle_revision.saturating_sub(1);
    assert!(
        standby.apply_ha_bundle(&downgraded).is_err(),
        "downgraded HA revision must be rejected"
    );

    // 6. Simulate Primary outage -> Promote Standby to Primary -> Node auto-reconnects to Standby!
    drop(primary_web);
    primary.shutdown();
    assert!(
        primary.wait_stopped(Duration::from_secs(5)).await,
        "primary should stop cleanly"
    );
    let promoted = standby.promote_ha_to_primary("test_failover").unwrap();
    assert_eq!(promoted.role, HaRole::Primary);
    assert!(!promoted.fleet_read_only);
    assert!(!standby.fleet_summary().read_only);

    // Node's failover endpoint list automatically reconnects to promoted Standby using its replicated V3 cert!
    standby
        .wait_for_topology(Duration::from_secs(10), |t| t.iter_nodes().count() == 1)
        .await
        .unwrap();

    // Wait for staged Proxy Pool to come online on promoted Standby & verify replicated tenant account works!
    let mut restored_pool_addr = None;
    for _ in 0..40 {
        let pools = standby.list_proxy_pools();
        if let Some(p) = pools.first() {
            restored_pool_addr = Some(p.listen_addr.parse::<SocketAddr>().unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let standby_pool_addr =
        restored_pool_addr.expect("staged pool should restore on promoted Standby");
    let echoed = socks5_auth_echo(
        standby_pool_addr,
        echo_addr,
        ("ha_tenant", "ha_tenant_pass_123"),
        b"survived-controller-failover!",
    )
    .await;
    assert_eq!(echoed, b"survived-controller-failover!");

    node.shutdown();
    standby.shutdown();
}
