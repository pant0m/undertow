mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use common::{free_port, socks5_tcp_connect, start_tcp_echo_server, SocksTarget, TestDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use undertow_node::{spawn_node, NodeConfig, NodeMode, NodeRuntimeHandle};
use undertow_protocol::fleet::NodeIdentityBundle;
use undertow_server::{CascadeRestoreStatus, Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::{EndpointConfig, WireMode};
use undertow_transport::IdentityKeyPair;

fn write_0600(path: &PathBuf, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct IssuedNodeCreds {
    bundle: NodeIdentityBundle,
    key: IdentityKeyPair,
    id_file: PathBuf,
}

fn issue_creds(ctrl: &Controller, dir: &TestDir, label: &str) -> IssuedNodeCreds {
    let key = IdentityKeyPair::generate().unwrap();
    let (uuid, _serial, bundle_hex) = ctrl
        .fleet_issue_cert_bundle_mem(
            &key.public_key_hex(),
            Some(3600),
            vec!["relay".into()],
            None,
        )
        .unwrap();
    let bundle = NodeIdentityBundle::from_bytes(&hex::decode(bundle_hex.trim()).unwrap()).unwrap();
    assert_eq!(bundle.uuid(), uuid);
    let id_file = dir.path.join(format!("{label}.id"));
    write_0600(
        &id_file,
        format!("{}:{}\n", bundle.uuid(), key.to_pkcs8_hex().as_str()).as_bytes(),
    );
    IssuedNodeCreds {
        bundle,
        key,
        id_file,
    }
}

fn build_cert_node_cfg(
    creds: &IssuedNodeCreds,
    root_pk: [u8; 32],
    mode: NodeMode,
    backup_endpoints: Vec<String>,
) -> NodeConfig {
    let mut up = EndpointConfig {
        wire_mode: WireMode::Raw,
        tls_enable: false,
        domain: "localhost".into(),
        secret: String::new(),
        reconnect_backoff_max_secs: 2,
        connect_endpoints: backup_endpoints,
        ..Default::default()
    };
    let mut down = EndpointConfig {
        wire_mode: WireMode::Raw,
        tls_enable: false,
        domain: "localhost".into(),
        secret: String::new(),
        ..Default::default()
    };
    undertow_node::fleet::apply_bundle_to_endpoints(
        &creds.bundle,
        &mut up,
        &mut down,
        vec![root_pk],
        None,
        false,
    );
    let _ = &creds.key;
    let mut cfg = NodeConfig::basic(mode, up, down);
    cfg.id_file = Some(creds.id_file.clone());
    cfg.heartbeat_timeout_secs = 0;
    cfg
}

async fn start_cert_controller(dir: &TestDir, name: &str) -> (Controller, [u8; 32], String) {
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    cfg.wire_mode = WireMode::Raw;
    cfg.identity_file = Some(dir.path.join(format!("{name}_root.id")));
    cfg.revocation_file = Some(dir.path.join(format!("{name}_revocations.json")));
    cfg.fleet_state_file = Some(dir.path.join(format!("{name}_fleet.json")));
    cfg.tunnels_state_file = Some(dir.path.join(format!("{name}_tunnels.json")));
    cfg.auto_restore_tunnels = true;
    cfg.fleet_enabled = true;
    cfg.require_cert = true;
    cfg.allow_legacy_psk = false;
    let ctrl = Controller::start(cfg).await.unwrap();
    let root_pk = undertow_transport::parse_ed25519_pubkey_hex(&ctrl.server_pubkey_hex()).unwrap();
    let addr = ctrl.local_addr().unwrap().to_string();
    (ctrl, root_pk, addr)
}

async fn wait_node_ready(ctrl: &Controller, uuid: &str) {
    timeout(Duration::from_secs(20), async {
        loop {
            if ctrl.has_e2e_session(uuid)
                && ctrl
                    .topology_snapshot()
                    .node_by_uuid(uuid)
                    .is_some_and(|n| !n.current_hostname.is_empty())
            {
                return;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for node {uuid} online + E2E + MyInfo"));
}

async fn verify_socks_echo(socks_addr: SocketAddr, echo_addr: SocketAddr, payload: &[u8]) {
    let mut c = socks5_tcp_connect(
        socks_addr,
        Some(("u", "p")),
        SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
    )
    .await
    .expect("socks5 connect through 8-hop chain");
    c.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), c.read_exact(&mut buf))
        .await
        .expect("socks5 echo read timeout")
        .unwrap();
    assert_eq!(buf, payload);
}

async fn wait_socks_restored_and_echo(
    ctrl: &Controller,
    leaf_uuid: &str,
    expected_addr: SocketAddr,
    echo_addr: SocketAddr,
    payload: &[u8],
) {
    timeout(Duration::from_secs(20), async {
        loop {
            if ctrl
                .socks_info(leaf_uuid)
                .is_some_and(|s| s.listen_addr == expected_addr)
            {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("persistent SOCKS5 on leaf node did not auto-restore");
    verify_socks_echo(expected_addr, echo_addr, payload).await;
}

/// Scenario A: 8-node chain (#0..#7); 5th node (#4) crashes completely and restarts as a fresh
/// process (zero local listener state). Controller automatically replays #4's `desired_cascades`
/// listener -> #5 reconnects -> #5/#6/#7 all resurrect with original IDs & memo -> leaf #7's
/// persistent SOCKS5 proxy auto-restores and forwards traffic across all 8 hops!
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn eight_node_chain_fifth_node_dies_restarts_and_self_heals_via_server_desired_cascade() {
    let dir = TestDir::new("mh8_resurrect");
    let (ctrl, root_pk, srv_addr) = start_cert_controller(&dir, "s").await;
    let (echo_addr, _echo_srv) = start_tcp_echo_server().await;

    let mut creds = Vec::with_capacity(8);
    let mut nodes: Vec<Option<NodeRuntimeHandle>> = Vec::with_capacity(8);
    let mut parent_listen_addrs: Vec<String> = Vec::with_capacity(8);

    // Spawn #0 -> #1 -> #2 -> #3 -> #4 -> #5 -> #6 -> #7
    for i in 0..8usize {
        let c = issue_creds(&ctrl, &dir, &format!("n{i}"));
        let connect_target = if i == 0 {
            srv_addr.clone()
        } else {
            parent_listen_addrs[i - 1].clone()
        };
        let cfg = build_cert_node_cfg(
            &c,
            root_pk,
            NodeMode::Active {
                connect_addr: connect_target,
                reconnect_secs: 1,
            },
            Vec::new(),
        );
        let h = spawn_node(cfg).await.unwrap();
        let u = c.bundle.uuid().to_string();
        wait_node_ready(&ctrl, &u).await;

        if i < 7 {
            let p = free_port();
            let laddr = format!("127.0.0.1:{p}");
            // Persist #4's (index 4 = 5th node) downstream listener via server desired_cascades!
            let auto_restore = i == 4;
            ctrl.listen_with_auto(&u, 0, &laddr, auto_restore)
                .await
                .unwrap_or_else(|e| panic!("node #{i} listen failed: {e}"));
            parent_listen_addrs.push(laddr);
        }
        creds.push(c);
        nodes.push(Some(h));
    }

    let u4 = creds[4].bundle.uuid().to_string();
    let u5 = creds[5].bundle.uuid().to_string();
    let u6 = creds[6].bundle.uuid().to_string();
    let u7 = creds[7].bundle.uuid().to_string();

    assert_eq!(ctrl.topology_snapshot().len(), 8);
    let orig_ids: Vec<usize> = [4, 5, 6, 7]
        .iter()
        .map(|&i| ctrl.node_id_by_uuid(creds[i].bundle.uuid()).unwrap())
        .collect();
    ctrl.add_memo(&u7, "leaf-8th-node").await.unwrap();

    // Open persistent SOCKS5 on deepest leaf #7 and verify 8-hop traffic.
    let (socks_addr, _) = ctrl
        .socks_start_with_meta(&u7, "127.0.0.1:0", "u", "p", "leaf8", true)
        .await
        .unwrap();
    verify_socks_echo(socks_addr, echo_addr, b"before-5th-node-crash").await;

    // Kill 5th node (#4) completely!
    nodes[4].take().unwrap().shutdown();

    // Verify #4..#7 cascade offline while #0..#3 stay online!
    ctrl.wait_for_topology(Duration::from_secs(15), |t| {
        t.len() == 4
            && t.node_by_uuid(&u4).is_none()
            && t.node_by_uuid(&u5).is_none()
            && t.node_by_uuid(&u6).is_none()
            && t.node_by_uuid(&u7).is_none()
    })
    .await
    .expect("#4..#7 should cascade offline when 5th node dies");

    // Resurrect #4 as a fresh process (no local listener state, only its cert bundle + id_file).
    let n4_reborn = spawn_node(build_cert_node_cfg(
        &creds[4],
        root_pk,
        NodeMode::Active {
            connect_addr: parent_listen_addrs[3].clone(),
            reconnect_secs: 1,
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    nodes[4] = Some(n4_reborn);

    // Controller auto-replays #4's desired listen rule -> #5 reconnects -> #5/#6/#7 all resurrect!
    ctrl.wait_for_topology(Duration::from_secs(25), |t| {
        t.len() == 8
            && t.node_by_uuid(&u4).is_some()
            && t.node_by_uuid(&u5).is_some()
            && t.node_by_uuid(&u6).is_some()
            && t.node_by_uuid(&u7).is_some()
    })
    .await
    .expect("all 8 nodes must resurrect automatically after 5th node restarts");
    wait_node_ready(&ctrl, &u7).await;

    let new_ids: Vec<usize> = [4, 5, 6, 7]
        .iter()
        .map(|&i| ctrl.node_id_by_uuid(creds[i].bundle.uuid()).unwrap())
        .collect();
    assert_eq!(orig_ids, new_ids, "numeric node IDs must stay preserved");
    assert_eq!(
        ctrl.topology_snapshot().node_by_uuid(&u7).unwrap().memo,
        "leaf-8th-node"
    );

    // Leaf #7's persistent SOCKS5 must auto-restore on same port and pass 8-hop traffic!
    wait_socks_restored_and_echo(&ctrl, &u7, socks_addr, echo_addr, b"after-5th-node-reborn").await;

    for n in nodes.into_iter().flatten() {
        n.shutdown();
    }
    ctrl.shutdown();
}

/// Scenario B: 8-node chain where #4 connects to passive #5 (`connect_node_with_auto`), and #6/#7
/// hang behind #5. When #4 dies, 9th replacement node #8 takes over #5 -> #5/#6/#7 resurrect under
/// #8 with original IDs & persistent SOCKS5. When dead #4 later comes back online, controller marks
/// #4's stale `connect` rule `Superseded` and does NOT disrupt the healthy #8 -> #5 -> #6 -> #7 path!
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn eight_node_chain_fifth_node_replaced_by_ninth_node_and_anti_split_brain() {
    let dir = TestDir::new("mh8_replace");
    let (ctrl, root_pk, srv_addr) = start_cert_controller(&dir, "s").await;
    let (echo_addr, _echo_srv) = start_tcp_echo_server().await;

    let mut creds = Vec::with_capacity(9);
    let mut nodes: Vec<Option<NodeRuntimeHandle>> = Vec::with_capacity(9);
    let mut listen_addrs = vec![String::new(); 8];

    // Build #0 -> #1 -> #2 -> #3 -> #4
    for i in 0..=4usize {
        let c = issue_creds(&ctrl, &dir, &format!("n{i}"));
        let connect_target = if i == 0 {
            srv_addr.clone()
        } else {
            listen_addrs[i - 1].clone()
        };
        let h = spawn_node(build_cert_node_cfg(
            &c,
            root_pk,
            NodeMode::Active {
                connect_addr: connect_target,
                reconnect_secs: 1,
            },
            Vec::new(),
        ))
        .await
        .unwrap();
        let u = c.bundle.uuid().to_string();
        wait_node_ready(&ctrl, &u).await;
        if i < 4 {
            let p = free_port();
            let la = format!("127.0.0.1:{p}");
            ctrl.listen_with_auto(&u, 0, &la, false).await.unwrap();
            listen_addrs[i] = la;
        }
        creds.push(c);
        nodes.push(Some(h));
    }

    // #5 is PASSIVE (accepts upstream from whichever parent connects to it — first #4, later #8!)
    let c5 = issue_creds(&ctrl, &dir, "n5");
    let h5 = spawn_node(build_cert_node_cfg(
        &c5,
        root_pk,
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    let n5_addr = h5.listen_addr().unwrap().to_string();
    let u4 = creds[4].bundle.uuid().to_string();
    let u5 = c5.bundle.uuid().to_string();
    ctrl.connect_node_with_auto(&u4, &n5_addr, true)
        .await
        .expect("#4 connects to passive #5");
    wait_node_ready(&ctrl, &u5).await;
    creds.push(c5);
    nodes.push(Some(h5));

    // Attach #6 and #7 behind #5
    for i in 6..=7usize {
        let parent_u = creds[i - 1].bundle.uuid().to_string();
        let p = free_port();
        let la = format!("127.0.0.1:{p}");
        ctrl.listen_with_auto(&parent_u, 0, &la, false)
            .await
            .unwrap();
        listen_addrs[i - 1] = la.clone();

        let ci = issue_creds(&ctrl, &dir, &format!("n{i}"));
        let hi = spawn_node(build_cert_node_cfg(
            &ci,
            root_pk,
            NodeMode::Active {
                connect_addr: la,
                reconnect_secs: 1,
            },
            Vec::new(),
        ))
        .await
        .unwrap();
        let ui = ci.bundle.uuid().to_string();
        wait_node_ready(&ctrl, &ui).await;
        creds.push(ci);
        nodes.push(Some(hi));
    }

    let u3 = creds[3].bundle.uuid().to_string();
    let u6 = creds[6].bundle.uuid().to_string();
    let u7 = creds[7].bundle.uuid().to_string();
    assert_eq!(ctrl.topology_snapshot().len(), 8);
    let orig_tail_ids = (
        ctrl.node_id_by_uuid(&u5).unwrap(),
        ctrl.node_id_by_uuid(&u6).unwrap(),
        ctrl.node_id_by_uuid(&u7).unwrap(),
    );
    ctrl.add_memo(&u7, "leaf-passive-branch").await.unwrap();

    let (socks_addr, _) = ctrl
        .socks_start_with_meta(&u7, "127.0.0.1:0", "u", "p", "leaf8p", true)
        .await
        .unwrap();
    verify_socks_echo(socks_addr, echo_addr, b"via-original-node4").await;

    // Kill #4!
    nodes[4].take().unwrap().shutdown();
    ctrl.wait_for_topology(Duration::from_secs(15), |t| {
        t.len() == 4 && t.node_by_uuid(&u5).is_none() && t.node_by_uuid(&u7).is_none()
    })
    .await
    .expect("#4..#7 must drop offline");

    // Spawn 9th replacement relay #8 under #3 and take over passive #5!
    let c8 = issue_creds(&ctrl, &dir, "n8_replacement");
    let h8 = spawn_node(build_cert_node_cfg(
        &c8,
        root_pk,
        NodeMode::Active {
            connect_addr: listen_addrs[3].clone(),
            reconnect_secs: 1,
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    let u8 = c8.bundle.uuid().to_string();
    wait_node_ready(&ctrl, &u8).await;
    creds.push(c8);
    nodes.push(Some(h8));

    ctrl.connect_node_with_auto(&u8, &n5_addr, true)
        .await
        .expect("replacement node #8 takes over passive #5");

    // #5, #6, #7 all resurrect under #8!
    ctrl.wait_for_topology(Duration::from_secs(20), |t| {
        t.len() == 8
            && t.node_by_uuid(&u5).is_some_and(|n| n.parent_uuid == u8)
            && t.node_by_uuid(&u6).is_some()
            && t.node_by_uuid(&u7).is_some()
    })
    .await
    .expect("#5/#6/#7 must resurrect under replacement node #8");
    wait_node_ready(&ctrl, &u7).await;

    assert_eq!(
        (
            ctrl.node_id_by_uuid(&u5).unwrap(),
            ctrl.node_id_by_uuid(&u6).unwrap(),
            ctrl.node_id_by_uuid(&u7).unwrap(),
        ),
        orig_tail_ids
    );
    assert_eq!(
        ctrl.topology_snapshot().node_by_uuid(&u7).unwrap().memo,
        "leaf-passive-branch"
    );
    wait_socks_restored_and_echo(&ctrl, &u7, socks_addr, echo_addr, b"via-replacement-node8").await;

    // Anti-split-brain: bring old #4 back online later; its stale connect rule must be Superseded
    // and #5 must stay peacefully attached to #8!
    let n4_late = spawn_node(build_cert_node_cfg(
        &creds[4],
        root_pk,
        NodeMode::Active {
            connect_addr: listen_addrs[3].clone(),
            reconnect_secs: 1,
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    nodes[4] = Some(n4_late);
    wait_node_ready(&ctrl, &u4).await;
    sleep(Duration::from_millis(400)).await;

    let topo = ctrl.topology_snapshot();
    assert_eq!(
        topo.len(),
        9,
        "all 9 nodes (#0..#8) should be cleanly online"
    );
    assert_eq!(topo.node_by_uuid(&u4).unwrap().parent_uuid, u3);
    assert_eq!(topo.node_by_uuid(&u5).unwrap().parent_uuid, u8);
    assert!(ctrl
        .desired_cascades()
        .iter()
        .any(|r| r.node_uuid == u4 && r.restore_status == CascadeRestoreStatus::Superseded));
    verify_socks_echo(socks_addr, echo_addr, b"still-healthy-after-node4-return").await;

    for n in nodes.into_iter().flatten() {
        n.shutdown();
    }
    ctrl.shutdown();
}

/// Scenario C: Zero-touch automatic failover via `connect_endpoints`!
/// #5 is configured with primary=#4 and backup=#8 (standby 9th relay). When #4 dies, with ZERO
/// controller API calls or human intervention, #5 automatically switches to #8 -> #5/#6/#7
/// re-attach under #8 -> leaf #7's persistent SOCKS5 auto-restores and forwards traffic!
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn eight_node_chain_zero_touch_connect_endpoints_failover() {
    let dir = TestDir::new("mh8_auto_fo");
    let (ctrl, root_pk, srv_addr) = start_cert_controller(&dir, "s").await;
    let (echo_addr, _echo_srv) = start_tcp_echo_server().await;

    let mut creds = Vec::with_capacity(9);
    let mut nodes: Vec<Option<NodeRuntimeHandle>> = Vec::with_capacity(9);
    let mut listen_addrs = vec![String::new(); 9];

    // Build #0 -> #1 -> #2 -> #3 -> #4
    for i in 0..=4usize {
        let c = issue_creds(&ctrl, &dir, &format!("n{i}"));
        let connect_target = if i == 0 {
            srv_addr.clone()
        } else {
            listen_addrs[i - 1].clone()
        };
        let h = spawn_node(build_cert_node_cfg(
            &c,
            root_pk,
            NodeMode::Active {
                connect_addr: connect_target,
                reconnect_secs: 1,
            },
            Vec::new(),
        ))
        .await
        .unwrap();
        let u = c.bundle.uuid().to_string();
        wait_node_ready(&ctrl, &u).await;
        let p = free_port();
        let la = format!("127.0.0.1:{p}");
        ctrl.listen_with_auto(&u, 0, &la, false).await.unwrap();
        listen_addrs[i] = la;
        creds.push(c);
        nodes.push(Some(h));
    }

    // Standby 9th backup relay #8 attached to #3, already listening downstream
    let c8 = issue_creds(&ctrl, &dir, "n8_standby");
    let h8 = spawn_node(build_cert_node_cfg(
        &c8,
        root_pk,
        NodeMode::Active {
            connect_addr: listen_addrs[3].clone(),
            reconnect_secs: 1,
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    let u8 = c8.bundle.uuid().to_string();
    wait_node_ready(&ctrl, &u8).await;
    let backup_listen = format!("127.0.0.1:{}", free_port());
    ctrl.listen_with_auto(&u8, 0, &backup_listen, false)
        .await
        .unwrap();

    // Build #5 (with backup `connect_endpoints = [backup_listen]`) -> #6 -> #7
    for i in 5..=7usize {
        let c = issue_creds(&ctrl, &dir, &format!("n{i}"));
        let backups = if i == 5 {
            vec![backup_listen.clone()]
        } else {
            Vec::new()
        };
        let h = spawn_node(build_cert_node_cfg(
            &c,
            root_pk,
            NodeMode::Active {
                connect_addr: listen_addrs[i - 1].clone(),
                reconnect_secs: 1,
            },
            backups,
        ))
        .await
        .unwrap();
        let u = c.bundle.uuid().to_string();
        wait_node_ready(&ctrl, &u).await;
        if i < 7 {
            let p = free_port();
            let la = format!("127.0.0.1:{p}");
            ctrl.listen_with_auto(&u, 0, &la, false).await.unwrap();
            listen_addrs[i] = la;
        }
        creds.push(c);
        nodes.push(Some(h));
    }
    creds.push(c8);
    nodes.push(Some(h8));

    let u5 = creds[5].bundle.uuid().to_string();
    let u6 = creds[6].bundle.uuid().to_string();
    let u7 = creds[7].bundle.uuid().to_string();
    assert_eq!(ctrl.topology_snapshot().len(), 9);
    assert_eq!(
        ctrl.topology_snapshot()
            .node_by_uuid(&u5)
            .unwrap()
            .parent_uuid,
        creds[4].bundle.uuid()
    );

    let (socks_addr, _) = ctrl
        .socks_start_with_meta(&u7, "127.0.0.1:0", "u", "p", "leaf8auto", true)
        .await
        .unwrap();
    verify_socks_echo(socks_addr, echo_addr, b"auto-failover-before").await;

    // Kill #4 permanently! Do NOTHING on controller — watch #5 auto-failover to #8!
    nodes[4].take().unwrap().shutdown();

    ctrl.wait_for_topology(Duration::from_secs(25), |t| {
        t.len() == 8
            && t.node_by_uuid(&u5).is_some_and(|n| n.parent_uuid == u8)
            && t.node_by_uuid(&u6).is_some()
            && t.node_by_uuid(&u7).is_some()
    })
    .await
    .expect("#5/#6/#7 must fail over to standby #8 automatically via connect_endpoints");
    wait_node_ready(&ctrl, &u7).await;

    wait_socks_restored_and_echo(&ctrl, &u7, socks_addr, echo_addr, b"auto-failover-after").await;

    for n in nodes.into_iter().flatten() {
        n.shutdown();
    }
    ctrl.shutdown();
}
