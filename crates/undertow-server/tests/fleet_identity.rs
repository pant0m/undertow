mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{
    free_port, listen_free_port_bounded, socks5_tcp_connect, start_tcp_echo_server, SocksTarget,
    TestDir,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use undertow_core::Topology;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_protocol::fleet::{e2e_domain_key, NodeIdentityBundle};
use undertow_protocol::{Header, Message, CONTROLLER_UUID, TEMP_ROUTE};
use undertow_server::fleet::FleetRegistry;
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::{EndpointConfig, WireMode};
use undertow_transport::{IdentityKeyPair, TransportError};

fn cert_ep(wire: WireMode, tls: bool) -> EndpointConfig {
    EndpointConfig {
        wire_mode: wire,
        tls_enable: tls
            || WireMode::implies_tls(match wire {
                WireMode::Ws => "ws",
                WireMode::Http => "http",
                _ => "raw",
            }),
        domain: "localhost".into(),
        secret: String::new(),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_cert_node_cfg(
    bundle: &NodeIdentityBundle,
    trust_roots: Vec<[u8; 32]>,
    mode: NodeMode,
    up_wire: WireMode,
    down_wire: WireMode,
    up_tls: bool,
    down_tls: bool,
    id_file: Option<PathBuf>,
) -> NodeConfig {
    let mut up = cert_ep(up_wire, up_tls);
    let mut down = cert_ep(down_wire, down_tls);
    undertow_node::fleet::apply_bundle_to_endpoints(
        bundle,
        &mut up,
        &mut down,
        trust_roots,
        None,
        false,
    );
    let mut cfg = NodeConfig::basic(mode, up, down);
    cfg.id_file = id_file;
    cfg.heartbeat_timeout_secs = 10;
    cfg
}

async fn wait_node_online(ctrl: &Controller, uuid: &str, dur: Duration) {
    timeout(dur, async {
        loop {
            if ctrl.node_id_by_uuid(uuid).is_some() && ctrl.has_e2e_session(uuid) {
                return;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("node {uuid} did not come online with E2E session"));
}

async fn start_cert_controller(
    dir: &TestDir,
    wire: WireMode,
    tls: bool,
) -> (Controller, [u8; 32], String) {
    let root_id = dir.join("root.id");
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    cfg.wire_mode = wire;
    cfg.tls_enable = tls || wire.is_quic();
    cfg.domain = "localhost".into();
    cfg.identity_file = Some(root_id);
    cfg.revocation_file = Some(dir.join("revocations.json"));
    cfg.fleet_state_file = Some(dir.join("fleet_state.json"));
    cfg.fleet_enabled = true;
    cfg.require_cert = true;
    cfg.allow_legacy_psk = false;
    let ctrl = Controller::start(cfg).await.expect("start cert controller");
    let root_hex = ctrl.server_pubkey_hex();
    let pk = undertow_transport::parse_ed25519_pubkey_hex(&root_hex).unwrap();
    let addr = ctrl.local_addr().unwrap().to_string();
    (ctrl, pk, addr)
}

async fn run_cert_chain_case(tag: &str, root_wire: WireMode, root_tls: bool, child_wire: WireMode) {
    common::init_test_tracing();
    let dir = TestDir::new(tag);
    let (ctrl, root_pk, srv_addr) = start_cert_controller(&dir, root_wire, root_tls).await;
    let fleet = ctrl.fleet_registry_handle().unwrap();

    let keys = [
        IdentityKeyPair::generate().unwrap(),
        IdentityKeyPair::generate().unwrap(),
        IdentityKeyPair::generate().unwrap(),
    ];
    let bundles: Vec<NodeIdentityBundle> = keys
        .iter()
        .map(|k| {
            fleet
                .issue_cert(k.public_key_bytes(), vec!["relay".into()], Some(3600), None)
                .unwrap()
        })
        .collect();
    let uuids: Vec<String> = bundles.iter().map(|b| b.uuid().to_string()).collect();
    let roots = vec![root_pk];

    // Root node N0: active to controller over root_wire, downstream listener over child_wire.
    let n0_id = dir.join("n0.id");
    std::fs::write(&n0_id, keys[0].to_pkcs8_hex().as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&n0_id, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let n0_cfg = make_cert_node_cfg(
        &bundles[0],
        roots.clone(),
        NodeMode::Active {
            connect_addr: srv_addr.clone(),
            reconnect_secs: 5,
        },
        root_wire,
        child_wire,
        root_tls,
        false,
        Some(n0_id.clone()),
    );
    let n0 = spawn_node(n0_cfg).await.expect("spawn N0");
    assert_eq!(n0.uuid(), uuids[0]);
    wait_node_online(&ctrl, &uuids[0], Duration::from_secs(10)).await;

    // Child N1: connects to N0's dynamic downstream listener over child_wire; N1 downstream = Raw.
    let mut n1_listen_port = 0u16;
    for _ in 0..15 {
        let p = free_port();
        if ctrl
            .listen(&uuids[0], 0, &format!("127.0.0.1:{p}"))
            .await
            .is_ok()
        {
            n1_listen_port = p;
            break;
        }
    }
    assert_ne!(n1_listen_port, 0, "failed to open N0 downstream listener");

    let n1_id = dir.join("n1.id");
    std::fs::write(
        &n1_id,
        format!("{}:{}\n", uuids[1], keys[1].to_pkcs8_hex().as_str()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&n1_id, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let n1_cfg = make_cert_node_cfg(
        &bundles[1],
        roots.clone(),
        NodeMode::Active {
            connect_addr: format!("127.0.0.1:{n1_listen_port}"),
            reconnect_secs: 3,
        },
        child_wire,
        WireMode::Raw,
        false,
        false,
        Some(n1_id),
    );
    let n1 = spawn_node(n1_cfg).await.expect("spawn N1");
    assert_eq!(n1.uuid(), uuids[1]);
    wait_node_online(&ctrl, &uuids[1], Duration::from_secs(10)).await;

    // Grandchild N2: connects to N1's dynamic downstream listener over Raw.
    let n2_listen_port = listen_free_port_bounded(&ctrl, &uuids[1])
        .await
        .expect("open N1 downstream listener");
    let n2_id = dir.join("n2.id");
    std::fs::write(
        &n2_id,
        format!("{}:{}\n", uuids[2], keys[2].to_pkcs8_hex().as_str()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&n2_id, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let n2_cfg = make_cert_node_cfg(
        &bundles[2],
        roots,
        NodeMode::Active {
            connect_addr: format!("127.0.0.1:{n2_listen_port}"),
            reconnect_secs: 3,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        false,
        Some(n2_id),
    );
    let n2 = spawn_node(n2_cfg).await.expect("spawn N2");
    assert_eq!(n2.uuid(), uuids[2]);
    wait_node_online(&ctrl, &uuids[2], Duration::from_secs(10)).await;

    // Verify topology parent chain.
    let topo: Topology = ctrl.topology_snapshot();
    assert_eq!(topo.root_uuids(), vec![uuids[0].clone()]);
    let parent_of = |u: &str| {
        topo.iter_nodes()
            .find(|n| n.uuid == u)
            .map(|n| n.parent_uuid.clone())
    };
    assert_eq!(
        parent_of(&uuids[1]).as_deref(),
        Some(uuids[0].as_str()),
        "N1 parent mismatch: uuids={uuids:?}"
    );
    assert_eq!(
        parent_of(&uuids[2]).as_deref(),
        Some(uuids[1].as_str()),
        "N2 parent mismatch: uuids={uuids:?}"
    );

    // End-to-end SOCKS5 TCP echo through all 3 cert nodes.
    let (echo_addr, _echo_task) = start_tcp_echo_server().await;
    let socks_addr = ctrl
        .socks_start(&uuids[2], "127.0.0.1:0", "", "")
        .await
        .expect("start socks on deepest node N2");
    let mut stream = timeout(
        Duration::from_secs(10),
        socks5_tcp_connect(
            socks_addr,
            None,
            SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
        ),
    )
    .await
    .expect("socks connect timeout")
    .expect("socks connect");
    let msg = format!("cert-chain-{tag}-hello");
    stream.write_all(msg.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .expect("echo read timeout")
        .unwrap();
    assert_eq!(&buf, msg.as_bytes());

    ctrl.socks_stop(&uuids[2]).await.unwrap();
    n2.shutdown();
    n1.shutdown();
    n0.shutdown();
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn cert_chain_raw_to_ws_with_socks_echo() {
    run_cert_chain_case("chain-raw-ws", WireMode::Raw, false, WireMode::Ws).await;
}

#[tokio::test]
async fn cert_chain_wss_to_http_with_socks_echo() {
    run_cert_chain_case("chain-wss-http", WireMode::Ws, true, WireMode::Http).await;
}

#[tokio::test]
async fn cert_chain_http_to_quic_with_socks_echo() {
    run_cert_chain_case("chain-http-quic", WireMode::Http, false, WireMode::Quic).await;
}

#[tokio::test]
async fn cert_chain_quic_to_raw_with_socks_echo() {
    run_cert_chain_case("chain-quic-raw", WireMode::Quic, true, WireMode::Raw).await;
}

#[tokio::test]
async fn stolen_node_cert_cannot_impersonate_sibling_or_join_via_psk() {
    let dir = TestDir::new("steal-test");
    let (ctrl, root_pk, srv_addr) = start_cert_controller(&dir, WireMode::Raw, false).await;
    let fleet = ctrl.fleet_registry_handle().unwrap();

    let ka = IdentityKeyPair::generate().unwrap();
    let kb = IdentityKeyPair::generate().unwrap();
    let ba = fleet
        .issue_cert(ka.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();
    let bb = fleet
        .issue_cert(kb.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();

    // Attacker holds A's cert + identity key, claims B's UUID in HI over a raw EndpointConfig.
    let mut up = cert_ep(WireMode::Raw, false);
    let mut down = cert_ep(WireMode::Raw, false);
    undertow_node::fleet::apply_bundle_to_endpoints(
        &ba,
        &mut up,
        &mut down,
        vec![root_pk],
        None,
        false,
    );
    up.handshake_auth.local_identity = Some(ka.clone());

    let b_uuid = bb.uuid().to_string();
    let attack_up = up.clone();
    let srv_addr_c = srv_addr.clone();
    let attacker = tokio::spawn(async move {
        let (mut r, tx, wt) = attack_up.connect(&srv_addr_c, "init000000", None).await?;
        let hdr = Header::new(
            "init000000",
            CONTROLLER_UUID,
            undertow_protocol::msg_type::HI,
            TEMP_ROUTE,
        )
        .map_err(TransportError::from)?;
        tx.send_message(
            hdr,
            &Message::Hi {
                greeting: undertow_protocol::HI_GREETING_ACTIVE.to_string(),
                uuid: b_uuid,
                is_admin: 0,
                is_reconnect: 1,
            },
        )
        .await?;
        // Server must close the link rather than treating us as node B.
        let next = timeout(Duration::from_secs(3), r.read_frame()).await;
        tx.abort_writer();
        wt.abort();
        let rejected = !matches!(next, Ok(Ok(_)));
        Ok::<bool, TransportError>(rejected)
    });
    let rejected = attacker.await.unwrap().unwrap_or(true);
    assert!(
        rejected,
        "attacker with A's credentials must not hijack B's UUID"
    );
    assert!(ctrl.node_id_by_uuid(bb.uuid()).is_none());

    // Legacy PSK-only handshake against cert-only server must fail.
    // Use server's passive listener with raw socket speaking legacy PSK:
    let mut tcp = TcpStream::connect(&srv_addr).await.unwrap();
    let psk_res = timeout(
        Duration::from_secs(2),
        undertow_transport::active_handshake(&mut tcp, "any-guessed-psk", &Default::default()),
    )
    .await;
    assert!(psk_res.is_err() || psk_res.unwrap().is_err());

    // A's envelope/E2E domain key differs from B's.
    assert_ne!(
        e2e_domain_key(&ka.public_key_bytes()),
        e2e_domain_key(&kb.public_key_bytes())
    );
    ctrl.shutdown();
}

#[tokio::test]
async fn cold_standby_snapshot_revocation_serial_and_readonly_enforcement() {
    let dir = TestDir::new("standby-snap");
    let (ctrl, root_pk, _) = start_cert_controller(&dir, WireMode::Raw, false).await;
    let fleet = ctrl.fleet_registry_handle().unwrap();
    let ka = IdentityKeyPair::generate().unwrap();
    let kb = IdentityKeyPair::generate().unwrap();
    let ba = fleet
        .issue_cert(ka.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();
    let bb = fleet
        .issue_cert(kb.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();

    let snap1_path = dir.join("snap1.hex");
    let rev1 = ctrl.fleet_export_snapshot_to(&snap1_path).unwrap();

    // Revoke B -> snapshot revision advances and serial is persisted.
    ctrl.revoke_node(bb.uuid()).await.unwrap();
    let raw_rev = std::fs::read_to_string(dir.join("revocations.json")).unwrap();
    assert!(
        raw_rev.contains("serials"),
        "revocations.json must persist serials"
    );
    assert!(raw_rev.contains(&bb.cert.serial.to_string()));

    let snap2_path = dir.join("snap2.hex");
    let rev2 = ctrl.fleet_export_snapshot_to(&snap2_path).unwrap();
    assert!(rev2 > rev1);

    // Cold standby imports latest snapshot.
    let sec =
        undertow_server::security::NodeSecurityRegistry::new(Some(&dir.join("root.id"))).unwrap();
    let standby_fleet = FleetRegistry::open(
        IdentityKeyPair::load_or_generate_file(&dir.join("root.id")).unwrap(),
        Some(dir.join("standby_state.json")),
        sec.revocation_view(),
        true,
        false,
    )
    .unwrap();
    standby_fleet.import_snapshot_file(&snap2_path).unwrap();
    assert_eq!(
        standby_fleet.uuid_for_pubkey(&ka.public_key_bytes()),
        Some(ba.uuid().to_string())
    );
    assert!(standby_fleet
        .validate_e2e_node(bb.uuid(), &kb.public_key_bytes())
        .is_err());

    // Read-only standby rejects local issuance.
    assert!(standby_fleet
        .issue_cert(
            IdentityKeyPair::generate().unwrap().public_key_bytes(),
            vec!["relay".into()],
            None,
            None
        )
        .is_err());

    // Snapshot rollback rejected.
    assert!(standby_fleet.import_snapshot_file(&snap1_path).is_err());

    // Tampered snapshot signature rejected.
    let mut tampered = std::fs::read_to_string(&snap2_path).unwrap();
    let mid = tampered.len() / 2;
    let repl = if tampered.as_bytes()[mid] == b'0' {
        "1"
    } else {
        "0"
    };
    tampered.replace_range(mid..mid + 1, repl);
    let bad_path = dir.join("bad.hex");
    std::fs::write(&bad_path, &tampered).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(standby_fleet.import_snapshot_file(&bad_path).is_err());

    let _ = root_pk;
    ctrl.shutdown();
}

#[tokio::test]
async fn root_rotation_grace_accepts_new_and_old_and_survives_restart() {
    let dir = TestDir::new("rotation-test");
    let (ctrl, root_v1_pk, _addr) = start_cert_controller(&dir, WireMode::Raw, false).await;
    let fleet = ctrl.fleet_registry_handle().unwrap();
    let k_node = IdentityKeyPair::generate().unwrap();
    let bundle = fleet
        .issue_cert(k_node.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();

    let new_id_file = dir.join("root_v2.id");
    let rec_file = dir.join("rotation.rec");
    let new_pub_hex = ctrl
        .fleet_rotate_identity_to(&new_id_file, &rec_file, 3600)
        .unwrap();
    let new_root_pk = undertow_transport::parse_ed25519_pubkey_hex(&new_pub_hex).unwrap();

    let roots_hex = ctrl.fleet_trust_roots_hex();
    assert!(roots_hex.contains(&hex::encode(root_v1_pk)));
    assert!(roots_hex.contains(&hex::encode(new_root_pk)));

    // Node merges rotation record into its trust set.
    let mut node_roots = vec![root_v1_pk];
    undertow_node::fleet::merge_rotation_file(&rec_file, &mut node_roots).unwrap();
    assert!(node_roots.contains(&new_root_pk));

    // Restart server with the NEW root id-file and shared fleet_state.json.
    ctrl.shutdown();
    assert!(ctrl.wait_stopped(Duration::from_secs(5)).await);

    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    cfg.identity_file = Some(new_id_file.clone());
    cfg.revocation_file = Some(dir.join("revocations.json"));
    cfg.fleet_state_file = Some(dir.join("fleet_state.json"));
    cfg.fleet_enabled = true;
    cfg.require_cert = true;
    cfg.allow_legacy_psk = false;
    cfg.rotation_files = vec![rec_file.clone()];
    let new_ctrl = Controller::start(cfg)
        .await
        .expect("new root server starts with chain");
    assert_eq!(new_ctrl.server_pubkey_hex(), new_pub_hex);

    let addr = new_ctrl.local_addr().unwrap().to_string();
    // Existing node cert issued by old root v1 still connects during grace window!
    let mut up = cert_ep(WireMode::Raw, false);
    let mut down = cert_ep(WireMode::Raw, false);
    undertow_node::fleet::apply_bundle_to_endpoints(
        &bundle,
        &mut up,
        &mut down,
        vec![new_root_pk, root_v1_pk],
        None,
        false,
    );
    let node_key_id_file = dir.join("node_after_rot.id");
    std::fs::write(&node_key_id_file, k_node.to_pkcs8_hex().as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&node_key_id_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let mut n_cfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: addr,
            reconnect_secs: 2,
        },
        up,
        down,
    );
    n_cfg.id_file = Some(node_key_id_file);
    n_cfg.server_pubkey = Some(new_root_pk);
    let node = spawn_node(n_cfg).await.expect("spawn node after rotation");
    wait_node_online(&new_ctrl, bundle.uuid(), Duration::from_secs(10)).await;

    node.shutdown();
    new_ctrl.shutdown();
    let _ = new_ctrl.wait_stopped(Duration::from_secs(5)).await;
}
