mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{
    collect_session_until, expect_session_exit, sha256_hex_file, socks5_tcp_connect,
    start_tcp_echo_server, wait_file_hash, SocksTarget, TestDir,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_protocol::fleet::NodeIdentityBundle;
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::{EndpointConfig, WireMode};
use undertow_transport::IdentityKeyPair;

fn cert_ep(wire: WireMode, tls: bool) -> EndpointConfig {
    EndpointConfig {
        wire_mode: wire,
        tls_enable: tls,
        domain: "localhost".into(),
        secret: String::new(),
        ..Default::default()
    }
}

fn write_0600_bytes(path: &PathBuf, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[allow(clippy::too_many_arguments)]
fn cert_node_config(
    bundle: &NodeIdentityBundle,
    key: &IdentityKeyPair,
    root_pk: [u8; 32],
    id_file: PathBuf,
    mode: NodeMode,
    up_wire: WireMode,
    down_wire: WireMode,
    tls: bool,
) -> NodeConfig {
    write_0600_bytes(
        &id_file,
        format!("{}:{}\n", bundle.uuid(), key.to_pkcs8_hex().as_str()).as_bytes(),
    );
    let mut up = cert_ep(up_wire, tls);
    let mut down = cert_ep(down_wire, tls);
    undertow_node::fleet::apply_bundle_to_endpoints(
        bundle,
        &mut up,
        &mut down,
        vec![root_pk],
        None,
        false,
    );
    let mut cfg = NodeConfig::basic(mode, up, down);
    cfg.id_file = Some(id_file);
    cfg.heartbeat_timeout_secs = 15;
    cfg
}

async fn start_cert_server(
    dir: &TestDir,
    wire: WireMode,
    tls: bool,
) -> (Controller, [u8; 32], String) {
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    cfg.wire_mode = wire;
    cfg.tls_enable = tls;
    cfg.domain = "localhost".into();
    cfg.identity_file = Some(dir.join("root.id"));
    cfg.revocation_file = Some(dir.join("revocations.json"));
    cfg.fleet_state_file = Some(dir.join("fleet_state.json"));
    cfg.fleet_enabled = true;
    cfg.require_cert = true;
    cfg.allow_legacy_psk = false;
    let ctrl = Controller::start(cfg).await.expect("start cert server");
    let pk = undertow_transport::parse_ed25519_pubkey_hex(&ctrl.server_pubkey_hex()).unwrap();
    let addr = ctrl.local_addr().unwrap().to_string();
    (ctrl, pk, addr)
}

async fn run_cert_full_feature_case(tag: &str, wire: WireMode, tls: bool) {
    common::init_test_tracing();
    let dir = TestDir::new(tag);
    let (ctrl, root_pk, srv_addr) = start_cert_server(&dir, wire, tls).await;
    let fleet = ctrl.fleet_registry_handle().unwrap();
    let key = IdentityKeyPair::generate().unwrap();
    let bundle = fleet
        .issue_cert(
            key.public_key_bytes(),
            vec!["relay".into()],
            Some(3600),
            None,
        )
        .unwrap();

    let ncfg = cert_node_config(
        &bundle,
        &key,
        root_pk,
        dir.join("node.id"),
        NodeMode::Active {
            connect_addr: srv_addr,
            reconnect_secs: 3,
        },
        wire,
        wire,
        tls,
    );
    let uuid = bundle.uuid().to_string();
    let node = spawn_node(ncfg).await.unwrap();

    timeout(Duration::from_secs(15), async {
        loop {
            if ctrl.node_id_by_uuid(&uuid).is_some()
                && ctrl.has_e2e_session(&uuid)
                && ctrl
                    .topology_snapshot()
                    .iter_nodes()
                    .any(|n| n.uuid == uuid && !n.current_hostname.is_empty())
            {
                return;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("node not online in {tag}"));

    // 1. Interactive shell roundtrip through cert E2E session.
    let sh = timeout(Duration::from_secs(10), ctrl.shell_start(&uuid))
        .await
        .expect("shell timeout")
        .expect("shell_start");
    sh.send_line("echo V3CERT_SHELL_OK_2468").await.unwrap();
    collect_session_until(&sh, "V3CERT_SHELL_OK_2468", Duration::from_secs(15))
        .await
        .expect("shell marker");
    sh.send_line("exit").await.unwrap();
    expect_session_exit(&sh, Duration::from_secs(15))
        .await
        .unwrap();
    sh.close().await;

    // 2. Forward tunnel TCP echo.
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let fwd_local = ctrl
        .forward_start(&uuid, "127.0.0.1:0", &echo_addr.to_string())
        .await
        .expect("forward_start");
    {
        let mut tcp = timeout(
            Duration::from_secs(8),
            tokio::net::TcpStream::connect(fwd_local),
        )
        .await
        .unwrap()
        .unwrap();
        tcp.write_all(b"fwd-cert-123").await.unwrap();
        let mut buf = [0u8; 12];
        timeout(Duration::from_secs(8), tcp.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"fwd-cert-123");
    }
    let choice = ctrl.forward_info(&uuid)[0].choice;
    ctrl.forward_stop(&uuid, choice).await.unwrap();

    // 3. SOCKS5 TCP echo.
    let socks = ctrl
        .socks_start(&uuid, "127.0.0.1:0", "", "")
        .await
        .unwrap();
    {
        let mut s = timeout(
            Duration::from_secs(8),
            socks5_tcp_connect(
                socks,
                None,
                SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        s.write_all(b"socks-cert-456").await.unwrap();
        let mut b = [0u8; 14];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"socks-cert-456");
    }
    ctrl.socks_stop(&uuid).await.unwrap();

    // 4. File upload & download with SHA-256 verification (inside file_root sandbox).
    let share_dir = dir.join("share");
    std::fs::create_dir_all(&share_dir).unwrap();
    // Note: node config file_root wasn't set above -> default unrestricted allowed on local test dir.
    let data: Vec<u8> = (0..300_000usize)
        .map(|i| ((i * 37 + 11) % 256) as u8)
        .collect();
    let local_src = dir.join("src.bin");
    std::fs::write(&local_src, &data).unwrap();
    let remote_dst = share_dir.join("dst.bin");
    let expected_hash = sha256_hex_file(&local_src);

    timeout(
        Duration::from_secs(20),
        ctrl.upload(
            &uuid,
            local_src.to_str().unwrap(),
            remote_dst.to_str().unwrap(),
        ),
    )
    .await
    .expect("upload timeout")
    .expect("upload");
    wait_file_hash(&remote_dst, &expected_hash, Duration::from_secs(10)).await;

    let local_dl = dir.join("downloaded.bin");
    timeout(
        Duration::from_secs(20),
        ctrl.download(
            &uuid,
            remote_dst.to_str().unwrap(),
            local_dl.to_str().unwrap(),
        ),
    )
    .await
    .expect("download timeout")
    .expect("download");
    assert_eq!(
        sha256_hex_file(&local_dl),
        expected_hash,
        "download SHA256 mismatch in {tag}"
    );

    node.shutdown();
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn cert_matrix_raw_plain() {
    run_cert_full_feature_case("m-raw", WireMode::Raw, false).await;
}

#[tokio::test]
async fn cert_matrix_raw_tls() {
    run_cert_full_feature_case("m-raw-tls", WireMode::Raw, true).await;
}

#[tokio::test]
async fn cert_matrix_ws_plain() {
    run_cert_full_feature_case("m-ws", WireMode::Ws, false).await;
}

#[tokio::test]
async fn cert_matrix_ws_tls() {
    run_cert_full_feature_case("m-wss", WireMode::Ws, true).await;
}

#[tokio::test]
async fn cert_matrix_http_plain() {
    run_cert_full_feature_case("m-http", WireMode::Http, false).await;
}

#[tokio::test]
async fn cert_matrix_http_tls() {
    run_cert_full_feature_case("m-http-tls", WireMode::Http, true).await;
}

#[tokio::test]
async fn cert_matrix_quic() {
    run_cert_full_feature_case("m-quic", WireMode::Quic, true).await;
}

#[tokio::test]
async fn relay_edge_role_template_locks_shell_and_file_but_keeps_tunnels() {
    let dir = TestDir::new("role-edge");
    let secret_file = dir.join("sec");
    write_0600_bytes(&secret_file, b"role-secret\n");

    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "role-secret",
    );
    scfg.heartbeat = true;
    let ctrl = Controller::start(scfg).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap().to_string();

    let raw: Vec<std::ffi::OsString> = [
        "undertow-node".to_string(),
        "-c".into(),
        srv_addr.clone(),
        "--secret-file".into(),
        secret_file.to_string_lossy().into_owned(),
        "--role-template".into(),
        "relay-edge".into(),
        "--reconnect".into(),
        "2".into(),
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();

    let loaded = undertow_node::cli::parse_loaded_args(raw).unwrap();
    assert_eq!(loaded.args.role_template.as_deref(), Some("relay-edge"));
    let cfg =
        undertow_node::runner::build_node_config(loaded.args, loaded.toml_cfg, &loaded.explicit)
            .await
            .expect("build node config from role template");
    assert!(cfg.sandbox.disable_shell, "relay-edge disables shell");
    assert!(cfg.sandbox.disable_file, "relay-edge disables file");
    let _ = &cfg.sandbox.disable_ssh;

    let node = spawn_node(cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| {
        t.iter_nodes().any(|n| !n.current_hostname.is_empty())
    })
    .await
    .unwrap();
    let uuid = node.uuid();

    assert!(
        ctrl.shell_start(&uuid).await.is_err(),
        "shell must be rejected by relay-edge"
    );

    let src = dir.join("f.txt");
    std::fs::write(&src, b"hello").unwrap();
    assert!(
        ctrl.upload(
            &uuid,
            src.to_str().unwrap(),
            dir.join("out.txt").to_str().unwrap()
        )
        .await
        .is_err(),
        "upload must be rejected by relay-edge"
    );

    // Network tunnel still works on relay-edge.
    let (echo_addr, _e) = start_tcp_echo_server().await;
    let socks = ctrl
        .socks_start(&uuid, "127.0.0.1:0", "", "")
        .await
        .unwrap();
    let mut s = socks5_tcp_connect(
        socks,
        None,
        SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
    )
    .await
    .unwrap();
    s.write_all(b"edge-tunnel-ok").await.unwrap();
    let mut b = [0u8; 14];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"edge-tunnel-ok");

    node.shutdown();
    ctrl.shutdown();
}

#[test]
fn staging_suffix_validation_rules() {
    assert!(undertow_core::validate_staging_suffix(".part").is_ok());
    assert!(undertow_core::validate_staging_suffix(".cache_01-x").is_ok());
    for bad in ["", ".", "..", "part", ".a/b", "../escape", ".a..b", ".a\\b"] {
        assert!(
            undertow_core::validate_staging_suffix(bad).is_err(),
            "should reject invalid suffix {bad:?}"
        );
    }
    let p =
        undertow_core::staging_part_path_with(std::path::Path::new("/tmp/out.bin"), ".partcache");
    assert_eq!(p.to_string_lossy(), "/tmp/out.bin.partcache");
}

#[tokio::test]
async fn multi_gateway_failover_skips_dead_and_rogue_servers() {
    let dir = TestDir::new("failover-gw");
    // Good controller (cert-only) and rogue controller (different root, cert-only).
    let (good_ctrl, good_root_pk, good_addr) = start_cert_server(&dir, WireMode::Raw, false).await;

    let rogue_dir = dir.join("rogue");
    std::fs::create_dir_all(&rogue_dir).unwrap();
    let mut rcfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    rcfg.identity_file = Some(rogue_dir.join("rogue_root.id"));
    rcfg.revocation_file = Some(rogue_dir.join("revocations.json"));
    rcfg.fleet_state_file = Some(rogue_dir.join("fleet_state.json"));
    rcfg.fleet_enabled = true;
    rcfg.require_cert = true;
    rcfg.allow_legacy_psk = false;
    let rogue_ctrl = Controller::start(rcfg).await.unwrap();
    let rogue_addr = rogue_ctrl.local_addr().unwrap().to_string();

    // Dead primary port (nothing listening).
    let dead_port = common::free_port();
    let dead_addr = format!("127.0.0.1:{dead_port}");

    let key = IdentityKeyPair::generate().unwrap();
    let good_bundle = good_ctrl
        .fleet_registry_handle()
        .unwrap()
        .issue_cert(
            key.public_key_bytes(),
            vec!["relay".into()],
            Some(3600),
            None,
        )
        .unwrap();
    let bundle_for_nodes: &NodeIdentityBundle = &good_bundle;

    // Build node upstream with connect_endpoints = [dead, rogue, good]; trust_roots ONLY [good_root_pk].
    let mut up = cert_ep(WireMode::Raw, false);
    let mut down = cert_ep(WireMode::Raw, false);
    undertow_node::fleet::apply_bundle_to_endpoints(
        bundle_for_nodes,
        &mut up,
        &mut down,
        vec![good_root_pk],
        None,
        false,
    );
    up.reconnect_backoff_max_secs = 1; // fast jittered retry for test
    up.connect_endpoints = vec![rogue_addr.clone(), good_addr.clone()];

    let id_file = dir.join("n.id");
    write_0600_bytes(
        &id_file,
        format!("{}:{}\n", good_bundle.uuid(), key.to_pkcs8_hex().as_str()).as_bytes(),
    );
    let mut ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: dead_addr.clone(),
            reconnect_secs: 1,
        },
        up,
        down,
    );
    ncfg.id_file = Some(id_file);
    ncfg.server_pubkey = Some(good_root_pk);

    let node = spawn_node(ncfg).await.unwrap();

    // Node must connect to good_addr, skipping dead primary and rejecting rogue key.
    timeout(Duration::from_secs(15), async {
        loop {
            if good_ctrl.node_id_by_uuid(good_bundle.uuid()).is_some()
                && good_ctrl.has_e2e_session(good_bundle.uuid())
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("node fails over to good gateway");

    assert_eq!(node.uuid(), good_bundle.uuid());
    assert!(
        rogue_ctrl.topology_snapshot().iter_nodes().next().is_none(),
        "rogue server must NEVER register a node pinned to another root"
    );

    node.shutdown();
    rogue_ctrl.shutdown();
    good_ctrl.shutdown();
}
