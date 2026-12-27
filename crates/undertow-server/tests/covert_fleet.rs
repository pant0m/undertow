mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{free_port, socks5_tcp_connect, start_tcp_echo_server, SocksTarget, TestDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_protocol::fleet::NodeIdentityBundle;
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::{EndpointConfig, WireMode};
use undertow_transport::profile::{
    DecoyConfig, DecoyKind, PaddingConfig, ProfileAuthKind, WireProfile,
};
use undertow_transport::IdentityKeyPair;

fn cert_ep_tls(wire: WireMode, tls: bool) -> EndpointConfig {
    EndpointConfig {
        wire_mode: wire,
        tls_enable: tls,
        domain: "cdn.example.test".into(),
        secret: String::new(),
        ..Default::default()
    }
}

fn node_with_bundle_and_profile(
    bundle: &NodeIdentityBundle,
    id_file: PathBuf,
    root_pk: [u8; 32],
    mode: NodeMode,
    profile: WireProfile,
    tls: bool,
) -> NodeConfig {
    let mut up = cert_ep_tls(WireMode::Ws, tls);
    let mut down = cert_ep_tls(WireMode::Ws, tls);
    undertow_node::fleet::apply_bundle_to_endpoints(
        bundle,
        &mut up,
        &mut down,
        vec![root_pk],
        None,
        false,
    );
    undertow_node::fleet::apply_profile_to_endpoints(&mut up, &mut down, profile, false).unwrap();
    up.tls_enable = tls;
    down.tls_enable = tls;
    let mut cfg = NodeConfig::basic(mode, up, down);
    cfg.id_file = Some(id_file);
    cfg.heartbeat_timeout_secs = 8;
    cfg
}

fn write_private_file_0600(path: &PathBuf, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

async fn wait_online(ctrl: &Controller, uuid: &str) {
    timeout(Duration::from_secs(12), async {
        loop {
            if ctrl.node_id_by_uuid(uuid).is_some() && ctrl.has_e2e_session(uuid) {
                return;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("node {uuid} not online over covert profile"));
}

async fn run_covert_case(tag: &str, kind: ProfileAuthKind, use_tls: bool, use_padding: bool) {
    common::init_test_tracing();
    let dir = TestDir::new(tag);
    let mut profile = WireProfile {
        name: format!("prof-{tag}"),
        host: "cdn.example.test".into(),
        path: format!("/api/v2/stream-{tag}"),
        auth_kind: kind,
        auth_name: Some("sid".into()),
        subprotocol_value: Some("chat".into()),
        headers: Default::default(),
        decoy: DecoyConfig {
            kind: DecoyKind::Static,
            upstream: None,
            root: None,
        },
        padding: if use_padding {
            PaddingConfig {
                buckets: vec![512, 2048, 8192, 32768],
                max_pad: 128,
                jitter_ms: 0,
            }
        } else {
            PaddingConfig::default()
        },
        tls_webpki: false,
        ..Default::default()
    };
    profile
        .headers
        .insert("User-Agent".into(), "Mozilla/5.0 (Macintosh)".into());
    profile.validate().unwrap();

    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    scfg.identity_file = Some(dir.join("root.id"));
    scfg.revocation_file = Some(dir.join("revocations.json"));
    scfg.fleet_state_file = Some(dir.join("fleet_state.json"));
    scfg.fleet_enabled = true;
    scfg.require_cert = true;
    scfg.allow_legacy_psk = false;
    scfg.tls_enable = use_tls;
    scfg.domain = "cdn.example.test".into();
    scfg.wire_mode = WireMode::Ws;
    scfg.wire_profile = Some(profile.clone());

    let ctrl = Controller::start(scfg)
        .await
        .expect("start covert controller");
    let root_pk = undertow_transport::parse_ed25519_pubkey_hex(&ctrl.server_pubkey_hex()).unwrap();
    let srv_addr = ctrl.local_addr().unwrap().to_string();
    let fleet = ctrl.fleet_registry_handle().unwrap();

    let k1 = IdentityKeyPair::generate().unwrap();
    let k2 = IdentityKeyPair::generate().unwrap();
    let b1 = fleet
        .issue_cert(k1.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();
    let b2 = fleet
        .issue_cert(k2.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();

    let n1_id = dir.join("n1.id");
    let n2_id = dir.join("n2.id");
    write_private_file_0600(
        &n1_id,
        format!("{}:{}\n", b1.uuid(), k1.to_pkcs8_hex().as_str()).as_bytes(),
    );
    write_private_file_0600(
        &n2_id,
        format!("{}:{}\n", b2.uuid(), k2.to_pkcs8_hex().as_str()).as_bytes(),
    );

    let n1_cfg = node_with_bundle_and_profile(
        &b1,
        n1_id,
        root_pk,
        NodeMode::Active {
            connect_addr: srv_addr,
            reconnect_secs: 2,
        },
        profile.clone(),
        use_tls,
    );
    let n1 = spawn_node(n1_cfg).await.unwrap();
    wait_online(&ctrl, b1.uuid()).await;

    // N0's downstream listener ALSO uses covert WireProfile (node-to-node covert hop).
    let mut child_port = 0u16;
    for _ in 0..15 {
        let p = free_port();
        if ctrl
            .listen(b1.uuid(), 0, &format!("127.0.0.1:{p}"))
            .await
            .is_ok()
        {
            child_port = p;
            break;
        }
    }
    assert_ne!(child_port, 0, "failed to bind covert downstream listener");

    let n2_cfg = node_with_bundle_and_profile(
        &b2,
        n2_id,
        root_pk,
        NodeMode::Active {
            connect_addr: format!("127.0.0.1:{child_port}"),
            reconnect_secs: 2,
        },
        profile.clone(),
        use_tls,
    );
    let n2 = spawn_node(n2_cfg).await.unwrap();
    wait_online(&ctrl, b2.uuid()).await;

    // End-to-end SOCKS5 TCP through N1 -> N2 over covert WS links.
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let socks = ctrl
        .socks_start(b2.uuid(), "127.0.0.1:0", "", "")
        .await
        .unwrap();
    let mut s = timeout(
        Duration::from_secs(10),
        socks5_tcp_connect(
            socks,
            None,
            SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let payload = b"covert-tunnel-e2e-payload";
    s.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, payload);

    ctrl.socks_stop(b2.uuid()).await.unwrap();
    n2.shutdown();
    n1.shutdown();
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn covert_cookie_profile_multihop_and_socks() {
    run_covert_case("cookie", ProfileAuthKind::Cookie, false, false).await;
}

#[tokio::test]
async fn covert_bearer_profile_multihop_and_socks() {
    run_covert_case("bearer", ProfileAuthKind::Bearer, false, false).await;
}

#[tokio::test]
async fn covert_subprotocol_tls_and_padding_multihop() {
    run_covert_case("subproto-tls-pad", ProfileAuthKind::Subprotocol, true, true).await;
}

#[tokio::test]
async fn webpki_tls_rejects_self_signed_and_scans_get_decoy_or_close() {
    // Start TLS covert server with self-signed cert and static decoy.
    let dir = TestDir::new("webpki-neg");
    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "",
    );
    scfg.identity_file = Some(dir.join("root.id"));
    scfg.fleet_state_file = Some(dir.join("fleet_state.json"));
    scfg.fleet_enabled = true;
    scfg.require_cert = true;
    scfg.allow_legacy_psk = false;
    scfg.tls_enable = true;
    scfg.domain = "cdn.example.test".into();
    scfg.wire_mode = WireMode::Ws;

    let profile = WireProfile {
        host: "cdn.example.test".into(),
        path: "/api/events".into(),
        decoy: DecoyConfig {
            kind: DecoyKind::Static,
            upstream: None,
            root: None,
        },
        ..Default::default()
    };
    scfg.wire_profile = Some(profile.clone());
    let ctrl = Controller::start(scfg).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap();

    // Non-authenticated HTTP over a real (self-signed) TLS session reaches HTTP cover -> decoy 200!
    let tls_client_cfg =
        undertow_transport::tls::build_client_tls_config(None, &[b"http/1.1"]).unwrap();
    let tcp_probe = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
    let mut tls_probe =
        undertow_transport::tls::wrap_tls_client(tcp_probe, tls_client_cfg, "cdn.example.test")
            .await
            .expect("self-signed TLS handshake accepted by non-webpki config");
    tls_probe
        .write_all(b"GET / HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    let _ = timeout(Duration::from_secs(3), tls_probe.read_to_end(&mut resp)).await;
    assert!(
        String::from_utf8_lossy(&resp).contains("200 OK"),
        "unauthenticated HTTP over TLS on covert port must return decoy 200, got {}",
        String::from_utf8_lossy(&resp)
    );

    // WebPKI client connecting directly to self-signed TLS listener must fail closed (cert chain error).
    let mut webpki_ep = cert_ep_tls(WireMode::Ws, true);
    webpki_ep.tls_webpki = true;
    webpki_ep.domain = "cdn.example.test".into();
    webpki_ep.handshake_auth.local_identity = Some(IdentityKeyPair::generate().unwrap());
    let pk = IdentityKeyPair::generate().unwrap();
    let root = IdentityKeyPair::generate().unwrap();
    let cert = undertow_protocol::fleet::NodeCertV1::issue(
        &root,
        1,
        "abcdef0123",
        pk.public_key_bytes(),
        vec!["relay".into()],
        3600,
        undertow_protocol::fleet::now_unix_secs(),
    )
    .unwrap();
    webpki_ep.handshake_auth.local_cert = Some(cert);
    webpki_ep.handshake_auth.trust_roots = vec![root.public_key_bytes()];

    let res = timeout(
        Duration::from_secs(5),
        webpki_ep.connect(&srv_addr.to_string(), "init000000", None),
    )
    .await
    .expect("webpki connect should return promptly");
    assert!(
        res.is_err(),
        "WebPKI client must reject self-signed certificate"
    );

    // Non-TLS plaintext HTTP scanner to TLS listener: TLS handshake fails; no 101 upgrade leak.
    let plain_bytes = timeout(Duration::from_secs(2), async {
        let mut p = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        p.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut b = [0u8; 256];
        match p.read(&mut b).await {
            Ok(n) => b[..n].to_vec(),
            Err(_) => Vec::new(),
        }
    })
    .await
    .unwrap_or_default();
    assert!(!String::from_utf8_lossy(&plain_bytes).contains("101 Switching"));

    assert!(
        ctrl.topology_snapshot().root_uuids().is_empty(),
        "no rogue node may join covert TLS server"
    );
    ctrl.shutdown();
}
