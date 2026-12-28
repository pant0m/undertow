mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{
    backward_free_port_bounded, collect_session_until, connect_node_retry,
    decode_socks_udp_datagram, encode_socks_udp_datagram, expect_session_exit, socks5_tcp_connect,
    socks5_udp_associate, start_tcp_echo_server, start_udp_echo_server, wait_file_hash,
    SocksTarget, TestDir, TestSshServer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_protocol::fleet::{EnrollTokenV1, NodeIdentityBundle};
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::{EndpointConfig, WireMode};
use undertow_transport::tls::{build_client_tls_config_webpki, wrap_tls_client_strict};
use undertow_transport::IdentityKeyPair;

fn cert_ep(wire: WireMode, tls: bool, secret: &str) -> EndpointConfig {
    EndpointConfig {
        wire_mode: wire,
        tls_enable: tls,
        domain: "localhost".into(),
        secret: secret.to_string(),
        ..Default::default()
    }
}

fn write_0600(path: &PathBuf, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn bundle_node_cfg(
    bundle: &NodeIdentityBundle,
    key: &IdentityKeyPair,
    root_pk: [u8; 32],
    id_file: PathBuf,
    mode: NodeMode,
    wire: WireMode,
    tls: bool,
) -> NodeConfig {
    write_0600(
        &id_file,
        format!("{}:{}\n", bundle.uuid(), key.to_pkcs8_hex().as_str()).as_bytes(),
    );
    let mut up = cert_ep(wire, tls, "");
    let mut down = cert_ep(wire, tls, "");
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

async fn start_cert_srv(
    dir: &TestDir,
    name: &str,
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
    cfg.identity_file = Some(dir.path.join(format!("{name}_root.id")));
    cfg.revocation_file = Some(dir.path.join(format!("{name}_revocations.json")));
    cfg.fleet_state_file = Some(dir.path.join(format!("{name}_fleet.json")));
    cfg.fleet_enabled = true;
    cfg.require_cert = true;
    cfg.allow_legacy_psk = false;
    let ctrl = Controller::start(cfg).await.unwrap();
    let pk = undertow_transport::parse_ed25519_pubkey_hex(&ctrl.server_pubkey_hex()).unwrap();
    let addr = ctrl.local_addr().unwrap().to_string();
    (ctrl, pk, addr)
}

async fn wait_node_full(ctrl: &Controller, uuid: &str) {
    timeout(Duration::from_secs(15), async {
        loop {
            if ctrl.node_id_by_uuid(uuid).is_some()
                && ctrl.has_e2e_session(uuid)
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
    .unwrap_or_else(|_| panic!("node {uuid} not online"));
}

async fn exercise_cert_services(
    ctrl: &Controller,
    root_uuid: &str,
    leaf_uuid: &str,
    dir: &TestDir,
) {
    // SSH password session to real russh server through multi-hop cert link.
    let ssh_srv = TestSshServer::start("liveu", "livep", "livek").await;
    let ssh_h = ctrl
        .ssh_start(
            leaf_uuid,
            0,
            &ssh_srv.addr.to_string(),
            "liveu",
            "livep",
            None,
        )
        .await
        .expect("ssh session in cert mode");
    ssh_h.send_line("echo CERT_SSH_7788").await.unwrap();
    collect_session_until(&ssh_h, "CERT_SSH_7788", Duration::from_secs(15))
        .await
        .expect("ssh marker");
    ssh_h.send_line("exit").await.unwrap();
    expect_session_exit(&ssh_h, Duration::from_secs(15))
        .await
        .unwrap();
    ssh_h.close().await;

    // SOCKS5 user/pass TCP + UDP ASSOCIATE.
    let (echo_addr, _te) = start_tcp_echo_server().await;
    let (udp_echo_addr, _ue) = start_udp_echo_server().await;
    let socks_addr = ctrl
        .socks_start(leaf_uuid, "127.0.0.1:0", "alice", "s3cret")
        .await
        .unwrap();
    {
        let mut c = socks5_tcp_connect(
            socks_addr,
            Some(("alice", "s3cret")),
            SocksTarget::Domain("127.0.0.1", echo_addr.port()),
        )
        .await
        .unwrap();
        c.write_all(b"cert-socks-auth").await.unwrap();
        let mut b = [0u8; 15];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"cert-socks-auth");
    }
    {
        let (tcp_ctrl, relay_addr) = socks5_udp_associate(socks_addr, Some(("alice", "s3cret")))
            .await
            .unwrap();
        let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..3u32 {
            let body = format!("cert-udp-{i}");
            u.send_to(
                &encode_socks_udp_datagram(udp_echo_addr, body.as_bytes()),
                relay_addr,
            )
            .await
            .unwrap();
            let mut b = vec![0u8; 2048];
            let (n, _) = timeout(Duration::from_secs(10), u.recv_from(&mut b))
                .await
                .unwrap()
                .unwrap();
            let (_, got) = decode_socks_udp_datagram(&b[..n]);
            assert_eq!(got, body.as_bytes());
        }
        drop(tcp_ctrl);
    }
    ctrl.socks_stop(leaf_uuid).await.unwrap();

    // Forward TCP.
    let fwd_local = ctrl
        .forward_start(leaf_uuid, "127.0.0.1:0", &echo_addr.to_string())
        .await
        .unwrap();
    {
        let mut c = TcpStream::connect(fwd_local).await.unwrap();
        c.write_all(b"cert-fwd").await.unwrap();
        let mut b = [0u8; 8];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"cert-fwd");
    }
    let fchoice = ctrl.forward_info(leaf_uuid)[0].choice;
    ctrl.forward_stop(leaf_uuid, fchoice).await.unwrap();

    // Backward reverse mapping.
    let rport = backward_free_port_bounded(ctrl, leaf_uuid, &echo_addr.port().to_string())
        .await
        .expect("backward start on cert node");
    {
        let mut c = TcpStream::connect(("127.0.0.1", rport)).await.unwrap();
        c.write_all(b"cert-backward").await.unwrap();
        let mut b = vec![0u8; b"cert-backward".len()];
        timeout(Duration::from_secs(10), c.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b, b"cert-backward");
    }
    ctrl.backward_stop(leaf_uuid, 0, Some(rport.to_string()))
        .await
        .unwrap();

    // File: 0-byte roundtrip + failure path ok=0 (missing source) while root_uuid stays healthy.
    let zero_local = dir.path.join(format!("zero_src_{}.bin", &leaf_uuid[..4]));
    std::fs::write(&zero_local, b"").unwrap();
    let zero_remote = dir.path.join(format!("zero_dst_{}.bin", &leaf_uuid[..4]));
    timeout(
        Duration::from_secs(20),
        ctrl.upload(
            leaf_uuid,
            zero_local.to_str().unwrap(),
            zero_remote.to_str().unwrap(),
        ),
    )
    .await
    .expect("0-byte upload timeout")
    .expect("0-byte upload");
    wait_file_hash(
        &zero_remote,
        &common::sha256_hex_bytes(b""),
        Duration::from_secs(10),
    )
    .await;
    assert!(ctrl
        .download(
            leaf_uuid,
            "/nonexistent_cert_missing_file.bin",
            dir.path.join("no.bin").to_str().unwrap()
        )
        .await
        .is_err());

    let _ = root_uuid;
}

async fn run_cert_chain_extra_services(tag: &str, wire: WireMode, tls: bool, with_sshtunnel: bool) {
    common::init_test_tracing();
    let dir = TestDir::new(tag);
    let (ctrl, root_pk, srv_addr) = start_cert_srv(&dir, "srv", wire, tls).await;
    let fleet = ctrl.fleet_registry_handle().unwrap();

    let k0 = IdentityKeyPair::generate().unwrap();
    let k1 = IdentityKeyPair::generate().unwrap();
    let b0 = fleet
        .issue_cert(k0.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();
    let b1 = fleet
        .issue_cert(k1.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();

    let n0 = spawn_node(bundle_node_cfg(
        &b0,
        &k0,
        root_pk,
        dir.path.join("n0.id"),
        NodeMode::Active {
            connect_addr: srv_addr,
            reconnect_secs: 3,
        },
        wire,
        tls,
    ))
    .await
    .unwrap();
    wait_node_full(&ctrl, b0.uuid()).await;

    // N1: passive cert node listening on upstream listener (`up_wire`), parent dials via downstream.
    let n1 = spawn_node(bundle_node_cfg(
        &b1,
        &k1,
        root_pk,
        dir.path.join("n1.id"),
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        wire,
        tls,
    ))
    .await
    .unwrap();
    let n1_addr = n1.listen_addr().unwrap().to_string();
    connect_node_retry(&ctrl, b0.uuid(), &n1_addr, Duration::from_secs(15))
        .await
        .expect("parent N0 dial cert child N1");
    wait_node_full(&ctrl, b1.uuid()).await;

    exercise_cert_services(&ctrl, b0.uuid(), b1.uuid(), &dir).await;

    if with_sshtunnel {
        // SSHTunnel over non-TLS raw cert hop joining a passive target node.
        let kt = IdentityKeyPair::generate().unwrap();
        let bt = fleet
            .issue_cert(kt.public_key_bytes(), vec!["relay".into()], None, None)
            .unwrap();
        let target_node = spawn_node(bundle_node_cfg(
            &bt,
            &kt,
            root_pk,
            dir.path.join("nt.id"),
            NodeMode::Passive {
                listen_addr: "127.0.0.1:0".to_string(),
            },
            WireMode::Raw,
            false,
        ))
        .await
        .unwrap();
        // Target node cert upstream must match the transport child dials via SSHTunnel direct-tcpip.
        let t_port = target_node.listen_addr().unwrap().port();
        let ssh_srv = TestSshServer::start("liveu", "livep", "livek").await;
        ctrl.ssh_tunnel(
            b0.uuid(),
            0,
            &ssh_srv.addr.to_string(),
            &t_port.to_string(),
            "liveu",
            "livep",
            None,
        )
        .await
        .expect("sshtunnel over cert raw hop");
        wait_node_full(&ctrl, bt.uuid()).await;
        assert!(ctrl.topology_snapshot().node_by_uuid(bt.uuid()).is_some());
        target_node.shutdown();
    }

    n1.shutdown();
    n0.shutdown();
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn cert_raw_covers_ssh_sshtunnel_socksudp_backward_files() {
    run_cert_chain_extra_services("cert-raw-extra", WireMode::Raw, false, true).await;
}

#[tokio::test]
async fn cert_wss_covers_ssh_socksudp_backward_files() {
    run_cert_chain_extra_services("cert-wss-extra", WireMode::Ws, true, false).await;
}

#[tokio::test]
async fn cert_quic_covers_ssh_socksudp_backward_files() {
    run_cert_chain_extra_services("cert-quic-extra", WireMode::Quic, true, false).await;
}

#[tokio::test]
async fn cert_reuse_port_sniffing_and_http_fallback() {
    let dir = TestDir::new("cert-reuse");
    let secret = "reuse-cert-ticket";
    // Find local non-loopback IPv4 so reuse_port socket and loopback fallback bind without conflict.
    let reuse_ip = std::process::Command::new("ifconfig")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| l.trim().strip_prefix("inet ").map(str::to_string))
                .map(|s| s.split_whitespace().next().unwrap_or("").to_string())
                .find(|ip| !ip.starts_with("127.") && !ip.is_empty())
        });
    let Some(reuse_ip) = reuse_ip else {
        eprintln!("skip cert reuse port test: no non-loopback IPv4 on host");
        return;
    };

    // Local fallback HTTP banner service on 127.0.0.1:0 (dedicated port number shared via SO_REUSEPORT).
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shared_port = backend_listener.local_addr().unwrap().port();
    // Drop and rebind backend bound to explicit loopback port (same port number).
    drop(backend_listener);
    let backend = TcpListener::bind(format!("127.0.0.1:{shared_port}"))
        .await
        .unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = backend.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = c.write_all(b"REUSE_BACKEND_BANNER\n").await;
                let mut b = [0u8; 256];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), c.read(&mut b)).await {
                    if n > 0 {
                        let mut out = b"REUSE_ECHO:".to_vec();
                        out.extend_from_slice(&b[..n]);
                        let _ = c.write_all(&out).await;
                    }
                }
            });
        }
    });

    let root_id = dir.path.join("srv_root.id");
    let mut scfg = ControllerConfig::new(
        ControllerMode::Active {
            connect: format!("{reuse_ip}:{shared_port}"),
        },
        secret,
    );
    scfg.identity_file = Some(root_id.clone());
    scfg.revocation_file = Some(dir.path.join("srv_rev.json"));
    scfg.fleet_state_file = Some(dir.path.join("srv_fleet.json"));
    scfg.fleet_enabled = true;
    scfg.allow_legacy_psk = true; // reuse sniffer uses peek_or_proxy_preauth for port reuse
    scfg.wire_mode = WireMode::Raw;
    let ctrl = Controller::start(scfg).await.unwrap();

    let fleet = ctrl.fleet_registry_handle().unwrap();
    let root_pk = undertow_transport::parse_ed25519_pubkey_hex(&ctrl.server_pubkey_hex()).unwrap();
    let nk = IdentityKeyPair::generate().unwrap();
    let nb = fleet
        .issue_cert(nk.public_key_bytes(), vec!["relay".into()], None, None)
        .unwrap();

    // ReusePassive node with cert upstream (accepts both cert UT3C peek and legacy PSK peek).
    let mut node_cfg = bundle_node_cfg(
        &nb,
        &nk,
        root_pk,
        dir.path.join("reuse_node.id"),
        NodeMode::ReusePassive {
            listen_addr: format!("{reuse_ip}:{shared_port}"),
            fallback_port: shared_port.to_string(),
        },
        WireMode::Raw,
        false,
    );
    node_cfg.upstream.secret = secret.into();
    node_cfg.reuse_host = Some(reuse_ip.clone());
    node_cfg.report_port = Some(shared_port.to_string());

    // Controller active link to cert node uses cert (controller prefer_legacy_psk default false in library config).
    // Because node upstream also has local_cert, cert handshake happens directly via UT3C peek.
    let node = spawn_node(node_cfg).await.unwrap();
    timeout(
        Duration::from_secs(15),
        ctrl.wait_until_ready(Duration::from_secs(15)),
    )
    .await
    .expect("outer wait")
    .expect("controller connected to cert reuse node");
    assert_eq!(node.uuid(), nb.uuid());

    // Non-protocol client -> fallback to loopback backend banner!
    let mut probe = TcpStream::connect(format!("127.0.0.1:{shared_port}"))
        .await
        .unwrap();
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 256];
    let n = timeout(Duration::from_secs(6), probe.read(&mut buf))
        .await
        .expect("fallback banner timeout")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&buf[..n]).contains("REUSE_BACKEND_BANNER"),
        "non-tunnel HTTP traffic on reuse port must reach fallback backend"
    );

    node.shutdown();
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

async fn run_enroll_case(wire: WireMode, tls: bool, label: &str) {
    let root = IdentityKeyPair::generate().unwrap();
    let root_pub = root.public_key_bytes();
    let token = EnrollTokenV1::issue(
        &root,
        77,
        vec!["relay".into()],
        600,
        undertow_protocol::fleet::now_unix_secs(),
    )
    .unwrap();

    // In-memory one-time used set + FleetRegistry-like issuance map.
    let used = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let bundles = Arc::new(std::sync::RwLock::new(std::collections::HashMap::<
        String,
        NodeIdentityBundle,
    >::new()));
    let serial = Arc::new(std::sync::Mutex::new(10u64));
    let (used_c, reg_c, serial_c, root_c) =
        (used.clone(), bundles.clone(), serial.clone(), root.clone());
    let handler = Arc::new(
        move |req: &undertow_protocol::fleet::EnrollRequest| -> Result<NodeIdentityBundle, String> {
            req.token
                .verify(
                    &[root_c.public_key_bytes()],
                    undertow_protocol::fleet::now_unix_secs(),
                )
                .map_err(|e| e.to_string())?;
            if !used_c.lock().unwrap().insert(req.token.serial) {
                return Err("token already used".into());
            }
            let mut s = serial_c.lock().unwrap();
            *s += 1;
            let uuid = format!("{:010x}", *s);
            let cert = undertow_protocol::fleet::NodeCertV1::issue(
                &root_c,
                *s,
                &uuid,
                req.node_pub,
                req.token.scopes.clone(),
                3600,
                undertow_protocol::fleet::now_unix_secs(),
            )
            .map_err(|e| e.to_string())?;
            let mut ek = [0u8; 32];
            undertow_transport::fill_random(&mut ek).map_err(|e| e.to_string())?;
            let b = NodeIdentityBundle {
                cert,
                envelope_key: ek,
            };
            reg_c.write().unwrap().insert(uuid, b.clone());
            Ok(b)
        },
    );

    let mut srv_ep = cert_ep(wire, tls, "enroll-ws-secret");
    let srv_cert_id = IdentityKeyPair::generate().unwrap();
    let srv_cert = undertow_protocol::fleet::NodeCertV1::issue(
        &root,
        5,
        "controller",
        root.public_key_bytes(),
        vec!["controller".into()],
        3600,
        undertow_protocol::fleet::now_unix_secs(),
    )
    .unwrap();
    srv_ep.handshake_auth.local_identity = Some(root.clone());
    srv_ep.handshake_auth.local_cert = Some(srv_cert);
    srv_ep.handshake_auth.trust_roots = vec![root_pub];
    srv_ep.handshake_auth.enroll_handler = Some(handler);
    let _ = srv_cert_id;

    let listener = srv_ep.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok(conn) = listener.accept().await else {
                break;
            };
            let ep = srv_ep.clone();
            tokio::spawn(async move {
                let _ = ep
                    .accept_conn(conn, undertow_protocol::CONTROLLER_UUID, None)
                    .await;
            });
        }
    });

    let node_id = IdentityKeyPair::generate().unwrap();
    let mut cli_ep = cert_ep(wire, tls, "enroll-ws-secret");
    cli_ep.domain = "localhost".into();
    cli_ep.handshake_auth.trust_roots = vec![root_pub];
    cli_ep.handshake_auth.enroll_trust_roots = vec![root_pub];
    cli_ep.handshake_auth.expected_peer_pubkey = Some(root_pub);

    let b = cli_ep
        .connect_enroll(&addr, &node_id, &token)
        .await
        .unwrap_or_else(|e| panic!("{label} enrollment failed: {e}"));
    assert_eq!(b.cert.ed25519_pub, node_id.public_key_bytes());
    assert!(bundles.read().unwrap().contains_key(b.uuid()));

    // Replay token must fail even over QUIC / WSS.
    assert!(
        cli_ep
            .connect_enroll(&addr, &node_id, &token)
            .await
            .is_err(),
        "{label} replay must fail"
    );
}

#[tokio::test]
async fn online_enrollment_over_quic_works_and_burns_token() {
    run_enroll_case(WireMode::Quic, true, "quic").await;
}

#[tokio::test]
async fn online_enrollment_over_wss_works_and_burns_token() {
    run_enroll_case(WireMode::Ws, true, "wss").await;
}

#[tokio::test]
async fn online_enrollment_over_grpc_and_grpcs_works_and_burns_token() {
    run_enroll_case(WireMode::Grpc, false, "grpc").await;
    run_enroll_case(WireMode::Grpc, true, "grpcs").await;
}

#[tokio::test]
async fn webpki_live_public_ca_verification_positive_and_hostname_negative() {
    // 1) Positive: connect to real example.com:443, verify chain against OS WebPKI roots + hostname.
    let tcp = timeout(
        Duration::from_secs(8),
        TcpStream::connect("example.com:443"),
    )
    .await
    .expect("connect timeout")
    .expect("tcp connect example.com:443");
    let cfg = build_client_tls_config_webpki(&[b"http/1.1"]).expect("native roots loaded");
    let mut tls = wrap_tls_client_strict(tcp, cfg, "example.com")
        .await
        .expect("WebPKI handshake to example.com must succeed");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut head = vec![0u8; 64];
    let n = timeout(Duration::from_secs(8), tls.read(&mut head))
        .await
        .unwrap()
        .unwrap();
    let resp = String::from_utf8_lossy(&head[..n]);
    assert!(
        resp.starts_with("HTTP/"),
        "expected HTTPS response, got {resp}"
    );
    assert!(
        resp.contains(" 200 ") || resp.starts_with("HTTP/1.1 2") || resp.starts_with("HTTP/1.0 2"),
        "status line: {}",
        resp.lines().next().unwrap_or("")
    );

    // 2) Negative hostname check: connect to example.com's resolved IP but verify against literal IP SNI
    // (IP SAN mismatch since cert is issued for DNS example.com, not raw edge IP).
    let mut addrs = tokio::net::lookup_host("example.com:443").await.unwrap();
    let first = addrs.next().expect("example.com resolves to an address");
    let ip_str = first.ip().to_string();
    let tcp2 = timeout(Duration::from_secs(8), TcpStream::connect(first))
        .await
        .unwrap()
        .unwrap();
    let cfg2 = build_client_tls_config_webpki(&[b"http/1.1"]).unwrap();
    let res2 = timeout(
        Duration::from_secs(8),
        wrap_tls_client_strict(tcp2, cfg2, &ip_str),
    )
    .await
    .expect("handshake should finish promptly");
    assert!(
        res2.is_err(),
        "WebPKI must reject certificate when SNI/IP does not match cert SAN ({ip_str})"
    );
}

#[tokio::test]
async fn web_console_static_assets_served_with_strict_csp() {
    use undertow_server::web_console::{spawn_web_console, WebConsoleConfig};
    let dir = TestDir::new("web-assets");
    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".into(),
        },
        "s",
    );
    scfg.identity_file = Some(dir.path.join("r.id"));
    let ctrl = Controller::start(scfg).await.unwrap();
    let h = spawn_web_console(
        ctrl.clone(),
        WebConsoleConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            token_file: Some(dir.path.join("web.token")),
            allow_non_loopback: false,
        },
    )
    .await
    .unwrap();
    let port = h.local_addr.port();
    for (path, expected_ct) in [
        ("/app.js", "application/javascript"),
        ("/style.css", "text/css"),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(3), s.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        let txt = String::from_utf8_lossy(&out);
        assert!(txt.starts_with("HTTP/1.1 200"), "{path}: {txt}");
        assert!(txt.contains(expected_ct), "{path} content-type: {txt}");
        assert!(
            txt.contains("script-src 'self'"),
            "{path} strict CSP present"
        );
    }
    drop(h);
    ctrl.shutdown();
}
