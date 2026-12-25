mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use undertow_node::{spawn_node, NodeMode};
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::{UpstreamProxy, WireMode};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_matrix_raw_ws_tls_and_active_controller_dial() {
    let cases = [
        (WireMode::Raw, false),
        (WireMode::Ws, false),
        (WireMode::Raw, true),
        (WireMode::Ws, true),
    ];

    for (wire, tls) in cases {
        let secret = &format!("matrix-{wire:?}-{tls}");
        let ctrl = start_controller_passive(secret, wire, tls).await;
        let n0 = spawn_active_node(ctrl.local_addr().unwrap(), secret, wire, wire, tls, 0).await;
        timeout(
            Duration::from_secs(15),
            ctrl.wait_until_ready(Duration::from_secs(15)),
        )
        .await
        .expect("wait_until_ready outer timeout")
        .unwrap_or_else(|e| panic!("root ready failed for {wire:?} tls={tls}: {e}"));

        let uuid = ctrl.root_uuid().unwrap();
        assert_eq!(ctrl.node_id_by_uuid(&uuid), Some(0));

        let (target, _echo) = start_tcp_echo_server().await;
        let local = ctrl
            .forward_start(&uuid, "127.0.0.1:0", &target.to_string())
            .await
            .unwrap_or_else(|e| panic!("forward_start failed for {wire:?} tls={tls}: {e:#}"));
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(b"transport-matrix-check").await.unwrap();
        let want = b"transport-matrix-check";
        let mut got = vec![0u8; want.len()];
        timeout(Duration::from_secs(8), c.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, want);

        let socks_addr = ctrl
            .socks_start(&uuid, "127.0.0.1:0", "", "")
            .await
            .unwrap();
        let mut sc = socks5_tcp_connect(
            socks_addr,
            None,
            SocksTarget::Ipv4([127, 0, 0, 1], target.port()),
        )
        .await
        .unwrap();
        sc.write_all(b"socks-matrix").await.unwrap();
        let mut sb = [0u8; 12];
        timeout(Duration::from_secs(8), sc.read_exact(&mut sb))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&sb, b"socks-matrix");

        ctrl.shutdown();
        n0.shutdown();
    }

    // Controller active `-c` dialing a passive node `-l` over TLS+WS.
    let secret = "active-cli-tls-ws";
    let passive_node = spawn_passive_node(WireMode::Ws, WireMode::Ws, true, secret).await;
    let p_addr = passive_node.listen_addr().unwrap();
    let mut cfg = ControllerConfig::new(
        ControllerMode::Active {
            connect: p_addr.to_string(),
        },
        secret,
    );
    cfg.wire_mode = WireMode::Ws;
    cfg.tls_enable = true;
    cfg.domain = "localhost".to_string();
    let ctrl = Controller::start(cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(15))
        .await
        .unwrap();
    let root_uuid = ctrl.root_uuid().unwrap();
    timeout(Duration::from_secs(5), async {
        while passive_node.context().uuid() != root_uuid {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("passive node uuid applied");
    assert_eq!(root_uuid, passive_node.uuid());
    ctrl.add_memo(&root_uuid, "active-dial-works")
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while passive_node.context().memo() != "active-dial-works" {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    ctrl.shutdown();
    passive_node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_secret_rejected_cleanly_and_proxied_dial_works() {
    let ctrl = start_controller_passive("correct-secret", WireMode::Raw, false).await;
    let bad_node = spawn_active_node(
        ctrl.local_addr().unwrap(),
        "wrong-secret",
        WireMode::Raw,
        WireMode::Raw,
        false,
        0,
    )
    .await;
    let res = timeout(Duration::from_secs(8), bad_node.wait())
        .await
        .expect("wrong-secret active node should exit quickly");
    assert!(
        res.is_err(),
        "node with wrong secret should report runtime error"
    );
    assert!(
        !ctrl.is_root_online(),
        "controller must not accept wrong secret"
    );
    ctrl.shutdown();

    // Minimal SOCKS5 proxy (no-auth) and HTTP CONNECT proxy on localhost to test ControllerConfig proxy.
    let (socks_proxy_addr, _sp) = start_mini_socks5_proxy().await;
    let (http_proxy_addr, _hp) = start_mini_http_connect_proxy().await;

    // Passive node listening; controller dials via SOCKS5 proxy then HTTP CONNECT proxy.
    for (label, proxy) in [
        (
            "socks5-proxy",
            UpstreamProxy::Socks5 {
                proxy_addr: socks_proxy_addr.to_string(),
                username: String::new(),
                password: String::new(),
            },
        ),
        (
            "http-proxy",
            UpstreamProxy::HttpConnect {
                proxy_addr: http_proxy_addr.to_string(),
            },
        ),
    ] {
        let secret = &format!("proxy-{label}-secret");
        let passive_node = spawn_passive_node(WireMode::Raw, WireMode::Raw, false, secret).await;
        let target_addr = passive_node.listen_addr().unwrap().to_string();
        let mut cfg = ControllerConfig::new(
            ControllerMode::Active {
                connect: target_addr,
            },
            secret,
        );
        cfg.proxy = proxy;
        let ctrl = Controller::start(cfg).await.unwrap();
        ctrl.wait_until_ready(Duration::from_secs(15))
            .await
            .unwrap_or_else(|e| panic!("controller proxied connect failed via {label}: {e}"));
        let root_uuid = ctrl.root_uuid().unwrap();
        ctrl.add_memo(&root_uuid, "via-proxy").await.unwrap();
        ctrl.shutdown();
        passive_node.shutdown();
    }
}

async fn start_mini_socks5_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let j = tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut h = [0u8; 2];
                if c.read_exact(&mut h).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; h[1] as usize];
                if c.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if c.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut r = [0u8; 4];
                if c.read_exact(&mut r).await.is_err() {
                    return;
                }
                let host = match r[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        if c.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        if c.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut d = vec![0u8; l[0] as usize];
                        if c.read_exact(&mut d).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&d).into_owned()
                    }
                    _ => return,
                };
                let mut pb = [0u8; 2];
                if c.read_exact(&mut pb).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(pb);
                let Ok(mut up) = TcpStream::connect((host.as_str(), port)).await else {
                    let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                if c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    (addr, j)
}

async fn start_mini_http_connect_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let j = tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                loop {
                    if c.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    buf.push(b[0]);
                    if buf.ends_with(b"\r\n\r\n") || buf.len() > 8192 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let first = text.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("");
                if target.is_empty() {
                    return;
                }
                let Ok(mut up) = TcpStream::connect(target).await else {
                    let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                if c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    (addr, j)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn child_offline_cascade_and_reonline_preserve_ids_and_traffic() {
    let secret = "reonline-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let n0_uuid = ctrl.root_uuid().unwrap();

    // N1 actively connects to a `listen` port on N0 with reconnect=1s.
    let listen_port = loop {
        let p = free_port();
        if ctrl
            .listen(&n0_uuid, 0, &format!("127.0.0.1:{p}"))
            .await
            .is_ok()
        {
            break p;
        }
    };
    let n1_cfg = make_node_config(
        NodeMode::Active {
            connect_addr: format!("127.0.0.1:{listen_port}"),
            reconnect_secs: 2,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret,
    );
    let n1 = spawn_node(n1_cfg).await.unwrap();
    let n1_ctx = n1.context();
    let n1_uuid = timeout(Duration::from_secs(10), async {
        loop {
            let u = n1_ctx.uuid();
            if u != undertow_protocol::TEMP_UUID && ctrl.node_id_by_uuid(&u).is_some() {
                break u;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("N1 joined via listen");

    // N2 connects passively via `connect` on N1 (child of N1).
    let n2 = spawn_passive_node(WireMode::Raw, WireMode::Raw, false, secret).await;
    let n2_addr = n2.listen_addr().unwrap();
    ctrl.connect_node(&n1_uuid, &n2_addr.to_string())
        .await
        .unwrap();
    let n2_ctx = n2.context();
    let n2_uuid = timeout(Duration::from_secs(10), async {
        loop {
            let u = n2_ctx.uuid();
            if u != undertow_protocol::TEMP_UUID && ctrl.node_id_by_uuid(&u).is_some() {
                break u;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("N2 joined via connect");

    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 3)
        .await
        .unwrap();
    assert_eq!(ctrl.node_id_by_uuid(&n0_uuid), Some(0));
    assert_eq!(ctrl.node_id_by_uuid(&n1_uuid), Some(1));
    assert_eq!(ctrl.node_id_by_uuid(&n2_uuid), Some(2));

    // Open an active forward stream on N2 (grandchild) before cutting N1 upstream, so N1's
    // UPSTREAMOFFLINE broadcast to N2 triggers N2's local reset_active_tunnels cleanup.
    let (pre_target, _pre_echo) = start_tcp_echo_server().await;
    let pre_local = ctrl
        .forward_start(&n2_uuid, "127.0.0.1:0", &pre_target.to_string())
        .await
        .unwrap();
    let pre_conn = TcpStream::connect(pre_local).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        n2.context().active_stream_counts().1 >= 1,
        "forward stream active on N2 before upstream offline"
    );

    // Break N1 <-> N0 link: N0 child peer writer abort + N1 local upstream drop.
    n0.context().disconnect_child(&n1_uuid);
    n1.force_disconnect_upstream();

    // Controller should observe NODEOFFLINE for N1 (and cascade remove N2 from topology).
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 1)
        .await
        .expect("controller should cascade-remove N1 and N2 on NODEOFFLINE");
    assert!(ctrl.node_id_by_uuid(&n1_uuid).is_none());

    // Verify N2 received and acted on UPSTREAMOFFLINE (active forward streams closed on N2).
    timeout(Duration::from_secs(3), async {
        while n2.context().active_stream_counts().1 != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("N2 cleared active forward_mux tunnels upon UPSTREAMOFFLINE");
    drop(pre_conn);

    // N1 reconnects automatically (reconnect=1s) with is_reconnect=1 -> NODEREONLINE restores subtree.
    ctrl.wait_for_topology(Duration::from_secs(20), |t| t.len() == 3)
        .await
        .expect("subtree did not reonline");
    assert_eq!(
        ctrl.node_id_by_uuid(&n1_uuid),
        Some(1),
        "N1 historical ID preserved"
    );
    assert_eq!(
        ctrl.node_id_by_uuid(&n2_uuid),
        Some(2),
        "N2 historical ID preserved"
    );
    assert_eq!(
        ctrl.route_to(&n2_uuid),
        Some(format!("{n1_uuid}:{n2_uuid}"))
    );

    ctrl.wait_for_topology(Duration::from_secs(10), |t| {
        t.iter_nodes().all(|n| !n.current_hostname.is_empty())
    })
    .await
    .expect("details restored after reonline");

    // Data plane through restored 3-hop chain still forwards cleanly.
    let (target, _echo) = start_tcp_echo_server().await;
    let local = ctrl
        .forward_start(&n2_uuid, "127.0.0.1:0", &target.to_string())
        .await
        .unwrap();
    let mut s = TcpStream::connect(local).await.unwrap();
    s.write_all(b"after-reonline").await.unwrap();
    let mut b = [0u8; 14];
    timeout(Duration::from_secs(8), s.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b, b"after-reonline");

    ctrl.shutdown();
    n0.shutdown();
    n1.shutdown();
    n2.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_link_reconnect_upstream_offline_reonline_restores_tree() {
    let secret = "root-reconn-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let n0_uuid = ctrl.root_uuid().unwrap();
    assert_eq!(wait_assigned_uuid(&n0).await, n0_uuid);

    let n1 = add_child_via_connect(&ctrl, &n0_uuid, secret).await;
    let n1_uuid = n1.uuid();
    let n2 = add_child_via_connect(&ctrl, &n1_uuid, secret).await;
    let n2_uuid = n2.uuid();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 3)
        .await
        .unwrap();

    // Establish active forward service on N2 so we can verify UPSTREAMOFFLINE clears tunnels.
    let (target, _echo) = start_tcp_echo_server().await;
    let local_before = ctrl
        .forward_start(&n2_uuid, "127.0.0.1:0", &target.to_string())
        .await
        .unwrap();

    // Drop root link at controller -> native root reconnect with is_reconnect=1.
    let mut ev_rx = ctrl.subscribe_events();
    ctrl.force_disconnect_root();
    timeout(Duration::from_secs(10), async {
        while let Ok(ev) = ev_rx.recv().await {
            if matches!(ev, undertow_server::ControllerEvent::RootOffline { .. }) {
                break;
            }
        }
    })
    .await
    .expect("RootOffline event not observed after force_disconnect_root");
    timeout(Duration::from_secs(20), async {
        loop {
            match ev_rx.recv().await {
                Ok(undertow_server::ControllerEvent::RootOnline {
                    uuid, reconnect, ..
                }) => {
                    assert_eq!(uuid, n0_uuid);
                    assert!(
                        reconnect,
                        "root HI must present reconnect=true on native root reconnect"
                    );
                    break;
                }
                Ok(_) => continue,
                Err(e) => panic!("event channel closed before RootOnline: {e}"),
            }
        }
    })
    .await
    .expect("RootOnline(reconnect=true) event not observed");

    // Root link should go offline (or reconnect fast) and return with SAME root UUID and node IDs.
    ctrl.wait_for_topology(Duration::from_secs(20), |t| {
        t.len() == 3
            && t.id_for_uuid(&n0_uuid) == Some(0)
            && t.id_for_uuid(&n1_uuid) == Some(1)
            && t.id_for_uuid(&n2_uuid) == Some(2)
    })
    .await
    .expect("full 3-hop topology did not restore with preserved IDs after root reconnect");

    assert_eq!(
        ctrl.root_uuid().as_deref(),
        Some(n0_uuid.as_str()),
        "root UUID must be reused"
    );

    ctrl.wait_for_topology(Duration::from_secs(10), |t| {
        t.iter_nodes().all(|n| !n.current_hostname.is_empty())
    })
    .await
    .expect("MYINFO details re-announced after root reconnect");

    // New forward on N2 works through restored tree; old forward listener was cleaned on root drop.
    let _ = local_before;
    assert!(
        ctrl.forward_info(&n2_uuid).is_empty()
            || ctrl
                .forward_info(&n2_uuid)
                .iter()
                .all(|f| f.local_addr.port() != local_before.port())
    );
    let local_after = ctrl
        .forward_start(&n2_uuid, "127.0.0.1:0", &target.to_string())
        .await
        .unwrap();
    let mut s = TcpStream::connect(local_after).await.unwrap();
    s.write_all(b"root-reconnected").await.unwrap();
    let want = b"root-reconnected";
    let mut b = vec![0u8; want.len()];
    timeout(Duration::from_secs(8), s.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b, want);

    ctrl.shutdown();
    n0.shutdown();
    n1.shutdown();
    n2.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sshtunnel_password_key_and_failure_over_real_ssh_server() {
    let secret = "sshtun-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        0,
    )
    .await;
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let n0_uuid = ctrl.root_uuid().unwrap();

    let ssh = TestSshServer::start("sshu", "sshp", "keyu").await;

    // Target passive node T listening only on localhost; reachable only via SSH direct-tcpip tunnel.
    let t1 = spawn_passive_node(WireMode::Raw, WireMode::Raw, false, secret).await;
    let t1_port = t1.listen_addr().unwrap().port();

    ctrl.ssh_tunnel(
        &n0_uuid,
        0,
        &ssh.addr.to_string(),
        &t1_port.to_string(),
        "sshu",
        "sshp",
        None,
    )
    .await
    .expect("sshtunnel password auth should succeed");

    let t1_uuid = wait_assigned_uuid(&t1).await;
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 2)
        .await
        .unwrap();
    assert_eq!(ctrl.node_id_by_uuid(&t1_uuid), Some(1));
    let rec = ctrl
        .topology_snapshot()
        .node_by_uuid(&t1_uuid)
        .unwrap()
        .clone();
    assert_eq!(rec.parent_uuid, n0_uuid);

    // Verify traffic and memo travel through controller -> N0 -> SSH channel -> T1.
    ctrl.add_memo(&t1_uuid, "via-ssh-tunnel").await.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while t1.context().memo() != "via-ssh-tunnel" {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (target, _echo) = start_tcp_echo_server().await;
    let local_fwd = ctrl
        .forward_start(&t1_uuid, "127.0.0.1:0", &target.to_string())
        .await
        .unwrap();
    let mut fc = TcpStream::connect(local_fwd).await.unwrap();
    fc.write_all(b"over-ssh-tunnel-data").await.unwrap();
    let mut fb = [0u8; 20];
    timeout(Duration::from_secs(10), fc.read_exact(&mut fb))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&fb, b"over-ssh-tunnel-data");

    // Key-based SSHTunnel (method 1) with OpenSSH ed25519 private key file.
    let t2 = spawn_passive_node(WireMode::Raw, WireMode::Raw, false, secret).await;
    let t2_port = t2.listen_addr().unwrap().port();
    let dir = TestDir::new("sshkeys");
    let key_file = dir.join("id_ed25519");
    std::fs::write(&key_file, generate_openssh_private_key_pem()).unwrap();

    ctrl.ssh_tunnel(
        &n0_uuid,
        1,
        &ssh.addr.to_string(),
        &t2_port.to_string(),
        "keyu",
        "",
        Some(key_file.to_str().unwrap()),
    )
    .await
    .expect("sshtunnel key auth should succeed");
    let t2_uuid = wait_assigned_uuid(&t2).await;
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 3)
        .await
        .unwrap();
    assert!(ctrl.node_id_by_uuid(&t2_uuid).is_some());

    // Failure 1: wrong password -> SSHTUNNELRES ok=0 -> Err, topology unchanged.
    let bad_pw = ctrl
        .ssh_tunnel(
            &n0_uuid,
            0,
            &ssh.addr.to_string(),
            &t1_port.to_string(),
            "sshu",
            "badpass",
            None,
        )
        .await;
    assert!(bad_pw.is_err(), "wrong SSH password must fail");
    assert_eq!(ctrl.topology_snapshot().len(), 3);

    // Failure 2: target port closed behind SSH -> direct-tcpip failure -> Err.
    let closed_p = free_port();
    let bad_port = ctrl
        .ssh_tunnel(
            &n0_uuid,
            0,
            &ssh.addr.to_string(),
            &closed_p.to_string(),
            "sshu",
            "sshp",
            None,
        )
        .await;
    assert!(bad_port.is_err(), "closed target port must fail sshtunnel");
    assert_eq!(ctrl.topology_snapshot().len(), 3);

    // Failure 3: unreachable SSH server -> clean Err.
    let bad_ssh_srv = ctrl
        .ssh_tunnel(
            &n0_uuid,
            0,
            &format!("127.0.0.1:{closed_p}"),
            &t1_port.to_string(),
            "sshu",
            "sshp",
            None,
        )
        .await;
    assert!(bad_ssh_srv.is_err());

    // Subsequent valid tunnel still works after three failures (clean per-request state).
    let t3 = spawn_passive_node(WireMode::Raw, WireMode::Raw, false, secret).await;
    let t3_port = t3.listen_addr().unwrap().port();
    ctrl.ssh_tunnel(
        &n0_uuid,
        0,
        &ssh.addr.to_string(),
        &t3_port.to_string(),
        "sshu",
        "sshp",
        None,
    )
    .await
    .expect("sshtunnel works after prior failures");
    assert_eq!(ctrl.topology_snapshot().len(), 4);

    ctrl.shutdown();
    n0.shutdown();
    t1.shutdown();
    t2.shutdown();
    t3.shutdown();
}

async fn start_loopback_backend() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = c.write_all(b"BACKEND_BANNER\n").await;
                let mut b = [0u8; 512];
                if let Ok(n) = c.read(&mut b).await {
                    if n > 0 {
                        let mut out = b"BACKEND_ECHO:".to_vec();
                        out.extend_from_slice(&b[..n]);
                        let _ = c.write_all(&out).await;
                    }
                }
            });
        }
    });
    (port, handle)
}

/// Finds a local non-loopback IPv4 address (e.g. en0 LAN IP) that can share a port number with a
/// separate `127.0.0.1:<port>` socket and receive local connections directly (skips TUN peer IPs).
fn find_local_reuse_ip() -> Option<String> {
    let out = std::process::Command::new("ifconfig").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("inet ") {
            let ip = rest.split_whitespace().next().unwrap_or("");
            if ip.starts_with("127.") || ip.is_empty() {
                continue;
            }
            if let Some(cand) = try_verify_reuse_ip(ip) {
                return Some(cand);
            }
        }
    }
    None
}

fn try_verify_reuse_ip(ip: &str) -> Option<String> {
    let backend = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
    let port = backend.local_addr().ok()?.port();
    let reuse = bind_reuse_sync(format!("{ip}:{port}").as_str())?;
    reuse.set_nonblocking(true).ok()?;
    let target: std::net::SocketAddr = format!("{ip}:{port}").parse().ok()?;
    let client = std::net::TcpStream::connect_timeout(&target, Duration::from_millis(1500)).ok()?;
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    let accepted = loop {
        match reuse.accept() {
            Ok((conn, _)) => break Some(conn),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    }?;
    drop(client);
    drop(accepted);
    drop(backend);
    drop(reuse);
    Some(ip.to_string())
}

fn bind_reuse_sync(spec: &str) -> Option<std::net::TcpListener> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let addr: std::net::SocketAddr = spec.parse().ok()?;
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).ok()?;
    sock.set_reuse_address(true).ok()?;
    #[cfg(unix)]
    sock.set_reuse_port(true).ok()?;
    sock.bind(&SockAddr::from(addr)).ok()?;
    sock.listen(64).ok()?;
    let l: std::net::TcpListener = sock.into();
    Some(l)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_reuse_soreuse_root_child_and_transparent_fallback() {
    let Some(reuse_ip) = find_local_reuse_ip() else {
        panic!("no usable non-loopback local IP found for port-reuse test");
    };
    eprintln!("using local reuse IP: {reuse_ip}");

    // --- Part 1: Root ReusePassive (`--rehost <ip> --report <port>`) shares port number with loopback backend. ---
    let secret = "reuse-root-secret";
    let (shared_port, _backend_j) = start_loopback_backend().await;

    let mut ncfg = make_node_config(
        NodeMode::ReusePassive {
            listen_addr: format!("{reuse_ip}:{shared_port}"),
            fallback_port: shared_port.to_string(),
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret,
    );
    ncfg.reuse_host = Some(reuse_ip.clone());
    ncfg.report_port = Some(shared_port.to_string());
    let reuse_node = spawn_node(ncfg).await.expect("spawn SOREUSE root node");

    let mut ccfg = ControllerConfig::new(
        ControllerMode::Active {
            connect: format!("{reuse_ip}:{shared_port}"),
        },
        secret,
    );
    ccfg.reconnect_interval_secs = 1;
    let ctrl = Controller::start(ccfg).await.unwrap();
    timeout(
        Duration::from_secs(20),
        ctrl.wait_until_ready(Duration::from_secs(20)),
    )
    .await
    .expect("outer ready timeout")
    .expect("controller connected to SOREUSE root listener");
    let root_uuid = ctrl.root_uuid().unwrap();

    // (a) Silent non-protocol client -> 2s peek timeout -> proxied to loopback backend -> banner.
    let mut silent_client = TcpStream::connect((reuse_ip.as_str(), shared_port))
        .await
        .unwrap();
    let mut banner = [0u8; 64];
    let n = timeout(Duration::from_secs(6), silent_client.read(&mut banner))
        .await
        .expect("timeout-fallback banner timed out")
        .unwrap();
    assert!(String::from_utf8_lossy(&banner[..n]).contains("BACKEND_BANNER"));
    silent_client.write_all(b"silent-body").await.unwrap();
    let mut echo_buf = [0u8; 128];
    let m = timeout(Duration::from_secs(5), silent_client.read(&mut echo_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo_buf[..m], b"BACKEND_ECHO:silent-body");
    drop(silent_client);

    // (b) Speak-first non-protocol client -> prefix bytes immediately proxied without data loss.
    let mut speak_client = TcpStream::connect((reuse_ip.as_str(), shared_port))
        .await
        .unwrap();
    speak_client
        .write_all(b"SPEAK_FIRST_PAYLOAD")
        .await
        .unwrap();
    let total_read = timeout(Duration::from_secs(5), async {
        let mut acc = Vec::new();
        let mut tmp = [0u8; 64];
        while !String::from_utf8_lossy(&acc).contains("BACKEND_ECHO:SPEAK_FIRST_PAYLOAD") {
            let n = speak_client.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&tmp[..n]);
        }
        Ok::<_, std::io::Error>(acc)
    })
    .await
    .unwrap()
    .unwrap();
    // Backend writes banner on accept before reading; combined stream may contain banner + echo.
    let combined = String::from_utf8_lossy(&total_read).into_owned();
    assert!(
        combined.contains("BACKEND_ECHO:SPEAK_FIRST_PAYLOAD"),
        "prefix fallback got: {combined}"
    );

    // Root reconnect over SOREUSE listener reuses UUID (is_reconnect = 1).
    let mut ev_rx = ctrl.subscribe_events();
    ctrl.force_disconnect_root();
    timeout(Duration::from_secs(20), async {
        let mut saw_offline = false;
        while let Ok(ev) = ev_rx.recv().await {
            match ev {
                undertow_server::ControllerEvent::RootOffline { .. } => saw_offline = true,
                undertow_server::ControllerEvent::RootOnline { .. } if saw_offline => break,
                _ => {}
            }
        }
    })
    .await
    .expect("SOREUSE root did not disconnect and reconnect");
    assert_eq!(ctrl.root_uuid().as_deref(), Some(root_uuid.as_str()));
    ctrl.shutdown();
    reuse_node.shutdown();

    // --- Part 2: Child `listen` method=2 (SOREUSE) and method=1/2 invalid config errors. ---
    let secret2 = "reuse-child-secret";
    let ctrl2 = start_controller_passive(secret2, WireMode::Raw, false).await;
    let plain_node = spawn_active_node(
        ctrl2.local_addr().unwrap(),
        secret2,
        WireMode::Raw,
        WireMode::Raw,
        false,
        0,
    )
    .await;
    ctrl2
        .wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let plain_uuid = ctrl2.root_uuid().unwrap();
    assert!(
        ctrl2.listen(&plain_uuid, 2, "").await.is_err(),
        "method 2 without rehost must fail"
    );
    assert!(
        ctrl2.listen(&plain_uuid, 1, "").await.is_err(),
        "method 1 without report must fail"
    );

    // Use a dedicated controller root for the reuse-configured parent node.
    let ctrl3 = start_controller_passive(secret2, WireMode::Raw, false).await;
    let (report_port2, _backend_j2) = start_loopback_backend().await;
    let mut n_cfg2 = make_node_config(
        NodeMode::Active {
            connect_addr: ctrl3.local_addr().unwrap().to_string(),
            reconnect_secs: 0,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret2,
    );
    n_cfg2.reuse_host = Some(reuse_ip.clone());
    n_cfg2.report_port = Some(report_port2.to_string());
    let reuse_parent = spawn_node(n_cfg2).await.unwrap();
    let rp_ctx = reuse_parent.context();
    let rp_uuid = timeout(Duration::from_secs(10), async {
        loop {
            let u = rp_ctx.uuid();
            if u != undertow_protocol::TEMP_UUID
                && u != "IAMNEWHERE"
                && ctrl3.node_id_by_uuid(&u).is_some()
            {
                break u;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reuse parent node joined its controller root");

    ctrl3
        .listen(&rp_uuid, 2, "")
        .await
        .expect("SOREUSE method 2 listen should succeed");

    // Active child node dials the SOREUSE listener at <reuse_ip>:<report_port2>.
    let child_cfg = make_node_config(
        NodeMode::Active {
            connect_addr: format!("{reuse_ip}:{report_port2}"),
            reconnect_secs: 0,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret2,
    );
    let joining_child = spawn_node(child_cfg).await.unwrap();
    let child_ctx = joining_child.context();
    timeout(Duration::from_secs(20), async {
        loop {
            let u = child_ctx.uuid();
            if u != undertow_protocol::TEMP_UUID
                && topo_parent_uuid(&ctrl3, &u).as_deref() == Some(rp_uuid.as_str())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("child node joined via SO_REUSEPORT SOREUSE listener");

    // Non-protocol speak-first client on method-2 reuse port reaches loopback backend via fallback.
    let mut plain2 = TcpStream::connect((reuse_ip.as_str(), report_port2))
        .await
        .unwrap();
    plain2.write_all(b"CHILD_REUSE_HTTP").await.unwrap();
    let mut acc = Vec::new();
    timeout(Duration::from_secs(6), async {
        let mut tmp = [0u8; 128];
        while !String::from_utf8_lossy(&acc).contains("BACKEND_ECHO:CHILD_REUSE_HTTP") {
            let n = plain2.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&tmp[..n]);
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        String::from_utf8_lossy(&acc).contains("BACKEND_ECHO:CHILD_REUSE_HTTP"),
        "method 2 fallback got: {}",
        String::from_utf8_lossy(&acc)
    );

    ctrl3.shutdown();
    reuse_parent.shutdown();
    joining_child.shutdown();
    ctrl2.shutdown();
    plain_node.shutdown();
}

fn topo_parent_uuid(ctrl: &Controller, uuid: &str) -> Option<String> {
    ctrl.topology_snapshot()
        .node_by_uuid(uuid)
        .map(|n| n.parent_uuid.clone())
}
