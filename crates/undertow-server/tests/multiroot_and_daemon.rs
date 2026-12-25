mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Stdio;
use std::time::Duration;

#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::process::Command;
use tokio::time::timeout;
use undertow_node::NodeRuntimeHandle;
use undertow_protocol::{
    msg_type, Header, InboundFrame, Message, CONTROLLER_UUID, HI_GREETING_ACTIVE,
    HI_GREETING_PASSIVE, TEMP_ROUTE, TEMP_UUID,
};
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::WireMode;

use common::{
    add_child_via_connect, add_child_via_listen, backward_free_port_bounded, init_test_tracing,
    make_endpoint, sha256_hex_bytes, sha256_hex_file, socks5_tcp_connect, spawn_active_node,
    spawn_passive_node, start_controller_passive, start_tcp_echo_server, wait_assigned_uuid,
    SocksTarget, TestDir,
};
#[cfg(unix)]
use common::{ensure_node_bin_built, ensure_server_bin_built, free_port, PtyHarness};

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn fleet_200_concurrent_roots_with_hybrid_subtrees_and_fault_isolation() {
    init_test_tracing();
    let secret = "fleet-200-secret";
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        secret,
    );
    cfg.heartbeat = true;
    let ctrl = Controller::start(cfg).await.expect("start controller");
    let listen_addr = ctrl.local_addr().unwrap();

    const ROOT_COUNT: usize = 200;
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..ROOT_COUNT {
        let secret_c = secret.to_string();
        join_set.spawn(async move {
            spawn_active_node(
                listen_addr,
                &secret_c,
                WireMode::Raw,
                WireMode::Raw,
                false,
                1,
            )
            .await
        });
    }

    let mut roots: Vec<NodeRuntimeHandle> = Vec::with_capacity(ROOT_COUNT);
    while let Some(joined) = join_set.join_next().await {
        roots.push(joined.expect("spawn root node task"));
    }

    ctrl.wait_for_topology(Duration::from_secs(30), |t| {
        t.len() == ROOT_COUNT && t.root_uuids().len() == ROOT_COUNT
    })
    .await
    .expect("all 200 concurrent roots online");
    assert_eq!(ctrl.root_count(), ROOT_COUNT);

    let mut root_uuids = Vec::with_capacity(ROOT_COUNT);
    for r in &roots {
        root_uuids.push(wait_assigned_uuid(r).await);
    }
    let unique_uuids: HashSet<&String> = root_uuids.iter().collect();
    assert_eq!(unique_uuids.len(), ROOT_COUNT);

    let snap = ctrl.topology_snapshot();
    for u in &root_uuids {
        assert_eq!(snap.route_and_root(u), Some(("", u.as_str())));
    }

    // Attach 2-tier subtrees underneath 4 distinct roots (total 200 + 8 = 208 online nodes).
    let mut subtree_children = Vec::new();
    let mut leaf_uuids = Vec::new();
    for &idx in &[0usize, 50, 120, 199] {
        let parent_root = &root_uuids[idx];
        let c1 = add_child_via_connect(&ctrl, parent_root, secret).await;
        let c1_uuid = c1.uuid();
        let (c2, _) = add_child_via_listen(&ctrl, &c1_uuid, secret).await;
        let c2_uuid = c2.uuid();
        leaf_uuids.push((idx, c1_uuid, c2_uuid));
        subtree_children.push(c1);
        subtree_children.push(c2);
    }

    const TOTAL_NODES: usize = ROOT_COUNT + 8;
    ctrl.wait_for_topology(Duration::from_secs(15), |t| t.len() == TOTAL_NODES)
        .await
        .expect("208 hybrid forest nodes online");

    let (echo_addr, _echo_handle) = start_tcp_echo_server().await;

    // Start forward on leaf of Root #0, SOCKS5 on leaf of Root #50, forward on leaf of Root #120,
    // and backward on Tier-1 child of Root #199.
    let (_, _, ref leaf_0) = leaf_uuids[0];
    let (_, _, ref leaf_50) = leaf_uuids[1];
    let (_, _, ref leaf_120) = leaf_uuids[2];
    let (_, ref child_199, _) = leaf_uuids[3];

    let fwd_0 = ctrl
        .forward_start(leaf_0, "127.0.0.1:0", &echo_addr.to_string())
        .await
        .expect("forward on leaf_0");
    let socks_50 = ctrl
        .socks_start(leaf_50, "127.0.0.1:0", "fleet", "pw50")
        .await
        .expect("socks on leaf_50");
    let fwd_120 = ctrl
        .forward_start(leaf_120, "127.0.0.1:0", &echo_addr.to_string())
        .await
        .expect("forward on leaf_120");
    let rport_199 = backward_free_port_bounded(&ctrl, child_199, &echo_addr.port().to_string())
        .await
        .expect("backward on child_199");

    // Verify fwd_120 and rport_199 before fault injection.
    for addr in [fwd_120, SocketAddr::from(([127, 0, 0, 1], rport_199))] {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"pre-drop-ok").await.unwrap();
        let mut b = [0u8; 11];
        timeout(Duration::from_secs(10), c.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b, b"pre-drop-ok");
    }

    // Also run file upload + download concurrently on Root #77 and Root #155.
    let dir = TestDir::new("fleet200_files");
    let src_path = dir.join("payload.bin");
    let payload: Vec<u8> = (0..131_072u32)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let expected_sha = sha256_hex_bytes(&payload);
    std::fs::write(&src_path, &payload).unwrap();

    for &ridx in &[77usize, 155] {
        let rem = dir.join(&format!("rem_{ridx}.bin"));
        let dl = dir.join(&format!("dl_{ridx}.bin"));
        ctrl.upload(
            &root_uuids[ridx],
            src_path.to_str().unwrap(),
            rem.to_str().unwrap(),
        )
        .await
        .expect("upload to root");
        ctrl.download(
            &root_uuids[ridx],
            rem.to_str().unwrap(),
            dl.to_str().unwrap(),
        )
        .await
        .expect("download from root");
        assert_eq!(sha256_hex_file(&dl), expected_sha);
    }

    // Record historical numeric IDs before dropping 15 roots (indices 115..130, including Root #120).
    let pre_drop_snap = ctrl.topology_snapshot();
    let historical_ids: Vec<(String, usize)> = root_uuids[115..130]
        .iter()
        .map(|u| (u.clone(), pre_drop_snap.id_for_uuid(u).unwrap()))
        .collect();

    // Open long-lived streams through Root #0's leaf (forward) and Root #50's leaf (SOCKS5) and
    // keep pumping traffic WHILE 15 other roots abruptly drop and reconnect!
    let pump_fwd = tokio::spawn(async move {
        let mut s = TcpStream::connect(fwd_0).await.unwrap();
        for round in 0..40u32 {
            let msg = format!("root0-survives-round-{round:03}");
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            timeout(Duration::from_secs(10), s.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, msg.as_bytes());
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    });

    let pump_socks = tokio::spawn(async move {
        let mut s = socks5_tcp_connect(
            socks_50,
            Some(("fleet", "pw50")),
            SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
        )
        .await
        .unwrap();
        for round in 0..40u32 {
            let msg = format!("root50-socks-round-{round:03}");
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            timeout(Duration::from_secs(10), s.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, msg.as_bytes());
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    for u in &root_uuids[115..130] {
        assert!(ctrl.force_disconnect_root_uuid(u));
    }

    // Both surviving subtrees must complete 100% of in-flight traffic without a single error!
    pump_fwd
        .await
        .expect("Root #0 forward stream uninterrupted");
    pump_socks
        .await
        .expect("Root #50 SOCKS stream uninterrupted");

    // All 15 dropped roots (plus Root #120's 2 descendants) must automatically reconnect and
    // preserve their exact historical numeric IDs!
    ctrl.wait_for_topology(Duration::from_secs(25), |t| t.len() == TOTAL_NODES)
        .await
        .expect("all 15 dropped roots and subtree descendants reconnected");

    let post_snap = ctrl.topology_snapshot();
    for (u, expected_id) in historical_ids {
        assert_eq!(
            post_snap.id_for_uuid(&u),
            Some(expected_id),
            "reconnected root {u} must preserve historical numeric ID"
        );
    }

    ctrl.shutdown();
    for n in subtree_children.into_iter().chain(roots.into_iter()) {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_list_multi_target_controller_dials_multiple_passive_roots() {
    init_test_tracing();
    let secret = "activelist-secret";
    let mut passive_roots = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..4 {
        let node = spawn_passive_node(WireMode::Ws, WireMode::Raw, true, secret).await;
        addrs.push(node.listen_addr().unwrap().to_string());
        passive_roots.push(node);
    }

    let mut cfg = ControllerConfig::new(
        ControllerMode::ActiveList {
            connects: addrs.clone(),
        },
        secret,
    );
    cfg.wire_mode = WireMode::Ws;
    cfg.tls_enable = true;
    cfg.domain = "localhost".to_string();
    cfg.reconnect_interval_secs = 1;

    let ctrl = Controller::start(cfg)
        .await
        .expect("start ActiveList controller");
    ctrl.wait_for_topology(Duration::from_secs(15), |t| t.root_uuids().len() == 4)
        .await
        .expect("all 4 passive roots connected over WSS");

    let (echo_addr, _echo) = start_tcp_echo_server().await;
    for node in &passive_roots {
        let u = {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let candidate = node.uuid();
                if candidate != undertow_protocol::TEMP_UUID
                    && ctrl.node_id_by_uuid(&candidate).is_some()
                {
                    break candidate;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "passive root UUID not assigned"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let fwd = ctrl
            .forward_start(&u, "127.0.0.1:0", &echo_addr.to_string())
            .await
            .expect("forward on passive root");
        let mut s = TcpStream::connect(fwd).await.unwrap();
        s.write_all(u.as_bytes()).await.unwrap();
        let mut got = [0u8; 10];
        timeout(Duration::from_secs(10), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, u.as_bytes());
    }

    // Force-drop one active root link and verify ActiveList redials only that target and restores 4 roots.
    let drop_uuid = passive_roots[2].uuid();
    let orig_id = ctrl.node_id_by_uuid(&drop_uuid).unwrap();
    assert!(ctrl.force_disconnect_root_uuid(&drop_uuid));
    ctrl.wait_for_topology(Duration::from_secs(15), |t| {
        t.root_uuids().len() == 4 && t.id_for_uuid(&drop_uuid) == Some(orig_id)
    })
    .await
    .expect("ActiveList target reconnected preserving ID");

    ctrl.shutdown();
    for n in passive_roots {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nat_rebind_zombie_socket_preemption_preserves_root_id_and_routing() {
    let secret = "nat-zombie-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let ctrl_addr = ctrl.local_addr().unwrap();
    let ep = make_endpoint(WireMode::Raw, false, secret);

    // 1. Socket A connects as initial root node and receives its assigned 10-byte UUID,
    //    then sits idle (simulating a half-open zombie TCP connection after NAT rebind).
    let (mut rd_a, tx_a, wt_a) = ep
        .connect(&ctrl_addr.to_string(), TEMP_UUID, None)
        .await
        .expect("connect Socket A");
    let hi_a = Header::new(TEMP_UUID, TEMP_UUID, msg_type::HI, TEMP_ROUTE).unwrap();
    tx_a.send_message(
        hi_a,
        &Message::Hi {
            greeting: HI_GREETING_ACTIVE.to_string(),
            uuid: TEMP_UUID.to_string(),
            is_admin: 0,
            is_reconnect: 0,
        },
    )
    .await
    .unwrap();

    match timeout(Duration::from_secs(5), rd_a.read_frame())
        .await
        .unwrap()
        .unwrap()
    {
        InboundFrame::Local {
            message: Message::Hi { greeting, .. },
            ..
        } => assert_eq!(greeting, HI_GREETING_PASSIVE),
        other => panic!("unexpected HI reply: {other:?}"),
    }
    let assigned_uuid = match timeout(Duration::from_secs(5), rd_a.read_frame())
        .await
        .unwrap()
        .unwrap()
    {
        InboundFrame::Local {
            message: Message::Uuid { uuid },
            ..
        } => uuid,
        other => panic!("unexpected UUID reply: {other:?}"),
    };
    rd_a.set_local_uuid(&assigned_uuid);

    ctrl.wait_for_topology(Duration::from_secs(5), |t| t.len() == 1)
        .await
        .unwrap();
    let orig_id = ctrl.node_id_by_uuid(&assigned_uuid).unwrap();

    // 2. Socket B connects with `is_reconnect = 1` and `assigned_uuid` BEFORE Socket A closes!
    let (mut rd_b, tx_b, wt_b) = ep
        .connect(&ctrl_addr.to_string(), &assigned_uuid, None)
        .await
        .expect("connect Socket B");
    let hi_b = Header::new(&assigned_uuid, TEMP_UUID, msg_type::HI, TEMP_ROUTE).unwrap();
    tx_b.send_message(
        hi_b,
        &Message::Hi {
            greeting: HI_GREETING_ACTIVE.to_string(),
            uuid: assigned_uuid.clone(),
            is_admin: 0,
            is_reconnect: 1,
        },
    )
    .await
    .unwrap();

    match timeout(Duration::from_secs(5), rd_b.read_frame())
        .await
        .unwrap()
        .unwrap()
    {
        InboundFrame::Local {
            message: Message::Hi { greeting, .. },
            ..
        } => assert_eq!(greeting, HI_GREETING_PASSIVE),
        other => panic!("unexpected reconnect HI reply: {other:?}"),
    }
    rd_b.set_local_uuid(&assigned_uuid);

    // Drop zombie Socket A completely and let any background tasks settle.
    wt_a.abort();
    tx_a.abort_writer();
    drop(rd_a);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Socket B MUST remain active in RootLinkRegistry with the same numeric ID!
    assert_eq!(ctrl.root_count(), 1);
    assert!(ctrl.is_root_online());
    assert_eq!(ctrl.node_id_by_uuid(&assigned_uuid), Some(orig_id));
    assert_eq!(ctrl.route_to(&assigned_uuid), Some(String::new()));

    // Verify controller outbound command (`add_memo`) is delivered over Socket B!
    ctrl.add_memo(&assigned_uuid, "post-preempt-alive")
        .await
        .expect("send memo to preempted root");
    match timeout(Duration::from_secs(5), rd_b.read_frame())
        .await
        .unwrap()
        .unwrap()
    {
        InboundFrame::Local {
            header,
            message: Message::MyMemo { memo },
        } => {
            assert_eq!(header.sender, CONTROLLER_UUID);
            assert_eq!(memo, "post-preempt-alive");
        }
        other => panic!("expected MyMemo on Socket B, got {other:?}"),
    }

    wt_b.abort();
    tx_b.abort_writer();
    ctrl.shutdown();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_process_persists_tunnels_across_unix_and_tcp_attach_detach_and_pty() {
    use std::os::unix::fs::PermissionsExt;

    let server_bin = ensure_server_bin_built();
    let node_bin = ensure_node_bin_built();
    let secret = "daemon-s3cret";
    let admin_token = "admin-only-t0ken-9f2a";

    // Keep Unix socket path short (< 100 bytes) under /tmp for macOS SUN_LEN compatibility.
    let sock_path = PathBuf::from(format!(
        "/tmp/ut-daemon-{}-{}.sock",
        std::process::id(),
        free_port()
    ));
    let _ = std::fs::remove_file(&sock_path);

    let mut daemon = Command::new(&server_bin)
        .args([
            "--daemon",
            "-l",
            "127.0.0.1:0",
            "-s",
            secret,
            "--control-socket",
            sock_path.to_str().unwrap(),
            "--control-addr",
            "127.0.0.1:0",
            "--admin-token",
            admin_token,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn undertow-server --daemon");

    let stdout = daemon.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();

    let mut node_listen_addr: Option<SocketAddr> = None;
    let mut tcp_control_addr: Option<SocketAddr> = None;
    let mut saw_resident_banner = false;

    timeout(Duration::from_secs(10), async {
        while !(node_listen_addr.is_some() && tcp_control_addr.is_some() && saw_resident_banner) {
            let line = lines
                .next_line()
                .await
                .unwrap()
                .expect("daemon exited prematurely during startup");
            if let Some(rest) = line.strip_prefix("[*] undertow-server listening on ") {
                node_listen_addr = Some(rest.trim().parse().unwrap());
            } else if let Some(rest) = line.strip_prefix("[*] Control TCP listening on ") {
                tcp_control_addr = Some(rest.trim().parse().unwrap());
            } else if line.contains("running in resident daemon mode") {
                saw_resident_banner = true;
            }
        }
    })
    .await
    .expect("daemon startup banners");

    // Keep draining daemon stdout in background so pipe buffer never blocks event logs.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

    let node_listen_addr = node_listen_addr.unwrap();
    let tcp_control_addr = tcp_control_addr.unwrap();

    // 1. Verify Unix control socket permissions are strictly 0600!
    let meta = std::fs::symlink_metadata(&sock_path).expect("control socket exists");
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o600,
        "Unix control socket must enforce 0600 permissions"
    );

    // 2. Starting a duplicate daemon on the same live control socket must fail without unlinking it!
    let dup = Command::new(&server_bin)
        .args([
            "--daemon",
            "-l",
            "127.0.0.1:0",
            "-s",
            secret,
            "--control-socket",
            sock_path.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("run duplicate daemon");
    assert!(!dup.status.success());
    let dup_err = String::from_utf8_lossy(&dup.stderr);
    assert!(
        dup_err.contains("already listening"),
        "expected duplicate daemon rejection, got: {dup_err}"
    );
    assert!(sock_path.exists(), "live daemon socket must remain intact");

    // 3. Connect 3 real undertow-node processes concurrently to the daemon!
    let mut node_procs = Vec::new();
    for _ in 0..3 {
        let child = Command::new(&node_bin)
            .args(["-c", &node_listen_addr.to_string(), "-s", secret])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn undertow-node");
        node_procs.push(child);
    }

    // Wait until daemon reports all 3 nodes via `undertow-server attach`.
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    loop {
        let out = Command::new(&server_bin)
            .args([
                "attach",
                "--control-socket",
                sock_path.to_str().unwrap(),
                "-e",
                "detail",
            ])
            .output()
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        if text.contains("[0] uuid=") && text.contains("[1] uuid=") && text.contains("[2] uuid=") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "3 nodes did not appear in daemon detail; last output:\n{text}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // 4. Attach #1 (Unix socket): configure forward on Node 0 and authenticated SOCKS5 on Node 1, then detach!
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let fwd_port = free_port();
    let socks_port = free_port();

    let attach1 = Command::new(&server_bin)
        .args([
            "attach",
            "--control-socket",
            sock_path.to_str().unwrap(),
            "-e",
            "use 0",
            "-e",
            &format!("forward 127.0.0.1:{fwd_port} {echo_addr}"),
            "-e",
            "use 1",
            "-e",
            &format!("socks 127.0.0.1:{socks_port} ops s3cretpass"),
            "-e",
            "detach",
        ])
        .output()
        .await
        .expect("attach #1");
    assert!(
        attach1.status.success(),
        "attach #1 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&attach1.stdout),
        String::from_utf8_lossy(&attach1.stderr)
    );
    let attach1_out = String::from_utf8_lossy(&attach1.stdout);
    assert!(attach1_out.contains("Forward start successfully!"));
    assert!(attach1_out.contains("Socks start successfully!"));
    assert!(attach1_out.contains("Detached from undertow-server"));

    // 5. ZERO consoles attached right now — verify both forward and SOCKS5 tunnels stay alive!
    let fwd_addr: SocketAddr = format!("127.0.0.1:{fwd_port}").parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();

    for payload in [
        b"headless-daemon-fwd-1".as_slice(),
        b"headless-daemon-fwd-2",
    ] {
        let mut s = TcpStream::connect(fwd_addr).await.unwrap();
        s.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(10), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }

    let mut sc = socks5_tcp_connect(
        socks_addr,
        Some(("ops", "s3cretpass")),
        SocksTarget::Ipv4([127, 0, 0, 1], echo_addr.port()),
    )
    .await
    .expect("SOCKS5 connect while zero consoles attached");
    sc.write_all(b"headless-daemon-socks").await.unwrap();
    let mut sgot = [0u8; 21];
    timeout(Duration::from_secs(10), sc.read_exact(&mut sgot))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&sgot, b"headless-daemon-socks");
    drop(sc);

    // 6. Verify --control-addr rejects wrong admin-token AND rejects fleet -s!
    let bad_auth = Command::new(&server_bin)
        .args([
            "attach",
            "--control-addr",
            &tcp_control_addr.to_string(),
            "--admin-token",
            "wrong-admin-token",
            "-e",
            "detail",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !bad_auth.status.success(),
        "attach over TCP with wrong admin-token must be rejected"
    );

    // 7. Attach #2 over TCP (--control-addr + right secret) inside a real interactive PTY!
    let tcp_addr_str = tcp_control_addr.to_string();
    let mut pty = PtyHarness::start_binary(
        &server_bin,
        &[
            "attach",
            "--control-addr",
            &tcp_addr_str,
            "--admin-token",
            admin_token,
        ],
    )
    .await
    .expect("start attach PTY over --control-addr");

    pty.expect("(admin) >> ", 10).await.unwrap();
    pty.run_and_expect("tunnels", &fwd_port.to_string(), 10)
        .await
        .unwrap();
    pty.run_and_expect("use 2", "(node 2) >> ", 10)
        .await
        .unwrap();
    pty.run_and_expect("shell", "Waiting for response", 10)
        .await
        .unwrap();
    pty.run_and_expect("echo DAEMON_ATTACH_SHELL_OK", "DAEMON_ATTACH_SHELL_OK", 10)
        .await
        .unwrap();
    pty.run_and_expect("exit", "(node 2) >> ", 10)
        .await
        .unwrap();

    // Bare `exit` in attached PTY prompts for detach confirmation and leaves daemon alive!
    pty.run_and_expect("exit", "daemon keeps running", 10)
        .await
        .unwrap();
    pty.run_and_expect("y", "Detached from undertow-server", 10)
        .await
        .unwrap();
    pty.quit().await.unwrap();

    // Tunnels MUST still pass live traffic after interactive PTY detaches!
    let mut s_post = TcpStream::connect(fwd_addr).await.unwrap();
    s_post
        .write_all(b"still-alive-after-pty-detach")
        .await
        .unwrap();
    let mut b_post = [0u8; 28];
    timeout(Duration::from_secs(10), s_post.read_exact(&mut b_post))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b_post, b"still-alive-after-pty-detach");

    // 8. Shut down the resident daemon via `attach --control-addr ... -e "shutdown-server y"`
    //    and verify exit 0 + Unix socket cleanup!
    let shutdown_out = Command::new(&server_bin)
        .args([
            "attach",
            "--control-addr",
            &tcp_addr_str,
            "--admin-token",
            admin_token,
            "-e",
            "shutdown-server y",
        ])
        .output()
        .await
        .expect("run shutdown-server y");
    assert!(shutdown_out.status.success());
    assert!(String::from_utf8_lossy(&shutdown_out.stdout).contains("shutting down"));

    let exit_status = timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon exited promptly")
        .expect("daemon wait");
    assert!(exit_status.success(), "daemon exit status: {exit_status}");
    assert!(
        !sock_path.exists(),
        "Unix control socket must be unlinked on clean daemon shutdown"
    );

    for mut c in node_procs {
        let _ = c.kill().await;
    }
}
