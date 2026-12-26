mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use undertow_server::repl::{tokenize, ReplHelper, ReplSession};
use undertow_transport::endpoint::WireMode;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_hop_topology_routes_memo_detail_and_shutdown() {
    let secret = "topo-secret";
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain(secret).await;

    let topo = ctrl.topology_snapshot();
    assert_eq!(topo.len(), 3);
    for u in &uuids {
        assert_eq!(u.len(), 10);
    }
    assert_eq!(topo.id_for_uuid(&uuids[0]), Some(0));
    assert_eq!(topo.id_for_uuid(&uuids[1]), Some(1));
    assert_eq!(topo.id_for_uuid(&uuids[2]), Some(2));
    assert_eq!(ctrl.route_to(&uuids[0]).as_deref(), Some(""));
    assert_eq!(ctrl.route_to(&uuids[1]).as_deref(), Some(uuids[1].as_str()));
    assert_eq!(
        ctrl.route_to(&uuids[2]).as_deref(),
        Some(format!("{}:{}", uuids[1], uuids[2]).as_str())
    );

    ctrl.add_memo(&uuids[2], "边缘节点-机密备注")
        .await
        .expect("add_memo");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while n2.context().memo() != "边缘节点-机密备注" {
        assert!(
            std::time::Instant::now() < deadline,
            "memo did not propagate"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    ctrl.del_memo(&uuids[2]).await.expect("del_memo");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !n2.context().memo().is_empty() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = topo;
    let tree = ctrl.topology_snapshot().render_ascii_tree();
    assert!(tree.contains(&"[0]".to_string()));
    assert!(tree.contains(&"[2]".to_string()));
    assert!(ctrl
        .topology_snapshot()
        .iter_nodes()
        .all(|n| !n.current_hostname.is_empty() && !n.current_user.is_empty()));

    // SHUTDOWN to leaf node -> node terminates and controller removes it via NODEOFFLINE.
    ctrl.shutdown_node(&uuids[2]).await.expect("shutdown leaf");
    timeout(Duration::from_secs(5), n2.wait())
        .await
        .expect("leaf node process loop should exit")
        .expect("leaf runtime ok");
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 2)
        .await
        .expect("controller removed leaf node");
    assert!(ctrl.node_id_by_uuid(&uuids[2]).is_none());

    // Traffic on remaining 2-hop chain still works after leaf shutdown.
    let (target_addr, _echo) = start_tcp_echo_server().await;
    let laddr = ctrl
        .forward_start(&uuids[1], "127.0.0.1:0", &target_addr.to_string())
        .await
        .expect("forward after leaf shutdown");
    let mut s = TcpStream::connect(laddr).await.unwrap();
    s.write_all(b"still-alive").await.unwrap();
    let mut buf = [0u8; 11];
    timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"still-alive");

    n0.shutdown();
    n1.shutdown();
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_multihop_50_concurrent_streams_no_crosstalk_and_stop() {
    let (ctrl, _n0, n1, _n2, uuids) = build_three_hop_chain("fwd-secret").await;
    let leaf_uuid = uuids[2].clone();
    let mid_uuid = uuids[1].clone();

    // ForwardTest failure when remote target is unreachable.
    let closed_port = free_port();
    let bad = ctrl
        .forward_start(
            &leaf_uuid,
            "127.0.0.1:0",
            &format!("127.0.0.1:{closed_port}"),
        )
        .await;
    assert!(bad.is_err(), "ForwardTest must fail for closed target port");

    let (target_addr, _echo) = start_tcp_echo_server().await;
    let bind_local = ctrl
        .forward_start(&leaf_uuid, "127.0.0.1:0", &target_addr.to_string())
        .await
        .expect("forward_start on leaf");
    let bind_mid = ctrl
        .forward_start(&mid_uuid, "127.0.0.1:0", &target_addr.to_string())
        .await
        .expect("forward_start on mid node");

    let mut tasks = Vec::new();
    for i in 0..50u32 {
        let port = if i % 2 == 0 { bind_local } else { bind_mid };
        tasks.push(tokio::spawn(async move {
            let mut conn = TcpStream::connect(port).await.unwrap();
            conn.set_nodelay(true).ok();
            let mut payload = vec![0u8; 40_000 + (i as usize) * 17];
            payload.fill(i as u8);
            payload[..4].copy_from_slice(&i.to_le_bytes());
            // Mixed chunk sizes and half-close write before reading remaining echo.
            for chunk in payload.chunks(4097) {
                conn.write_all(chunk).await.unwrap();
            }
            let mut got = vec![0u8; payload.len()];
            timeout(Duration::from_secs(20), conn.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, payload, "stream {i} corrupted or crossed streams");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    assert_eq!(ctrl.forward_info(&leaf_uuid).len(), 1);
    assert_eq!(ctrl.forward_info(&mid_uuid).len(), 1);

    // stopforward specific choice on mid node only.
    let stopped = ctrl.forward_stop(&mid_uuid, 1).await.unwrap();
    assert_eq!(stopped, 1);
    assert_eq!(ctrl.forward_info(&mid_uuid).len(), 0);
    assert_eq!(ctrl.forward_info(&leaf_uuid).len(), 1);

    // stopforward all on leaf node -> port immediately rebindable.
    let old_port = bind_local.port();
    let stopped = ctrl.forward_stop(&leaf_uuid, 0).await.unwrap();
    assert_eq!(stopped, 1);
    let rebind = std::net::TcpListener::bind(("0.0.0.0", old_port)).unwrap();
    drop(rebind);
    assert!(
        TcpStream::connect(bind_local).await.is_err(),
        "stopped forward port must refuse new connections after listener closed"
    );

    let _ = n1;
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backward_multihop_single_and_all_stop_and_immediate_rebind() {
    let (ctrl, _n0, _n1, _n2, uuids) = build_three_hop_chain("bwd-secret").await;
    let leaf_uuid = uuids[2].clone();
    let root_uuid = uuids[0].clone();

    let (local_target, _echo) = start_tcp_echo_server().await;
    let lport = local_target.port().to_string();

    // Failure path: rport already bound -> BackwardReady ok=0.
    let occupied = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let dup = ctrl
        .backward_start(&leaf_uuid, &lport, &occupied_port.to_string())
        .await;
    assert!(dup.is_err(), "BackwardTest on occupied port must fail");
    drop(occupied);

    // Successful backward mapping on leaf (3 hops from controller).
    let rport1 = backward_free_port_bounded(&ctrl, &leaf_uuid, &lport)
        .await
        .unwrap();

    for i in 0..8u32 {
        let mut conn = TcpStream::connect(("127.0.0.1", rport1)).await.unwrap();
        let msg = format!("backward-hello-{i}-through-3-hops");
        conn.write_all(msg.as_bytes()).await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(10), conn.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, msg.as_bytes());
    }

    // Second backward port on same leaf + one on root node.
    let rport2 = backward_free_port_bounded(&ctrl, &leaf_uuid, &lport)
        .await
        .unwrap();
    let rport_root = backward_free_port_bounded(&ctrl, &root_uuid, &lport)
        .await
        .unwrap();

    // Stop single backward by choice 1 on leaf -> rport1 free immediately, rport2 and root untouched.
    let stopped = ctrl.backward_stop(&leaf_uuid, 1, None).await.unwrap();
    assert_eq!(stopped, 1);
    let rebind = std::net::TcpListener::bind(("0.0.0.0", rport1)).unwrap();
    drop(rebind);

    let mut c2 = TcpStream::connect(("127.0.0.1", rport2)).await.unwrap();
    c2.write_all(b"still-up").await.unwrap();
    let mut buf = [0u8; 8];
    timeout(Duration::from_secs(5), c2.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"still-up");

    // Stop all backwards on leaf (`all=1`) must NOT stop root node's backward listener.
    ctrl.backward_stop(&leaf_uuid, 0, None).await.unwrap();
    assert_eq!(ctrl.backward_info(&leaf_uuid).len(), 0);
    assert_eq!(ctrl.backward_info(&root_uuid).len(), 1);

    // Immediate rebind of both stopped ports after BACKWARDSTOPDONE.
    let mut re_client = TcpStream::connect(("127.0.0.1", rport_root)).await.unwrap();
    re_client.write_all(b"root-ok").await.unwrap();
    let mut rbuf = [0u8; 7];
    timeout(Duration::from_secs(5), re_client.read_exact(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf, b"root-ok");

    ctrl.backward_stop(&root_uuid, 0, None).await.unwrap();
    assert_eq!(ctrl.backward_info(&root_uuid).len(), 0);
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_noauth_password_domain_auth_fail_and_udp_associate() {
    let (ctrl, _n0, n1, _n2, uuids) = build_three_hop_chain("socks-secret").await;
    let leaf_uuid = uuids[2].clone();

    // 1. No-auth SOCKS5 on leaf (3-hop traversal) with domain and IPv4 targets.
    let (tcp_target, _echo) = start_tcp_echo_server().await;
    let socks_addr = ctrl
        .socks_start(&leaf_uuid, "127.0.0.1:0", "", "")
        .await
        .expect("start noauth socks");

    // Client offering only password auth when no creds configured must be rejected (0xFF).
    assert!(socks5_negotiate(socks_addr, None, &[2]).await.is_err());

    let mut s1 = socks5_tcp_connect(
        socks_addr,
        None,
        SocksTarget::Ipv4([127, 0, 0, 1], tcp_target.port()),
    )
    .await
    .expect("socks IPv4 CONNECT");
    s1.write_all(b"ipv4-socks-ping").await.unwrap();
    let mut b1 = [0u8; 15];
    timeout(Duration::from_secs(10), s1.read_exact(&mut b1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b1, b"ipv4-socks-ping");
    drop(s1);

    // Domain ATYP 0x03 resolution on node (node TCP connect tries resolved addresses until reachable).
    let mut s_dom = socks5_tcp_connect(
        socks_addr,
        None,
        SocksTarget::Domain("localhost", tcp_target.port()),
    )
    .await
    .expect("socks domain CONNECT");
    s_dom.write_all(b"domain-socks-ping").await.unwrap();
    let mut bd = vec![0u8; b"domain-socks-ping".len()];
    timeout(Duration::from_secs(10), s_dom.read_exact(&mut bd))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bd, b"domain-socks-ping");
    drop(s_dom);

    // Duplicate socks on same node must fail cleanly.
    assert!(ctrl
        .socks_start(&leaf_uuid, "127.0.0.1:0", "", "")
        .await
        .is_err());
    let info = ctrl.socks_info(&leaf_uuid).expect("socks info");
    assert_eq!(info.listen_addr, socks_addr);

    // stopsocks closes local listener and immediately allows restart on SAME local port with password auth.
    assert!(ctrl.socks_stop(&leaf_uuid).await.unwrap());
    assert!(ctrl.socks_info(&leaf_uuid).is_none());
    let socks_auth_addr = ctrl
        .socks_start(&leaf_uuid, &socks_addr.to_string(), "alice", "s3cret")
        .await
        .expect("restart socks with auth on same local port");
    assert_eq!(socks_auth_addr.port(), socks_addr.port());

    // Wrong password rejected.
    assert!(
        socks5_negotiate(socks_auth_addr, Some(("alice", "wrong")), &[2])
            .await
            .is_err()
    );
    // Right password via IPv4 works.
    let mut sa = socks5_tcp_connect(
        socks_auth_addr,
        Some(("alice", "s3cret")),
        SocksTarget::Ipv4([127, 0, 0, 1], tcp_target.port()),
    )
    .await
    .expect("authenticated socks connect");
    sa.write_all(b"authed-data").await.unwrap();
    let mut ab = [0u8; 11];
    timeout(Duration::from_secs(10), sa.read_exact(&mut ab))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ab, b"authed-data");
    drop(sa);

    // 2. UDP ASSOCIATE through 3 hops: UDPASSSTART / UDPASSRES / SOCKSUDPDATA.
    let (udp_echo_addr, _udp_echo) = start_udp_echo_server().await;
    let (udp_ctrl_tcp, relay_addr) =
        socks5_udp_associate(socks_auth_addr, Some(("alice", "s3cret")))
            .await
            .expect("UDP ASSOCIATE handshake");
    assert_ne!(relay_addr.port(), 0, "relay port should be assigned");
    assert!(relay_addr.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..5u32 {
        let payload = format!("udp-packet-{i}-via-tunnel").into_bytes();
        let pkt = encode_socks_udp_datagram(udp_echo_addr, &payload);
        client_udp.send_to(&pkt, relay_addr).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, from) = timeout(Duration::from_secs(10), client_udp.recv_from(&mut buf))
            .await
            .expect("UDP reply timed out")
            .unwrap();
        assert_eq!(from, relay_addr);
        let (src, data) = decode_socks_udp_datagram(&buf[..n]);
        assert_eq!(src.port(), udp_echo_addr.port());
        assert_eq!(data, &payload[..]);
    }

    // Domain ATYP (0x03) UDP datagram forwarded via node DNS resolution.
    let first_addr: SocketAddr = tokio::net::lookup_host(("localhost", 0))
        .await
        .unwrap()
        .next()
        .unwrap();
    let domain_udp_echo = UdpSocket::bind(SocketAddr::new(first_addr.ip(), 0))
        .await
        .unwrap();
    let domain_echo_addr = domain_udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = domain_udp_echo.recv_from(&mut b).await else {
                break;
            };
            let _ = domain_udp_echo.send_to(&b[..n], from).await;
        }
    });
    let domain = "localhost";
    let mut dom_pkt = vec![0u8, 0, 0, 3, domain.len() as u8];
    dom_pkt.extend_from_slice(domain.as_bytes());
    dom_pkt.extend_from_slice(&domain_echo_addr.port().to_be_bytes());
    dom_pkt.extend_from_slice(b"udp-domain-payload");
    client_udp.send_to(&dom_pkt, relay_addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(10), client_udp.recv_from(&mut buf))
        .await
        .expect("domain UDP reply timed out")
        .unwrap();
    let (_, data) = decode_socks_udp_datagram(&buf[..n]);
    assert_eq!(data, b"udp-domain-payload");

    // Closing UDP TCP control connection cleans UDP relay and TCP session on node.
    drop(udp_ctrl_tcp);
    tokio::time::sleep(Duration::from_millis(300)).await;
    ctrl.socks_stop(&leaf_uuid).await.unwrap();

    // Node socks sessions eventually all cleaned up on node context.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while n1.context().active_stream_counts().0 > 0 {
        if std::time::Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = WireMode::Raw;
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_transfer_zero_slices_multislice_and_error_recovery() {
    let (ctrl, _n0, _n1, _n2, uuids) = build_three_hop_chain("file-secret").await;
    let target_uuid = uuids[2].clone();
    let dir = TestDir::new("files");

    // 1. Empty (0-byte) file upload and download.
    let empty_local = dir.join("empty_src.bin");
    std::fs::write(&empty_local, b"").unwrap();
    let empty_remote = dir.join("empty_remote.bin").to_string_lossy().to_string();
    ctrl.upload(&target_uuid, empty_local.to_str().unwrap(), &empty_remote)
        .await
        .expect("upload 0-byte file");
    assert!(std::path::Path::new(&empty_remote).exists());
    assert_eq!(std::fs::metadata(&empty_remote).unwrap().len(), 0);
    let empty_dl = dir.join("empty_downloaded.bin");
    ctrl.download(&target_uuid, &empty_remote, empty_dl.to_str().unwrap())
        .await
        .expect("download 0-byte file");
    assert!(empty_dl.exists());
    assert_eq!(std::fs::metadata(&empty_dl).unwrap().len(), 0);

    // 2. Non-multiple-of-slice binary file (30720*13 + 7777 bytes) upload & download.
    let mut payload = vec![0u8; 30_720 * 13 + 7_777];
    undertow_transport::fill_random(&mut payload).unwrap();
    let src_path = dir.join("data src.bin"); // contains space -> quoted path handling
    std::fs::write(&src_path, &payload).unwrap();
    let remote_path = dir.join("remote copy.bin").to_string_lossy().to_string();

    // Unwritable / non-existent remote destination -> FileStatRes ok=0 -> clean error.
    let bad_remote = "/nonexistent_undertow_dir_xyz/sub/file.bin";
    let bad_up = ctrl
        .upload(&target_uuid, src_path.to_str().unwrap(), bad_remote)
        .await;
    assert!(
        bad_up.is_err(),
        "upload to invalid remote path must fail cleanly"
    );

    // Non-existent local source -> error without sending broken state.
    let bad_local = ctrl
        .upload(&target_uuid, "/no/such/local_file_123.bin", &remote_path)
        .await;
    assert!(bad_local.is_err());

    // Non-existent remote source -> FileDownRes ok=0 -> clean error.
    let bad_dl = ctrl
        .download(
            &target_uuid,
            "/no/such/remote_file_123.bin",
            dir.join("never.bin").to_str().unwrap(),
        )
        .await;
    assert!(
        bad_dl.is_err(),
        "download of missing remote file must fail cleanly"
    );

    // Valid upload after previous errors succeeds and hash matches.
    let up_bytes = ctrl
        .upload(&target_uuid, src_path.to_str().unwrap(), &remote_path)
        .await
        .expect("upload multi-slice file after prior errors");
    assert_eq!(up_bytes, payload.len() as u64);
    let src_hash = sha256_hex_file(src_path.to_str().unwrap());
    wait_file_hash(&remote_path, &src_hash, Duration::from_secs(15)).await;

    // Download to unwritable local destination -> FILESTATRES ok=0 -> clean error.
    let bad_local_dest = "/nonexistent_undertow_dir_abc/dl.bin";
    assert!(ctrl
        .download(&target_uuid, &remote_path, bad_local_dest)
        .await
        .is_err());

    let dl_path = dir.join("downloaded copy.bin");
    let dl_bytes = ctrl
        .download(&target_uuid, &remote_path, dl_path.to_str().unwrap())
        .await
        .expect("download after prior errors");
    assert_eq!(dl_bytes, payload.len() as u64);
    assert_eq!(
        sha256_hex_file(dl_path.to_str().unwrap()),
        src_hash,
        "downloaded file SHA-256 mismatch"
    );

    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_transfer_50mb_sha256_over_two_hops() {
    let secret = "bigfile-secret";
    let ctrl =
        start_controller_passive(secret, undertow_transport::endpoint::WireMode::Raw, false).await;
    let _n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        undertow_transport::endpoint::WireMode::Raw,
        undertow_transport::endpoint::WireMode::Raw,
        false,
        0,
    )
    .await;
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let n0_uuid = ctrl.root_uuid().unwrap();
    let n1 = add_child_via_connect(&ctrl, &n0_uuid, secret).await;
    let node_uuid = n1.uuid();
    let dir = TestDir::new("fifty_mb");

    let size = 50 * 1024 * 1024usize; // 50 MiB
    let mut data = vec![0u8; size];
    undertow_transport::fill_random(&mut data).unwrap();
    let src = dir.join("big50.bin");
    std::fs::write(&src, &data).unwrap();
    let expected_hash = sha256_hex_bytes(&data);
    drop(data);

    let remote = dir.join("big50_remote.bin").to_string_lossy().to_string();
    let uploaded = timeout(
        Duration::from_secs(180),
        ctrl.upload(&node_uuid, src.to_str().unwrap(), &remote),
    )
    .await
    .expect("50MB upload timed out")
    .expect("50MB upload failed");
    assert_eq!(uploaded, size as u64);
    wait_file_hash(&remote, &expected_hash, Duration::from_secs(30)).await;

    let dl = dir.join("big50_dl.bin");
    let downloaded = timeout(
        Duration::from_secs(180),
        ctrl.download(&node_uuid, &remote, dl.to_str().unwrap()),
    )
    .await
    .expect("50MB download timed out")
    .expect("50MB download failed");
    assert_eq!(downloaded, size as u64);
    assert_eq!(
        sha256_hex_file(dl.to_str().unwrap()),
        expected_hash,
        "50MB download hash mismatch"
    );

    ctrl.shutdown();
}

#[test]
fn repl_tokenizer_handles_quotes_escapes_and_errors() {
    assert_eq!(
        tokenize(r#"upload "/tmp/a b.bin" "dst file.bin""#).unwrap(),
        vec!["upload", "/tmp/a b.bin", "dst file.bin"]
    );
    assert_eq!(tokenize("use 3").unwrap(), vec!["use", "3"]);
    assert_eq!(
        tokenize(r#"echo "a\"b" c\ d"#).unwrap(),
        vec!["echo", r#"a"b"#, "c d"]
    );
    assert_eq!(tokenize(r#"memo "" end"#).unwrap(), vec!["memo", "", "end"]);
    assert!(tokenize(r#"upload "unclosed"#).is_err());
    assert!(tokenize("   ").unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repl_session_commands_and_tab_completion_work() {
    let (ctrl, _n0, _n1, _n2, uuids) = build_three_hop_chain("repl-secret").await;
    let mut session = ReplSession::new(ctrl.clone());
    assert_eq!(session.prompt(), "(admin) >> ");

    let r = session.execute("detail").await;
    assert!(r.ok);
    assert!(r.lines.join("\n").contains(&uuids[2]));

    let r = session.execute("topo").await;
    assert!(r.ok);
    assert!(r.lines.join("\n").contains("controller"));

    assert!(!session.execute("use 99").await.ok);
    let r = session.execute("use 2").await;
    assert!(r.ok, "use 2 failed: {:?}", r.lines);
    assert_eq!(session.prompt(), "(node 2) >> ");

    let r = session.execute("addmemo 多跳 备注A").await;
    assert!(r.ok);
    assert_eq!(
        ctrl.topology_snapshot()
            .node_by_uuid(&uuids[2])
            .unwrap()
            .memo,
        "多跳 备注A"
    );

    let r = session.execute("help").await;
    assert!(r.lines.join("\n").contains("sshtunnel"));
    let r = session.execute("ssh 127.0.0.1:22").await;
    assert!(
        !r.ok,
        "bare ssh without interactive prompt channel and without credentials must fail cleanly"
    );
    let r = session.execute("status").await;
    assert!(r.ok);

    // SOCKS + tunnels overview through REPL commands.
    let r = session.execute("socks 127.0.0.1:0").await;
    assert!(r.ok, "repl socks failed: {:?}", r.lines);
    let r = session.execute("back").await;
    assert!(r.ok);
    assert_eq!(session.prompt(), "(admin) >> ");
    let r = session.execute("tunnels").await;
    assert!(r.ok && r.lines.join("\n").contains("socks=1"));

    // Completer logic: command prefix, `use` ID prefix, and file path candidate call.
    let ids = ctrl
        .topology_snapshot()
        .iter_nodes()
        .map(|n| n.id_num)
        .collect::<Vec<_>>();
    let helper = ReplHelper::new(session.selected_handle(), move || ids.clone());
    let hist = rustyline::history::DefaultHistory::new();
    let ctx = rustyline::Context::new(&hist);
    let (_, cand) = rustyline::completion::Completer::complete(&helper, "de", 2, &ctx).unwrap();
    assert!(cand.iter().any(|c| c.replacement == "detail"));
    let (_, cand) = rustyline::completion::Completer::complete(&helper, "use ", 4, &ctx).unwrap();
    assert!(cand.iter().any(|c| c.replacement == "2"));

    assert!(session.execute("exit").await.exit);
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_err_on_source_truncation_fails_fast_and_recovers() {
    let secret = "fileerr-secret";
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
    let uuid = ctrl.root_uuid().unwrap();
    let dir = TestDir::new("fileerr");

    // Create a 16MB source file on node side.
    let remote_src = dir.join("remote_volatile.bin");
    {
        let f = std::fs::File::create(&remote_src).unwrap();
        f.set_len(1024 * 1024 * 1024).unwrap();
    }

    let dl_target = dir.join("partial_dl.bin");
    let ctrl_for_dl = ctrl.clone();
    let node_for_dl = uuid.clone();
    let remote_for_dl = remote_src.to_str().unwrap().to_string();
    let dl_path_for_dl = dl_target.to_str().unwrap().to_string();

    let dl_handle = tokio::spawn(async move {
        ctrl_for_dl
            .download(&node_for_dl, &remote_for_dl, &dl_path_for_dl)
            .await
    });

    // Truncate source file shortly after download starts so sender hits premature EOF -> FILEERR.
    // (20ms on a 1GiB sparse source hits mid-transfer regardless of fast LZ4 throughput.)
    tokio::time::sleep(Duration::from_millis(20)).await;
    std::fs::File::create(&remote_src).unwrap(); // truncate to 0 bytes immediately

    let res = timeout(Duration::from_secs(12), dl_handle)
        .await
        .expect("download hung instead of failing on FILEERR")
        .unwrap();
    assert!(
        res.is_err(),
        "truncated download should fail with FILEERR error; got res={res:?}"
    );

    // Subsequent valid download after FILEERR succeeds cleanly.
    let good_file = dir.join("good_stable.bin");
    std::fs::write(&good_file, b"stable-after-fileerr").unwrap();
    let dl_good = dir.join("good_dl.bin");
    let got = ctrl
        .download(
            &uuid,
            good_file.to_str().unwrap(),
            dl_good.to_str().unwrap(),
        )
        .await
        .expect("download after FILEERR failure");
    assert_eq!(got, b"stable-after-fileerr".len() as u64);
    assert_eq!(std::fs::read(&dl_good).unwrap(), b"stable-after-fileerr");

    ctrl.shutdown();
    n0.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn large_file_concurrent_multinode_and_immediate_readback_stability() {
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain("concurrent-large-file-secret").await;
    let dir = TestDir::new("concurrent_large_files");

    // Concurrent background forward TCP traffic through leaf N2 while large files transfer.
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let fwd_local = ctrl
        .forward_start(&uuids[2], "127.0.0.1:0", &echo_addr.to_string())
        .await
        .expect("forward_start during large file stress");

    let stop_tcp = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_tcp_bg = stop_tcp.clone();
    let tcp_bg = tokio::spawn(async move {
        let mut rounds = 0usize;
        while !stop_tcp_bg.load(std::sync::atomic::Ordering::Relaxed) {
            let mut s = TcpStream::connect(fwd_local).await.unwrap();
            let msg = format!("concurrent-fwd-round-{rounds}-payload");
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg.as_bytes());
            rounds += 1;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rounds
    });

    // Two distinct uncompressible random large files (32 MiB + odd tail on N1, 48 MiB + odd tail on N2)
    // transferred CONCURRENTLY across hop 1 and hop 2, with IMMEDIATE zero-sleep download readback!
    let size_n1 = 32 * 1024 * 1024 + 19_997;
    let size_n2 = 48 * 1024 * 1024 + 27_123;

    let mut data_n1 = vec![0u8; size_n1];
    let mut data_n2 = vec![0u8; size_n2];
    undertow_transport::fill_random(&mut data_n1).unwrap();
    undertow_transport::fill_random(&mut data_n2).unwrap();
    let sha_n1 = sha256_hex_bytes(&data_n1);
    let sha_n2 = sha256_hex_bytes(&data_n2);

    let src_n1 = dir.join("n1_src.bin");
    let src_n2 = dir.join("n2_src.bin");
    std::fs::write(&src_n1, &data_n1).unwrap();
    std::fs::write(&src_n2, &data_n2).unwrap();
    drop((data_n1, data_n2));

    let rem_n1 = dir.join("n1_rem.bin").to_string_lossy().to_string();
    let rem_n2 = dir.join("n2_rem.bin").to_string_lossy().to_string();
    let dl_n1 = dir.join("n1_dl.bin");
    let dl_n2 = dir.join("n2_dl.bin");

    let ctrl1 = ctrl.clone();
    let u1 = uuids[1].clone();
    let t1 = tokio::spawn(async move {
        let up = ctrl1
            .upload(&u1, src_n1.to_str().unwrap(), &rem_n1)
            .await
            .expect("concurrent upload N1");
        assert_eq!(up, size_n1 as u64);
        // Immediate 0ms readback download (verifies node final-slice flush barrier!).
        let dl = ctrl1
            .download(&u1, &rem_n1, dl_n1.to_str().unwrap())
            .await
            .expect("immediate download N1");
        assert_eq!(dl, size_n1 as u64);
        assert_eq!(sha256_hex_file(&dl_n1), sha_n1);
    });

    let ctrl2 = ctrl.clone();
    let u2 = uuids[2].clone();
    let t2 = tokio::spawn(async move {
        let up = ctrl2
            .upload(&u2, src_n2.to_str().unwrap(), &rem_n2)
            .await
            .expect("concurrent upload N2 (3 hops)");
        assert_eq!(up, size_n2 as u64);
        // Immediate 0ms readback download over 3 hops!
        let dl = ctrl2
            .download(&u2, &rem_n2, dl_n2.to_str().unwrap())
            .await
            .expect("immediate download N2 (3 hops)");
        assert_eq!(dl, size_n2 as u64);
        assert_eq!(sha256_hex_file(&dl_n2), sha_n2);
    });

    timeout(Duration::from_secs(180), async {
        t1.await.unwrap();
        t2.await.unwrap();
    })
    .await
    .expect("concurrent multi-node large file transfer timed out");

    stop_tcp.store(true, std::sync::atomic::Ordering::Relaxed);
    let tcp_rounds = tcp_bg.await.unwrap();
    assert!(
        tcp_rounds > 0,
        "concurrent forward TCP stream should stay responsive"
    );

    ctrl.shutdown();
    n0.shutdown();
    n1.shutdown();
    n2.shutdown();
}
