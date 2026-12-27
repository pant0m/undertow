mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};
use undertow_core::FileProgress;
use undertow_node::{spawn_node, NodeMode};
use undertow_server::ControllerConfig;
use undertow_transport::endpoint::WireMode;

fn attach_observer(cfg: &mut undertow_node::NodeConfig, seen: &Arc<Mutex<BTreeSet<u16>>>) {
    let obs: undertow_transport::channel::FrameObserver = {
        let seen = seen.clone();
        Arc::new(move |mt| {
            seen.lock().unwrap().insert(mt);
        })
    };
    cfg.upstream.frame_observer = Some(obs.clone());
    cfg.downstream.frame_observer = Some(obs);
}

async fn wait_predicate<F: Fn() -> bool>(dur: Duration, what: &str, pred: F) {
    let deadline = Instant::now() + dur;
    while !pred() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_live_suite(wire: WireMode, tls: bool, tap: bool) -> BTreeSet<u16> {
    if tap {
        assert!(wire == WireMode::Raw && !tls);
    }
    let secret = format!("all-live-{:?}-{}-secret", wire, tls);
    let mut cfg = ControllerConfig::new(
        undertow_server::ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        secret.clone(),
    );
    cfg.wire_mode = wire;
    cfg.tls_enable = tls;
    cfg.domain = "localhost".to_string();
    cfg.heartbeat = true;
    cfg.root_reconnect = true;
    cfg.reconnect_interval_secs = 1;
    let seen = Arc::new(Mutex::new(BTreeSet::new()));
    if tap {
        let s = seen.clone();
        cfg.frame_observer = Some(Arc::new(move |mt| {
            s.lock().unwrap().insert(mt);
        }));
    }
    let ctrl = undertow_server::Controller::start(cfg).await.unwrap();
    let ctrl_addr = ctrl.local_addr().unwrap();
    let root_connect_target = ctrl_addr.to_string();

    // Root node N0 (real server-side active client connecting upstream to controller/tap).
    let n0_cfg = make_node_config(
        NodeMode::Active {
            connect_addr: root_connect_target,
            reconnect_secs: 1,
        },
        wire,
        wire,
        tls,
        &secret,
    );
    let mut n0_cfg = n0_cfg;
    if tap {
        attach_observer(&mut n0_cfg, &seen);
    }
    let n0 = spawn_node(n0_cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(20))
        .await
        .unwrap();
    ctrl.wait_for_topology(Duration::from_secs(15), |t| {
        t.len() == 1 && t.iter_nodes().all(|n| !n.current_hostname.is_empty())
    })
    .await
    .expect("root MYINFO detail received");
    let n0_uuid = wait_assigned_uuid(&n0).await;

    // Passive child N1 behind root N0 (second real node), linked through tap2 when in raw tap mode.
    let mut n1_cfg = make_node_config(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        wire,
        wire,
        tls,
        &secret,
    );
    if tap {
        attach_observer(&mut n1_cfg, &seen);
    }
    let n1 = spawn_node(n1_cfg).await.unwrap();
    let child_dial_addr = n1.listen_addr().unwrap().to_string();
    connect_node_retry(&ctrl, &n0_uuid, &child_dial_addr, Duration::from_secs(20))
        .await
        .expect("connect passive child N1 via root N0");
    ctrl.wait_for_topology(Duration::from_secs(15), |t| t.len() == 2)
        .await
        .expect("N1 joined topology");
    let n1_uuid = wait_assigned_uuid(&n1).await;

    // 1. MYINFO (4) already verified via hostname; MYMEMO (5) add & delete.
    assert!(ctrl.topology_snapshot().node_by_uuid(&n1_uuid).is_some());
    ctrl.add_memo(&n1_uuid, "live-memo-验证").await.unwrap();
    assert_eq!(
        ctrl.topology_snapshot()
            .node_by_uuid(&n1_uuid)
            .unwrap()
            .memo,
        "live-memo-验证"
    );
    ctrl.del_memo(&n1_uuid).await.unwrap();

    // 2. LISTENREQ (11) / LISTENRES (12).
    let extra_listen_port = free_port();
    ctrl.listen(&n0_uuid, 0, &format!("127.0.0.1:{extra_listen_port}"))
        .await
        .expect("listen on N0 via LISTENREQ/RES");

    // 3. SHELL* (6..=10) on child N1 through multi-hop route.
    let sh = ctrl.shell_start(&n1_uuid).await.expect("shell_start on N1");
    sh.send_line("echo LIVE_SH_$((31415+9265))").await.unwrap();
    collect_session_until(&sh, "LIVE_SH_40680", Duration::from_secs(15))
        .await
        .expect("shell stdout marker");
    sh.send_line("echo LIVE_ERR_$((100+7)) 1>&2").await.unwrap();
    collect_session_until(&sh, "LIVE_ERR_107", Duration::from_secs(15))
        .await
        .expect("shell stderr merged marker");
    sh.send_line("exit").await.unwrap();
    expect_session_exit(&sh, Duration::from_secs(15))
        .await
        .unwrap();
    sh.close().await;

    // 4. SSH* (13..=17) against real TCP SSH server (russh server protocol).
    let ssh_srv = TestSshServer::start("liveu", "livep", "livek").await;
    let ssh_addr_str = ssh_srv.addr.to_string();
    let ssh_h = ctrl
        .ssh_start(&n1_uuid, 0, &ssh_addr_str, "liveu", "livep", None)
        .await
        .expect("ssh password session");
    ssh_h.send_line("echo LIVE_SSH_$((200*3))").await.unwrap();
    collect_session_until(&ssh_h, "LIVE_SSH_600", Duration::from_secs(15))
        .await
        .expect("ssh command result");
    ssh_h.send_line("exit").await.unwrap();
    expect_session_exit(&ssh_h, Duration::from_secs(15))
        .await
        .unwrap();
    ssh_h.close().await;

    // 5. SSHTUNNELREQ/RES (18,19) on raw and http non-TLS TCP links.
    if !tls && wire != WireMode::Ws && wire != WireMode::Grpc && wire != WireMode::Quic {
        let target_n = spawn_node(make_node_config(
            NodeMode::Passive {
                listen_addr: "127.0.0.1:0".to_string(),
            },
            wire,
            wire,
            tls,
            &secret,
        ))
        .await
        .unwrap();
        let t_port = target_n.listen_addr().unwrap().port();
        ctrl.ssh_tunnel(
            &n0_uuid,
            0,
            &ssh_addr_str,
            &t_port.to_string(),
            "liveu",
            "livep",
            None,
        )
        .await
        .expect("sshtunnel joining passive target node via direct-tcpip");
        let t_uuid = wait_assigned_uuid(&target_n).await;
        ctrl.wait_for_topology(Duration::from_secs(15), |t| {
            t.node_by_uuid(&t_uuid).is_some() && t.get_route(&t_uuid).is_some()
        })
        .await
        .expect("sshtunnel child visible in topology with route");
        target_n.shutdown();
    }

    // 6. File transfer: FILESTATREQ/RES (20/21), FILEDATA (22), FILEDOWNREQ/RES (24/25).
    let dir = TestDir::new(&format!("live_files_{:?}_{tls}", wire));
    let mut blob = vec![0u8; 4 * 1024 * 1024 + 333];
    undertow_transport::fill_random(&mut blob).unwrap();
    let src_file = dir.join("src_blob.bin");
    std::fs::write(&src_file, &blob).unwrap();
    let blob_sha = sha256_hex_bytes(&blob);

    let remote_blob = dir.join("node_blob_copy.bin").to_string_lossy().to_string();
    ctrl.upload(&n1_uuid, src_file.to_str().unwrap(), &remote_blob)
        .await
        .expect("upload 4MiB multi-hop");
    wait_file_hash(&remote_blob, &blob_sha, Duration::from_secs(25)).await;

    let dl_file = dir.join("downloaded_blob.bin");
    ctrl.download(&n1_uuid, &remote_blob, dl_file.to_str().unwrap())
        .await
        .expect("download 4MiB multi-hop");
    wait_file_hash(&dl_file, &blob_sha, Duration::from_secs(25)).await;

    // 0-byte file roundtrip (slice_count == 0 edge case).
    let zero_src = dir.join("zero_src.bin");
    std::fs::write(&zero_src, b"").unwrap();
    let zero_remote = dir.join("zero_remote.bin").to_string_lossy().to_string();
    ctrl.upload(&n1_uuid, zero_src.to_str().unwrap(), &zero_remote)
        .await
        .expect("0-byte upload");
    let zero_dl = dir.join("zero_dl.bin");
    ctrl.download(&n1_uuid, &zero_remote, zero_dl.to_str().unwrap())
        .await
        .expect("0-byte download");
    assert_eq!(std::fs::metadata(&zero_dl).unwrap().len(), 0);

    // FileStatRes ok=0 (21 failure branch) and FileDownRes ok=0 (25 failure branch).
    assert!(ctrl
        .upload(
            &n1_uuid,
            src_file.to_str().unwrap(),
            "/nonexistent_dir_undertow_live_zz/f.bin"
        )
        .await
        .is_err());
    assert!(ctrl
        .download(
            &n1_uuid,
            "/nonexistent_remote_file_undertow_live_zz.bin",
            dir.join("should_not_download.bin").to_str().unwrap(),
        )
        .await
        .is_err());

    // FILEERR (23) in BOTH directions via deterministic mid-transfer truncation.
    let trunc_up = dir.join("trunc_up_src.bin");
    let trunc_up_data = vec![0x5au8; 8 * 1024 * 1024];
    std::fs::write(&trunc_up, &trunc_up_data).unwrap();
    let trunc_up_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trunc_up_path = trunc_up.clone();
    let cb_up = {
        let flag = trunc_up_once.clone();
        move |ev: FileProgress| {
            if matches!(ev, FileProgress::Bytes { .. })
                && !flag.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&trunc_up_path) {
                    let _ = f.set_len(1);
                }
            }
        }
    };
    let up_failed = ctrl
        .upload_with_progress(
            &n1_uuid,
            trunc_up.to_str().unwrap(),
            &dir.join("trunc_up_remote.bin").to_string_lossy(),
            Some(Arc::new(cb_up)),
        )
        .await;
    assert!(
        up_failed.is_err(),
        "truncated upload must emit FILEERR and fail"
    );

    let trunc_dl_remote = dir.join("trunc_dl_remote_src.bin");
    std::fs::write(&trunc_dl_remote, vec![0x33u8; 8 * 1024 * 1024]).unwrap();
    let trunc_dl_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trunc_dl_path = trunc_dl_remote.clone();
    let cb_dl = {
        let flag = trunc_dl_once.clone();
        move |ev: FileProgress| {
            if matches!(ev, FileProgress::Bytes { .. })
                && !flag.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&trunc_dl_path) {
                    let _ = f.set_len(1);
                }
            }
        }
    };
    let dl_failed = ctrl
        .download_with_progress(
            &n1_uuid,
            &trunc_dl_remote.to_string_lossy(),
            dir.join("trunc_dl_local_out.bin").to_str().unwrap(),
            Some(Arc::new(cb_dl)),
        )
        .await;
    assert!(
        dl_failed.is_err(),
        "node hitting truncated source must emit FILEERR"
    );

    // Recovery upload after FILEERR on same node pair must still succeed.
    let recovery_remote = dir.join("after_err_ok.bin").to_string_lossy().to_string();
    ctrl.upload(&n1_uuid, src_file.to_str().unwrap(), &recovery_remote)
        .await
        .expect("upload after FILEERR must recover cleanly");
    wait_file_hash(&recovery_remote, &blob_sha, Duration::from_secs(25)).await;

    // 7. SOCKS* + UDP* (26..=32) on root N0 with username/password auth.
    let (echo_addr, _tcp_echo) = start_tcp_echo_server().await;
    let (udp_echo_addr, _udp_echo) = start_udp_echo_server().await;
    let socks_addr = ctrl
        .socks_start(&n0_uuid, "127.0.0.1:0", "alice", "s3cret")
        .await
        .expect("socks_start with auth");
    {
        let mut c = socks5_tcp_connect(
            socks_addr,
            Some(("alice", "s3cret")),
            SocksTarget::Domain("127.0.0.1", echo_addr.port()),
        )
        .await
        .expect("socks5 TCP connect via auth");
        let payload = vec![0x7bu8; 65_537];
        c.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(15), c.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        c.shutdown().await.ok();
        drop(c);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    {
        let (tcp_ctrl, relay_addr) = socks5_udp_associate(socks_addr, Some(("alice", "s3cret")))
            .await
            .unwrap();
        let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..4u32 {
            let body = format!("live-udp-datagram-{i}");
            u.send_to(
                &encode_socks_udp_datagram(udp_echo_addr, body.as_bytes()),
                relay_addr,
            )
            .await
            .unwrap();
            let mut b = vec![0u8; 4096];
            let (n, _) = timeout(Duration::from_secs(10), u.recv_from(&mut b))
                .await
                .unwrap()
                .unwrap();
            let (_, data) = decode_socks_udp_datagram(&b[..n]);
            assert_eq!(data, body.as_bytes());
        }
        drop(tcp_ctrl);
    }
    ctrl.socks_stop(&n0_uuid).await.unwrap();

    // 8. FORWARD* (33..=37) through child N1 multi-hop.
    let fwd_port = free_port();
    let fwd_local = ctrl
        .forward_start(
            &n1_uuid,
            &format!("127.0.0.1:{fwd_port}"),
            &echo_addr.to_string(),
        )
        .await
        .expect("forward_start");
    {
        let mut c = TcpStream::connect(fwd_local).await.unwrap();
        let mut msg = vec![0u8; 131_123];
        undertow_transport::fill_random(&mut msg).unwrap();
        c.write_all(&msg).await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(15), c.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
        c.shutdown().await.ok();
        drop(c);
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    ctrl.forward_stop(&n1_uuid, 0).await.unwrap();
    assert!(ctrl.forward_info(&n1_uuid).is_empty());

    // 9. BACKWARD* (38..=45) through child N1 multi-hop.
    let lport_str = echo_addr.port().to_string();
    let rport = backward_free_port_bounded(&ctrl, &n1_uuid, &lport_str)
        .await
        .expect("backward_start via backward_free_port_bounded");
    {
        let mut c = TcpStream::connect(("127.0.0.1", rport)).await.unwrap();
        c.write_all(b"backward-live-payload-check").await.unwrap();
        let want = b"backward-live-payload-check";
        let mut got = vec![0u8; want.len()];
        timeout(Duration::from_secs(15), c.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, want);
        c.shutdown().await.ok();
        drop(c);
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    ctrl.backward_stop(&n1_uuid, 0, None).await.unwrap();
    assert!(ctrl.backward_info(&n1_uuid).is_empty());

    // 10. SHUTDOWN (52) to remote node -> node shuts down -> parent sends NODEOFFLINE (48).
    let mut sd_cfg = make_node_config(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        wire,
        wire,
        tls,
        &secret,
    );
    if tap {
        attach_observer(&mut sd_cfg, &seen);
    }
    let sd_child = spawn_node(sd_cfg).await.unwrap();
    connect_node_retry(
        &ctrl,
        &n0_uuid,
        &sd_child.listen_addr().unwrap().to_string(),
        Duration::from_secs(15),
    )
    .await
    .unwrap();
    let sd_uuid = wait_assigned_uuid(&sd_child).await;
    ctrl.wait_for_topology(Duration::from_secs(10), |t| {
        t.node_by_uuid(&sd_uuid).is_some()
    })
    .await
    .unwrap();

    let mut ev_off = ctrl.subscribe_events();
    ctrl.shutdown_node(&sd_uuid).await.unwrap();
    expect_event(
        &mut ev_off,
        |ev| matches!(ev, undertow_server::ControllerEvent::NodeOffline { uuid, .. } if uuid == &sd_uuid),
        Duration::from_secs(15),
    )
    .await
    .expect("NODEOFFLINE wire message after remote SHUTDOWN");
    wait_predicate(Duration::from_secs(5), "node shutdown flag set", || {
        sd_child.context().is_shutting_down()
    })
    .await;

    // 11. Root link drop -> UPSTREAMOFFLINE (50) broadcast to child, reconnect -> UPSTREAMREONLINE (51)
    // and NODEREONLINE (49) for surviving child N1.
    let mut ev_re = ctrl.subscribe_events();
    n0.force_disconnect_upstream();
    expect_event(
        &mut ev_re,
        |ev| matches!(ev, undertow_server::ControllerEvent::NodeReonline { uuid, .. } if uuid == &n1_uuid),
        Duration::from_secs(25),
    )
    .await
    .expect("NODEREONLINE wire message for child after root reconnect");

    // Post-reconnect multi-hop shell proves link and child tunnels are healthy again.
    let sh_post = ctrl
        .shell_start(&n1_uuid)
        .await
        .expect("shell after root reconnect");
    sh_post
        .send_line("echo POST_RECONNECT_$((64*2))")
        .await
        .unwrap();
    collect_session_until(&sh_post, "POST_RECONNECT_128", Duration::from_secs(15))
        .await
        .expect("post-reconnect shell output");
    let _ = ctrl.shell_resize(&n1_uuid, 120, 40).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    sh_post.send_line("exit").await.unwrap();
    sh_post.close().await;

    // 12. HEARTBEAT (53) emitted by controller heartbeat loop every 10s to root N0.
    wait_predicate(
        Duration::from_secs(18),
        "HEARTBEAT received by root node",
        || n0.context().heartbeat_count() >= 1,
    )
    .await;

    ctrl.shutdown();
    n1.shutdown();
    n0.shutdown();
    drop((ssh_srv, sd_child));

    if tap {
        let result = seen.lock().unwrap().clone();
        return result;
    }
    BTreeSet::new()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn raw_all_58_message_types_observed_via_frame_observer_and_all_features() {
    let seen = run_live_suite(WireMode::Raw, false, true).await;
    let expected: BTreeSet<u16> = (0u16..=57).collect();
    let missing: Vec<u16> = expected.difference(&seen).copied().collect();
    assert!(
        missing.is_empty(),
        "expected all 58 wire message types 0..=57 via frame observer; missing={missing:?}, observed {} types",
        seen.len()
    );
    assert_eq!(seen.len(), 58);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn raw_tls_all_features_live_server_and_client() {
    run_live_suite(WireMode::Raw, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ws_plain_all_features_live_server_and_client() {
    run_live_suite(WireMode::Ws, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ws_tls_all_features_live_server_and_client() {
    run_live_suite(WireMode::Ws, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn http_plain_all_features_live_server_and_client() {
    run_live_suite(WireMode::Http, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn http_tls_all_features_live_server_and_client() {
    run_live_suite(WireMode::Http, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn quic_all_features_live_server_and_client() {
    run_live_suite(WireMode::Quic, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn grpc_plain_all_features_live_server_and_client() {
    run_live_suite(WireMode::Grpc, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn grpcs_tls_all_features_live_server_and_client() {
    run_live_suite(WireMode::Grpc, true, false).await;
}
