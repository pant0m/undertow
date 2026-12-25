mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tokio::time::{timeout, Instant};
use undertow_core::FileProgress;
use undertow_node::{spawn_node, NodeMode};
use undertow_protocol::{MAX_PAYLOAD_LEN, MAX_ROUTE_LEN};
use undertow_server::ControllerConfig;
use undertow_transport::endpoint::WireMode;

struct RawTap {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<BTreeSet<u16>>>,
    conn_aborts: Arc<Mutex<Vec<AbortHandle>>>,
    accept_abort: AbortHandle,
}

impl Drop for RawTap {
    fn drop(&mut self) {
        self.accept_abort.abort();
        for h in self.conn_aborts.lock().unwrap().drain(..) {
            h.abort();
        }
    }
}

async fn pump_one_way<R, W>(
    mut r: R,
    mut w: W,
    seen: Arc<Mutex<BTreeSet<u16>>>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 65_536];
    let mut acc: Vec<u8> = Vec::with_capacity(131_072);
    // Each TCP direction begins with a 16-byte PreAuth token before binary frames begin.
    let mut preauth_left = 16usize;
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        w.write_all(&buf[..n]).await?;
        let skip = preauth_left.min(n);
        preauth_left -= skip;
        acc.extend_from_slice(&buf[skip..n]);

        let mut consumed = 0usize;
        loop {
            let rem = &acc[consumed..];
            if rem.len() < 34 {
                break;
            }
            let route_len = u32::from_be_bytes([rem[22], rem[23], rem[24], rem[25]]) as usize;
            if route_len > MAX_ROUTE_LEN {
                break;
            }
            let hdr_total = 34 + route_len;
            if rem.len() < hdr_total {
                break;
            }
            let data_len = u64::from_be_bytes([
                rem[26 + route_len],
                rem[27 + route_len],
                rem[28 + route_len],
                rem[29 + route_len],
                rem[30 + route_len],
                rem[31 + route_len],
                rem[32 + route_len],
                rem[33 + route_len],
            ]);
            if data_len > MAX_PAYLOAD_LEN as u64 {
                break;
            }
            let total = hdr_total + data_len as usize;
            if rem.len() < total {
                break;
            }
            let mt = u16::from_be_bytes([rem[20], rem[21]]);
            seen.lock().unwrap().insert(mt);
            consumed += total;
        }
        if consumed > 0 {
            acc.drain(..consumed);
        }
        if acc.len() > 4 * 1024 * 1024 {
            acc.clear();
        }
    }
    let _ = w.shutdown().await;
    Ok(())
}

async fn start_raw_tap(target: std::net::SocketAddr) -> RawTap {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(BTreeSet::new()));
    let conn_aborts: Arc<Mutex<Vec<AbortHandle>>> = Arc::new(Mutex::new(Vec::new()));

    let seen_srv = seen.clone();
    let aborts_srv = conn_aborts.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((in_c, _)) = listener.accept().await else {
                break;
            };
            let Ok(out_c) = TcpStream::connect(target).await else {
                continue;
            };
            in_c.set_nodelay(true).ok();
            out_c.set_nodelay(true).ok();
            let s1 = seen_srv.clone();
            let s2 = seen_srv.clone();
            let j = tokio::spawn(async move {
                let (r1, w1) = in_c.into_split();
                let (r2, w2) = out_c.into_split();
                let a = pump_one_way(r1, w2, s1);
                let b = pump_one_way(r2, w1, s2);
                let _ = tokio::join!(a, b);
            });
            aborts_srv.lock().unwrap().push(j.abort_handle());
        }
    });

    RawTap {
        addr,
        seen,
        conn_aborts,
        accept_abort: accept_task.abort_handle(),
    }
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
    let ctrl = undertow_server::Controller::start(cfg).await.unwrap();
    let ctrl_addr = ctrl.local_addr().unwrap();

    let root_tap = if tap {
        Some(start_raw_tap(ctrl_addr).await)
    } else {
        None
    };
    let root_connect_target = root_tap
        .as_ref()
        .map(|t| t.addr.to_string())
        .unwrap_or_else(|| ctrl_addr.to_string());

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
    let n1 = spawn_node(make_node_config(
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
    let n1_real_addr = n1.listen_addr().unwrap();
    let child_tap = if tap {
        Some(start_raw_tap(n1_real_addr).await)
    } else {
        None
    };
    let child_dial_addr = child_tap
        .as_ref()
        .map(|t| t.addr.to_string())
        .unwrap_or_else(|| n1_real_addr.to_string());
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

    // 5. SSHTUNNELREQ/RES (18,19) on raw and http non-TLS links.
    if !tls && wire != WireMode::Ws {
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
    rand::thread_rng().fill_bytes(&mut blob);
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
        rand::thread_rng().fill_bytes(&mut msg);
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
    let sd_child = spawn_node(make_node_config(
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
    sh_post.send_line("exit").await.unwrap();
    sh_post.close().await;

    // 12. HEARTBEAT (53) emitted by controller heartbeat loop every 10s to root N0.
    wait_predicate(
        Duration::from_secs(18),
        "HEARTBEAT received by root node",
        || {
            n0.context()
                .heartbeat_count
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        },
    )
    .await;

    ctrl.shutdown();
    n1.shutdown();
    n0.shutdown();
    drop((ssh_srv, sd_child));

    if let (Some(t1), Some(t2)) = (root_tap, child_tap) {
        let mut union = t1.seen.lock().unwrap().clone();
        let s2 = t2.seen.lock().unwrap();
        for t in s2.iter() {
            union.insert(*t);
        }
        return union;
    }
    BTreeSet::new()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn raw_all_54_message_types_observed_on_real_tcp_sockets_and_all_features() {
    let seen = run_live_suite(WireMode::Raw, false, true).await;
    let expected: BTreeSet<u16> = (0u16..=53).collect();
    let missing: Vec<u16> = expected.difference(&seen).copied().collect();
    assert!(
        missing.is_empty(),
        "expected all 54 wire message types 0..=53 on live TCP sockets; missing={missing:?}, observed {} types",
        seen.len()
    );
    assert_eq!(seen.len(), 54);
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
