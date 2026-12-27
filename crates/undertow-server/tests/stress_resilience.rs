mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_core::FileProgress;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_transport::endpoint::WireMode;

/// Spawns a single-accept TCP sink that deliberately pauses slightly every 512 KiB so the tunnel
/// experiences real flow-control backpressure and still has unread chunks queued when the sender
/// finishes blasting 32 MiB and closes (`FIN`). Returns `(sink_addr, handle -> (total_len, sha256_hex))`.
async fn start_paced_sha256_sink() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<(usize, String)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut hasher = Sha256::new();
            let mut total = 0usize;
            let mut next_pause = 512 * 1024usize;
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = conn.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total += n;
                if total >= next_pause {
                    next_pause += 512 * 1024;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            if total == 0 {
                continue;
            }
            return (total, hex::encode(hasher.finalize()));
        }
    });
    (addr, h)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn one_way_bulk_stream_half_close_lossless_over_forward_backward_and_socks5() {
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain("half-close-bulk-secret").await;
    let leaf = &uuids[2];

    let size = 24 * 1024 * 1024 + 19_997; // > 24 MiB (exceeds old 5 MiB try_send cap by nearly 5x!)
    let mut payload = vec![0u8; size];
    undertow_transport::fill_random(&mut payload).unwrap();
    let expected_sha = sha256_hex_bytes(&payload);
    let payload = Arc::new(payload);

    // 1. One-way 24 MiB blast + immediate shutdown/drop over multi-hop FORWARD.
    {
        let (sink_addr, sink_task) = start_paced_sha256_sink().await;
        let fwd_local = ctrl
            .forward_start(leaf, "127.0.0.1:0", &sink_addr.to_string())
            .await
            .unwrap();
        let mut client = TcpStream::connect(fwd_local).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);

        let (got_len, got_sha) = timeout(Duration::from_secs(30), sink_task)
            .await
            .expect("forward sink timed out")
            .unwrap();
        assert_eq!(got_len, size, "forward one-way bulk stream truncated bytes");
        assert_eq!(got_sha, expected_sha, "forward SHA-256 mismatch");
        ctrl.forward_stop(leaf, 0).await.unwrap();
    }

    // 2. One-way 24 MiB blast + immediate shutdown/drop over multi-hop BACKWARD.
    {
        let (sink_addr, sink_task) = start_paced_sha256_sink().await;
        let rport = backward_free_port_bounded(&ctrl, leaf, &sink_addr.port().to_string())
            .await
            .unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", rport)).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);

        let (got_len, got_sha) = timeout(Duration::from_secs(30), sink_task)
            .await
            .expect("backward sink timed out")
            .unwrap();
        assert_eq!(
            got_len, size,
            "backward one-way bulk stream truncated bytes"
        );
        assert_eq!(got_sha, expected_sha, "backward SHA-256 mismatch");
        ctrl.backward_stop(leaf, 0, None).await.unwrap();
    }

    // 3. One-way 24 MiB blast + immediate shutdown/drop over multi-hop SOCKS5.
    {
        let (sink_addr, sink_task) = start_paced_sha256_sink().await;
        let socks_local = ctrl
            .socks_start(leaf, "127.0.0.1:0", "bulku", "bulkp")
            .await
            .unwrap();
        let mut client = socks5_tcp_connect(
            socks_local,
            Some(("bulku", "bulkp")),
            SocksTarget::Domain("127.0.0.1", sink_addr.port()),
        )
        .await
        .unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);

        let (got_len, got_sha) = timeout(Duration::from_secs(30), sink_task)
            .await
            .expect("socks5 sink timed out")
            .unwrap();
        assert_eq!(got_len, size, "socks5 one-way bulk stream truncated bytes");
        assert_eq!(got_sha, expected_sha, "socks5 SHA-256 mismatch");
        ctrl.socks_stop(leaf).await.unwrap();
    }

    ctrl.shutdown();
    n2.shutdown();
    n1.shutdown();
    n0.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn high_concurrency_160_streams_plus_concurrent_large_file_over_mixed_quic_wss_raw() {
    let secret = "mixed-160-concurrency-secret";
    let ctrl = start_controller_passive(secret, WireMode::Quic, false).await;

    // N0: QUIC upstream -> WSS downstream
    let n0_cfg = NodeConfig {
        mode: NodeMode::Active {
            connect_addr: ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 1,
        },
        upstream: make_endpoint(WireMode::Quic, false, secret),
        downstream: make_endpoint(WireMode::Ws, true, secret),
        initial_memo: "quic-hop0".into(),
        reuse_host: None,
        report_port: None,
        charset: "utf-8".into(),
        id_file: None,
        server_pubkey: None,
        heartbeat_timeout_secs: 0,
        sandbox: Default::default(),
    };
    let n0 = spawn_node(n0_cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(15))
        .await
        .unwrap();
    let n0_uuid = wait_assigned_uuid(&n0).await;
    let n0_ws_port = listen_free_port_bounded(&ctrl, &n0_uuid).await.unwrap();

    // N1: WSS upstream -> RAW downstream
    let n1_cfg = NodeConfig {
        mode: NodeMode::Active {
            connect_addr: format!("127.0.0.1:{n0_ws_port}"),
            reconnect_secs: 0,
        },
        upstream: make_endpoint(WireMode::Ws, true, secret),
        downstream: make_endpoint(WireMode::Raw, false, secret),
        initial_memo: "wss-hop1".into(),
        reuse_host: None,
        report_port: None,
        charset: "utf-8".into(),
        id_file: None,
        server_pubkey: None,
        heartbeat_timeout_secs: 0,
        sandbox: Default::default(),
    };
    let n1 = spawn_node(n1_cfg).await.unwrap();
    let n1_uuid = wait_assigned_uuid(&n1).await;
    ctrl.wait_for_topology(Duration::from_secs(15), |t| t.len() == 2)
        .await
        .unwrap();

    // N2: Passive RAW leaf connected from N1
    let n2 = add_child_via_connect(&ctrl, &n1_uuid, secret).await;
    let leaf_uuid = n2.uuid();

    let (tcp_echo_addr, _tcp_echo) = start_tcp_echo_server().await;
    let (udp_echo_addr, _udp_echo) = start_udp_echo_server().await;

    let fwd_local = ctrl
        .forward_start(&leaf_uuid, "127.0.0.1:0", &tcp_echo_addr.to_string())
        .await
        .unwrap();
    let bwd_rport =
        backward_free_port_bounded(&ctrl, &leaf_uuid, &tcp_echo_addr.port().to_string())
            .await
            .unwrap();
    let socks_local = ctrl
        .socks_start(&leaf_uuid, "127.0.0.1:0", "stressu", "stressp")
        .await
        .unwrap();

    // Prepare concurrent 32 MiB file roundtrip while 160 TCP streams + UDP packets hammer the same leaf!
    let dir = TestDir::new("stress160");
    let mut file_bytes = vec![0u8; 32 * 1024 * 1024 + 4099];
    undertow_transport::fill_random(&mut file_bytes).unwrap();
    let file_sha = sha256_hex_bytes(&file_bytes);
    let src_path = dir.join("concurrent_32m_src.bin");
    let rem_path = dir.join("concurrent_32m_rem.bin");
    let dl_path = dir.join("concurrent_32m_dl.bin");
    std::fs::write(&src_path, &file_bytes).unwrap();
    drop(file_bytes);

    let ctrl_file = ctrl.clone();
    let leaf_file = leaf_uuid.clone();
    let src_s = src_path.to_string_lossy().to_string();
    let rem_s = rem_path.to_string_lossy().to_string();
    let dl_s = dl_path.to_string_lossy().to_string();
    let file_task = tokio::spawn(async move {
        ctrl_file
            .upload(&leaf_file, &src_s, &rem_s)
            .await
            .expect("concurrent 32MiB upload");
        ctrl_file
            .download(&leaf_file, &rem_s, &dl_s)
            .await
            .expect("concurrent 32MiB download");
    });

    let mut stream_handles = Vec::with_capacity(161);

    // 60 concurrent FORWARD streams (each 64 KiB + distinct marker)
    for i in 0..60usize {
        stream_handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(fwd_local).await.unwrap();
            let mut data = vec![(i as u8).wrapping_mul(17); 64 * 1024 + i * 19];
            data[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            s.write_all(&data).await.unwrap();
            let mut got = vec![0u8; data.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, data, "forward stream {i} corrupted");
            s.shutdown().await.ok();
        }));
    }

    // 50 concurrent BACKWARD streams
    for i in 0..50usize {
        stream_handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(("127.0.0.1", bwd_rport)).await.unwrap();
            let mut data = vec![(i as u8).wrapping_add(0x50); 64 * 1024 + i * 23];
            data[0..8].copy_from_slice(&(10_000 + i as u64).to_le_bytes());
            s.write_all(&data).await.unwrap();
            let mut got = vec![0u8; data.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, data, "backward stream {i} corrupted");
            s.shutdown().await.ok();
        }));
    }

    // 50 concurrent SOCKS5 TCP streams
    for i in 0..50usize {
        stream_handles.push(tokio::spawn(async move {
            let mut s = socks5_tcp_connect(
                socks_local,
                Some(("stressu", "stressp")),
                SocksTarget::Domain("127.0.0.1", tcp_echo_addr.port()),
            )
            .await
            .unwrap();
            let mut data = vec![(i as u8).wrapping_add(0x90); 64 * 1024 + i * 31];
            data[0..8].copy_from_slice(&(20_000 + i as u64).to_le_bytes());
            s.write_all(&data).await.unwrap();
            let mut got = vec![0u8; data.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, data, "socks5 stream {i} corrupted");
            s.shutdown().await.ok();
        }));
    }

    // Concurrent SOCKS5 UDP burst (50 datagrams)
    stream_handles.push(tokio::spawn(async move {
        let (_tcp_guard, relay_addr) =
            socks5_udp_associate(socks_local, Some(("stressu", "stressp")))
                .await
                .unwrap();
        let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut recv_buf = vec![0u8; 4096];
        for seq in 0..50u32 {
            let msg = format!("concurrent-udp-stress-pkt-{seq}");
            u.send_to(
                &encode_socks_udp_datagram(udp_echo_addr, msg.as_bytes()),
                relay_addr,
            )
            .await
            .unwrap();
            let (n, _) = timeout(Duration::from_secs(10), u.recv_from(&mut recv_buf))
                .await
                .unwrap()
                .unwrap();
            let (_, body) = decode_socks_udp_datagram(&recv_buf[..n]);
            assert_eq!(body, msg.as_bytes());
        }
    }));

    for h in stream_handles {
        timeout(Duration::from_secs(60), h)
            .await
            .expect("concurrent stream task timed out")
            .expect("concurrent stream task panicked");
    }
    timeout(Duration::from_secs(60), file_task)
        .await
        .expect("concurrent 32MiB file task timed out")
        .expect("concurrent 32MiB file task panicked");

    assert_eq!(sha256_hex_file(&rem_path), file_sha);
    assert_eq!(sha256_hex_file(&dl_path), file_sha);

    ctrl.socks_stop(&leaf_uuid).await.unwrap();
    ctrl.forward_stop(&leaf_uuid, 0).await.unwrap();
    ctrl.backward_stop(&leaf_uuid, 0, None).await.unwrap();

    // Verify all multiplexed stream slots cleaned up to zero.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while ctrl.active_stream_counts() != (0, 0, 0) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        ctrl.active_stream_counts(),
        (0, 0, 0),
        "leaked controller mux stream slots after 160-stream stress"
    );

    ctrl.shutdown();
    n2.shutdown();
    n1.shutdown();
    n0.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborted_large_download_immediately_followed_by_second_download_has_zero_crosstalk() {
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain("dl-cancel-retry-secret").await;
    let leaf = &uuids[2];
    let dir = TestDir::new("dlcancel");

    // File A: 48 MiB of uniform 0xAA bytes (so any leaked slice would contaminate File B).
    let file_a = dir.join("remote_a_48m.bin");
    std::fs::write(&file_a, vec![0xaau8; 48 * 1024 * 1024]).unwrap();

    // File B: 4 MiB + 777 bytes of random data with verified SHA-256.
    let file_b = dir.join("remote_b_4m.bin");
    let mut b_bytes = vec![0u8; 4 * 1024 * 1024 + 777];
    undertow_transport::fill_random(&mut b_bytes).unwrap();
    let b_sha = sha256_hex_bytes(&b_bytes);
    std::fs::write(&file_b, &b_bytes).unwrap();
    drop(b_bytes);

    // Start downloading File A and drop/abort the future right after the first slice arrives!
    let saw_bytes = Arc::new(AtomicBool::new(false));
    let saw_clone = saw_bytes.clone();
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel::<()>();
    let hit_slot = Arc::new(std::sync::Mutex::new(Some(hit_tx)));

    let ctrl_a = ctrl.clone();
    let leaf_a = leaf.clone();
    let file_a_s = file_a.to_string_lossy().to_string();
    let out_a_s = dir
        .join("local_a_aborted.bin")
        .to_string_lossy()
        .to_string();
    let dl_a_handle = tokio::spawn(async move {
        let _ = ctrl_a
            .download_with_progress(
                &leaf_a,
                &file_a_s,
                &out_a_s,
                Some(Arc::new(move |ev| {
                    if matches!(ev, FileProgress::Bytes { .. })
                        && !saw_clone.swap(true, Ordering::SeqCst)
                    {
                        if let Some(tx) = hit_slot.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                })),
            )
            .await;
    });

    timeout(Duration::from_secs(15), hit_rx)
        .await
        .expect("File A download never emitted first Bytes progress")
        .unwrap();
    dl_a_handle.abort();
    let _ = dl_a_handle.await;

    // Immediately start Download #2 (File B) on the exact same leaf node!
    let out_b = dir.join("local_b_clean.bin");
    ctrl.download(leaf, &file_b.to_string_lossy(), out_b.to_str().unwrap())
        .await
        .expect("Download #2 after aborted Download #1 must succeed cleanly");
    assert_eq!(
        sha256_hex_file(&out_b),
        b_sha,
        "stale slices from aborted Download #1 contaminated Download #2!"
    );

    ctrl.shutdown();
    n2.shutdown();
    n1.shutdown();
    n0.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boundary_slice_sizes_and_compressible_vs_high_entropy_file_roundtrips() {
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain("slice-boundary-secret").await;
    let leaf = &uuids[2];
    let dir = TestDir::new("boundaries");

    let boundary_sizes: &[usize] = &[
        0, 1, 127, 128, 32_767, 32_768, // exact 1 FILE_SLICE_SIZE
        32_769, 65_535, 65_536, // exact 2 * FILE_SLICE_SIZE
        65_537,
    ];

    for &sz in boundary_sizes {
        let mut buf = vec![0u8; sz];
        undertow_transport::fill_random(&mut buf).unwrap();
        let want = sha256_hex_bytes(&buf);
        let src = dir.join(&format!("b_{sz}_src.bin"));
        let rem = dir.join(&format!("b_{sz}_rem.bin"));
        let dl = dir.join(&format!("b_{sz}_dl.bin"));
        std::fs::write(&src, &buf).unwrap();

        ctrl.upload(leaf, src.to_str().unwrap(), rem.to_str().unwrap())
            .await
            .unwrap_or_else(|e| panic!("upload size={sz} failed: {e}"));
        // Immediate download with zero wait verifies the leaf node's final-slice disk-flush
        // barrier completes before servicing the subsequent `FileDownReq`.
        ctrl.download(leaf, rem.to_str().unwrap(), dl.to_str().unwrap())
            .await
            .unwrap_or_else(|e| panic!("download size={sz} failed: {e}"));
        assert_eq!(
            sha256_hex_file(&rem),
            want,
            "upload hash mismatch size={sz}"
        );
        assert_eq!(
            sha256_hex_file(&dl),
            want,
            "download hash mismatch size={sz}"
        );
    }

    // 16 MiB pure zeros (extreme LZ4 compression ratio) + 16 MiB pure CSPRNG (incompressible fallback)
    for (tag, fill_random_bytes) in [("zeros_16m", false), ("csprng_16m", true)] {
        let mut data = vec![0u8; 16 * 1024 * 1024 + 511];
        if fill_random_bytes {
            undertow_transport::fill_random(&mut data).unwrap();
        }
        let want = sha256_hex_bytes(&data);
        let src = dir.join(&format!("{tag}_src.bin"));
        let rem = dir.join(&format!("{tag}_rem.bin"));
        let dl = dir.join(&format!("{tag}_dl.bin"));
        std::fs::write(&src, &data).unwrap();
        drop(data);

        ctrl.upload(leaf, src.to_str().unwrap(), rem.to_str().unwrap())
            .await
            .unwrap();
        ctrl.download(leaf, rem.to_str().unwrap(), dl.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(sha256_hex_file(&rem), want);
        assert_eq!(sha256_hex_file(&dl), want);
    }

    ctrl.shutdown();
    n2.shutdown();
    n1.shutdown();
    n0.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborted_download_immediately_followed_by_upload_has_zero_crosstalk() {
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain("dl-abort-then-upload-secret").await;
    let leaf = &uuids[2];
    let dir = TestDir::new("dl_abort_upload");

    let remote_big = dir.join("remote_48m.bin");
    std::fs::write(&remote_big, vec![0xbbu8; 48 * 1024 * 1024]).unwrap();

    let mut up_bytes = vec![0u8; 2 * 1024 * 1024 + 555];
    undertow_transport::fill_random(&mut up_bytes).unwrap();
    let up_sha = sha256_hex_bytes(&up_bytes);
    let local_up = dir.join("local_up_2m.bin");
    std::fs::write(&local_up, &up_bytes).unwrap();
    drop(up_bytes);

    // Repeat 5 consecutive abort-download -> immediate-upload cycles so any racing `FileErr`
    // from `DownloadMapGuard::drop` would clobber the subsequent incoming upload slot on the leaf.
    for round in 0..5usize {
        let saw_bytes = Arc::new(AtomicBool::new(false));
        let saw_clone = saw_bytes.clone();
        let (hit_tx, hit_rx) = tokio::sync::oneshot::channel::<()>();
        let hit_slot = Arc::new(std::sync::Mutex::new(Some(hit_tx)));

        let ctrl_dl = ctrl.clone();
        let leaf_dl = leaf.clone();
        let remote_big_s = remote_big.to_string_lossy().to_string();
        let out_dl_s = dir
            .join(&format!("aborted_dl_{round}.bin"))
            .to_string_lossy()
            .to_string();
        let dl_handle = tokio::spawn(async move {
            let _ = ctrl_dl
                .download_with_progress(
                    &leaf_dl,
                    &remote_big_s,
                    &out_dl_s,
                    Some(Arc::new(move |ev| {
                        if matches!(ev, FileProgress::Bytes { .. })
                            && !saw_clone.swap(true, Ordering::SeqCst)
                        {
                            if let Some(tx) = hit_slot.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                        }
                    })),
                )
                .await;
        });

        timeout(Duration::from_secs(15), hit_rx)
            .await
            .expect("download never emitted first Bytes progress")
            .unwrap();
        dl_handle.abort();
        let _ = dl_handle.await;

        let remote_up = dir.join(&format!("uploaded_ok_{round}.bin"));
        timeout(
            Duration::from_secs(20),
            ctrl.upload(
                leaf,
                local_up.to_str().unwrap(),
                remote_up.to_str().unwrap(),
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: upload timed out after aborted download"))
        .unwrap_or_else(|e| panic!("round {round}: upload failed after aborted download: {e}"));
        assert_eq!(
            sha256_hex_file(&remote_up),
            up_sha,
            "round {round}: uploaded file hash mismatch"
        );
    }

    ctrl.shutdown();
    n2.shutdown();
    n1.shutdown();
    n0.shutdown();
}
