mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::sync::Notify;
use tokio::time::timeout;
use undertow_core::file_transfer::staging_part_path;
use undertow_core::{compute_slice_count, FileProgress, FILE_SLICE_SIZE};
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_protocol::msg_type;
use undertow_transport::endpoint::WireMode;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn multihop_quic_upload_and_download_breakpoint_resume_and_hash_mismatch_fallback() {
    let secret = "p1-multihop-resume-secret";
    let ctrl = start_controller_passive(secret, WireMode::Quic, false).await;

    // Count FILE_DATA frames traversing Hop 0 -> Hop 1 so we can prove wire-level slice savings!
    let leaf_file_data_frames = Arc::new(AtomicU64::new(0));
    let obs_counter = leaf_file_data_frames.clone();
    let frame_obs: undertow_transport::channel::FrameObserver = Arc::new(move |mt| {
        if mt == msg_type::FILE_DATA {
            obs_counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Hop 0: QUIC upstream -> RAW downstream
    let mut n0_down = make_endpoint(WireMode::Raw, false, secret);
    n0_down.frame_observer = Some(frame_obs);
    let n0_cfg = NodeConfig {
        mode: NodeMode::Active {
            connect_addr: ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 1,
        },
        upstream: make_endpoint(WireMode::Quic, false, secret),
        downstream: n0_down,
        initial_memo: "quic-relay".into(),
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
    let n0_listen_port = listen_free_port_bounded(&ctrl, &n0_uuid).await.unwrap();

    // Hop 1: RAW leaf node
    let n1_cfg = NodeConfig {
        mode: NodeMode::Active {
            connect_addr: format!("127.0.0.1:{n0_listen_port}"),
            reconnect_secs: 0,
        },
        upstream: make_endpoint(WireMode::Raw, false, secret),
        downstream: make_endpoint(WireMode::Raw, false, secret),
        initial_memo: "raw-leaf".into(),
        reuse_host: None,
        report_port: None,
        charset: "utf-8".into(),
        id_file: None,
        server_pubkey: None,
        heartbeat_timeout_secs: 0,
        sandbox: Default::default(),
    };
    let n1 = spawn_node(n1_cfg).await.unwrap();
    let leaf_uuid = wait_assigned_uuid(&n1).await;
    ctrl.wait_for_topology(Duration::from_secs(15), |t| t.len() == 2)
        .await
        .unwrap();

    let dir = TestDir::new("p1_resume");
    let total_size = 6 * 1024 * 1024 + 17_777; // ~6.02 MiB (206 slices of 30,720 B)
    let mut payload = vec![0u8; total_size];
    undertow_transport::fill_random(&mut payload).unwrap();
    let expected_sha = sha256_hex_bytes(&payload);
    let full_slices = compute_slice_count(total_size as u64);

    let local_src = dir.join("source.bin");
    std::fs::write(&local_src, &payload).unwrap();

    // =========================================================================
    // 1. UPLOAD BREAKPOINT RESUME (with unaligned trailing bytes in `.undertow.part`)
    // =========================================================================
    let remote_resumed = dir.join("remote_resumed.bin");
    let remote_resumed_part = staging_part_path(&remote_resumed);
    let pre_upload_raw_len = 4 * 1024 * 1024 + 913; // ~4 MiB + unaligned 913 B tail
    let aligned_upload_offset = ((pre_upload_raw_len as u64) / FILE_SLICE_SIZE) * FILE_SLICE_SIZE;
    std::fs::write(&remote_resumed_part, &payload[..pre_upload_raw_len]).unwrap();

    leaf_file_data_frames.store(0, Ordering::SeqCst);
    let upload_events = Arc::new(Mutex::new(Vec::new()));
    let ev_clone = upload_events.clone();
    let uploaded_total = ctrl
        .upload_with_progress(
            &leaf_uuid,
            local_src.to_str().unwrap(),
            remote_resumed.to_str().unwrap(),
            Some(Arc::new(move |ev| ev_clone.lock().unwrap().push(ev))),
        )
        .await
        .expect("resumed upload must succeed");

    assert_eq!(uploaded_total, total_size as u64);
    wait_file_hash(
        remote_resumed.to_str().unwrap(),
        &expected_sha,
        Duration::from_secs(10),
    )
    .await;
    assert!(
        !remote_resumed_part.exists(),
        "staging .undertow.part must be atomically renamed on completion"
    );

    let expected_remaining_upload_slices =
        compute_slice_count(total_size as u64 - aligned_upload_offset);
    let actual_upload_slices = leaf_file_data_frames.load(Ordering::SeqCst);
    assert_eq!(
        actual_upload_slices, expected_remaining_upload_slices,
        "upload resume must transmit ONLY remaining slices ({expected_remaining_upload_slices} vs full {full_slices})"
    );
    assert!(actual_upload_slices < full_slices / 2);
    {
        let evs = upload_events.lock().unwrap();
        assert!(
            evs.contains(&FileProgress::Bytes {
                delta: aligned_upload_offset,
                done: aligned_upload_offset,
                total: total_size as u64,
            }),
            "progress callback must immediately report resumed prefix offset"
        );
    }

    // =========================================================================
    // 2. UPLOAD HASH-MISMATCH SAFETY FALLBACK (modified local source file)
    // =========================================================================
    let remote_mismatch = dir.join("remote_mismatch.bin");
    let remote_mismatch_part = staging_part_path(&remote_mismatch);
    let mut stale_part = vec![0x5au8; 2 * 1024 * 1024];
    stale_part[0] ^= 0xff;
    std::fs::write(&remote_mismatch_part, &stale_part).unwrap();

    leaf_file_data_frames.store(0, Ordering::SeqCst);
    ctrl.upload(
        &leaf_uuid,
        local_src.to_str().unwrap(),
        remote_mismatch.to_str().unwrap(),
    )
    .await
    .expect("mismatch fallback upload must transparently succeed from byte 0");
    wait_file_hash(
        remote_mismatch.to_str().unwrap(),
        &expected_sha,
        Duration::from_secs(10),
    )
    .await;
    assert!(!remote_mismatch_part.exists());
    assert_eq!(
        leaf_file_data_frames.load(Ordering::SeqCst),
        full_slices,
        "hash mismatch must safely discard stale .undertow.part and re-upload all slices"
    );

    // =========================================================================
    // 3. LIVE INTERRUPTED DOWNLOAD -> `flush_partial()` -> AUTOMATIC RESUME
    // =========================================================================
    let local_dl = dir.join("downloaded_resumed.bin");
    let local_dl_part = staging_part_path(&local_dl);

    // Start a real download and abort the caller future mid-stream once >= 3 MiB has been written.
    let threshold = 3 * 1024 * 1024u64;
    let hit_threshold = Arc::new(Notify::new());
    let hit_clone = hit_threshold.clone();
    {
        let dl_fut = ctrl.download_with_progress(
            &leaf_uuid,
            remote_resumed.to_str().unwrap(),
            local_dl.to_str().unwrap(),
            Some(Arc::new(move |ev| {
                if let FileProgress::Bytes { done, .. } = ev {
                    if done >= threshold {
                        hit_clone.notify_one();
                    }
                }
            })),
        );
        tokio::pin!(dl_fut);
        tokio::select! {
            res = &mut dl_fut => panic!("download finished before mid-stream abort threshold: {res:?}"),
            _ = timeout(Duration::from_secs(15), hit_threshold.notified()) => {
                // Drop `dl_fut` mid-transfer! `DownloadMapGuard` sends `FileErr` and `SliceWriter`
                // flushes buffered partial slices to `<local_dl>.undertow.part`.
            }
        }
    }

    // Give `SliceWriter::flush_partial` and node `cancel_rx` a brief moment to settle.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !local_dl.exists(),
        "interrupted download must never expose a half-written destination file"
    );
    let saved_part_len = std::fs::metadata(&local_dl_part)
        .expect("interrupted download must preserve .undertow.part on disk")
        .len();
    let expected_dl_resume_offset = (saved_part_len / FILE_SLICE_SIZE) * FILE_SLICE_SIZE;
    assert!(
        expected_dl_resume_offset >= 2 * 1024 * 1024,
        "expected >= 2 MiB flushed in .undertow.part, got {saved_part_len} bytes"
    );

    // Retry the exact same `download` command: must automatically resume from `expected_dl_resume_offset`!
    leaf_file_data_frames.store(0, Ordering::SeqCst);
    let dl_total = ctrl
        .download(
            &leaf_uuid,
            remote_resumed.to_str().unwrap(),
            local_dl.to_str().unwrap(),
        )
        .await
        .expect("resumed download must succeed");
    assert_eq!(dl_total, total_size as u64);
    assert!(!local_dl_part.exists());
    assert_eq!(sha256_hex_file(&local_dl), expected_sha);

    let expected_remaining_dl_slices =
        compute_slice_count(total_size as u64 - expected_dl_resume_offset);
    let actual_dl_slices = leaf_file_data_frames.load(Ordering::SeqCst);
    assert_eq!(
        actual_dl_slices, expected_remaining_dl_slices,
        "resumed download must transmit ONLY remaining slices ({expected_remaining_dl_slices} vs full {full_slices})"
    );

    ctrl.shutdown();
    n1.shutdown();
    n0.shutdown();
}
