use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_crypto::{DirectionalOpener, DirectionalSealer, E2eSessionCipher};
use undertow_protocol::{
    msg_type, E2eKeyring, Header, InboundFrame, Message, CONTROLLER_UUID, TEMP_ROUTE,
};
use undertow_transport::channel::{
    spawn_frame_channel, spawn_frame_channel_with_security, ChannelSecurity,
};

fn hdr() -> Header {
    Header::new(
        CONTROLLER_UUID,
        "0123456789",
        msg_type::HEARTBEAT,
        TEMP_ROUTE,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_sender_delivers_every_enqueued_frame() {
    for _ in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let (mut peer_reader, _peer_tx, peer_task) =
            spawn_frame_channel(server, CONTROLLER_UUID, "chan-secret", 32);
        let (_local_reader, sender, writer_task) =
            spawn_frame_channel(client, "0123456789", "chan-secret", 8);

        let total = 200u64;
        for i in 0..total {
            sender
                .send_message(hdr(), &Message::Heartbeat { ping: i as u16 })
                .await
                .unwrap();
        }
        // Drop every sender handle without calling flush: writer must drain all 200 frames then FIN.
        drop(sender);
        drop(_local_reader);

        for i in 0..total {
            let frame = timeout(Duration::from_secs(5), peer_reader.read_frame())
                .await
                .expect("frame receive timed out")
                .unwrap();
            match frame {
                InboundFrame::Local { message, .. } => {
                    assert_eq!(message, Message::Heartbeat { ping: i as u16 });
                }
                InboundFrame::Forward { .. } => panic!("expected local"),
            }
        }
        // Next read must hit clean EOF after drain (not hang).
        assert!(timeout(Duration::from_secs(3), peer_reader.read_frame())
            .await
            .is_ok());
        peer_task.abort();
        writer_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_writer_sends_fin_promptly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();

    let (mut peer_reader, _peer_tx, peer_task) =
        spawn_frame_channel(server, CONTROLLER_UUID, "abort-secret", 64);
    let (_local_reader, sender, writer_task) =
        spawn_frame_channel(client, "0123456789", "abort-secret", 64);

    sender.abort_writer();
    // Even though local `reader` (_local_reader) is still alive, shutdown() on write half sends TCP FIN.
    let eof = timeout(Duration::from_secs(3), peer_reader.read_frame()).await;
    assert!(
        eof.is_ok(),
        "peer should observe EOF promptly after abort_writer"
    );
    assert!(eof.unwrap().is_err());

    peer_task.abort();
    writer_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn priority_heartbeat_bypasses_queued_bulk_data_with_hop_and_e2e_crypto() {
    let node_uuid = "0123456789";
    let leaf_uuid = "9876543210";

    // Tiny 64-byte duplex buffer guarantees the very first 32 KiB FileData frame blocks mid-write
    // until `peer_reader` begins consuming, deterministically reproducing socket backpressure.
    let (client_io, server_io) = tokio::io::duplex(64);

    let hop_c2s_key = [0x41u8; 32];
    let hop_s2c_key = [0x42u8; 32];
    let e2e_shared = [0x55u8; 32];
    let e2e_psk = [0x66u8; 32];

    let ctrl_keyring = E2eKeyring::for_controller();
    ctrl_keyring.install(
        node_uuid,
        Arc::new(
            E2eSessionCipher::from_shared_secret(&e2e_shared, &e2e_psk, node_uuid, true).unwrap(),
        ),
    );
    let node_keyring = E2eKeyring::for_node();
    node_keyring.install(
        CONTROLLER_UUID,
        Arc::new(
            E2eSessionCipher::from_shared_secret(&e2e_shared, &e2e_psk, node_uuid, false).unwrap(),
        ),
    );

    let client_sec = ChannelSecurity {
        bootstrap_secret: "qos-secret".into(),
        keyring: Some(ctrl_keyring),
        hop_sealer: Some(DirectionalSealer::new(&hop_c2s_key, *b"HC2S").unwrap()),
        hop_opener: Some(DirectionalOpener::new(&hop_s2c_key, *b"HS2C").unwrap()),
        peer_identity_pub: None,
        peer_cert: None,
        envelope_keys: None,
        http_mode: false,
        observer: None,
    };
    let server_sec = ChannelSecurity {
        bootstrap_secret: "qos-secret".into(),
        keyring: Some(node_keyring),
        hop_sealer: Some(DirectionalSealer::new(&hop_s2c_key, *b"HS2C").unwrap()),
        hop_opener: Some(DirectionalOpener::new(&hop_c2s_key, *b"HC2S").unwrap()),
        peer_identity_pub: None,
        peer_cert: None,
        envelope_keys: None,
        http_mode: false,
        observer: None,
    };

    let (mut peer_reader, _peer_tx, peer_task) =
        spawn_frame_channel_with_security(server_io, node_uuid, 16, server_sec);
    let (_local_reader, sender, writer_task) =
        spawn_frame_channel_with_security(client_io, CONTROLLER_UUID, 16, client_sec);

    let make_chunk = |idx: u8| -> bytes::Bytes {
        let mut v = vec![idx; 32 * 1024];
        v[0] = idx;
        v[32 * 1024 - 1] = idx.wrapping_mul(3);
        bytes::Bytes::from(v)
    };
    let file_hdr =
        Header::new(CONTROLLER_UUID, node_uuid, msg_type::FILE_DATA, TEMP_ROUTE).unwrap();

    // Frame #0 enters `writer_task` immediately and stalls mid-write on the 64-byte duplex pipe.
    sender
        .send_message(
            file_hdr.clone(),
            &Message::FileData {
                data: make_chunk(0),
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Fill all 16 slots of the bulk data queue (`queue_capacity = 16`).
    for idx in 1..=16u8 {
        sender
            .send_message(
                file_hdr.clone(),
                &Message::FileData {
                    data: make_chunk(idx),
                },
            )
            .await
            .unwrap();
    }

    // Spawn Frame #17 to prove the bulk data lane is genuinely 100% saturated and applying backpressure.
    let bg_sender = sender.clone();
    let bg_hdr = file_hdr.clone();
    let bg_done = Arc::new(AtomicBool::new(false));
    let bg_done_flag = bg_done.clone();
    let bg_file_task = tokio::spawn(async move {
        bg_sender
            .send_message(
                bg_hdr,
                &Message::FileData {
                    data: make_chunk(17),
                },
            )
            .await
            .unwrap();
        bg_done_flag.store(true, Ordering::SeqCst);
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !bg_done.load(Ordering::SeqCst),
        "17th bulk FileData must block while data queue is full"
    );

    // Priority `Heartbeat` (local endpoint) and `HeartbeatAck` (multi-hop passthrough) must
    // enqueue immediately without blocking on the saturated bulk data queue.
    timeout(
        Duration::from_millis(250),
        sender.send_message(hdr(), &Message::Heartbeat { ping: 4242 }),
    )
    .await
    .expect("priority Heartbeat must not block on saturated bulk data queue")
    .unwrap();

    let transit_ack_hdr =
        Header::new(leaf_uuid, CONTROLLER_UUID, msg_type::HEARTBEAT_ACK, "").unwrap();
    timeout(
        Duration::from_millis(250),
        sender.send_passthrough(&transit_ack_hdr, b"opaque-e2e-ack"),
    )
    .await
    .expect("priority passthrough HeartbeatAck must not block on saturated bulk data queue")
    .unwrap();

    // Drain from `peer_reader`:
    // 1) Frame #0 was already mid-flight on the wire, so it completes first.
    let first = timeout(Duration::from_secs(3), peer_reader.read_frame())
        .await
        .unwrap()
        .unwrap();
    match first {
        InboundFrame::Local {
            message: Message::FileData { data },
            ..
        } => assert_eq!(data, make_chunk(0)),
        other => panic!("expected in-flight FileData #0 first, got {other:?}"),
    }

    // 2) Priority Heartbeat & passthrough HeartbeatAck MUST overtake queued FileData #1..=#17!
    let second = timeout(Duration::from_secs(3), peer_reader.read_frame())
        .await
        .unwrap()
        .unwrap();
    match second {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::Heartbeat { ping: 4242 });
        }
        other => panic!("expected priority Heartbeat ahead of queued FileData, got {other:?}"),
    }

    let third = timeout(Duration::from_secs(3), peer_reader.read_frame())
        .await
        .unwrap()
        .unwrap();
    match third {
        InboundFrame::Forward {
            header,
            opaque_payload,
        } => {
            assert_eq!(header.message_type, msg_type::HEARTBEAT_ACK);
            assert_eq!(&opaque_payload[..], b"opaque-e2e-ack");
        }
        other => panic!(
            "expected priority passthrough HeartbeatAck ahead of queued FileData, got {other:?}"
        ),
    }

    // 3) All 17 queued bulk FileData frames (#1..=#17) follow in exact FIFO order and pass both
    //    ordered hop-AEAD (`DirectionalOpener`) and E2E sliding anti-replay verification.
    for expected_idx in 1..=17u8 {
        let frame = timeout(Duration::from_secs(3), peer_reader.read_frame())
            .await
            .unwrap()
            .unwrap();
        match frame {
            InboundFrame::Local {
                message: Message::FileData { data },
                ..
            } => assert_eq!(
                data,
                make_chunk(expected_idx),
                "FileData #{expected_idx} corrupted or out of FIFO order"
            ),
            other => panic!("expected FileData #{expected_idx}, got {other:?}"),
        }
    }

    bg_file_task.await.unwrap();
    peer_task.abort();
    writer_task.abort();
}
