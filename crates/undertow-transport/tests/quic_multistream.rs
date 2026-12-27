#![cfg(feature = "quic")]

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;
use undertow_crypto::{derive_psk, E2eSessionCipher};
use undertow_protocol::{
    msg_type, E2eKeyring, Header, InboundFrame, Message, CONTROLLER_UUID, TEMP_ROUTE,
};
use undertow_transport::endpoint::{EndpointConfig, WireMode};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_multistream_stripes_tunnels_isolates_control_and_delivers_rfc9221_datagrams() {
    let secret = "quic-p1-multistream-datagram-secret";
    let node_uuid = "0123456789";
    let leaf_uuid = "abcdef0123";

    let psk = derive_psk(secret).unwrap();
    let shared = [0x7au8; 32];
    let ctrl_kr = E2eKeyring::for_controller();
    ctrl_kr.install(
        node_uuid,
        Arc::new(E2eSessionCipher::from_shared_secret(&shared, &psk, node_uuid, true).unwrap()),
    );
    let node_kr = E2eKeyring::for_node();
    node_kr.install(
        CONTROLLER_UUID,
        Arc::new(E2eSessionCipher::from_shared_secret(&shared, &psk, node_uuid, false).unwrap()),
    );

    let srv_ep = EndpointConfig {
        wire_mode: WireMode::Quic,
        secret: secret.into(),
        e2e_keyring: Some(ctrl_kr),
        ..Default::default()
    };
    let cli_ep = EndpointConfig {
        wire_mode: WireMode::Quic,
        secret: secret.into(),
        e2e_keyring: Some(node_kr),
        ..Default::default()
    };

    let listener = srv_ep.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let srv_ep_accept = srv_ep.clone();
    let accept_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        srv_ep_accept
            .accept_conn(conn, CONTROLLER_UUID, None)
            .await
            .unwrap()
    });

    let (mut cli_reader, cli_sender, cli_writer) =
        cli_ep.connect(&addr, node_uuid, None).await.unwrap();
    let (srv_reader, srv_sender, srv_writer) = accept_task.await.unwrap();

    let srv_tx_stats = srv_sender.quic_stats().expect("QUIC sender stats present");
    let cli_rx_stats = cli_reader.quic_stats().expect("QUIC reader stats present");

    // 1. Send 10 priority/control frames (must ride Primary Control Stream #0, opening 0 uni-streams).
    for ping in 1..=10u16 {
        let hdr = Header::new(CONTROLLER_UUID, node_uuid, msg_type::HEARTBEAT, TEMP_ROUTE).unwrap();
        srv_sender
            .send_message(hdr, &Message::Heartbeat { ping })
            .await
            .unwrap();
    }
    srv_sender.flush().await.unwrap();
    assert_eq!(srv_tx_stats.control_frames_sent.load(Ordering::Relaxed), 10);
    assert_eq!(
        srv_tx_stats.uni_streams_opened.load(Ordering::Relaxed),
        0,
        "control frames alone must stay on Primary Stream #0 without opening data uni-streams"
    );

    // 2. Blast 32 concurrent Forward flows (Start -> 3 Data chunks -> Fin each = 160 frames),
    //    20 MTU-sized SocksUdpData packets (must ride native RFC 9221 QUIC Datagrams),
    //    4 transit passthrough SocksUdpData packets (must ALSO ride RFC 9221 QUIC Datagrams),
    //    and 4 oversized 8 KiB jumbo SocksUdpData packets (must seamlessly fall back to uni-streams).
    let mut send_tasks = Vec::new();
    for seq in 1..=32u64 {
        let tx = srv_sender.clone();
        send_tasks.push(tokio::spawn(async move {
            let h_start =
                Header::new(CONTROLLER_UUID, node_uuid, msg_type::FORWARD_START, "").unwrap();
            tx.send_message(
                h_start,
                &Message::ForwardStart {
                    seq,
                    addr: format!("127.0.0.1:{}", 10000 + seq),
                },
            )
            .await
            .unwrap();

            for step in 0..3u8 {
                let h_data =
                    Header::new(CONTROLLER_UUID, node_uuid, msg_type::FORWARD_DATA, "").unwrap();
                let mut payload = vec![step; 1024];
                payload[0] = seq as u8;
                payload[1] = step;
                tx.send_message(
                    h_data,
                    &Message::ForwardData {
                        seq,
                        data: Bytes::from(payload),
                    },
                )
                .await
                .unwrap();
            }

            let h_fin = Header::new(CONTROLLER_UUID, node_uuid, msg_type::FORWARD_FIN, "").unwrap();
            tx.send_message(h_fin, &Message::ForwardFin { seq })
                .await
                .unwrap();
        }));
    }

    for i in 0..20u64 {
        let h_udp = Header::new(CONTROLLER_UUID, node_uuid, msg_type::SOCKS_UDP_DATA, "").unwrap();
        srv_sender
            .send_message(
                h_udp,
                &Message::SocksUdpData {
                    seq: 500 + i,
                    data: Bytes::from(vec![0xaa; 256]),
                },
            )
            .await
            .unwrap();
    }

    for i in 0..4u8 {
        let transit_hdr = Header::new(
            CONTROLLER_UUID,
            leaf_uuid,
            msg_type::SOCKS_UDP_DATA,
            leaf_uuid,
        )
        .unwrap();
        srv_sender
            .send_passthrough(&transit_hdr, &[0xbb, i, 0xcc, 0xdd])
            .await
            .unwrap();
    }

    for i in 0..4u64 {
        let h_jumbo =
            Header::new(CONTROLLER_UUID, node_uuid, msg_type::SOCKS_UDP_DATA, "").unwrap();
        let mut incompressible = vec![0u8; 8192];
        undertow_transport::fill_random(&mut incompressible).unwrap();
        srv_sender
            .send_message(
                h_jumbo,
                &Message::SocksUdpData {
                    seq: 900 + i,
                    data: Bytes::from(incompressible),
                },
            )
            .await
            .unwrap();
    }

    for t in send_tasks {
        t.await.unwrap();
    }
    srv_sender.flush().await.unwrap();

    // Expect: 10 Heartbeats + 32*5 (=160) Forward frames + 20 local UDP + 4 transit UDP + 4 jumbo UDP = 198 frames.
    let expected_total = 10 + 160 + 20 + 4 + 4;
    let mut heartbeats = 0usize;
    let mut small_udps = 0usize;
    let mut transit_udps = 0usize;
    let mut jumbo_udps = 0usize;
    // Track per-seq state: 0 = unseen, 1..=4 = started + chunks seen, 5 = fin seen
    let mut seq_progress: HashMap<u64, u8> = HashMap::new();

    for _ in 0..expected_total {
        let frame = timeout(Duration::from_secs(10), cli_reader.read_frame())
            .await
            .expect("timed out receiving QUIC multistream/datagram frame")
            .unwrap();
        match frame {
            InboundFrame::Local { message, .. } => match message {
                Message::Heartbeat { .. } => heartbeats += 1,
                Message::ForwardStart { seq, .. } => {
                    assert_eq!(
                        seq_progress.insert(seq, 1),
                        None,
                        "ForwardStart({seq}) must arrive first on its QUIC stream"
                    );
                }
                Message::ForwardData { seq, data } => {
                    let st = seq_progress.get_mut(&seq).unwrap_or_else(|| {
                        panic!("ForwardData({seq}) arrived before ForwardStart!")
                    });
                    let expected_step = *st - 1;
                    assert!(
                        *st >= 1 && *st <= 3,
                        "unexpected state {st} on ForwardData({seq})"
                    );
                    assert_eq!(data[0], seq as u8);
                    assert_eq!(data[1], expected_step);
                    *st += 1;
                }
                Message::ForwardFin { seq } => {
                    let st = seq_progress.get_mut(&seq).unwrap_or_else(|| {
                        panic!("ForwardFin({seq}) arrived before ForwardStart!")
                    });
                    assert_eq!(
                        *st, 4,
                        "ForwardFin({seq}) must arrive strictly after all 3 ForwardData chunks"
                    );
                    *st = 5;
                }
                Message::SocksUdpData { data, .. } => {
                    if data.len() == 256 {
                        small_udps += 1;
                    } else if data.len() == 8192 {
                        jumbo_udps += 1;
                    } else {
                        panic!("unexpected UDP data length {}", data.len());
                    }
                }
                other => panic!("unexpected local message {other:?}"),
            },
            InboundFrame::Forward { header, .. } => {
                assert_eq!(header.message_type, msg_type::SOCKS_UDP_DATA);
                transit_udps += 1;
            }
        }
    }

    assert_eq!(heartbeats, 10);
    assert_eq!(small_udps, 20);
    assert_eq!(transit_udps, 4);
    assert_eq!(jumbo_udps, 4);
    assert_eq!(seq_progress.len(), 32);
    assert!(seq_progress.values().all(|&st| st == 5));

    // Verify native QUIC multi-stream striping & RFC 9221 Datagram counters!
    let opened = srv_tx_stats.uni_streams_opened.load(Ordering::Relaxed);
    let accepted = cli_rx_stats.uni_streams_accepted.load(Ordering::Relaxed);
    assert!(
        opened >= 8 && accepted >= 8,
        "expected >= 8 native QUIC uni-streams striped across 32 flows, got opened={opened}, accepted={accepted}"
    );
    assert_eq!(
        srv_tx_stats.datagrams_sent.load(Ordering::Relaxed),
        24,
        "all 20 local + 4 transit MTU-sized SocksUdpData frames must use RFC 9221 QUIC Datagrams"
    );
    assert_eq!(
        cli_rx_stats.datagrams_received.load(Ordering::Relaxed),
        24,
        "peer must receive all 24 RFC 9221 QUIC Datagrams"
    );

    drop(cli_sender);
    drop(srv_sender);
    drop(srv_reader);
    cli_writer.abort();
    srv_writer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_multistream_buffers_early_e2e_frames_until_key_installed() {
    let secret = "quic-early-e2e-reorder-secret";
    let node_uuid = "0123456789";
    let psk = derive_psk(secret).unwrap();
    let shared = [0x42u8; 32];

    let ctrl_kr = E2eKeyring::for_controller();
    ctrl_kr.install(
        node_uuid,
        Arc::new(E2eSessionCipher::from_shared_secret(&shared, &psk, node_uuid, true).unwrap()),
    );
    // Client keyring starts WITHOUT the E2E session (simulating `E2eKeyEstablish` still in flight).
    let node_kr = E2eKeyring::for_node();

    let srv_ep = EndpointConfig {
        wire_mode: WireMode::Quic,
        secret: secret.into(),
        e2e_keyring: Some(ctrl_kr),
        ..Default::default()
    };
    let cli_ep = EndpointConfig {
        wire_mode: WireMode::Quic,
        secret: secret.into(),
        e2e_keyring: Some(node_kr.clone()),
        ..Default::default()
    };

    let listener = srv_ep.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv_ep_accept = srv_ep.clone();
    let accept_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        srv_ep_accept
            .accept_conn(conn, CONTROLLER_UUID, None)
            .await
            .unwrap()
    });

    let (mut cli_reader, cli_sender, cli_writer) =
        cli_ep.connect(&addr, node_uuid, None).await.unwrap();
    let (srv_reader, srv_sender, srv_writer) = accept_task.await.unwrap();

    // 1) Send an E2E-encrypted ShellCommand on DataLane BEFORE sending E2eKeyEstablish on Stream #0.
    let h_cmd = Header::new(CONTROLLER_UUID, node_uuid, msg_type::SHELL_COMMAND, "").unwrap();
    srv_sender
        .send_message(
            h_cmd,
            &Message::ShellCommand {
                command: b"echo EARLY_E2E_OK\n".to_vec(),
            },
        )
        .await
        .unwrap();
    srv_sender.flush().await.unwrap();
    // Brief pause so the uni-stream frame definitely arrives before Stream #0 E2eKeyEstablish.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2) Now send E2eKeyEstablish on Control Stream #0.
    let h_est = Header::new(
        CONTROLLER_UUID,
        node_uuid,
        msg_type::E2E_KEY_ESTABLISH,
        "",
    )
    .unwrap();
    srv_sender
        .send_message(
            h_est,
            &Message::E2eKeyEstablish {
                ctrl_eph_pub: [0x11u8; 32],
                server_signature: vec![0x22u8; 64],
            },
        )
        .await
        .unwrap();
    srv_sender.flush().await.unwrap();

    // Client receives E2eKeyEstablish first (because early ShellCommand was buffered), installs key,
    // and next read_frame() IMMEDIATELY yields the buffered ShellCommand without any more wire I/O!
    let f1 = timeout(Duration::from_secs(5), cli_reader.read_frame())
        .await
        .expect("timed out waiting for E2eKeyEstablish")
        .unwrap();
    assert!(matches!(
        f1,
        InboundFrame::Local {
            message: Message::E2eKeyEstablish { .. },
            ..
        }
    ));

    node_kr.install(
        CONTROLLER_UUID,
        Arc::new(E2eSessionCipher::from_shared_secret(&shared, &psk, node_uuid, false).unwrap()),
    );

    let f2 = timeout(Duration::from_secs(5), cli_reader.read_frame())
        .await
        .expect("buffered early E2E ShellCommand must drain immediately after key install")
        .unwrap();
    match f2 {
        InboundFrame::Local {
            message: Message::ShellCommand { command },
            ..
        } => assert_eq!(command, b"echo EARLY_E2E_OK\n"),
        other => panic!("expected buffered ShellCommand, got {other:?}"),
    }

    drop(cli_sender);
    drop(srv_sender);
    drop(srv_reader);
    cli_writer.abort();
    srv_writer.abort();
}
