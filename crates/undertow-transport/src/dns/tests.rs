use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use undertow_protocol::{Header, InboundFrame, Message, CONTROLLER_UUID};

use super::wire::*;
use crate::endpoint::{EndpointConfig, WireMode};

#[test]
fn rfc1035_base32_and_txt_roundtrip_and_mixed_case_0x20() {
    let payload: Vec<u8> = (0..96u8).collect();
    let mut query = encode_dns_query(0xBEEF, &payload, 0x12345678, "t.undertow.local").unwrap();
    // Simulate DNS 0x20 resolver case randomization on ASCII letters inside QNAME!
    let q_end = query.len() - 4;
    for b in &mut query[DNS_HEADER_LEN..q_end] {
        if b.is_ascii_lowercase() && (*b % 2 == 0) {
            *b = b.to_ascii_uppercase();
        }
    }
    let decoded = decode_dns_query(&query, "t.undertow.local").expect("valid query");
    assert_eq!(decoded.tx_id, 0xBEEF);
    assert_eq!(decoded.payload.as_deref(), Some(payload.as_slice()));

    let down: Vec<u8> = (0..180usize).map(|i| (i as u8).wrapping_mul(7)).collect();
    let resp = encode_dns_txt_response(decoded.tx_id, decoded.flags, decoded.raw_question, &down);
    assert!(
        resp.len() <= 512,
        "standard DNS TXT response should fit 512B UDP MTU (got {})",
        resp.len()
    );
    let got = decode_dns_txt_response(&resp, 0xBEEF).expect("valid txt response");
    assert_eq!(got, down);
    assert!(decode_dns_txt_response(&resp, 0xDEAD).is_none());
}

#[test]
fn malformed_dns_and_compression_pointer_loops_are_safely_rejected() {
    // 1. Self-referential pointer loop at offset 12 -> 0xC0 0x0C.
    let mut loop_pkt = vec![0u8; 20];
    loop_pkt[5] = 1; // QDCOUNT = 1
    loop_pkt[12] = 0xC0;
    loop_pkt[13] = 0x0C;
    assert!(decode_dns_query(&loop_pkt, "t.undertow.local").is_none());

    // 2. Forward pointer at offset 12 -> 0xC0 0x10.
    let mut fwd_pkt = vec![0u8; 24];
    fwd_pkt[5] = 1;
    fwd_pkt[12] = 0xC0;
    fwd_pkt[13] = 0x10;
    fwd_pkt[16] = 0x01;
    fwd_pkt[17] = b'a';
    fwd_pkt[18] = 0x00;
    assert!(decode_dns_query(&fwd_pkt, "t.undertow.local").is_none());

    // 3. Truncated label length exceeding packet size.
    let mut trunc = vec![0u8; 16];
    trunc[5] = 1;
    trunc[12] = 50;
    assert!(decode_dns_query(&trunc, "t.undertow.local").is_none());

    // 4. Valid query outside configured zone -> payload is None (never panics, yields NXDOMAIN).
    let other_zone = encode_dns_query(0x1111, b"hello", 1, "evil.other.org").unwrap();
    let dec = decode_dns_query(&other_zone, "t.undertow.local").expect("syntactically valid");
    assert!(dec.payload.is_none());
    let nxd = encode_dns_nxdomain(dec.tx_id, dec.flags, dec.raw_question);
    assert_eq!(nxd[3] & 0x0F, 3); // RCODE = NXDOMAIN

    // 5. Long zones (41 chars and 120 chars) must ALWAYS produce valid RFC 1035 QNAMEs (<= 255B).
    for zone in [
        "dns-tunnel1.prod-us-east.corp.example.com",
        "a123456789012345678901234567890.b123456789012345678901234567890.c123456789012345678901234567890.d1234567890123456789012",
    ] {
        let max_p = max_upstream_payload_for_zone(zone, 15);
        assert!(max_p >= 16);
        let pkt = vec![0x42u8; max_p + 15];
        let q = encode_dns_query(0x1234, &pkt, 0xAABBCCDD, zone)
            .unwrap_or_else(|e| panic!("zone len {} failed: {e}", zone.len()));
        let dec = decode_dns_query(&q, zone).expect("valid query");
        assert_eq!(dec.payload.as_deref(), Some(pkt.as_slice()));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_dns_full_undertow_handshake_transfer_and_instant_teardown() {
    let srv_cfg = EndpointConfig {
        wire_mode: WireMode::Dns,
        secret: "dns-tunnel-secret".into(),
        dns_zone: "tun.example.local".into(),
        ..Default::default()
    };

    let listener = srv_cfg.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cfg_bg = srv_cfg.clone();
    let srv_listener = listener.clone();
    let srv_task = tokio::spawn(async move {
        let conn = srv_listener.accept().await.unwrap();
        drop(srv_listener);
        let (mut rd, tx, _wh) = srv_cfg_bg
            .accept_conn(conn, CONTROLLER_UUID, None)
            .await
            .unwrap();
        let InboundFrame::Local {
            header: hdr,
            message: msg,
        } = rd.read_frame().await.unwrap()
        else {
            panic!("expected InboundFrame::Local");
        };
        assert_eq!(hdr.sender, "nodedns001");
        let Message::SocksTcpData { seq, data } = msg else {
            panic!("expected SocksTcpData");
        };
        assert_eq!(seq, 7);
        assert_eq!(data.len(), 4096);
        let reply_hdr = Header::new(
            CONTROLLER_UUID,
            "nodedns001",
            undertow_protocol::msg_type::SOCKS_TCP_DATA,
            String::new(),
        )
        .unwrap();
        tx.send_message(
            reply_hdr,
            &Message::SocksTcpData {
                seq,
                data: data.clone(),
            },
        )
        .await
        .unwrap();
        // Keep session open until listener drops to verify instant teardown!
        let _ = rd.read_frame().await;
    });

    let cli_cfg = EndpointConfig {
        wire_mode: WireMode::Dns,
        secret: "dns-tunnel-secret".into(),
        dns_zone: "tun.example.local".into(),
        ..Default::default()
    };
    let (mut cli_rd, cli_tx, _cli_wh) = cli_cfg
        .connect(&addr.to_string(), "nodedns001", None)
        .await
        .unwrap();

    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let hdr = Header::new(
        "nodedns001",
        CONTROLLER_UUID,
        undertow_protocol::msg_type::SOCKS_TCP_DATA,
        String::new(),
    )
    .unwrap();
    cli_tx
        .send_message(
            hdr,
            &Message::SocksTcpData {
                seq: 7,
                data: Bytes::from(payload.clone()),
            },
        )
        .await
        .unwrap();

    let InboundFrame::Local { message: resp, .. } =
        tokio::time::timeout(Duration::from_secs(10), cli_rd.read_frame())
            .await
            .expect("udp dns round-trip timeout")
            .unwrap()
    else {
        panic!("expected InboundFrame::Local");
    };
    let Message::SocksTcpData { seq, data } = resp else {
        panic!("expected echoed SocksTcpData");
    };
    assert_eq!(seq, 7);
    assert_eq!(data.as_ref(), payload.as_slice());

    // Dropping listener tears down server session promptly (< 1s).
    let t0 = Instant::now();
    drop(listener);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .expect("server task should exit quickly on listener drop");
    assert!(t0.elapsed() < Duration::from_secs(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_doh_rfc8484_full_handshake_transfer_and_http_error_probes() {
    let srv_cfg = EndpointConfig {
        wire_mode: WireMode::Doh,
        tls_enable: true,
        domain: "doh.undertow.test".into(),
        ws_path: Some("/dns-query".into()),
        dns_zone: "doh.undertow.test".into(),
        secret: "doh-secret-key".into(),
        ..Default::default()
    };

    let listener = srv_cfg.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. Plaintext DoH server test for malformed HTTP probes (404 / 405 / 415).
    let mut probe_cfg = srv_cfg.clone();
    probe_cfg.tls_enable = false;
    let probe_listener = probe_cfg.bind_listener("127.0.0.1:0", false).await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();

    for (raw_req, expect_code) in [
        ("GET /dns-query HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", "405"),
        ("POST /wrong HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "404"),
        ("POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi", "415"),
    ] {
        let mut s = TcpStream::connect(probe_addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let txt = String::from_utf8_lossy(&resp);
        assert!(
            txt.contains(expect_code),
            "expected HTTP {expect_code}, got {txt:?}"
        );
    }
    drop(probe_listener);

    // 2. Full TLS 1.3 RFC 8484 DoH Undertow handshake + bidirectional 8 KiB frame transfer!
    let srv_cfg_bg = srv_cfg.clone();
    let srv_listener = listener.clone();
    let srv_task = tokio::spawn(async move {
        let conn = srv_listener.accept().await.unwrap();
        drop(srv_listener);
        let (mut rd, tx, _wh) = srv_cfg_bg
            .accept_conn(conn, CONTROLLER_UUID, None)
            .await
            .unwrap();
        let InboundFrame::Local { message: msg, .. } = rd.read_frame().await.unwrap() else {
            panic!("expected InboundFrame::Local");
        };
        let Message::SocksTcpData { seq, data } = msg else {
            panic!("expected SocksTcpData");
        };
        let reply_hdr = Header::new(
            CONTROLLER_UUID,
            "nodedoh001",
            undertow_protocol::msg_type::SOCKS_TCP_DATA,
            String::new(),
        )
        .unwrap();
        tx.send_message(reply_hdr, &Message::SocksTcpData { seq, data })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let cli_cfg = EndpointConfig {
        wire_mode: WireMode::Doh,
        tls_enable: true,
        domain: "doh.undertow.test".into(),
        ws_path: Some("/dns-query".into()),
        dns_zone: "doh.undertow.test".into(),
        secret: "doh-secret-key".into(),
        ..Default::default()
    };

    let (mut cli_rd, cli_tx, _cli_wh) = cli_cfg
        .connect(&addr.to_string(), "nodedoh001", None)
        .await
        .unwrap();

    let payload: Vec<u8> = (0..8192).map(|i| ((i * 13) % 256) as u8).collect();
    let hdr = Header::new(
        "nodedoh001",
        CONTROLLER_UUID,
        undertow_protocol::msg_type::SOCKS_TCP_DATA,
        String::new(),
    )
    .unwrap();
    cli_tx
        .send_message(
            hdr,
            &Message::SocksTcpData {
                seq: 9,
                data: Bytes::from(payload.clone()),
            },
        )
        .await
        .unwrap();

    let InboundFrame::Local { message: resp, .. } =
        tokio::time::timeout(Duration::from_secs(10), cli_rd.read_frame())
            .await
            .expect("tls doh round-trip timeout")
            .unwrap()
    else {
        panic!("expected InboundFrame::Local");
    };
    let Message::SocksTcpData { seq, data } = resp else {
        panic!("expected SocksTcpData");
    };
    assert_eq!(seq, 9);
    assert_eq!(data.as_ref(), payload.as_slice());
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
    drop(listener);
}
