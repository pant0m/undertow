use super::cc::{CongestionControl, INIT_CWND, MAX_CWND, MIN_CWND};
use super::wire::{
    decode_icmp_packet, encode_icmp_packet, internet_checksum, parse_icmp_bind_ip, FLAG_DATA,
    ICMPV6_TYPE_ECHO_REPLY, ICMPV6_TYPE_ECHO_REQUEST, ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST,
};
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

struct SimNetSender {
    tx: mpsc::UnboundedSender<(IpAddr, Vec<u8>)>,
    src_ip: IpAddr,
}

impl PacketSender for SimNetSender {
    fn send_packet(
        &self,
        _dst: IpAddr,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>> {
        let _ = self.tx.send((self.src_ip, bytes));
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn rfc1071_checksum_ipv4_strip_and_kernel_echo_reflection_filter() {
    let pkt = IcmpTunnelPacket {
        icmp_type: ICMP_TYPE_ECHO_REQUEST,
        icmp_id: 0x1234,
        icmp_seq: 7,
        magic: MAGIC_C2S,
        conn_id: 0xdeadbeef_cafebabe,
        flags: FLAG_DATA | FLAG_ACK,
        seq: 42,
        ack: 19,
        sack_bits: 0b10101,
        payload: Bytes::from_static(b"hello-icmp-tunnel"),
    };
    let encoded = encode_icmp_packet(&pkt);
    assert_eq!(internet_checksum(&encoded), 0);

    let mut with_ip = vec![0u8; 20];
    with_ip[0] = 0x45;
    with_ip[9] = 1;
    with_ip.extend_from_slice(&encoded);

    let dec = decode_icmp_packet(&with_ip, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S)
        .expect("must decode IPv4+ICMP packet");
    assert_eq!(dec.conn_id, 0xdeadbeef_cafebabe);
    assert_eq!(dec.seq, 42);
    assert_eq!(dec.ack, 19);
    assert_eq!(dec.sack_bits, 0b10101);
    assert_eq!(&dec.payload[..], b"hello-icmp-tunnel");

    // Kernel Echo Reply reflection mirrors MAGIC_C2S with Type 0 -> MUST be ignored!
    let mut reflected = encoded.clone();
    reflected[0] = ICMP_TYPE_ECHO_REPLY;
    reflected[2] = 0;
    reflected[3] = 0;
    let csum = internet_checksum(&reflected);
    reflected[2] = (csum >> 8) as u8;
    reflected[3] = (csum & 0xff) as u8;
    assert!(decode_icmp_packet(&reflected, ICMP_TYPE_ECHO_REPLY, MAGIC_S2C).is_none());
}

#[test]
fn icmpv6_wire_codec_reflection_filter_and_dual_stack_bind_parsing() {
    let pkt = IcmpTunnelPacket {
        icmp_type: ICMPV6_TYPE_ECHO_REQUEST,
        icmp_id: 0xabcd,
        icmp_seq: 3,
        magic: MAGIC_C2S,
        conn_id: 0x0102_0304_0506_0708,
        flags: FLAG_DATA | FLAG_ACK,
        seq: 9,
        ack: 4,
        sack_bits: 0x3,
        payload: Bytes::from_static(b"hello-icmpv6"),
    };
    let encoded = encode_icmp_packet_for(&pkt, true);
    // Checksum field stays zero on IPv6 (mandatory kernel pseudo-header offload per RFC 3542).
    assert_eq!(&encoded[2..4], &[0, 0]);
    let dec = decode_icmp_packet_for(&encoded, ICMPV6_TYPE_ECHO_REQUEST, MAGIC_C2S, true)
        .expect("must decode ICMPv6 packet");
    assert_eq!(dec.icmp_type, ICMPV6_TYPE_ECHO_REQUEST);
    assert_eq!(dec.conn_id, 0x0102_0304_0506_0708);
    assert_eq!(&dec.payload[..], b"hello-icmpv6");

    // Kernel ICMPv6 Echo Reply reflection (Type 129, MAGIC_C2S) MUST be ignored by client.
    let mut refl = encoded;
    refl[0] = ICMPV6_TYPE_ECHO_REPLY;
    assert!(decode_icmp_packet_for(&refl, ICMPV6_TYPE_ECHO_REPLY, MAGIC_S2C, true).is_none());

    // Dual-stack bind address parsing
    assert_eq!(
        parse_icmp_bind_ip("0.0.0.0:0").unwrap(),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        parse_icmp_bind_ip("::").unwrap(),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    );
    assert_eq!(
        parse_icmp_bind_ip("[::]:0").unwrap(),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    );
    assert_eq!(
        parse_icmp_bind_ip("[::1]:0").unwrap(),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    assert_eq!(
        parse_icmp_bind_ip("::1").unwrap(),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
}

#[test]
fn aimd_congestion_control_grows_on_acks_and_halves_with_rtt_cooldown() {
    let mut cc = CongestionControl::new();
    assert_eq!(cc.cwnd(), INIT_CWND);

    // Feed RTT samples and verify Jacobson/Karels RTO adapts below initial 220ms on low-RTT link.
    for _ in 0..8 {
        cc.on_rtt_sample(Duration::from_millis(20));
    }
    assert!(
        cc.rto() <= Duration::from_millis(120),
        "RTO should tighten on 20ms RTT: {:?}",
        cc.rto()
    );

    // Additive increase: grows smoothly up to MAX_CWND (32).
    for _ in 0..40 {
        let cur = cc.cwnd();
        cc.on_clean_acks(cur);
    }
    assert_eq!(cc.cwnd(), MAX_CWND);

    // Multiplicative decrease: timeout halves 32 -> 16; immediate second loss within cooldown ignored.
    let t0 = Instant::now();
    assert!(cc.on_loss_event(t0, true));
    assert_eq!(cc.cwnd(), 16);
    assert!(!cc.on_loss_event(t0 + Duration::from_millis(5), true));
    assert_eq!(cc.cwnd(), 16);

    // SACK fast-retransmit reduces gently (0.75x: 16 -> 12), timeout floors at MIN_CWND (8).
    assert!(cc.on_loss_event(t0 + Duration::from_millis(250), false));
    assert_eq!(cc.cwnd(), 12);
    assert!(cc.on_loss_event(t0 + Duration::from_millis(500), true));
    assert_eq!(cc.cwnd(), MIN_CWND);
    assert!(cc.on_loss_event(t0 + Duration::from_millis(750), true));
    assert_eq!(cc.cwnd(), MIN_CWND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sr_arq_recovers_20_percent_loss_reordering_kernel_reflections_and_512k_stream() {
    let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<(IpAddr, Vec<u8>)>();
    let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<(IpAddr, Vec<u8>)>();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let srv_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let cli_sender: Arc<dyn PacketSender> = Arc::new(SimNetSender {
        tx: c2s_tx,
        src_ip: cli_ip,
    });
    let srv_sender: Arc<dyn PacketSender> = Arc::new(SimNetSender {
        tx: s2c_tx.clone(),
        src_ip: srv_ip,
    });

    let (accept_tx, mut accept_rx) = mpsc::channel::<(IcmpStream, SocketAddr)>(8);
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let (cli_in_tx, cli_in_rx) = mpsc::channel::<(IpAddr, IcmpTunnelPacket)>(256);

    let srv_sessions = sessions.clone();
    let srv_sender_c = srv_sender.clone();
    let s2c_reflect = s2c_tx.clone();
    tokio::spawn(async move {
        let mut n = 0u64;
        let mut held: Option<(IpAddr, Vec<u8>)> = None;
        while let Some((src, raw)) = c2s_rx.recv().await {
            n += 1;
            let mut refl = raw.clone();
            refl[0] = ICMP_TYPE_ECHO_REPLY;
            refl[2] = 0;
            refl[3] = 0;
            let cs = internet_checksum(&refl);
            refl[2] = (cs >> 8) as u8;
            refl[3] = (cs & 0xff) as u8;
            let _ = s2c_reflect.send((srv_ip, refl));

            if n > 2 && n.is_multiple_of(5) {
                continue;
            }
            if n > 4 && n.is_multiple_of(3) && held.is_none() {
                held = Some((src, raw));
                continue;
            }
            if let Some(pkt) = decode_icmp_packet(&raw, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S) {
                dispatch_server_packet(&srv_sessions, &srv_sender_c, &accept_tx, None, src, pkt)
                    .await;
            }
            if let Some((hsrc, hraw)) = held.take() {
                if let Some(pkt) = decode_icmp_packet(&hraw, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S) {
                    dispatch_server_packet(
                        &srv_sessions,
                        &srv_sender_c,
                        &accept_tx,
                        None,
                        hsrc,
                        pkt,
                    )
                    .await;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut n = 0u64;
        while let Some((src, raw)) = s2c_rx.recv().await {
            n += 1;
            let mut ip_pkt = vec![0u8; 20];
            ip_pkt[0] = 0x45;
            ip_pkt[9] = 1;
            ip_pkt.extend_from_slice(&raw);
            let Some(pkt) = decode_icmp_packet(&ip_pkt, ICMP_TYPE_ECHO_REPLY, MAGIC_S2C) else {
                continue;
            };
            if (pkt.flags & FLAG_SYN) == 0 && n.is_multiple_of(7) {
                continue;
            }
            let _ = cli_in_tx.send((src, pkt)).await;
        }
    });

    let mut cli = connect_over_channel(
        srv_ip,
        0x1122_3344_5566_7788,
        0x4242,
        cli_sender,
        cli_in_rx,
        None,
    )
    .await
    .expect("ICMP SR-ARQ handshake over lossy channel");
    let (mut srv, _) = accept_rx.recv().await.expect("server accepted ICMP stream");

    let payload_c2s: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let payload_s2c: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect();
    let exp_c2s = payload_c2s.clone();
    let exp_s2c = payload_s2c.clone();

    let srv_task = tokio::spawn(async move {
        let mut got = vec![0u8; exp_c2s.len()];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(got, exp_c2s);
        srv.write_all(&payload_s2c).await.unwrap();
        srv.shutdown().await.unwrap();
    });

    cli.write_all(&payload_c2s).await.unwrap();
    cli.shutdown().await.unwrap();
    let mut got_s2c = Vec::new();
    cli.read_to_end(&mut got_s2c).await.unwrap();
    assert_eq!(got_s2c, exp_s2c);
    srv_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn icmpv6_stream_and_instant_listener_stop_teardown() {
    let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<(IpAddr, Vec<u8>)>();
    let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<(IpAddr, Vec<u8>)>();

    let cli_ip = IpAddr::V6("fd00::2".parse().unwrap());
    let srv_ip = IpAddr::V6("fd00::1".parse().unwrap());
    let cli_sender: Arc<dyn PacketSender> = Arc::new(SimNetSender {
        tx: c2s_tx,
        src_ip: cli_ip,
    });
    let srv_sender: Arc<dyn PacketSender> = Arc::new(SimNetSender {
        tx: s2c_tx,
        src_ip: srv_ip,
    });

    let (accept_tx, mut accept_rx) = mpsc::channel::<(IcmpStream, SocketAddr)>(8);
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let (stop_tx, _) = watch::channel(false);
    let (cli_in_tx, cli_in_rx) = mpsc::channel::<(IpAddr, IcmpTunnelPacket)>(64);

    let srv_sessions = sessions.clone();
    let srv_sender_c = srv_sender.clone();
    let stop_tx_c = stop_tx.clone();
    tokio::spawn(async move {
        while let Some((src, raw)) = c2s_rx.recv().await {
            if let Some(pkt) =
                decode_icmp_packet_for(&raw, ICMPV6_TYPE_ECHO_REQUEST, MAGIC_C2S, true)
            {
                dispatch_server_packet(
                    &srv_sessions,
                    &srv_sender_c,
                    &accept_tx,
                    Some(&stop_tx_c),
                    src,
                    pkt,
                )
                .await;
            }
        }
    });
    tokio::spawn(async move {
        while let Some((src, raw)) = s2c_rx.recv().await {
            if let Some(pkt) = decode_icmp_packet_for(&raw, ICMPV6_TYPE_ECHO_REPLY, MAGIC_S2C, true)
            {
                let _ = cli_in_tx.send((src, pkt)).await;
            }
        }
    });

    let mut cli = connect_over_channel(srv_ip, 0x9988_7766, 0x1337, cli_sender, cli_in_rx, None)
        .await
        .expect("ICMPv6 handshake");
    let (mut srv, peer_sa) = accept_rx.recv().await.expect("server accepted ICMPv6");
    assert_eq!(peer_sa.ip(), cli_ip);
    assert_eq!(sessions.lock().unwrap().len(), 1);

    // Bidirectional ICMPv6 payload roundtrip
    cli.write_all(b"ping-over-ipv6").await.unwrap();
    let mut b = [0u8; 14];
    srv.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping-over-ipv6");
    srv.write_all(b"pong-over-ipv6").await.unwrap();
    cli.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"pong-over-ipv6");

    // Signal dynamic listener stop -> BOTH server session and client stream must tear down
    // immediately (< 500ms) instead of waiting 25s for DEAD_PEER_TIMEOUT!
    let t0 = Instant::now();
    let _ = stop_tx.send(true);
    let mut eof_buf = [0u8; 16];
    let n_srv = timeout(Duration::from_millis(500), srv.read(&mut eof_buf))
        .await
        .expect("server session must close immediately on listener stop")
        .unwrap();
    assert_eq!(n_srv, 0);
    let n_cli = timeout(Duration::from_millis(500), cli.read(&mut eof_buf))
        .await
        .expect("client must receive RST promptly on listener stop")
        .unwrap();
    assert_eq!(n_cli, 0);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "teardown took too long: {:?}",
        t0.elapsed()
    );
    // Session table entry cleaned up by `on_close` callback!
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(sessions.lock().unwrap().len(), 0);
}
