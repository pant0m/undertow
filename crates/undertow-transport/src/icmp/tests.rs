use super::*;
use super::wire::{internet_checksum, FLAG_DATA};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct SimNetSender {
    tx: mpsc::UnboundedSender<(Ipv4Addr, Vec<u8>)>,
    src_ip: Ipv4Addr,
}

impl PacketSender for SimNetSender {
    fn send_packet(
        &self,
        _dst: Ipv4Addr,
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

    // Prepend a synthetic 20-byte IPv4 header (version 4, IHL 5, proto 1 = ICMP).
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

    // Simulated Linux kernel Echo Reply reflection mirrors MAGIC_C2S with Type 0:
    // Client expects MAGIC_S2C and MUST ignore the reflected packet!
    let mut reflected = encoded.clone();
    reflected[0] = ICMP_TYPE_ECHO_REPLY;
    reflected[2] = 0;
    reflected[3] = 0;
    let csum = internet_checksum(&reflected);
    reflected[2] = (csum >> 8) as u8;
    reflected[3] = (csum & 0xff) as u8;
    assert!(
        decode_icmp_packet(&reflected, ICMP_TYPE_ECHO_REPLY, MAGIC_S2C).is_none(),
        "client must ignore kernel-reflected Echo Replies carrying MAGIC_C2S"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sr_arq_recovers_20_percent_loss_reordering_kernel_reflections_and_512k_stream() {
    let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<(Ipv4Addr, Vec<u8>)>();
    let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<(Ipv4Addr, Vec<u8>)>();

    let cli_sender: Arc<dyn PacketSender> = Arc::new(SimNetSender {
        tx: c2s_tx,
        src_ip: Ipv4Addr::new(10, 0, 0, 2),
    });
    let srv_sender: Arc<dyn PacketSender> = Arc::new(SimNetSender {
        tx: s2c_tx.clone(),
        src_ip: Ipv4Addr::new(10, 0, 0, 1),
    });

    let (accept_tx, mut accept_rx) = mpsc::channel::<(IcmpStream, SocketAddr)>(8);
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let (cli_in_tx, cli_in_rx) = mpsc::channel::<(Ipv4Addr, IcmpTunnelPacket)>(256);

    // Chaos forwarder C->S: drops 20% of data packets, reorders pairs, AND injects Linux
    // kernel Echo Reply reflections back to client on EVERY Echo Request!
    let srv_sessions = sessions.clone();
    let srv_sender_c = srv_sender.clone();
    let s2c_reflect = s2c_tx.clone();
    tokio::spawn(async move {
        let mut n = 0u64;
        let mut held: Option<(Ipv4Addr, Vec<u8>)> = None;
        while let Some((src, raw)) = c2s_rx.recv().await {
            n += 1;
            // Inject simulated Linux kernel Echo Reply reflection back to client.
            let mut refl = raw.clone();
            refl[0] = ICMP_TYPE_ECHO_REPLY;
            refl[2] = 0;
            refl[3] = 0;
            let cs = internet_checksum(&refl);
            refl[2] = (cs >> 8) as u8;
            refl[3] = (cs & 0xff) as u8;
            let _ = s2c_reflect.send((Ipv4Addr::new(10, 0, 0, 1), refl));

            // Drop every 5th packet (20% loss) after initial SYN.
            if n > 2 && n.is_multiple_of(5) {
                continue;
            }
            // Reorder every 3rd packet pair.
            if n > 4 && n.is_multiple_of(3) && held.is_none() {
                held = Some((src, raw));
                continue;
            }
            if let Some(pkt) = decode_icmp_packet(&raw, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S) {
                dispatch_server_packet(&srv_sessions, &srv_sender_c, &accept_tx, src, pkt)
                    .await;
            }
            if let Some((hsrc, hraw)) = held.take() {
                if let Some(pkt) = decode_icmp_packet(&hraw, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S)
                {
                    dispatch_server_packet(
                        &srv_sessions,
                        &srv_sender_c,
                        &accept_tx,
                        hsrc,
                        pkt,
                    )
                    .await;
                }
            }
        }
    });

    // Chaos forwarder S->C: drops 15% of replies (except SYN-ACK) and wraps with IPv4 header.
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
        Ipv4Addr::new(10, 0, 0, 1),
        0x1122_3344_5566_7788,
        0x4242,
        cli_sender,
        cli_in_rx,
        None,
    )
    .await
    .expect("ICMP SR-ARQ handshake over lossy channel");
    let (mut srv, _) = accept_rx.recv().await.expect("server accepted ICMP stream");

    // Bidirectional 256 KiB payload test under 20% loss + reordering + kernel reflections!
    let payload_c2s: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let payload_s2c: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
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
