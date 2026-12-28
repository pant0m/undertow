//! E2E tests for enterprise egress proxy penetration:
//! 1. HTTP CONNECT Basic authentication (accepts valid credentials, rejects invalid).
//! 2. HTTP CONNECT 407 NTLMv2 3-way keep-alive handshake (cryptographically verifies Type 3 NTProofStr).
//! 3. 2-hop upstream proxy chain (HTTP CONNECT Basic -> SOCKS5 USERPASS -> Undertow Server).

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use undertow_protocol::{msg_type, Header, InboundFrame, Message, CONTROLLER_UUID};
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy};
use undertow_transport::proxy::ntlm::{hmac_md5, ntowfv2};

async fn read_http_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).await.unwrap();
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8_lossy(&buf).into_owned();
        }
    }
}

fn find_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enterprise_http_connect_basic_and_ntlmv2_keepalive_and_proxy_chain() {
    // --- 1. HTTP CONNECT Basic Auth ---
    let target_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_l.local_addr().unwrap();
    let basic_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let basic_addr = basic_l.local_addr().unwrap();
    let expected_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("corp_user:s3cr3t!")
    );
    let exp_b = expected_basic.clone();
    let basic_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut cli, _) = basic_l.accept().await.unwrap();
            let head = read_http_head(&mut cli).await;
            let dst = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_string();
            if find_header(&head, "proxy-authorization") != Some(exp_b.as_str()) {
                cli.write_all(b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                continue;
            }
            let mut up = TcpStream::connect(&dst).await.unwrap();
            cli.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
        }
    });

    // Wrong password -> rejected cleanly
    let bad_cli = EndpointConfig {
        secret: "basic-sec".into(),
        proxy: UpstreamProxy::parse_spec(&format!("http://corp_user:wrong@{basic_addr}")).unwrap(),
        ..Default::default()
    };
    assert!(bad_cli
        .connect(&target_addr.to_string(), CONTROLLER_UUID, None)
        .await
        .is_err());

    // Valid Basic credentials -> full Undertow handshake & frame roundtrip
    let srv_cfg = EndpointConfig {
        secret: "basic-sec".into(),
        ..Default::default()
    };
    let good_cli = EndpointConfig {
        proxy: UpstreamProxy::parse_spec(&format!("http://corp_user:s3cr3t!@{basic_addr}"))
            .unwrap(),
        ..srv_cfg.clone()
    };
    let srv_t = tokio::spawn(async move {
        let (tcp, _) = target_l.accept().await.unwrap();
        let (mut r, _, _) = srv_cfg.accept(tcp, "1111111111", None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 7 })
            }
            _ => panic!("expected local"),
        }
    });
    let (_r, tx, _w) = good_cli
        .connect(&target_addr.to_string(), CONTROLLER_UUID, None)
        .await
        .unwrap();
    tx.send_message(
        Header::new(CONTROLLER_UUID, "1111111111", msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 7 },
    )
    .await
    .unwrap();
    srv_t.await.unwrap();
    basic_task.abort();

    // --- 2. HTTP CONNECT NTLMv2 407 3-way Keep-Alive Handshake ---
    let target2_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target2_addr = target2_l.local_addr().unwrap();
    let ntlm_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ntlm_addr = ntlm_l.local_addr().unwrap();
    let srv_chal = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let ntlm_task = tokio::spawn(async move {
        let (mut cli, _) = ntlm_l.accept().await.unwrap();
        // Round 1: expect NTLM Type 1
        let h1 = read_http_head(&mut cli).await;
        let auth1 = find_header(&h1, "proxy-authorization").expect("Type 1 header");
        let raw1 = base64::engine::general_purpose::STANDARD
            .decode(auth1.strip_prefix("NTLM ").unwrap())
            .unwrap();
        assert_eq!(&raw1[0..8], b"NTLMSSP\0");
        assert_eq!(
            u32::from_le_bytes([raw1[8], raw1[9], raw1[10], raw1[11]]),
            1
        );

        // Build synthetic MS-NLMP Type 2 Challenge with TargetInfo (MsvAvEOL)
        let mut t2 = vec![0u8; 52];
        t2[0..8].copy_from_slice(b"NTLMSSP\0");
        t2[8..12].copy_from_slice(&2u32.to_le_bytes());
        t2[20..24].copy_from_slice(&0x0088_0205u32.to_le_bytes());
        t2[24..32].copy_from_slice(&srv_chal);
        t2[40..42].copy_from_slice(&4u16.to_le_bytes());
        t2[42..44].copy_from_slice(&4u16.to_le_bytes());
        t2[44..48].copy_from_slice(&48u32.to_le_bytes());
        let t2_b64 = base64::engine::general_purpose::STANDARD.encode(&t2);
        let body = b"NTLM challenge required";
        let resp1 = format!(
            "HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: NTLM {t2_b64}\r\nProxy-Connection: keep-alive\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        cli.write_all(resp1.as_bytes()).await.unwrap();
        cli.write_all(body).await.unwrap();

        // Round 2: expect NTLM Type 3 on SAME keep-alive TCP connection & verify NTProofStr!
        let h2 = read_http_head(&mut cli).await;
        let dst = h2
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_string();
        let auth2 = find_header(&h2, "proxy-authorization").expect("Type 3 header");
        let raw3 = base64::engine::general_purpose::STANDARD
            .decode(auth2.strip_prefix("NTLM ").unwrap())
            .unwrap();
        assert_eq!(&raw3[0..8], b"NTLMSSP\0");
        assert_eq!(
            u32::from_le_bytes([raw3[8], raw3[9], raw3[10], raw3[11]]),
            3
        );
        let nt_len = usize::from(u16::from_le_bytes([raw3[20], raw3[21]]));
        let nt_off = u32::from_le_bytes([raw3[24], raw3[25], raw3[26], raw3[27]]) as usize;
        let nt_resp = &raw3[nt_off..nt_off + nt_len];
        let got_proof = &nt_resp[..16];
        let blob = &nt_resp[16..];
        let key_nt = ntowfv2("NtlmPass!9", "alice", "ACME");
        let mut check_in = Vec::with_capacity(8 + blob.len());
        check_in.extend_from_slice(&srv_chal);
        check_in.extend_from_slice(blob);
        let exp_proof = hmac_md5(&key_nt, &check_in);
        assert_eq!(
            got_proof, &exp_proof,
            "server verified exact NTLMv2 NTProofStr"
        );

        let mut up = TcpStream::connect(&dst).await.unwrap();
        cli.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
    });

    let srv_cfg2 = EndpointConfig {
        secret: "ntlm-sec".into(),
        ..Default::default()
    };
    let cli_ntlm = EndpointConfig {
        proxy: UpstreamProxy::parse_spec(&format!("ntlm://ACME\\alice:NtlmPass!9@{ntlm_addr}"))
            .unwrap(),
        ..srv_cfg2.clone()
    };
    let srv_t2 = tokio::spawn(async move {
        let (tcp, _) = target2_l.accept().await.unwrap();
        let (mut r, _, _) = srv_cfg2.accept(tcp, "2222222222", None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 88 })
            }
            _ => panic!("expected local"),
        }
    });
    let (_r2, tx2, _w2) = cli_ntlm
        .connect(&target2_addr.to_string(), CONTROLLER_UUID, None)
        .await
        .unwrap();
    tx2.send_message(
        Header::new(CONTROLLER_UUID, "2222222222", msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 88 },
    )
    .await
    .unwrap();
    srv_t2.await.unwrap();
    ntlm_task.abort();

    // --- 3. 2-Hop Proxy Chain: HTTP CONNECT Basic -> SOCKS5 USERPASS -> Undertow Server ---
    let target3_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target3_addr = target3_l.local_addr().unwrap();
    let hop1_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop1_addr = hop1_l.local_addr().unwrap();
    let hop2_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop2_addr = hop2_l.local_addr().unwrap();

    let hop1_task = tokio::spawn(async move {
        let (mut cli, _) = hop1_l.accept().await.unwrap();
        let head = read_http_head(&mut cli).await;
        let dst = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_string();
        assert_eq!(
            find_header(&head, "proxy-authorization"),
            Some(
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode("h1:p1")
                )
                .as_str()
            )
        );
        let mut up = TcpStream::connect(&dst).await.unwrap();
        cli.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
    });

    let hop2_task = tokio::spawn(async move {
        let (mut cli, _) = hop2_l.accept().await.unwrap();
        let mut g = [0u8; 3];
        cli.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x01, 0x02]);
        cli.write_all(&[0x05, 0x02]).await.unwrap();
        let mut auth = [0u8; 7]; // ver(1)+ulen(1)+"h2"(2)+plen(1)+"p2"(2)
        cli.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, &[0x01, 2, b'h', b'2', 2, b'p', b'2']);
        cli.write_all(&[0x01, 0x00]).await.unwrap();
        let mut req = [0u8; 10]; // ver(1)+cmd(1)+rsv(1)+atyp=1(1)+ipv4(4)+port(2)
        cli.read_exact(&mut req).await.unwrap();
        let ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
        let port = u16::from_be_bytes([req[8], req[9]]);
        let mut up = TcpStream::connect((ip, port)).await.unwrap();
        cli.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
    });

    let srv_cfg3 = EndpointConfig {
        secret: "chain-sec".into(),
        ..Default::default()
    };
    let chain_spec = format!("http://h1:p1@{hop1_addr};socks5://h2:p2@{hop2_addr}");
    let cli_chain = EndpointConfig {
        proxy: UpstreamProxy::parse_spec(&chain_spec).unwrap(),
        ..srv_cfg3.clone()
    };
    let srv_t3 = tokio::spawn(async move {
        let (tcp, _) = target3_l.accept().await.unwrap();
        let (mut r, _, _) = srv_cfg3.accept(tcp, "3333333333", None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 123 })
            }
            _ => panic!("expected local"),
        }
    });
    let (_r3, tx3, _w3) = cli_chain
        .connect(&target3_addr.to_string(), CONTROLLER_UUID, None)
        .await
        .unwrap();
    tx3.send_message(
        Header::new(CONTROLLER_UUID, "3333333333", msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 123 },
    )
    .await
    .unwrap();
    srv_t3.await.unwrap();
    hop1_task.abort();
    hop2_task.abort();
}
