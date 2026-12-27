use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use undertow_protocol::{msg_type, Header, InboundFrame, Message, CONTROLLER_UUID, TEMP_ROUTE};
use undertow_transport::channel::spawn_frame_channel;
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};
use undertow_transport::preauth::{active_preauth, passive_preauth};
use undertow_transport::tls::{
    build_self_signed_client_config, build_self_signed_server_config, wrap_tls_client,
    wrap_tls_server,
};

#[tokio::test]
async fn tls_preauth_and_concurrent_framed_channel_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let secret = "undertow-test-secret";
    let node_uuid = "a1b2c3d4e5";

    let server_tls = build_self_signed_server_config("localhost").unwrap();
    let client_tls = build_self_signed_client_config().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls_stream = wrap_tls_server(tcp, server_tls).await.unwrap();
        passive_preauth(&mut tls_stream, secret).await.unwrap();

        let (mut reader, sender, _writer) = spawn_frame_channel(tls_stream, node_uuid, secret, 64);

        let mut received = Vec::new();
        for _ in 0..10 {
            match reader.read_frame().await.unwrap() {
                InboundFrame::Local { header, message } => {
                    assert_eq!(header.sender, CONTROLLER_UUID);
                    assert_eq!(header.accepter, node_uuid);
                    received.push(message);
                }
                InboundFrame::Forward { .. } => panic!("unexpected transit frame"),
            }
        }

        let reply_hdr =
            Header::new(node_uuid, CONTROLLER_UUID, msg_type::HEARTBEAT, TEMP_ROUTE).unwrap();
        sender
            .send_message(reply_hdr, &Message::Heartbeat { ping: 1 })
            .await
            .unwrap();
        received.len()
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls_stream = wrap_tls_client(tcp, client_tls, "localhost").await.unwrap();
    active_preauth(&mut tls_stream, secret).await.unwrap();

    let (mut reader, sender, _writer) =
        spawn_frame_channel(tls_stream, CONTROLLER_UUID, secret, 64);

    let mut tasks = Vec::new();
    for seq in 0..10u64 {
        let tx = sender.clone();
        tasks.push(tokio::spawn(async move {
            let hdr = Header::new(CONTROLLER_UUID, node_uuid, msg_type::FORWARD_DATA, "").unwrap();
            let msg = Message::ForwardData {
                seq,
                data: bytes::Bytes::from(vec![seq as u8; 512]),
            };
            tx.send_message(hdr, &msg).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    match reader.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::Heartbeat { ping: 1 });
        }
        InboundFrame::Forward { .. } => panic!("expected local heartbeat"),
    }

    assert_eq!(server_task.await.unwrap(), 10);
}

#[tokio::test]
async fn endpoint_matrix_raw_ws_tls_and_wrong_secret_rejection() {
    for (mode, tls) in [
        (WireMode::Raw, false),
        (WireMode::Ws, false),
        (WireMode::Raw, true),
        (WireMode::Ws, true),
        (WireMode::Grpc, false),
        (WireMode::Grpc, true),
        (WireMode::Http, false),
        (WireMode::Http, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server_cfg = EndpointConfig {
            wire_mode: mode,
            tls_enable: tls,
            domain: "localhost".into(),
            secret: "matrix-key".into(),
            proxy: UpstreamProxy::Direct,
            ..Default::default()
        };
        let client_cfg = server_cfg.clone();
        let node_id = "1234567890";

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let (mut r, tx, _w) = server_cfg.accept(tcp, node_id, None).await.unwrap();
            match r.read_frame().await.unwrap() {
                InboundFrame::Local { message, .. } => {
                    assert_eq!(message, Message::Heartbeat { ping: 7 });
                }
                _ => panic!("expected local frame"),
            }
            let hdr =
                Header::new(node_id, CONTROLLER_UUID, msg_type::HEARTBEAT, TEMP_ROUTE).unwrap();
            tx.send_message(hdr, &Message::Heartbeat { ping: 8 })
                .await
                .unwrap();
        });

        let (mut cr, ctx, _cw) = client_cfg
            .connect(&addr, CONTROLLER_UUID, None)
            .await
            .unwrap();
        let hdr = Header::new(CONTROLLER_UUID, node_id, msg_type::HEARTBEAT, "").unwrap();
        ctx.send_message(hdr, &Message::Heartbeat { ping: 7 })
            .await
            .unwrap();
        match cr.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 8 });
            }
            _ => panic!("expected local frame"),
        }
        srv.await.unwrap();
    }

    // Wrong secret must fail pre-auth
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let cfg = EndpointConfig {
            secret: "correct-secret".into(),
            ..Default::default()
        };
        assert!(cfg.accept(tcp, "1234567890", None).await.is_err());
    });

    let bad_client = EndpointConfig {
        secret: "wrong-secret".into(),
        ..Default::default()
    };
    assert!(bad_client
        .connect(&addr, CONTROLLER_UUID, None)
        .await
        .is_err());
    srv.await.unwrap();
}

#[tokio::test]
async fn upstream_socks5_auth_and_http_connect_proxy_protocols() {
    // 1. Test SOCKS5 upstream proxy with Username/Password auth + TLS + WS endpoint
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let socks_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_proxy_addr = socks_proxy_listener.local_addr().unwrap().to_string();

    // Minimal inline RFC 1928 SOCKS5 server verifying user/pass auth & bridging traffic
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = socks_proxy_listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x02]);
        client.write_all(&[0x05, 0x02]).await.unwrap();

        let ver = client.read_u8().await.unwrap();
        assert_eq!(ver, 0x01);
        let ulen = client.read_u8().await.unwrap() as usize;
        let mut user = vec![0u8; ulen];
        client.read_exact(&mut user).await.unwrap();
        let plen = client.read_u8().await.unwrap() as usize;
        let mut pass = vec![0u8; plen];
        client.read_exact(&mut pass).await.unwrap();
        assert_eq!(user, b"proxyuser");
        assert_eq!(pass, b"proxypass");
        client.write_all(&[0x01, 0x00]).await.unwrap();

        let mut req_head = [0u8; 4];
        client.read_exact(&mut req_head).await.unwrap();
        assert_eq!(&req_head[..2], &[0x05, 0x01]);
        let dst_addr = match req_head[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                client.read_exact(&mut ip).await.unwrap();
                let port = client.read_u16().await.unwrap();
                format!("{}.{}.{}.{}:{port}", ip[0], ip[1], ip[2], ip[3])
            }
            other => panic!("unexpected atyp {other}"),
        };
        let mut upstream = TcpStream::connect(&dst_addr).await.unwrap();
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let srv_cfg = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: true,
        domain: "localhost".into(),
        secret: "proxied-secret".into(),
        proxy: UpstreamProxy::Direct,
        ..Default::default()
    };
    let cli_cfg = EndpointConfig {
        proxy: UpstreamProxy::Socks5 {
            proxy_addr: socks_proxy_addr,
            username: "proxyuser".into(),
            password: "proxypass".into(),
        },
        ..srv_cfg.clone()
    };

    let target_srv = tokio::spawn(async move {
        let (tcp, _) = target_listener.accept().await.unwrap();
        let (mut r, _tx, _w) = srv_cfg.accept(tcp, "aaaaaaaaaa", None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 99 });
            }
            _ => panic!("expected local"),
        }
    });

    let (_cr, ctx, _cw) = cli_cfg
        .connect(&target_addr.to_string(), CONTROLLER_UUID, None)
        .await
        .unwrap();
    ctx.send_message(
        Header::new(CONTROLLER_UUID, "aaaaaaaaaa", msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 99 },
    )
    .await
    .unwrap();
    target_srv.await.unwrap();
    proxy_task.abort();

    // 2. Test HTTP CONNECT upstream proxy
    let target_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr2 = target_listener2.local_addr().unwrap();
    let http_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_proxy_addr = http_proxy_listener.local_addr().unwrap().to_string();

    let http_proxy_task = tokio::spawn(async move {
        let (mut client, _) = http_proxy_listener.accept().await.unwrap();
        let mut req_buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            client.read_exact(&mut b).await.unwrap();
            req_buf.push(b[0]);
            if req_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let req_str = String::from_utf8_lossy(&req_buf);
        let first_line = req_str.lines().next().unwrap();
        let connect_target = first_line.split_whitespace().nth(1).unwrap();
        let mut upstream = TcpStream::connect(connect_target).await.unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let srv_cfg2 = EndpointConfig {
        secret: "http-proxy-key".into(),
        ..Default::default()
    };
    let cli_cfg2 = EndpointConfig {
        proxy: UpstreamProxy::HttpConnect {
            proxy_addr: http_proxy_addr,
        },
        ..srv_cfg2.clone()
    };

    let target_srv2 = tokio::spawn(async move {
        let (tcp, _) = target_listener2.accept().await.unwrap();
        let (mut r, _tx, _w) = srv_cfg2.accept(tcp, "bbbbbbbbbb", None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 42 });
            }
            _ => panic!("expected local"),
        }
    });

    let (_cr2, ctx2, _cw2) = cli_cfg2
        .connect(&target_addr2.to_string(), CONTROLLER_UUID, None)
        .await
        .unwrap();
    ctx2.send_message(
        Header::new(CONTROLLER_UUID, "bbbbbbbbbb", msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 42 },
    )
    .await
    .unwrap();
    target_srv2.await.unwrap();
    http_proxy_task.abort();
}

#[tokio::test]
async fn standalone_quic_and_ed25519_server_pinning_defeats_leaked_secret_spoofing() {
    use undertow_crypto::IdentityKeyPair;
    use undertow_transport::preauth::HandshakeAuth;

    let real_srv_id = IdentityKeyPair::generate().unwrap();
    let srv_pub = real_srv_id.public_key_bytes();

    let srv_cfg = EndpointConfig {
        wire_mode: WireMode::Quic,
        domain: "localhost".into(),
        secret: "leaked-fleet-secret".into(),
        handshake_auth: HandshakeAuth {
            local_identity: Some(real_srv_id),
            expected_peer_pubkey: None,
            ..Default::default()
        },
        ..Default::default()
    };
    let listener = srv_cfg.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let listener_srv = listener.clone();

    let srv_task = tokio::spawn(async move {
        let conn = listener_srv.accept().await.unwrap();
        let (mut r, tx, w) = srv_cfg
            .accept_conn(conn, CONTROLLER_UUID, None)
            .await
            .unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 313 });
            }
            _ => panic!("expected local"),
        }
        tx.send_message(
            Header::new(CONTROLLER_UUID, "1234567890", msg_type::HEARTBEAT_ACK, "").unwrap(),
            &Message::HeartbeatAck { pong: 313 },
        )
        .await
        .unwrap();
        drop(tx);
        w.await.unwrap().unwrap();
    });

    let cli_cfg = EndpointConfig {
        wire_mode: WireMode::Quic,
        domain: "localhost".into(),
        secret: "leaked-fleet-secret".into(),
        handshake_auth: HandshakeAuth {
            local_identity: None,
            expected_peer_pubkey: Some(srv_pub),
            ..Default::default()
        },
        ..Default::default()
    };

    let (mut cr, ctx, _cw) = cli_cfg.connect(&addr, "1234567890", None).await.unwrap();
    ctx.send_message(
        Header::new("1234567890", CONTROLLER_UUID, msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 313 },
    )
    .await
    .unwrap();
    match cr.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::HeartbeatAck { pong: 313 });
        }
        _ => panic!("expected HeartbeatAck"),
    }
    srv_task.await.unwrap();

    // Now simulate an attacker who leaked "leaked-fleet-secret" from a client and starts a rogue
    // QUIC server with their own fake Ed25519 key (or no key): pinned client MUST reject!
    let rogue_id = IdentityKeyPair::generate().unwrap();
    let rogue_srv_cfg = EndpointConfig {
        wire_mode: WireMode::Quic,
        domain: "localhost".into(),
        secret: "leaked-fleet-secret".into(),
        handshake_auth: HandshakeAuth {
            local_identity: Some(rogue_id),
            expected_peer_pubkey: None,
            ..Default::default()
        },
        ..Default::default()
    };
    let rogue_listener = rogue_srv_cfg
        .bind_listener("127.0.0.1:0", false)
        .await
        .unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap().to_string();

    let rogue_task = tokio::spawn(async move {
        let conn = rogue_listener.accept().await.unwrap();
        let _ = rogue_srv_cfg.accept_conn(conn, CONTROLLER_UUID, None).await;
    });

    assert!(cli_cfg
        .connect(&rogue_addr, "1234567890", None)
        .await
        .is_err());
    rogue_task.abort();
}

#[tokio::test]
async fn rfc6455_ws_returns_silent_404_on_unauthorized_probes() {
    let srv_cfg = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: false,
        domain: "localhost".into(),
        secret: "ws-secret".into(),
        ws_path: Some("/custom/tunnel".into()),
        ..Default::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cfg_probe = srv_cfg.clone();
    let probe_srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(srv_cfg_probe
            .accept(tcp, CONTROLLER_UUID, None)
            .await
            .is_err());
    });

    let mut scanner = TcpStream::connect(addr).await.unwrap();
    scanner
        .write_all(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp = vec![0u8; 512];
    let n = scanner.read(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp[..n]);
    assert!(
        resp_str.starts_with("HTTP/1.1 404 Not Found"),
        "expected silent HTTP 404 Not Found for unauthorized WS scanner, got: {resp_str}"
    );
    probe_srv.await.unwrap();
}

#[tokio::test]
async fn real_pem_tls_certificate_loading_and_sha256_pinning() {
    use undertow_transport::tls::cert_der_sha256_hex;

    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.key_pair.serialize_pem();
    let fingerprint = cert_der_sha256_hex(cert_key.cert.der());

    let dir = std::env::temp_dir().join(format!("ut_tls_pin_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();

    let srv_cfg = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: true,
        domain: "localhost".into(),
        secret: "pin-secret".into(),
        tls_cert_path: Some(cert_path.clone()),
        tls_key_path: Some(key_path.clone()),
        ..Default::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let srv_ok = srv_cfg.clone();
    let t1 = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let (mut r, _tx, _w) = srv_ok.accept(tcp, CONTROLLER_UUID, None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 1 });
            }
            _ => panic!("expected local"),
        }
    });

    let good_cli = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: true,
        domain: "localhost".into(),
        secret: "pin-secret".into(),
        tls_pin_sha256: Some(fingerprint),
        ..Default::default()
    };
    let (_cr, ctx, _cw) = good_cli.connect(&addr, "1234567890", None).await.unwrap();
    ctx.send_message(
        Header::new("1234567890", CONTROLLER_UUID, msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 1 },
    )
    .await
    .unwrap();
    t1.await.unwrap();

    // Mismatched SHA-256 certificate pin must reject MITM cert!
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap().to_string();
    let t2 = tokio::spawn(async move {
        let (tcp, _) = listener2.accept().await.unwrap();
        let _ = srv_cfg.accept(tcp, CONTROLLER_UUID, None).await;
    });
    let bad_pin_cli = EndpointConfig {
        tls_pin_sha256: Some("00".repeat(32)),
        ..good_cli
    };
    assert!(bad_pin_cli
        .connect(&addr2, "1234567890", None)
        .await
        .is_err());
    t2.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn asymmetric_tls_cdn_proxy_ws_and_wss_interoperate() {
    use undertow_transport::tls::{
        build_client_tls_config, build_server_tls_config, wrap_tls_client, wrap_tls_server,
    };

    // Case 1 (Aliyun DCDN HTTP edge -> HTTPS origin):
    // Client speaks plain WS (`tls_enable = false`), CDN proxy re-encrypts TLS to WSS origin (`tls_enable = true`).
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let cdn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdn_addr = cdn_listener.local_addr().unwrap().to_string();

    let origin_cfg = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: true,
        domain: "edge.example.com".into(),
        ws_path: Some("/api/v1/stream".into()),
        secret: "".into(),
        ..Default::default()
    };
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let (mut r, tx, _w) = origin_cfg.accept(tcp, CONTROLLER_UUID, None).await.unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 777 });
            }
            _ => panic!("expected local heartbeat from ws->wss CDN client"),
        }
        tx.send_message(
            Header::new(CONTROLLER_UUID, "1122334455", msg_type::HEARTBEAT_ACK, "").unwrap(),
            &Message::HeartbeatAck { pong: 777 },
        )
        .await
        .unwrap();
    });

    let cdn_task = tokio::spawn(async move {
        let (mut client_plain, _) = cdn_listener.accept().await.unwrap();
        let upstream_tcp = TcpStream::connect(origin_addr).await.unwrap();
        let tls_cfg = build_client_tls_config(None, &[b"http/1.1"]).unwrap();
        let mut upstream_tls = wrap_tls_client(upstream_tcp, tls_cfg, "edge.example.com")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client_plain, &mut upstream_tls).await;
    });

    let cli_ws = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: false,
        domain: "edge.example.com".into(),
        ws_path: Some("/api/v1/stream".into()),
        secret: "".into(),
        ..Default::default()
    };
    let (mut cr, ctx, _cw) = cli_ws.connect(&cdn_addr, "1122334455", None).await.unwrap();
    ctx.send_message(
        Header::new("1122334455", CONTROLLER_UUID, msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 777 },
    )
    .await
    .unwrap();
    match cr.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::HeartbeatAck { pong: 777 });
        }
        _ => panic!("expected heartbeat ack through ws->wss CDN"),
    }
    origin_task.await.unwrap();
    cdn_task.abort();

    // Case 2 (Nginx / Cloudflare Flexible HTTPS edge -> plain WS origin):
    // Client speaks WSS (`tls_enable = true`), proxy terminates TLS to plain WS origin (`tls_enable = false`).
    let origin2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin2_addr = origin2_listener.local_addr().unwrap();
    let proxy2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy2_addr = proxy2_listener.local_addr().unwrap().to_string();

    let origin2_cfg = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: false,
        domain: "edge.example.com".into(),
        ws_path: Some("/api/v1/stream".into()),
        secret: "".into(),
        ..Default::default()
    };
    let origin2_task = tokio::spawn(async move {
        let (tcp, _) = origin2_listener.accept().await.unwrap();
        let (mut r, tx, _w) = origin2_cfg
            .accept(tcp, CONTROLLER_UUID, None)
            .await
            .unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 888 });
            }
            _ => panic!("expected local heartbeat from wss->ws proxy client"),
        }
        tx.send_message(
            Header::new(CONTROLLER_UUID, "6677889900", msg_type::HEARTBEAT_ACK, "").unwrap(),
            &Message::HeartbeatAck { pong: 888 },
        )
        .await
        .unwrap();
    });

    let proxy2_task = tokio::spawn(async move {
        let (client_tcp, _) = proxy2_listener.accept().await.unwrap();
        let srv_tls = build_server_tls_config("edge.example.com", None, None, &[b"http/1.1"]).unwrap();
        let mut client_tls = wrap_tls_server(client_tcp, srv_tls).await.unwrap();
        let mut upstream_plain = TcpStream::connect(origin2_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_plain).await;
    });

    let cli_wss = EndpointConfig {
        wire_mode: WireMode::Ws,
        tls_enable: true,
        domain: "edge.example.com".into(),
        ws_path: Some("/api/v1/stream".into()),
        secret: "".into(),
        ..Default::default()
    };
    let (mut cr2, ctx2, _cw2) = cli_wss
        .connect(&proxy2_addr, "6677889900", None)
        .await
        .unwrap();
    ctx2.send_message(
        Header::new("6677889900", CONTROLLER_UUID, msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 888 },
    )
    .await
    .unwrap();
    match cr2.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::HeartbeatAck { pong: 888 });
        }
        _ => panic!("expected heartbeat ack through wss->ws reverse proxy"),
    }
    origin2_task.await.unwrap();
    proxy2_task.abort();
}

#[tokio::test]
async fn grpc_h2_grpcs_asymmetric_proxy_probe_rejection_and_flow_control() {
    use undertow_transport::tls::{build_client_tls_config, build_server_tls_config};

    // 1) Asymmetric TLS: client grpcs (TLS 1.3 ALPN h2) -> TLS-terminating proxy -> plain grpc (h2c) origin
    //    AND 3 MiB streaming roundtrip proving HTTP/2 stream & connection flow-control window release never stalls!
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap().to_string();

    let origin_cfg = EndpointConfig {
        wire_mode: WireMode::Grpc,
        tls_enable: false,
        domain: "grpc-edge.example.com".into(),
        ws_path: Some("/corp.v1.Edge/Channel".into()),
        secret: "grpc-proxy-secret".into(),
        ..Default::default()
    };
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let (mut r, tx, _w) = origin_cfg
            .accept(tcp, CONTROLLER_UUID, None)
            .await
            .unwrap();
        let mut total_bytes = 0usize;
        for seq in 0..96u64 {
            match r.read_frame().await.unwrap() {
                InboundFrame::Local {
                    message: Message::ForwardData { seq: got, data },
                    ..
                } => {
                    assert_eq!(got, seq);
                    assert_eq!(data.len(), 32 * 1024);
                    total_bytes += data.len();
                }
                other => panic!("unexpected frame at seq {seq}: {other:?}"),
            }
        }
        assert_eq!(total_bytes, 3 * 1024 * 1024);
        tx.send_message(
            Header::new(CONTROLLER_UUID, "7788990011", msg_type::HEARTBEAT_ACK, "").unwrap(),
            &Message::HeartbeatAck { pong: 31415 },
        )
        .await
        .unwrap();
    });

    let proxy_task = tokio::spawn(async move {
        let (client_tcp, _) = proxy_listener.accept().await.unwrap();
        let srv_tls =
            build_server_tls_config("grpc-edge.example.com", None, None, &[b"h2"]).unwrap();
        let mut client_tls = wrap_tls_server(client_tcp, srv_tls).await.unwrap();
        let mut upstream_plain = TcpStream::connect(origin_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_plain).await;
    });

    let cli_grpcs = EndpointConfig {
        wire_mode: WireMode::Grpc,
        tls_enable: true,
        domain: "grpc-edge.example.com".into(),
        ws_path: Some("/corp.v1.Edge/Channel".into()),
        secret: "grpc-proxy-secret".into(),
        ..Default::default()
    };
    let (mut cr, ctx, _cw) = cli_grpcs
        .connect(&proxy_addr, "7788990011", None)
        .await
        .unwrap();
    let payload_32k = bytes::Bytes::from(vec![0x5Au8; 32 * 1024]);
    for seq in 0..96u64 {
        ctx.send_message(
            Header::new("7788990011", CONTROLLER_UUID, msg_type::FORWARD_DATA, "").unwrap(),
            &Message::ForwardData {
                seq,
                data: payload_32k.clone(),
            },
        )
        .await
        .unwrap();
    }
    match cr.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::HeartbeatAck { pong: 31415 });
        }
        _ => panic!("expected heartbeat ack after 3MiB gRPC stream"),
    }
    origin_task.await.unwrap();
    proxy_task.abort();

    // 2) Reverse asymmetric direction: plain grpc (h2c) client -> TLS ALPN h2 proxy -> grpcs origin
    let origin2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin2_addr = origin2_listener.local_addr().unwrap();
    let proxy2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy2_addr = proxy2_listener.local_addr().unwrap().to_string();

    let origin2_cfg = EndpointConfig {
        wire_mode: WireMode::Grpc,
        tls_enable: true,
        domain: "grpc-edge.example.com".into(),
        secret: "grpc-reencrypt-secret".into(),
        ..Default::default()
    };
    let origin2_task = tokio::spawn(async move {
        let (tcp, _) = origin2_listener.accept().await.unwrap();
        let (mut r, tx, _w) = origin2_cfg
            .accept(tcp, CONTROLLER_UUID, None)
            .await
            .unwrap();
        match r.read_frame().await.unwrap() {
            InboundFrame::Local { message, .. } => {
                assert_eq!(message, Message::Heartbeat { ping: 2026 });
            }
            _ => panic!("expected heartbeat over grpc->grpcs proxy"),
        }
        tx.send_message(
            Header::new(CONTROLLER_UUID, "2233445566", msg_type::HEARTBEAT_ACK, "").unwrap(),
            &Message::HeartbeatAck { pong: 2026 },
        )
        .await
        .unwrap();
    });

    let proxy2_task = tokio::spawn(async move {
        let (mut client_plain, _) = proxy2_listener.accept().await.unwrap();
        let upstream_tcp = TcpStream::connect(origin2_addr).await.unwrap();
        let cli_tls = build_client_tls_config(None, &[b"h2"]).unwrap();
        let mut upstream_tls =
            wrap_tls_client(upstream_tcp, cli_tls, "grpc-edge.example.com")
                .await
                .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client_plain, &mut upstream_tls).await;
    });

    let cli_h2c = EndpointConfig {
        wire_mode: WireMode::Grpc,
        tls_enable: false,
        domain: "grpc-edge.example.com".into(),
        secret: "grpc-reencrypt-secret".into(),
        ..Default::default()
    };
    let (mut cr2, ctx2, _cw2) = cli_h2c
        .connect(&proxy2_addr, "2233445566", None)
        .await
        .unwrap();
    ctx2.send_message(
        Header::new("2233445566", CONTROLLER_UUID, msg_type::HEARTBEAT, "").unwrap(),
        &Message::Heartbeat { ping: 2026 },
    )
    .await
    .unwrap();
    match cr2.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(message, Message::HeartbeatAck { pong: 2026 });
        }
        _ => panic!("expected heartbeat ack over grpc->grpcs proxy"),
    }
    origin2_task.await.unwrap();
    proxy2_task.abort();

    // 3) Unauthorized probe against gRPC listener must receive standard gRPC `grpc-status: 12` (UNIMPLEMENTED)
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let probe_cfg = EndpointConfig {
        wire_mode: WireMode::Grpc,
        tls_enable: false,
        domain: "localhost".into(),
        secret: "strict-grpc-secret".into(),
        ..Default::default()
    };
    let probe_srv = tokio::spawn(async move {
        let (tcp, _) = probe_listener.accept().await.unwrap();
        assert!(probe_cfg.accept(tcp, CONTROLLER_UUID, None).await.is_err());
    });

    let bad_cli = EndpointConfig {
        wire_mode: WireMode::Grpc,
        tls_enable: false,
        domain: "localhost".into(),
        secret: "wrong-grpc-secret".into(),
        ..Default::default()
    };
    let err = bad_cli
        .connect(&probe_addr.to_string(), "9988776655", None)
        .await
        .err()
        .expect("unauthorized gRPC probe must be rejected");
    assert!(
        err.to_string().contains("grpc-status=12"),
        "expected standard gRPC UNIMPLEMENTED status 12, got: {err}"
    );
    probe_srv.await.unwrap();
}
