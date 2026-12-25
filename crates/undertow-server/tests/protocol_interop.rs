mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use undertow_protocol::{Header, InboundFrame, Message, CONTROLLER_UUID};
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};

fn make_ep(wire: WireMode, tls: bool, secret: &str) -> EndpointConfig {
    EndpointConfig {
        wire_mode: wire,
        tls_enable: tls,
        domain: "localhost".to_string(),
        secret: secret.to_string(),
        proxy: UpstreamProxy::Direct,
        ws_path: if wire == WireMode::Ws {
            Some("/ut-interop".to_string())
        } else {
            None
        },
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_roundtrip_across_raw_ws_wss_quic_standalone() {
    let cases = [
        ("raw", WireMode::Raw, false),
        ("ws", WireMode::Ws, false),
        ("wss", WireMode::Ws, true),
        ("quic", WireMode::Quic, false),
    ];

    for (label, wire, tls) in cases {
        let secret = format!("endpoint-interop-{label}-secret");
        let server_ep = make_ep(wire, tls, &secret);
        let client_ep = make_ep(wire, tls, &secret);

        let listener = server_ep
            .bind_listener("127.0.0.1:0", false)
            .await
            .unwrap_or_else(|e| panic!("{label} bind failed: {e}"));
        let local_addr = listener.local_addr().unwrap();
        let client_id = "node123456";

        let srv_ep_clone = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let conn = timeout(Duration::from_secs(10), listener.accept())
                .await
                .expect("accept timeout")
                .expect("listener accept");
            let (mut reader, tx, _wt) = timeout(
                Duration::from_secs(10),
                srv_ep_clone.accept_conn(conn, CONTROLLER_UUID, None),
            )
            .await
            .expect("accept_conn timeout")
            .expect("accept_conn handshake");

            let got = timeout(Duration::from_secs(10), reader.read_frame())
                .await
                .expect("server read timeout")
                .expect("server read frame");
            let (hdr_sender, payload) = match got {
                InboundFrame::Local { header, message } => {
                    let Message::ShellCommand { command } = message else {
                        panic!("{label}: expected ShellCommand, got {message:?}");
                    };
                    (header.sender, command)
                }
                InboundFrame::Forward { .. } => panic!("{label}: expected Local frame"),
            };
            assert_eq!(payload, b"interop-request-42", "label={label}");
            assert_eq!(hdr_sender, client_id);

            let reply = Message::ShellResult {
                result: b"interop-reply-99".to_vec(),
            };
            let hdr = Header::new(CONTROLLER_UUID, client_id, reply.message_type(), "").unwrap();
            tx.send_message(hdr, &reply).await.unwrap();
            tx.flush().await.unwrap();
            tx.abort_writer();
        });

        let (mut cr, ctx, cwt) = timeout(
            Duration::from_secs(10),
            client_ep.connect(&local_addr.to_string(), client_id, None),
        )
        .await
        .unwrap_or_else(|_| panic!("{label} connect timed out"))
        .unwrap_or_else(|e| panic!("{label} connect failed: {e}"));

        let req = Message::ShellCommand {
            command: b"interop-request-42".to_vec(),
        };
        let hdr = Header::new(client_id, CONTROLLER_UUID, req.message_type(), "").unwrap();
        ctx.send_message(hdr, &req).await.unwrap();
        ctx.flush().await.unwrap();

        let resp = timeout(Duration::from_secs(10), cr.read_frame())
            .await
            .expect("client response timeout")
            .expect("client response read");
        match resp {
            InboundFrame::Local { message, .. } => {
                let Message::ShellResult { result } = message else {
                    panic!("{label}: expected ShellResult");
                };
                assert_eq!(result, b"interop-reply-99", "{label} roundtrip mismatch");
            }
            InboundFrame::Forward { .. } => panic!("{label}: expected Local response"),
        }

        server_task.await.unwrap();
        cwt.abort();
        ctx.abort_writer();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_rejects_wrong_secret_on_raw_ws_and_quic() {
    for (label, wire, tls) in [
        ("raw", WireMode::Raw, false),
        ("ws", WireMode::Ws, false),
        ("quic", WireMode::Quic, false),
    ] {
        let server_ep = make_ep(wire, tls, "right-secret");
        let client_ep = make_ep(wire, tls, "wrong-secret");
        let listener = server_ep.bind_listener("127.0.0.1:0", false).await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Keep server accepting and failing handshakes in background.
        let ep_srv = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            for _ in 0..5 {
                if let Ok(Ok(conn)) = timeout(Duration::from_millis(800), listener.accept()).await {
                    let _ = ep_srv.accept_conn(conn, CONTROLLER_UUID, None).await;
                }
            }
        });

        let res = timeout(
            Duration::from_secs(8),
            client_ep.connect(&addr.to_string(), "nodeclient", None),
        )
        .await
        .expect("wrong secret connect should fail fast, not hang");
        assert!(
            res.is_err(),
            "{label}: wrong secret must never complete authenticated channel handshake"
        );
        srv_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_and_quic_reject_wrong_certificate_pin_even_with_right_secret() {
    let secret = "pin-test-secret";
    for (wire, tls) in [(WireMode::Ws, true), (WireMode::Quic, false)] {
        let server_ep = make_ep(wire, tls, secret);
        let mut client_ep = make_ep(wire, tls, secret);
        client_ep.tls_pin_sha256 = Some("00".repeat(32)); // deliberately wrong SHA-256 pin

        let listener = server_ep.bind_listener("127.0.0.1:0", false).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ep_srv = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            if let Ok(Ok(conn)) = timeout(Duration::from_secs(4), listener.accept()).await {
                let _ = ep_srv.accept_conn(conn, CONTROLLER_UUID, None).await;
            }
        });

        let res = timeout(
            Duration::from_secs(8),
            client_ep.connect(&addr.to_string(), "pinclient", None),
        )
        .await
        .expect("pin mismatch must fail fast");
        assert!(
            res.is_err(),
            "client with wrong TLS pin must reject server certificate"
        );
        srv_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_listener_returns_404_to_non_upgrade_http_requests() {
    let ep = make_ep(WireMode::Ws, false, "ws-secret");
    let listener = ep.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        if let Ok(Ok(conn)) = timeout(Duration::from_secs(4), listener.accept()).await {
            let _ = ep.accept_conn(conn, CONTROLLER_UUID, None).await;
        }
    });

    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    // Valid RFC 6455 upgrade headers, but missing the authenticated WS ticket -> must get 404.
    tcp.write_all(
        b"GET /ut-interop HTTP/1.1\r\n\
          Host: localhost\r\n\
          Upgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();

    let mut acc = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        match timeout(Duration::from_secs(4), tcp.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => acc.extend_from_slice(&tmp[..n]),
        }
    }
    let text = String::from_utf8_lossy(&acc);
    assert!(
        text.starts_with("HTTP/1.1 404"),
        "expected HTTP/1.1 404 for WS upgrade without valid ticket, got: {text:?}"
    );
    srv_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_standalone_transport_supports_forward_tunnel_over_udp() {
    let secret = "quic-live-forward-secret";
    let ctrl = start_controller_passive(secret, WireMode::Quic, false).await;
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Quic,
        WireMode::Quic,
        false,
        1,
    )
    .await;
    timeout(
        Duration::from_secs(15),
        ctrl.wait_until_ready(Duration::from_secs(12)),
    )
    .await
    .expect("quic ready outer timeout")
    .expect("quic controller ready");

    let uuid = ctrl.root_uuid().unwrap();
    let (target, _echo) = start_tcp_echo_server().await;
    let local = ctrl
        .forward_start(&uuid, "127.0.0.1:0", &target.to_string())
        .await
        .expect("forward over QUIC transport");

    let mut s = tokio::net::TcpStream::connect(local).await.unwrap();
    s.write_all(b"udp-quic-forward-payload").await.unwrap();
    let mut got = vec![0u8; b"udp-quic-forward-payload".len()];
    timeout(Duration::from_secs(10), s.read_exact(&mut got))
        .await
        .expect("quic forward read timeout")
        .expect("quic forward read");
    assert_eq!(got, b"udp-quic-forward-payload");

    ctrl.shutdown();
    n0.shutdown();
}
