use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use undertow_transport::cover::{client_cover_upgrade, server_cover_upgrade, ws_accept_value};
use undertow_transport::profile::{DecoyKind, PaddingConfig, ProfileAuthKind, WireProfile};
use undertow_transport::ratelimit::NonceReplayCache;
use undertow_transport::ticket::{mint_ticket_v3, verify_ticket_v3, TicketV3Payload};
use undertow_transport::{fill_random, IdentityKeyPair, TransportError};

fn test_profile(kind: ProfileAuthKind) -> WireProfile {
    WireProfile {
        name: "test-cover".into(),
        host: "cdn.example.test".into(),
        path: "/v2/telemetry".into(),
        auth_kind: kind,
        decoy: undertow_transport::profile::DecoyConfig {
            kind: DecoyKind::Static,
            upstream: None,
            root: None,
        },
        ..Default::default()
    }
}

#[test]
fn ticket_v3_ttl_path_binding_and_replay() {
    let id = IdentityKeyPair::generate().unwrap();
    let cache = NonceReplayCache::new();
    let token = mint_ticket_v3(&id, "/v2/telemetry").unwrap();

    // Valid verify once.
    let p = verify_ticket_v3(&token, "/v2/telemetry", 30, &cache).unwrap();
    assert_eq!(p.signer_pub, id.public_key_bytes());

    // Same token replay must fail.
    assert!(verify_ticket_v3(&token, "/v2/telemetry", 30, &cache).is_err());

    // Fresh token wrong path fails.
    let t2 = mint_ticket_v3(&id, "/v2/telemetry").unwrap();
    assert!(verify_ticket_v3(&t2, "/other-path", 30, &cache).is_err());

    // Expired timestamp: forge with old ts using direct structure test via TTL=0 window check:
    // Minted now with ttl_secs=5 passes; check that ttl=0 (though validator prevents config, fn enforces) rejects non-zero skew.
    let t3 = mint_ticket_v3(&id, "/v2/telemetry").unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert!(verify_ticket_v3(&t3, "/v2/telemetry", 0, &cache).is_err());

    // Tampered signature must fail.
    use base64::Engine;
    let mut raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    let tampered = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
    assert!(verify_ticket_v3(&tampered, "/v2/telemetry", 30, &NonceReplayCache::new()).is_err());
}

#[test]
fn profile_validation_rejects_reserved_overrides_and_bad_modes() {
    let mut p = test_profile(ProfileAuthKind::Cookie);
    p.validate().unwrap();

    p.mode = "raw".into();
    assert!(p.validate().is_err());
    p.mode = "ws".into();

    p.headers.insert("x-ut-ticket".into(), "abc".into());
    assert!(p.validate().is_ok()); // custom non-reserved allowed, though operator wouldn't
    p.headers.insert("Sec-WebSocket-Key".into(), "bad".into());
    assert!(p.validate().is_err());
    p.headers.remove("Sec-WebSocket-Key");
    p.headers.insert("Cookie".into(), "inject=1".into());
    assert!(p.validate().is_err());
}

#[tokio::test]
async fn client_upgrade_wire_bytes_have_no_product_fingerprints() {
    for kind in [
        ProfileAuthKind::Cookie,
        ProfileAuthKind::Bearer,
        ProfileAuthKind::Subprotocol,
    ] {
        let mut profile = test_profile(kind);
        profile
            .headers
            .insert("User-Agent".into(), "Mozilla/5.0".into());
        profile.validate().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let prof_c = profile.clone();

        let server_task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tcp.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8(buf.clone()).unwrap();
            for forbidden in [
                "x-ut-ticket",
                "/api/v1/stream",
                "ut-v2",
                "ut-tkt",
                "batches",
                "Host: localhost",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "forbidden fingerprint {forbidden} found in {text}"
                );
            }
            assert!(text.starts_with("GET /v2/telemetry HTTP/1.1\r\n"));
            assert!(text.contains("Host: cdn.example.test\r\n"));
            assert!(text.contains("Mozilla/5.0"));

            let key_line = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                .unwrap();
            let key = key_line.split_once(':').unwrap().1.trim();
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                ws_accept_value(key)
            );
            tcp.write_all(resp.as_bytes()).await.unwrap();
            tcp.flush().await.unwrap();
            let _ = prof_c;
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let id = IdentityKeyPair::generate().unwrap();
        let s = client_cover_upgrade(Box::new(tcp), &id, &profile, Some("cdn.example.test"))
            .await
            .expect("client cover upgrade should succeed against mock 101");
        drop(s);
        server_task.await.unwrap();
    }
}

async fn start_mock_decoy_site() -> (std::net::SocketAddr, Arc<tokio::task::JoinHandle<()>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let tl = TcpListener::from_std(l).unwrap();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = tl.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(Ok(n)) = timeout(Duration::from_secs(2), tcp.read(&mut buf)).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, extra, body) = if path == "/" {
                    (
                        "200 OK",
                        "X-Site: home\r\n",
                        b"<html><body>Welcome home</body></html>".as_slice(),
                    )
                } else if path == "/v2/telemetry" {
                    (
                        "200 OK",
                        "X-Site: telemetry\r\n",
                        b"{\"ok\":true,\"events\":[]}".as_slice(),
                    )
                } else {
                    ("404 Not Found", "", b"<html>missing page</html>".as_slice())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nServer: MockSite/1.4\r\n{extra}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.write_all(body).await;
                let _ = tcp.flush().await;
            });
        }
    });
    (addr, Arc::new(h))
}

async fn raw_request(addr: std::net::SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(req).await.unwrap();
    tcp.flush().await.unwrap();
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(3), tcp.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn unauthenticated_probes_match_real_decoy_site_byte_for_byte() {
    let (decoy_addr, _guard) = start_mock_decoy_site().await;
    let mut profile = test_profile(ProfileAuthKind::Cookie);
    profile.decoy.kind = DecoyKind::Proxy;
    profile.decoy.upstream = Some(decoy_addr.to_string());
    profile.validate().unwrap();

    // Run server_cover_upgrade in a loop on a TCP listener (raw TCP wrapper, no cert preauth needed here).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let replay_cache = NonceReplayCache::new();
    let prof_c = profile.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let p = prof_c.clone();
            let rc = replay_cache.clone();
            tokio::spawn(async move {
                let r = server_cover_upgrade(Box::new(tcp), &p, &rc, None).await;
                assert!(matches!(r, Err(TransportError::DecoyHandled)));
            });
        }
    });

    // Direct decoy baseline responses.
    let direct_root = raw_request(
        decoy_addr,
        b"GET / HTTP/1.1\r\nHost: cdn.example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let direct_api = raw_request(
        decoy_addr,
        b"GET /v2/telemetry HTTP/1.1\r\nHost: cdn.example.test\r\nConnection: close\r\n\r\n",
    )
    .await;

    // 1) Wrong path on covert port -> exact root or path-specific decoy response.
    let r_wrong_path = raw_request(
        srv_addr,
        b"GET / HTTP/1.1\r\nHost: cdn.example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        r_wrong_path, direct_root,
        "wrong path must match decoy response"
    );

    // 2) Correct path WITHOUT ticket -> exact decoy response for that path.
    let r_no_ticket = raw_request(
        srv_addr,
        b"GET /v2/telemetry HTTP/1.1\r\nHost: cdn.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await;
    assert_eq!(
        r_no_ticket, direct_api,
        "missing ticket must return decoy, not 404"
    );

    // 3) Correct path with garbage ticket -> exact decoy response.
    let r_bad_ticket = raw_request(
        srv_addr,
        b"GET /v2/telemetry HTTP/1.1\r\nHost: cdn.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: session=garbage\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await;
    assert_eq!(r_bad_ticket, direct_api);

    // 4) Wrong Host header -> decoy response.
    let id = IdentityKeyPair::generate().unwrap();
    let tok = mint_ticket_v3(&id, &profile.path).unwrap();
    let wrong_host_req = format!(
        "GET /v2/telemetry HTTP/1.1\r\nHost: evil.attacker.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: session={tok}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let r_wrong_host = raw_request(srv_addr, wrong_host_req.as_bytes()).await;
    // Decoy upstream returns for Host evil.attacker.example? Our mock ignores Host so matches direct_api.
    assert_eq!(r_wrong_host, direct_api);

    // 5) Valid ticket + WS upgrade succeeds (101) — then replaying the exact same ticket gets decoy!
    let good_tok = mint_ticket_v3(&id, &profile.path).unwrap();
    let good_req = format!(
        "GET /v2/telemetry HTTP/1.1\r\nHost: cdn.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: session={good_tok}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    // Use raw TCP read of first chunk so server_cover_upgrade returns 101 and holds WS open.
    let mut c = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
    c.write_all(good_req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = timeout(Duration::from_secs(3), c.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let resp_head = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(
        resp_head.starts_with("HTTP/1.1 101"),
        "expected 101, got {resp_head}"
    );
    drop(c); // close tunnel connection

    // Replay identical request bytes -> nonce already recorded -> decoy!
    let r_replay = raw_request(srv_addr, good_req.as_bytes()).await;
    assert_eq!(
        r_replay, direct_api,
        "replayed valid ticket must be diverted to decoy"
    );
}

#[tokio::test]
async fn static_decoy_serves_index_and_identical_404() {
    let dir = std::env::temp_dir().join(format!("ut3-static-decoy-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(dir.join("index.html"), b"<h1>Corp Portal</h1>").unwrap();

    let mut profile = test_profile(ProfileAuthKind::Bearer);
    profile.decoy.kind = DecoyKind::Static;
    profile.decoy.root = Some(dir.clone());
    profile.validate().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let prof_c = profile.clone();
    tokio::spawn(async move {
        loop {
            if let Ok((tcp, _)) = listener.accept().await {
                let p = prof_c.clone();
                tokio::spawn(async move {
                    let _ = server_cover_upgrade(Box::new(tcp), &p, &NonceReplayCache::new(), None)
                        .await;
                });
            }
        }
    });

    let idx = raw_request(
        srv_addr,
        b"GET / HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n",
    )
    .await;
    assert!(String::from_utf8_lossy(&idx).contains("<h1>Corp Portal</h1>"));

    let nf1 = raw_request(
        srv_addr,
        b"GET /api/v2/events HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n",
    )
    .await;
    let nf2 = raw_request(
        srv_addr,
        b"GET /wrong HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n",
    )
    .await;
    assert_eq!(nf1, nf2);
    assert!(String::from_utf8_lossy(&nf1).starts_with("HTTP/1.1 404 Not Found\r\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn padding_bucket_sizes_and_ticket_types_exist() {
    let _ = TicketV3Payload {
        signer_pub: [1u8; 32],
        ts_secs: 0,
        nonce: [0u8; 16],
    };
    let _ = PaddingConfig::default();
    let mut b = [0u8; 16];
    let _ = fill_random(&mut b);
}
