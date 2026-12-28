mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::operators::{OperatorRegistry, OperatorRole};
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::endpoint::WireMode;
use undertow_transport::{hmac_sha256, IdentityKeyPair};

#[derive(Debug, Clone)]
struct CapturedReq {
    path: String,
    headers: String,
    body: String,
}

async fn spawn_mock_webhook_receiver() -> (SocketAddr, Arc<Mutex<Vec<CapturedReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let cap = cap_clone.clone();
            tokio::spawn(async move {
                let mut raw_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_buf.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head_str = String::from_utf8_lossy(&raw_buf[..pos]);
                            let cl = head_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            expected_total = Some(pos + 4 + cl);
                        }
                    }
                    if let Some(tot) = expected_total {
                        if raw_buf.len() >= tot {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&raw_buf).to_string();
                if let Some((head, body)) = raw.split_once("\r\n\r\n") {
                    let first = head.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                    cap.lock().unwrap().push(CapturedReq {
                        path,
                        headers: head.to_string(),
                        body: body.to_string(),
                    });
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (addr, captured)
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        addr.port()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        req.push_str("\r\n");
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let txt = String::from_utf8_lossy(&raw).to_string();
    let (head, resp_body) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, head.to_string(), resp_body.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_observability_prometheus_series_ssrf_and_webhooks_e2e() {
    let dir = TestDir::new("p2_obs");
    let id_path = dir.path.join("server.id");
    let _ = IdentityKeyPair::load_or_generate_file(&id_path).unwrap();

    let admin_tok = "adm_p2_obs_token_aaaaaaaaaaaaaaaaaaaaaaaa";
    let viewer_tok = "view_p2_obs_token_bbbbbbbbbbbbbbbbbbbbbbb";
    let ops = OperatorRegistry::from_entries(&[
        ("admin1".into(), OperatorRole::Admin, admin_tok.into()),
        ("viewer1".into(), OperatorRole::Viewer, viewer_tok.into()),
    ])
    .unwrap();

    // 1. Default production SSRF mode (`allow_private_webhooks_for_test = false`) blocks loopback/IMDS/HTTP.
    {
        let mut cfg_strict = ControllerConfig::new(ControllerMode::Standby, "sec-strict");
        cfg_strict.identity_file = Some(dir.path.join("strict.id"));
        let ctrl_strict = Controller::start(cfg_strict).await.unwrap();
        let web_strict = spawn_web_console_v4(
            ctrl_strict.clone(),
            WebConsoleOptions {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                mode: WebConsoleMode::Manage,
                operators: Some(ops.clone()),
                ..WebConsoleOptions::monitor(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    None,
                )
            },
        )
        .await
        .unwrap();
        for bad_url in [
            "http://127.0.0.1:8080/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[64:ff9b::169.254.169.254]/hook",
            "https://[2002:7f00:1::1]/hook",
            "https://[2001:0::1]/hook",
            "https://localhost/hook",
            "https://localhost./hook",
            "https://example.com/a你好世界你好",
        ] {
            let payload = serde_json::json!({
                "name": "bad",
                "channel": "generic",
                "url": bad_url,
            })
            .to_string();
            let (code, _, body) = http_req(
                web_strict.local_addr,
                "POST",
                "/api/v1/webhooks",
                Some(admin_tok),
                Some(&payload),
            )
            .await;
            assert_eq!(
                code, 400,
                "SSRF URL {bad_url} must be rejected, got {code}: {body}"
            );
        }
        ctrl_strict.shutdown();
    }

    // 2. Full live observability + multi-channel webhook test with mock receiver.
    let (mock_addr, captured) = spawn_mock_webhook_receiver().await;
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "sec-obs",
    );
    cfg.identity_file = Some(id_path);
    cfg.allow_private_webhooks_for_test = true;
    let ctrl = Controller::start(cfg).await.unwrap();
    let listen_addr = ctrl.local_addr().unwrap();

    let ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: listen_addr.to_string(),
            reconnect_secs: 0,
        },
        make_endpoint(WireMode::Raw, false, "sec-obs"),
        make_endpoint(WireMode::Raw, false, "sec-obs"),
    );
    let node_runner = spawn_node(ncfg).await.unwrap();
    let _ = wait_assigned_uuid(&node_runner).await;
    ctrl.wait_for_topology(Duration::from_secs(5), |t| t.iter_nodes().count() == 1)
        .await
        .unwrap();
    ctrl.sample_telemetry_now();

    let web = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode: WebConsoleMode::Manage,
            operators: Some(ops),
            ..WebConsoleOptions::monitor(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
        },
    )
    .await
    .unwrap();

    // Unauthenticated /metrics rejected (401)
    let (c_unauth, _, _) = http_req(web.local_addr, "GET", "/metrics", None, None).await;
    assert_eq!(c_unauth, 401);

    // Authenticated /metrics returns valid Prometheus exposition format
    let (c_m, h_m, b_m) = http_req(web.local_addr, "GET", "/metrics", Some(viewer_tok), None).await;
    assert_eq!(c_m, 200);
    assert!(h_m
        .to_ascii_lowercase()
        .contains("text/plain; version=0.0.4"));
    assert!(b_m.contains("undertow_up 1"));
    assert!(b_m.contains("undertow_nodes_online 1"));
    assert!(b_m.contains("undertow_node_rtt_ms_bucket{le=\"50\"}"));
    assert!(b_m.contains("undertow_traffic_bytes_total{direction=\"tx\",kind=\"socks\"}"));
    assert!(b_m.contains("undertow_security_events_total{action=\"node_online\"}"));
    assert!(b_m.contains("undertow_ha_sync_revision 0"));

    // Telemetry series endpoint
    let (c_s, _, b_s) = http_req(
        web.local_addr,
        "GET",
        "/api/v1/telemetry/series",
        Some(viewer_tok),
        None,
    )
    .await;
    assert_eq!(c_s, 200);
    let series: serde_json::Value = serde_json::from_str(&b_s).unwrap();
    assert_eq!(series["interval_secs"], 5);
    assert!(!series["points"].as_array().unwrap().is_empty());
    assert_eq!(series["summary"]["nodes_online"], 1);

    // Viewer cannot create webhooks (403)
    let generic_payload = serde_json::json!({
        "name": "ops-generic",
        "channel": "generic",
        "url": format!("http://{mock_addr}/generic?token=TOPSECRET"),
        "secret": "wh-hmac-secret",
        "events": ["node_offline", "security_alert"],
        "cooldown_secs": 30,
    })
    .to_string();
    let (c_v, _, _) = http_req(
        web.local_addr,
        "POST",
        "/api/v1/webhooks",
        Some(viewer_tok),
        Some(&generic_payload),
    )
    .await;
    assert_eq!(c_v, 403);

    // Admin creates Generic, Feishu, DingTalk, Telegram, Slack webhooks
    let (c_g, _, b_g) = http_req(
        web.local_addr,
        "POST",
        "/api/v1/webhooks",
        Some(admin_tok),
        Some(&generic_payload),
    )
    .await;
    assert_eq!(c_g, 201, "create generic failed: {b_g}");
    let wh_g: serde_json::Value = serde_json::from_str(&b_g).unwrap();
    assert!(
        !b_g.contains("TOPSECRET"),
        "webhook query token must be redacted!"
    );
    assert!(
        !b_g.contains("wh-hmac-secret"),
        "webhook signing secret must never be returned!"
    );
    assert_eq!(wh_g["has_secret"], true);
    let wh_g_id = wh_g["id"].as_str().unwrap().to_string();

    // Viewer GET /api/v1/webhooks gets summary_only with empty items
    let (c_vg, _, b_vg) = http_req(
        web.local_addr,
        "GET",
        "/api/v1/webhooks",
        Some(viewer_tok),
        None,
    )
    .await;
    assert_eq!(c_vg, 200);
    let vg_json: serde_json::Value = serde_json::from_str(&b_vg).unwrap();
    assert_eq!(vg_json["scope"], "summary_only");
    assert_eq!(vg_json["items"].as_array().unwrap().len(), 0);

    // Test-fire generic webhook and verify HMAC-SHA256 signature header
    let (c_t, _, b_t) = http_req(
        web.local_addr,
        "POST",
        &format!("/api/v1/webhooks/{wh_g_id}/test"),
        Some(admin_tok),
        None,
    )
    .await;
    assert_eq!(c_t, 200, "test-fire failed: {b_t}");
    let res_t: serde_json::Value = serde_json::from_str(&b_t).unwrap();
    assert_eq!(res_t["ok"], true);
    assert_eq!(res_t["status_code"], 200);
    {
        let reqs = captured.lock().unwrap();
        let last = reqs.last().expect("generic request captured");
        let expected_sig = format!(
            "x-undertow-signature-256: sha256={}",
            hex::encode(hmac_sha256(b"wh-hmac-secret", last.body.as_bytes()))
        );
        assert!(
            last.headers.to_ascii_lowercase().contains(&expected_sig),
            "HMAC signature mismatch; headers={}",
            last.headers
        );
    }

    // Create & test-fire Feishu, DingTalk, Telegram, Slack channels
    for (ch, url, chat_id, expect_key) in [
        (
            "feishu",
            format!("http://{mock_addr}/feishu"),
            "",
            "\"msg_type\":\"text\"",
        ),
        (
            "dingtalk",
            format!("http://{mock_addr}/dingtalk?access_token=dt"),
            "",
            "\"msgtype\":\"text\"",
        ),
        (
            "telegram",
            format!("http://{mock_addr}/BOT123:ABC/sendMessage"),
            "-100999",
            "\"chat_id\":\"-100999\"",
        ),
        (
            "slack",
            format!("http://{mock_addr}/slackToken123"),
            "",
            "\"text\":",
        ),
    ] {
        let p = serde_json::json!({
            "name": format!("ch-{ch}"),
            "channel": ch,
            "url": url,
            "secret": if ch == "feishu" || ch == "dingtalk" { "signsec" } else { "" },
            "chat_id": chat_id,
            "events": ["node_offline"],
        })
        .to_string();
        let (cc, _, bc) = http_req(
            web.local_addr,
            "POST",
            "/api/v1/webhooks",
            Some(admin_tok),
            Some(&p),
        )
        .await;
        assert_eq!(cc, 201, "create {ch} failed: {bc}");
        if ch == "telegram" {
            assert!(
                !bc.contains("123:ABC"),
                "telegram bot token must be redacted!"
            );
        }
        if ch == "slack" {
            assert!(
                !bc.contains("slackToken123"),
                "single-segment webhook path secret must be redacted!"
            );
        }
        let wid = serde_json::from_str::<serde_json::Value>(&bc).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (ct, _, bt) = http_req(
            web.local_addr,
            "POST",
            &format!("/api/v1/webhooks/{wid}/test"),
            Some(admin_tok),
            None,
        )
        .await;
        assert_eq!(ct, 200, "test {ch} failed: {bt}");
        let reqs = captured.lock().unwrap();
        let last = reqs.last().unwrap();
        assert!(
            last.body.contains(expect_key),
            "{ch} body missing {expect_key}: {}",
            last.body
        );
        if ch == "dingtalk" {
            assert!(
                last.path.contains("&sign="),
                "dingtalk missing sign query: {}",
                last.path
            );
        }
        if ch == "feishu" {
            assert!(
                last.body.contains("\"sign\""),
                "feishu missing sign field: {}",
                last.body
            );
        }
    }

    // Trigger real NodeOffline event by shutting down node -> verify async webhook fires!
    let before_count = captured.lock().unwrap().len();
    node_runner.shutdown();
    let mut fired = false;
    for _ in 0..30 {
        if captured.lock().unwrap().len() > before_count {
            fired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        fired,
        "NodeOffline audit event did not dispatch subscribed webhooks!"
    );

    // Check Prometheus webhook_deliveries_total incremented
    let (_, _, b_m2) = http_req(web.local_addr, "GET", "/metrics", Some(admin_tok), None).await;
    assert!(
        !b_m2.contains("undertow_webhook_deliveries_total{status=\"success\"} 0\n"),
        "expected non-zero webhook success counter in:\n{b_m2}"
    );

    ctrl.shutdown();
}
