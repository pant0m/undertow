mod common;

use std::time::Duration;

use common::*;
use tokio::time::{sleep, timeout};
use undertow_server::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use undertow_server::control::protocol::{read_server_frame, write_client_frame, ClientFrame};
use undertow_server::control::{ControlEndpointConfig, ControlServer};
use undertow_server::repl::ReplSession;
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::active_preauth;
use undertow_transport::endpoint::WireMode;

#[test]
fn audit_log_is_valid_json_lines_and_escapes_untrusted_control_chars() {
    let dir = TestDir::new("auditjson");
    let path = dir.join("audit.jsonl");
    let sink = AuditSink::open(&path).unwrap();

    for i in 0..10 {
        let ev = AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
            .with_subject(format!("node-{i}\n{{\"forged\":true}}\r\n"))
            .with_detail("attempted pass=hunter2SuperSecret\nnext-line admin_token=tokXYZ");
        sink.record(&ev).unwrap();
    }

    let raw = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(
        lines.len(),
        10,
        "embedded newlines must not split JSON records"
    );
    assert!(
        !raw.contains("hunter2SuperSecret"),
        "password leaked in audit"
    );
    assert!(!raw.contains("tokXYZ"), "token leaked in audit");
    assert!(raw.contains("pass=***"));
    for line in lines {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["action"], "policy_denied");
        assert_eq!(v["outcome"], "denied");
        assert!(v["timestamp_unix_ms"].as_u64().unwrap() > 0);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(unix)]
#[test]
fn audit_log_rejects_group_readable_files_and_symlinks() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new("auditperm");
    let p = dir.join("existing.jsonl");
    std::fs::write(&p, "{}\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(AuditSink::open(&p).is_err());

    let real = dir.join("real.jsonl");
    let s = AuditSink::open(&real).unwrap();
    drop(s);
    let link = dir.join("link.jsonl");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(AuditSink::open(&link).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_and_tcp_control_emit_redacted_end_to_end_audit_trail() {
    let dir = TestDir::new("audite2e");
    let audit_path = dir.join("server-audit.jsonl");
    let fleet_secret = "audit-e2e-fleet-secret-8811";
    let admin_token = "audit-e2e-admin-token-9900";

    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        fleet_secret,
    );
    cfg.audit_log = Some(audit_path.clone());
    cfg.identity_file = Some(dir.join("srv.identity"));
    cfg.revocation_file = Some(dir.join("rev.json"));
    let ctrl = Controller::start(cfg).await.unwrap();

    // Start TCP control endpoint with independent admin token.
    let srv = ControlServer::start(
        ctrl.clone(),
        ControlEndpointConfig {
            unix_socket: None,
            tcp_addr: Some("127.0.0.1:0".to_string()),
            secret: fleet_secret.to_string(),
            admin_token: Some(admin_token.to_string()),
        },
    )
    .await
    .unwrap();
    let ctrl_addr = srv.tcp_local_addr().unwrap();

    // 1. Failed TCP control auth -> control_access_rejected.
    let mut bad_tcp = tokio::net::TcpStream::connect(ctrl_addr).await.unwrap();
    assert!(active_preauth(&mut bad_tcp, "attacker-wrong-token")
        .await
        .is_err());
    drop(bad_tcp);

    // 2. Good TCP control auth -> control_access_accepted.
    let mut ok_tcp = tokio::net::TcpStream::connect(ctrl_addr).await.unwrap();
    let out = active_preauth(&mut ok_tcp, admin_token).await.unwrap();
    let mut enc =
        undertow_server::control::EncryptedControlStream::new(ok_tcp, out.sealer, out.opener);
    write_client_frame(&mut enc, &ClientFrame::Hello { color: false })
        .await
        .unwrap();
    let _welcome = timeout(Duration::from_secs(5), read_server_frame(&mut enc))
        .await
        .unwrap()
        .unwrap();
    drop(enc);

    // 3. Node online, socks tunnel opened, then node revoked -> tunnel/node audit events.
    let node = spawn_active_node(
        ctrl.local_addr().unwrap(),
        fleet_secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    let uuid = wait_assigned_uuid(&node).await;
    let mut repl = ReplSession::new(ctrl.clone());
    timeout(Duration::from_secs(10), async {
        loop {
            let r = repl.execute("detail").await;
            if r.lines.join("\n").contains(&uuid) {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();

    let socks_addr = ctrl
        .socks_start(&uuid, "127.0.0.1:0", "audituser", "auditSocksPass77")
        .await
        .unwrap();
    ctrl.socks_stop(&uuid).await.ok();

    let r = repl.execute(&format!("revoke {uuid}")).await;
    assert!(r.ok);
    sleep(Duration::from_millis(300)).await;

    node.shutdown();
    srv.shutdown().await;
    ctrl.shutdown();

    let content = std::fs::read_to_string(&audit_path).unwrap();
    for line in content.lines() {
        let _: serde_json::Value = serde_json::from_str(line).unwrap();
    }
    assert!(
        !content.contains(admin_token),
        "admin token leaked into audit log"
    );
    assert!(
        !content.contains(fleet_secret),
        "fleet secret leaked into audit log"
    );
    assert!(
        !content.contains("auditSocksPass77"),
        "socks password leaked into audit log"
    );

    for action in [
        "node_online",
        "tunnel_opened",
        "tunnel_closed",
        "node_revoked",
        "control_access_rejected",
        "control_access_accepted",
    ] {
        assert!(
            content.contains(&format!("\"action\":\"{action}\"")),
            "audit log missing action {action}; got:\n{content}"
        );
    }

    let _ = socks_addr;
}
