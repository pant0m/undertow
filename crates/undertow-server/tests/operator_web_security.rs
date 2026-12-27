mod common;

use std::path::Path;
use std::time::Duration;

use common::{ensure_server_bin_built, TestDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_server::control::{ControlEndpointConfig, ControlServer, ControlServerOptions};
use undertow_server::operators::{OperatorRegistry, OperatorRole};
use undertow_server::repl::ReplSession;
use undertow_server::web_console::{spawn_web_console, WebConsoleConfig};
use undertow_server::{Controller, ControllerConfig, ControllerMode};

fn write_0600(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn assert_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600, "expected 0600 on {}", path.display());
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

async fn start_test_controller(dir: &TestDir, audit: bool) -> Controller {
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "test-fleet-secret",
    );
    cfg.identity_file = Some(dir.join("root.id"));
    cfg.revocation_file = Some(dir.join("revocations.json"));
    if audit {
        cfg.audit_log = Some(dir.join("audit.jsonl"));
    }
    Controller::start(cfg).await.unwrap()
}

#[tokio::test]
async fn rbac_matrix_login_flow_and_audit_actor_no_secret_leak() {
    let dir = TestDir::new("rbac-matrix");
    let ctrl = start_test_controller(&dir, true).await;

    let reg = OperatorRegistry::from_entries(&[
        (
            "viewer1".into(),
            OperatorRole::Viewer,
            "tok-viewer-123456".into(),
        ),
        (
            "op1".into(),
            OperatorRole::Operator,
            "tok-operator-123456".into(),
        ),
        (
            "admin1".into(),
            OperatorRole::Admin,
            "tok-admin-123456".into(),
        ),
    ])
    .unwrap();

    let mut s = ReplSession::new(ctrl.clone());
    s.set_attached_mode(true);
    s.set_operator_registry(Some(reg.clone()));
    s.set_require_operator_login(true);

    // Unauthenticated attached session can only help/exit.
    assert!(!s.execute("detail").await.ok);
    assert!(s.execute("help").await.ok);

    // Bad login rejected.
    assert!(!s.execute("login token=bad-guess").await.ok);
    assert!(!s.execute("detail").await.ok);

    // Viewer login -> read-only ok, write/admin denied.
    assert!(s.execute("login token=tok-viewer-123456").await.ok);
    assert_eq!(s.operator_identity().unwrap().name, "viewer1");
    assert!(s.execute("detail").await.ok);
    assert!(s.execute("topo").await.ok);
    assert!(s.execute("identity").await.ok);
    let deny_revoke = s.execute("revoke abcdef0123").await;
    assert!(!deny_revoke.ok);
    assert!(deny_revoke.lines.join("\n").contains("Permission denied"));
    let deny_socks = s.execute("socks 127.0.0.1:0").await;
    assert!(deny_socks.lines.join("\n").contains("Permission denied"));

    // Operator login -> tunnels allowed by role, admin commands denied.
    assert!(s.execute("login token=tok-operator-123456").await.ok);
    let socks_attempt = s.execute("socks 127.0.0.1:0").await;
    assert!(
        !socks_attempt.lines.join("\n").contains("Permission denied"),
        "operator role must pass RBAC on socks command: {:?}",
        socks_attempt.lines
    );
    assert!(s
        .execute("revoke abcdef0123")
        .await
        .lines
        .join("\n")
        .contains("Permission denied"));
    assert!(s
        .execute("rotate-identity a b")
        .await
        .lines
        .join("\n")
        .contains("Permission denied"));

    // Admin login -> all roles pass RBAC.
    assert!(s.execute("login token=tok-admin-123456").await.ok);
    assert!(s.execute("fleet-roots").await.ok);
    assert!(!s
        .execute("revoke abcdef0123")
        .await
        .lines
        .join("\n")
        .contains("Permission denied"));

    // Flush audit sink writes (AuditSink writes synchronously with Mutex on each event).
    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(
        audit_raw.contains("operator_command"),
        "audit must record operator_command"
    );
    assert!(
        audit_raw.contains("\"actor_id\":\"viewer1\""),
        "audit must attribute actor viewer1"
    );
    assert!(
        audit_raw.contains("policy_denied"),
        "RBAC denials must be audited"
    );
    for tok in [
        "tok-viewer-123456",
        "tok-operator-123456",
        "tok-admin-123456",
        "bad-guess",
    ] {
        assert!(
            !audit_raw.contains(tok),
            "audit log must NEVER contain plaintext operator tokens"
        );
    }

    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn binary_attach_tcp_operator_login_and_end_to_end_enforcement() {
    let server_bin = ensure_server_bin_built();
    let dir = TestDir::new("attach-rbac-bin");
    let ctrl = start_test_controller(&dir, false).await;

    let ops_file = dir.join("operators.toml");
    write_0600(
        &ops_file,
        &format!(
            "version = 1\n\n[[operators]]\nname = \"v1\"\nrole = \"viewer\"\ntoken_sha256 = \"{}\"\n\n[[operators]]\nname = \"a1\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n",
            OperatorRegistry::hash_token("viewer-secret-tok"),
            OperatorRegistry::hash_token("admin-secret-tok")
        ),
    );
    assert_0600(&ops_file);

    let csrv = ControlServer::start_with_options(
        ctrl.clone(),
        ControlEndpointConfig {
            unix_socket: Some(dir.join("ctl.sock")),
            tcp_addr: Some("127.0.0.1:0".into()),
            secret: String::new(),
            admin_token: Some("outer-transport-psk".into()),
        },
        ControlServerOptions {
            operators: Some(OperatorRegistry::from_file(&ops_file).unwrap()),
        },
    )
    .await
    .unwrap();
    let tcp_addr = csrv.tcp_local_addr().unwrap();

    let viewer_tok_file = dir.join("viewer.token");
    write_0600(&viewer_tok_file, "viewer-secret-tok\n");
    let admin_tok_file = dir.join("admin.token");
    write_0600(&admin_tok_file, "admin-secret-tok\n");

    // Without operator login on TCP: `detail` is refused.
    let out_no_login = tokio::process::Command::new(&server_bin)
        .args(["attach", "--control-addr"])
        .arg(tcp_addr.to_string())
        .args([
            "--admin-token",
            "outer-transport-psk",
            "--json",
            "-e",
            "detail",
        ])
        .output()
        .await
        .unwrap();
    let no_login_text = format!(
        "{}{}",
        String::from_utf8_lossy(&out_no_login.stdout),
        String::from_utf8_lossy(&out_no_login.stderr)
    );
    assert!(
        !out_no_login.status.success() || no_login_text.contains("login"),
        "TCP attach without operator login should be denied: {no_login_text}"
    );

    // With viewer token: detail allowed, revoke denied.
    let out_viewer = tokio::process::Command::new(&server_bin)
        .args(["attach", "--control-addr"])
        .arg(tcp_addr.to_string())
        .args([
            "--admin-token",
            "outer-transport-psk",
            "--operator-token-file",
        ])
        .arg(&viewer_tok_file)
        .args(["-e", "detail", "-e", "revoke abcdef0123"])
        .output()
        .await
        .unwrap();
    let viewer_text = String::from_utf8_lossy(&out_viewer.stdout);
    assert!(
        viewer_text.contains("viewer1") || viewer_text.contains("v1"),
        "attach stdout should confirm authenticated operator: {viewer_text}"
    );
    assert!(viewer_text.contains("Permission denied"));

    // With admin token: revoke passes RBAC (not permission denied).
    let out_admin = tokio::process::Command::new(&server_bin)
        .args(["attach", "--control-addr"])
        .arg(tcp_addr.to_string())
        .args([
            "--admin-token",
            "outer-transport-psk",
            "--operator-token-file",
        ])
        .arg(&admin_tok_file)
        .args(["-e", "revoke abcdef0123"])
        .output()
        .await
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&out_admin.stdout).contains("Permission denied"),
        "admin should not be RBAC-blocked: {}",
        String::from_utf8_lossy(&out_admin.stdout)
    );

    csrv.shutdown().await;
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

async fn raw_http(port: u16, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req).await.unwrap();
    s.flush().await.unwrap();
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn web_console_csrf_dns_rebinding_readonly_and_security_headers() {
    // Non-loopback bind rejected without explicit override.
    let ctrl_tmp = TestDir::new("web-bind-reject");
    let ctrl_tmp_c = start_test_controller(&ctrl_tmp, false).await;
    let non_loop = spawn_web_console(
        ctrl_tmp_c.clone(),
        WebConsoleConfig {
            bind: "0.0.0.0:0".parse().unwrap(),
            token_file: None,
            allow_non_loopback: false,
        },
    )
    .await;
    assert!(
        non_loop.is_err(),
        "non-loopback web bind must be refused by default"
    );
    drop(non_loop);
    ctrl_tmp_c.shutdown();

    let dir = TestDir::new("web-sec");
    let ctrl = start_test_controller(&dir, false).await;
    let token_file = dir.join("web.token");
    let handle = spawn_web_console(
        ctrl.clone(),
        WebConsoleConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            token_file: Some(token_file.clone()),
            allow_non_loopback: false,
        },
    )
    .await
    .unwrap();
    assert_0600(&token_file);
    let token = std::fs::read_to_string(&token_file)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(token, handle.session_token);
    let port = handle.local_addr.port();

    // 1) Unauthenticated / -> redirect to /login + security headers.
    let root_resp = raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    )
    .await;
    let root_txt = String::from_utf8_lossy(&root_resp);
    assert!(root_txt.starts_with("HTTP/1.1 303"), "{root_txt}");
    assert!(
        root_txt.contains("Content-Security-Policy: default-src 'none'"),
        "strict CSP present"
    );
    assert!(root_txt.contains("X-Content-Type-Options: nosniff"));
    assert!(root_txt.contains("X-Frame-Options: DENY"));
    assert!(
        !root_txt.contains(&token),
        "token never embedded in HTML responses"
    );

    // 2) Unauthenticated API -> 401.
    let unauth_api = raw_http(
        port,
        format!("GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(String::from_utf8_lossy(&unauth_api).starts_with("HTTP/1.1 401"));

    // 3) DNS rebinding Host header -> 403 even with valid bearer token.
    let rebinding = raw_http(
        port,
        format!(
            "GET /api/nodes HTTP/1.1\r\nHost: evil.attacker.example\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(String::from_utf8_lossy(&rebinding).starts_with("HTTP/1.1 403"));

    // Wrong port in Host also rejected.
    let wrong_port_host = raw_http(
        port,
        format!("GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\n\r\n", port + 1).as_bytes(),
    )
    .await;
    assert!(String::from_utf8_lossy(&wrong_port_host).starts_with("HTTP/1.1 403"));

    // 4) Login with cross-site Origin or Sec-Fetch-Site -> 403 CSRF.
    let bad_origin = raw_http(
        port,
        format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\ntoken={token}",
            token.len() + 6
        )
        .as_bytes(),
    )
    .await;
    assert!(String::from_utf8_lossy(&bad_origin).starts_with("HTTP/1.1 403"));

    // 5) Valid login sets HttpOnly SameSite=Strict cookie.
    let good_login = raw_http(
        port,
        format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\ntoken={token}",
            token.len() + 6
        )
        .as_bytes(),
    )
    .await;
    let login_txt = String::from_utf8_lossy(&good_login);
    assert!(login_txt.starts_with("HTTP/1.1 303"), "{login_txt}");
    assert!(login_txt.contains("Set-Cookie: ut_session="));
    assert!(login_txt.contains("HttpOnly; SameSite=Strict"));

    // 6) Valid bearer API calls succeed.
    let api_nodes = raw_http(
        port,
        format!("GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n").as_bytes(),
    )
    .await;
    let nodes_txt = String::from_utf8_lossy(&api_nodes);
    assert!(nodes_txt.starts_with("HTTP/1.1 200"), "{nodes_txt}");
    assert!(nodes_txt.contains("\"nodes\""));

    // 7) Cross-site fetch header blocked even with valid cookie (defense-in-depth).
    let xs_cookie = raw_http(
        port,
        format!(
            "GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: ut_session={token}\r\nSec-Fetch-Site: cross-site\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(String::from_utf8_lossy(&xs_cookie).starts_with("HTTP/1.1 401"));

    // 8) Read-only guarantee: all mutating methods / non-login POSTs return 405 even with valid auth.
    for (method, path) in [
        ("POST", "/api/nodes"),
        ("PUT", "/api/nodes"),
        ("DELETE", "/api/tunnels"),
        ("PATCH", "/api/status"),
        ("POST", "/api/revoke"),
        ("GET", "/api/unknown"),
    ] {
        let r = raw_http(
            port,
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let txt = String::from_utf8_lossy(&r);
        if method == "GET" {
            assert!(txt.starts_with("HTTP/1.1 404"), "{method} {path}: {txt}");
        } else {
            assert!(txt.starts_with("HTTP/1.1 405"), "{method} {path}: {txt}");
        }
    }

    drop(handle);
    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn operator_token_cli_outputs_only_hash_not_secret() {
    let bin = ensure_server_bin_built();
    let dir = TestDir::new("optok-cli");
    let out_file = dir.join("carol.token");
    let out = tokio::process::Command::new(&bin)
        .args([
            "operator-token",
            "--name",
            "carol",
            "--role",
            "viewer",
            "--out",
        ])
        .arg(&out_file)
        .output()
        .await
        .unwrap();
    assert!(out.status.success());
    assert_0600(&out_file);
    let token = std::fs::read_to_string(&out_file)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(token.len(), 64);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&OperatorRegistry::hash_token(&token)));
    assert!(
        !stdout.contains(&token),
        "stdout must never print raw token"
    );
}

#[tokio::test]
async fn restore_grant_cli_writes_verifiable_signed_grants() {
    let bin = ensure_server_bin_built();
    let dir = TestDir::new("grant-cli");
    let root_id = dir.join("root.id");
    let out_file = dir.join("grants.list");
    let out = tokio::process::Command::new(&bin)
        .args(["restore-grant", "--id-file"])
        .arg(&root_id)
        .args([
            "--uuid",
            "abcdef0123",
            "--listen",
            "127.0.0.1:19555",
            "--out",
        ])
        .arg(&out_file)
        .args(["--ttl-secs", "120"])
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "restore-grant failed: {:?}", out);
    assert_0600(&out_file);

    let loaded = undertow_protocol::fleet::ListenerRestoreGrantV1::load_lines(&out_file).unwrap();
    assert_eq!(loaded.len(), 1);
    let root = undertow_transport::IdentityKeyPair::load_or_generate_file(&root_id).unwrap();
    assert!(loaded[0].verify(
        "abcdef0123",
        "127.0.0.1:19555",
        &[root.public_key_bytes()],
        undertow_protocol::fleet::now_unix_secs()
    ));
    assert!(!loaded[0].verify(
        "abcdef0123",
        "127.0.0.1:19555",
        &[root.public_key_bytes()],
        undertow_protocol::fleet::now_unix_secs() + 200
    ));

    // Second grant for a different listen port merges without dropping first.
    let out2 = tokio::process::Command::new(&bin)
        .args(["restore-grant", "--id-file"])
        .arg(&root_id)
        .args([
            "--uuid",
            "abcdef0123",
            "--listen",
            "127.0.0.1:19556",
            "--out",
        ])
        .arg(&out_file)
        .output()
        .await
        .unwrap();
    assert!(out2.status.success());
    let loaded2 = undertow_protocol::fleet::ListenerRestoreGrantV1::load_lines(&out_file).unwrap();
    assert_eq!(loaded2.len(), 2);
}
