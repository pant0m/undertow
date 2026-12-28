mod common;

use std::process::Stdio;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;
use undertow_server::config_file::load_server_config_file;

async fn http_req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .expect("connect web console");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    s.flush().await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let txt = String::from_utf8_lossy(&raw).into_owned();
    let (h, b) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let st = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (st, b.to_string())
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_init_and_zero_arg_default_autoload_work_end_to_end() {
    let srv_bin = ensure_server_bin_built();
    let dir = TestDir::new("srv_init_auto");
    let data_port = free_port();
    let web_port = free_port();

    // 1. Refuse non-loopback web-bind without HTTPS / public-origin at init time (Locked A2).
    let bad = Command::new(&srv_bin)
        .current_dir(&dir.path)
        .args(["init", "--web-bind", "0.0.0.0:7070"])
        .output()
        .await
        .unwrap();
    assert!(
        !bad.status.success(),
        "init must refuse plaintext non-loopback web_bind"
    );

    // 2. Run `undertow-server init` into default ./undertow-data directory.
    let init_out = Command::new(&srv_bin)
        .current_dir(&dir.path)
        .args([
            "init",
            "-l",
            &format!("127.0.0.1:{data_port}"),
            "--web-bind",
            &format!("127.0.0.1:{web_port}"),
            "--allowlist",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );

    let data_dir = dir.path.join("undertow-data");
    for f in [
        "server.id",
        "operators.toml",
        "admin.token",
        "admin_proxy.key",
        "server.toml",
    ] {
        let p = data_dir.join(f);
        assert!(p.is_file(), "expected generated file {}", p.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o600,
                "file {} must be 0600, got {:o}",
                p.display(),
                mode
            );
        }
    }

    // Re-running init without --force must fail cleanly without overwriting.
    let dup = Command::new(&srv_bin)
        .current_dir(&dir.path)
        .args(["init"])
        .output()
        .await
        .unwrap();
    assert!(
        !dup.status.success(),
        "second init without --force must fail"
    );

    // Re-running with --force preserves server.id pubkey while refreshing server.toml.
    let orig_id = std::fs::read(data_dir.join("server.id")).unwrap();
    let forced = Command::new(&srv_bin)
        .current_dir(&dir.path)
        .args([
            "init",
            "--force",
            "-l",
            &format!("127.0.0.1:{data_port}"),
            "--web-bind",
            &format!("127.0.0.1:{web_port}"),
            "--allowlist",
        ])
        .output()
        .await
        .unwrap();
    assert!(forced.status.success());
    assert_eq!(
        std::fs::read(data_dir.join("server.id")).unwrap(),
        orig_id,
        "server.id must be preserved on init --force"
    );

    // 3. Start `undertow-server` with ZERO CLI arguments — must auto-load ./undertow-data/server.toml!
    let xdg_dir = dir.path.join("run");
    std::fs::create_dir_all(&xdg_dir).unwrap();
    let mut proc = Command::new(&srv_bin)
        .current_dir(&dir.path)
        .env("XDG_RUNTIME_DIR", &xdg_dir)
        .env_remove("UNDERTOW_CONFIG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn zero-arg undertow-server");

    // Wait for both data-plane and web-console ports to open.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(format!("127.0.0.1:{web_port}"))
            .await
            .is_ok()
            && TcpStream::connect(format!("127.0.0.1:{data_port}"))
                .await
                .is_ok()
        {
            break;
        }
        if let Ok(Some(st)) = proc.try_wait() {
            panic!("zero-arg undertow-server exited early: {st}");
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for auto-loaded undertow-server"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify admin.token authenticates as named admin.
    let admin_tok = std::fs::read_to_string(data_dir.join("admin.token"))
        .unwrap()
        .trim()
        .to_string();
    let auth_hdr = format!("Bearer {admin_tok}");
    let (st, body) = http_req(
        web_port,
        "GET",
        "/api/v1/session",
        &[("Authorization", &auth_hdr)],
        &[],
    )
    .await;
    assert_eq!(st, 200, "admin session failed: {body}");
    assert!(body.contains("\"actor\":\"admin\""), "{body}");
    assert!(body.contains("\"role\":\"admin\""), "{body}");

    // Verify isolated admin_proxy.key knocks allowlist cleanly, while admin.token cannot knock!
    let proxy_key = std::fs::read_to_string(data_dir.join("admin_proxy.key"))
        .unwrap()
        .trim()
        .to_string();
    let knock_bad = http_req(
        web_port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &auth_hdr)],
        &[],
    )
    .await;
    assert_eq!(
        knock_bad.0, 401,
        "login token must NOT knock proxy allowlist: {}",
        knock_bad.1
    );

    let key_hdr = format!("Bearer {proxy_key}");
    let knock_ok = http_req(
        web_port,
        "POST",
        "/api/v1/allowlist/knock",
        &[("Authorization", &key_hdr)],
        &[],
    )
    .await;
    assert_eq!(
        knock_ok.0, 200,
        "isolated proxy API key must knock cleanly: {}",
        knock_ok.1
    );

    let _ = proc.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_init_protocol_variants_and_public_origin_generate_valid_toml() {
    let srv_bin = ensure_server_bin_built();
    let dir = TestDir::new("srv_init_protos");

    for (proto, expect_tls) in [("raw", false), ("ws", false), ("wss", true), ("quic", true)] {
        let sub = dir.path.join(proto);
        let out = Command::new(&srv_bin)
            .args([
                "init",
                "--dir",
                sub.to_str().unwrap(),
                "--down",
                proto,
                "--web-bind",
                "0.0.0.0:7070",
                "--web-public-origin",
                "https://panel.example.com",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "init --down {proto} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let fc = load_server_config_file(&sub.join("server.toml")).unwrap();
        let net = fc.network.as_ref().unwrap();
        assert_eq!(net.down.as_deref(), Some(proto));
        assert_eq!(net.tls_enable, Some(expect_tls));
        let ctl = fc.control.as_ref().unwrap();
        assert_eq!(ctl.web_trusted_proxy, Some(true));
        assert_eq!(
            ctl.web_public_origin.as_deref(),
            Some("https://panel.example.com")
        );
        // Relative paths inside server.toml must resolve to sub/<file>.
        assert_eq!(
            fc.security.as_ref().unwrap().identity_file.as_deref(),
            Some(sub.join("server.id").as_path())
        );
    }
}
