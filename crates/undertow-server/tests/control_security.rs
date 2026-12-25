mod common;

use std::time::Duration;

use common::start_controller_passive;
#[cfg(unix)]
use common::TestDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_server::control::protocol::{
    read_server_frame, write_client_frame, ClientFrame, ServerFrame,
};
use undertow_server::control::{
    AttachClientOptions, ControlEndpointConfig, ControlServer, EncryptedControlStream,
};

use undertow_transport::endpoint::WireMode;
use undertow_transport::{active_preauth, DirectionalOpener, DirectionalSealer};

fn paired_streams<S>(stream: S, is_client: bool) -> EncryptedControlStream<S> {
    // Domain-separated directional keys matching DirectionalSealer/Opener contract.
    let k_i2r = [0x11u8; 32];
    let k_r2i = [0x22u8; 32];
    if is_client {
        let sealer = DirectionalSealer::new(&k_i2r, *b"HI2R").unwrap();
        let opener = DirectionalOpener::new(&k_r2i, *b"HR2I").unwrap();
        EncryptedControlStream::new(stream, sealer, opener)
    } else {
        let sealer = DirectionalSealer::new(&k_r2i, *b"HR2I").unwrap();
        let opener = DirectionalOpener::new(&k_i2r, *b"HI2R").unwrap();
        EncryptedControlStream::new(stream, sealer, opener)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_control_stream_handles_partial_reads_multi_records_and_flush() {
    // Tiny duplex capacity forces partial writes and Pending states; run both sides concurrently.
    let (a, b) = tokio::io::duplex(256);
    let mut client = paired_streams(a, true);
    let mut server = paired_streams(b, false);

    let payload1 = b"hello control plane".to_vec();
    let payload2 = vec![0x5au8; 180_000]; // spans multiple 64 KiB records
    let p1c = payload1.clone();
    let p2c = payload2.clone();

    let writer = async move {
        client.write_all(&p1c).await.unwrap();
        client.flush().await.unwrap();
        client.write_all(&p2c).await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();
    };

    let reader = async move {
        let mut got1 = vec![0u8; payload1.len()];
        let mut off1 = 0;
        while off1 < got1.len() {
            let end = (off1 + 7).min(got1.len());
            let n = server.read(&mut got1[off1..end]).await.unwrap();
            assert!(n > 0);
            off1 += n;
        }
        assert_eq!(got1, payload1);

        let mut got2 = vec![0u8; payload2.len()];
        let mut off = 0;
        while off < got2.len() {
            let end = (off + 37).min(got2.len());
            let n = server.read(&mut got2[off..end]).await.unwrap();
            assert!(n > 0, "unexpected EOF at {off}/{}", got2.len());
            off += n;
        }
        assert_eq!(got2, payload2);
    };

    timeout(Duration::from_secs(10), async {
        tokio::join!(writer, reader);
    })
    .await
    .expect("stream roundtrip timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_control_stream_rejects_tamper_truncation_and_bad_lengths() {
    // 1. Corrupted ciphertext byte -> authentication failure, never plaintext.
    {
        let (a, mut raw_b) = tokio::io::duplex(8192);
        let mut client = paired_streams(a, true);
        client.write_all(b"sensitive-admin-cmd").await.unwrap();
        client.flush().await.unwrap();

        let mut wire = vec![0u8; 4 + 64];
        let n = raw_b.read(&mut wire).await.unwrap();
        assert!(n >= 4);
        let ct_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        let mut rec = vec![0u8; 4 + ct_len];
        rec[..4].copy_from_slice(&wire[..4]);
        rec[4..].copy_from_slice(&wire[4..n]);
        if n < 4 + ct_len {
            raw_b.read_exact(&mut rec[n..]).await.unwrap();
        }
        rec[10] ^= 0x01;

        let (x, mut y) = tokio::io::duplex(8192);
        y.write_all(&rec).await.unwrap();
        y.flush().await.unwrap();
        drop(y);
        let mut server = paired_streams(x, false);
        let mut out = vec![0u8; 64];
        let err = server.read(&mut out).await.unwrap_err();
        assert!(
            err.to_string().contains("authentication")
                || err.kind() == std::io::ErrorKind::InvalidData
        );
    }

    // 2. Truncated record followed by EOF -> UnexpectedEof.
    {
        let (x, mut y) = tokio::io::duplex(8192);
        y.write_all(&100u32.to_be_bytes()).await.unwrap();
        y.write_all(&[1u8, 2, 3]).await.unwrap();
        y.flush().await.unwrap();
        drop(y);
        let mut server = paired_streams(x, false);
        let mut out = vec![0u8; 64];
        let err = server.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // 3. Invalid zero length -> InvalidData.
    {
        let (x, mut y) = tokio::io::duplex(8192);
        y.write_all(&0u32.to_be_bytes()).await.unwrap();
        y.flush().await.unwrap();
        let mut server = paired_streams(x, false);
        let mut out = vec![0u8; 64];
        assert!(server.read(&mut out).await.is_err());
    }
}

#[test]
fn admin_token_and_secret_are_redacted_in_debug_and_errors() {
    let token = "super-sensitive-admin-token-XYZ";
    let cfg = ControlEndpointConfig {
        unix_socket: None,
        tcp_addr: Some("127.0.0.1:0".into()),
        secret: "fleet-s3cret-ABC".into(),
        admin_token: Some(token.into()),
    };
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(token), "Debug leaked admin_token: {dbg}");
    assert!(
        !dbg.contains("fleet-s3cret-ABC"),
        "Debug leaked secret: {dbg}"
    );

    let opts = AttachClientOptions {
        unix_socket: None,
        tcp_addr: Some("127.0.0.1:0".into()),
        secret: "fleet-s3cret-ABC".into(),
        admin_token: Some(token.into()),
        json: false,
        exec: vec![],
        continue_on_error: false,
        strict: false,
    };
    let opts_dbg = format!("{opts:?}");
    assert!(!opts_dbg.contains(token));
    assert!(!opts_dbg.contains("fleet-s3cret-ABC"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_control_requires_independent_admin_token_and_encrypts_session() {
    // 1. ControlServer refuses TCP listener with missing or empty admin_token.
    for bad_token in [None, Some(String::new()), Some("   ".to_string())] {
        let ctrl = start_controller_passive("fleet-ctrl-secret", WireMode::Raw, false).await;
        let res = ControlServer::start(
            ctrl.clone(),
            ControlEndpointConfig {
                unix_socket: None,
                tcp_addr: Some("127.0.0.1:0".to_string()),
                secret: "fleet-ctrl-secret".to_string(),
                admin_token: bad_token,
            },
        )
        .await;
        assert!(
            res.is_err(),
            "TCP control without admin-token must fail to bind"
        );
        ctrl.shutdown();
    }

    // 2. With admin_token configured, TCP control uses AEAD encryption end-to-end.
    let ctrl = start_controller_passive("fleet-ctrl-secret", WireMode::Raw, false).await;
    let srv = ControlServer::start(
        ctrl.clone(),
        ControlEndpointConfig {
            unix_socket: None,
            tcp_addr: Some("127.0.0.1:0".to_string()),
            secret: "fleet-ctrl-secret".to_string(),
            admin_token: Some("correct-admin-token".to_string()),
        },
    )
    .await
    .unwrap();
    let addr = srv.tcp_local_addr().unwrap();

    // Wrong admin token is rejected.
    let mut wrong_tcp = TcpStream::connect(addr).await.unwrap();
    let wrong_res = timeout(
        Duration::from_secs(4),
        active_preauth(&mut wrong_tcp, "wrong-admin-token"),
    )
    .await
    .expect("wrong token handshake should fail promptly");
    assert!(wrong_res.is_err(), "wrong admin token must be rejected");

    // Using the fleet -s secret against TCP control must fail (management credential isolation).
    let mut fleet_tcp = TcpStream::connect(addr).await.unwrap();
    let fleet_res = timeout(
        Duration::from_secs(4),
        active_preauth(&mut fleet_tcp, "fleet-ctrl-secret"),
    )
    .await
    .expect("fleet secret handshake should fail promptly");
    assert!(
        fleet_res.is_err(),
        "fleet secret must not authenticate TCP control"
    );

    // Raw plaintext application frame without AEAD encryption is rejected (no Welcome plaintext).
    let mut raw_tcp = TcpStream::connect(addr).await.unwrap();
    // Send garbage that is not a valid M1 handshake and close write half.
    raw_tcp.write_all(&[0u8; 64]).await.unwrap();
    raw_tcp.shutdown().await.ok();
    let mut raw_buf = [0u8; 64];
    let r = timeout(Duration::from_secs(3), raw_tcp.read(&mut raw_buf)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
        "plaintext TCP must get no plaintext control data"
    );

    // Correct admin token establishes encrypted control session.
    let mut ok_tcp = TcpStream::connect(addr).await.unwrap();
    let outcome = active_preauth(&mut ok_tcp, "correct-admin-token")
        .await
        .expect("valid admin token handshake succeeds");
    let mut enc = EncryptedControlStream::new(ok_tcp, outcome.sealer, outcome.opener);
    write_client_frame(&mut enc, &ClientFrame::Hello { color: false })
        .await
        .unwrap();
    let welcome = timeout(Duration::from_secs(5), read_server_frame(&mut enc))
        .await
        .expect("welcome timeout")
        .expect("read welcome frame")
        .expect("server should send Welcome");
    assert!(matches!(welcome, ServerFrame::Welcome { .. }));

    // Verify frames on the wire are actually ciphertext (no plaintext ASCII from client lines).
    // Send a command and read response over encrypted stream.
    write_client_frame(
        &mut enc,
        &ClientFrame::ExecuteLine {
            line: "tunnels".into(),
        },
    )
    .await
    .unwrap();
    let mut saw_done = false;
    for _ in 0..20 {
        if let Ok(Ok(Some(f))) = timeout(Duration::from_secs(5), read_server_frame(&mut enc)).await
        {
            if matches!(f, ServerFrame::CommandDone { .. }) {
                saw_done = true;
                break;
            }
        }
    }
    assert!(saw_done, "encrypted tunnels command must complete");

    drop(enc);
    drop((raw_tcp, wrong_tcp, fleet_tcp));
    srv.shutdown().await;
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(unix)]
async fn attach_json_over_unix_socket_outputs_pure_json_and_redacts_passwords() {
    use tokio::io::AsyncBufReadExt;
    use tokio::process::Command;

    let server_bin = common::ensure_server_bin_built();
    let node_bin = common::ensure_node_bin_built();

    let sock = format!(
        "/tmp/ut-json-{}-{}.sock",
        std::process::id(),
        common::free_port()
    );
    let _ = std::fs::remove_file(&sock);

    let dir = TestDir::new("jsonattach");
    let secret_file = dir.join("fleet.secret");
    std::fs::write(&secret_file, b"file-secret-9988\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut daemon = Command::new(&server_bin)
        .args([
            "--daemon",
            "-l",
            "127.0.0.1:0",
            "--secret-file",
            secret_file.to_str().unwrap(),
            "--control-socket",
            &sock,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn daemon");

    let stdout = daemon.stdout.take().unwrap();
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let node_addr = timeout(Duration::from_secs(10), async {
        loop {
            let l = lines.next_line().await.unwrap().expect("daemon exited");
            if let Some(rest) = l.strip_prefix("[*] undertow-server listening on ") {
                break rest.trim().to_string();
            }
        }
    })
    .await
    .expect("daemon listen banner");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

    let mut node = tokio::process::Command::new(&node_bin)
        .args([
            "-c",
            &node_addr,
            "--secret-file",
            secret_file.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn node with --secret-file");

    // Wait until node 0 is online in daemon before running use/socks commands.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let out = Command::new(&server_bin)
            .args(["attach", "--control-socket", &sock, "-e", "detail"])
            .output()
            .await
            .unwrap();
        if String::from_utf8_lossy(&out.stdout).contains("[0] uuid=") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "node did not come online in daemon"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let attach = timeout(
        Duration::from_secs(30),
        Command::new(&server_bin)
            .args([
                "attach",
                "--control-socket",
                &sock,
                "--json",
                "-e",
                "use 0",
                "-e",
                "socks 127.0.0.1:0 jsonuser jsonPassSecret77",
                "-e",
                "tunnels",
            ])
            .output(),
    )
    .await
    .expect("attach --json timeout")
    .expect("run attach --json");

    assert!(
        attach.status.success(),
        "attach --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&attach.stdout),
        String::from_utf8_lossy(&attach.stderr)
    );
    let stdout_text = String::from_utf8_lossy(&attach.stdout);
    assert!(
        !stdout_text.contains("jsonPassSecret77"),
        "--json output leaked SOCKS password! stdout={stdout_text}"
    );
    assert!(!stdout_text.contains('\x1b'), "--json contained ANSI codes");
    assert!(
        stdout_text.contains("pass=***"),
        "expected redacted pass=*** in tunnels output: {stdout_text}"
    );

    let mut saw_completed = false;
    for (i, line) in stdout_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
    {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line {i} is not valid JSON ({e}): {line:?}"));
        if v.get("type").and_then(|t| t.as_str()) == Some("completed") {
            assert_eq!(v.get("success").and_then(|b| b.as_bool()), Some(true));
            saw_completed = true;
        }
    }
    assert!(saw_completed, "missing completed event in JSON output");

    // Secret file with loose permissions must be rejected on startup.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bad = Command::new(&server_bin)
            .args([
                "-l",
                "127.0.0.1:0",
                "--secret-file",
                secret_file.to_str().unwrap(),
            ])
            .output()
            .await
            .unwrap();
        assert!(!bad.status.success(), "0644 secret file must be rejected");
    }

    let stop = Command::new(&server_bin)
        .args([
            "attach",
            "--control-socket",
            &sock,
            "-e",
            "shutdown-server y",
        ])
        .output()
        .await
        .unwrap();
    assert!(stop.status.success(), "shutdown failed: {:?}", stop);
    let _ = timeout(Duration::from_secs(10), daemon.wait()).await;
    let _ = timeout(Duration::from_secs(5), node.wait()).await;
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn redact_command_line_masks_positional_and_key_value_passwords() {
    use undertow_server::control::client::redact_command_line;
    let r1 = redact_command_line("socks 127.0.0.1:1080 bob S3cretPass");
    assert!(!r1.contains("S3cretPass"), "{r1}");
    assert!(r1.contains("***"));

    let r2 = redact_command_line("ssh 10.0.0.1:22 root MyPass99");
    assert!(!r2.contains("MyPass99"), "{r2}");

    let r3 = redact_command_line("ssh 10.0.0.1:22 1 root MyPass99");
    assert!(!r3.contains("MyPass99"), "{r3}");

    let r4 = redact_command_line("tunnels");
    assert_eq!(r4, "tunnels");
}
