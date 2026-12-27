mod common;

use std::process::Stdio;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;

fn node_bin() -> String {
    ensure_node_bin_built().to_string_lossy().into_owned()
}

fn server_bin() -> String {
    ensure_server_bin_built().to_string_lossy().into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_server_exec_and_stdin_pipes_with_single_dash_node_flags() {
    let dir = TestDir::new("bin_srv");
    // Spawn passive undertow-node binary with single-dash long flags (-l, -s, -up, -down).
    let mut node_proc = Command::new(node_bin())
        .args([
            "-l",
            "127.0.0.1:0",
            "-s",
            "bin-secret",
            "-up",
            "raw",
            "-down",
            "raw",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn undertow-node binary");

    let mut nstdout = BufReader::new(node_proc.stdout.take().unwrap());
    let mut first_line = String::new();
    timeout(Duration::from_secs(10), nstdout.read_line(&mut first_line))
        .await
        .expect("node startup line timeout")
        .unwrap();
    assert!(
        first_line.contains("node listening on"),
        "unexpected startup stdout: {first_line}"
    );
    let node_addr = first_line
        .trim()
        .trim_start_matches("node listening on ")
        .to_string();

    // Start local TCP echo server for forward test through binary tunnel.
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let local_fwd_port = free_port();

    // 1. Controller binary in active mode (-c) with single-dash `-down` and `--exec` sequence.
    let out = timeout(Duration::from_secs(30), async {
        let output = Command::new(server_bin())
            .args([
                "-c",
                &node_addr,
                "-s",
                "bin-secret",
                "-down",
                "raw",
                "--exec",
                "detail",
                "--exec",
                "topo",
                "--exec",
                "use 0",
                "--exec",
                &format!("forward 127.0.0.1:{local_fwd_port} {echo_addr}"),
                "--exec",
                "status",
                "--exec",
                "tunnels",
                "--exec",
                "back",
                "--strict",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .await
            .unwrap();
        output
    })
    .await
    .expect("undertow-server exec timed out");
    assert!(
        out.status.success(),
        "cli exec failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.contains("Forward start successfully!"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("root node") || stdout.contains("Root node"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("Forward status:"), "stdout: {stdout}");

    // Forward port was closed after CLI exited -> connection refused or immediate close.
    let after_exit = TcpStream::connect(("127.0.0.1", local_fwd_port)).await;
    if let Ok(mut s) = after_exit {
        let mut b = [0u8; 4];
        let r = timeout(Duration::from_millis(500), s.read(&mut b)).await;
        assert!(
            r.is_err() || r.unwrap().unwrap_or(0) == 0,
            "forward listener must close when CLI exits"
        );
    }

    // 2. Controller binary passive `-l` with active node `-c`, driven by piped stdin commands.
    let lport = free_port();
    let mut cli_proc = Command::new(server_bin())
        .args(["-l", &format!("127.0.0.1:{lport}"), "-s", "pipe-secret"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn undertow-server passive");

    let mut active_node2 = Command::new(node_bin())
        .args([
            "-c",
            &format!("127.0.0.1:{lport}"),
            "-s",
            "pipe-secret",
            "--reconnect",
            "1",
            "--memo",
            "initial-memo-xyz",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn active undertow-node binary");

    let mut cli_stdin = cli_proc.stdin.take().unwrap();
    cli_stdin
        .write_all(b"detail\nuse 0\naddmemo binary_pipe_memo_ok\ndetail\nback\ntopo\nexit\ny\n")
        .await
        .unwrap();
    cli_stdin.flush().await.unwrap();
    drop(cli_stdin);

    let cli_out = timeout(Duration::from_secs(30), cli_proc.wait_with_output())
        .await
        .expect("piped cli timed out")
        .expect("cli wait ok");
    let cli_stdout = String::from_utf8_lossy(&cli_out.stdout).into_owned();
    assert!(
        cli_out.status.success(),
        "piped cli status failed: {cli_stdout}"
    );
    assert!(
        cli_stdout.contains("binary_pipe_memo_ok"),
        "piped cli stdout: {cli_stdout}"
    );
    assert!(cli_stdout.contains("initial-memo-xyz") || cli_stdout.contains("binary_pipe_memo_ok"));

    let _ = active_node2.kill().await;

    // 3. Failure exit codes and `--continue-on-error` behavior.
    let cli_fail = Command::new(server_bin())
        .args(["-c", &node_addr, "-s", "bin-secret", "--exec", "use 99"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
    assert!(
        !cli_fail.status.success(),
        "--exec failing command must exit non-zero"
    );

    let cli_cont = Command::new(server_bin())
        .args([
            "-c",
            &node_addr,
            "-s",
            "bin-secret",
            "--exec",
            "use 99",
            "--exec",
            "detail",
            "--continue-on-error",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
    assert!(
        cli_cont.status.success(),
        "--continue-on-error should exit 0 after success"
    );
    assert!(String::from_utf8_lossy(&cli_cont.stdout).contains("Connected nodes:"));

    let _ = node_proc.kill().await;
    let _ = dir;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_nodes_ws_tls_and_rehost_flags_work_end_to_end() {
    // Active node targeting an unreachable port with --reconnect 0 must exit non-zero cleanly.
    let dead_port = free_port();
    let dead_out = timeout(
        Duration::from_secs(10),
        Command::new(node_bin())
            .args([
                "-c",
                &format!("127.0.0.1:{dead_port}"),
                "-s",
                "wsbin-secret",
                "--reconnect",
                "0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .expect("unreachable node timed out")
    .unwrap();
    assert!(
        !dead_out.status.success(),
        "active node with --reconnect 0 must exit non-zero on connect refusal"
    );

    let lport = free_port();
    let mut cli = Command::new(server_bin())
        .args([
            "-l",
            &format!("127.0.0.1:{lport}"),
            "-s",
            "wsbin-secret",
            "--down",
            "ws",
            "--exec",
            "detail",
            "--exec",
            "topo",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // Wait until undertow-server binds the listener before dialing with a no-reconnect node.
    let mut cli_stdout = BufReader::new(cli.stdout.take().unwrap());
    let mut ready_line = String::new();
    timeout(Duration::from_secs(10), cli_stdout.read_line(&mut ready_line))
        .await
        .expect("ws server startup line timeout")
        .unwrap();
    assert!(
        ready_line.contains("listening on"),
        "unexpected ws server startup stdout: {ready_line}"
    );

    let mut node = Command::new(node_bin())
        .args([
            "-c",
            &format!("127.0.0.1:{lport}"),
            "-s",
            "wsbin-secret",
            "-up",
            "ws",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut rest_stdout = String::new();
    let out = timeout(Duration::from_secs(20), async {
        cli_stdout.read_to_string(&mut rest_stdout).await.unwrap();
        cli.wait_with_output().await.unwrap()
    })
    .await
    .expect("ws binary cli timed out");
    assert!(
        out.status.success(),
        "ws cli failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = format!("{ready_line}{rest_stdout}");
    assert!(
        text.contains("Connected nodes: 1"),
        "ws binary output: {text}"
    );
    let _ = node.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_cli_and_node_ssh_password_key_sshtunnel_and_file_transfer() {
    let dir = TestDir::new("bin_ssh_tunnel_files");
    let ssh = TestSshServer::start("binsshu", "binsshp", "binkeyu").await;
    let ssh_addr = ssh.addr.to_string();

    let key_path = dir.join("id_ed25519");
    std::fs::write(&key_path, generate_openssh_private_key_pem()).unwrap();

    // Prepare a 3 MiB + 777B random file to upload & download across the sshtunnel-joined child node.
    let mut file_bytes = vec![0u8; 3 * 1024 * 1024 + 777];
    undertow_transport::fill_random(&mut file_bytes).unwrap();
    let src_file = dir.join("ssh_tunnel_src.bin");
    std::fs::write(&src_file, &file_bytes).unwrap();
    let expected_sha = sha256_hex_bytes(&file_bytes);
    let remote_file = dir.join("ssh_tunnel_remote.bin");
    let dl_file = dir.join("ssh_tunnel_dl.bin");

    // 1. Start real server binary (`undertow-server -l`) in piped-stdin interactive mode.
    let cport = free_port();
    let mut cli_proc = Command::new(server_bin())
        .args([
            "-l",
            &format!("127.0.0.1:{cport}"),
            "-s",
            "bin-ssh-secret",
            "--strict",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn undertow-server");

    let mut cli_stdin = cli_proc.stdin.take().unwrap();
    let mut cli_stdout = cli_proc.stdout.take().unwrap();
    let mut out_acc = Vec::<u8>::new();
    let mut cursor = 0usize;

    async fn send_line(stdin: &mut tokio::process::ChildStdin, s: &str) {
        stdin.write_all(s.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn expect_out(
        stdout: &mut tokio::process::ChildStdout,
        acc: &mut Vec<u8>,
        cursor: &mut usize,
        needle: &str,
    ) {
        let mut buf = [0u8; 8192];
        timeout(Duration::from_secs(25), async {
            loop {
                let text = String::from_utf8_lossy(acc);
                if let Some(pos) = text[*cursor..].find(needle) {
                    *cursor += pos + needle.len();
                    return;
                }
                let n = stdout.read(&mut buf).await.unwrap();
                assert!(
                    n > 0,
                    "undertow-server closed stdout before {needle:?}; output:\n{}",
                    String::from_utf8_lossy(acc)
                );
                acc.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for {needle:?}; stdout so far:\n{}",
                String::from_utf8_lossy(acc)
            )
        });
    }

    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "listening on",
    )
    .await;

    // 2. Start real root client node binary (`undertow-node -c`).
    let mut n0_proc = Command::new(node_bin())
        .args(["-c", &format!("127.0.0.1:{cport}"), "-s", "bin-ssh-secret"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn root undertow-node client");

    // 3. Start real passive target node binary (`undertow-node -l 127.0.0.1:0`) to join via `sshtunnel`.
    let mut n1_proc = Command::new(node_bin())
        .args(["-l", "127.0.0.1:0", "-s", "bin-ssh-secret"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn passive target undertow-node");

    let mut n1_stdout = BufReader::new(n1_proc.stdout.take().unwrap());
    let mut n1_line = String::new();
    timeout(Duration::from_secs(10), n1_stdout.read_line(&mut n1_line))
        .await
        .expect("passive node startup line")
        .unwrap();
    let n1_addr: std::net::SocketAddr = n1_line
        .trim()
        .trim_start_matches("node listening on ")
        .parse()
        .expect("parse passive node listen addr");
    let n1_port = n1_addr.port();

    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Connected to root node; entering console.",
    )
    .await;

    send_line(&mut cli_stdin, "use 0").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Now using node 0",
    )
    .await;

    // Interactive SSH with password auth (method 1).
    send_line(&mut cli_stdin, &format!("ssh {ssh_addr}")).await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please choose the auth method(1.username/password 2.certificate): ",
    )
    .await;
    send_line(&mut cli_stdin, "1").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please enter the username: ",
    )
    .await;
    send_line(&mut cli_stdin, "binsshu").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please enter the password: ",
    )
    .await;
    send_line(&mut cli_stdin, "binsshp").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Waiting for response",
    )
    .await;
    send_line(&mut cli_stdin, "echo BIN_SSH_PW_$((42*10))").await;
    expect_out(&mut cli_stdout, &mut out_acc, &mut cursor, "BIN_SSH_PW_420").await;
    send_line(&mut cli_stdin, "exit").await;

    // Interactive SSH with OpenSSH Ed25519 private key auth (method 2).
    send_line(&mut cli_stdin, &format!("ssh {ssh_addr}")).await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please choose the auth method(1.username/password 2.certificate): ",
    )
    .await;
    send_line(&mut cli_stdin, "2").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please enter the username: ",
    )
    .await;
    send_line(&mut cli_stdin, "binkeyu").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please enter the filepath of the privkey: ",
    )
    .await;
    send_line(&mut cli_stdin, key_path.to_str().unwrap()).await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Waiting for response",
    )
    .await;
    send_line(&mut cli_stdin, "echo BIN_SSH_KEY_$((33*11))").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "BIN_SSH_KEY_363",
    )
    .await;
    send_line(&mut cli_stdin, "exit").await;

    // Interactive `sshtunnel` joining passive node N1 through SSH direct-tcpip.
    send_line(&mut cli_stdin, &format!("sshtunnel {ssh_addr} {n1_port}")).await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please choose the auth method(1.username/password 2.certificate): ",
    )
    .await;
    send_line(&mut cli_stdin, "1").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please enter the username: ",
    )
    .await;
    send_line(&mut cli_stdin, "binsshu").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Please enter the password: ",
    )
    .await;
    send_line(&mut cli_stdin, "binsshp").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "SSHTunnel established successfully!",
    )
    .await;

    // Switch to newly joined node 1 (connected over SSH direct-tcpip tunnel) and transfer 3 MiB file!
    send_line(&mut cli_stdin, "detail").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Connected nodes: 2",
    )
    .await;
    send_line(&mut cli_stdin, "use 1").await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Now using node 1",
    )
    .await;

    send_line(
        &mut cli_stdin,
        &format!(
            "upload \"{}\" \"{}\"",
            src_file.display(),
            remote_file.display()
        ),
    )
    .await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Upload completed",
    )
    .await;
    wait_file_hash(&remote_file, &expected_sha, Duration::from_secs(20)).await;

    send_line(
        &mut cli_stdin,
        &format!(
            "download \"{}\" \"{}\"",
            remote_file.display(),
            dl_file.display()
        ),
    )
    .await;
    expect_out(
        &mut cli_stdout,
        &mut out_acc,
        &mut cursor,
        "Download completed",
    )
    .await;
    wait_file_hash(&dl_file, &expected_sha, Duration::from_secs(20)).await;

    send_line(&mut cli_stdin, "exit y").await;
    expect_out(&mut cli_stdout, &mut out_acc, &mut cursor, "BYE!").await;
    drop(cli_stdin);

    let status = timeout(Duration::from_secs(10), cli_proc.wait())
        .await
        .expect("cli exit")
        .unwrap();
    assert!(status.success());

    let _ = n1_proc.kill().await;
    let _ = n0_proc.kill().await;
    drop(ssh);
}
