mod common;

use std::path::Path;
use std::time::Duration;

use common::{ensure_node_bin_built, ensure_server_bin_built, free_port, TestDir};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};
use undertow_protocol::fleet::{EnrollTokenV1, NodeIdentityBundle};
use undertow_transport::IdentityKeyPair;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    async fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child present")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.start_kill();
        }
    }
}

async fn run_capture(mut cmd: Command, dur: Duration) -> (bool, String, String) {
    let fut = async {
        let out = cmd.output().await.expect("spawn command");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    timeout(dur, fut).await.expect("command timed out")
}

async fn wait_socket(sock: &Path) {
    timeout(Duration::from_secs(10), async {
        while !sock.exists() {
            sleep(Duration::from_millis(30)).await;
        }
        // Verify attach works (socket file may be created before listener bind completes).
        for _ in 0..50 {
            let bin = ensure_server_bin_built();
            let mut c = Command::new(bin);
            c.args(["attach", "--control-socket"])
                .arg(sock)
                .args(["-e", "identity"]);
            c.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if let Ok(s) = c.status().await {
                if s.success() {
                    return;
                }
            }
            sleep(Duration::from_millis(60)).await;
        }
        panic!("control socket {} never became ready", sock.display());
    })
    .await
    .expect("wait_socket timeout");
}

async fn server_detail_attach(sock: &Path) -> String {
    let bin = ensure_server_bin_built();
    let mut c = Command::new(bin);
    c.args(["attach", "--control-socket"])
        .arg(sock)
        .args(["-e", "detail"]);
    let (_, out, _) = run_capture(c, Duration::from_secs(10)).await;
    out
}

async fn wait_node_in_detail(sock: &Path, uuid: &str, dur: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + dur;
    while tokio::time::Instant::now() < deadline {
        let out = server_detail_attach(sock).await;
        if out.contains(uuid) {
            return true;
        }
        sleep(Duration::from_millis(150)).await;
    }
    false
}

fn assert_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected 0600 on {}, got {:o}",
            path.display(),
            mode
        );
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn write_private_toml(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test]
async fn binary_online_enroll_restart_and_token_replay_protection() {
    let server_bin = ensure_server_bin_built();
    let node_bin = ensure_node_bin_built();
    let dir = TestDir::new("bin-enroll-e2e");
    let root_id = dir.join("root.id");
    let sock = dir.join("ctl.sock");
    let port = free_port();

    // 1) Offline `enroll-token` subcommand produces a 0600 token signed by server root.
    let token_path = dir.join("t1.token");
    let mut tok_cmd = Command::new(&server_bin);
    tok_cmd
        .arg("enroll-token")
        .args(["--id-file"])
        .arg(&root_id)
        .arg("--out")
        .arg(&token_path)
        .args(["--ttl-secs", "600"]);
    let (ok, out, err) = run_capture(tok_cmd, Duration::from_secs(15)).await;
    assert!(ok, "enroll-token failed: out={out} err={err}");
    assert_mode_0600(&token_path);
    let token = EnrollTokenV1::load(&token_path).unwrap();

    let root_kp = IdentityKeyPair::load_or_generate_file(&root_id).unwrap();
    assert_eq!(token.issuer_pub, root_kp.public_key_bytes());
    let root_pub_hex = root_kp.public_key_hex();
    assert!(out.contains(&root_pub_hex));

    // Helper closure to start the server daemon with identical persistent identity.
    let start_server = || {
        let mut c = Command::new(&server_bin);
        c.args(["--require-cert", "-l"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("--id-file")
            .arg(&root_id)
            .arg("--control-socket")
            .arg(&sock)
            .arg("--daemon")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        ChildGuard(Some(c.spawn().expect("spawn server daemon")))
    };

    let spawn_enroll_node =
        |id_file: &Path, bundle_file: &Path, token_file: Option<&Path>| -> ChildGuard {
            let mut c = Command::new(&node_bin);
            c.args([
                "-c",
                &format!("127.0.0.1:{port}"),
                "-up",
                "raw",
                "--server-pubkey",
            ])
            .arg(&root_pub_hex)
            .arg("--id-file")
            .arg(id_file)
            .arg("--node-bundle")
            .arg(bundle_file)
            .args(["--heartbeat-timeout", "5"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
            if let Some(tf) = token_file {
                c.arg("--enroll-token-file").arg(tf);
            } else {
                c.arg("--reconnect").arg("2");
            }
            ChildGuard(Some(c.spawn().expect("spawn node")))
        };

    let mut server1 = start_server();
    wait_socket(&sock).await;

    // 2) Node 1 enrolls online using one-time token and saves a bundle.
    let n1_id = dir.join("node1.id");
    let n1_bundle = dir.join("node1.bundle");
    let mut n1 = spawn_enroll_node(&n1_id, &n1_bundle, Some(&token_path));
    timeout(Duration::from_secs(10), async {
        while !n1_bundle.exists() {
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("node1 bundle file written");
    let b1 = NodeIdentityBundle::load(&n1_bundle).unwrap();
    assert_mode_0600(&n1_bundle);
    assert!(wait_node_in_detail(&sock, b1.uuid(), Duration::from_secs(10)).await);

    // Restart node 1 with both token and bundle present: bundle wins, UUID preserved.
    n1.kill_and_wait().await;
    let mut n1_re = spawn_enroll_node(&n1_id, &n1_bundle, Some(&token_path));
    assert!(wait_node_in_detail(&sock, b1.uuid(), Duration::from_secs(10)).await);
    n1_re.kill_and_wait().await;

    // 3) Token replay with a fresh node identity must FAIL (serial burned).
    let rogue_id = dir.join("rogue.id");
    let rogue_bundle = dir.join("rogue.bundle");
    let mut rogue = spawn_enroll_node(&rogue_id, &rogue_bundle, Some(&token_path));
    let exited = timeout(Duration::from_secs(15), async {
        if let Some(c) = rogue.0.as_mut() {
            c.wait().await.expect("wait rogue")
        } else {
            unreachable!()
        }
    })
    .await
    .expect("rogue node with replayed token must exit instead of hanging");
    assert!(
        !exited.success(),
        "rogue node using burned token must exit non-zero"
    );

    // 4) Restart SERVER; burned token history and enrolled UUID bindings must survive on disk.
    server1.kill_and_wait().await;
    let _ = std::fs::remove_file(&sock);
    let mut server2 = start_server();
    wait_socket(&sock).await;

    let rogue2_bundle = dir.join("rogue2.bundle");
    let rogue2_id = dir.join("rogue2.id");
    let mut rogue2 = spawn_enroll_node(&rogue2_id, &rogue2_bundle, Some(&token_path));
    let exited2 = timeout(Duration::from_secs(15), async {
        rogue2.as_mut().wait().await.unwrap()
    })
    .await
    .expect("post-restart replay must exit");
    assert!(!exited2.success());

    // Node 1 (with its saved bundle, no token needed) reconnects after server restart with same UUID.
    let mut n1_after = spawn_enroll_node(&n1_id, &n1_bundle, None);
    assert!(
        wait_node_in_detail(&sock, b1.uuid(), Duration::from_secs(15)).await,
        "node 1 must retain UUID {} after server restart",
        b1.uuid()
    );

    // 5) `--init-identity` + live `issue-cert` via attach: pure cert mode (no PSK, no token).
    let n2_id = dir.join("node2.id");
    let mut init_cmd = Command::new(&node_bin);
    init_cmd.arg("--init-identity").arg(&n2_id);
    let (ok_init, init_out, _) = run_capture(init_cmd, Duration::from_secs(10)).await;
    assert!(ok_init);
    assert_mode_0600(&n2_id);
    let n2_pub = init_out
        .lines()
        .find_map(|l| l.strip_prefix("pubkey="))
        .expect("pubkey line")
        .trim()
        .to_string();
    assert_eq!(n2_pub.len(), 64);

    let n2_bundle = dir.join("node2.bundle");
    let bin2 = ensure_server_bin_built();
    let mut iss_cmd = Command::new(&bin2);
    iss_cmd
        .args(["attach", "--control-socket"])
        .arg(&sock)
        .arg("-e")
        .arg(format!(
            "issue-cert {} {} 3600 relay",
            n2_pub,
            n2_bundle.display()
        ));
    let (ok_iss, iss_out, iss_err) = run_capture(iss_cmd, Duration::from_secs(10)).await;
    assert!(
        ok_iss,
        "live issue-cert failed: out={iss_out} err={iss_err}"
    );
    assert_mode_0600(&n2_bundle);
    let b2 = NodeIdentityBundle::load(&n2_bundle).unwrap();

    // Node 2 via TOML v2 `[fleet]` config (cert mode, no secret).
    let n2_toml = dir.join("node2.toml");
    write_private_toml(
        &n2_toml,
        &format!(
            "version = 2\n\n[network]\nconnect = \"127.0.0.1:{port}\"\nup = \"raw\"\ndown = \"raw\"\n\n[security]\nid_file = \"{}\"\nserver_pubkey = \"{}\"\n\n[fleet]\nbundle_file = \"{}\"\nallow_legacy_psk = false\n",
            n2_id.display(),
            root_pub_hex,
            n2_bundle.display()
        ),
    );
    let mut n2_cmd = Command::new(&node_bin);
    n2_cmd
        .arg("--config")
        .arg(&n2_toml)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut n2 = ChildGuard(Some(n2_cmd.spawn().unwrap()));
    assert!(wait_node_in_detail(&sock, b2.uuid(), Duration::from_secs(10)).await);
    n2.kill_and_wait().await;

    // Unknown field in `[fleet]` must fail closed (`deny_unknown_fields`).
    let bad_toml = dir.join("bad_node.toml");
    write_private_toml(
        &bad_toml,
        &format!(
            "version = 2\n[network]\nconnect = \"127.0.0.1:{port}\"\n[fleet]\nnot_a_real_field = true\n"
        ),
    );
    let mut bad_cmd = Command::new(&node_bin);
    bad_cmd.arg("--config").arg(&bad_toml);
    let (ok_bad, _, _) = run_capture(bad_cmd, Duration::from_secs(10)).await;
    assert!(!ok_bad, "unknown field in [fleet] must be rejected");

    n1_after.kill_and_wait().await;
    server2.kill_and_wait().await;
}
