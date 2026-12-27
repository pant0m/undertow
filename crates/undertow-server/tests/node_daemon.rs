mod common;

use std::path::Path;
use std::time::Duration;

use common::{ensure_node_bin_built, free_port, TestDir};
use tokio::process::Command;
use tokio::time::{sleep, timeout};
use undertow_node::lifecycle_state::{save_grants_file, ListenerRestoreGrant};
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::IdentityKeyPair;

async fn run_cmd(mut c: Command, dur: Duration) -> (bool, String, String) {
    timeout(dur, async {
        let out = c.output().await.expect("spawn");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    })
    .await
    .expect("command timeout")
}

fn mode0600(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600, "expected 0600 for {}, got {:o}", p.display(), m);
    }
    #[cfg(not(unix))]
    {
        let _ = p;
    }
}

fn write_toml(path: &Path, s: &str) {
    std::fs::write(path, s).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

async fn can_tcp_connect(addr: &str) -> bool {
    timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

#[tokio::test]
async fn daemon_detaches_enforces_single_instance_and_stops_cleanly() {
    let bin = ensure_node_bin_built();
    let dir = TestDir::new("daemon-basic");
    let listen_port = free_port();
    let pid_file = dir.join("node.pid");
    let log_file = dir.join("node.log");
    let sec_file = dir.join("fleet.secret");
    write_toml(&sec_file, "daemon-secret-123\n");
    let id_file = dir.join("node.id");

    // Plaintext -s in daemon mode must be rejected BEFORE spawning child.
    let mut bad_s = Command::new(&bin);
    bad_s
        .args(["--daemon", "-s", "leak-me", "-l"])
        .arg(format!("127.0.0.1:{listen_port}"))
        .arg("--pid-file")
        .arg(&pid_file);
    let (ok_s, _, err_s) = run_cmd(bad_s, Duration::from_secs(10)).await;
    assert!(!ok_s, "daemon with inline -s must be rejected");
    assert!(
        err_s.contains("secret"),
        "stderr should explain secret policy: {err_s}"
    );

    // Start daemon normally using --secret-file.
    let mut start = Command::new(&bin);
    start
        .args(["--daemon", "-l"])
        .arg(format!("127.0.0.1:{listen_port}"))
        .arg("--secret-file")
        .arg(&sec_file)
        .arg("--id-file")
        .arg(&id_file)
        .arg("--pid-file")
        .arg(&pid_file)
        .arg("--log-file")
        .arg(&log_file)
        .arg("--log-level")
        .arg("info");
    let (ok_start, out_start, err_start) = run_cmd(start, Duration::from_secs(20)).await;
    assert!(
        ok_start,
        "daemon start failed: out={out_start} err={err_start}"
    );

    mode0600(&pid_file);
    mode0600(&log_file);

    // Status reports running.
    let mut st = Command::new(&bin);
    st.arg("--status").arg("--pid-file").arg(&pid_file);
    let (ok_st, out_st, _) = run_cmd(st, Duration::from_secs(10)).await;
    assert!(ok_st, "status should exit 0 for running daemon: {out_st}");
    assert!(out_st.contains("running (pid"));

    // Daemon child PID differs from any process we own and port is reachable.
    let laddr = format!("127.0.0.1:{listen_port}");
    let mut listening = false;
    for _ in 0..40 {
        if can_tcp_connect(&laddr).await {
            listening = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        listening,
        "daemon node listener should accept TCP connections"
    );

    // Second daemon with same pid_file must be refused while first stays alive.
    let mut dup = Command::new(&bin);
    dup.args(["--daemon", "-l"])
        .arg(format!("127.0.0.1:{}", free_port()))
        .arg("--pid-file")
        .arg(&pid_file);
    let (ok_dup, _, err_dup) = run_cmd(dup, Duration::from_secs(15)).await;
    assert!(!ok_dup, "second daemon must fail single-instance lock");
    assert!(
        err_dup.contains("already running") || err_dup.contains("already holds"),
        "expected lock error, got {err_dup}"
    );

    // Stop daemon gracefully.
    let mut stop = Command::new(&bin);
    stop.arg("--stop").arg("--pid-file").arg(&pid_file);
    let (ok_stop, out_stop, err_stop) = run_cmd(stop, Duration::from_secs(15)).await;
    assert!(ok_stop, "--stop failed: out={out_stop} err={err_stop}");
    assert!(
        !pid_file.exists(),
        "pid file should be removed after graceful stop"
    );

    // Listener port is now closed.
    assert!(
        !can_tcp_connect(&laddr).await,
        "listener should be closed after daemon stop"
    );

    let mut st_after = Command::new(&bin);
    st_after.arg("--status").arg("--pid-file").arg(&pid_file);
    let (ok_st_after, _, _) = run_cmd(st_after, Duration::from_secs(10)).await;
    assert!(!ok_st_after, "--status must exit non-zero when stopped");

    // --cleanup removes logs and state files.
    std::fs::write(dir.join("node.state"), "{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("node.state"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let mut clean = Command::new(&bin);
    clean
        .arg("--cleanup")
        .arg("--pid-file")
        .arg(&pid_file)
        .arg("--log-file")
        .arg(&log_file);
    let (ok_cl, _, _) = run_cmd(clean, Duration::from_secs(10)).await;
    assert!(ok_cl);
    assert!(!log_file.exists(), "cleanup removes log files");
    assert!(
        id_file.exists(),
        "cleanup preserves identity file unless --cleanup-secrets"
    );
}

#[tokio::test]
async fn daemon_sighup_ttl_and_max_retries_lifecycle() {
    let bin = ensure_node_bin_built();
    let dir = TestDir::new("daemon-life");

    // 1) SIGHUP transactional config reload on a passive node daemon.
    let p1 = free_port();
    let pid1 = dir.join("s1.pid");
    let log1 = dir.join("s1.log");
    let toml1 = dir.join("s1.toml");
    write_toml(
        &toml1,
        &format!(
            "version = 2\n[network]\nlisten = \"127.0.0.1:{p1}\"\nup = \"raw\"\n\n[daemon]\npid_file = \"{}\"\nlog_file = \"{}\"\nlog_level = \"warn\"\nlog_max_size_mb = 1\nlog_rotate_keep = 2\n\n[lifecycle]\nttl_secs = 0\nrestore_listeners = \"off\"\n",
            pid1.display(),
            log1.display()
        ),
    );
    let mut start = Command::new(&bin);
    start.arg("--daemon").arg("--config").arg(&toml1);
    let (ok1, o1, e1) = run_cmd(start, Duration::from_secs(20)).await;
    assert!(ok1, "sighup daemon start failed: {o1} {e1}");
    assert!(can_tcp_connect(&format!("127.0.0.1:{p1}")).await);

    let pid_num = std::fs::read_to_string(&pid1).unwrap().trim().to_string();

    // Write BROKEN TOML then send SIGHUP: process must survive and keep old config.
    write_toml(&toml1, "version = 2\n[network\nbroken_toml");
    let st_hup = Command::new("kill")
        .args(["-HUP", &pid_num])
        .output()
        .await
        .unwrap();
    assert!(st_hup.status.success());
    sleep(Duration::from_millis(300)).await;
    let mut st_c = Command::new(&bin);
    st_c.arg("--status").arg("--pid-file").arg(&pid1);
    let (alive_after_bad_hup, _, _) = run_cmd(st_c, Duration::from_secs(10)).await;
    assert!(
        alive_after_bad_hup,
        "node must survive SIGHUP with broken config"
    );

    // Restore valid TOML and SIGHUP again -> survives.
    write_toml(
        &toml1,
        &format!(
            "version = 2\n[network]\nlisten = \"127.0.0.1:{p1}\"\nup = \"raw\"\n\n[daemon]\npid_file = \"{}\"\nlog_file = \"{}\"\nlog_level = \"debug\"\n\n[lifecycle]\nrestore_listeners = \"off\"\n",
            pid1.display(),
            log1.display()
        ),
    );
    let _ = Command::new("kill").args(["-HUP", &pid_num]).output().await;
    sleep(Duration::from_millis(300)).await;
    let mut st_c2 = Command::new(&bin);
    st_c2.arg("--status").arg("--pid-file").arg(&pid1);
    let (alive_after_good_hup, _, _) = run_cmd(st_c2, Duration::from_secs(10)).await;
    assert!(alive_after_good_hup);

    // Cleanup daemon.
    let mut stop = Command::new(&bin);
    stop.arg("--stop").arg("--pid-file").arg(&pid1);
    run_cmd(stop, Duration::from_secs(15)).await;
    assert!(!pid1.exists());

    // 2) TTL expiry auto-stops daemon process even with unreachable upstream.
    let closed_port = free_port();
    let pid_ttl = dir.join("ttl.pid");
    let log_ttl = dir.join("ttl.log");
    let toml_ttl = dir.join("ttl.toml");
    write_toml(
        &toml_ttl,
        &format!(
            "version = 2\n[network]\nconnect = \"127.0.0.1:{closed_port}\"\nup = \"raw\"\nreconnect = 1\n\n[daemon]\npid_file = \"{}\"\nlog_file = \"{}\"\n\n[lifecycle]\nttl_secs = 2\nreconnect_base_secs = 1\nreconnect_max_secs = 2\n",
            pid_ttl.display(),
            log_ttl.display()
        ),
    );
    let mut start_ttl = Command::new(&bin);
    start_ttl.arg("--daemon").arg("--config").arg(&toml_ttl);
    let (ok_ttl, _, _) = run_cmd(start_ttl, Duration::from_secs(20)).await;
    assert!(ok_ttl);
    // Wait for TTL self-shutdown + pid file removal.
    let mut stopped_by_ttl = false;
    for _ in 0..40 {
        if !pid_ttl.exists() {
            stopped_by_ttl = true;
            break;
        }
        sleep(Duration::from_millis(200)).await;
    }
    assert!(
        stopped_by_ttl,
        "TTL daemon must self-stop and remove pid file"
    );

    // 3) max_retries exhaustion stops node even with ttl_secs = 0 (kill-switch).
    let pid_mr = dir.join("mr.pid");
    let log_mr = dir.join("mr.log");
    let toml_mr = dir.join("mr.toml");
    write_toml(
        &toml_mr,
        &format!(
            "version = 2\n[network]\nconnect = \"127.0.0.1:{closed_port}\"\nup = \"raw\"\nreconnect = 1\n\n[daemon]\npid_file = \"{}\"\nlog_file = \"{}\"\n\n[lifecycle]\nttl_secs = 0\nreconnect_base_secs = 1\nreconnect_max_secs = 1\nmax_retries = 2\n",
            pid_mr.display(),
            log_mr.display()
        ),
    );
    let mut start_mr = Command::new(&bin);
    start_mr.arg("--daemon").arg("--config").arg(&toml_mr);
    let (ok_mr, _, _) = run_cmd(start_mr, Duration::from_secs(20)).await;
    assert!(ok_mr);
    let mut stopped_by_mr = false;
    for _ in 0..40 {
        if !pid_mr.exists() {
            stopped_by_mr = true;
            break;
        }
        sleep(Duration::from_millis(200)).await;
    }
    assert!(stopped_by_mr, "max_retries exceeded must terminate daemon");
}

#[tokio::test]
async fn restore_listeners_off_saved_auto_policies_end_to_end() {
    let bin = ensure_node_bin_built();
    let dir = TestDir::new("daemon-restore");
    let secret = "restore-policy-secret";
    let sec_file = dir.join("fleet.secret");
    write_toml(&sec_file, &format!("{secret}\n"));

    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        secret,
    );
    let root_id = dir.join("ctrl.id");
    scfg.identity_file = Some(root_id.clone());
    let ctrl = Controller::start(scfg).await.unwrap();
    let ctrl_addr = ctrl.local_addr().unwrap().to_string();

    // Load root identity key so test can sign restore grants.
    let root_kp = IdentityKeyPair::load_or_generate_file(&root_id).unwrap();
    let root_pub_hex = root_kp.public_key_hex();

    for mode in ["off", "saved", "auto"] {
        let id_file = dir.path.join(format!("{mode}.id"));
        let pid_file = dir.path.join(format!("{mode}.pid"));
        let state_file = dir.path.join(format!("{mode}.state"));
        let grants_file = dir.path.join(format!("{mode}.grants"));
        let toml_path = dir.path.join(format!("{mode}.toml"));

        write_toml(
            &toml_path,
            &format!(
                "version = 2\n[network]\nconnect = \"{ctrl_addr}\"\nup = \"raw\"\nreconnect = 3\n\n[security]\nsecret_file = \"{}\"\nid_file = \"{}\"\nserver_pubkey = \"{}\"\n\n[daemon]\npid_file = \"{}\"\nlog_file = \"{}/{}.log\"\n\n[lifecycle]\nrestore_listeners = \"{}\"\nstate_file = \"{}\"\nrestore_grants_file = \"{}\"\n",
                sec_file.display(),
                id_file.display(),
                root_pub_hex,
                pid_file.display(),
                dir.path.display(),
                mode,
                mode,
                state_file.display(),
                grants_file.display()
            ),
        );

        let launch = || {
            let mut c = Command::new(&bin);
            c.arg("--daemon").arg("--config").arg(&toml_path);
            c
        };

        // Start #1 and open dynamic listener from controller.
        let (ok1, o1, e1) = run_cmd(launch(), Duration::from_secs(20)).await;
        assert!(ok1, "start mode {mode} failed: {o1} {e1}");
        timeout(Duration::from_secs(10), async {
            while !ctrl.is_root_online() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();

        let node_uuid = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(u) = ctrl
                    .topology_snapshot()
                    .iter_nodes()
                    .find(|n| n.uuid != undertow_protocol::CONTROLLER_UUID)
                    .map(|n| n.uuid.clone())
                {
                    if ctrl.has_e2e_session(&u) {
                        return u;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("node online");

        let dyn_port = free_port();
        ctrl.listen(&node_uuid, 0, &format!("127.0.0.1:{dyn_port}"))
            .await
            .expect("open dynamic listen");
        sleep(Duration::from_millis(200)).await;
        assert!(can_tcp_connect(&format!("127.0.0.1:{dyn_port}")).await);

        if mode != "off" {
            assert!(state_file.exists(), "saved/auto writes state file");
            mode0600(&state_file);
            assert!(std::fs::read_to_string(&state_file)
                .unwrap()
                .contains(&dyn_port.to_string()));
        }

        // Stop daemon cleanly.
        let mut stop = Command::new(&bin);
        stop.arg("--stop").arg("--pid-file").arg(&pid_file);
        let (ok_s, _, es) = run_cmd(stop, Duration::from_secs(15)).await;
        assert!(ok_s, "stop failed: {es}");
        assert!(!can_tcp_connect(&format!("127.0.0.1:{dyn_port}")).await);

        if mode == "auto" {
            // Auto WITHOUT grant must NOT re-bind listener.
            let (ok_no_g, _, _) = run_cmd(launch(), Duration::from_secs(20)).await;
            assert!(ok_no_g);
            sleep(Duration::from_millis(800)).await;
            assert!(
                !can_tcp_connect(&format!("127.0.0.1:{dyn_port}")).await,
                "auto mode must not auto-bind without valid server-signed grant"
            );
            let mut stop2 = Command::new(&bin);
            stop2.arg("--stop").arg("--pid-file").arg(&pid_file);
            run_cmd(stop2, Duration::from_secs(15)).await;

            // Issue valid signed grant for (node_uuid, normalized listen_addr).
            // Determine normalized bind address from state file entry:
            let stored_listeners: Vec<String> = serde_json::from_str::<serde_json::Value>(
                &std::fs::read_to_string(&state_file).unwrap(),
            )
            .ok()
            .and_then(|v| serde_json::from_value(v["listeners"].clone()).ok())
            .unwrap_or_default();
            assert!(!stored_listeners.is_empty());
            let stored_addr = stored_listeners[0].clone();
            let g = ListenerRestoreGrant::issue(&root_kp, &node_uuid, &stored_addr, 300).unwrap();
            save_grants_file(&grants_file, std::slice::from_ref(&g)).unwrap();
            mode0600(&grants_file);
        }

        // Start #2 after restart and verify per-mode policy.
        let (ok2, _, e2) = run_cmd(launch(), Duration::from_secs(20)).await;
        assert!(ok2, "restart {mode} failed: {e2}");
        sleep(Duration::from_millis(1000)).await;
        let is_listening_after = can_tcp_connect(&format!("127.0.0.1:{dyn_port}")).await;
        match mode {
            "off" | "saved" => assert!(
                !is_listening_after,
                "mode {mode} must NOT auto-bind dynamic listener after restart"
            ),
            "auto" => assert!(
                is_listening_after,
                "auto mode WITH valid server grant MUST auto-bind listener after restart"
            ),
            _ => unreachable!(),
        }

        let mut stop_final = Command::new(&bin);
        stop_final.arg("--stop").arg("--pid-file").arg(&pid_file);
        run_cmd(stop_final, Duration::from_secs(15)).await;
        assert!(!can_tcp_connect(&format!("127.0.0.1:{dyn_port}")).await);

        // Ensure next loop's node is fresh (distinct controller root tree) by waiting for offline.
        timeout(Duration::from_secs(5), async {
            loop {
                let roots = ctrl.topology_snapshot().root_uuids();
                if roots.is_empty() {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    }

    ctrl.shutdown();
    let _ = ctrl.wait_stopped(Duration::from_secs(5)).await;
}
