//! Isolated execution tests proving bootstrap install & uninstall safety boundaries:
//! - Install refuses non-empty unmanaged directories and symlinks WITHOUT modifying files or modes.
//! - Hosted (`download_source = "server"`) installer also refuses unmanaged dirs WITHOUT modifying
//!   files or modes, and succeeds on clean dirs with dual SHA-256 verification and `0700`/`0600`.
//! - Uninstall refuses unmanaged directories (even with fake `node.pid`), symlinks, and system/home
//!   roots WITHOUT deleting anything.
//! - Uninstall removes ONLY Undertow manifest files, preserves unknown user files, removes empty
//!   managed directories cleanly, and leaves sibling Undertow instances completely untouched.

#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;

use common::TestDir;
use serde_json::Value;
use undertow_server::config::{ControllerConfig, ControllerMode};
use undertow_server::operators::OperatorRegistry;
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::Controller;
use undertow_transport::endpoint::WireMode;

async fn raw_http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, head.to_string(), b.to_string())
}

fn extract_session_cookie(headers: &str) -> String {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("set-cookie") {
                if let Some(pair) = v.trim().split(';').next() {
                    if pair.starts_with("ut_session=") {
                        return pair.to_string();
                    }
                }
            }
        }
    }
    panic!("missing ut_session cookie in {headers}");
}

async fn start_console_and_fetch_bundle(
    dir: &TestDir,
    wire_mode: WireMode,
) -> (
    Controller,
    undertow_server::web_console::WebConsoleHandle,
    Value,
) {
    let ops_path = dir.path.join("operators.toml");
    let admin_tok = "bs-safety-admin-token-0001";
    fs::write(
        &ops_path,
        format!(
            "version = 1\n[[operators]]\nname = \"admin\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n",
            OperatorRegistry::hash_token(admin_tok)
        ),
    )
    .unwrap();
    fs::set_permissions(&ops_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut scfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".into(),
        },
        "bs-safety-secret",
    );
    scfg.identity_file = Some(dir.path.join("server.id"));
    scfg.fleet_enabled = true;
    scfg.wire_mode = wire_mode;
    scfg.tls_enable = false;
    scfg.ws_path = (wire_mode == WireMode::Ws).then(|| "/ws".into());
    let ctrl = Controller::start(scfg).await.expect("start server");
    let listen_port = ctrl.local_addr().expect("listen addr").port();

    let mut opts = WebConsoleOptions::monitor(
        "127.0.0.1:0".parse().unwrap(),
        Some(dir.path.join("web.token")),
    );
    opts.mode = WebConsoleMode::Manage;
    opts.operators = Some(OperatorRegistry::from_file(&ops_path).unwrap());
    let handle = spawn_web_console_v4(ctrl.clone(), opts)
        .await
        .expect("start web");
    let web_port = handle.local_addr.port();

    let origin = format!("http://127.0.0.1:{web_port}");
    let (st_l, login_hdrs, _) = raw_http(
        web_port,
        "POST",
        "/login",
        &[
            ("Origin", &origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        format!("token={admin_tok}").as_bytes(),
    )
    .await;
    assert_eq!(st_l, 303, "login failed: {login_hdrs}");
    let cookie = extract_session_cookie(&login_hdrs);
    let (st_s, _, s_body) = raw_http(
        web_port,
        "GET",
        "/api/v1/session",
        &[("Cookie", &cookie)],
        &[],
    )
    .await;
    assert_eq!(st_s, 200);
    let csrf = serde_json::from_str::<Value>(&s_body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_t, _, t_body) = raw_http(
        web_port,
        "POST",
        "/api/v1/fleet/enroll-token",
        &[
            ("Cookie", &cookie),
            ("Origin", &origin),
            ("X-Undertow-CSRF", &csrf),
            ("Content-Type", "application/json"),
        ],
        format!(
            r#"{{"ttl_secs":300,"listener_id":"primary","connect_addr":"127.0.0.1:{listen_port}"}}"#
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(st_t, 201, "enroll-token failed: {t_body}");
    let dlv_id = serde_json::from_str::<Value>(&t_body).unwrap()["bootstrap_delivery_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_d, _, d_body) = raw_http(
        web_port,
        "GET",
        &format!("/api/v1/deliveries/{dlv_id}"),
        &[("Cookie", &cookie)],
        &[],
    )
    .await;
    assert_eq!(st_d, 200, "delivery failed: {d_body}");
    let bundle: Value = serde_json::from_str(&d_body).unwrap();
    (ctrl, handle, bundle)
}

fn run_sh(
    script: &str,
    home: &Path,
    undertow_dir: &Path,
    extra_path: Option<&Path>,
) -> std::process::Output {
    let mut path_val = "/usr/bin:/bin".to_string();
    if let Some(ep) = extra_path {
        path_val = format!("{}:{path_val}", ep.display());
    }
    Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .env_clear()
        .env("HOME", home)
        .env("UNDERTOW_DIR", undertow_dir)
        .env("PATH", path_val)
        .output()
        .expect("run /bin/sh")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_and_uninstall_enforce_directory_ownership_and_preserve_unknown_files() {
    let srv_dir = TestDir::new("bs_safety_srv");
    // Raw listener -> self-contained POSIX/PowerShell fallback scripts.
    let (ctrl, handle, bundle) = start_console_and_fetch_bundle(&srv_dir, WireMode::Raw).await;
    assert_eq!(bundle["download_source"].as_str(), Some("local_only"));

    let install_cmd = if cfg!(target_os = "macos") {
        bundle["macos_daemon"].as_str().unwrap()
    } else {
        bundle["linux_daemon"].as_str().unwrap()
    };
    let uninstall_cmd = if cfg!(target_os = "macos") {
        bundle["uninstall_macos"].as_str().unwrap()
    } else {
        bundle["uninstall_linux"].as_str().unwrap()
    };

    let sandbox = TestDir::new("bs_safety_exec");
    let home = sandbox.path.join("home");
    let fake_bin = sandbox.path.join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();

    // Stub `undertow-node` so install completes cleanly without opening real sockets.
    let stub = fake_bin.join("undertow-node");
    fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Install into a pre-existing NON-EMPTY unmanaged directory MUST fail WITHOUT touching
    //    its files OR changing its permissions (P0 #2).
    let workdir = sandbox.path.join("user-workdir");
    fs::create_dir_all(&workdir).unwrap();
    fs::set_permissions(&workdir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(workdir.join("important.txt"), "do-not-touch").unwrap();
    fs::write(workdir.join("node.toml"), "original-user-toml").unwrap();
    let before_mode = fs::metadata(&workdir).unwrap().permissions().mode() & 0o777;

    let out = run_sh(install_cmd, &home, &workdir, Some(&fake_bin));
    assert!(
        !out.status.success(),
        "install must refuse non-empty unmanaged dir; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(workdir.join("important.txt")).unwrap(),
        "do-not-touch"
    );
    assert_eq!(
        fs::read_to_string(workdir.join("node.toml")).unwrap(),
        "original-user-toml"
    );
    assert_eq!(
        fs::metadata(&workdir).unwrap().permissions().mode() & 0o777,
        before_mode,
        "unmanaged dir permissions must remain untouched"
    );
    assert!(!workdir.join(".undertow-managed").exists());

    // 2. Install into a symlinked directory MUST fail WITHOUT modifying target (P0 #2).
    let link_target = sandbox.path.join("symlink-target");
    fs::create_dir_all(&link_target).unwrap();
    fs::set_permissions(&link_target, fs::Permissions::from_mode(0o755)).unwrap();
    let link_dir = sandbox.path.join("symlink-dir");
    symlink(&link_target, &link_dir).unwrap();

    let out = run_sh(install_cmd, &home, &link_dir, Some(&fake_bin));
    assert!(!out.status.success(), "install must refuse symlinked dir");
    assert_eq!(
        fs::metadata(&link_target).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(!link_target.join(".undertow-managed").exists());

    // 3. Uninstall of unmanaged directory (EVEN WITH fake `node.pid`!) MUST fail & leave all files intact (P0 #1).
    fs::write(workdir.join("node.pid"), "999999\n").unwrap();
    let out = run_sh(uninstall_cmd, &home, &workdir, Some(&fake_bin));
    assert!(
        !out.status.success(),
        "uninstall must refuse unmanaged dir even with node.pid"
    );
    assert_eq!(
        fs::read_to_string(workdir.join("important.txt")).unwrap(),
        "do-not-touch"
    );
    assert_eq!(
        fs::read_to_string(workdir.join("node.toml")).unwrap(),
        "original-user-toml"
    );

    // 4. Uninstall of HOME or symlink alias MUST fail (P0 #1).
    let out_home = run_sh(uninstall_cmd, &home, &home, Some(&fake_bin));
    assert!(!out_home.status.success(), "uninstall must refuse HOME");
    let out_sym = run_sh(uninstall_cmd, &home, &link_dir, Some(&fake_bin));
    assert!(!out_sym.status.success(), "uninstall must refuse symlink");
    assert!(link_target.exists());

    // 5. Install into two independent fresh sibling instances A & B MUST succeed and write `.undertow-managed`.
    let inst_a = sandbox.path.join("inst-a");
    let inst_b = sandbox.path.join("inst-b");
    let out_a = run_sh(install_cmd, &home, &inst_a, Some(&fake_bin));
    assert!(
        out_a.status.success(),
        "fresh install A failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    let out_b = run_sh(install_cmd, &home, &inst_b, Some(&fake_bin));
    assert!(out_b.status.success(), "fresh install B failed");
    assert_eq!(
        fs::metadata(&inst_a).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(inst_a.join("node.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(inst_a.join(".undertow-managed").is_file());
    assert!(inst_b.join(".undertow-managed").is_file());

    // 6. Place an unknown user file inside inst_a -> uninstall removes ONLY manifest files,
    //    preserves `user_notes.txt`, keeps inst_a dir, AND leaves inst_b 100% untouched!
    fs::write(inst_a.join("user_notes.txt"), "keep-my-notes").unwrap();
    let out_un_a = run_sh(uninstall_cmd, &home, &inst_a, Some(&fake_bin));
    assert!(
        out_un_a.status.success(),
        "uninstall A failed: stderr={}",
        String::from_utf8_lossy(&out_un_a.stderr)
    );
    assert!(!inst_a.join("node.toml").exists());
    assert!(!inst_a.join("enroll.token").exists());
    assert!(!inst_a.join(".undertow-managed").exists());
    assert_eq!(
        fs::read_to_string(inst_a.join("user_notes.txt")).unwrap(),
        "keep-my-notes",
        "unknown user file inside managed dir must be preserved"
    );
    // Sibling instance B completely untouched!
    assert!(inst_b.join("node.toml").is_file());
    assert!(inst_b.join(".undertow-managed").is_file());

    // 7. Clean uninstall of inst_b (including runtime-created `node.bundle`, `revocations.json`,
    //    `node.state`, and rotated logs) removes manifest AND removes empty directory!
    fs::write(inst_b.join("node.bundle"), "enrolled-bundle").unwrap();
    fs::write(inst_b.join("revocations.json"), "{}").unwrap();
    fs::write(inst_b.join("node.state"), "{}").unwrap();
    fs::write(inst_b.join("node.log.1"), "rotated").unwrap();
    let out_un_b = run_sh(uninstall_cmd, &home, &inst_b, Some(&fake_bin));
    assert!(
        out_un_b.status.success(),
        "uninstall B failed: stderr={}",
        String::from_utf8_lossy(&out_un_b.stderr)
    );
    assert!(
        !inst_b.exists(),
        "clean managed dir should be removed once empty"
    );

    // 8. Unreadable (chmod 0111) non-empty directory MUST fail BEFORE chmod or marker write (P0-2a)!
    let unreadable = sandbox.path.join("unreadable-dir");
    fs::create_dir_all(&unreadable).unwrap();
    fs::write(unreadable.join("secret.txt"), "hidden-file").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o111)).unwrap();
    let out_unr = run_sh(install_cmd, &home, &unreadable, Some(&fake_bin));
    // Restore permissions briefly to inspect, then verify original mode was NOT changed to 0700!
    let mode_after_unr = fs::metadata(&unreadable).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !out_unr.status.success(),
        "install must fail on unreadable dir (0111)"
    );
    assert_eq!(
        mode_after_unr, 0o111,
        "unreadable dir mode must NOT be altered to 0700"
    );
    assert_eq!(
        fs::read_to_string(unreadable.join("secret.txt")).unwrap(),
        "hidden-file"
    );
    assert!(!unreadable.join(".undertow-managed").exists());

    // 9. Parent-component symlink path (`alias_parent/child`) MUST be refused by BOTH install and
    //    uninstall even if target is a real managed directory (P0-1a)!
    let inst_c = sandbox.path.join("real-parent").join("inst-c");
    let out_c = run_sh(install_cmd, &home, &inst_c, Some(&fake_bin));
    assert!(out_c.status.success(), "install C failed");
    let alias_parent = sandbox.path.join("alias-parent");
    symlink(sandbox.path.join("real-parent"), &alias_parent).unwrap();
    let aliased_c = alias_parent.join("inst-c");
    assert!(!run_sh(install_cmd, &home, &aliased_c, Some(&fake_bin))
        .status
        .success());
    assert!(!run_sh(uninstall_cmd, &home, &aliased_c, Some(&fake_bin))
        .status
        .success());
    assert!(
        inst_c.join(".undertow-managed").is_file(),
        "aliased uninstall must not touch real instance"
    );

    // 10. Pre-existing `.ut-extract` directory inside a managed dir MUST be preserved on reinstall (P0-2b)!
    let pre_ex = inst_c.join(".ut-extract");
    fs::create_dir_all(&pre_ex).unwrap();
    fs::write(pre_ex.join("keep.txt"), "user-data-in-ut-extract").unwrap();
    let out_re = run_sh(install_cmd, &home, &inst_c, Some(&fake_bin));
    assert!(out_re.status.success(), "reinstall C failed");
    assert_eq!(
        fs::read_to_string(pre_ex.join("keep.txt")).unwrap(),
        "user-data-in-ut-extract",
        "pre-existing .ut-extract must never be recursively wiped"
    );

    // 11. Partial uninstall failure (manifest entry `node.log` is a directory) MUST fail non-zero
    //     AND preserve `.undertow-managed` so a retry succeeds after user resolves the conflict (P0-1c)!
    let bad_log_dir = inst_c.join("node.log");
    fs::create_dir_all(&bad_log_dir).unwrap();
    fs::write(bad_log_dir.join("nested.txt"), "keep").unwrap();
    let out_part = run_sh(uninstall_cmd, &home, &inst_c, Some(&fake_bin));
    assert!(
        !out_part.status.success(),
        "uninstall must fail when manifest item is non-regular"
    );
    assert!(
        inst_c.join(".undertow-managed").is_file(),
        "marker must be preserved on partial failure so retry is allowed"
    );
    assert!(bad_log_dir.join("nested.txt").is_file());
    // Remove conflicting dir -> retry uninstall MUST now succeed (preserving `.ut-extract`)!
    fs::remove_dir_all(&bad_log_dir).unwrap();
    let out_retry = run_sh(uninstall_cmd, &home, &inst_c, Some(&fake_bin));
    assert!(
        out_retry.status.success(),
        "uninstall retry failed: stderr={}",
        String::from_utf8_lossy(&out_retry.stderr)
    );
    assert!(!inst_c.join(".undertow-managed").exists());
    assert_eq!(
        fs::read_to_string(pre_ex.join("keep.txt")).unwrap(),
        "user-data-in-ut-extract"
    );

    // 12. Directory name with trailing newline (`inst-nl\n`) MUST be refused BEFORE touching
    //     sibling managed instance `inst-nl` (P0: pwd -P trailing newline stripping)!
    let inst_nl = sandbox.path.join("inst-nl");
    assert!(run_sh(install_cmd, &home, &inst_nl, Some(&fake_bin))
        .status
        .success());
    let inst_nl_bad = sandbox.path.join("inst-nl\n");
    fs::create_dir_all(&inst_nl_bad).unwrap();
    fs::set_permissions(&inst_nl_bad, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(inst_nl_bad.join("keep.txt"), "newline-dir-data").unwrap();
    assert!(!run_sh(install_cmd, &home, &inst_nl_bad, Some(&fake_bin))
        .status
        .success());
    assert!(!run_sh(uninstall_cmd, &home, &inst_nl_bad, Some(&fake_bin))
        .status
        .success());
    // Both sibling `inst-nl` AND `inst-nl\n` must remain completely untouched!
    assert!(inst_nl.join(".undertow-managed").is_file());
    assert!(inst_nl.join("node.toml").is_file());
    assert_eq!(
        fs::metadata(&inst_nl).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::read_to_string(inst_nl_bad.join("keep.txt")).unwrap(),
        "newline-dir-data"
    );
    assert_eq!(
        fs::metadata(&inst_nl_bad).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // 13. Directory name containing shell glob characters (`inst-[a-z]`) MUST NOT glob-expand
    //     into sibling `inst-z` during path validation!
    let inst_z = sandbox.path.join("inst-z");
    assert!(run_sh(install_cmd, &home, &inst_z, Some(&fake_bin))
        .status
        .success());
    let inst_glob = sandbox.path.join("inst-[a-z]");
    assert!(run_sh(install_cmd, &home, &inst_glob, Some(&fake_bin))
        .status
        .success());
    assert!(run_sh(uninstall_cmd, &home, &inst_glob, Some(&fake_bin))
        .status
        .success());
    assert!(!inst_glob.exists());
    assert!(
        inst_z.join(".undertow-managed").is_file(),
        "sibling inst-z must remain intact"
    );

    // 14. Self-contained script failing mid-download MUST clean up its `$UT_TMP` via deferred trap (P2)!
    let fail_dir = sandbox.path.join("fail-dl-cleanup");
    let out_fail_dl = Command::new("/bin/sh")
        .arg("-c")
        .arg(install_cmd)
        .env_clear()
        .env("HOME", &home)
        .env("UNDERTOW_DIR", &fail_dir)
        .env("UNDERTOW_BIN_URL", "http://127.0.0.1:1/undertow-node")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run failing download");
    assert!(
        !out_fail_dl.status.success(),
        "download from closed port must fail"
    );
    let leftover_temps: Vec<_> = fs::read_dir(&fail_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(".ut-dl.") || n.starts_with(".ut-ex.")
        })
        .collect();
    assert!(
        leftover_temps.is_empty(),
        "deferred trap must remove temp files on failure; leftovers={leftover_temps:?}"
    );

    drop(handle);
    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_installer_also_refuses_unmanaged_dir_without_modifying_permissions() {
    let dir = TestDir::new("bs_hosted_safety");
    // Place a stub node binary matching current platform in `<state_dir>/node-bins/` so the
    // server issues a real `download_source = "server"` hosted script.
    let bins_dir = dir.path.join("node-bins");
    fs::create_dir_all(&bins_dir).unwrap();
    let plat_file = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "undertow-node-darwin-arm64",
        ("macos", "x86_64") => "undertow-node-darwin-amd64",
        ("linux", "aarch64") => "undertow-node-linux-arm64",
        _ => "undertow-node-linux-amd64",
    };
    let bin_path = bins_dir.join(plat_file);
    fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();

    let (ctrl, handle, bundle) = start_console_and_fetch_bundle(&dir, WireMode::Ws).await;
    assert_eq!(bundle["download_source"].as_str(), Some("server"));

    let hosted_cmd = if cfg!(target_os = "macos") {
        bundle["macos_daemon"].as_str().unwrap()
    } else {
        bundle["linux_daemon"].as_str().unwrap()
    };

    let sandbox = TestDir::new("bs_hosted_sandbox");
    let home = sandbox.path.join("home");
    let unmanaged = sandbox.path.join("existing-shared");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&unmanaged).unwrap();
    fs::set_permissions(&unmanaged, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(unmanaged.join("README.md"), "shared-project-file").unwrap();

    // Run verbatim hosted 1-liner (downloads script via HTTP, verifies SHA-256, runs script)
    // against unmanaged non-empty dir -> MUST refuse without changing files or mode!
    let out = run_sh(hosted_cmd, &home, &unmanaged, None);
    assert!(
        !out.status.success(),
        "hosted installer must refuse non-empty unmanaged dir"
    );
    assert_eq!(
        fs::read_to_string(unmanaged.join("README.md")).unwrap(),
        "shared-project-file"
    );
    assert_eq!(
        fs::metadata(&unmanaged).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(!unmanaged.join(".undertow-managed").exists());

    // Now run the exact same hosted 1-liner against a clean new dir -> MUST download binary,
    // verify dual SHA-256, lock permissions, and create `.undertow-managed`!
    let clean = sandbox.path.join("fresh-hosted");
    let out_ok = run_sh(hosted_cmd, &home, &clean, None);
    assert!(
        out_ok.status.success(),
        "hosted installer failed on clean dir: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert!(clean.join(".undertow-managed").is_file());
    assert!(clean.join("undertow-node").is_file());
    assert_eq!(
        fs::metadata(&clean).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(clean.join("node.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    drop(handle);
    ctrl.shutdown();
}
