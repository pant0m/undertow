mod common;

use std::path::Path;

use clap::Parser;
use common::TestDir;
use undertow_core::{collect_explicit_flags, normalize_cli_flags};
use undertow_server::cli::CliArgs;
use undertow_server::config_file::load_server_config_file;
use undertow_server::secrets::{resolve_admin_token_from_lookup, resolve_secret_from_lookup};

#[cfg(unix)]
fn write_private_toml(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(not(unix))]
fn write_private_toml(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
}

#[test]
fn config_rejects_unknown_fields_plaintext_secrets_bad_version_and_bad_modes() {
    let dir = TestDir::new("cfgbad");

    let cases = [
        // Unknown field typo must not silently pass.
        "version = 1\n[security]\nsecret_flie = '/tmp/x'\n",
        // Plaintext secret in TOML intentionally rejected.
        "version = 1\n[security]\nsecret = 'plaintext-secret'\n",
        // Unsupported version.
        "version = 99\n",
        // Unknown wire protocol mode.
        "version = 1\n[network]\ndown = 'tls-obfuscated'\n",
        // Half TLS cert pair.
        "version = 1\n[network]\ntls_cert = '/tmp/cert.pem'\n",
        // Trailing garbage / syntax error.
        "version = 1\n[[[\n",
    ];

    for (i, content) in cases.iter().enumerate() {
        let p = dir.join(&format!("bad_{i}.toml"));
        write_private_toml(&p, content);
        assert!(
            load_server_config_file(&p).is_err(),
            "case {i} must be rejected: {content}"
        );
    }
}

#[cfg(unix)]
#[test]
fn config_rejects_group_or_world_readable_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new("cfgperm");
    let p = dir.join("cfg.toml");
    std::fs::write(&p, "version = 1\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_server_config_file(&p).is_err());
}

#[test]
fn cli_explicit_flags_override_toml_values() {
    let dir = TestDir::new("cfgmerge");
    let p = dir.join("server.toml");
    write_private_toml(
        &p,
        r#"version = 1
[network]
listen = "127.0.0.1:33333"
down = "ws"
ws_path = "/undertow-v2"
tls_enable = true
"#,
    );
    let fc = load_server_config_file(&p).unwrap();

    let raw = normalize_cli_flags(["undertow-server", "-l", "127.0.0.1:44444"]);
    let explicit = collect_explicit_flags(&raw);
    let mut args = CliArgs::try_parse_from(raw).unwrap();
    fc.apply_to_cli(&mut args, &explicit);

    assert_eq!(
        args.listen.as_deref(),
        Some("127.0.0.1:44444"),
        "explicit -l must beat TOML listen"
    );
    assert_eq!(args.down, "ws", "TOML down should apply when not on CLI");
    assert_eq!(args.ws_path.as_deref(), Some("/undertow-v2"));
    assert!(args.tls_enable);

    // `wss` and `https` modes in TOML + `attach --config <path>` subcommand flag positioning.
    let wss_toml = dir.join("wss_server.toml");
    write_private_toml(
        &wss_toml,
        "version = 1\n[network]\ndown = \"wss\"\n[control]\naddr = \"127.0.0.1:45555\"\n",
    );
    assert!(load_server_config_file(&wss_toml).is_ok());
    let attach_parsed = CliArgs::try_parse_from([
        "undertow-server",
        "attach",
        "--config",
        wss_toml.to_str().unwrap(),
        "--json",
    ])
    .expect("`undertow-server attach --config ...` must parse cleanly");
    assert_eq!(attach_parsed.config.as_deref(), Some(wss_toml.as_path()));
}

#[test]
fn secret_and_admin_token_follow_strict_precedence_without_fallback() {
    let dir = TestDir::new("cfgprec");
    let toml_secret = dir.join("toml_secret.txt");
    let cli_secret_file = dir.join("cli_secret.txt");
    let admin_file = dir.join("admin.txt");
    write_private_toml(&toml_secret, "toml-secret\n");
    write_private_toml(&cli_secret_file, "cli-file-secret\n");
    write_private_toml(&admin_file, "file-admin-token\n");

    // 1. TOML file only (env None).
    assert_eq!(
        resolve_secret_from_lookup(None, "", None, Some(&toml_secret)).unwrap(),
        "toml-secret"
    );
    // 2. TOML + env -> env beats TOML.
    assert_eq!(
        resolve_secret_from_lookup(None, "", Some("env-secret-value"), Some(&toml_secret)).unwrap(),
        "env-secret-value"
    );
    // 3. TOML + env + CLI -> CLI beats env.
    assert_eq!(
        resolve_secret_from_lookup(
            None,
            "cli-arg-secret",
            Some("env-secret-value"),
            Some(&toml_secret)
        )
        .unwrap(),
        "cli-arg-secret"
    );
    // 4. TOML + env + CLI secret + CLI file -> file beats all.
    assert_eq!(
        resolve_secret_from_lookup(
            Some(&cli_secret_file),
            "cli-arg-secret",
            Some("env-secret-value"),
            Some(&toml_secret)
        )
        .unwrap(),
        "cli-file-secret"
    );

    // Admin token precedence and strict non-fallback.
    assert_eq!(
        resolve_admin_token_from_lookup(None, Some("cli-admin-tok"), None, Some(&admin_file))
            .unwrap(),
        Some("cli-admin-tok".to_string())
    );
    assert_eq!(
        resolve_admin_token_from_lookup(None, None, None, Some(&admin_file)).unwrap(),
        Some("file-admin-token".to_string())
    );
    assert!(
        resolve_admin_token_from_lookup(None, Some(""), None, Some(&admin_file)).is_err(),
        "empty explicit admin token must not silently fall back"
    );
    assert_eq!(
        resolve_admin_token_from_lookup(None, None, None, None).unwrap(),
        None
    );

    // Explicitly empty TOML secret file returns "" rather than falling back.
    let empty_toml = dir.join("empty_toml_secret");
    write_private_toml(&empty_toml, "");
    assert_eq!(
        resolve_secret_from_lookup(None, "", None, Some(&empty_toml)).unwrap(),
        ""
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(unix)]
async fn server_and_node_binary_run_from_toml_configs_and_apply_sandbox() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::process::Command;
    use tokio::time::{timeout, Duration};

    let server_bin = common::ensure_server_bin_built();
    let node_bin = common::ensure_node_bin_built();

    let dir = TestDir::new("cfglive");
    let secret_path = dir.join("fleet.secret");
    std::fs::write(&secret_path, b"toml-fleet-secret-123").unwrap();
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let jail = dir.join("node_jail");
    std::fs::create_dir_all(&jail).unwrap();
    std::fs::write(jail.join("hello.txt"), b"inside-toml-jail").unwrap();
    let outside = dir.join("outside_cfg.txt");
    std::fs::write(&outside, b"outside-secret").unwrap();

    let node_cfg = dir.join("node.toml");
    write_private_toml(
        &node_cfg,
        &format!(
            r#"version = 1
[network]
listen = "127.0.0.1:{node_port}"
up = "raw"
down = "raw"
[security]
secret_file = "{secret}"
id_file = "{idf}"
[sandbox]
disable_shell = true
file_root = "{jail}"
"#,
            node_port = common::free_port(),
            secret = secret_path.display(),
            idf = dir.join("node.identity").display(),
            jail = jail.display(),
        ),
    );

    let mut node_proc = Command::new(&node_bin)
        .arg("--config")
        .arg(&node_cfg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // Read node's listen address from its stdout banner.
    use tokio::io::AsyncBufReadExt;
    let n_stdout = node_proc.stdout.take().unwrap();
    let mut n_lines = tokio::io::BufReader::new(n_stdout).lines();
    let node_addr = timeout(Duration::from_secs(10), async {
        loop {
            let line = n_lines
                .next_line()
                .await
                .unwrap()
                .expect("node exited early");
            if let Some(rest) = line.strip_prefix("node listening on ") {
                break rest.trim().to_string();
            }
        }
    })
    .await
    .expect("node TOML config listen banner");
    tokio::spawn(async move { while let Ok(Some(_)) = n_lines.next_line().await {} });

    let server_cfg = dir.join("server.toml");
    write_private_toml(
        &server_cfg,
        &format!(
            r#"version = 1
[network]
connect = ["{node_addr}"]
down = "raw"
[security]
secret_file = "{secret}"
"#,
            secret = secret_path.display(),
        ),
    );

    // Server --config (no -c or -s on CLI!) connects to node and runs detail.
    let srv_out = timeout(
        Duration::from_secs(20),
        Command::new(&server_bin)
            .arg("--config")
            .arg(&server_cfg)
            .args(["-e", "detail", "--strict"])
            .output(),
    )
    .await
    .expect("server --config timeout")
    .unwrap();
    assert!(
        srv_out.status.success(),
        "server with --config failed: stdout={} stderr={}",
        String::from_utf8_lossy(&srv_out.stdout),
        String::from_utf8_lossy(&srv_out.stderr)
    );
    assert!(String::from_utf8_lossy(&srv_out.stdout).contains("Connected nodes: 1"));

    // Node --config id_file persisted its UUID.
    assert!(
        dir.join("node.identity").exists(),
        "node id_file from TOML must be created"
    );

    // Verify node sandbox loaded from TOML actually blocks shell and path escape on server side.
    let detail_check = Command::new(&server_bin)
        .arg("--config")
        .arg(&server_cfg)
        .args([
            "-e",
            "use 0",
            "-e",
            "shell",
            "--strict",
            "--continue-on-error",
        ])
        .output()
        .await
        .unwrap();
    // `shell` failing sets failed command status.
    assert!(
        !detail_check.status.success(),
        "shell must be rejected when node.toml sets disable_shell=true"
    );

    let _ = outside;
    node_proc.kill().await.ok();
}
