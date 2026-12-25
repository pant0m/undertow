mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{start_controller_passive, start_tcp_echo_server, TestDir};
use tokio::process::Command;
use tokio::time::timeout;
use undertow_transport::endpoint::WireMode;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

/// Verifies the client's release package contains EXACTLY ONE executable file, no server/helper
/// binaries, no scripts or shared libraries, and that the lone extracted binary runs a full
/// protocol session and forwards live traffic by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_package_has_exactly_one_app_and_runs_standalone() {
    let node_bin = common::ensure_node_bin_built();
    let ws = workspace_root();
    let script = ws.join("scripts").join("package_client.py");
    assert!(script.is_file(), "missing packaging script {script:?}");

    let tmp = TestDir::new("clientpkg");
    let out_dir = tmp.join("dist");
    let fmt = if cfg!(windows) { "zip" } else { "tar.gz" };

    let pkg = Command::new("python3")
        .arg(&script)
        .arg("--binary")
        .arg(&node_bin)
        .arg("--out-dir")
        .arg(&out_dir)
        .arg("--format")
        .arg(fmt)
        .current_dir(&ws)
        .output()
        .await
        .expect("run package_client.py");
    assert!(
        pkg.status.success(),
        "package_client.py failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pkg.stdout),
        String::from_utf8_lossy(&pkg.stderr)
    );

    // Locate the single archive in dist directory.
    let archives: Vec<PathBuf> = std::fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    assert_eq!(archives.len(), 1, "dist must contain exactly one archive");
    let archive = &archives[0];

    // Verify archive members programmatically and extract into an isolated directory.
    let extract_dir = tmp.join("extract");
    std::fs::create_dir_all(&extract_dir).unwrap();
    let py_code = r#"
import sys, tarfile, zipfile
arc, dest = sys.argv[1], sys.argv[2]
if arc.endswith('.zip'):
    with zipfile.ZipFile(arc) as z:
        names = z.namelist()
        assert names in (['undertow-node'], ['undertow-node.exe']), f'unexpected entries: {names}'
        z.extractall(dest)
else:
    with tarfile.open(arc, 'r:gz') as t:
        names = t.getnames()
        assert names == ['undertow-node'], f'unexpected entries: {names}'
        t.extractall(dest, filter='data') if 'filter' in __import__('inspect').signature(t.extractall).parameters else t.extractall(dest)
print('extracted ok')
"#;
    let unpack = Command::new("python3")
        .arg("-c")
        .arg(py_code)
        .arg(archive)
        .arg(&extract_dir)
        .output()
        .await
        .expect("extract archive");
    assert!(
        unpack.status.success(),
        "archive verification/extraction failed: {}",
        String::from_utf8_lossy(&unpack.stderr)
    );

    let entries: Vec<PathBuf> = std::fs::read_dir(&extract_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "extracted client directory must contain EXACTLY ONE file, found {entries:?}"
    );
    let bin_name = entries[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(bin_name == "undertow-node" || bin_name == "undertow-node.exe");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&entries[0]).unwrap().permissions().mode() & 0o777,
            0o755,
            "extracted client binary must be executable (0755)"
        );
    }

    // Also verify standalone mode works by running with cwd set to an isolated empty directory.
    let run_cwd = tmp.join("run_dir");
    std::fs::create_dir_all(&run_cwd).unwrap();
    let secret = "standalone-single-app-secret";

    // Start node binary as an active client connecting to our controller.
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let ctrl_addr = ctrl.local_addr().unwrap().to_string();

    let mut proc = Command::new(&entries[0])
        .arg("-c")
        .arg(&ctrl_addr)
        .arg("-s")
        .arg(secret)
        .current_dir(&run_cwd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn lone extracted client binary");

    timeout(
        Duration::from_secs(15),
        ctrl.wait_until_ready(Duration::from_secs(12)),
    )
    .await
    .expect("outer ready timeout")
    .expect("lone client binary connected and completed E2E handshake");

    assert_eq!(ctrl.topology_snapshot().len(), 1);

    // Forward live traffic through the single-file client to prove all runtime features are in-process.
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let uuid = ctrl.root_uuid().expect("root uuid");
    let fwd_local = ctrl
        .forward_start(&uuid, "127.0.0.1:0", &echo_addr.to_string())
        .await
        .expect("forward via standalone packaged client");

    let mut s = tokio::net::TcpStream::connect(fwd_local).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    s.write_all(b"single-app-package-ok").await.unwrap();
    let mut got = vec![0u8; b"single-app-package-ok".len()];
    timeout(Duration::from_secs(10), s.read_exact(&mut got))
        .await
        .expect("forward response timeout")
        .expect("forward response read");
    assert_eq!(got, b"single-app-package-ok");

    // Ensure client spawned zero helper processes by checking run_cwd stayed completely empty
    // (no extracted scripts, DLLs, or temp payload files written next to the executable).
    assert_eq!(
        std::fs::read_dir(&run_cwd).unwrap().count(),
        0,
        "standalone client must not drop sidecar files into its working directory"
    );

    proc.kill().await.ok();
    ctrl.shutdown();
}
