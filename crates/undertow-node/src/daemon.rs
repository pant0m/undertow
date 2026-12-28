//! Background daemon primitives: re-exec detach, PID flock single-instance,
//! readiness handoff, status/stop with target verification, and cleanup.
//!
//! Zero `unsafe` in this crate:
//! - `std::process::CommandExt::process_group(0)` places child in a new process group;
//! - `rustix::process::setsid()` detaches child into a new session;
//! - `rustix::fs::flock` provides kernel-enforced single-instance locks;
//! - `nix::sys::signal::kill(pid, Option<Signal>)` sends signals / signal-0 probes.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use rustix::fs::{flock, FlockOperation};
use undertow_transport::write_private_file;

pub struct DaemonLock {
    pub pid_file: PathBuf,
    file: File,
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = flock(&self.file, FlockOperation::Unlock);
        }
        let _ = &self.file;
        let _ = std::fs::remove_file(&self.pid_file);
    }
}

pub fn default_pid_file(
    pid_file: Option<&Path>,
    id_file: Option<&Path>,
    config_file: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = pid_file {
        return Some(p.to_path_buf());
    }
    for anchor in [id_file, config_file].into_iter().flatten() {
        if let Some(dir) = anchor.parent().filter(|d| !d.as_os_str().is_empty()) {
            return Some(dir.join("node.pid"));
        }
    }
    None
}

pub fn default_log_file(pid_file: Option<&Path>, log_file: Option<&Path>) -> Option<PathBuf> {
    if let Some(l) = log_file {
        return Some(l.to_path_buf());
    }
    pid_file
        .and_then(|p| p.parent())
        .map(|d| d.join("node.log"))
}

#[cfg(unix)]
fn open_pid_file_no_symlink(path: &Path, truncate: bool) -> Result<File, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink pid file {}", path.display()));
        }
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create pid dir {} failed: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    if truncate {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open pid file {} failed: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Acquires an exclusive non-blocking flock on `pid_file` and writes current PID.
pub fn acquire_pid_lock(pid_file: &Path) -> Result<DaemonLock, String> {
    #[cfg(unix)]
    {
        let mut file = open_pid_file_no_symlink(pid_file, true)?;
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| {
            format!(
                "another daemon instance already holds {}",
                pid_file.display()
            )
        })?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        file.set_len(0).map_err(|e| e.to_string())?;
        writeln!(file, "{}", std::process::id()).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(DaemonLock {
            pid_file: pid_file.to_path_buf(),
            file,
        })
    }
    #[cfg(not(unix))]
    {
        if pid_file.exists() {
            let stale = match read_pid_from_file(pid_file) {
                Some(old_pid) => !process_alive(old_pid),
                None => true,
            };
            if stale {
                let _ = std::fs::remove_file(pid_file);
            } else {
                return Err(format!(
                    "pid file {} indicates another active pid",
                    pid_file.display()
                ));
            }
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(pid_file)
            .map_err(|e| format!("pid lock create failed (already running?): {e}"))?;
        writeln!(f, "{}", std::process::id()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        Ok(DaemonLock {
            pid_file: pid_file.to_path_buf(),
            file: f,
        })
    }
}

pub fn write_ready_file(ready_file: Option<&Path>, message: &str) {
    if let Some(p) = ready_file {
        let _ = write_private_file(p, message.as_bytes());
    }
}

/// Detaches the current process into a new session on Unix (call once before Tokio threads).
pub fn detach_session() {
    #[cfg(unix)]
    {
        let _ = rustix::process::setsid();
    }
}

fn forbidden_secret_argv(raw_args: &[String]) -> Option<&'static str> {
    let found = raw_args.iter().any(|a| {
        let name = a.split('=').next().unwrap_or("");
        matches!(name, "-s" | "--secret" | "--socks5-proxyp")
    });
    if found {
        Some("plaintext secret/password flags on argv are forbidden in --daemon mode; use --secret-file or TOML secret_file")
    } else {
        None
    }
}

fn strip_args_for_child(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut skip_next = false;
    for a in raw {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--daemon" {
            continue;
        }
        if a == "--daemon-ready-file" {
            skip_next = true;
            continue;
        }
        if a.starts_with("--daemon-ready-file=") || a.starts_with("--daemon=") {
            continue;
        }
        out.push(a.clone());
    }
    out
}

/// Parent-side self re-exec into background daemon child. Waits for child readiness
/// handshake file; returns child PID on success, or detailed error string on failure.
pub fn spawn_daemon_child(
    raw_args: Vec<String>,
    pid_file: &Path,
    log_file: Option<&Path>,
) -> Result<u32, String> {
    if let Some(msg) = forbidden_secret_argv(&raw_args) {
        return Err(msg.to_string());
    }

    // Quick preflight lock check so callers get immediate "already running" error.
    #[cfg(unix)]
    {
        let f = open_pid_file_no_symlink(pid_file, false)?;
        if flock(&f, FlockOperation::NonBlockingLockExclusive).is_err() {
            return Err(format!(
                "node daemon already running (lock held on {})",
                pid_file.display()
            ));
        }
        let _ = flock(&f, FlockOperation::Unlock);
    }
    #[cfg(not(unix))]
    {
        if daemon_status(pid_file).running {
            return Err(format!(
                "node daemon already running on {}",
                pid_file.display()
            ));
        }
    }

    let ready_file = pid_file.with_extension(format!("start.{}", std::process::id()));
    let _ = std::fs::remove_file(&ready_file);

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let mut child_args = strip_args_for_child(&raw_args);
    // Strip argv[0].
    if !child_args.is_empty() {
        child_args.remove(0);
    }
    child_args.push("--daemon-child".to_string());
    child_args.push("--daemon-ready-file".to_string());
    child_args.push(ready_file.to_string_lossy().into_owned());

    // Redirect child's stdio: log file (if given) or /dev/null, stdin always /dev/null.
    let (out_stdio, err_stdio) = if let Some(lp) = log_file {
        if let Some(dir) = lp.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let f1 = OpenOptions::new()
            .create(true)
            .append(true)
            .open(lp)
            .map_err(|e| format!("open log file {} failed: {e}", lp.display()))?;
        let f2 = f1.try_clone().map_err(|e| e.to_string())?;
        (Stdio::from(f1), Stdio::from(f2))
    } else {
        (Stdio::null(), Stdio::null())
    };

    let mut cmd = Command::new(exe);
    cmd.args(&child_args)
        .stdin(Stdio::null())
        .stdout(out_stdio)
        .stderr(err_stdio);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn daemon child: {e}"))?;
    let expected_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = std::fs::read_to_string(&ready_file) {
            let _ = std::fs::remove_file(&ready_file);
            if let Some(pid_str) = text.strip_prefix("ok:") {
                if pid_str.trim() == expected_pid.to_string() {
                    return Ok(expected_pid);
                }
                return Err(format!("daemon child PID mismatch: {}", text.trim()));
            }
            let msg = text
                .strip_prefix("err:")
                .unwrap_or("unknown startup error")
                .to_string();
            let _ = child.wait();
            return Err(msg);
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                let err_text = std::fs::read_to_string(&ready_file).unwrap_or_default();
                let _ = std::fs::remove_file(&ready_file);
                return Err(format!(
                    "daemon child exited prematurely ({status}); {err_text}"
                ));
            }
            Ok(None) => {}
            Err(e) => return Err(format!("poll daemon child failed: {e}")),
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&ready_file);
            return Err("daemon child did not signal readiness within 10s".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[derive(Debug, Clone)]
pub struct StatusReport {
    pub running: bool,
    pub pid: Option<u32>,
    pub message: String,
}

pub fn read_pid_from_file(path: &Path) -> Option<u32> {
    let mut f = File::open(path).ok()?;
    let mut s = String::new();
    f.read_to_string(&mut s).ok()?;
    s.trim().parse::<u32>().ok()
}

pub fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        use nix::sys::signal::kill;
        use nix::unistd::Pid;
        match kill(Pid::from_raw(pid as i32), None) {
            Ok(()) => true,
            Err(nix::errno::Errno::EPERM) => true,
            Err(_) => false,
        }
    }
    #[cfg(windows)]
    {
        windows_process_info(pid)
            .map(|img| {
                let cur = std::env::current_exe()
                    .ok()
                    .and_then(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_ascii_lowercase())
                    })
                    .unwrap_or_default();
                img.to_ascii_lowercase() == cur
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

pub fn is_zombie(pid: u32) -> bool {
    let _ = pid;
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(rp) = stat.rfind(')') {
                let after = stat[rp + 1..].trim_start();
                return after.starts_with('Z');
            }
        }
    }
    false
}

pub fn process_command_line(pid: u32) -> Option<String> {
    #[cfg(not(unix))]
    let _ = pid;
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) {
            if !raw.is_empty() {
                let s: String = raw
                    .split(|b| *b == 0)
                    .filter(|p| !p.is_empty())
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    #[cfg(unix)]
    let out = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .ok()?;
    #[cfg(unix)]
    {
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(windows)]
fn windows_process_info(pid: u32) -> Option<String> {
    let out = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().find(|l| l.starts_with('"'))?;
    let img = first.split(',').next()?.trim_matches('"').to_string();
    if img.is_empty() || img.starts_with("INFO:") {
        None
    } else {
        Some(img)
    }
}

/// Verifies a PID belongs to one of our detached daemon child processes before signalling it.
pub fn is_our_daemon_process(pid: u32) -> bool {
    if !is_our_daemon_image_check(pid) {
        return false;
    }
    #[cfg(unix)]
    {
        match process_command_line(pid) {
            Some(cmd) => cmd.contains("--daemon-child"),
            None => false,
        }
    }
    #[cfg(windows)]
    {
        true
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn is_our_daemon_image_check(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() || !process_alive(pid) || is_zombie(pid) {
        return false;
    }
    true
}

pub fn daemon_status(pid_file: &Path) -> StatusReport {
    let Some(pid) = read_pid_from_file(pid_file) else {
        return StatusReport {
            running: false,
            pid: None,
            message: "stopped (no pid file or invalid pid)".into(),
        };
    };
    let running = is_our_daemon_process(pid);
    if running {
        StatusReport {
            running: true,
            pid: Some(pid),
            message: format!("running (pid {pid})"),
        }
    } else {
        StatusReport {
            running: false,
            pid: Some(pid),
            message: format!("stopped (stale pid file {pid})"),
        }
    }
}

pub fn stop_daemon(pid_file: &Path, grace_secs: u64) -> Result<String, String> {
    #[cfg(not(unix))]
    let _ = grace_secs;
    let st = daemon_status(pid_file);
    let Some(pid) = st.pid else {
        return Ok("not running (no pid file)".into());
    };
    if !st.running {
        let _ = std::fs::remove_file(pid_file);
        return Ok(format!("not running (removed stale pid file for {pid})"));
    }

    #[cfg(unix)]
    {
        use nix::sys::signal::{kill, Signal};
        use nix::unistd::Pid;
        kill(Pid::from_raw(pid as i32), Some(Signal::SIGTERM))
            .map_err(|e| format!("SIGTERM to pid {pid} failed: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(grace_secs.max(1));
        while Instant::now() < deadline {
            if !is_our_daemon_process(pid) || is_zombie(pid) || !process_alive(pid) {
                let _ = std::fs::remove_file(pid_file);
                return Ok(format!("stopped daemon pid {pid} cleanly"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Escalate to SIGKILL if still alive after grace period.
        let _ = kill(Pid::from_raw(pid as i32), Some(Signal::SIGKILL));
        std::thread::sleep(Duration::from_millis(200));
        let _ = std::fs::remove_file(pid_file);
        Ok(format!("forced SIGKILL on unresponsive daemon pid {pid}"))
    }
    #[cfg(windows)]
    {
        let status = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T"])
            .output()
            .map_err(|e| format!("taskkill failed: {e}"))?;
        if !status.status.success() {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .output();
        }
        std::thread::sleep(Duration::from_millis(300));
        let _ = std::fs::remove_file(pid_file);
        Ok(format!("stopped daemon pid {pid} via taskkill"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = grace_secs;
        Err("stopping daemons is unsupported on this platform".into())
    }
}

pub fn cleanup_files(
    pid_file: &Path,
    log_file: Option<&Path>,
    state_file: Option<&Path>,
    id_file: Option<&Path>,
    bundle_file: Option<&Path>,
    cleanup_secrets: bool,
) -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = vec![pid_file.to_path_buf(), pid_file.with_extension("start")];
    if let Some(sf) = state_file {
        targets.push(sf.to_path_buf());
    }
    if let Some(lp) = log_file {
        for idx in 0..=16 {
            targets.push(if idx == 0 {
                lp.to_path_buf()
            } else {
                let mut os = lp.as_os_str().to_os_string();
                os.push(format!(".{idx}"));
                PathBuf::from(os)
            });
        }
    }
    if cleanup_secrets {
        for extra in [id_file, bundle_file].into_iter().flatten() {
            targets.push(extra.to_path_buf());
        }
    }

    let mut removed = Vec::new();
    for p in targets {
        if p.exists() && std::fs::remove_file(&p).is_ok() {
            removed.push(p);
        }
    }
    removed
}
