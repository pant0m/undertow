use std::io::{Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use undertow_core::utils::{utf8_to_gbk, GbkStreamDecoder};
use undertow_protocol::Message;

use crate::context::{NodeContext, NodeSessionKind};

fn shell_program_and_args() -> (&'static str, Vec<&'static str>) {
    if cfg!(windows) {
        (r"c:\windows\system32\cmd.exe", Vec::new())
    } else if Path::new("/bin/bash").exists() {
        ("/bin/bash", vec!["-i"])
    } else {
        ("/bin/sh", vec!["-i"])
    }
}

pub fn handle_shell_req(ctx: Arc<NodeContext>) {
    if ctx.config.sandbox.disable_shell {
        tokio::spawn(async move {
            let _ = ctx.send_to_controller(&Message::ShellRes { ok: 0 }).await;
        });
        return;
    }
    ctx.sessions.stop(NodeSessionKind::Shell);

    let (program, sh_args) = shell_program_and_args();
    let gbk = ctx.config.is_gbk();
    let (id, stdin_rx, cancel_rx) = ctx.sessions.start(NodeSessionKind::Shell);
    let (resize_tx, resize_rx) = watch::channel((80u16, 24u16));
    ctx.sessions
        .set_resize_tx(NodeSessionKind::Shell, id, resize_tx);

    tokio::spawn(async move {
        // Offload PTY creation (openpty/fork/exec or Windows ConPTY) to a blocking thread
        // so inbound frame routing never stalls; fall back to piped stdio in stripped containers.
        let pty_res = tokio::task::spawn_blocking(move || open_pty_shell(program, &sh_args)).await;
        match pty_res {
            Ok(Ok(pty)) => {
                run_pty_shell(ctx, id, pty, stdin_rx, cancel_rx, resize_rx, gbk).await;
                return;
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "PTY unavailable, falling back to piped shell");
            }
            Err(e) => {
                tracing::debug!(error = %e, "PTY spawn task aborted, falling back to piped shell");
            }
        }

        let (program, sh_args) = shell_program_and_args();
        let mut cmd = Command::new(program);
        cmd.args(&sh_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "failed to spawn shell process");
                let _ = ctx.send_to_controller(&Message::ShellRes { ok: 0 }).await;
                ctx.sessions.clear_if_current(NodeSessionKind::Shell, id);
                return;
            }
        };

        run_pipe_shell(ctx, id, child, stdin_rx, cancel_rx, gbk).await;
    });
}

enum PtyCmd {
    Input(Vec<u8>),
    Resize(u16, u16),
}

struct PtyShellHandle {
    master: Box<dyn MasterPty + Send>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

fn open_pty_shell(program: &str, sh_args: &[&str]) -> anyhow::Result<PtyShellHandle> {
    let pty_system = native_pty_system();
    let pair = pty_system.openpty(PtySize {
        rows: 24,
        cols: 80,
        pixel_width: 0,
        pixel_height: 0,
    })?;
    let mut cmd = CommandBuilder::new(program);
    for arg in sh_args {
        cmd.arg(*arg);
    }
    cmd.env("TERM", "xterm-256color");
    let child = pair.slave.spawn_command(cmd)?;
    drop(pair.slave);
    let reader = pair.master.try_clone_reader()?;
    let writer = pair.master.take_writer()?;
    Ok(PtyShellHandle {
        master: pair.master,
        reader,
        writer,
        child,
    })
}

async fn run_pty_shell(
    ctx: Arc<NodeContext>,
    id: u64,
    pty: PtyShellHandle,
    mut stdin_rx: mpsc::Receiver<Vec<u8>>,
    mut cancel_rx: watch::Receiver<bool>,
    mut resize_rx: watch::Receiver<(u16, u16)>,
    gbk: bool,
) {
    let _ = ctx.send_to_controller(&Message::ShellRes { ok: 1 }).await;

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let mut reader = pty.reader;
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Dedicated blocking task owns both PTY writer and master so neither write nor
    // ResizePseudoConsole/TIOCSWINSZ ever blocks Tokio async worker threads.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<PtyCmd>(64);
    let mut writer = pty.writer;
    let master = pty.master;
    let ctrl_task = tokio::task::spawn_blocking(move || {
        while let Some(cmd) = cmd_rx.blocking_recv() {
            match cmd {
                PtyCmd::Input(bytes) => {
                    if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                        break;
                    }
                }
                PtyCmd::Resize(cols, rows) => {
                    let _ = master.resize(PtySize {
                        rows,
                        cols,
                        pixel_width: 0,
                        pixel_height: 0,
                    });
                }
            }
        }
        drop(writer);
        master
    });

    let mut decoder = if gbk {
        Some(GbkStreamDecoder::new())
    } else {
        None
    };
    let mut notify_exit = false;

    loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                break;
            }
            Ok(()) = resize_rx.changed() => {
                let (cols, rows) = *resize_rx.borrow_and_update();
                let _ = cmd_tx.try_send(PtyCmd::Resize(cols, rows));
            }
            input = stdin_rx.recv() => {
                match input {
                    Some(bytes) => {
                        let payload = if gbk {
                            utf8_to_gbk(&String::from_utf8_lossy(&bytes))
                        } else {
                            bytes
                        };
                        if cmd_tx.send(PtyCmd::Input(payload)).await.is_err() {
                            notify_exit = true;
                            break;
                        }
                    }
                    None => break,
                }
            }
            chunk = out_rx.recv() => {
                match chunk {
                    Some(bytes) => {
                        let out_bytes = match decoder.as_mut() {
                            Some(dec) => dec.decode_chunk(&bytes, false).into_bytes(),
                            None => bytes,
                        };
                        if !out_bytes.is_empty()
                            && ctx.send_to_controller(&Message::ShellResult { result: out_bytes }).await.is_err()
                        {
                            break;
                        }
                    }
                    None => {
                        notify_exit = true;
                        break;
                    }
                }
            }
        }
    }

    // Drop out_rx FIRST so reader_task unblocks immediately if out_tx was full (prevents
    // Windows ConPTY ClosePseudoConsole deadlock). Drop cmd_tx next to retrieve master.
    drop(out_rx);
    drop(cmd_tx);
    let master_opt = ctrl_task.await.ok();
    let mut child = pty.child;
    let _ = tokio::task::spawn_blocking(move || {
        #[cfg(unix)]
        {
            if let Some(pid) = child.process_id() {
                if pid > 0 && pid != std::process::id() {
                    let pgid = nix::unistd::Pid::from_raw(pid as i32);
                    let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGHUP);
                    let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(master_opt);
    })
    .await;
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), reader_task).await;

    if notify_exit {
        if let Some(dec) = decoder.as_mut() {
            let tail = dec.decode_chunk(&[], true).into_bytes();
            if !tail.is_empty() {
                let _ = ctx
                    .send_to_controller(&Message::ShellResult { result: tail })
                    .await;
            }
        }
        let _ = ctx.send_to_controller(&Message::ShellExit { ok: 1 }).await;
    }

    ctx.sessions.clear_if_current(NodeSessionKind::Shell, id);
}

async fn run_pipe_shell(
    ctx: Arc<NodeContext>,
    id: u64,
    mut child: Child,
    mut stdin_rx: mpsc::Receiver<Vec<u8>>,
    mut cancel_rx: watch::Receiver<bool>,
    gbk: bool,
) {
    let _ = ctx.send_to_controller(&Message::ShellRes { ok: 1 }).await;

    let mut stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let r1 = spawn_pipe_reader(stdout, out_tx.clone());
    let r2 = spawn_pipe_reader(stderr, out_tx);
    let mut reader_handles = vec![r1, r2];

    let mut decoder = if gbk {
        Some(GbkStreamDecoder::new())
    } else {
        None
    };
    let mut notify_exit = false;

    loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                break;
            }
            input = stdin_rx.recv() => {
                match input {
                    Some(bytes) => {
                        let payload = if gbk {
                            utf8_to_gbk(&String::from_utf8_lossy(&bytes))
                        } else {
                            bytes
                        };
                        if stdin.write_all(&payload).await.is_err() || stdin.flush().await.is_err() {
                            notify_exit = true;
                            break;
                        }
                    }
                    None => break,
                }
            }
            chunk = out_rx.recv() => {
                match chunk {
                    Some(bytes) => {
                        let out_bytes = match decoder.as_mut() {
                            Some(dec) => dec.decode_chunk(&bytes, false).into_bytes(),
                            None => bytes,
                        };
                        if !out_bytes.is_empty()
                            && ctx.send_to_controller(&Message::ShellResult { result: out_bytes }).await.is_err()
                        {
                            break;
                        }
                    }
                    None => {
                        notify_exit = true;
                        break;
                    }
                }
            }
        }
    }

    for h in reader_handles.drain(..) {
        h.abort();
    }
    let _ = child.kill().await;
    let _ = child.wait().await;

    if notify_exit {
        if let Some(dec) = decoder.as_mut() {
            let tail = dec.decode_chunk(&[], true).into_bytes();
            if !tail.is_empty() {
                let _ = ctx
                    .send_to_controller(&Message::ShellResult { result: tail })
                    .await;
            }
        }
        let _ = ctx.send_to_controller(&Message::ShellExit { ok: 1 }).await;
    }

    ctx.sessions.clear_if_current(NodeSessionKind::Shell, id);
}

fn spawn_pipe_reader<R>(mut reader: R, tx: mpsc::Sender<Vec<u8>>) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

pub fn handle_shell_command(ctx: &Arc<NodeContext>, command: Vec<u8>) {
    ctx.sessions.send_input(NodeSessionKind::Shell, command);
}

pub fn handle_shell_exit(ctx: &Arc<NodeContext>) {
    ctx.sessions.stop(NodeSessionKind::Shell);
}

pub fn handle_shell_resize(ctx: &Arc<NodeContext>, cols: u16, rows: u16) {
    ctx.sessions.send_resize(NodeSessionKind::Shell, cols, rows);
}
