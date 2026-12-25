use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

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
    } else if cfg!(any(target_arch = "x86_64", target_arch = "x86"))
        && Path::new("/bin/bash").exists()
    {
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
            tokio::spawn(async move {
                let _ = ctx.send_to_controller(&Message::ShellRes { ok: 0 }).await;
            });
            return;
        }
    };

    let (id, stdin_rx, cancel_rx) = ctx.sessions.start(NodeSessionKind::Shell);

    let gbk = ctx.config.is_gbk();
    tokio::spawn(async move {
        run_shell(ctx.clone(), id, child, stdin_rx, cancel_rx, gbk).await;
    });
}

async fn run_shell(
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

pub fn handle_shell_resize(_ctx: &Arc<NodeContext>, _cols: u16, _rows: u16) {}
