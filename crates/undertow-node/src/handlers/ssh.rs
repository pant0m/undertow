use std::sync::Arc;
use std::time::Duration;

use russh::{ChannelMsg, Disconnect, Pty};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use undertow_protocol::Message;

use crate::context::{InteractiveSessionEntry, NodeContext};
use crate::handlers::ssh_tunnel::connect_ssh_client;

const SSH_SETUP_TIMEOUT: Duration = Duration::from_secs(10);

pub fn handle_ssh_req(
    ctx: Arc<NodeContext>,
    method: u16,
    addr: String,
    username: String,
    password: String,
    certificate: Vec<u8>,
) {
    if let Some(old) = ctx.ssh_session.lock().unwrap().take() {
        let _ = old.cancel_tx.send_replace(true);
    }

    let id = ctx
        .next_session_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>(256);
    let (cancel_tx, cancel_rx) = watch::channel(false);

    ctx.ssh_session
        .lock()
        .unwrap()
        .replace(InteractiveSessionEntry {
            id,
            stdin_tx,
            cancel_tx,
        });

    tokio::spawn(async move {
        run_ssh(
            ctx,
            id,
            method,
            addr,
            username,
            password,
            certificate,
            stdin_rx,
            cancel_rx,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_ssh(
    ctx: Arc<NodeContext>,
    id: u64,
    method: u16,
    addr: String,
    username: String,
    password: String,
    certificate: Vec<u8>,
    mut stdin_rx: mpsc::Receiver<Vec<u8>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let result = establish_ssh_shell(&addr, method, &username, &password, &certificate).await;

    let (handle, stream) = match result {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(%addr, error = %e, "ssh session connect failed");
            clear_ssh_slot_if_current(&ctx, id);
            let _ = ctx.send_to_controller(&Message::SSHRes { ok: 0 }).await;
            return;
        }
    };

    if ctx
        .send_to_controller(&Message::SSHRes { ok: 1 })
        .await
        .is_err()
    {
        clear_ssh_slot_if_current(&ctx, id);
        return;
    }

    let (mut r, mut w) = tokio::io::split(stream);
    let mut buf = vec![0u8; 4096];
    let mut notify_exit = false;

    loop {
        tokio::select! {
            _ = cancel_rx.changed() => break,
            input = stdin_rx.recv() => {
                match input {
                    Some(bytes) => {
                        if w.write_all(&bytes).await.is_err() || w.flush().await.is_err() {
                            notify_exit = true;
                            break;
                        }
                    }
                    None => break,
                }
            }
            n = r.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => {
                        notify_exit = true;
                        break;
                    }
                    Ok(n) => {
                        if ctx.send_to_controller(&Message::SSHResult { result: buf[..n].to_vec() }).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    drop(w);
    drop(r);
    let _ = timeout(
        Duration::from_secs(2),
        handle.disconnect(Disconnect::ByApplication, "session closed", "en"),
    )
    .await;

    if notify_exit {
        let _ = ctx.send_to_controller(&Message::SSHExit { ok: 1 }).await;
    }
    clear_ssh_slot_if_current(&ctx, id);
}

fn clear_ssh_slot_if_current(ctx: &Arc<NodeContext>, id: u64) {
    let mut slot = ctx.ssh_session.lock().unwrap();
    if slot.as_ref().is_some_and(|e| e.id == id) {
        *slot = None;
    }
}

async fn establish_ssh_shell(
    addr: &str,
    method: u16,
    username: &str,
    password: &str,
    certificate: &[u8],
) -> Result<
    (
        russh::client::Handle<crate::handlers::ssh_tunnel::SshClientHandler>,
        russh::ChannelStream<russh::client::Msg>,
    ),
    String,
> {
    let handle = connect_ssh_client(addr, method, username, password, certificate).await?;
    let mut channel = timeout(SSH_SETUP_TIMEOUT, handle.channel_open_session())
        .await
        .map_err(|_| "ssh channel open timed out".to_string())?
        .map_err(|e| format!("ssh channel open failed: {e}"))?;

    let term = if cfg!(windows) {
        ""
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "xterm"
    };
    let modes = [
        (Pty::ECHO, 1),
        (Pty::TTY_OP_ISPEED, 14400),
        (Pty::TTY_OP_OSPEED, 14400),
    ];

    timeout(
        SSH_SETUP_TIMEOUT,
        channel.request_pty(true, term, 80, 25, 0, 0, &modes),
    )
    .await
    .map_err(|_| "ssh pty request timed out".to_string())?
    .map_err(|e| format!("ssh pty request failed: {e}"))?;
    if !wait_request_reply(&mut channel).await {
        return Err("ssh pty request rejected".into());
    }

    timeout(SSH_SETUP_TIMEOUT, channel.request_shell(true))
        .await
        .map_err(|_| "ssh shell request timed out".to_string())?
        .map_err(|e| format!("ssh shell request failed: {e}"))?;
    if !wait_request_reply(&mut channel).await {
        return Err("ssh shell request rejected".into());
    }

    Ok((handle, channel.into_stream()))
}

async fn wait_request_reply(channel: &mut russh::Channel<russh::client::Msg>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, channel.wait()).await {
            Ok(Some(ChannelMsg::Success)) => return true,
            Ok(Some(ChannelMsg::Failure)) | Ok(None) => return false,
            Ok(Some(_)) => continue,
            Err(_) => return true,
        }
    }
}

pub fn handle_ssh_command(ctx: &Arc<NodeContext>, command: Vec<u8>) {
    let tx = ctx
        .ssh_session
        .lock()
        .unwrap()
        .as_ref()
        .map(|e| e.stdin_tx.clone());
    if let Some(tx) = tx {
        if let Err(e) = tx.try_send(command) {
            tracing::debug!(error = %e, "ssh stdin queue full or closed");
        }
    }
}

pub fn handle_ssh_exit(ctx: &Arc<NodeContext>) {
    if let Some(entry) = ctx.ssh_session.lock().unwrap().take() {
        let _ = entry.cancel_tx.send_replace(true);
    }
}
