use std::sync::Arc;
use std::time::Duration;

use russh::{ChannelMsg, Disconnect, Pty};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use undertow_protocol::Message;

use crate::context::{NodeContext, NodeSessionKind};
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
    if ctx.config.sandbox.disable_ssh {
        tokio::spawn(async move {
            let _ = ctx.send_to_controller(&Message::SSHRes { ok: 0 }).await;
        });
        return;
    }
    let (id, stdin_rx, cancel_rx) = ctx.sessions.start(NodeSessionKind::Ssh);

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
    let target_addrs = ctx.config.sandbox.resolve_permitted_target(&addr).await;
    let result = tokio::select! {
        _ = cancel_rx.changed() => {
            ctx.sessions.clear_if_current(NodeSessionKind::Ssh, id);
            return;
        }
        r = async {
            match &target_addrs {
                Ok(addrs) => {
                    establish_ssh_shell(addrs, method, &username, &password, &certificate).await
                }
                Err(_) => Err("target prohibited by node sandbox policy".to_string()),
            }
        } => r,
    };

    if !ctx.sessions.is_current(NodeSessionKind::Ssh, id) {
        return;
    }

    let (handle, stream) = match result {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(%addr, error = %e, "ssh session connect failed");
            if ctx.sessions.is_current(NodeSessionKind::Ssh, id) {
                ctx.sessions.clear_if_current(NodeSessionKind::Ssh, id);
                let _ = ctx.send_to_controller(&Message::SSHRes { ok: 0 }).await;
            }
            return;
        }
    };

    if ctx
        .send_to_controller(&Message::SSHRes { ok: 1 })
        .await
        .is_err()
    {
        ctx.sessions.clear_if_current(NodeSessionKind::Ssh, id);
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
    ctx.sessions.clear_if_current(NodeSessionKind::Ssh, id);
}

async fn establish_ssh_shell(
    addrs: &[std::net::SocketAddr],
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
    let handle = connect_ssh_client(addrs, method, username, password, certificate).await?;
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
    ctx.sessions.send_input(NodeSessionKind::Ssh, command);
}

pub fn handle_ssh_exit(ctx: &Arc<NodeContext>) {
    ctx.sessions.stop(NodeSessionKind::Ssh);
}
