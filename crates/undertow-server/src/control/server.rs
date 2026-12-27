use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use anyhow::ensure;
use anyhow::{bail, Context, Result};
use tokio::io::WriteHalf;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, warn};
use undertow_core::normalize_bind_addr;
use undertow_transport::{passive_preauth, BoxStream};

use crate::app::Controller;
use crate::repl::{format_event, PromptRequest, ReplResult, ReplSession};

use super::encrypted::EncryptedControlStream;
use super::protocol::{read_client_frame, write_server_frame, ClientFrame, ServerFrame};

#[derive(Clone, Default)]
pub struct ControlEndpointConfig {
    pub unix_socket: Option<PathBuf>,
    pub tcp_addr: Option<String>,
    pub secret: String,
    pub admin_token: Option<String>,
}

impl std::fmt::Debug for ControlEndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlEndpointConfig")
            .field("unix_socket", &self.unix_socket)
            .field("tcp_addr", &self.tcp_addr)
            .field("secret", &"<redacted>")
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct ControlServerOptions {
    pub operators: Option<crate::operators::OperatorRegistry>,
}

pub struct ControlServer {
    unix_socket: Option<PathBuf>,
    tcp_local_addr: Option<SocketAddr>,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ControlServer {
    pub async fn start(controller: Controller, cfg: ControlEndpointConfig) -> Result<Self> {
        Self::start_with_options(controller, cfg, ControlServerOptions::default()).await
    }

    pub async fn start_with_options(
        controller: Controller,
        cfg: ControlEndpointConfig,
        options: ControlServerOptions,
    ) -> Result<Self> {
        #[cfg(not(unix))]
        if cfg.unix_socket.is_some() {
            bail!("Unix domain control sockets are only supported on Unix platforms; use --control-addr <ip:port>");
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        #[cfg(unix)]
        let mut bound_unix: Option<PathBuf> = None;
        #[cfg(not(unix))]
        let bound_unix: Option<PathBuf> = None;
        let mut bound_tcp: Option<SocketAddr> = None;

        #[cfg(unix)]
        if let Some(sock_path) = cfg.unix_socket {
            let listener = bind_secure_unix_socket(&sock_path).await?;
            bound_unix = Some(sock_path.clone());
            let ctrl_c = controller.clone();
            let mut rx_stop = stop_rx.clone();
            let ops_uds = options.operators.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = rx_stop.changed() => break,
                        r = listener.accept() => r,
                    };
                    match accepted {
                        Ok((stream, _)) => {
                            let c = ctrl_c.clone();
                            let s_rx = rx_stop.clone();
                            let o_uds = ops_uds.clone();
                            tokio::spawn(async move {
                                serve_control_stream(c, Box::new(stream), s_rx, o_uds, false).await;
                            });
                        }
                        Err(e) => {
                            debug!(error = %e, "control unix socket accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }));
        }

        if let Some(raw_tcp) = cfg.tcp_addr {
            let admin_token = cfg
                .admin_token
                .clone()
                .filter(|s| !s.trim().is_empty())
                .context(
                    "--control-addr TCP control requires an independent non-empty --admin-token (or --admin-token-file / UNDERTOW_ADMIN_TOKEN); it never falls back to -s/--secret",
                )?;
            let norm = normalize_bind_addr(&raw_tcp)
                .map_err(|_| anyhow::anyhow!("invalid --control-addr {raw_tcp:?}"))?;
            let pre_check: SocketAddr = norm
                .parse()
                .with_context(|| format!("invalid --control-addr {norm}"))?;

            let listener = TcpListener::bind(pre_check)
                .await
                .with_context(|| format!("failed to bind --control-addr {pre_check}"))?;
            let local_addr = listener.local_addr()?;
            bound_tcp = Some(local_addr);

            let ctrl_c = controller.clone();
            let conn_sem = Arc::new(Semaphore::new(64));
            let mut rx_stop = stop_rx.clone();
            let ops_tcp = options.operators.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = rx_stop.changed() => break,
                        r = listener.accept() => r,
                    };
                    match accepted {
                        Ok((mut tcp, peer)) => {
                            let _ = tcp.set_nodelay(true);
                            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                                continue;
                            };
                            let c = ctrl_c.clone();
                            let token = admin_token.clone();
                            let s_rx = rx_stop.clone();
                            let o_tcp = ops_tcp.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                match passive_preauth(&mut tcp, &token).await {
                                    Ok(outcome) => {
                                        c.audit_event(
                                            crate::audit::AuditEvent::new(
                                                crate::audit::AuditAction::ControlAccessAccepted,
                                                crate::audit::AuditOutcome::Success,
                                            )
                                            .with_subject(peer.to_string()),
                                        );
                                        let stream = EncryptedControlStream::new(
                                            tcp,
                                            outcome.sealer,
                                            outcome.opener,
                                        );
                                        let req_login = o_tcp.is_some();
                                        serve_control_stream(c, Box::new(stream), s_rx, o_tcp, req_login).await;
                                    }
                                    Err(e) => {
                                        c.audit_event(
                                            crate::audit::AuditEvent::new(
                                                crate::audit::AuditAction::ControlAccessRejected,
                                                crate::audit::AuditOutcome::Denied,
                                            )
                                            .with_subject(peer.to_string())
                                            .with_detail("admin_token_handshake_failed"),
                                        );
                                        warn!(%peer, error = %e, "rejected unauthorized TCP control client");
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            debug!(error = %e, "control TCP listener accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }));
        }

        Ok(Self {
            unix_socket: bound_unix,
            tcp_local_addr: bound_tcp,
            stop_tx,
            tasks,
        })
    }

    pub fn unix_socket_path(&self) -> Option<&Path> {
        self.unix_socket.as_deref()
    }

    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_local_addr
    }

    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        for h in self.tasks.drain(..) {
            h.abort();
            let _ = h.await;
        }
        #[cfg(unix)]
        if let Some(path) = self.unix_socket.take() {
            cleanup_socket_file(&path);
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        for h in &self.tasks {
            h.abort();
        }
        #[cfg(unix)]
        if let Some(path) = self.unix_socket.take() {
            cleanup_socket_file(&path);
        }
    }
}

#[cfg(unix)]
fn cleanup_socket_file(path: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
async fn bind_secure_unix_socket(path: &Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    ensure!(
        path.as_os_str().len() <= 102,
        "Unix control socket path {} is too long ({} bytes; OS SUN_LEN limit is ~104 bytes)",
        path.display(),
        path.as_os_str().len()
    );

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create socket directory {}", parent.display())
            })?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("failed to chmod 0700 {}", parent.display()))?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.file_type().is_socket(),
            "refusing to overwrite non-socket file at {}",
            path.display()
        );
        if let Ok(Ok(_live)) = timeout(
            Duration::from_millis(500),
            tokio::net::UnixStream::connect(path),
        )
        .await
        {
            bail!(
                "another undertow-server daemon is already listening on {}",
                path.display()
            );
        }
        std::fs::remove_file(path)
            .with_context(|| format!("failed to remove stale socket {}", path.display()))?;
    }

    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("failed to bind Unix control socket {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod 0600 {}", path.display()))?;
    Ok(listener)
}

async fn send_frame_locked(
    wr: &Arc<AsyncMutex<WriteHalf<BoxStream>>>,
    frame: &ServerFrame,
) -> Result<()> {
    let mut guard = wr.lock().await;
    write_server_frame(&mut *guard, frame).await
}

fn current_node_ids(controller: &Controller) -> Vec<usize> {
    controller
        .topology_snapshot()
        .iter_nodes()
        .map(|n| n.id_num)
        .collect()
}

async fn serve_control_stream(
    controller: Controller,
    stream: BoxStream,
    mut server_stop_rx: watch::Receiver<bool>,
    operators: Option<crate::operators::OperatorRegistry>,
    require_login: bool,
) {
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = Arc::new(AsyncMutex::new(wr));

    let color = match timeout(Duration::from_secs(10), read_client_frame(&mut rd)).await {
        Ok(Ok(Some(ClientFrame::Hello { color }))) => color,
        _ => return,
    };

    let (prompt_tx, mut prompt_rx) = mpsc::channel::<PromptRequest>(16);
    let mut session = ReplSession::new(controller.clone());
    session.set_attached_mode(true);
    session.set_operator_registry(operators);
    session.set_require_operator_login(require_login);
    if !require_login {
        session.set_operator(crate::operators::OperatorIdentity {
            name: "uds-owner".to_string(),
            role: crate::operators::OperatorRole::Admin,
        });
    }
    session.set_color(color);
    session.set_prompt_channel(prompt_tx);

    let welcome = ServerFrame::Welcome {
        prompt: session.prompt(),
        selected_node: session.selected_node(),
        in_session: session.is_in_session_mode(),
        node_ids: current_node_ids(&controller),
    };
    if send_frame_locked(&wr, &welcome).await.is_err() {
        return;
    }

    let shared_session = Arc::new(AsyncMutex::new(session));
    let stop_ev = Arc::new(Notify::new());
    let stop_ev_bg = stop_ev.clone();
    let mut ev_rx = controller.subscribe_events();
    let wr_ev = wr.clone();

    let ev_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_ev_bg.notified() => break,
                res = ev_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            if let Some(text) = format_event(&ev) {
                                if send_frame_locked(
                                    &wr_ev,
                                    &ServerFrame::AsyncLines { lines: vec![text] },
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    });

    loop {
        let notify_opt = shared_session.lock().await.session_notify();
        let incoming = tokio::select! {
            biased;
            _ = server_stop_rx.changed() => break,
            frame_res = read_client_frame(&mut rd) => frame_res,
            _ = async {
                match &notify_opt {
                    Some(n) => n.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let extra = {
                    let mut s = shared_session.lock().await;
                    let v = s.drain_session_output();
                    s.cleanup_finished_session().await;
                    v
                };
                if !extra.is_empty()
                    && send_frame_locked(&wr, &ServerFrame::AsyncLines { lines: extra })
                        .await
                        .is_err()
                {
                    break;
                }
                continue;
            }
        };

        let Some(frame) = (match incoming {
            Ok(v) => v,
            Err(_) => break,
        }) else {
            break;
        };

        match frame {
            ClientFrame::Hello { color: new_color } => {
                shared_session.lock().await.set_color(new_color);
            }
            ClientFrame::PromptReply { .. } => {}
            ClientFrame::ExecuteLine { line } => {
                let sess_c = shared_session.clone();
                let mut cmd_task = tokio::spawn(async move {
                    let mut s = sess_c.lock().await;
                    s.execute(&line).await
                });

                let mut io_broken = false;
                let mut prompt_open = true;
                let mut res = loop {
                    tokio::select! {
                        joined = &mut cmd_task => {
                            break joined.unwrap_or_else(|_| ReplResult::failed_task());
                        }
                        maybe_req = prompt_rx.recv(), if prompt_open => {
                            match maybe_req {
                                Some(req) => {
                                    let req_frame = ServerFrame::PromptReq {
                                        pre_lines: req.pre_lines,
                                        prompt: req.prompt,
                                    };
                                    if send_frame_locked(&wr, &req_frame).await.is_err() {
                                        let _ = req.reply.send(None);
                                        io_broken = true;
                                    } else {
                                        let ans = match read_client_frame(&mut rd).await {
                                            Ok(Some(ClientFrame::PromptReply { answer })) => answer,
                                            _ => {
                                                io_broken = true;
                                                None
                                            }
                                        };
                                        let _ = req.reply.send(ans);
                                    }
                                }
                                None => prompt_open = false,
                            }
                        }
                    }
                };
                if io_broken {
                    break;
                }

                let (extra, prompt, selected_node, in_session) = {
                    let mut s = shared_session.lock().await;
                    let lines = s.drain_session_output();
                    s.cleanup_finished_session().await;
                    (lines, s.prompt(), s.selected_node(), s.is_in_session_mode())
                };
                res.lines.extend(extra);
                let done = ServerFrame::CommandDone {
                    lines: res.lines,
                    ok: res.ok,
                    exit: res.exit,
                    server_shutdown: res.server_shutdown,
                    prompt,
                    selected_node,
                    in_session,
                    node_ids: current_node_ids(&controller),
                };
                if send_frame_locked(&wr, &done).await.is_err() || res.exit {
                    break;
                }
            }
            ClientFrame::Interrupt => {
                let (lines, prompt, selected_node, in_session) = {
                    let mut s = shared_session.lock().await;
                    let lines = if s.is_in_session_mode() {
                        s.leave_active_session().await
                    } else {
                        let msg = "[*] Use 'detach' (or 'exit') to detach console, 'shutdown-server' to stop daemon, or 'back' to return to main panel";
                        if color {
                            vec![format!("\x1b[33m{msg}\x1b[0m")]
                        } else {
                            vec![msg.to_string()]
                        }
                    };
                    (lines, s.prompt(), s.selected_node(), s.is_in_session_mode())
                };
                let done = ServerFrame::CommandDone {
                    lines,
                    ok: true,
                    exit: false,
                    server_shutdown: false,
                    prompt,
                    selected_node,
                    in_session,
                    node_ids: current_node_ids(&controller),
                };
                if send_frame_locked(&wr, &done).await.is_err() {
                    break;
                }
            }
            ClientFrame::Eof => {
                let (lines, exit, prompt, selected_node, in_session) = {
                    let mut s = shared_session.lock().await;
                    if s.is_in_session_mode() {
                        let lines = s.leave_active_session().await;
                        (
                            lines,
                            false,
                            s.prompt(),
                            s.selected_node(),
                            s.is_in_session_mode(),
                        )
                    } else {
                        let d = ReplResult::detach();
                        (
                            d.lines,
                            true,
                            s.prompt(),
                            s.selected_node(),
                            s.is_in_session_mode(),
                        )
                    }
                };
                let done = ServerFrame::CommandDone {
                    lines,
                    ok: true,
                    exit,
                    server_shutdown: false,
                    prompt,
                    selected_node,
                    in_session,
                    node_ids: current_node_ids(&controller),
                };
                let _ = send_frame_locked(&wr, &done).await;
                if exit {
                    break;
                }
            }
        }
    }

    stop_ev.notify_waiters();
    ev_task.abort();
    let mut s = shared_session.lock().await;
    let _ = s.leave_active_session().await;
}
