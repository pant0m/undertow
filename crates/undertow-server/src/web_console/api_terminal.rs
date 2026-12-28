//! Independent `--web-allow-exec` gated WebSocket interactive Shell / SSH terminal.
//!
//! Security properties:
//! - Route is ONLY mounted when `--web-manage --web-allow-exec` is explicitly enabled;
//! - Enforces locked A3: named `admin` ONLY, plus strict Host + Origin (CSWSH defense) + valid session;
//! - Checks unified `Controller::is_node_session_active` so REPL / `attach` sessions are NEVER silently hijacked;
//! - Re-validates operator session/revision every 10s and closes immediately on logout/demotion/expiry;
//! - Records ONLY session open/close metadata in `audit.jsonl` (NEVER terminal stdin/stdout/passwords).

use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::session::{InteractiveSessionHandle, SessionEvent};
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

#[derive(Debug, Deserialize)]
pub struct TerminalQuery {
    #[serde(default = "default_shell")]
    pub kind: String,
}

fn default_shell() -> String {
    "shell".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientTermMsg {
    Input {
        data: String,
    },
    SshStart {
        addr: String,
        username: String,
        #[serde(default)]
        password: String,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    Close,
}

pub async fn ws_node_terminal(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Query(query): Query<TerminalQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let principal = st.authenticate_exec(&headers)?;
    if st.controller.is_node_session_active(&node_id) {
        return Err(ApiError::conflict(
            "session_busy",
            "这台设备已有本机 REPL/attach 或其他终端会话，本次未静默接管。",
        ));
    }
    let kind = if query.kind.eq_ignore_ascii_case("ssh") {
        "ssh"
    } else {
        "shell"
    };
    let cookie_sid = st.extract_cookie_sid(&headers);
    let actor = principal.actor.clone();
    let role = principal.role;
    let auth_rev = principal.auth_revision;

    Ok(ws
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            handle_terminal_ws(socket, st, node_id, kind, cookie_sid, actor, role, auth_rev).await;
        }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_terminal_ws(
    socket: WebSocket,
    st: SharedWebState,
    node_id: String,
    kind: &'static str,
    cookie_sid: Option<String>,
    actor: String,
    role: crate::operators::OperatorRole,
    auth_rev: u64,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let session: InteractiveSessionHandle = if kind == "shell" {
        match st.controller.shell_start(&node_id).await {
            Ok(h) => h,
            Err(e) => {
                let _ = ws_tx
                    .send(WsMessage::Text(
                        json!({"type":"error","message": e.to_string()})
                            .to_string()
                            .into(),
                    ))
                    .await;
                return;
            }
        }
    } else {
        let _ = ws_tx
            .send(WsMessage::Text(
                json!({"type":"await_ssh_auth","node_id": node_id})
                    .to_string()
                    .into(),
            ))
            .await;
        let Some(Ok(WsMessage::Text(first))) =
            tokio::time::timeout(Duration::from_secs(120), ws_rx.next())
                .await
                .ok()
                .flatten()
        else {
            let _ = ws_tx
                .send(WsMessage::Text(
                    json!({"type":"error","message":"SSH 登录等待超时，请重新点击连接。"})
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        };
        let Ok(ClientTermMsg::SshStart {
            addr,
            username,
            password,
        }) = serde_json::from_str::<ClientTermMsg>(&first)
        else {
            let _ = ws_tx
                .send(WsMessage::Text(
                    json!({"type":"error","message":"SSH 首帧必须为 ssh_start 认证报文。"})
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        };
        match st
            .controller
            .ssh_start(&node_id, 0, addr.trim(), username.trim(), &password, None)
            .await
        {
            Ok(h) => h,
            Err(e) => {
                let _ = ws_tx
                    .send(WsMessage::Text(
                        json!({"type":"error","message": e.to_string()})
                            .to_string()
                            .into(),
                    ))
                    .await;
                return;
            }
        }
    };

    st.controller.audit_event(
        AuditEvent::new(AuditAction::SessionOpened, AuditOutcome::Success)
            .with_actor(&actor)
            .with_subject(&node_id)
            .with_detail(if kind == "ssh" {
                "web_ssh_session_opened"
            } else {
                "web_shell_session_opened"
            }),
    );

    let _ = ws_tx
        .send(WsMessage::Text(
            json!({
                "type": "ready",
                "node_id": node_id,
                "kind": kind,
                "note": "终端已就绪（输入命令后按 Enter 发送，方向键 ↑/↓ 可翻历史）",
            })
            .to_string()
            .into(),
        ))
        .await;

    let mut auth_tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = st.controller.wait_until_shutdown() => break,
            _ = auth_tick.tick() => {
                let (sid_ok, live_rev) = match cookie_sid.as_deref() {
                    Some(s) => match st.sessions.lookup(s, false) {
                        Some(rec) => (true, rec.auth_revision),
                        None => (false, auth_rev),
                    },
                    None => (true, auth_rev),
                };
                let op_ok = st
                    .operators
                    .as_ref()
                    .is_some_and(|reg| reg.verify_session_actor(&actor, role, live_rev));
                if !sid_ok || !op_ok {
                    let _ = ws_tx.send(WsMessage::Text(
                        json!({"type":"error","message":"会话已失效或权限已变更，终端会话已自动断开。"}).to_string().into()
                    )).await;
                    break;
                }
            }
            ev = session.recv() => {
                match ev {
                    Some(SessionEvent::Output(text)) => {
                        if ws_tx.send(WsMessage::Text(
                            json!({"type":"output","data": text}).to_string().into()
                        )).await.is_err() {
                            break;
                        }
                    }
                    Some(SessionEvent::Exited) | None => {
                        let _ = ws_tx.send(WsMessage::Text(
                            json!({"type":"exited"}).to_string().into()
                        )).await;
                        break;
                    }
                }
            }
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(txt))) => {
                        if let Ok(msg) = serde_json::from_str::<ClientTermMsg>(&txt) {
                            match msg {
                                ClientTermMsg::Input { data } => {
                                    if let Some(ref sid) = cookie_sid {
                                        let _ = st.sessions.lookup(sid, true);
                                    }
                                    if session.send_bytes(data.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                                ClientTermMsg::Resize { cols, rows } => {
                                    if kind == "shell" {
                                        let _ = st.controller.shell_resize(&node_id, cols, rows).await;
                                    }
                                }
                                ClientTermMsg::Close => break,
                                ClientTermMsg::SshStart { .. } => {}
                            }
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    session.close().await;
    st.controller.audit_event(
        AuditEvent::new(AuditAction::SessionClosed, AuditOutcome::Success)
            .with_actor(&actor)
            .with_subject(&node_id)
            .with_detail("web_terminal_session_closed"),
    );
}
