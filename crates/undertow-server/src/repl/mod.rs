mod commands;
mod completer;
mod fleet_security;
mod format;
mod rbac;
mod security;
mod tokenizer;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, Notify};

use crate::app::Controller;
use crate::services::session::{InteractiveSessionHandle, SessionEvent, SessionKind};

pub use completer::{ReplEditor, ReplHelper};
pub use format::{format_detail, format_event, format_node_status};
pub use tokenizer::{
    tokenize, ATTACHED_HELP_FOOTER, MAIN_HELP, NODE_HELP, PROMPT_DETACH, PROMPT_EXIT,
    PROMPT_LISTEN_ADDR, PROMPT_LISTEN_MODE, PROMPT_SHUTDOWN_SERVER, PROMPT_SSH_METHOD,
    PROMPT_SSH_PASSWORD, PROMPT_SSH_PRIVKEY, PROMPT_SSH_USERNAME, PROMPT_STOP_BACKWARD,
    PROMPT_STOP_CHOICE, PROMPT_STOP_FORWARD, PROMPT_STOP_SOCKS,
};

use format::colorize_line;

pub struct ReplResult {
    pub lines: Vec<String>,
    pub exit: bool,
    pub ok: bool,
    pub server_shutdown: bool,
}

impl ReplResult {
    pub(super) fn ok(lines: Vec<String>) -> Self {
        Self {
            lines,
            exit: false,
            ok: true,
            server_shutdown: false,
        }
    }

    pub(super) fn err(lines: Vec<String>) -> Self {
        Self {
            lines,
            exit: false,
            ok: false,
            server_shutdown: false,
        }
    }

    pub(super) fn exit() -> Self {
        Self {
            lines: vec!["[*] BYE!".to_string()],
            exit: true,
            ok: true,
            server_shutdown: false,
        }
    }

    pub(super) fn detach() -> Self {
        Self {
            lines: vec![
                "[*] Detached from undertow-server (daemon continues running).".to_string(),
            ],
            exit: true,
            ok: true,
            server_shutdown: false,
        }
    }

    pub(super) fn shutdown_server() -> Self {
        Self {
            lines: vec!["[*] Resident undertow-server shutting down... BYE!".to_string()],
            exit: true,
            ok: true,
            server_shutdown: true,
        }
    }

    pub fn failed_task() -> Self {
        Self {
            lines: vec!["[*] Command task failed".to_string()],
            exit: false,
            ok: false,
            server_shutdown: false,
        }
    }
}

pub struct PromptRequest {
    pub prompt: String,
    pub pre_lines: Vec<String>,
    pub reply: oneshot::Sender<Option<String>>,
}

struct SessionShared {
    state: Mutex<SessionSharedState>,
    notify: Arc<Notify>,
}

#[derive(Default)]
struct SessionSharedState {
    pending: String,
    done: bool,
}

struct ActiveReplSession {
    kind: SessionKind,
    handle: Arc<InteractiveSessionHandle>,
    shared: Arc<SessionShared>,
}

pub struct ReplSession {
    pub(super) controller: Controller,
    current_node_id: Arc<Mutex<Option<usize>>>,
    show_progress: bool,
    show_color: bool,
    attached_mode: bool,
    prompt_tx: Option<mpsc::Sender<PromptRequest>>,
    pending_lines: Vec<String>,
    active_session: Option<ActiveReplSession>,
    pub(super) operators: Option<crate::operators::OperatorRegistry>,
    pub(super) operator: Option<crate::operators::OperatorIdentity>,
    pub(super) require_operator_login: bool,
}

impl ReplSession {
    pub fn new(controller: Controller) -> Self {
        Self {
            controller,
            current_node_id: Arc::new(Mutex::new(None)),
            show_progress: false,
            show_color: false,
            attached_mode: false,
            prompt_tx: None,
            pending_lines: Vec::new(),
            active_session: None,
            operators: None,
            operator: None,
            require_operator_login: false,
        }
    }

    pub fn set_attached_mode(&mut self, attached: bool) {
        self.attached_mode = attached;
    }

    pub fn is_attached_mode(&self) -> bool {
        self.attached_mode
    }

    pub fn selected_handle(&self) -> Arc<Mutex<Option<usize>>> {
        self.current_node_id.clone()
    }

    pub fn set_progress(&mut self, enabled: bool) {
        self.show_progress = enabled;
    }

    pub(super) fn show_progress_enabled(&self) -> bool {
        self.show_progress
    }

    pub fn set_color(&mut self, enabled: bool) {
        self.show_color = enabled;
    }

    pub fn set_prompt_channel(&mut self, tx: mpsc::Sender<PromptRequest>) {
        self.prompt_tx = Some(tx);
    }

    pub fn clear_prompt_channel(&mut self) {
        self.prompt_tx = None;
    }

    pub(super) fn has_prompt_channel(&self) -> bool {
        self.prompt_tx.is_some()
    }

    pub(super) fn push_pending_line(&mut self, line: impl Into<String>) {
        self.pending_lines.push(line.into());
    }

    pub fn selected_node(&self) -> Option<usize> {
        *self.current_node_id.lock().unwrap()
    }

    pub(super) fn set_selected_node(&self, id: Option<usize>) {
        *self.current_node_id.lock().unwrap() = id;
    }

    pub fn is_in_session_mode(&self) -> bool {
        self.active_session.is_some()
    }

    pub fn prompt(&self) -> String {
        if self.active_session.is_some() {
            return String::new();
        }
        match self.selected_node() {
            Some(id) => format!("(node {id}) >> "),
            None => "(admin) >> ".to_string(),
        }
    }

    pub fn session_notify(&self) -> Option<Arc<Notify>> {
        self.active_session
            .as_ref()
            .map(|s| s.shared.notify.clone())
    }

    pub fn session_done(&self) -> bool {
        self.active_session
            .as_ref()
            .map(|s| s.shared.state.lock().unwrap().done)
            .unwrap_or(false)
    }

    pub fn drain_session_output(&mut self) -> Vec<String> {
        let Some(active) = &self.active_session else {
            return Vec::new();
        };
        let mut st = active.shared.state.lock().unwrap();
        let text = std::mem::take(&mut st.pending);
        if text.is_empty() {
            Vec::new()
        } else {
            text.split('\n').map(str::to_string).collect()
        }
    }

    pub async fn cleanup_finished_session(&mut self) {
        if self.session_done() {
            if let Some(active) = self.active_session.take() {
                active.handle.close().await;
            }
        }
    }

    pub async fn leave_active_session(&mut self) -> Vec<String> {
        let Some(active) = self.active_session.take() else {
            return Vec::new();
        };
        active.handle.close().await;
        let text = active.shared.state.lock().unwrap().pending.clone();
        if text.is_empty() {
            vec!["[*] Quit shell/ssh mode successfully".to_string()]
        } else {
            let mut v: Vec<String> = text.split('\n').map(str::to_string).collect();
            v.push("[*] Quit shell/ssh mode successfully".to_string());
            v
        }
    }

    pub(super) async fn ask(&mut self, prompt: &str) -> Option<String> {
        let tx = self.prompt_tx.clone()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let pre_lines = std::mem::take(&mut self.pending_lines);
        tx.send(PromptRequest {
            prompt: prompt.to_string(),
            pre_lines,
            reply: reply_tx,
        })
        .await
        .ok()?;
        tokio::time::timeout(Duration::from_secs(300), reply_rx)
            .await
            .ok()?
            .ok()?
    }

    async fn execute_in_session(&mut self, line: &str) -> ReplResult {
        if self.session_done() {
            let drained = self.drain_session_output();
            if let Some(active) = self.active_session.take() {
                active.handle.close().await;
            }
            let mut res = self.execute_inner(line).await;
            if !drained.is_empty() {
                let mut all = drained;
                all.extend(res.lines);
                res.lines = all;
            }
            return res;
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        let handle = self
            .active_session
            .as_ref()
            .map(|s| s.handle.clone())
            .expect("checked active_session");
        if let Err(e) = handle.send_line(trimmed).await {
            self.leave_active_session().await;
            return ReplResult::err(vec![format!("[*] Session input failed: {e:#}")]);
        }

        let is_exit_cmd = trimmed.trim() == "exit";
        let (quiet_dur, max_dur, until_done) = if is_exit_cmd {
            (Duration::from_millis(250), Duration::from_secs(12), true)
        } else {
            (
                Duration::from_millis(120),
                Duration::from_millis(600),
                false,
            )
        };

        let shared = self.active_session.as_ref().unwrap().shared.clone();
        let start = Instant::now();
        loop {
            let notified = shared.notify.notified();
            tokio::pin!(notified);
            if until_done && shared.state.lock().unwrap().done {
                break;
            }
            let now = Instant::now();
            if now.duration_since(start) >= max_dur {
                break;
            }
            let remaining_max = max_dur.saturating_sub(now.duration_since(start));
            let wait_dur = if until_done {
                remaining_max.min(Duration::from_millis(500))
            } else {
                quiet_dur.min(remaining_max)
            };
            tokio::select! {
                _ = &mut notified => continue,
                _ = tokio::time::sleep(wait_dur) => {
                    if !until_done || shared.state.lock().unwrap().done {
                        break;
                    }
                    if start.elapsed() >= max_dur {
                        break;
                    }
                }
            }
        }

        let lines = self.drain_session_output();
        let done_now = self.session_done();
        if is_exit_cmd || done_now {
            if let Some(active) = self.active_session.take() {
                active.handle.close().await;
            }
        }
        ReplResult::ok(lines)
    }

    pub async fn execute(&mut self, line: &str) -> ReplResult {
        let was_session = self.active_session.is_some();
        let mut res = rbac::run_guarded(self, line, was_session).await;
        let extra = std::mem::take(&mut self.pending_lines);
        if !extra.is_empty() {
            let mut all = extra;
            all.extend(res.lines);
            res.lines = all;
        }
        if self.show_color && !was_session {
            res.lines = res.lines.into_iter().map(colorize_line).collect();
        }
        res
    }

    pub(super) fn install_active_session(
        &mut self,
        kind: SessionKind,
        handle: InteractiveSessionHandle,
    ) {
        let handle = Arc::new(handle);
        let shared = Arc::new(SessionShared {
            state: Mutex::new(SessionSharedState::default()),
            notify: Arc::new(Notify::new()),
        });
        let pump_handle = handle.clone();
        let pump_shared = shared.clone();
        tokio::spawn(async move {
            while let Some(ev) = pump_handle.recv().await {
                let mut st = pump_shared.state.lock().unwrap();
                match ev {
                    SessionEvent::Output(s) => st.pending.push_str(&s),
                    SessionEvent::Exited => {
                        st.done = true;
                        drop(st);
                        pump_shared.notify.notify_waiters();
                        return;
                    }
                }
                drop(st);
                pump_shared.notify.notify_waiters();
            }
            pump_shared.state.lock().unwrap().done = true;
            pump_shared.notify.notify_waiters();
        });
        self.active_session = Some(ActiveReplSession {
            kind,
            handle,
            shared,
        });
    }

    pub fn active_session_kind(&self) -> Option<SessionKind> {
        self.active_session.as_ref().map(|s| s.kind)
    }
}
