use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rustyline::completion::{Completer, FilenameCompleter, Pair};
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{Context, Editor, Helper};
use tokio::sync::{mpsc, oneshot, Notify};
use undertow_core::{format_bytes, FileProgress, ProgressCallback, Topology};

use crate::app::Controller;
use crate::config::{ControllerEvent, NodeStatusReport};
use crate::services::session::{InteractiveSessionHandle, SessionEvent, SessionKind};

const MAIN_COMMANDS: &[&str] = &[
    "use", "detail", "topo", "tunnels", "status", "help", "exit", "back",
];

const NODE_COMMANDS: &[&str] = &[
    "help",
    "status",
    "shell",
    "ssh",
    "listen",
    "connect",
    "socks",
    "stopsocks",
    "forward",
    "stopforward",
    "backward",
    "stopbackward",
    "upload",
    "download",
    "sshtunnel",
    "addmemo",
    "delmemo",
    "shutdown",
    "topo",
    "detail",
    "back",
    "use",
    "exit",
];

pub const PROMPT_EXIT: &str = "[*] Do you really want to exit undertow?(y/n): ";
pub const PROMPT_STOP_SOCKS: &str = "[*] Do you really want to shutdown socks?(y/n): ";
pub const PROMPT_STOP_FORWARD: &str = "[*] Do you really want to shutdown forward?(y/n): ";
pub const PROMPT_STOP_BACKWARD: &str = "[*] Do you really want to shutdown backward?(y/n): ";
pub const PROMPT_LISTEN_MODE: &str =
    "[*] Please choose the mode(1.Normal passive/2.IPTables Reuse/3.SOReuse): ";
pub const PROMPT_LISTEN_ADDR: &str = "[*] Please input the [ip:]<port> : ";
pub const PROMPT_SSH_METHOD: &str =
    "[*] Please choose the auth method(1.username/password 2.certificate): ";
pub const PROMPT_SSH_USERNAME: &str = "[*] Please enter the username: ";
pub const PROMPT_SSH_PASSWORD: &str = "[*] Please enter the password: ";
pub const PROMPT_SSH_PRIVKEY: &str = "[*] Please enter the filepath of the privkey: ";
pub const PROMPT_STOP_CHOICE: &str = "[*] Please choose one to close: ";

pub const MAIN_HELP: &str = r#"Main panel commands:
  detail                      Show all online nodes (id, uuid, parent, ip, user, host, memo)
  topo                        Show ASCII topology tree
  use <id|uuid>               Enter node panel for a node (e.g. 'use 0')
  tunnels / status            Show all active tunnels and traffic statistics
  help                        Show this help
  exit / quit                 Confirm (y/n) before exiting undertow-server (or 'exit y')"#;

pub const NODE_HELP: &str = r#"Node panel commands:
  status                                   Show socks / forward / backward status on this node
  shell                                    Start an interactive remote shell session (type 'exit' to leave)
  ssh <ip:port>                            Connect via SSH (prompts for auth method, username, password/key)
  ssh <ip:port> <user> <pass>              Start SSH session with password auth (no prompts)
  ssh <ip:port> 1 <user> <pass>            Same (explicit menu auth method 1 = password)
  ssh <ip:port> 2 <user> <keyfile>         Start SSH session with private key auth
  listen                                   Prompt for listener mode (1.Normal/2.IPTables/3.SOReuse) and port
  listen <port|ip:port>                    Open a normal downstream listener on the node
  listen iptables                          Reuse port via iptables mode (node started with --report)
  listen soreuse                           Reuse port via SO_REUSEPORT (node started with --rehost/--report)
  connect <ip:port>                        Connect from this node to a passive child node
  socks <lport|ip:port> [user] [password]  Start a local SOCKS5 listener proxied via this node
  stopsocks                                Stop the local SOCKS5 listener for this node
  forward <lport|ip:port> <target:port>    Forward a local controller port to target via node
  stopforward [0|all|choice|lport]         Stop one (choice/port) or all (0/all) forward services
  backward <rport> <lport>                 Map node port <rport> back to controller port <lport>
  stopbackward [0|all|choice|rport]        Stop one or all backward mappings
  upload <local> <remote>                  Upload local file to node ("quoted paths" supported)
  download <remote> <local>                Download remote node file to controller local path
  sshtunnel <ssh_ip:port> <agent_port> <user> <pass>            Join a node via SSH jump (password auth)
  sshtunnel <ssh_ip:port> <agent_port> 1 <user> <pass>          Same (explicit menu auth method 1)
  sshtunnel <ssh_ip:port> <agent_port> 2 <user> <keyfile>       Join via SSH jump (private key auth)
  sshtunnel <ssh_ip:port> <agent_port> -u <user> [-p pass] [-k keyfile]
  addmemo <text...>                        Set memo for this node
  delmemo                                  Clear memo for this node
  shutdown                                 Terminate remote node process
  back                                     Return to (admin) main panel
  exit / quit                              Confirm (y/n) before exiting undertow-server (or 'exit y')"#;

pub struct ReplResult {
    pub lines: Vec<String>,
    pub exit: bool,
    pub ok: bool,
}

impl ReplResult {
    fn ok(lines: Vec<String>) -> Self {
        Self {
            lines,
            exit: false,
            ok: true,
        }
    }

    fn err(lines: Vec<String>) -> Self {
        Self {
            lines,
            exit: false,
            ok: false,
        }
    }

    fn exit() -> Self {
        Self {
            lines: vec!["[*] BYE!".to_string()],
            exit: true,
            ok: true,
        }
    }
}

pub fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut token_started = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if next == '"' || next == '\\' {
                        cur.push(next);
                        chars.next();
                        continue;
                    }
                }
                cur.push(c);
            } else if c == '"' {
                in_quotes = false;
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
            token_started = true;
        } else if c.is_whitespace() {
            if token_started || !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
                token_started = false;
            }
        } else if c == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
                token_started = true;
            } else {
                cur.push('\\');
            }
        } else {
            cur.push(c);
            token_started = true;
        }
    }

    if in_quotes {
        return Err("unclosed double quote in command".to_string());
    }
    if token_started || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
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
    controller: Controller,
    current_node_id: Arc<Mutex<Option<usize>>>,
    show_progress: bool,
    show_color: bool,
    prompt_tx: Option<mpsc::Sender<PromptRequest>>,
    pending_lines: Vec<String>,
    active_session: Option<ActiveReplSession>,
}

impl ReplSession {
    pub fn new(controller: Controller) -> Self {
        Self {
            controller,
            current_node_id: Arc::new(Mutex::new(None)),
            show_progress: false,
            show_color: false,
            prompt_tx: None,
            pending_lines: Vec::new(),
            active_session: None,
        }
    }

    pub fn selected_handle(&self) -> Arc<Mutex<Option<usize>>> {
        self.current_node_id.clone()
    }

    pub fn set_progress(&mut self, enabled: bool) {
        self.show_progress = enabled;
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

    pub fn selected_node(&self) -> Option<usize> {
        *self.current_node_id.lock().unwrap()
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
        let st = active.shared.state.lock().unwrap();
        let text = st.pending.clone();
        drop(st);
        if text.is_empty() {
            vec!["[*] Quit shell/ssh mode successfully".to_string()]
        } else {
            let mut v: Vec<String> = text.split('\n').map(str::to_string).collect();
            v.push("[*] Quit shell/ssh mode successfully".to_string());
            v
        }
    }

    async fn ask(&mut self, prompt: &str) -> Option<String> {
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
            {
                let st = shared.state.lock().unwrap();
                if until_done && st.done {
                    break;
                }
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
        let mut res = if was_session {
            self.execute_in_session(line).await
        } else {
            self.execute_inner(line).await
        };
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

    fn install_active_session(&mut self, kind: SessionKind, handle: InteractiveSessionHandle) {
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

    async fn prompt_ssh_credentials(&mut self) -> SshPromptOutcome {
        let Some(method_ans) = self.ask(PROMPT_SSH_METHOD).await else {
            return SshPromptOutcome::Cancelled;
        };
        let method = match method_ans.trim() {
            "1" => 0u16,
            "2" => 1u16,
            _ => return SshPromptOutcome::InvalidMethod,
        };
        let Some(username) = self.ask(PROMPT_SSH_USERNAME).await else {
            return SshPromptOutcome::Cancelled;
        };
        if method == 0 {
            let Some(password) = self.ask(PROMPT_SSH_PASSWORD).await else {
                return SshPromptOutcome::Cancelled;
            };
            SshPromptOutcome::Ready(
                0,
                username.trim().to_string(),
                password.trim_end_matches(['\r', '\n']).to_string(),
                None,
            )
        } else {
            let Some(key_path) = self.ask(PROMPT_SSH_PRIVKEY).await else {
                return SshPromptOutcome::Cancelled;
            };
            SshPromptOutcome::Ready(
                1,
                username.trim().to_string(),
                String::new(),
                Some(key_path.trim().to_string()),
            )
        }
    }

    async fn run_shell_session(&mut self, node_uuid: &str) -> ReplResult {
        self.pending_lines
            .push("\r\n[*] Waiting for response.....".to_string());
        match self.controller.shell_start(node_uuid).await {
            Ok(handle) => {
                self.install_active_session(SessionKind::Shell, handle);
                ReplResult::ok(Vec::new())
            }
            Err(e) => ReplResult::err(vec![
                "\r\n[*] Shell cannot be started!".to_string(),
                format!("[*] Error: {e:#}"),
            ]),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_ssh_session(
        &mut self,
        node_uuid: &str,
        method: u16,
        ssh_addr: &str,
        user: &str,
        pass: &str,
        key_path: Option<&str>,
    ) -> ReplResult {
        self.pending_lines
            .push("\r\n[*] Waiting for response.....".to_string());
        match self
            .controller
            .ssh_start(node_uuid, method, ssh_addr, user, pass, key_path)
            .await
        {
            Ok(handle) => {
                self.install_active_session(SessionKind::Ssh, handle);
                ReplResult::ok(Vec::new())
            }
            Err(e) => ReplResult::err(vec![
                "\r\n[*] Fail to connect to target host via ssh!".to_string(),
                format!("[*] Error: {e:#}"),
            ]),
        }
    }

    async fn execute_inner(&mut self, line: &str) -> ReplResult {
        let tokens = match tokenize(line) {
            Ok(t) => t,
            Err(e) => return ReplResult::err(vec![format!("[*] Parse error: {e}")]),
        };
        if tokens.is_empty() {
            return ReplResult::ok(Vec::new());
        }

        let cmd = tokens[0].as_str();
        let args = &tokens[1..];

        if matches!(cmd, "exit" | "quit") {
            if !args.is_empty() {
                if args.len() == 1 && matches!(args[0].as_str(), "y" | "-y" | "--yes") {
                    return ReplResult::exit();
                }
                return ReplResult::err(vec!["Usage: exit [y]".to_string()]);
            }
            if let Some(answer) = self.ask(PROMPT_EXIT).await {
                if answer.trim() == "y" {
                    return ReplResult::exit();
                }
                return ReplResult::ok(Vec::new());
            }
            return ReplResult::exit();
        }
        if cmd == "back" {
            if self.selected_node().is_some() {
                *self.current_node_id.lock().unwrap() = None;
                return ReplResult::ok(vec!["[*] Returned to main panel".to_string()]);
            }
            return ReplResult::ok(Vec::new());
        }
        if cmd == "use" {
            if args.len() != 1 {
                return ReplResult::err(vec!["Usage: use <id|uuid>".to_string()]);
            }
            return self.cmd_use(&args[0]);
        }
        if matches!(cmd, "detail" | "topo" | "tunnels") {
            return match cmd {
                "detail" => ReplResult::ok(format_detail(&self.controller.topology_snapshot())),
                "topo" => ReplResult::ok(vec![self
                    .controller
                    .topology_snapshot()
                    .render_ascii_tree()
                    .trim_end()
                    .to_string()]),
                _ => ReplResult::ok(self.format_global_tunnels()),
            };
        }

        if let Some(id_num) = self.selected_node() {
            let uuid_opt = self.controller.node_uuid_by_id(id_num);
            let Some(node_uuid) = uuid_opt else {
                *self.current_node_id.lock().unwrap() = None;
                if cmd == "help" {
                    return ReplResult::ok(vec![MAIN_HELP.to_string()]);
                }
                return ReplResult::err(vec![
                    "[*] Current node went offline; returned to (admin) panel".to_string(),
                ]);
            };

            if cmd == "help" {
                return ReplResult::ok(vec![NODE_HELP.to_string()]);
            }
            return self
                .execute_node_cmd(id_num, &node_uuid, cmd, args, line)
                .await;
        }

        match cmd {
            "help" => ReplResult::ok(vec![MAIN_HELP.to_string()]),
            "status" => ReplResult::ok(self.format_global_tunnels()),
            _ => ReplResult::err(vec![
                format!("[*] Unknown Command in main panel: {cmd} (type 'help' or 'use <id>' to enter a node panel)"),
            ]),
        }
    }

    fn cmd_use(&mut self, target: &str) -> ReplResult {
        let topo = self.controller.topology_snapshot();
        let found_id = if let Ok(n) = target.parse::<usize>() {
            topo.node_by_id(n).map(|r| r.id_num)
        } else {
            topo.id_for_uuid(target)
        };
        match found_id {
            Some(id_num) => {
                *self.current_node_id.lock().unwrap() = Some(id_num);
                let uuid = topo.uuid_for_id(id_num).unwrap_or("").to_string();
                ReplResult::ok(vec![format!(
                    "[*] Now using node {id_num} (uuid={uuid}); prompt is {}",
                    self.prompt()
                )])
            }
            None => ReplResult::err(vec![format!(
                "[*] Node {target} doesn't exist or is offline!"
            )]),
        }
    }

    async fn execute_node_cmd(
        &mut self,
        id_num: usize,
        node_uuid: &str,
        cmd: &str,
        args: &[String],
        raw_line: &str,
    ) -> ReplResult {
        match cmd {
            "status" => {
                let report = self.controller.node_status(node_uuid);
                ReplResult::ok(format_node_status(&report))
            }
            "listen" => {
                let (method, addr_owned): (u16, String) = if args.is_empty()
                    && self.prompt_tx.is_some()
                {
                    self.pending_lines.push("\r\n[*] BE AWARE! If you choose IPTables Reuse or SOReuse,you MUST CONFIRM that the node you're controlling was started in the corresponding way!".to_string());
                    self.pending_lines.push("\r\n[*] When you choose IPTables Reuse or SOReuse, the node will use the initial config(when node started) to reuse port!".to_string());
                    let Some(mode_ans) = self.ask(PROMPT_LISTEN_MODE).await else {
                        return ReplResult::ok(Vec::new());
                    };
                    match mode_ans.trim() {
                        "1" => {
                            let Some(addr_ans) = self.ask(PROMPT_LISTEN_ADDR).await else {
                                return ReplResult::ok(Vec::new());
                            };
                            (0u16, addr_ans.trim().to_string())
                        }
                        "2" => (1u16, String::new()),
                        "3" => (2u16, String::new()),
                        _ => return ReplResult::ok(vec!["[*] Please input 1/2/3!".to_string()]),
                    }
                } else {
                    let parsed: Result<(u16, &str), &str> = match args {
                        [] => Err("Usage: listen <port|ip:port> | listen iptables | listen soreuse"),
                        [one] => match one.as_str() {
                            "iptables" | "2" => Ok((1, "")),
                            "soreuse" | "3" => Ok((2, "")),
                            "normal" => Err("Usage: listen <port|ip:port> (missing listen port)"),
                            other => Ok((0, other)),
                        },
                        [mode, addr, ..] => match mode.as_str() {
                            "normal" | "0" => Ok((0, addr.as_str())),
                            "iptables" => Ok((1, "")),
                            "soreuse" => Ok((2, "")),
                            "1" => Ok((0, addr.as_str())),
                            "3" => Ok((2, "")),
                            _ => Err("Usage: listen [normal] <port|ip:port> | listen iptables | listen soreuse"),
                        },
                    };
                    match parsed {
                        Ok((m, a)) => (m, a.to_string()),
                        Err(msg) => return ReplResult::err(vec![msg.to_string()]),
                    }
                };
                self.pending_lines
                    .push("\r\n[*] Waiting for response......".to_string());
                let addr = addr_owned.as_str();
                match self.controller.listen(node_uuid, method, addr).await {
                    Ok(()) => {
                        let msg = if method == 0 {
                            format!("[*] Node is listening on {addr}")
                        } else {
                            "[*] Node is reusing port successfully, waiting for child nodes..."
                                .to_string()
                        };
                        ReplResult::ok(vec![msg])
                    }
                    Err(e) => ReplResult::err(vec![format!("[*] Listen failed: {e:#}")]),
                }
            }
            "connect" => {
                if args.len() != 1 {
                    return ReplResult::err(vec!["Usage: connect <ip:port>".to_string()]);
                }
                match self.controller.connect_node(node_uuid, &args[0]).await {
                    Ok(()) => {
                        ReplResult::ok(vec![format!("[*] Connect command succeeded ({})", args[0])])
                    }
                    Err(e) => ReplResult::err(vec![format!("[*] {e:#}")]),
                }
            }
            "socks" => {
                if args.len() != 1 && args.len() != 3 {
                    return ReplResult::err(vec![
                        "Usage: socks <lport|ip:port> [username] [password]".to_string(),
                    ]);
                }
                let (user, pass) = if args.len() == 3 {
                    (args[1].as_str(), args[2].as_str())
                } else {
                    ("", "")
                };
                match self
                    .controller
                    .socks_start(node_uuid, &args[0], user, pass)
                    .await
                {
                    Ok(addr) => ReplResult::ok(vec![format!(
                        "[*] Socks start successfully! Listening on {addr} (node {id_num})"
                    )]),
                    Err(e) => ReplResult::err(vec![format!("[*] Socks error: {e:#}")]),
                }
            }
            "stopsocks" => {
                if self.controller.socks_info(node_uuid).is_none() {
                    return ReplResult::err(vec!["[*] Socks service isn't running!".to_string()]);
                }
                let bypass = args.first().map(|s| s.as_str()) == Some("y");
                if !bypass && self.prompt_tx.is_some() {
                    match self.ask(PROMPT_STOP_SOCKS).await {
                        Some(ans) if ans.trim() == "y" => {}
                        Some(ans) if ans.trim() == "n" => return ReplResult::ok(Vec::new()),
                        Some(_) => {
                            return ReplResult::ok(vec!["[*] Please input y/n!".to_string()])
                        }
                        None => return ReplResult::ok(Vec::new()),
                    }
                }
                self.pending_lines.push("\r\n[*] Closing......".to_string());
                match self.controller.socks_stop(node_uuid).await {
                    Ok(true) => ReplResult::ok(vec![
                        "[*] Socks service has been closed successfully!".to_string(),
                    ]),
                    Ok(false) => {
                        ReplResult::err(vec!["[*] Socks service isn't running!".to_string()])
                    }
                    Err(e) => ReplResult::err(vec![format!("[*] stopsocks error: {e:#}")]),
                }
            }
            "forward" => {
                if args.len() != 2 {
                    return ReplResult::err(vec![
                        "Usage: forward <lport|ip:port> <remote_ip:port>".to_string(),
                    ]);
                }
                match self
                    .controller
                    .forward_start(node_uuid, &args[0], &args[1])
                    .await
                {
                    Ok(local) => ReplResult::ok(vec![format!(
                        "[*] Forward start successfully! Listening on {local} -> {} (node {id_num})",
                        args[1]
                    )]),
                    Err(e) => ReplResult::err(vec![format!("[*] Forward error: {e:#}")]),
                }
            }
            "stopforward" => {
                if args.is_empty() && self.prompt_tx.is_some() {
                    let list = self.controller.forward_info(node_uuid);
                    if list.is_empty() {
                        return ReplResult::err(vec![
                            "[*] Forward service isn't running!".to_string()
                        ]);
                    }
                    self.pending_lines.push("\r\n[0] All".to_string());
                    for f in &list {
                        self.pending_lines.push(format!(
                            "\r\n[{}] Listening Addr: {} , Remote Addr: {} , Active Connnections: {}",
                            f.choice, f.local_addr, f.remote_addr, f.active_conns
                        ));
                    }
                    match self.ask(PROMPT_STOP_FORWARD).await {
                        Some(ans) if ans.trim() == "y" => {
                            let Some(choice_ans) = self.ask(PROMPT_STOP_CHOICE).await else {
                                return ReplResult::ok(Vec::new());
                            };
                            let Ok(choice) = choice_ans.trim().parse::<usize>() else {
                                return ReplResult::ok(vec![
                                    "[*] Please input integer!".to_string()
                                ]);
                            };
                            if choice > list.len() {
                                return ReplResult::ok(vec![format!(
                                    "[*] Please input integer between 0~{}",
                                    list.len()
                                )]);
                            }
                            self.pending_lines.push("\r\n[*] Closing......".to_string());
                            return match self.controller.forward_stop(node_uuid, choice).await {
                                Ok(_) => ReplResult::ok(vec![
                                    "[*] Forward service has been closed successfully!".to_string(),
                                ]),
                                Err(e) => {
                                    ReplResult::err(vec![format!("[*] stopforward error: {e:#}")])
                                }
                            };
                        }
                        Some(ans) if ans.trim() == "n" => return ReplResult::ok(Vec::new()),
                        Some(_) => {
                            return ReplResult::ok(vec!["[*] Please input y/n!".to_string()])
                        }
                        None => return ReplResult::ok(Vec::new()),
                    }
                }
                let choice = match parse_stop_choice(args) {
                    Ok(c) => c,
                    Err(usage) => {
                        let mut lines: Vec<String> = self
                            .controller
                            .forward_info(node_uuid)
                            .into_iter()
                            .map(|f| {
                                format!(
                                    "  [{}] Listening: {} Remote: {} ActiveConnections: {}",
                                    f.choice, f.local_addr, f.remote_addr, f.active_conns
                                )
                            })
                            .collect();
                        lines.push(usage);
                        return ReplResult::err(lines);
                    }
                };
                match self.controller.forward_stop(node_uuid, choice).await {
                    Ok(n) if n > 0 => ReplResult::ok(vec![format!(
                        "[*] Forward service has been closed successfully! ({n} service(s) stopped)"
                    )]),
                    Ok(_) => {
                        ReplResult::err(vec!["[*] Forward service isn't running!".to_string()])
                    }
                    Err(e) => ReplResult::err(vec![format!("[*] stopforward error: {e:#}")]),
                }
            }
            "backward" => {
                if args.len() != 2 {
                    return ReplResult::err(vec!["Usage: backward <rport> <lport>".to_string()]);
                }
                let rport = &args[0];
                let lport = &args[1];
                match self.controller.backward_start(node_uuid, lport, rport).await {
                    Ok(()) => ReplResult::ok(vec![format!(
                        "[*] Backward start successfully! Remote port {rport} -> local port {lport} (node {id_num})"
                    )]),
                    Err(e) => ReplResult::err(vec![format!("[*] Backward error: {e:#}")]),
                }
            }
            "stopbackward" => {
                if args.is_empty() && self.prompt_tx.is_some() {
                    let list = self.controller.backward_info(node_uuid);
                    if list.is_empty() {
                        return ReplResult::err(vec![
                            "[*] Backward service isn't running!".to_string()
                        ]);
                    }
                    self.pending_lines.push("\r\n[0] All".to_string());
                    for b in &list {
                        self.pending_lines.push(format!(
                            "\r\n[{}] Remote Port: {} , Local Port: {} , Active Connnections: {}",
                            b.choice, b.rport, b.lport, b.active_conns
                        ));
                    }
                    match self.ask(PROMPT_STOP_BACKWARD).await {
                        Some(ans) if ans.trim() == "y" => {
                            let Some(choice_ans) = self.ask(PROMPT_STOP_CHOICE).await else {
                                return ReplResult::ok(Vec::new());
                            };
                            let Ok(choice) = choice_ans.trim().parse::<usize>() else {
                                return ReplResult::ok(vec![
                                    "[*] Please input integer!".to_string()
                                ]);
                            };
                            if choice > list.len() {
                                return ReplResult::ok(vec![format!(
                                    "[*] Please input integer between 0~{}",
                                    list.len()
                                )]);
                            }
                            self.pending_lines.push("\r\n[*] Closing......".to_string());
                            return match self
                                .controller
                                .backward_stop(node_uuid, choice, None)
                                .await
                            {
                                Ok(_) => ReplResult::ok(vec![
                                    "[*] Backward service has been closed successfully!"
                                        .to_string(),
                                ]),
                                Err(e) => {
                                    ReplResult::err(vec![format!("[*] stopbackward error: {e:#}")])
                                }
                            };
                        }
                        Some(ans) if ans.trim() == "n" => return ReplResult::ok(Vec::new()),
                        Some(_) => {
                            return ReplResult::ok(vec!["[*] Please input y/n!".to_string()])
                        }
                        None => return ReplResult::ok(Vec::new()),
                    }
                }
                let (choice, rport_opt) = if args.is_empty() {
                    let mut lines: Vec<String> = self
                        .controller
                        .backward_info(node_uuid)
                        .into_iter()
                        .map(|b| {
                            format!(
                                "  [{}] RemotePort: {} LocalPort: {} ActiveConnections: {}",
                                b.choice, b.rport, b.lport, b.active_conns
                            )
                        })
                        .collect();
                    lines.push(
                        "Usage: stopbackward 0 (or all) to stop all, or choice index / rport to stop one"
                            .to_string(),
                    );
                    return ReplResult::err(lines);
                } else if args[0] == "all" {
                    (0usize, None)
                } else if let Ok(n) = args[0].parse::<usize>() {
                    (n, None)
                } else {
                    (0usize, Some(args[0].clone()))
                };
                match self
                    .controller
                    .backward_stop(node_uuid, choice, rport_opt)
                    .await
                {
                    Ok(n) => ReplResult::ok(vec![format!(
                        "[*] Backward stop completed ({n} entry change(s))"
                    )]),
                    Err(e) => ReplResult::err(vec![format!("[*] stopbackward error: {e:#}")]),
                }
            }
            "upload" => {
                if args.len() != 2 {
                    return ReplResult::err(vec![
                        "Usage: upload <local_file> <remote_file>".to_string()
                    ]);
                }
                let cb = self.make_progress_callback();
                match self
                    .controller
                    .upload_with_progress(node_uuid, &args[0], &args[1], cb)
                    .await
                {
                    Ok(bytes) => ReplResult::ok(vec![format!(
                        "[*] Upload completed: {bytes} bytes -> {}",
                        args[1]
                    )]),
                    Err(e) => ReplResult::err(vec![format!("[*] Upload failed: {e:#}")]),
                }
            }
            "download" => {
                if args.len() != 2 {
                    return ReplResult::err(vec![
                        "Usage: download <remote_file> <local_file>".to_string()
                    ]);
                }
                let cb = self.make_progress_callback();
                match self
                    .controller
                    .download_with_progress(node_uuid, &args[0], &args[1], cb)
                    .await
                {
                    Ok(bytes) => ReplResult::ok(vec![format!(
                        "[*] Download completed: {bytes} bytes -> {}",
                        args[1]
                    )]),
                    Err(e) => ReplResult::err(vec![format!("[*] Download failed: {e:#}")]),
                }
            }
            "sshtunnel" => {
                if args.len() == 2 && self.prompt_tx.is_some() {
                    let ssh_addr = &args[0];
                    let agent_port = &args[1];
                    return match self.prompt_ssh_credentials().await {
                        SshPromptOutcome::Ready(method, user, pass, key_path) => {
                            self.pending_lines
                                .push("\r\n[*] Waiting for response.....".to_string());
                            match self
                                .controller
                                .ssh_tunnel(
                                    node_uuid,
                                    method,
                                    ssh_addr,
                                    agent_port,
                                    &user,
                                    &pass,
                                    key_path.as_deref(),
                                )
                                .await
                            {
                                Ok(()) => ReplResult::ok(vec![format!(
                                    "[*] SSHTunnel established successfully! Node added to topology via {ssh_addr}"
                                )]),
                                Err(e) => ReplResult::err(vec![
                                    "\r\n[*] Fail to add target node via SSHTunnel!".to_string(),
                                    format!("[*] Error: {e:#}"),
                                ]),
                            }
                        }
                        SshPromptOutcome::InvalidMethod => {
                            ReplResult::ok(vec!["[*] Please input 1 or 2!".to_string()])
                        }
                        SshPromptOutcome::Cancelled => ReplResult::ok(Vec::new()),
                    };
                }
                if args.len() < 4 {
                    return ReplResult::err(vec![sshtunnel_usage().to_string()]);
                }
                let ssh_addr = &args[0];
                let agent_port = &args[1];
                let rest = &args[2..];
                match parse_sshtunnel_auth(rest) {
                    Ok((method, user, pass, key_path)) => {
                        match self
                            .controller
                            .ssh_tunnel(
                                node_uuid,
                                method,
                                ssh_addr,
                                agent_port,
                                &user,
                                &pass,
                                key_path.as_deref(),
                            )
                            .await
                        {
                            Ok(()) => ReplResult::ok(vec![format!(
                                "[*] SSHTunnel established successfully! Node added to topology via {ssh_addr}"
                            )]),
                            Err(e) => ReplResult::err(vec![format!("[*] {e:#}")]),
                        }
                    }
                    Err(_) => ReplResult::err(vec![sshtunnel_usage().to_string()]),
                }
            }
            "addmemo" => {
                let trimmed = raw_line.trim_start();
                let memo = trimmed
                    .get("addmemo".len()..)
                    .unwrap_or("")
                    .trim_start()
                    .to_string();
                match self.controller.add_memo(node_uuid, &memo).await {
                    Ok(()) => ReplResult::ok(vec!["[*] Memo added!".to_string()]),
                    Err(e) => ReplResult::err(vec![format!("[*] addmemo failed: {e:#}")]),
                }
            }
            "delmemo" => match self.controller.del_memo(node_uuid).await {
                Ok(()) => ReplResult::ok(vec!["[*] Memo deleted!".to_string()]),
                Err(e) => ReplResult::err(vec![format!("[*] delmemo failed: {e:#}")]),
            },
            "shutdown" => match self.controller.shutdown_node(node_uuid).await {
                Ok(()) => ReplResult::ok(vec![format!(
                    "[*] Shutdown command sent to node {id_num} ({node_uuid})"
                )]),
                Err(e) => ReplResult::err(vec![format!("[*] shutdown failed: {e:#}")]),
            },
            "shell" => {
                if !args.is_empty() {
                    return ReplResult::err(vec!["Usage: shell".to_string()]);
                }
                self.run_shell_session(node_uuid).await
            }
            "ssh" => {
                if args.len() == 1 {
                    if self.prompt_tx.is_none() {
                        return ReplResult::err(vec![
                            "Usage: ssh <ip:port> [<user> <pass> | 1 <user> <pass> | 2 <user> <keyfile>] (bare ssh requires interactive prompt channel)".to_string(),
                        ]);
                    }
                    return match self.prompt_ssh_credentials().await {
                        SshPromptOutcome::Ready(method, user, pass, key_path) => {
                            self.run_ssh_session(
                                node_uuid,
                                method,
                                &args[0],
                                &user,
                                &pass,
                                key_path.as_deref(),
                            )
                            .await
                        }
                        SshPromptOutcome::InvalidMethod => {
                            ReplResult::ok(vec!["[*] Please input 1 or 2!".to_string()])
                        }
                        SshPromptOutcome::Cancelled => ReplResult::ok(Vec::new()),
                    };
                }
                if args.len() < 3 {
                    return ReplResult::err(vec![
                        "Usage: ssh <ip:port> [<user> <pass> | 1 <user> <pass> | 2 <user> <keyfile> | -u <user> [-p <pass>] [-k <keyfile>]]".to_string(),
                    ]);
                }
                let ssh_addr = &args[0];
                match parse_sshtunnel_auth(&args[1..]) {
                    Ok((method, user, pass, key_path)) => {
                        self.run_ssh_session(node_uuid, method, ssh_addr, &user, &pass, key_path.as_deref())
                            .await
                    }
                    Err(_) => ReplResult::err(vec![
                        "Usage: ssh <ip:port> [<user> <pass> | 1 <user> <pass> | 2 <user> <keyfile> | -u <user> [-p <pass>] [-k <keyfile>]]".to_string(),
                    ]),
                }
            }
            _ => ReplResult::err(vec![format!(
                "[*] Unknown Command in node panel: {cmd} (type 'help')"
            )]),
        }
    }

    fn make_progress_callback(&self) -> Option<ProgressCallback> {
        if !self.show_progress {
            return None;
        }
        let style = ProgressStyle::with_template(
            "{msg} [{bar:36.cyan/blue}] {bytes}/{total_bytes} ({percent}%, {bytes_per_sec})",
        )
        .ok()?;
        let bar = Arc::new(
            ProgressBar::with_draw_target(Some(0), ProgressDrawTarget::stderr_with_hz(5))
                .with_style(style)
                .with_message("transferring"),
        );
        let cb_bar = bar.clone();
        Some(Arc::new(move |ev: FileProgress| match ev {
            FileProgress::Started { total_bytes } => {
                cb_bar.set_length(total_bytes);
                cb_bar.reset();
            }
            FileProgress::Bytes { done, .. } => {
                cb_bar.set_position(done);
            }
            FileProgress::Completed { .. } => {
                cb_bar.finish_and_clear();
            }
            FileProgress::Failed => {
                cb_bar.abandon();
            }
        }))
    }

    fn format_global_tunnels(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let socks = self.controller.all_socks_services();
        let forwards = self.controller.all_forward_services();
        let backwards = self.controller.all_backward_services();
        let (st_socks, st_fwd, st_bwd) = self.controller.active_stream_counts();

        lines.push(format!(
            "Active tunnels: socks={} (streams={st_socks}), forward={} (streams={st_fwd}), backward={} (streams={st_bwd})",
            socks.len(),
            forwards.len(),
            backwards.len(),
        ));

        for s in &socks {
            let id_str = self
                .controller
                .node_id_by_uuid(&s.node_uuid)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".to_string());
            lines.push(format!(
                "  socks node={id_str} listen={} user={} pass={} active_conns={} tx={} rx={}",
                s.listen_addr,
                s.username,
                s.password,
                s.active_conns,
                format_bytes(s.metrics.tx_bytes),
                format_bytes(s.metrics.rx_bytes),
            ));
        }
        for f in &forwards {
            let id_str = self
                .controller
                .node_id_by_uuid(&f.node_uuid)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".to_string());
            lines.push(format!(
                "  forward node={id_str} [{}] local={} -> remote={} active_conns={} tx={} rx={}",
                f.choice,
                f.local_addr,
                f.remote_addr,
                f.active_conns,
                format_bytes(f.metrics.tx_bytes),
                format_bytes(f.metrics.rx_bytes),
            ));
        }
        for b in &backwards {
            let id_str = self
                .controller
                .node_id_by_uuid(&b.node_uuid)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".to_string());
            lines.push(format!(
                "  backward node={id_str} [{}] remote_port={} -> local_port={} active_conns={}",
                b.choice, b.rport, b.lport, b.active_conns,
            ));
        }
        lines
    }
}

enum SshPromptOutcome {
    Ready(u16, String, String, Option<String>),
    InvalidMethod,
    Cancelled,
}

fn colorize_line(line: String) -> String {
    let trimmed = line.trim_start_matches(['\r', '\n']);
    if !trimmed.starts_with("[*]") {
        return line;
    }
    let lower = trimmed.to_lowercase();
    let fail_markers = [
        "unknown command",
        "format error",
        "error",
        "failed",
        "cannot be started",
        "isn't running",
        "doesn't exist",
        "please input",
        "unable",
        "usage:",
        "parse error",
        "not online",
        "not in topology",
        "interactive",
        "fail to",
        "went offline",
        "invalid",
        "must be",
        "missing",
    ];
    let success_markers = [
        "successfully",
        "completed",
        "bye!",
        "memo added",
        "memo deleted",
        "established",
        "now using",
        "returned to",
        "is listening",
        "shutdown command sent",
    ];
    let color = if fail_markers.iter().any(|m| lower.contains(m)) {
        "\x1b[31m"
    } else if success_markers.iter().any(|m| lower.contains(m)) {
        "\x1b[32m"
    } else {
        "\x1b[33m"
    };
    format!("{color}{line}\x1b[0m")
}

fn parse_stop_choice(args: &[String]) -> Result<usize, String> {
    match args {
        [] => Err(
            "Usage: stopforward 0 (or all) for all services, or choice index / listen port to stop one"
                .to_string(),
        ),
        [one] if one == "all" => Ok(0),
        [one] => one
            .parse::<usize>()
            .map_err(|_| "choice must be a non-negative integer (0 = all)".to_string()),
        _ => Err("Usage: stopforward [0|all|choice|lport]".to_string()),
    }
}

fn sshtunnel_usage() -> &'static str {
    "Usage: sshtunnel <ssh_ip:port> <agent_port> (<user> <pass> | 1 <user> <pass> | 2 <user> <keyfile> | -u <user> [-p <pass>] [-k <keyfile>])"
}

fn parse_sshtunnel_auth(rest: &[String]) -> Result<(u16, String, String, Option<String>), ()> {
    let has_flags = rest.iter().any(|t| {
        matches!(
            t.as_str(),
            "-u" | "--user" | "-p" | "--pass" | "-k" | "--key" | "-key"
        )
    });

    if has_flags {
        let mut user = None;
        let mut pass = None;
        let mut key_path = None;
        let mut i = 0;
        while i < rest.len() {
            let val = rest.get(i + 1).ok_or(())?.clone();
            match rest[i].as_str() {
                "-u" | "--user" => user = Some(val),
                "-p" | "--pass" => pass = Some(val),
                "-k" | "--key" | "-key" => key_path = Some(val),
                _ => return Err(()),
            }
            i += 2;
        }
        let user = user.ok_or(())?;
        if let Some(kp) = key_path {
            return Ok((1, user, String::new(), Some(kp)));
        }
        Ok((0, user, pass.ok_or(())?, None))
    } else if rest.len() == 2 {
        Ok((0, rest[0].clone(), rest[1].clone(), None))
    } else if rest.len() == 3 && rest[0] == "1" {
        Ok((0, rest[1].clone(), rest[2].clone(), None))
    } else if rest.len() == 3 && rest[0] == "2" {
        Ok((1, rest[1].clone(), String::new(), Some(rest[2].clone())))
    } else {
        Err(())
    }
}

pub fn format_detail(topo: &Topology) -> Vec<String> {
    let mut lines = vec![format!("Connected nodes: {}", topo.len())];
    for node in topo.iter_nodes() {
        lines.push(format!(
            "[{}] uuid={} parent={} ip={} user={} host={} memo=\"{}\"",
            node.id_num,
            node.uuid,
            node.parent_uuid,
            node.current_ip,
            node.current_user,
            node.current_hostname,
            node.memo
        ));
    }
    lines
}

pub fn format_node_status(report: &NodeStatusReport) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("Socks status:".to_string());
    if let Some(s) = &report.socks {
        lines.push(format!(
            "  ListenAddr: {} Username: {} Password: {} ActiveConnections: {} Tx: {} Rx: {}",
            s.listen_addr,
            s.username,
            s.password,
            s.active_conns,
            format_bytes(s.metrics.tx_bytes),
            format_bytes(s.metrics.rx_bytes)
        ));
    } else {
        lines.push("  (not running)".to_string());
    }

    lines.push("Forward status:".to_string());
    if report.forwards.is_empty() {
        lines.push("  (none)".to_string());
    } else {
        for f in &report.forwards {
            lines.push(format!(
                "  [{}] Listening Addr: {} , Remote Addr: {} , Active Connections: {}",
                f.choice, f.local_addr, f.remote_addr, f.active_conns
            ));
        }
    }

    lines.push("Backward status:".to_string());
    if report.backwards.is_empty() {
        lines.push("  (none)".to_string());
    } else {
        for b in &report.backwards {
            lines.push(format!(
                "  [{}] Remote Port: {} , Local Port: {} , Active Connections: {}",
                b.choice, b.rport, b.lport, b.active_conns
            ));
        }
    }
    lines
}

pub fn format_event(ev: &ControllerEvent) -> Option<String> {
    match ev {
        ControllerEvent::RootOnline {
            uuid,
            id_num,
            reconnect,
        } => Some(format!(
            "[*] Root node online: id={id_num} uuid={uuid} (reconnect={reconnect})"
        )),
        ControllerEvent::RootOffline { uuid } => Some(format!(
            "[*] Root node offline: uuid={}",
            uuid.as_deref().unwrap_or("<none>")
        )),
        ControllerEvent::NodeAdded {
            id_num,
            uuid,
            parent_uuid,
        } => Some(format!(
            "[*] New node online! Node id is {id_num} (uuid={uuid}, parent={parent_uuid})"
        )),
        ControllerEvent::NodeOffline { id_num, uuid } => {
            Some(format!("[*] Node offline: id={id_num} uuid={uuid}"))
        }
        ControllerEvent::NodeReonline { id_num, uuid } => {
            Some(format!("[*] Node {id_num} is reonline! (uuid={uuid})"))
        }
        ControllerEvent::NodeDetailUpdated { .. } => None,
        ControllerEvent::MemoUpdated { .. } => None,
        ControllerEvent::Info(s) | ControllerEvent::Warning(s) => Some(format!("[*] {s}")),
    }
}

pub struct ReplHelper {
    selected_node_id: Arc<Mutex<Option<usize>>>,
    node_ids_provider: Arc<dyn Fn() -> Vec<usize> + Send + Sync>,
    file_completer: FilenameCompleter,
}

impl ReplHelper {
    pub fn new<F>(selected: Arc<Mutex<Option<usize>>>, provider: F) -> Self
    where
        F: Fn() -> Vec<usize> + Send + Sync + 'static,
    {
        Self {
            selected_node_id: selected,
            node_ids_provider: Arc::new(provider),
            file_completer: FilenameCompleter::new(),
        }
    }
}

impl Completer for ReplHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let mut pos = pos.min(line.len());
        while !line.is_char_boundary(pos) {
            pos -= 1;
        }
        let prefix = &line[..pos];
        let start = prefix
            .rfind(char::is_whitespace)
            .map(|i| i + 1)
            .unwrap_or(0);
        let word = &prefix[start..];
        let before = prefix[..start].trim();

        let candidates: Vec<String> = if before.is_empty() {
            let in_node = self.selected_node_id.lock().unwrap().is_some();
            let cmds = if in_node {
                NODE_COMMANDS
            } else {
                MAIN_COMMANDS
            };
            let mut v: Vec<String> = cmds
                .iter()
                .filter(|c| c.starts_with(word))
                .map(|s| (*s).to_string())
                .collect();
            v.sort();
            v
        } else {
            let cmd = before.split_whitespace().next().unwrap_or("");
            match cmd {
                "use" if before.split_whitespace().count() == 1 => {
                    let mut ids: Vec<String> = (self.node_ids_provider)()
                        .into_iter()
                        .map(|id| id.to_string())
                        .filter(|s| s.starts_with(word))
                        .collect();
                    ids.sort();
                    ids
                }
                "upload" | "download" => {
                    let (_, pairs) = self.file_completer.complete(line, pos, ctx)?;
                    return Ok((start, pairs));
                }
                _ => Vec::new(),
            }
        };

        Ok((
            start,
            candidates
                .into_iter()
                .map(|s| Pair {
                    display: s.clone(),
                    replacement: s,
                })
                .collect(),
        ))
    }
}

impl Hinter for ReplHelper {
    type Hint = String;

    fn hint(&self, _line: &str, _pos: usize, _ctx: &Context<'_>) -> Option<String> {
        None
    }
}

impl Highlighter for ReplHelper {
    fn highlight_prompt<'b, 's: 'b, 'p: 'b>(
        &'s self,
        prompt: &'p str,
        default: bool,
    ) -> Cow<'b, str> {
        let _ = (self, default);
        Cow::Borrowed(prompt)
    }
}

impl Validator for ReplHelper {}

impl Helper for ReplHelper {}

pub type ReplEditor = Editor<ReplHelper, DefaultHistory>;
