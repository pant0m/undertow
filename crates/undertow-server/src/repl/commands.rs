use std::sync::Arc;

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use undertow_core::{FileProgress, ProgressCallback};

use crate::services::session::SessionKind;

use super::format::{format_detail, format_global_tunnels, format_node_status};
use super::tokenizer::{
    parse_sshtunnel_auth, parse_stop_choice, sshtunnel_usage, tokenize, ATTACHED_HELP_FOOTER,
    MAIN_HELP, NODE_HELP, PROMPT_DETACH, PROMPT_EXIT, PROMPT_LISTEN_ADDR, PROMPT_LISTEN_MODE,
    PROMPT_SHUTDOWN_SERVER, PROMPT_SSH_METHOD, PROMPT_SSH_PASSWORD, PROMPT_SSH_PRIVKEY,
    PROMPT_SSH_USERNAME, PROMPT_STOP_BACKWARD, PROMPT_STOP_CHOICE, PROMPT_STOP_FORWARD,
    PROMPT_STOP_SOCKS,
};
use super::{ReplResult, ReplSession};

enum SshPromptOutcome {
    Ready(u16, String, String, Option<String>),
    InvalidMethod,
    Cancelled,
}

impl ReplSession {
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
        self.push_pending_line("\r\n[*] Waiting for response.....");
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
        self.push_pending_line("\r\n[*] Waiting for response.....");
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

    pub(super) async fn execute_inner(&mut self, line: &str) -> ReplResult {
        let tokens = match tokenize(line) {
            Ok(t) => t,
            Err(e) => return ReplResult::err(vec![format!("[*] Parse error: {e}")]),
        };
        if tokens.is_empty() {
            return ReplResult::ok(Vec::new());
        }

        let cmd = tokens[0].as_str();
        let args = &tokens[1..];

        if cmd == "detach" {
            if !self.is_attached_mode() {
                return ReplResult::err(vec![
                    "[*] 'detach' is only available when attached to a resident undertow-server daemon"
                        .to_string(),
                ]);
            }
            return ReplResult::detach();
        }
        if cmd == "shutdown-server" {
            if !args.is_empty() {
                if args.len() == 1 && matches!(args[0].as_str(), "y" | "-y" | "--yes") {
                    self.controller.shutdown();
                    return ReplResult::shutdown_server();
                }
                return ReplResult::err(vec!["Usage: shutdown-server [y]".to_string()]);
            }
            if let Some(answer) = self.ask(PROMPT_SHUTDOWN_SERVER).await {
                if answer.trim() == "y" {
                    self.controller.shutdown();
                    return ReplResult::shutdown_server();
                }
                return ReplResult::ok(Vec::new());
            }
            return ReplResult::err(vec![
                "[*] Refusing unconfirmed daemon shutdown; pass 'shutdown-server y' in non-interactive mode"
                    .to_string(),
            ]);
        }
        if matches!(cmd, "exit" | "quit") {
            let finish = if self.is_attached_mode() {
                ReplResult::detach
            } else {
                ReplResult::exit
            };
            if !args.is_empty() {
                if args.len() == 1 && matches!(args[0].as_str(), "y" | "-y" | "--yes") {
                    return finish();
                }
                return ReplResult::err(vec!["Usage: exit [y]".to_string()]);
            }
            let prompt = if self.is_attached_mode() {
                PROMPT_DETACH
            } else {
                PROMPT_EXIT
            };
            if let Some(answer) = self.ask(prompt).await {
                if answer.trim() == "y" {
                    return finish();
                }
                return ReplResult::ok(Vec::new());
            }
            return finish();
        }
        if cmd == "back" {
            if self.selected_node().is_some() {
                self.set_selected_node(None);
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
        if let Some(res) = super::security::try_handle_security_cmd(self, cmd, args).await {
            return res;
        }
        if let Some(res) = super::fleet_security::try_handle_fleet_cmd(self, cmd, args).await {
            return res;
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
                _ => ReplResult::ok(format_global_tunnels(&self.controller)),
            };
        }

        if let Some(id_num) = self.selected_node() {
            let Some(node_uuid) = self.controller.node_uuid_by_id(id_num) else {
                self.set_selected_node(None);
                if cmd == "help" {
                    return ReplResult::ok(vec![self.help_text(false)]);
                }
                return ReplResult::err(vec![
                    "[*] Current node went offline; returned to (admin) panel".to_string(),
                ]);
            };

            if cmd == "help" {
                return ReplResult::ok(vec![self.help_text(true)]);
            }
            return self
                .execute_node_cmd(id_num, &node_uuid, cmd, args, line)
                .await;
        }

        match cmd {
            "help" => ReplResult::ok(vec![self.help_text(false)]),
            "status" => ReplResult::ok(format_global_tunnels(&self.controller)),
            _ => ReplResult::err(vec![format!(
                "[*] Unknown Command in main panel: {cmd} (type 'help' or 'use <id>' to enter a node panel)"
            )]),
        }
    }

    fn help_text(&self, in_node: bool) -> String {
        let base = if in_node { NODE_HELP } else { MAIN_HELP };
        if self.is_attached_mode() {
            format!("{base}{ATTACHED_HELP_FOOTER}")
        } else {
            base.to_string()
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
                self.set_selected_node(Some(id_num));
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
            "listen" => self.cmd_listen(node_uuid, args).await,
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
            "stopsocks" => self.cmd_stopsocks(node_uuid, args).await,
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
            "stopforward" => self.cmd_stopforward(node_uuid, args).await,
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
            "stopbackward" => self.cmd_stopbackward(node_uuid, args).await,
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
            "sshtunnel" => self.cmd_sshtunnel(node_uuid, args).await,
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
            "ssh" => self.cmd_ssh(node_uuid, args).await,
            _ => ReplResult::err(vec![format!(
                "[*] Unknown Command in node panel: {cmd} (type 'help')"
            )]),
        }
    }

    async fn cmd_listen(&mut self, node_uuid: &str, args: &[String]) -> ReplResult {
        let (method, addr_owned): (u16, String) = if args.is_empty() && self.has_prompt_channel() {
            self.push_pending_line("\r\n[*] BE AWARE! If you choose IPTables Reuse or SOReuse,you MUST CONFIRM that the node you're controlling was started in the corresponding way!");
            self.push_pending_line("\r\n[*] When you choose IPTables Reuse or SOReuse, the node will use the initial config(when node started) to reuse port!");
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
                    "normal" | "0" | "1" => Ok((0, addr.as_str())),
                    "iptables" => Ok((1, "")),
                    "soreuse" | "3" => Ok((2, "")),
                    _ => Err(
                        "Usage: listen [normal] <port|ip:port> | listen iptables | listen soreuse",
                    ),
                },
            };
            match parsed {
                Ok((m, a)) => (m, a.to_string()),
                Err(msg) => return ReplResult::err(vec![msg.to_string()]),
            }
        };

        self.push_pending_line("\r\n[*] Waiting for response......");
        let addr = addr_owned.as_str();
        match self.controller.listen(node_uuid, method, addr).await {
            Ok(()) => {
                let msg = if method == 0 {
                    format!("[*] Node is listening on {addr}")
                } else {
                    "[*] Node is reusing port successfully, waiting for child nodes...".to_string()
                };
                ReplResult::ok(vec![msg])
            }
            Err(e) => ReplResult::err(vec![format!("[*] Listen failed: {e:#}")]),
        }
    }

    async fn cmd_stopsocks(&mut self, node_uuid: &str, args: &[String]) -> ReplResult {
        if self.controller.socks_info(node_uuid).is_none() {
            return ReplResult::err(vec!["[*] Socks service isn't running!".to_string()]);
        }
        let bypass = args.first().map(|s| s.as_str()) == Some("y");
        if !bypass && self.has_prompt_channel() {
            match self.ask(PROMPT_STOP_SOCKS).await {
                Some(ans) if ans.trim() == "y" => {}
                Some(ans) if ans.trim() == "n" => return ReplResult::ok(Vec::new()),
                Some(_) => return ReplResult::ok(vec!["[*] Please input y/n!".to_string()]),
                None => return ReplResult::ok(Vec::new()),
            }
        }
        self.push_pending_line("\r\n[*] Closing......");
        match self.controller.socks_stop(node_uuid).await {
            Ok(true) => ReplResult::ok(vec![
                "[*] Socks service has been closed successfully!".to_string()
            ]),
            Ok(false) => ReplResult::err(vec!["[*] Socks service isn't running!".to_string()]),
            Err(e) => ReplResult::err(vec![format!("[*] stopsocks error: {e:#}")]),
        }
    }

    async fn prompt_indexed_stop_choice(
        &mut self,
        confirm_prompt: &str,
        item_lines: Vec<String>,
    ) -> Result<Option<usize>, ReplResult> {
        let max_choice = item_lines.len();
        self.push_pending_line("\r\n[0] All");
        for line in item_lines {
            self.push_pending_line(line);
        }
        match self.ask(confirm_prompt).await {
            Some(ans) if ans.trim() == "y" => {
                let Some(choice_ans) = self.ask(PROMPT_STOP_CHOICE).await else {
                    return Ok(None);
                };
                let Ok(choice) = choice_ans.trim().parse::<usize>() else {
                    return Err(ReplResult::ok(
                        vec!["[*] Please input integer!".to_string()],
                    ));
                };
                if choice > max_choice {
                    return Err(ReplResult::ok(vec![format!(
                        "[*] Please input integer between 0~{max_choice}"
                    )]));
                }
                self.push_pending_line("\r\n[*] Closing......");
                Ok(Some(choice))
            }
            Some(ans) if ans.trim() == "n" => Ok(None),
            Some(_) => Err(ReplResult::ok(vec!["[*] Please input y/n!".to_string()])),
            None => Ok(None),
        }
    }

    async fn cmd_stopforward(&mut self, node_uuid: &str, args: &[String]) -> ReplResult {
        if args.is_empty() && self.has_prompt_channel() {
            let list = self.controller.forward_info(node_uuid);
            if list.is_empty() {
                return ReplResult::err(vec!["[*] Forward service isn't running!".to_string()]);
            }
            let item_lines: Vec<String> = list
                .iter()
                .map(|f| {
                    format!(
                        "\r\n[{}] Listening Addr: {} , Remote Addr: {} , Active Connnections: {}",
                        f.choice, f.local_addr, f.remote_addr, f.active_conns
                    )
                })
                .collect();
            return match self
                .prompt_indexed_stop_choice(PROMPT_STOP_FORWARD, item_lines)
                .await
            {
                Ok(Some(choice)) => match self.controller.forward_stop(node_uuid, choice).await {
                    Ok(_) => ReplResult::ok(vec![
                        "[*] Forward service has been closed successfully!".to_string(),
                    ]),
                    Err(e) => ReplResult::err(vec![format!("[*] stopforward error: {e:#}")]),
                },
                Ok(None) => ReplResult::ok(Vec::new()),
                Err(res) => res,
            };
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
            Ok(_) => ReplResult::err(vec!["[*] Forward service isn't running!".to_string()]),
            Err(e) => ReplResult::err(vec![format!("[*] stopforward error: {e:#}")]),
        }
    }

    async fn cmd_stopbackward(&mut self, node_uuid: &str, args: &[String]) -> ReplResult {
        if args.is_empty() && self.has_prompt_channel() {
            let list = self.controller.backward_info(node_uuid);
            if list.is_empty() {
                return ReplResult::err(vec!["[*] Backward service isn't running!".to_string()]);
            }
            let item_lines: Vec<String> = list
                .iter()
                .map(|b| {
                    format!(
                        "\r\n[{}] Remote Port: {} , Local Port: {} , Active Connnections: {}",
                        b.choice, b.rport, b.lport, b.active_conns
                    )
                })
                .collect();
            return match self
                .prompt_indexed_stop_choice(PROMPT_STOP_BACKWARD, item_lines)
                .await
            {
                Ok(Some(choice)) => {
                    match self.controller.backward_stop(node_uuid, choice, None).await {
                        Ok(_) => ReplResult::ok(vec![
                            "[*] Backward service has been closed successfully!".to_string(),
                        ]),
                        Err(e) => ReplResult::err(vec![format!("[*] stopbackward error: {e:#}")]),
                    }
                }
                Ok(None) => ReplResult::ok(Vec::new()),
                Err(res) => res,
            };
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

    async fn cmd_sshtunnel(&mut self, node_uuid: &str, args: &[String]) -> ReplResult {
        if args.len() == 2 && self.has_prompt_channel() {
            let ssh_addr = &args[0];
            let agent_port = &args[1];
            return match self.prompt_ssh_credentials().await {
                SshPromptOutcome::Ready(method, user, pass, key_path) => {
                    self.push_pending_line("\r\n[*] Waiting for response.....");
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
        match parse_sshtunnel_auth(&args[2..]) {
            Ok((method, user, pass, key_path)) => match self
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
            },
            Err(()) => ReplResult::err(vec![sshtunnel_usage().to_string()]),
        }
    }

    async fn cmd_ssh(&mut self, node_uuid: &str, args: &[String]) -> ReplResult {
        if args.len() == 1 {
            if !self.has_prompt_channel() {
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

        const SSH_USAGE: &str = "Usage: ssh <ip:port> [<user> <pass> | 1 <user> <pass> | 2 <user> <keyfile> | -u <user> [-p <pass>] [-k <keyfile>]]";
        if args.len() < 3 {
            return ReplResult::err(vec![SSH_USAGE.to_string()]);
        }
        let ssh_addr = &args[0];
        match parse_sshtunnel_auth(&args[1..]) {
            Ok((method, user, pass, key_path)) => {
                self.run_ssh_session(
                    node_uuid,
                    method,
                    ssh_addr,
                    &user,
                    &pass,
                    key_path.as_deref(),
                )
                .await
            }
            Err(()) => ReplResult::err(vec![SSH_USAGE.to_string()]),
        }
    }

    fn make_progress_callback(&self) -> Option<ProgressCallback> {
        if !self.show_progress_enabled() {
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
}
