use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rustyline::error::ReadlineError;
use rustyline::{ColorMode, CompletionType, Config, EditMode};
use tokio::io::{AsyncBufReadExt, BufReader, Lines, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_core::parse_listen_addr;
use undertow_transport::{active_preauth, BoxStream};

use crate::repl::{ReplEditor, ReplHelper};

#[cfg(unix)]
use super::default_control_socket_path;
use super::protocol::{read_server_frame, write_client_frame, ClientFrame, ServerFrame};
#[cfg(not(unix))]
use super::DEFAULT_TCP_CONTROL_ADDR;

#[derive(Clone)]
pub struct AttachClientOptions {
    pub unix_socket: Option<PathBuf>,
    pub tcp_addr: Option<String>,
    pub secret: String,
    pub admin_token: Option<String>,
    pub json: bool,
    pub exec: Vec<String>,
    pub continue_on_error: bool,
    pub strict: bool,
}

impl std::fmt::Debug for AttachClientOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachClientOptions")
            .field("unix_socket", &self.unix_socket)
            .field("tcp_addr", &self.tcp_addr)
            .field("secret", &"<redacted>")
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "<redacted>"),
            )
            .field("json", &self.json)
            .field("exec", &self.exec)
            .finish()
    }
}

pub async fn run_attach_client(opts: AttachClientOptions) -> Result<()> {
    let stream = connect_control_endpoint(&opts).await?;
    let (mut rd, mut wr) = tokio::io::split(stream);

    let use_color =
        !opts.json && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    write_client_frame(&mut wr, &ClientFrame::Hello { color: use_color }).await?;

    let (mut prompt, selected_init, mut in_session, node_ids_init) = match timeout(
        Duration::from_secs(10),
        read_server_frame(&mut rd),
    )
    .await
    {
        Ok(Ok(Some(ServerFrame::Welcome {
            prompt,
            selected_node,
            in_session,
            node_ids,
        }))) => (prompt, selected_node, in_session, node_ids),
        Ok(Ok(None)) | Ok(Err(_)) => {
            bail!("control connection rejected by undertow-server (check --admin-token or control socket)")
        }
        _ => bail!("timed out waiting for control handshake from undertow-server"),
    };

    if opts.json {
        return run_attach_json(&mut rd, &mut wr, &opts).await;
    }

    if !opts.exec.is_empty() {
        return run_attach_exec(&mut rd, &mut wr, &opts).await;
    }

    if !std::io::stdin().is_terminal() {
        return run_attach_stdin_batch(&mut rd, &mut wr, opts.strict, &mut in_session).await;
    }

    run_attach_interactive_tty(
        &mut rd,
        &mut wr,
        &mut prompt,
        selected_init,
        &mut in_session,
        node_ids_init,
    )
    .await
}

async fn connect_control_endpoint(opts: &AttachClientOptions) -> Result<BoxStream> {
    if let Some(raw_addr) = &opts.tcp_addr {
        let (target, _) = parse_listen_addr(raw_addr)
            .map_err(|_| anyhow::anyhow!("invalid --control-addr {raw_addr:?}"))?;
        let mut tcp = timeout(Duration::from_secs(10), TcpStream::connect(&target))
            .await
            .map_err(|_| anyhow::anyhow!("timed out connecting to --control-addr {target}"))?
            .with_context(|| format!("failed to connect to --control-addr {target}"))?;
        let _ = tcp.set_nodelay(true);
        let admin_token = opts
            .admin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "TCP --control-addr attach requires --admin-token, --admin-token-file, or UNDERTOW_ADMIN_TOKEN (never uses -s fleet secret)"
                )
            })?;
        let outcome = active_preauth(&mut tcp, admin_token).await.map_err(|_| {
            anyhow::anyhow!("control admin-token handshake failed against {target}")
        })?;
        return Ok(Box::new(super::encrypted::EncryptedControlStream::new(
            tcp,
            outcome.sealer,
            outcome.opener,
        )));
    }

    #[cfg(unix)]
    {
        let sock_path = opts
            .unix_socket
            .clone()
            .unwrap_or_else(default_control_socket_path);
        let stream = timeout(
            Duration::from_secs(5),
            tokio::net::UnixStream::connect(&sock_path),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "timed out connecting to control socket {}",
                sock_path.display()
            )
        })?
        .with_context(|| {
            format!(
                "failed to connect to undertow-server daemon socket {} (is `undertow-server --daemon` running?)",
                sock_path.display()
            )
        })?;
        Ok(Box::new(stream))
    }

    #[cfg(not(unix))]
    {
        if opts.unix_socket.is_some() {
            bail!("--control-socket is only supported on Unix platforms; use --control-addr <ip:port>");
        }
        let mut tcp = timeout(
            Duration::from_secs(10),
            TcpStream::connect(DEFAULT_TCP_CONTROL_ADDR),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting to {DEFAULT_TCP_CONTROL_ADDR}"))?
        .with_context(|| format!("failed to connect to {DEFAULT_TCP_CONTROL_ADDR}"))?;
        let _ = tcp.set_nodelay(true);
        let admin_token = opts
            .admin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("TCP control attach requires --admin-token"))?;
        let outcome = active_preauth(&mut tcp, admin_token)
            .await
            .map_err(|_| anyhow::anyhow!("control admin-token handshake failed"))?;
        Ok(Box::new(super::encrypted::EncryptedControlStream::new(
            tcp,
            outcome.sealer,
            outcome.opener,
        )))
    }
}

fn print_lines(lines: &[String]) {
    let mut out = std::io::stdout().lock();
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
    let _ = out.flush();
}

fn print_prompt_req(pre_lines: &[String], prompt: &str) {
    let mut out = std::io::stdout().lock();
    for l in pre_lines {
        let _ = writeln!(out, "{l}");
    }
    let _ = write!(out, "{prompt}");
    let _ = out.flush();
}

async fn await_command_done_with_stdin(
    rd: &mut ReadHalf<BoxStream>,
    wr: &mut WriteHalf<BoxStream>,
    stdin_lines: &mut Lines<BufReader<tokio::io::Stdin>>,
) -> Result<Option<(bool, bool, bool)>> {
    loop {
        match read_server_frame(rd).await? {
            Some(ServerFrame::AsyncLines { lines }) => print_lines(&lines),
            Some(ServerFrame::PromptReq { pre_lines, prompt }) => {
                print_prompt_req(&pre_lines, &prompt);
                let answer = match timeout(Duration::from_secs(300), stdin_lines.next_line()).await
                {
                    Ok(Ok(Some(line))) => Some(line),
                    _ => None,
                };
                write_client_frame(wr, &ClientFrame::PromptReply { answer }).await?;
            }
            Some(ServerFrame::CommandDone {
                lines,
                ok,
                exit,
                in_session,
                ..
            }) => {
                print_lines(&lines);
                return Ok(Some((ok, exit, in_session)));
            }
            Some(ServerFrame::Welcome { .. }) => {}
            None => return Ok(None),
        }
    }
}

async fn run_attach_exec(
    rd: &mut ReadHalf<BoxStream>,
    wr: &mut WriteHalf<BoxStream>,
    opts: &AttachClientOptions,
) -> Result<()> {
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut failed = false;

    for cmd in &opts.exec {
        print_lines(&[format!(">> {cmd}")]);
        write_client_frame(wr, &ClientFrame::ExecuteLine { line: cmd.clone() }).await?;
        let Some((ok, exit, _)) = await_command_done_with_stdin(rd, wr, &mut stdin_lines).await?
        else {
            break;
        };
        if !ok && (opts.strict || !opts.continue_on_error) {
            failed = true;
            break;
        }
        if exit {
            break;
        }
    }

    if failed {
        std::process::exit(1);
    }
    Ok(())
}

async fn run_attach_stdin_batch(
    rd: &mut ReadHalf<BoxStream>,
    wr: &mut WriteHalf<BoxStream>,
    strict: bool,
    in_session: &mut bool,
) -> Result<()> {
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut failed = false;

    loop {
        let next_line = tokio::select! {
            l = stdin_lines.next_line() => l?,
            srv = read_server_frame(rd) => {
                match srv? {
                    Some(ServerFrame::AsyncLines { lines }) => {
                        print_lines(&lines);
                        continue;
                    }
                    Some(_) => continue,
                    None => break,
                }
            }
        };

        let Some(line) = next_line else {
            if *in_session {
                let _ = write_client_frame(wr, &ClientFrame::Eof).await;
                let _ = await_command_done_with_stdin(rd, wr, &mut stdin_lines).await?;
            }
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        print_lines(&[format!(">> {trimmed}")]);
        write_client_frame(
            wr,
            &ClientFrame::ExecuteLine {
                line: trimmed.to_string(),
            },
        )
        .await?;

        let Some((ok, exit, sess_now)) =
            await_command_done_with_stdin(rd, wr, &mut stdin_lines).await?
        else {
            break;
        };
        *in_session = sess_now;
        if !ok && strict {
            failed = true;
            break;
        }
        if exit {
            break;
        }
    }

    if failed {
        std::process::exit(1);
    }
    Ok(())
}

async fn tty_readline(rl: Arc<Mutex<ReplEditor>>, prompt: String) -> rustyline::Result<String> {
    tokio::task::spawn_blocking(move || rl.lock().unwrap().readline(&prompt))
        .await
        .unwrap_or(Err(ReadlineError::Eof))
}

async fn run_attach_interactive_tty(
    rd: &mut ReadHalf<BoxStream>,
    wr: &mut WriteHalf<BoxStream>,
    current_prompt: &mut String,
    selected_init: Option<usize>,
    in_session: &mut bool,
    node_ids_init: Vec<usize>,
) -> Result<()> {
    let config = Config::builder()
        .completion_type(CompletionType::List)
        .color_mode(ColorMode::Enabled)
        .edit_mode(EditMode::Emacs)
        .auto_add_history(true)
        .build();

    let selected_handle = Arc::new(Mutex::new(selected_init));
    let node_ids_cache = Arc::new(Mutex::new(node_ids_init));
    let ids_for_helper = node_ids_cache.clone();
    let helper = ReplHelper::new(selected_handle.clone(), move || {
        ids_for_helper.lock().unwrap().clone()
    })
    .with_attached_mode(true);

    let shared_rl = Arc::new(Mutex::new(ReplEditor::with_config(config)?));
    shared_rl.lock().unwrap().set_helper(Some(helper));

    'outer: loop {
        let mut rl_task = tokio::spawn(tty_readline(shared_rl.clone(), current_prompt.clone()));
        let read_res = loop {
            tokio::select! {
                r = &mut rl_task => break r.unwrap_or(Err(ReadlineError::Eof)),
                srv = read_server_frame(rd) => {
                    match srv? {
                        Some(ServerFrame::AsyncLines { lines }) => print_lines(&lines),
                        Some(_) => {}
                        None => {
                            rl_task.abort();
                            print_lines(&["[*] Connection to undertow-server daemon closed.".to_string()]);
                            break 'outer;
                        }
                    }
                }
            }
        };

        let outbound = match read_res {
            Ok(line) => {
                if !*in_session && !line.trim().is_empty() {
                    let _ = shared_rl.lock().unwrap().add_history_entry(line.trim());
                }
                ClientFrame::ExecuteLine { line }
            }
            Err(ReadlineError::Interrupted) => ClientFrame::Interrupt,
            Err(ReadlineError::Eof) => ClientFrame::Eof,
            Err(e) => return Err(e.into()),
        };

        write_client_frame(wr, &outbound).await?;

        loop {
            match read_server_frame(rd).await? {
                Some(ServerFrame::AsyncLines { lines }) => print_lines(&lines),
                Some(ServerFrame::PromptReq { pre_lines, prompt }) => {
                    print_lines(&pre_lines);
                    let answer = tty_readline(shared_rl.clone(), prompt).await.ok();
                    write_client_frame(wr, &ClientFrame::PromptReply { answer }).await?;
                }
                Some(ServerFrame::CommandDone {
                    lines,
                    exit,
                    prompt,
                    selected_node,
                    in_session: sess_now,
                    node_ids,
                    ..
                }) => {
                    print_lines(&lines);
                    *current_prompt = prompt;
                    *in_session = sess_now;
                    *selected_handle.lock().unwrap() = selected_node;
                    *node_ids_cache.lock().unwrap() = node_ids;
                    if exit {
                        break 'outer;
                    }
                    break;
                }
                Some(ServerFrame::Welcome { .. }) => {}
                None => {
                    print_lines(&["[*] Connection to undertow-server daemon closed.".to_string()]);
                    break 'outer;
                }
            }
        }
    }

    Ok(())
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Redacts credential key=value pairs (`pass=...`, `password=...`, `secret=...`, tokens) from
/// command output so `attach --json` never leaks SOCKS or admin passwords.
pub fn redact_credentials_line(line: &str) -> String {
    let clean = strip_ansi_codes(line);
    let mut out = String::with_capacity(clean.len());
    for part in clean.split_inclusive(char::is_whitespace) {
        let token = part.trim_end_matches(char::is_whitespace);
        let ws = &part[token.len()..];
        if let Some(eq) = token.find('=') {
            let key = token[..eq].to_ascii_lowercase();
            if matches!(
                key.as_str(),
                "pass" | "password" | "secret" | "token" | "admin_token" | "admin-token"
            ) {
                out.push_str(&token[..eq]);
                out.push_str("=***");
                out.push_str(ws);
                continue;
            }
        }
        out.push_str(part);
    }
    out
}

fn emit_json_line(value: &serde_json::Value) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Ok(text) = serde_json::to_string(value) {
        let _ = writeln!(out, "{text}");
    }
    let _ = out.flush();
}

async fn run_attach_json(
    rd: &mut ReadHalf<BoxStream>,
    wr: &mut WriteHalf<BoxStream>,
    opts: &AttachClientOptions,
) -> Result<()> {
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut commands: std::collections::VecDeque<String> = opts.exec.iter().cloned().collect();
    if commands.is_empty() {
        while let Ok(Ok(Some(line))) =
            timeout(Duration::from_secs(300), stdin_lines.next_line()).await
        {
            let t = line.trim();
            if !t.is_empty() {
                commands.push_back(t.to_string());
            }
        }
    }

    let mut failed = false;
    while let Some(cmd) = commands.pop_front() {
        emit_json_line(&serde_json::json!({
            "type": "command",
            "line": redact_command_line(&cmd),
        }));
        write_client_frame(wr, &ClientFrame::ExecuteLine { line: cmd }).await?;
        let mut exit_now = false;
        loop {
            match timeout(Duration::from_secs(300), read_server_frame(rd)).await {
                Ok(Ok(Some(ServerFrame::AsyncLines { lines }))) => {
                    let redacted: Vec<String> =
                        lines.iter().map(|l| redact_credentials_line(l)).collect();
                    emit_json_line(&serde_json::json!({ "type": "output", "lines": redacted }));
                }
                Ok(Ok(Some(ServerFrame::PromptReq { .. }))) => {
                    let _ =
                        write_client_frame(wr, &ClientFrame::PromptReply { answer: None }).await;
                    emit_json_line(&serde_json::json!({
                        "type": "error",
                        "code": "interactive_prompt_not_supported",
                        "message": "interactive prompt is not supported in --json mode; pass non-interactive command arguments",
                    }));
                    failed = true;
                    exit_now = true;
                    break;
                }
                Ok(Ok(Some(ServerFrame::CommandDone {
                    lines,
                    ok,
                    exit,
                    in_session,
                    ..
                }))) => {
                    let redacted: Vec<String> =
                        lines.iter().map(|l| redact_credentials_line(l)).collect();
                    emit_json_line(&serde_json::json!({
                        "type": "command_done",
                        "ok": ok,
                        "exit": exit,
                        "in_session": in_session,
                        "lines": redacted,
                    }));
                    if !ok {
                        failed = true;
                    }
                    if exit || (!ok && (opts.strict || !opts.continue_on_error)) {
                        exit_now = true;
                    }
                    break;
                }
                Ok(Ok(Some(ServerFrame::Welcome { .. }))) => continue,
                _ => {
                    emit_json_line(&serde_json::json!({
                        "type": "error",
                        "code": "control_connection_lost",
                        "message": "control connection closed before command completed",
                    }));
                    failed = true;
                    exit_now = true;
                    break;
                }
            }
        }
        if exit_now {
            break;
        }
    }

    emit_json_line(&serde_json::json!({ "type": "completed", "success": !failed }));
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

/// Redacts secrets embedded in a command line, including positional passwords for `socks` and
/// `ssh` plus any `key=value` credential arguments.
pub fn redact_command_line(line: &str) -> String {
    let trimmed = line.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.is_empty() {
        return String::new();
    }
    let mut out = parts[0].to_string();
    for (i, tok) in parts.iter().enumerate().skip(1) {
        out.push(' ');
        let redact_positional = match parts[0].to_ascii_lowercase().as_str() {
            // socks <lport> <user> <pass>
            "socks" => i == 3,
            // ssh <ip:port> <user> <pass>  OR  ssh <ip:port> <method> <user> <pass|key>
            "ssh" => {
                if parts.len() == 4 {
                    i == 3
                } else if parts.len() >= 5 && (parts[2] == "1" || parts[2] == "2") {
                    i == 4
                } else {
                    false
                }
            }
            _ => false,
        };
        if redact_positional {
            out.push_str("***");
        } else {
            out.push_str(tok);
        }
    }
    redact_credentials_line(&out)
}
