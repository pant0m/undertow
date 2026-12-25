use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use rustyline::error::ReadlineError;
use rustyline::{ColorMode, CompletionType, Config, EditMode};
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use undertow_core::normalize_cli_flags;
use undertow_transport::endpoint::{UpstreamProxy, WireMode};

use undertow_server::control::{
    run_attach_client, AttachClientOptions, ControlEndpointConfig, ControlServer,
};
use undertow_server::repl::{
    format_event, PromptRequest, ReplEditor, ReplHelper, ReplResult, ReplSession,
};
use undertow_server::{Controller, ControllerConfig, ControllerMode};

#[derive(Debug, Parser)]
#[command(
    name = "undertow-server",
    about = "Undertow multi-hop tunnel server and controller console"
)]
struct CliArgs {
    /// Shared secret for frame encryption and pre-authentication
    #[arg(short = 's', long = "secret", default_value = "")]
    secret: String,

    /// Passive listen port or ip:port
    #[arg(short = 'l', long = "listen")]
    listen: Option<String>,

    /// Active target node address(es) (ip:port); repeat `-c` to connect multiple roots concurrently
    #[arg(short = 'c', long = "connect")]
    connect: Vec<String>,

    /// SOCKS5 proxy address for active connections (ip:port)
    #[arg(long = "socks5-proxy", default_value = "")]
    socks5_proxy: String,

    /// SOCKS5 proxy username
    #[arg(long = "socks5-proxyu", default_value = "")]
    socks5_proxyu: String,

    /// SOCKS5 proxy password
    #[arg(long = "socks5-proxyp", default_value = "")]
    socks5_proxyp: String,

    /// HTTP CONNECT proxy address for active connections (ip:port)
    #[arg(long = "http-proxy", default_value = "")]
    http_proxy: String,

    /// Downstream wire mode: raw, ws or http
    #[arg(long = "down", default_value = "raw")]
    down: String,

    /// SNI / WS domain name
    #[arg(long = "domain", default_value = "")]
    domain: String,

    /// Enable TLS transport
    #[arg(long = "tls-enable", default_value_t = false)]
    tls_enable: bool,

    /// Send periodic heartbeat packet to root node
    #[arg(long = "heartbeat", default_value_t = false)]
    heartbeat: bool,

    /// Disable native root link reconnect (exit session handling on root drop instead of reconnecting)
    #[arg(long = "no-root-reconnect", default_value_t = false)]
    no_root_reconnect: bool,

    /// Active root reconnect interval in seconds
    #[arg(long = "reconnect-interval", default_value_t = 2)]
    reconnect_interval: u64,

    /// Command(s) to execute sequentially once root link is online; exits when all finish
    #[arg(short = 'e', long = "exec")]
    exec: Vec<String>,

    /// Keep executing `--exec` commands even if one fails
    #[arg(long = "continue-on-error", default_value_t = false)]
    continue_on_error: bool,

    /// Exit with non-zero status code if a command fails (also applies to stdin batch mode)
    #[arg(long = "strict", default_value_t = false)]
    strict: bool,

    /// Enter REPL immediately without waiting for initial root node connection
    #[arg(long = "no-wait", default_value_t = false)]
    no_wait: bool,

    /// Timeout in seconds to wait for initial root connection before REPL/batch execution
    #[arg(long = "ready-timeout", default_value_t = 30)]
    ready_timeout: u64,

    /// Run continuously as a background/service daemon (never exits on stdin EOF; attach via `undertow-server attach`)
    #[arg(long = "daemon", default_value_t = false)]
    daemon: bool,

    /// Local Unix domain socket path for `undertow-server attach` (0600 permissions)
    #[arg(long = "control-socket")]
    control_socket: Option<PathBuf>,

    /// Optional TCP control endpoint (ip:port) authenticated with `-s/--secret` for `undertow-server attach`
    #[arg(long = "control-addr")]
    control_addr: Option<String>,

    #[command(subcommand)]
    command: Option<ServerSubcommand>,
}

#[derive(Debug, Subcommand)]
enum ServerSubcommand {
    /// Attach an interactive or batch console to a running resident undertow-server daemon
    Attach(AttachCliArgs),
}

#[derive(Debug, clap::Args)]
struct AttachCliArgs {
    /// Unix domain control socket path of the resident daemon
    #[arg(long = "control-socket")]
    control_socket: Option<PathBuf>,

    /// TCP control address (ip:port) of the resident daemon
    #[arg(long = "control-addr")]
    control_addr: Option<String>,

    /// Shared secret used when authenticating over --control-addr
    #[arg(short = 's', long = "secret")]
    secret: Option<String>,

    /// Command(s) to execute sequentially against the daemon before detaching
    #[arg(short = 'e', long = "exec")]
    exec: Vec<String>,

    /// Keep executing `--exec` commands even if one fails
    #[arg(long = "continue-on-error", default_value_t = false)]
    continue_on_error: bool,

    /// Exit with non-zero status code if a command fails
    #[arg(long = "strict", default_value_t = false)]
    strict: bool,
}

fn color_output_enabled() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn print_lines(lines: &[String]) {
    let mut out = std::io::stdout().lock();
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
    let _ = out.flush();
}

fn write_prompt_block(req: &PromptRequest) {
    let mut out = std::io::stdout().lock();
    for l in &req.pre_lines {
        let _ = writeln!(out, "{l}");
    }
    let _ = write!(out, "{}", req.prompt);
    let _ = out.flush();
}

fn spawn_batch_event_printer(
    controller: &Controller,
    out_lock: Arc<AsyncMutex<()>>,
    stop_ev: Arc<Notify>,
) -> JoinHandle<()> {
    let mut ev_rx = controller.subscribe_events();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_ev.notified() => break,
                res = ev_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            if let Some(text) = format_event(&ev) {
                                let _guard = out_lock.lock().await;
                                print_lines(&[text]);
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    })
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut args = CliArgs::parse_from(normalize_cli_flags(std::env::args()));
    if let Some(ServerSubcommand::Attach(sub)) = args.command.take() {
        let opts = AttachClientOptions {
            unix_socket: sub.control_socket.or(args.control_socket),
            tcp_addr: sub.control_addr.or(args.control_addr),
            secret: sub.secret.unwrap_or(args.secret),
            exec: if sub.exec.is_empty() {
                args.exec
            } else {
                sub.exec
            },
            continue_on_error: sub.continue_on_error || args.continue_on_error,
            strict: sub.strict || args.strict,
        };
        return run_attach_client(opts).await;
    }

    if args.daemon && !args.exec.is_empty() {
        anyhow::bail!(
            "cannot combine --daemon with -e/--exec; start the daemon first, then run `undertow-server attach -e ...`"
        );
    }

    let proxy = UpstreamProxy::from_cli_options(
        &args.socks5_proxy,
        &args.socks5_proxyu,
        &args.socks5_proxyp,
        &args.http_proxy,
    );

    let mode = match (&args.listen, args.connect.as_slice()) {
        (Some(l), []) if proxy == UpstreamProxy::Direct => {
            ControllerMode::Passive { listen: l.clone() }
        }
        (None, [only]) => ControllerMode::Active {
            connect: only.clone(),
        },
        (None, many) if many.len() > 1 => ControllerMode::ActiveList {
            connects: many.to_vec(),
        },
        _ => anyhow::bail!(
            "specify either -l/--listen <port|ip:port> (without proxy) or one or more -c/--connect <ip:port>"
        ),
    };

    let mut config = ControllerConfig::new(mode, args.secret.clone());
    config.wire_mode = WireMode::parse(&args.down);
    config.tls_enable = args.tls_enable;
    config.domain = args.domain.clone();
    config.proxy = proxy;
    config.heartbeat = args.heartbeat;
    config.root_reconnect = !args.no_root_reconnect;
    config.reconnect_interval_secs = args.reconnect_interval.max(1);

    let controller = Controller::start(config).await?;
    if let Some(addr) = controller.local_addr() {
        println!("[*] undertow-server listening on {addr}");
        let _ = std::io::stdout().flush();
    }

    let control_server =
        if args.daemon || args.control_socket.is_some() || args.control_addr.is_some() {
            let mut ctrl_cfg = ControlEndpointConfig {
                unix_socket: args.control_socket.clone(),
                tcp_addr: args.control_addr.clone(),
                secret: args.secret.clone(),
            };
            if ctrl_cfg.unix_socket.is_none() && ctrl_cfg.tcp_addr.is_none() {
                #[cfg(unix)]
                {
                    ctrl_cfg.unix_socket =
                        Some(undertow_server::control::default_control_socket_path());
                }
                #[cfg(not(unix))]
                {
                    ctrl_cfg.tcp_addr =
                        Some(undertow_server::control::DEFAULT_TCP_CONTROL_ADDR.to_string());
                }
            }
            let srv = match ControlServer::start(controller.clone(), ctrl_cfg).await {
                Ok(s) => s,
                Err(e) => {
                    controller.shutdown();
                    return Err(e);
                }
            };
            if let Some(p) = srv.unix_socket_path() {
                println!("[*] Control socket listening on {}", p.display());
            }
            if let Some(a) = srv.tcp_local_addr() {
                println!("[*] Control TCP listening on {a}");
            }
            let _ = std::io::stdout().flush();
            Some(srv)
        } else {
            None
        };

    if args.daemon {
        return run_daemon_resident(controller, control_server).await;
    }

    if !args.no_wait {
        if let Err(e) = controller
            .wait_until_ready(Duration::from_secs(args.ready_timeout.max(1)))
            .await
        {
            if let Some(srv) = control_server {
                srv.shutdown().await;
            }
            controller.shutdown();
            return Err(e);
        }
        println!("[*] Connected to root node; entering console.");
        let _ = std::io::stdout().flush();
    }

    let stdin_is_tty = std::io::stdin().is_terminal();

    let res = if !args.exec.is_empty() {
        run_exec_commands(&controller, &args).await
    } else if !stdin_is_tty {
        run_stdin_batch(&controller, args.strict).await
    } else {
        run_interactive_tty(controller.clone()).await
    };
    if let Some(srv) = control_server {
        srv.shutdown().await;
    }
    res
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_daemon_resident(
    controller: Controller,
    control_server: Option<ControlServer>,
) -> Result<()> {
    println!("[*] undertow-server running in resident daemon mode (attach via `undertow-server attach`).");
    let _ = std::io::stdout().flush();

    let out_lock = Arc::new(AsyncMutex::new(()));
    let stop_ev = Arc::new(Notify::new());
    let ev_task = spawn_batch_event_printer(&controller, out_lock, stop_ev.clone());

    tokio::select! {
        _ = wait_for_termination_signal() => {}
        _ = controller.wait_until_shutdown() => {}
    }

    stop_ev.notify_waiters();
    ev_task.abort();
    if let Some(srv) = control_server {
        srv.shutdown().await;
    }
    controller.shutdown();
    let _ = controller.wait_stopped(Duration::from_secs(5)).await;
    println!("[*] undertow-server daemon stopped.");
    let _ = std::io::stdout().flush();
    Ok(())
}

async fn execute_with_stdin_prompts(
    session: &Arc<AsyncMutex<ReplSession>>,
    prompt_rx: &mut mpsc::Receiver<PromptRequest>,
    stdin_reader: &mut Lines<BufReader<tokio::io::Stdin>>,
    out_lock: &Arc<AsyncMutex<()>>,
    cmd: &str,
) -> ReplResult {
    let sess_c = session.clone();
    let cmd_c = cmd.to_string();
    let mut task = tokio::spawn(async move {
        let mut s = sess_c.lock().await;
        s.execute(&cmd_c).await
    });

    let mut prompt_open = true;
    let mut res = loop {
        tokio::select! {
            joined = &mut task => {
                break match joined {
                    Ok(r) => r,
                    Err(_) => ReplResult::failed_task(),
                };
            }
            maybe_req = prompt_rx.recv(), if prompt_open => {
                match maybe_req {
                    Some(req) => {
                        {
                            let _guard = out_lock.lock().await;
                            write_prompt_block(&req);
                        }
                        let answer = match tokio::time::timeout(
                            Duration::from_secs(300),
                            stdin_reader.next_line(),
                        )
                        .await
                        {
                            Ok(Ok(Some(line))) => Some(line),
                            _ => None,
                        };
                        let _ = req.reply.send(answer);
                    }
                    None => prompt_open = false,
                }
            }
        }
    };

    let extra = {
        let mut s = session.lock().await;
        let lines = s.drain_session_output();
        s.cleanup_finished_session().await;
        lines
    };
    if !extra.is_empty() {
        res.lines.extend(extra);
    }
    res
}

async fn run_exec_commands(controller: &Controller, args: &CliArgs) -> Result<()> {
    let (prompt_tx, mut prompt_rx) = mpsc::channel::<PromptRequest>(16);
    let mut session = ReplSession::new(controller.clone());
    session.set_color(color_output_enabled());
    session.set_prompt_channel(prompt_tx);
    let shared_session = Arc::new(AsyncMutex::new(session));
    let out_lock = Arc::new(AsyncMutex::new(()));
    let stop_ev = Arc::new(Notify::new());
    let ev_task = spawn_batch_event_printer(controller, out_lock.clone(), stop_ev.clone());

    let mut stdin_reader = BufReader::new(tokio::io::stdin()).lines();
    let mut failed = false;
    for cmd in &args.exec {
        {
            let _guard = out_lock.lock().await;
            print_lines(&[format!(">> {cmd}")]);
        }
        let res = execute_with_stdin_prompts(
            &shared_session,
            &mut prompt_rx,
            &mut stdin_reader,
            &out_lock,
            cmd,
        )
        .await;
        {
            let _guard = out_lock.lock().await;
            print_lines(&res.lines);
        }
        if !res.ok && (args.strict || !args.continue_on_error) {
            failed = true;
            break;
        }
        if res.exit {
            break;
        }
    }

    stop_ev.notify_waiters();
    ev_task.abort();
    controller.shutdown();
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

async fn run_stdin_batch(controller: &Controller, strict: bool) -> Result<()> {
    let (prompt_tx, mut prompt_rx) = mpsc::channel::<PromptRequest>(16);
    let mut session = ReplSession::new(controller.clone());
    session.set_color(color_output_enabled());
    session.set_prompt_channel(prompt_tx);
    let shared_session = Arc::new(AsyncMutex::new(session));
    let out_lock = Arc::new(AsyncMutex::new(()));
    let stop_ev = Arc::new(Notify::new());
    let ev_task = spawn_batch_event_printer(controller, out_lock.clone(), stop_ev.clone());

    let mut reader = BufReader::new(tokio::io::stdin()).lines();
    let mut failed = false;
    loop {
        let next = {
            let notify_opt = shared_session.lock().await.session_notify();
            tokio::select! {
                l = reader.next_line() => l?,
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
                    if !extra.is_empty() {
                        let _guard = out_lock.lock().await;
                        print_lines(&extra);
                    }
                    continue;
                }
            }
        };

        let Some(line) = next else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        {
            let _guard = out_lock.lock().await;
            print_lines(&[format!(">> {trimmed}")]);
        }
        let res = execute_with_stdin_prompts(
            &shared_session,
            &mut prompt_rx,
            &mut reader,
            &out_lock,
            trimmed,
        )
        .await;
        {
            let _guard = out_lock.lock().await;
            print_lines(&res.lines);
        }
        if !res.ok && strict {
            failed = true;
            break;
        }
        if res.exit {
            break;
        }
    }

    stop_ev.notify_waiters();
    ev_task.abort();
    controller.shutdown();
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

async fn tty_readline(
    rl: Arc<std::sync::Mutex<ReplEditor>>,
    prompt: String,
) -> rustyline::Result<String> {
    tokio::task::spawn_blocking(move || rl.lock().unwrap().readline(&prompt))
        .await
        .unwrap_or(Err(ReadlineError::Eof))
}

async fn run_interactive_tty(controller: Controller) -> Result<()> {
    let config = Config::builder()
        .completion_type(CompletionType::List)
        .color_mode(ColorMode::Enabled)
        .edit_mode(EditMode::Emacs)
        .auto_add_history(true)
        .build();

    let use_color = color_output_enabled();
    let (prompt_tx, mut prompt_rx) = mpsc::channel::<PromptRequest>(16);
    let mut session = ReplSession::new(controller.clone());
    session.set_progress(true);
    session.set_color(use_color);
    session.set_prompt_channel(prompt_tx);

    let selected_handle = session.selected_handle();
    let shared_session = Arc::new(AsyncMutex::new(session));
    let shared_rl = Arc::new(std::sync::Mutex::new(ReplEditor::with_config(config)?));

    let ctrl_for_ids = controller.clone();
    let helper = ReplHelper::new(selected_handle, move || {
        ctrl_for_ids
            .topology_snapshot()
            .iter_nodes()
            .map(|n| n.id_num)
            .collect()
    });
    shared_rl.lock().unwrap().set_helper(Some(helper));

    // Note: intentionally avoid rustyline ExternalPrinter here — its pipe-based select loop ignores
    // bytes already buffered inside rustyline's internal BufReader, stalling burst/pasted input.
    let mut ev_rx = controller.subscribe_events();
    let stop_ev = Arc::new(Notify::new());
    let stop_ev_thread = stop_ev.clone();

    let ev_forward_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_ev_thread.notified() => break,
                res = ev_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            if let Some(text) = format_event(&ev) {
                                println!("{text}");
                                let _ = std::io::stdout().flush();
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    });

    let mut loop_err: Option<anyhow::Error> = None;
    'outer: loop {
        let (leftover, prompt) = {
            let mut s = shared_session.lock().await;
            s.cleanup_finished_session().await;
            (s.drain_session_output(), s.prompt())
        };
        for l in leftover {
            println!("{l}");
        }
        let _ = std::io::stdout().flush();

        let mut top_task = tokio::task::spawn(tty_readline(shared_rl.clone(), prompt));
        let read_res = loop {
            let notify_opt = shared_session.lock().await.session_notify();
            tokio::select! {
                r = &mut top_task => {
                    break r.unwrap_or(Err(ReadlineError::Eof));
                }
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
                    for l in extra {
                        println!("{l}");
                    }
                    let _ = std::io::stdout().flush();
                }
            }
        };

        match read_res {
            Ok(line) => {
                let in_sess = shared_session.lock().await.is_in_session_mode();
                if !in_sess && !line.trim().is_empty() {
                    let _ = shared_rl.lock().unwrap().add_history_entry(line.trim());
                }
                let sess_c = shared_session.clone();
                let mut cmd_task = tokio::spawn(async move {
                    let mut s = sess_c.lock().await;
                    s.execute(&line).await
                });
                let mut prompt_open = true;
                let result = loop {
                    tokio::select! {
                        r = &mut cmd_task => {
                            break r.unwrap_or_else(|_| ReplResult::failed_task());
                        }
                        maybe_req = prompt_rx.recv(), if prompt_open => {
                            match maybe_req {
                                Some(req) => {
                                    for l in &req.pre_lines {
                                        println!("{l}");
                                    }
                                    let _ = std::io::stdout().flush();
                                    let ans = tty_readline(shared_rl.clone(), req.prompt).await.ok();
                                    let _ = req.reply.send(ans);
                                }
                                None => prompt_open = false,
                            }
                        }
                    }
                };
                let extra = {
                    let mut s = shared_session.lock().await;
                    let v = s.drain_session_output();
                    s.cleanup_finished_session().await;
                    v
                };
                for l in result.lines.iter().chain(extra.iter()) {
                    println!("{l}");
                }
                let _ = std::io::stdout().flush();
                if result.exit {
                    break 'outer;
                }
            }
            Err(ReadlineError::Interrupted) => {
                let in_sess = shared_session.lock().await.is_in_session_mode();
                if in_sess {
                    let lines = shared_session.lock().await.leave_active_session().await;
                    for l in lines {
                        println!("{l}");
                    }
                    let _ = std::io::stdout().flush();
                } else {
                    let msg = "[*] Please use 'exit' to exit undertow or use 'back' to return to parent panel";
                    if use_color {
                        println!("\x1b[33m{msg}\x1b[0m");
                    } else {
                        println!("{msg}");
                    }
                }
            }
            Err(ReadlineError::Eof) => {
                if shared_session.lock().await.is_in_session_mode() {
                    let lines = shared_session.lock().await.leave_active_session().await;
                    for l in lines {
                        println!("{l}");
                    }
                    let _ = std::io::stdout().flush();
                    continue;
                }
                break 'outer;
            }
            Err(e) => {
                loop_err = Some(e.into());
                break 'outer;
            }
        }
    }

    stop_ev.notify_waiters();
    ev_forward_task.abort();
    controller.shutdown();
    if let Some(e) = loop_err {
        return Err(e);
    }
    Ok(())
}
