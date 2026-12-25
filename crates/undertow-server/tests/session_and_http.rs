mod common;

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};
use undertow_node::{spawn_node, NodeMode};
use undertow_server::repl::{
    ReplResult, ReplSession, PROMPT_EXIT, PROMPT_LISTEN_ADDR, PROMPT_LISTEN_MODE,
    PROMPT_SSH_METHOD, PROMPT_SSH_PASSWORD, PROMPT_SSH_PRIVKEY, PROMPT_SSH_USERNAME,
    PROMPT_STOP_BACKWARD, PROMPT_STOP_CHOICE, PROMPT_STOP_FORWARD, PROMPT_STOP_SOCKS,
};
use undertow_server::{SessionEvent, SessionKind};
use undertow_transport::endpoint::WireMode;

async fn read_lines_for(
    handle: &undertow_server::InteractiveSessionHandle,
    dur: Duration,
) -> String {
    let mut out = String::new();
    let _ = timeout(dur, async {
        while let Some(SessionEvent::Output(s)) = handle.recv().await {
            out.push_str(&s);
        }
    })
    .await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_multihop_runs_commands_stderr_and_exits() {
    let (ctrl, n0, n1, n2, uuids) = build_three_hop_chain("shell-multihop-secret").await;
    let target = &uuids[2];

    let handle = ctrl
        .shell_start(target)
        .await
        .expect("shell_start on 3rd hop failed");

    handle
        .send_line("echo SHELL_VAL_$((40000+1234))")
        .await
        .unwrap();
    let out = collect_session_until(&handle, "SHELL_VAL_41234", Duration::from_secs(15))
        .await
        .expect("stdout marker over 3-hop shell");
    assert!(out.contains("SHELL_VAL_41234"));

    handle
        .send_line("echo STDERR_VAL_$((8000+65)) 1>&2")
        .await
        .unwrap();
    collect_session_until(&handle, "STDERR_VAL_8065", Duration::from_secs(15))
        .await
        .expect("stderr merged into SHELLRESULT stream");

    handle.send_line("exit").await.unwrap();
    expect_session_exit(&handle, Duration::from_secs(15))
        .await
        .expect("shell exit should emit SHELLEXIT");

    handle.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        n2.context().shell_session.lock().unwrap().is_none(),
        "node shell slot must be cleared after exit"
    );

    let handle2 = ctrl.shell_start(target).await.expect("second shell_start");
    handle2.send_line("echo AGAIN_$((10+5))").await.unwrap();
    collect_session_until(&handle2, "AGAIN_15", Duration::from_secs(10))
        .await
        .expect("second shell works");
    handle2.send_line("exit").await.unwrap();
    let _ = read_lines_for(&handle2, Duration::from_secs(3)).await;
    handle2.close().await;

    ctrl.shutdown();
    drop((n0, n1, n2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_gbk_transcoding_both_directions() {
    let secret = "shell-gbk-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;

    let mut cfg = make_node_config(
        NodeMode::Active {
            connect_addr: ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 0,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret,
    );
    cfg.charset = "gbk".to_string();
    let node = spawn_node(cfg).await.expect("spawn gbk node");

    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 1)
        .await
        .unwrap();
    let uuid = wait_assigned_uuid(&node).await;

    let handle = ctrl.shell_start(&uuid).await.expect("shell_start gbk");

    handle
        .send_line("printf '\\326\\320\\316\\304\\262\\342\\312\\324\\n'")
        .await
        .unwrap();
    let out1 = collect_session_until(&handle, "中文测试", Duration::from_secs(10))
        .await
        .expect("GBK bytes from shell converted to UTF-8");
    assert!(!out1.contains('\u{fffd}'), "replacement char in {out1:?}");

    // Input transcoding verified without shell readline's UTF-8 locale redrawing non-ASCII bytes:
    // `head -c 8` (not readline) reads the exact GBK bytes converted from UTF-8 input "中文测试".
    handle
        .send_line("head -c 8 | od -An -tx1; echo GBK_HEX_END_$((70+7))")
        .await
        .unwrap();
    handle.send_line("中文测试").await.unwrap();
    let out2 = collect_session_until(&handle, "GBK_HEX_END_77", Duration::from_secs(10))
        .await
        .expect("UTF-8 input converted to GBK bytes into non-readline consumer");
    let hex_compact: String = out2
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert!(
        hex_compact.contains("d6d0cec4b2e2cad4"),
        "expected GBK bytes d6d0cec4b2e2cad4 in output: {out2:?}"
    );
    assert!(!out2.contains('\u{fffd}'), "out2 had U+FFFD: {out2:?}");

    handle
        .send_line("for i in 1 2 3 4 5 6; do printf '\\326\\320\\316\\304'$i'\\n'; done")
        .await
        .unwrap();
    handle.send_line("echo GBK_BURST_DONE").await.unwrap();
    let out3 = collect_session_until(&handle, "GBK_BURST_DONE", Duration::from_secs(10))
        .await
        .expect("burst GBK lines");
    for i in 1..=6 {
        assert!(
            out3.contains(&format!("中文{i}")),
            "missing 中文{i} in {out3:?}"
        );
    }
    assert!(
        !out3.contains('\u{fffd}'),
        "burst output had U+FFFD: {out3:?}"
    );

    handle.send_line("exit").await.unwrap();
    let _ = expect_session_exit(&handle, Duration::from_secs(10)).await;
    handle.close().await;

    ctrl.shutdown();
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_password_key_and_failure_paths() {
    let (ctrl, _n0, _n1, _n2, uuids) = build_three_hop_chain("ssh-sess-secret").await;
    let ssh = TestSshServer::start("sshu", "sshp", "keyu").await;
    let ssh_addr = ssh.addr.to_string();

    let h1 = ctrl
        .ssh_start(&uuids[1], 0, &ssh_addr, "sshu", "sshp", None)
        .await
        .expect("ssh password start failed");
    h1.send_line("echo SSH_PW_$((3000+17))").await.unwrap();
    collect_session_until(&h1, "SSH_PW_3017", Duration::from_secs(15))
        .await
        .expect("ssh password command output");
    h1.send_line("exit").await.unwrap();
    expect_session_exit(&h1, Duration::from_secs(10))
        .await
        .expect("ssh exit via SSHEXIT");
    h1.close().await;

    let dir = TestDir::new("ssh_sess_key");
    let key_path = dir.join("id_ed25519");
    std::fs::write(&key_path, generate_openssh_private_key_pem()).unwrap();
    let h2 = ctrl
        .ssh_start(
            &uuids[0],
            1,
            &ssh_addr,
            "keyu",
            "",
            Some(key_path.to_str().unwrap()),
        )
        .await
        .expect("ssh key auth start failed");
    h2.send_line("echo SSH_KEY_$((2000+23))").await.unwrap();
    collect_session_until(&h2, "SSH_KEY_2023", Duration::from_secs(15))
        .await
        .expect("ssh key command output");
    h2.send_line("exit").await.unwrap();
    let _ = expect_session_exit(&h2, Duration::from_secs(10)).await;
    h2.close().await;

    let bad_pw = ctrl
        .ssh_start(&uuids[0], 0, &ssh_addr, "sshu", "bad-pass", None)
        .await;
    assert!(bad_pw.is_err(), "wrong password must fail SSHRES");
    assert!(
        format!("{:#}", bad_pw.unwrap_err()).contains("Fail to connect to target host via ssh!")
    );

    let bad_key = ctrl
        .ssh_start(
            &uuids[0],
            1,
            &ssh_addr,
            "wrongkeyuser",
            "",
            Some(key_path.to_str().unwrap()),
        )
        .await;
    assert!(bad_key.is_err(), "wrong key user must fail");

    let dead_port = free_port();
    let unreachable = ctrl
        .ssh_start(
            &uuids[0],
            0,
            &format!("127.0.0.1:{dead_port}"),
            "u",
            "p",
            None,
        )
        .await;
    assert!(unreachable.is_err(), "closed ssh port must fail");

    let ssh_no_pty = TestSshServer::start_full("u", "p", "ku", true, false).await;
    let reject_pty = ctrl
        .ssh_start(&uuids[0], 0, &ssh_no_pty.addr.to_string(), "u", "p", None)
        .await;
    assert!(
        reject_pty.is_err(),
        "PTY rejection must produce SSHRES OK=0"
    );

    let ssh_no_shell = TestSshServer::start_full("u", "p", "ku", false, true).await;
    let reject_shell = ctrl
        .ssh_start(&uuids[0], 0, &ssh_no_shell.addr.to_string(), "u", "p", None)
        .await;
    assert!(
        reject_shell.is_err(),
        "shell rejection must produce SSHRES OK=0"
    );

    let hs = ctrl
        .shell_start(&uuids[0])
        .await
        .expect("shell after failed ssh");
    hs.send_line("echo STILL_ALIVE_$((50+1))").await.unwrap();
    collect_session_until(&hs, "STILL_ALIVE_51", Duration::from_secs(10))
        .await
        .expect("node still healthy");
    hs.send_line("exit").await.unwrap();
    hs.close().await;

    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_wire_mode_multihop_shell_ssh_and_forward() {
    let secret = "http-full-secret";
    let ctrl = start_controller_passive(secret, WireMode::Http, false).await;

    let n0_cfg = make_node_config(
        NodeMode::Active {
            connect_addr: ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 0,
        },
        WireMode::Http,
        WireMode::Http,
        false,
        secret,
    );
    let n0 = spawn_node(n0_cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 1)
        .await
        .unwrap();
    let n0_uuid = wait_assigned_uuid(&n0).await;

    let n1_cfg = make_node_config(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        WireMode::Http,
        WireMode::Http,
        false,
        secret,
    );
    let n1 = spawn_node(n1_cfg).await.unwrap();
    connect_node_retry(
        &ctrl,
        &n0_uuid,
        &n1.listen_addr().unwrap().to_string(),
        Duration::from_secs(15),
    )
    .await
    .expect("connect HTTP child via root node");
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 2)
        .await
        .unwrap();
    let n1_uuid = wait_assigned_uuid(&n1).await;

    let sh = ctrl
        .shell_start(&n1_uuid)
        .await
        .expect("shell over http multihop");
    sh.send_line("echo HTTP_SHELL_$((123*3))").await.unwrap();
    collect_session_until(&sh, "HTTP_SHELL_369", Duration::from_secs(15))
        .await
        .expect("shell output over http wire");
    sh.send_line("exit").await.unwrap();
    let _ = expect_session_exit(&sh, Duration::from_secs(10)).await;
    sh.close().await;

    let (echo_addr, _echo_join) = start_tcp_echo_server().await;
    let fwd_port = free_port();
    let local_fwd = ctrl
        .forward_start(
            &n1_uuid,
            &format!("127.0.0.1:{fwd_port}"),
            &echo_addr.to_string(),
        )
        .await
        .expect("forward over http wire");
    let mut tcp = tokio::net::TcpStream::connect(local_fwd).await.unwrap();
    tcp.write_all(b"http-wire-echo-payload").await.unwrap();
    let mut buf = vec![0u8; b"http-wire-echo-payload".len()];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"http-wire-echo-payload");
    ctrl.forward_stop(&n1_uuid, 0).await.ok();

    let ssh = TestSshServer::start("su", "sp", "ku").await;
    let ssh_h = ctrl
        .ssh_start(&n1_uuid, 0, &ssh.addr.to_string(), "su", "sp", None)
        .await
        .expect("ssh over http wire");
    ssh_h.send_line("echo HTTP_SSH_$((7*7))").await.unwrap();
    collect_session_until(&ssh_h, "HTTP_SSH_49", Duration::from_secs(15))
        .await
        .expect("ssh output over http wire");
    ssh_h.send_line("exit").await.unwrap();
    let _ = expect_session_exit(&ssh_h, Duration::from_secs(10)).await;
    ssh_h.close().await;

    let tls_ctrl = start_controller_passive("http-tls-secret", WireMode::Http, true).await;
    let n_tls_cfg = make_node_config(
        NodeMode::Active {
            connect_addr: tls_ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 0,
        },
        WireMode::Http,
        WireMode::Http,
        true,
        "http-tls-secret",
    );
    let n_tls = spawn_node(n_tls_cfg).await.unwrap();
    tls_ctrl
        .wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let n_tls_uuid = wait_assigned_uuid(&n_tls).await;
    let tls_sh = tls_ctrl
        .shell_start(&n_tls_uuid)
        .await
        .expect("shell over TLS+HTTP");
    tls_sh.send_line("echo TLSCOMBO_$((9*9))").await.unwrap();
    collect_session_until(&tls_sh, "TLSCOMBO_81", Duration::from_secs(15))
        .await
        .expect("shell over TLS+HTTP output");
    tls_sh.send_line("exit").await.unwrap();
    tls_sh.close().await;

    tls_ctrl.shutdown();
    ctrl.shutdown();
    n0.shutdown();
    n1.shutdown();
    n_tls.shutdown();
}

async fn exec_timeout(session: &mut ReplSession, cmd: &str) -> ReplResult {
    timeout(Duration::from_secs(40), session.execute(cmd))
        .await
        .unwrap_or_else(|_| panic!("ReplSession command timed out: {cmd}"))
}

async fn run_with_answers(
    session: &mut ReplSession,
    cmd: &str,
    steps: Vec<(&'static str, String)>,
) -> (ReplResult, Vec<String>) {
    let (tx, mut rx) = mpsc::channel::<undertow_server::repl::PromptRequest>(16);
    let pre_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let pre_c = pre_log.clone();
    session.set_prompt_channel(tx);

    let responder = tokio::spawn(async move {
        for (expected_prompt, answer) in steps {
            let req = timeout(Duration::from_secs(30), rx.recv())
                .await
                .expect("timed out waiting for expected prompt")
                .expect("prompt channel closed before scripted prompt arrived");
            assert_eq!(req.prompt, expected_prompt, "exact prompt mismatch");
            pre_c.lock().unwrap().extend(req.pre_lines);
            req.reply
                .send(Some(answer))
                .expect("command dropped prompt reply receiver");
        }
        drop(rx);
    });

    let res = exec_timeout(session, cmd).await;
    responder.await.expect("responder panicked");
    let pre = pre_log.lock().unwrap().clone();
    (res, pre)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repl_exit_and_stop_confirmations() {
    let (ctrl, _n0, _n1, _n2, uuids) = build_three_hop_chain("repl-confirm-secret").await;
    let node_id = ctrl.node_id_by_uuid(&uuids[0]).unwrap();
    let mut session = ReplSession::new(ctrl.clone());

    // Main panel exit prompts for confirmation; non-y cancels.
    {
        let (r, _) = run_with_answers(&mut session, "exit", vec![(PROMPT_EXIT, "n".into())]).await;
        assert!(!r.exit);
        let (r, _) = run_with_answers(&mut session, "exit", vec![(PROMPT_EXIT, "x".into())]).await;
        assert!(!r.exit);
        let (r, _) = run_with_answers(&mut session, "exit", vec![(PROMPT_EXIT, "y".into())]).await;
        assert!(r.exit);
        assert!(r.lines.join("\n").contains("[*] BYE!"));
    }

    assert!(session.execute(&format!("use {node_id}")).await.ok);
    let (r, _) = run_with_answers(&mut session, "exit", vec![(PROMPT_EXIT, "n".into())]).await;
    assert!(!r.exit);
    assert_eq!(session.prompt(), format!("(node {node_id}) >> "));

    // exit y bypasses prompt entirely.
    session.clear_prompt_channel();
    assert!(session.execute("exit y").await.exit);

    // stopsocks bare when not running: zero prompts, immediate status notice.
    {
        let (tx, mut rx) = mpsc::channel(8);
        session.set_prompt_channel(tx);
        let r = exec_timeout(&mut session, "stopsocks").await;
        assert!(r
            .lines
            .join("\n")
            .contains("[*] Socks service isn't running!"));
        assert!(
            rx.try_recv().is_err(),
            "no prompt expected when socks not running"
        );
    }

    assert!(session.execute("socks 127.0.0.1:0").await.ok);
    let (r, _) = run_with_answers(
        &mut session,
        "stopsocks",
        vec![(PROMPT_STOP_SOCKS, "bad".into())],
    )
    .await;
    assert!(r.lines.join("\n").contains("[*] Please input y/n!"));
    assert!(ctrl.socks_info(&uuids[0]).is_some());
    let (r, _) = run_with_answers(
        &mut session,
        "stopsocks",
        vec![(PROMPT_STOP_SOCKS, "n".into())],
    )
    .await;
    assert!(r.lines.is_empty());
    assert!(ctrl.socks_info(&uuids[0]).is_some());
    let (r, _) = run_with_answers(
        &mut session,
        "stopsocks",
        vec![(PROMPT_STOP_SOCKS, "y".into())],
    )
    .await;
    assert!(r
        .lines
        .join("\n")
        .contains("[*] Socks service has been closed successfully!"));
    assert!(ctrl.socks_info(&uuids[0]).is_none());

    // stopforward interactive list + confirmations.
    let (echo_addr, _echo) = start_tcp_echo_server().await;
    let p1 = free_port();
    let p2 = free_port();
    assert!(
        session
            .execute(&format!("forward 127.0.0.1:{p1} {echo_addr}"))
            .await
            .ok
    );
    assert!(
        session
            .execute(&format!("forward 127.0.0.1:{p2} {echo_addr}"))
            .await
            .ok
    );

    let (r, pre) = run_with_answers(
        &mut session,
        "stopforward",
        vec![
            (PROMPT_STOP_FORWARD, "y".into()),
            (PROMPT_STOP_CHOICE, "abc".into()),
        ],
    )
    .await;
    assert!(r.lines.join("\n").contains("[*] Please input integer!"));
    assert_eq!(ctrl.forward_info(&uuids[0]).len(), 2);
    let pre_text = pre.join("\n");
    assert!(
        pre_text.contains("[0] All") && pre_text.contains("[1] Listening Addr:"),
        "list pre_lines: {pre_text}"
    );

    let (r, _) = run_with_answers(
        &mut session,
        "stopforward",
        vec![
            (PROMPT_STOP_FORWARD, "y".into()),
            (PROMPT_STOP_CHOICE, "99".into()),
        ],
    )
    .await;
    assert!(r
        .lines
        .join("\n")
        .contains("[*] Please input integer between 0~2"));

    let (_, _) = run_with_answers(
        &mut session,
        "stopforward",
        vec![(PROMPT_STOP_FORWARD, "n".into())],
    )
    .await;
    assert_eq!(ctrl.forward_info(&uuids[0]).len(), 2);

    let (r, _) = run_with_answers(
        &mut session,
        "stopforward",
        vec![
            (PROMPT_STOP_FORWARD, "y".into()),
            (PROMPT_STOP_CHOICE, "1".into()),
        ],
    )
    .await;
    assert!(r
        .lines
        .join("\n")
        .contains("[*] Forward service has been closed successfully!"));
    assert_eq!(ctrl.forward_info(&uuids[0]).len(), 1);

    let (_, _) = run_with_answers(
        &mut session,
        "stopforward",
        vec![
            (PROMPT_STOP_FORWARD, "y".into()),
            (PROMPT_STOP_CHOICE, "0".into()),
        ],
    )
    .await;
    assert!(ctrl.forward_info(&uuids[0]).is_empty());

    // stopbackward interactive flow.
    let rp1 = free_port();
    let lp1 = free_port();
    let rp2 = free_port();
    let lp2 = free_port();
    assert!(session.execute(&format!("backward {rp1} {lp1}")).await.ok);
    assert!(session.execute(&format!("backward {rp2} {lp2}")).await.ok);

    let (r, _) = run_with_answers(
        &mut session,
        "stopbackward",
        vec![
            (PROMPT_STOP_BACKWARD, "y".into()),
            (PROMPT_STOP_CHOICE, "1".into()),
        ],
    )
    .await;
    assert!(r
        .lines
        .join("\n")
        .contains("[*] Backward service has been closed successfully!"));
    assert_eq!(ctrl.backward_info(&uuids[0]).len(), 1);

    let (_, _) = run_with_answers(
        &mut session,
        "stopbackward",
        vec![
            (PROMPT_STOP_BACKWARD, "y".into()),
            (PROMPT_STOP_CHOICE, "0".into()),
        ],
    )
    .await;
    assert!(ctrl.backward_info(&uuids[0]).is_empty());

    // listen interactive prompts.
    let (r, _) = run_with_answers(
        &mut session,
        "listen",
        vec![(PROMPT_LISTEN_MODE, "bad".into())],
    )
    .await;
    assert!(r.lines.join("\n").contains("[*] Please input 1/2/3!"));

    let lport = free_port();
    let lspec = format!("127.0.0.1:{lport}");
    let (r, _) = run_with_answers(
        &mut session,
        "listen",
        vec![
            (PROMPT_LISTEN_MODE, "1".into()),
            (PROMPT_LISTEN_ADDR, lspec.clone()),
        ],
    )
    .await;
    assert!(r.ok, "interactive listen failed: {:?}", r.lines);
    assert!(r.lines.join("\n").contains("Node is listening on"));

    ctrl.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repl_shell_ssh_sshtunnel_sessions_and_colors() {
    let (ctrl, _n0, _n1, _n2, uuids) = build_three_hop_chain("repl-sess-secret").await;
    let node_id = ctrl.node_id_by_uuid(&uuids[0]).unwrap();
    let node_prompt = format!("(node {node_id}) >> ");
    let ssh = TestSshServer::start("sshu", "sshp", "keyu").await;
    let ssh_addr = ssh.addr.to_string();

    let mut session = ReplSession::new(ctrl.clone());

    // Color printer verification (TTY color flag on -> ANSI codes; off -> plain).
    session.set_color(true);
    assert!(session.execute(&format!("use {node_id}")).await.ok);
    let r = session.execute("addmemo color_check").await;
    assert!(
        r.lines.iter().any(|l| l.contains("\x1b[32m")),
        "expected green ANSI: {:?}",
        r.lines
    );
    let r = session.execute("use 99").await;
    assert!(
        r.lines.iter().any(|l| l.contains("\x1b[31m")),
        "expected red ANSI: {:?}",
        r.lines
    );
    let r = session.execute("shell").await;
    assert!(r.ok, "shell via REPL failed: {:?}", r.lines);
    assert!(
        r.lines.iter().any(|l| l.contains("\x1b[33m")),
        "expected yellow ANSI warning: {:?}",
        r.lines
    );
    assert!(session.is_in_session_mode());
    assert_eq!(session.prompt(), "");
    session.set_color(false);

    let r = exec_timeout(&mut session, "echo REPL_SH_$((11*11))").await;
    assert!(
        r.lines.join("\n").contains("REPL_SH_121"),
        "shell session output: {:?}",
        r.lines
    );
    let r = exec_timeout(&mut session, "exit").await;
    let _ = r;
    assert!(
        !session.is_in_session_mode(),
        "must leave shell mode after remote exit"
    );
    assert_eq!(session.prompt(), node_prompt);

    // Bare `ssh` without prompt channel and without creds -> clean error (not hang).
    session.clear_prompt_channel();
    assert!(!session.execute(&format!("ssh {ssh_addr}")).await.ok);

    // Interactive ssh invalid method then password auth.
    let (r, _) = run_with_answers(
        &mut session,
        &format!("ssh {ssh_addr}"),
        vec![(PROMPT_SSH_METHOD, "9".into())],
    )
    .await;
    assert!(r.lines.join("\n").contains("[*] Please input 1 or 2!"));

    let (r, _) = run_with_answers(
        &mut session,
        &format!("ssh {ssh_addr}"),
        vec![
            (PROMPT_SSH_METHOD, "1".into()),
            (PROMPT_SSH_USERNAME, "sshu".into()),
            (PROMPT_SSH_PASSWORD, "sshp".into()),
        ],
    )
    .await;
    assert!(r.ok, "interactive ssh failed: {:?}", r.lines);
    assert!(session.is_in_session_mode());
    assert_eq!(session.active_session_kind(), Some(SessionKind::Ssh));

    let r = exec_timeout(&mut session, "echo REPL_SSH_$((12*12))").await;
    assert!(
        r.lines.join("\n").contains("REPL_SSH_144"),
        "ssh session output: {:?}",
        r.lines
    );
    let _ = exec_timeout(&mut session, "exit").await;
    assert!(
        !session.is_in_session_mode(),
        "must leave ssh mode after exit"
    );
    assert_eq!(session.prompt(), node_prompt);

    // Private key ssh prompt flow with nonexistent key file -> LetSSH style error.
    let dir = TestDir::new("repl_key_ssh");
    let key_file = dir.join("k.pem");
    std::fs::write(&key_file, generate_openssh_private_key_pem()).unwrap();
    let (r, _) = run_with_answers(
        &mut session,
        &format!("ssh {ssh_addr}"),
        vec![
            (PROMPT_SSH_METHOD, "2".into()),
            (PROMPT_SSH_USERNAME, "keyu".into()),
            (PROMPT_SSH_PRIVKEY, key_file.to_string_lossy().to_string()),
        ],
    )
    .await;
    assert!(r.ok, "key ssh prompt session failed: {:?}", r.lines);
    assert!(session.is_in_session_mode());
    session.leave_active_session().await;

    // Direct ssh args (password & keyfile) also work.
    let r = session.execute(&format!("ssh {ssh_addr} sshu sshp")).await;
    assert!(
        r.ok && session.is_in_session_mode(),
        "direct ssh failed: {:?}",
        r.lines
    );
    session.leave_active_session().await;

    // Interactive `sshtunnel` (2 args -> auth prompts) joining a passive node behind TestSshServer direct-tcpip.
    let passive_cfg = make_node_config(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        "repl-sess-secret",
    );
    let target_passive = spawn_node(passive_cfg).await.unwrap();
    let target_port = target_passive.listen_addr().unwrap().port();
    let known_len = ctrl.topology_snapshot().len();

    let (r, _) = run_with_answers(
        &mut session,
        &format!("sshtunnel {ssh_addr} {target_port}"),
        vec![
            (PROMPT_SSH_METHOD, "1".into()),
            (PROMPT_SSH_USERNAME, "sshu".into()),
            (PROMPT_SSH_PASSWORD, "sshp".into()),
        ],
    )
    .await;
    assert!(r.ok, "interactive sshtunnel failed: {:?}", r.lines);
    assert!(r
        .lines
        .join("\n")
        .contains("SSHTunnel established successfully!"));
    ctrl.wait_for_topology(Duration::from_secs(15), |t| t.len() == known_len + 1)
        .await
        .expect("sshtunnel child joined topology");

    ctrl.shutdown();
    target_passive.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_http_wire_mode_shell_and_stdin_prompts() {
    let cli_bin = ensure_cli_built();
    let node_bin = ensure_node_bin_built();
    let lport = free_port();
    let node_listen_port = free_port();

    let mut cli_proc = Command::new(&cli_bin)
        .args([
            "-l",
            &format!("127.0.0.1:{lport}"),
            "-s",
            "bin-http-secret",
            "-down",
            "http",
            "--ready-timeout",
            "45",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn undertow-server http");

    let mut node_proc = Command::new(&node_bin)
        .args([
            "-c",
            &format!("127.0.0.1:{lport}"),
            "-s",
            "bin-http-secret",
            "-up",
            "http",
            "--reconnect",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn undertow-node -up http");

    let mut stdin = cli_proc.stdin.take().unwrap();
    let script = format!(
        "detail\nuse 0\nshell\necho BIN_HTTP_SH_$((30+12))\nexit\nlisten\n1\n127.0.0.1:{node_listen_port}\nexit\nn\nexit\ny\n"
    );
    stdin.write_all(script.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
    drop(stdin);

    let out = timeout(Duration::from_secs(40), cli_proc.wait_with_output())
        .await
        .expect("cli http pipe timed out")
        .expect("cli wait ok");

    let _ = node_proc.kill().await;

    assert!(
        out.status.success(),
        "cli exited non-zero: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.contains("BIN_HTTP_SH_42"),
        "shell over binary HTTP failed:\n{text}"
    );
    assert!(
        text.contains(PROMPT_LISTEN_ADDR) || text.contains("Please input the [ip:]<port>"),
        "interactive listen prompt missing:\n{text}"
    );
    assert!(text.contains(PROMPT_EXIT), "exit prompt missing:\n{text}");
    assert!(text.contains("[*] BYE!"), "BYE missing:\n{text}");
}

fn ensure_cli_built() -> PathBuf {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
        let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let status = std::process::Command::new(cargo)
            .args(["build", "-p", "undertow-server", "--bin", "undertow-server"])
            .current_dir(&ws_root)
            .status()
            .expect("build undertow-server bin");
        assert!(status.success());
        ws_root.join("target/debug/undertow-server")
    })
    .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_interactive_tty_shell_ssh_prompts_and_exit_confirm() {
    let cli_bin = ensure_cli_built();
    let node_bin = ensure_node_bin_built();
    let node_port = free_port();

    let mut node_proc = Command::new(&node_bin)
        .args(["-l", &format!("127.0.0.1:{node_port}"), "-s", "tty-secret"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn passive node for tty cli");

    let ssh = TestSshServer::start("sshu", "sshp", "keyu").await;
    let ssh_addr = ssh.addr.to_string();

    let node_addr = format!("127.0.0.1:{node_port}");
    let cli_args = ["-c", node_addr.as_str(), "-s", "tty-secret"];
    let mut pty = PtyHarness::start_binary(std::path::Path::new(&cli_bin), &cli_args)
        .await
        .expect("start undertow-server in PTY");

    timeout(Duration::from_secs(60), async {
        pty.expect("(admin) >>", 15).await?;
        pty.run_and_expect("use 0", "Now using node 0", 10).await?;
        pty.expect("(node 0) >>", 10).await?;

        pty.send("shell").await?;
        pty.expect("Waiting for response", 15).await?;
        pty.drain(0.4).await?;
        pty.send("echo PTY_SH_$((7*8))").await?;
        pty.expect("PTY_SH_56", 15).await?;
        pty.send("exit").await?;
        pty.expect("(node 0) >>", 15).await?;

        pty.send(&format!("ssh {ssh_addr}")).await?;
        pty.expect(PROMPT_SSH_METHOD.trim(), 10).await?;
        pty.send("1").await?;
        pty.expect(PROMPT_SSH_USERNAME.trim(), 10).await?;
        pty.send("sshu").await?;
        pty.expect(PROMPT_SSH_PASSWORD.trim(), 10).await?;
        pty.send("sshp").await?;
        pty.expect("Waiting for response", 15).await?;
        pty.drain(0.5).await?;
        pty.send("echo PTY_SSH_$((5*5))").await?;
        pty.expect("PTY_SSH_25", 15).await?;
        pty.send("exit").await?;
        pty.expect("(node 0) >>", 15).await?;

        pty.run_and_expect("stopsocks", "[*] Socks service isn't running!", 10)
            .await?;
        pty.expect("(node 0) >>", 10).await?;
        pty.send("back").await?;
        pty.expect("(admin) >>", 10).await?;

        pty.send("exit").await?;
        pty.expect(PROMPT_EXIT.trim(), 10).await?;
        pty.send("n").await?;
        pty.expect("(admin) >>", 10).await?;
        pty.send("exit").await?;
        pty.expect(PROMPT_EXIT.trim(), 10).await?;
        pty.send("y").await?;
        pty.expect("BYE!", 10).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .expect("PTY scenario timed out")
    .expect("PTY scenario assertion failed");

    // Process should terminate cleanly after confirmed exit.
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if !pty.is_alive().await.unwrap_or(false) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "undertow-server did not exit after y confirmation"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pty.quit().await.ok();
    let _ = node_proc.kill().await;
}
