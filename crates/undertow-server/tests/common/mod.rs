#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use undertow_node::{spawn_node, NodeConfig, NodeMode, NodeRuntimeHandle};
use undertow_server::{Controller, ControllerConfig, ControllerEvent, ControllerMode};
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};
use undertow_transport::listener::bind_reuse_tcp_listener;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn init_test_tracing() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .with_writer(std::io::stderr)
            .try_init();
    });
}

pub struct TestDir {
    pub path: PathBuf,
}

impl TestDir {
    pub fn new(tag: &str) -> Self {
        let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "undertow_test_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub async fn wait_assigned_uuid(node: &undertow_node::NodeRuntimeHandle) -> String {
    let ctx = node.context();
    timeout(Duration::from_secs(10), async move {
        loop {
            let u = ctx.uuid();
            if u != undertow_protocol::TEMP_UUID {
                break u;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for node UUID assignment")
}

pub async fn wait_port_listening(port: u16, dur: Duration) {
    let deadline = std::time::Instant::now() + dur;
    loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
            drop(s);
            return;
        }
        if std::time::Instant::now() > deadline {
            panic!("port {port} did not start listening within {dur:?}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub async fn listen_free_port_bounded(ctrl: &Controller, node_uuid: &str) -> anyhow::Result<u16> {
    let mut last_err = String::new();
    for _ in 0..15 {
        let p = free_port();
        match ctrl.listen(node_uuid, 0, &format!("127.0.0.1:{p}")).await {
            Ok(()) => return Ok(p),
            Err(e) => last_err = format!("{e:#}"),
        }
    }
    anyhow::bail!("listen on node {node_uuid} failed after 15 attempts: {last_err}");
}

pub async fn backward_free_port_bounded(
    ctrl: &Controller,
    node_uuid: &str,
    lport: &str,
) -> anyhow::Result<u16> {
    let mut last_err = String::new();
    for _ in 0..15 {
        let p = free_port();
        match ctrl.backward_start(node_uuid, lport, &p.to_string()).await {
            Ok(()) => return Ok(p),
            Err(e) => last_err = format!("{e:#}"),
        }
    }
    anyhow::bail!(
        "backward_start on node {node_uuid} (lport={lport}) failed after 15 attempts: {last_err}"
    );
}

pub fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

pub fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub async fn wait_file_hash(path: impl AsRef<Path>, expected: &str, timeout_dur: Duration) {
    let p = path.as_ref().to_path_buf();
    let deadline = std::time::Instant::now() + timeout_dur;
    loop {
        if let Ok(data) = std::fs::read(&p) {
            if sha256_hex_bytes(&data) == expected {
                return;
            }
        }
        if std::time::Instant::now() > deadline {
            let actual = if p.exists() {
                sha256_hex_file(&p)
            } else {
                "<missing>".to_string()
            };
            panic!(
                "file {} did not reach expected hash {expected} within {:?} (actual {actual})",
                p.display(),
                timeout_dur
            );
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

pub fn sha256_hex_file(path: impl AsRef<Path>) -> String {
    let data = std::fs::read(path).unwrap();
    sha256_hex_bytes(&data)
}

pub fn make_endpoint(wire: WireMode, tls: bool, secret: &str) -> EndpointConfig {
    EndpointConfig {
        wire_mode: wire,
        tls_enable: tls,
        domain: "localhost".to_string(),
        secret: secret.to_string(),
        proxy: UpstreamProxy::Direct,
        ..Default::default()
    }
}

pub fn make_node_config(
    mode: NodeMode,
    up_wire: WireMode,
    down_wire: WireMode,
    tls: bool,
    secret: &str,
) -> NodeConfig {
    NodeConfig {
        mode,
        upstream: make_endpoint(up_wire, tls, secret),
        downstream: make_endpoint(down_wire, tls, secret),
        initial_memo: String::new(),
        reuse_host: None,
        report_port: None,
        charset: "utf-8".to_string(),
        id_file: None,
        server_pubkey: None,
        heartbeat_timeout_secs: 0,
        sandbox: Default::default(),
    }
}

pub async fn start_controller_passive(secret: &str, wire: WireMode, tls: bool) -> Controller {
    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        secret,
    );
    cfg.wire_mode = wire;
    cfg.tls_enable = tls;
    cfg.domain = "localhost".to_string();
    init_test_tracing();
    Controller::start(cfg)
        .await
        .expect("controller start failed")
}

pub async fn spawn_active_node(
    controller_addr: SocketAddr,
    secret: &str,
    up_wire: WireMode,
    down_wire: WireMode,
    tls: bool,
    reconnect_secs: u64,
) -> NodeRuntimeHandle {
    let cfg = make_node_config(
        NodeMode::Active {
            connect_addr: controller_addr.to_string(),
            reconnect_secs,
        },
        up_wire,
        down_wire,
        tls,
        secret,
    );
    init_test_tracing();
    spawn_node(cfg).await.expect("spawn active node failed")
}

pub async fn spawn_passive_node(
    up_wire: WireMode,
    down_wire: WireMode,
    tls: bool,
    secret: &str,
) -> NodeRuntimeHandle {
    let cfg = make_node_config(
        NodeMode::Passive {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        up_wire,
        down_wire,
        tls,
        secret,
    );
    spawn_node(cfg).await.expect("spawn passive node failed")
}

pub async fn add_child_via_connect(
    ctrl: &Controller,
    parent_uuid: &str,
    secret: &str,
) -> NodeRuntimeHandle {
    let child = spawn_passive_node(WireMode::Raw, WireMode::Raw, false, secret).await;
    let addr = child.listen_addr().expect("passive child listen addr");
    ctrl.connect_node(parent_uuid, &addr.to_string())
        .await
        .expect("connect_node to passive child failed");

    let ctx = child.context();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let u = ctx.uuid();
        if u != undertow_protocol::TEMP_UUID
            && ctrl.node_id_by_uuid(&u).is_some()
            && topo_has_detail(ctrl, &u)
        {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!("timed out waiting for child node registration in topology");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    child
}

fn topo_has_detail(ctrl: &Controller, uuid: &str) -> bool {
    ctrl.topology_snapshot()
        .node_by_uuid(uuid)
        .map(|n| !n.current_hostname.is_empty())
        .unwrap_or(false)
}

pub async fn add_child_via_listen(
    ctrl: &Controller,
    parent_uuid: &str,
    secret: &str,
) -> (NodeRuntimeHandle, u16) {
    for _ in 0..12 {
        let port = free_port();
        if ctrl
            .listen(parent_uuid, 0, &format!("127.0.0.1:{port}"))
            .await
            .is_err()
        {
            continue;
        }
        let cfg = make_node_config(
            NodeMode::Active {
                connect_addr: format!("127.0.0.1:{port}"),
                reconnect_secs: 0,
            },
            WireMode::Raw,
            WireMode::Raw,
            false,
            secret,
        );
        let child = spawn_node(cfg).await.expect("spawn active child node");
        let ctx = child.context();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let u = ctx.uuid();
            if u != undertow_protocol::TEMP_UUID
                && ctrl.node_id_by_uuid(&u).is_some()
                && topo_has_detail(ctrl, &u)
            {
                return (child, port);
            }
            if std::time::Instant::now() > deadline {
                panic!("timed out waiting for listen-based child registration");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    panic!("failed to open node listen port after 12 attempts");
}

/// Builds controller -> N0 -> N1 (via connect) -> N2 (via listen on N1).
pub async fn build_three_hop_chain(
    secret: &str,
) -> (
    Controller,
    NodeRuntimeHandle,
    NodeRuntimeHandle,
    NodeRuntimeHandle,
    Vec<String>,
) {
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        0,
    )
    .await;
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .expect("root ready");
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 1)
        .await
        .unwrap();

    let n0_uuid = ctrl.topology_snapshot().root_uuids()[0].clone();
    let n1 = add_child_via_connect(&ctrl, &n0_uuid, secret).await;
    let n1_uuid = n1.uuid();

    let (n2, _listen_port) = add_child_via_listen(&ctrl, &n1_uuid, secret).await;
    let n2_uuid = n2.uuid();

    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.len() == 3)
        .await
        .expect("3 nodes online");

    (ctrl, n0, n1, n2, vec![n0_uuid, n1_uuid, n2_uuid])
}

pub async fn start_tcp_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = conn.set_nodelay(true);
                let (mut rd, mut wr) = conn.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
                let _ = wr.shutdown().await;
            });
        }
    });
    (addr, handle)
}

pub async fn start_udp_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    (addr, handle)
}

pub enum SocksTarget<'a> {
    Domain(&'a str, u16),
    Ipv4([u8; 4], u16),
}

pub async fn socks5_negotiate(
    socks_addr: SocketAddr,
    auth: Option<(&str, &str)>,
    methods: &[u8],
) -> Result<(TcpStream, u8)> {
    let mut conn = TcpStream::connect(socks_addr).await?;
    conn.set_nodelay(true).ok();
    let mut greet = vec![5u8, methods.len() as u8];
    greet.extend_from_slice(methods);
    conn.write_all(&greet).await?;
    let mut resp = [0u8; 2];
    timeout(Duration::from_secs(10), conn.read_exact(&mut resp)).await??;
    if resp[0] != 5 || resp[1] == 0xff {
        bail!("SOCKS5 method negotiation failed: {resp:?}");
    }
    let method = resp[1];
    if method == 0x02 {
        let (u, p) =
            auth.ok_or_else(|| anyhow!("server requested password auth but none configured"))?;
        let msg = undertow_protocol::socks5::encode_userpass_request(u, p)?;
        conn.write_all(&msg).await?;
        let mut ar = [0u8; 2];
        timeout(Duration::from_secs(10), conn.read_exact(&mut ar)).await??;
        if ar[0] != 1 || ar[1] != 0 {
            bail!("SOCKS5 username/password auth rejected: {ar:?}");
        }
    }
    Ok((conn, method))
}

async fn send_socks_request(
    conn: &mut TcpStream,
    cmd: u8,
    target: SocksTarget<'_>,
) -> Result<Vec<u8>> {
    let socks_addr = match target {
        SocksTarget::Domain(d, p) => undertow_protocol::socks5::SocksAddr::domain(d, p)?,
        SocksTarget::Ipv4(ip, p) => undertow_protocol::socks5::SocksAddr::ipv4(ip, p),
    };
    let req = undertow_protocol::socks5::encode_request(cmd, &socks_addr)?;
    conn.write_all(&req).await?;
    let mut head = [0u8; 4];
    timeout(Duration::from_secs(15), conn.read_exact(&mut head)).await??;
    if head[0] != 5 {
        bail!("bad SOCKS5 reply version: {head:?}");
    }
    let mut tail = Vec::new();
    match undertow_protocol::socks5::fixed_tail_len_for_atyp(head[3])
        .map_err(|e| anyhow!("bad ATYP in reply: {e}"))?
    {
        Some(len) => {
            let mut b = vec![0u8; len];
            timeout(Duration::from_secs(15), conn.read_exact(&mut b)).await??;
            tail.extend_from_slice(&b);
        }
        None => {
            let mut l = [0u8; 1];
            conn.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            timeout(Duration::from_secs(15), conn.read_exact(&mut b)).await??;
            tail.push(l[0]);
            tail.extend_from_slice(&b);
        }
    }
    let mut full = head.to_vec();
    full.extend_from_slice(&tail);
    if head[1] != 0 {
        bail!("SOCKS5 command failed rep={}: {full:?}", head[1]);
    }
    Ok(full)
}

pub async fn socks5_tcp_connect(
    socks_addr: SocketAddr,
    auth: Option<(&str, &str)>,
    target: SocksTarget<'_>,
) -> Result<TcpStream> {
    let methods: &[u8] = if auth.is_some() { &[0, 2] } else { &[0] };
    let (mut conn, _m) = socks5_negotiate(socks_addr, auth, methods).await?;
    send_socks_request(&mut conn, 0x01, target).await?;
    Ok(conn)
}

pub async fn socks5_udp_associate(
    socks_addr: SocketAddr,
    auth: Option<(&str, &str)>,
) -> Result<(TcpStream, SocketAddr)> {
    let methods: &[u8] = if auth.is_some() { &[0, 2] } else { &[0] };
    let (mut conn, _m) = socks5_negotiate(socks_addr, auth, methods).await?;
    let reply = send_socks_request(&mut conn, 0x03, SocksTarget::Ipv4([0, 0, 0, 0], 0)).await?;
    let (_, addr) = undertow_protocol::socks5::decode_reply_addr(&reply)?;
    let sa = addr
        .to_socket_addr()
        .ok_or_else(|| anyhow!("SOCKS5 UDP associate reply did not contain IP BND.ADDR"))?;
    Ok((conn, sa))
}

pub fn encode_socks_udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    undertow_protocol::socks5::encode_udp_datagram(
        &undertow_protocol::socks5::SocksAddr::from_socket_addr(target),
        payload,
    )
    .expect("SocketAddr UDP datagram encoding is infallible")
}

pub fn decode_socks_udp_datagram(pkt: &[u8]) -> (SocketAddr, &[u8]) {
    let (addr, payload) =
        undertow_protocol::socks5::decode_udp_datagram(pkt).expect("valid SOCKS5 UDP datagram");
    (
        addr.to_socket_addr()
            .expect("UDP reply carries numeric SocketAddr"),
        payload,
    )
}

// ---- In-process SSH server for SSHTUNNEL tests ----

#[derive(Clone)]
pub struct TestSshServerHandler {
    pub user: String,
    pub pass: String,
    pub key_user: String,
    pub reject_pty: bool,
    pub reject_shell: bool,
    pub shells: HashMap<russh::ChannelId, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
}

impl russh::server::Server for TestSshServerHandler {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self {
        Self {
            user: self.user.clone(),
            pass: self.pass.clone(),
            key_user: self.key_user.clone(),
            reject_pty: self.reject_pty,
            reject_shell: self.reject_shell,
            shells: HashMap::new(),
        }
    }
}

impl russh::server::Handler for TestSshServerHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        if user == self.user && password == self.pass {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        if user == self.key_user {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        if self.reject_pty {
            let _ = session.channel_failure(channel);
        } else {
            let _ = session.channel_success(channel);
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        if self.reject_shell {
            let _ = session.channel_failure(channel);
            return Ok(());
        }

        let mut child = match tokio::process::Command::new("/bin/sh")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                let _ = session.channel_failure(channel);
                return Ok(());
            }
        };

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

        let w_join = tokio::spawn(async move {
            while let Some(b) = in_rx.recv().await {
                if tokio::io::AsyncWriteExt::write_all(&mut stdin, &b)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut stdin).await;
        });

        let r1 = {
            let tx = out_tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut stdout, &mut buf).await {
                    if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            })
        };
        let r2 = {
            let tx = out_tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut stderr, &mut buf).await {
                    if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            })
        };
        drop(out_tx);

        let handle = session.handle();
        tokio::spawn(async move {
            while let Some(chunk) = out_rx.recv().await {
                if handle.data(channel, chunk).await.is_err() {
                    break;
                }
            }
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
            w_join.abort();
            r1.abort();
            r2.abort();
            let _ = child.kill().await;
            let _ = child.wait().await;
        });

        self.shells.insert(channel, in_tx);
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        if let Some(tx) = self.shells.get(&channel) {
            let _ = tx.send(data.to_vec());
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.shells.remove(&channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.shells.remove(&channel);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        match timeout(Duration::from_secs(8), TcpStream::connect(&target)).await {
            Ok(Ok(mut tcp)) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut ch_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut tcp).await;
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut ch_stream).await;
                });
            }
            _ => {
                drop(reply);
            }
        }
        Ok(())
    }
}

pub struct TestSshServer {
    pub addr: SocketAddr,
    pub accept_handle: JoinHandle<()>,
}

impl TestSshServer {
    pub async fn start(user: &str, pass: &str, key_user: &str) -> Self {
        Self::start_full(user, pass, key_user, false, false).await
    }

    pub async fn start_full(
        user: &str,
        pass: &str,
        key_user: &str,
        reject_pty: bool,
        reject_shell: bool,
    ) -> Self {
        let mut cfg = russh::server::Config::default();
        cfg.keys = vec![russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap()];
        cfg.auth_rejection_time = Duration::from_millis(20);
        cfg.auth_rejection_time_initial = Some(Duration::from_millis(1));
        cfg.inactivity_timeout = Some(Duration::from_secs(120));
        cfg.nodelay = true;
        let cfg = Arc::new(cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = TestSshServerHandler {
            user: user.to_string(),
            pass: pass.to_string(),
            key_user: key_user.to_string(),
            reject_pty,
            reject_shell,
            shells: HashMap::new(),
        };

        let accept_handle = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let h = handler.clone();
                let c = cfg.clone();
                tokio::spawn(async move {
                    if let Ok(rs) = russh::server::run_stream(c, tcp, h).await {
                        let _ = rs.await;
                    }
                });
            }
        });

        Self {
            addr,
            accept_handle,
        }
    }
}

impl Drop for TestSshServer {
    fn drop(&mut self) {
        self.accept_handle.abort();
    }
}

pub fn generate_openssh_private_key_pem() -> String {
    let key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string()
}

pub struct ToggleRelay {
    toggle_tx: tokio::sync::watch::Sender<bool>,
    abort_handles: std::sync::Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    accept_join: tokio::task::JoinHandle<()>,
}

impl ToggleRelay {
    pub async fn set_accepting(&self, on: bool) {
        let _ = self.toggle_tx.send(on);
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    pub async fn drop_active_conns(&self) {
        let mut h = self.abort_handles.lock().unwrap();
        for a in h.drain(..) {
            a.abort();
        }
    }

    pub async fn stop(self) {
        self.accept_join.abort();
        self.drop_active_conns().await;
    }
}

pub async fn spawn_toggleable_tcp_relay(listen_port: u16, target_port: u16) -> ToggleRelay {
    let spec = format!("127.0.0.1:{listen_port}");
    let listener = bind_reuse_tcp_listener(&spec, false).await.unwrap();
    let (toggle_tx, mut toggle_rx) = tokio::sync::watch::channel(true);
    let handles: std::sync::Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let handles_for_task = handles.clone();

    let accept_join = tokio::spawn(async move {
        let mut listener = listener;
        loop {
            tokio::select! {
                biased;
                changed = toggle_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    if !*toggle_rx.borrow() {
                        // Close listening socket and active connections so redials fail fast with ECONNREFUSED.
                        drop(listener);
                        {
                            let mut hs = handles_for_task.lock().unwrap();
                            for a in hs.drain(..) {
                                a.abort();
                            }
                        }
                        loop {
                            match toggle_rx.changed().await {
                                Ok(()) if *toggle_rx.borrow() => break,
                                Ok(()) => continue,
                                Err(_) => return,
                            }
                        }
                        listener = match bind_reuse_tcp_listener(&spec, false).await {
                            Ok(l) => l,
                            Err(_) => return,
                        };
                    }
                }
                accepted = listener.accept() => {
                    let Ok((in_c, _)) = accepted else { continue };
                    let target = format!("127.0.0.1:{target_port}");
                    let h = tokio::spawn(async move {
                        let mut in_c = in_c;
                        if let Ok(mut out_c) = TcpStream::connect(&target).await {
                            let _ = tokio::io::copy_bidirectional(&mut in_c, &mut out_c).await;
                        }
                    });
                    handles_for_task.lock().unwrap().push(h.abort_handle());
                }
            }
        }
    });

    ToggleRelay {
        toggle_tx,
        abort_handles: handles,
        accept_join,
    }
}

pub async fn collect_session_until(
    handle: &undertow_server::InteractiveSessionHandle,
    needle: &str,
    dur: Duration,
) -> Result<String> {
    use undertow_server::SessionEvent;
    let fut = async {
        let mut acc = String::new();
        loop {
            if acc.contains(needle) {
                return Ok(acc);
            }
            match handle.recv().await {
                Some(SessionEvent::Output(s)) => acc.push_str(&s),
                Some(SessionEvent::Exited) | None => {
                    if acc.contains(needle) {
                        return Ok(acc);
                    }
                    bail!(
                        "session exited before needle {needle:?} appeared; output so far:\n{acc}"
                    );
                }
            }
        }
    };
    timeout(dur, fut)
        .await
        .map_err(|_| anyhow!("timed out ({dur:?}) waiting for session output {needle:?}"))?
}

pub async fn expect_session_exit(
    handle: &undertow_server::InteractiveSessionHandle,
    dur: Duration,
) -> Result<()> {
    use undertow_server::SessionEvent;
    timeout(dur, async {
        loop {
            match handle.recv().await {
                Some(SessionEvent::Output(_)) => continue,
                Some(SessionEvent::Exited) | None => return Ok(()),
            }
        }
    })
    .await
    .map_err(|_| anyhow!("timed out ({dur:?}) waiting for session exit"))?
}

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn profile_bin_path(bin_name: &str) -> PathBuf {
    let ext = std::env::consts::EXE_SUFFIX;
    let file_name = format!("{bin_name}{ext}");
    let exe = std::env::current_exe().expect("current test executable path");
    // Cargo <= 1.100 places test executables under `target/<profile>/deps/`;
    // Cargo 1.101+ places them under `target/<profile>/build/<pkg>/<hash>/out/`.
    // Walk up ancestor directories to locate the built `<profile>/<bin>` regardless of layout.
    for dir in exe.ancestors().skip(1) {
        let candidate = dir.join(&file_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target"));
    let debug_candidate = target_dir.join("debug").join(&file_name);
    if debug_candidate.is_file() {
        return debug_candidate;
    }
    exe.parent()
        .and_then(|p| p.parent())
        .expect("target/<profile> directory")
        .join(file_name)
}

pub fn ensure_server_bin_built() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_undertow-server") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb;
        }
    }
    static SERVER_PATH: OnceLock<PathBuf> = OnceLock::new();
    SERVER_PATH
        .get_or_init(|| {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let ws = workspace_root();
            let status = std::process::Command::new(&cargo)
                .args(["build", "-p", "undertow-server", "--bin", "undertow-server"])
                .current_dir(&ws)
                .status()
                .expect("build undertow-server bin");
            assert!(status.success(), "building undertow-server failed");
            let path = profile_bin_path("undertow-server");
            assert!(path.exists(), "expected binary at {path:?}");
            path
        })
        .clone()
}

pub fn ensure_node_bin_built() -> PathBuf {
    static NODE_PATH: OnceLock<PathBuf> = OnceLock::new();
    NODE_PATH
        .get_or_init(|| {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let ws = workspace_root();
            let status = std::process::Command::new(&cargo)
                .args(["build", "-p", "undertow-node", "--bin", "undertow-node"])
                .current_dir(&ws)
                .status()
                .expect("build undertow-node bin");
            assert!(status.success(), "building undertow-node failed");
            let path = profile_bin_path("undertow-node");
            assert!(path.exists(), "expected binary at {path:?}");
            path
        })
        .clone()
}

pub async fn connect_node_retry(
    ctrl: &Controller,
    parent_uuid: &str,
    addr: &str,
    dur: Duration,
) -> Result<()> {
    let deadline = std::time::Instant::now() + dur;
    loop {
        let last_err = match ctrl.connect_node(parent_uuid, addr).await {
            Ok(()) => return Ok(()),
            Err(e) => format!("{e:#}"),
        };
        if std::time::Instant::now() > deadline {
            bail!("connect_node to {addr} failed within {dur:?}: {last_err}");
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

pub async fn expect_event<F>(
    rx: &mut tokio::sync::broadcast::Receiver<ControllerEvent>,
    pred: F,
    dur: Duration,
) -> Result<ControllerEvent>
where
    F: Fn(&ControllerEvent) -> bool,
{
    timeout(dur, async {
        loop {
            match rx.recv().await {
                Ok(ev) if pred(&ev) => return Ok(ev),
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(e) => bail!("event receiver closed: {e}"),
            }
        }
    })
    .await
    .map_err(|_| anyhow!("timed out ({dur:?}) waiting for matching ControllerEvent"))?
}

pub struct PtyHarness {
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

impl PtyHarness {
    pub async fn start_binary(bin: &Path, args: &[&str]) -> Result<Self> {
        let script = workspace_root().join("scripts/pty_bridge.py");
        let mut cmd = Command::new("python3");
        cmd.arg(&script)
            .arg(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().context("spawn python3 pty_bridge.py")?;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut lines = BufReader::new(stdout).lines();

        let first = timeout(Duration::from_secs(10), lines.next_line())
            .await
            .context("pty_bridge startup timeout")??
            .ok_or_else(|| anyhow!("pty_bridge exited without READY"))?;
        if !first.starts_with("READY ") {
            bail!("unexpected pty_bridge banner: {first}");
        }
        Ok(Self {
            child,
            stdin,
            lines,
        })
    }

    async fn request(&mut self, line: &str, timeout_dur: Duration) -> Result<String> {
        self.stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .context("write command to pty_bridge")?;
        self.stdin.flush().await?;
        let reply = timeout(timeout_dur, self.lines.next_line())
            .await
            .with_context(|| format!("pty_bridge timeout on {line}"))??
            .ok_or_else(|| anyhow!("pty_bridge closed stdout"))?;
        Ok(reply)
    }

    pub async fn send(&mut self, cmd: &str) -> Result<()> {
        let clean = cmd.replace(['\r', '\n'], "");
        let r = self
            .request(&format!("SEND {clean}"), Duration::from_secs(5))
            .await?;
        anyhow::ensure!(r == "OK", "SEND failed: {r}");
        Ok(())
    }

    pub async fn drain(&mut self, secs: f64) -> Result<()> {
        let r = self
            .request(
                &format!("DRAIN {secs:.2}"),
                Duration::from_secs_f64(secs + 5.0),
            )
            .await?;
        anyhow::ensure!(r == "OK", "DRAIN failed: {r}");
        Ok(())
    }

    pub async fn expect(&mut self, needle: &str, timeout_secs: u64) -> Result<()> {
        let clean = needle.replace(['\r', '\n'], " ");
        let r = self
            .request(
                &format!("EXPECT {timeout_secs} {clean}"),
                Duration::from_secs(timeout_secs + 10),
            )
            .await?;
        if r == "OK" {
            Ok(())
        } else {
            bail!("PTY expect({needle:?}) timed out: {r}")
        }
    }

    pub async fn run_and_expect(&mut self, cmd: &str, needle: &str, secs: u64) -> Result<()> {
        self.send(cmd).await?;
        self.expect(needle, secs).await
    }

    pub async fn is_alive(&mut self) -> Result<bool> {
        let r = self.request("ALIVE", Duration::from_secs(5)).await?;
        Ok(r == "YES")
    }

    pub async fn quit(&mut self) -> Result<()> {
        let _ = self.request("QUIT", Duration::from_secs(3)).await;
        let _ = timeout(Duration::from_secs(3), self.child.wait()).await;
        Ok(())
    }
}
