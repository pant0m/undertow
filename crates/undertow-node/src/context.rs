use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use undertow_core::StreamMux;
use undertow_protocol::{Header, Message, CONTROLLER_UUID, TEMP_ROUTE};
use undertow_transport::channel::FrameSender;
use undertow_transport::endpoint::EndpointConfig;
use undertow_transport::TransportError;

#[derive(Debug, Clone)]
pub enum NodeMode {
    /// Passively listen on `listen_addr` (`ip:port` or `port`) for upstream controller/relay.
    Passive { listen_addr: String },
    /// Actively connect to `connect_addr` (`ip:port`); if `reconnect_secs > 0`, automatically
    /// reconnect on upstream link failure.
    Active {
        connect_addr: String,
        reconnect_secs: u64,
    },
    /// Passively bind `listen_addr` with `SO_REUSEADDR`/`SO_REUSEPORT` and transparently proxy
    /// non-protocol traffic to `127.0.0.1:fallback_port` (`--rehost` + `--report` mode).
    ReusePassive {
        listen_addr: String,
        fallback_port: String,
    },
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub mode: NodeMode,
    pub upstream: EndpointConfig,
    pub downstream: EndpointConfig,
    pub initial_memo: String,
    /// Host/IP used by SO_REUSEPORT (`listen` method 2) secondary reuse listeners.
    pub reuse_host: Option<String>,
    /// Local backend service port used by port-reuse (`method` 1/2 and root reuse) fallback.
    pub report_port: Option<String>,
    /// Local shell character set (`"utf-8"` or `"gbk"`).
    pub charset: String,
}

impl NodeConfig {
    pub fn basic(mode: NodeMode, upstream: EndpointConfig, downstream: EndpointConfig) -> Self {
        Self {
            mode,
            upstream,
            downstream,
            initial_memo: String::new(),
            reuse_host: None,
            report_port: None,
            charset: "utf-8".to_string(),
        }
    }

    pub fn is_gbk(&self) -> bool {
        self.charset.eq_ignore_ascii_case("gbk")
    }
}

#[derive(Clone)]
pub struct ChildPeer {
    pub uuid: String,
    pub peer_addr: String,
    pub tx: FrameSender,
    pub conn_id: u64,
}

pub struct SocksUdpSession {
    pub ready_tx: Option<oneshot::Sender<Option<String>>>,
    pub data_tx: mpsc::Sender<Bytes>,
}

pub struct BackwardListenerEntry {
    pub rport: String,
    pub stop_tx: Option<oneshot::Sender<()>>,
    pub abort_handle: AbortHandle,
}

pub struct IncomingFileSlot {
    pub id: u64,
    pub slices_total: u64,
    pub slices_queued: Arc<std::sync::atomic::AtomicU64>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub done_rx: watch::Receiver<bool>,
}

pub struct InteractiveSessionEntry {
    pub id: u64,
    pub stdin_tx: mpsc::Sender<Vec<u8>>,
    pub cancel_tx: watch::Sender<bool>,
}

pub struct NodeContext {
    pub config: NodeConfig,
    uuid: RwLock<String>,
    memo: RwLock<String>,
    upstream_tx: RwLock<Option<FrameSender>>,
    upstream_gen_tx: watch::Sender<u64>,
    pub children: RwLock<HashMap<String, ChildPeer>>,
    pub pending_child_uuids: Mutex<VecDeque<oneshot::Sender<String>>>,
    pub downstream_listeners: Mutex<Vec<AbortHandle>>,
    pub ssh_tunnel_handles: Mutex<
        HashMap<
            String,
            Arc<
                tokio::sync::Mutex<
                    russh::client::Handle<crate::handlers::ssh_tunnel::SshClientHandler>,
                >,
            >,
        >,
    >,
    pub shell_session: Mutex<Option<InteractiveSessionEntry>>,
    pub ssh_session: Mutex<Option<InteractiveSessionEntry>>,
    pub next_session_id: std::sync::atomic::AtomicU64,

    // Data-plane stream multiplexers
    pub forward_mux: StreamMux,
    pub backward_mux: StreamMux,
    pub backward_listeners: Mutex<HashMap<String, BackwardListenerEntry>>,
    pub backward_seq_rport: Mutex<HashMap<u64, String>>,
    pub pending_backward_seqs: Mutex<HashMap<String, VecDeque<oneshot::Sender<u64>>>>,

    pub socks_credentials: RwLock<(String, String)>,
    pub socks_tcp_mux: StreamMux,
    pub socks_udp_sessions: Mutex<HashMap<u64, SocksUdpSession>>,

    // File transfer state keyed by remote peer UUID
    pub incoming_file_txs: Mutex<HashMap<String, IncomingFileSlot>>,
    pub outgoing_file_pending: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    pub next_file_session_id: std::sync::atomic::AtomicU64,
    pub child_conn_seq: std::sync::atomic::AtomicU64,
    pub heartbeat_count: std::sync::atomic::AtomicU64,

    bound_listen_addr: Mutex<Option<SocketAddr>>,
    shutdown_tx: watch::Sender<bool>,
    pub shutdown_rx: watch::Receiver<bool>,
}

impl NodeContext {
    pub fn new(config: NodeConfig, initial_uuid: impl Into<String>) -> Arc<Self> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (upstream_gen_tx, _) = watch::channel(0u64);
        let memo = config.initial_memo.clone();
        Arc::new(Self {
            config,
            uuid: RwLock::new(initial_uuid.into()),
            memo: RwLock::new(memo),
            upstream_tx: RwLock::new(None),
            upstream_gen_tx,
            children: RwLock::new(HashMap::new()),
            pending_child_uuids: Mutex::new(VecDeque::new()),
            downstream_listeners: Mutex::new(Vec::new()),
            ssh_tunnel_handles: Mutex::new(HashMap::new()),
            shell_session: Mutex::new(None),
            ssh_session: Mutex::new(None),
            next_session_id: std::sync::atomic::AtomicU64::new(1),
            forward_mux: StreamMux::new(),
            backward_mux: StreamMux::new(),
            backward_listeners: Mutex::new(HashMap::new()),
            backward_seq_rport: Mutex::new(HashMap::new()),
            pending_backward_seqs: Mutex::new(HashMap::new()),
            socks_credentials: RwLock::new((String::new(), String::new())),
            socks_tcp_mux: StreamMux::new(),
            socks_udp_sessions: Mutex::new(HashMap::new()),
            incoming_file_txs: Mutex::new(HashMap::new()),
            outgoing_file_pending: Mutex::new(HashMap::new()),
            next_file_session_id: std::sync::atomic::AtomicU64::new(1),
            child_conn_seq: std::sync::atomic::AtomicU64::new(1),
            heartbeat_count: std::sync::atomic::AtomicU64::new(0),
            bound_listen_addr: Mutex::new(None),
            shutdown_tx,
            shutdown_rx,
        })
    }

    pub fn uuid(&self) -> String {
        self.uuid.read().unwrap().clone()
    }

    pub fn next_child_conn_id(&self) -> u64 {
        self.child_conn_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_uuid(&self, uuid: impl Into<String>) {
        *self.uuid.write().unwrap() = uuid.into();
    }

    pub fn memo(&self) -> String {
        self.memo.read().unwrap().clone()
    }

    pub fn set_memo(&self, memo: impl Into<String>) {
        *self.memo.write().unwrap() = memo.into();
    }

    pub fn set_upstream(&self, tx: Option<FrameSender>) {
        *self.upstream_tx.write().unwrap() = tx;
    }

    /// Subscribes to forced upstream disconnect notifications, marked seen at the current generation.
    pub fn subscribe_upstream_gen(&self) -> watch::Receiver<u64> {
        self.upstream_gen_tx.subscribe()
    }

    pub fn upstream(&self) -> Option<FrameSender> {
        self.upstream_tx.read().unwrap().clone()
    }

    pub fn bound_listen_addr(&self) -> Option<SocketAddr> {
        *self.bound_listen_addr.lock().unwrap()
    }

    pub fn set_bound_listen_addr(&self, addr: SocketAddr) {
        *self.bound_listen_addr.lock().unwrap() = Some(addr);
    }

    pub async fn send_to_controller(&self, message: &Message) -> Result<(), TransportError> {
        let Some(tx) = self.upstream() else {
            return Err(TransportError::ChannelClosed);
        };
        let hdr = Header::new(
            self.uuid(),
            CONTROLLER_UUID,
            message.message_type(),
            TEMP_ROUTE,
        )
        .map_err(TransportError::Protocol)?;
        tx.send_message(hdr, message).await
    }

    pub async fn broadcast_to_children(&self, message: &Message) {
        let my_uuid = self.uuid();
        let targets: Vec<(String, FrameSender)> = self
            .children
            .read()
            .unwrap()
            .values()
            .map(|p| (p.uuid.clone(), p.tx.clone()))
            .collect();
        for (child_uuid, tx) in targets {
            if let Ok(hdr) = Header::new(&my_uuid, &child_uuid, message.message_type(), TEMP_ROUTE)
            {
                let _ = tx.send_message(hdr, message).await;
            }
        }
    }

    pub async fn tell_admin_children_reonline(&self) {
        let children: Vec<ChildPeer> = self.children.read().unwrap().values().cloned().collect();
        for child in children {
            let _ = self
                .send_to_controller(&Message::NodeReonline {
                    parent_uuid: self.uuid(),
                    uuid: child.uuid,
                    ip: child.peer_addr,
                })
                .await;
        }
    }

    pub fn clear_interactive_sessions(&self) {
        if let Some(entry) = self.shell_session.lock().unwrap().take() {
            let _ = entry.cancel_tx.send_replace(true);
        }
        if let Some(entry) = self.ssh_session.lock().unwrap().take() {
            let _ = entry.cancel_tx.send_replace(true);
        }
    }

    /// Terminates all active data-plane tunnels on this node (invoked on upstream disconnect or shutdown).
    pub fn reset_active_tunnels(&self) {
        self.clear_interactive_sessions();
        self.forward_mux.clear_all();
        self.backward_mux.clear_all();
        self.backward_seq_rport.lock().unwrap().clear();
        for (_, mut entry) in self.backward_listeners.lock().unwrap().drain() {
            if let Some(tx) = entry.stop_tx.take() {
                let _ = tx.send(());
            }
            entry.abort_handle.abort();
        }
        self.pending_backward_seqs.lock().unwrap().clear();
        self.socks_tcp_mux.clear_all();
        self.socks_udp_sessions.lock().unwrap().clear();
        self.incoming_file_txs.lock().unwrap().clear();
        let pending: Vec<_> = self
            .outgoing_file_pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in pending {
            let _ = tx.send(false);
        }
    }

    /// Simulates or forces an immediate upstream link drop (used by chaos/reconnect tests and shutdown).
    pub fn force_disconnect_upstream(&self) {
        if let Some(tx) = self.upstream() {
            tx.abort_writer();
        }
        self.upstream_gen_tx.send_modify(|g| *g += 1);
    }

    pub fn trigger_shutdown(&self) {
        if *self.shutdown_rx.borrow() {
            return;
        }
        self.reset_active_tunnels();
        self.clear_interactive_sessions();
        self.ssh_tunnel_handles.lock().unwrap().clear();
        for handle in self.downstream_listeners.lock().unwrap().drain(..) {
            handle.abort();
        }
        if let Some(tx) = self.upstream() {
            tx.abort_writer();
        }
        let _ = self.shutdown_tx.send_replace(true);
        self.upstream_gen_tx.send_modify(|g| *g += 1);
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown_rx.borrow()
    }
}

pub struct NodeRuntimeHandle {
    ctx: Arc<NodeContext>,
    join: tokio::task::JoinHandle<Result<(), TransportError>>,
}

impl NodeRuntimeHandle {
    pub fn new(
        ctx: Arc<NodeContext>,
        join: tokio::task::JoinHandle<Result<(), TransportError>>,
    ) -> Self {
        Self { ctx, join }
    }

    pub fn uuid(&self) -> String {
        self.ctx.uuid()
    }

    pub fn context(&self) -> Arc<NodeContext> {
        self.ctx.clone()
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.ctx.bound_listen_addr()
    }

    pub fn force_disconnect_upstream(&self) {
        self.ctx.force_disconnect_upstream();
    }

    pub fn shutdown(&self) {
        self.ctx.trigger_shutdown();
    }

    pub async fn wait(self) -> Result<(), TransportError> {
        match self.join.await {
            Ok(res) => res,
            Err(join_err) => Err(TransportError::Io(std::io::Error::other(format!(
                "node runtime task terminated unexpectedly: {join_err}"
            )))),
        }
    }
}
