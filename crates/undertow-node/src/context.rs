use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::watch;
use undertow_core::StreamMux;
use undertow_protocol::{Header, Message, CONTROLLER_UUID, TEMP_ROUTE};
use undertow_transport::channel::FrameSender;
use undertow_transport::endpoint::EndpointConfig;
use undertow_transport::TransportError;

pub(crate) use crate::registries::{
    BackwardListenerEntry, BackwardRegistry, NodeFileRegistry, NodeSessionKind,
    NodeSessionRegistry, PeerRegistry, SocksExitRegistry,
};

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

pub struct NodeContext {
    pub config: NodeConfig,
    uuid: RwLock<String>,
    memo: RwLock<String>,
    upstream_tx: RwLock<Option<FrameSender>>,
    upstream_gen_tx: watch::Sender<u64>,

    pub(crate) peers: PeerRegistry,
    pub(crate) sessions: NodeSessionRegistry,
    pub(crate) backward: BackwardRegistry,
    pub(crate) socks: SocksExitRegistry,
    pub(crate) files: NodeFileRegistry,

    // Data-plane stream multiplexers
    pub(crate) forward_mux: StreamMux,
    pub(crate) backward_mux: StreamMux,
    pub(crate) socks_tcp_mux: StreamMux,

    heartbeat_count: AtomicU64,
    bound_listen_addr: Mutex<Option<SocketAddr>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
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
            peers: PeerRegistry::default(),
            sessions: NodeSessionRegistry::default(),
            backward: BackwardRegistry::default(),
            socks: SocksExitRegistry::default(),
            files: NodeFileRegistry::default(),
            forward_mux: StreamMux::new(),
            backward_mux: StreamMux::new(),
            socks_tcp_mux: StreamMux::new(),
            heartbeat_count: AtomicU64::new(0),
            bound_listen_addr: Mutex::new(None),
            shutdown_tx,
            shutdown_rx,
        })
    }

    pub fn uuid(&self) -> String {
        self.uuid.read().unwrap().clone()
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

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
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

    pub fn record_heartbeat(&self) {
        self.heartbeat_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn heartbeat_count(&self) -> u64 {
        self.heartbeat_count.load(Ordering::Relaxed)
    }

    pub fn has_active_shell(&self) -> bool {
        self.sessions.is_active(NodeSessionKind::Shell)
    }

    /// Returns `(socks_streams, forward_streams, backward_streams)` active on this node.
    pub fn active_stream_counts(&self) -> (usize, usize, usize) {
        (
            self.socks_tcp_mux.active_count(),
            self.forward_mux.active_count(),
            self.backward_mux.active_count(),
        )
    }

    /// Force-aborts the downstream connection to `child_uuid`, if present.
    pub fn disconnect_child(&self, child_uuid: &str) -> bool {
        self.peers.disconnect_child(child_uuid)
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
        for peer in self.peers.snapshot() {
            if let Ok(hdr) = Header::new(&my_uuid, &peer.uuid, message.message_type(), TEMP_ROUTE) {
                let _ = peer.tx.send_message(hdr, message).await;
            }
        }
    }

    pub async fn tell_admin_children_reonline(&self) {
        for child in self.peers.snapshot() {
            let _ = self
                .send_to_controller(&Message::NodeReonline {
                    parent_uuid: self.uuid(),
                    uuid: child.uuid,
                    ip: child.peer_addr,
                })
                .await;
        }
    }

    /// Terminates all active data-plane tunnels on this node (invoked on upstream disconnect or shutdown).
    pub fn reset_active_tunnels(&self) {
        self.sessions.clear_all();
        self.forward_mux.clear_all();
        self.backward.reset_all(&self.backward_mux);
        self.socks_tcp_mux.clear_all();
        self.socks.clear_udp_sessions();
        self.files.reset_all();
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
        self.peers.clear_ssh_tunnels();
        self.peers.abort_all_listeners();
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
