use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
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
pub(crate) struct ChildPeer {
    pub uuid: String,
    pub peer_addr: String,
    pub tx: FrameSender,
    pub conn_id: u64,
}

/// Encapsulates downstream child peers, pending child UUID allocations, accept tasks,
/// and opaque SSHTunnel client keepalive handles (without coupling to handler types).
pub(crate) struct PeerRegistry {
    children: RwLock<HashMap<String, ChildPeer>>,
    pending_child_uuids: Mutex<VecDeque<oneshot::Sender<String>>>,
    downstream_listeners: Mutex<Vec<AbortHandle>>,
    ssh_tunnel_keepalives: Mutex<HashMap<String, Arc<dyn Send + Sync>>>,
    conn_seq: AtomicU64,
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self {
            children: RwLock::new(HashMap::new()),
            pending_child_uuids: Mutex::new(VecDeque::new()),
            downstream_listeners: Mutex::new(Vec::new()),
            ssh_tunnel_keepalives: Mutex::new(HashMap::new()),
            conn_seq: AtomicU64::new(1),
        }
    }
}

impl PeerRegistry {
    pub fn register_child(&self, uuid: String, peer_addr: String, tx: FrameSender) -> u64 {
        let conn_id = self.conn_seq.fetch_add(1, Ordering::Relaxed);
        if let Some(prev) = self.children.write().unwrap().insert(
            uuid.clone(),
            ChildPeer {
                uuid,
                peer_addr,
                tx,
                conn_id,
            },
        ) {
            prev.tx.abort_writer();
        }
        conn_id
    }

    pub fn unregister_child_if_conn(&self, uuid: &str, conn_id: u64) -> bool {
        let removed = {
            let mut guard = self.children.write().unwrap();
            if guard.get(uuid).map(|p| p.conn_id) == Some(conn_id) {
                guard.remove(uuid)
            } else {
                None
            }
        };
        if removed.is_some() {
            self.ssh_tunnel_keepalives.lock().unwrap().remove(uuid);
            true
        } else {
            false
        }
    }

    pub fn sender_for(&self, uuid: &str) -> Option<FrameSender> {
        self.children.read().unwrap().get(uuid).map(|p| p.tx.clone())
    }

    pub fn snapshot(&self) -> Vec<ChildPeer> {
        self.children.read().unwrap().values().cloned().collect()
    }

    pub fn disconnect_child(&self, uuid: &str) -> bool {
        if let Some(peer) = self.children.read().unwrap().get(uuid).cloned() {
            peer.tx.abort_writer();
            true
        } else {
            false
        }
    }

    pub fn abort_all_children(&self) {
        for (_, peer) in self.children.write().unwrap().drain() {
            peer.tx.abort_writer();
        }
    }

    pub fn enqueue_pending_uuid(&self) -> oneshot::Receiver<String> {
        let (tx, rx) = oneshot::channel();
        self.pending_child_uuids.lock().unwrap().push_back(tx);
        rx
    }

    pub fn prune_closed_pending_uuids(&self) {
        self.pending_child_uuids
            .lock()
            .unwrap()
            .retain(|tx| !tx.is_closed());
    }

    pub fn complete_pending_uuid(&self, uuid: String) {
        let mut queue = self.pending_child_uuids.lock().unwrap();
        while let Some(tx) = queue.pop_front() {
            if tx.send(uuid.clone()).is_ok() {
                break;
            }
        }
    }

    pub fn track_listener(&self, handle: AbortHandle) {
        self.downstream_listeners.lock().unwrap().push(handle);
    }

    pub fn abort_all_listeners(&self) {
        for handle in self.downstream_listeners.lock().unwrap().drain(..) {
            handle.abort();
        }
    }

    pub fn retain_ssh_tunnel(&self, child_uuid: String, keepalive: Arc<dyn Send + Sync>) {
        self.ssh_tunnel_keepalives
            .lock()
            .unwrap()
            .insert(child_uuid, keepalive);
    }

    pub fn clear_ssh_tunnels(&self) {
        self.ssh_tunnel_keepalives.lock().unwrap().clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeSessionKind {
    Shell,
    Ssh,
}

struct InteractiveSessionEntry {
    id: u64,
    stdin_tx: mpsc::Sender<Vec<u8>>,
    cancel_tx: watch::Sender<bool>,
}

/// Unified single-slot lifecycle manager for node-side interactive Shell and SSH sessions.
pub(crate) struct NodeSessionRegistry {
    shell: Mutex<Option<InteractiveSessionEntry>>,
    ssh: Mutex<Option<InteractiveSessionEntry>>,
    next_id: AtomicU64,
}

impl Default for NodeSessionRegistry {
    fn default() -> Self {
        Self {
            shell: Mutex::new(None),
            ssh: Mutex::new(None),
            next_id: AtomicU64::new(1),
        }
    }
}

impl NodeSessionRegistry {
    fn slot(&self, kind: NodeSessionKind) -> &Mutex<Option<InteractiveSessionEntry>> {
        match kind {
            NodeSessionKind::Shell => &self.shell,
            NodeSessionKind::Ssh => &self.ssh,
        }
    }

    pub fn stop(&self, kind: NodeSessionKind) {
        if let Some(old) = self.slot(kind).lock().unwrap().take() {
            let _ = old.cancel_tx.send_replace(true);
        }
    }

    pub fn start(
        &self,
        kind: NodeSessionKind,
    ) -> (u64, mpsc::Receiver<Vec<u8>>, watch::Receiver<bool>) {
        self.stop(kind);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>(256);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.slot(kind)
            .lock()
            .unwrap()
            .replace(InteractiveSessionEntry {
                id,
                stdin_tx,
                cancel_tx,
            });
        (id, stdin_rx, cancel_rx)
    }

    pub fn send_input(&self, kind: NodeSessionKind, data: Vec<u8>) {
        let tx = self
            .slot(kind)
            .lock()
            .unwrap()
            .as_ref()
            .map(|e| e.stdin_tx.clone());
        if let Some(tx) = tx {
            if let Err(e) = tx.try_send(data) {
                tracing::debug!(?kind, error = %e, "interactive session stdin queue full or closed");
            }
        }
    }

    pub fn clear_if_current(&self, kind: NodeSessionKind, id: u64) {
        let mut guard = self.slot(kind).lock().unwrap();
        if guard.as_ref().is_some_and(|e| e.id == id) {
            *guard = None;
        }
    }

    pub fn is_active(&self, kind: NodeSessionKind) -> bool {
        self.slot(kind).lock().unwrap().is_some()
    }

    pub fn clear_all(&self) {
        self.stop(NodeSessionKind::Shell);
        self.stop(NodeSessionKind::Ssh);
    }
}

pub(crate) struct BackwardListenerEntry {
    pub stop_tx: Option<oneshot::Sender<()>>,
    pub abort_handle: AbortHandle,
}

impl BackwardListenerEntry {
    fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        self.abort_handle.abort();
    }
}

/// Cohesive owner of node-side reverse port mapping listeners and pending sequence handshakes.
#[derive(Default)]
pub(crate) struct BackwardRegistry {
    listeners: Mutex<HashMap<String, BackwardListenerEntry>>,
    seq_rport: Mutex<HashMap<u64, String>>,
    pending_seqs: Mutex<HashMap<String, VecDeque<oneshot::Sender<u64>>>>,
}

impl BackwardRegistry {
    pub fn stop_existing_listener(&self, key: &str) -> bool {
        let old = self.listeners.lock().unwrap().remove(key);
        if let Some(mut entry) = old {
            entry.stop();
            true
        } else {
            false
        }
    }

    pub fn insert_listener(&self, key: String, entry: BackwardListenerEntry) {
        if let Some(mut prev) = self.listeners.lock().unwrap().insert(key, entry) {
            prev.stop();
        }
    }

    pub fn enqueue_pending_seq(&self, key: &str) -> oneshot::Receiver<u64> {
        let (tx, rx) = oneshot::channel();
        self.pending_seqs
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_default()
            .push_back(tx);
        rx
    }

    pub fn prune_closed_pending_seqs(&self, key: &str) {
        if let Some(queue) = self.pending_seqs.lock().unwrap().get_mut(key) {
            queue.retain(|tx| !tx.is_closed());
        }
    }

    pub fn pop_pending_seq(&self, key: &str) -> Option<oneshot::Sender<u64>> {
        self.pending_seqs
            .lock()
            .unwrap()
            .get_mut(key)
            .and_then(|q| q.pop_front())
    }

    pub fn bind_seq(&self, seq: u64, key: String) {
        self.seq_rport.lock().unwrap().insert(seq, key);
    }

    pub fn unbind_seq(&self, seq: u64) {
        self.seq_rport.lock().unwrap().remove(&seq);
    }

    pub fn stop_port(&self, key: &str, mux: &StreamMux) {
        self.stop_existing_listener(key);
        let seqs_to_close: Vec<u64> = {
            let mut seq_map = self.seq_rport.lock().unwrap();
            let seqs: Vec<u64> = seq_map
                .iter()
                .filter(|(_, k)| k.as_str() == key)
                .map(|(s, _)| *s)
                .collect();
            for s in &seqs {
                seq_map.remove(s);
            }
            seqs
        };
        for s in seqs_to_close {
            mux.remove(s);
        }
        self.pending_seqs.lock().unwrap().remove(key);
    }

    pub fn reset_all(&self, mux: &StreamMux) {
        let entries: Vec<BackwardListenerEntry> = self
            .listeners
            .lock()
            .unwrap()
            .drain()
            .map(|(_, e)| e)
            .collect();
        for mut entry in entries {
            entry.stop();
        }
        mux.clear_all();
        self.seq_rport.lock().unwrap().clear();
        self.pending_seqs.lock().unwrap().clear();
    }
}

struct SocksUdpSession {
    ready_tx: Option<oneshot::Sender<Option<String>>>,
    data_tx: mpsc::Sender<Bytes>,
}

/// Cohesive owner of node-side SOCKS5 exit credentials and active UDP ASSOCIATE relays.
#[derive(Default)]
pub(crate) struct SocksExitRegistry {
    credentials: RwLock<(String, String)>,
    udp_sessions: Mutex<HashMap<u64, SocksUdpSession>>,
}

impl SocksExitRegistry {
    pub fn reset_with_credentials(&self, username: String, password: String) {
        *self.credentials.write().unwrap() = (username, password);
        self.udp_sessions.lock().unwrap().clear();
    }

    pub fn credentials(&self) -> (String, String) {
        self.credentials.read().unwrap().clone()
    }

    pub fn register_udp_session(
        &self,
        seq: u64,
        ready_tx: oneshot::Sender<Option<String>>,
        data_tx: mpsc::Sender<Bytes>,
    ) {
        self.udp_sessions.lock().unwrap().insert(
            seq,
            SocksUdpSession {
                ready_tx: Some(ready_tx),
                data_tx,
            },
        );
    }

    pub fn udp_sender(&self, seq: u64) -> Option<mpsc::Sender<Bytes>> {
        self.udp_sessions
            .lock()
            .unwrap()
            .get(&seq)
            .map(|s| s.data_tx.clone())
    }

    pub fn complete_udp_ready(&self, seq: u64, addr: Option<String>) {
        let ready = self
            .udp_sessions
            .lock()
            .unwrap()
            .get_mut(&seq)
            .and_then(|s| s.ready_tx.take());
        if let Some(tx) = ready {
            let _ = tx.send(addr);
        }
    }

    pub fn remove_udp_session(&self, seq: u64) {
        self.udp_sessions.lock().unwrap().remove(&seq);
    }

    pub fn clear_udp_sessions(&self) {
        self.udp_sessions.lock().unwrap().clear();
    }
}

struct IncomingFileSlot {
    id: u64,
    slices_total: u64,
    slices_queued: Arc<AtomicU64>,
    tx: mpsc::Sender<Vec<u8>>,
    done_rx: watch::Receiver<bool>,
}

pub(crate) struct IncomingSliceClaim {
    pub slot_id: u64,
    pub is_final_slice: bool,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub done_rx: watch::Receiver<bool>,
}

/// Cohesive owner of node-side incoming slice writers and outgoing `FILESTATRES` waiters.
pub(crate) struct NodeFileRegistry {
    incoming: Mutex<HashMap<String, IncomingFileSlot>>,
    outgoing_pending: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    next_id: AtomicU64,
}

impl Default for NodeFileRegistry {
    fn default() -> Self {
        Self {
            incoming: Mutex::new(HashMap::new()),
            outgoing_pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }
}

impl NodeFileRegistry {
    pub fn start_incoming(
        &self,
        peer: String,
        slices_total: u64,
    ) -> (u64, mpsc::Receiver<Vec<u8>>, watch::Sender<bool>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
        let (done_tx, done_rx) = watch::channel(false);
        let slices_queued = Arc::new(AtomicU64::new(0));
        self.incoming.lock().unwrap().insert(
            peer,
            IncomingFileSlot {
                id,
                slices_total,
                slices_queued,
                tx,
                done_rx,
            },
        );
        (id, rx, done_tx)
    }

    pub fn claim_incoming_slice(&self, peer: &str) -> Option<IncomingSliceClaim> {
        self.incoming.lock().unwrap().get(peer).map(|slot| {
            let queued = slot.slices_queued.fetch_add(1, Ordering::SeqCst) + 1;
            IncomingSliceClaim {
                slot_id: slot.id,
                is_final_slice: queued >= slot.slices_total,
                tx: slot.tx.clone(),
                done_rx: slot.done_rx.clone(),
            }
        })
    }

    pub fn remove_incoming(&self, peer: &str) {
        self.incoming.lock().unwrap().remove(peer);
    }

    pub fn remove_incoming_if_id(&self, peer: &str, id: u64) {
        let mut map = self.incoming.lock().unwrap();
        if map.get(peer).map(|s| s.id) == Some(id) {
            map.remove(peer);
        }
    }

    pub fn register_outgoing(&self, peer: String) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        self.outgoing_pending.lock().unwrap().insert(peer, tx);
        rx
    }

    pub fn complete_outgoing(&self, peer: &str, ok: bool) {
        if let Some(tx) = self.outgoing_pending.lock().unwrap().remove(peer) {
            let _ = tx.send(ok);
        }
    }

    pub fn cancel_outgoing(&self, peer: &str) {
        self.outgoing_pending.lock().unwrap().remove(peer);
    }

    pub fn reset_all(&self) {
        self.incoming.lock().unwrap().clear();
        let pending: Vec<oneshot::Sender<bool>> = self
            .outgoing_pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in pending {
            let _ = tx.send(false);
        }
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
    pub forward_mux: StreamMux,
    pub backward_mux: StreamMux,
    pub socks_tcp_mux: StreamMux,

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
