#![cfg_attr(
    not(all(feature = "ssh", feature = "shell", feature = "file")),
    allow(dead_code)
)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use undertow_core::StreamMux;
use undertow_transport::channel::FrameSender;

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
    active_listen_addrs: Mutex<HashSet<String>>,
    ssh_tunnel_keepalives: Mutex<HashMap<String, Arc<dyn Send + Sync>>>,
    conn_seq: AtomicU64,
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self {
            children: RwLock::new(HashMap::new()),
            pending_child_uuids: Mutex::new(VecDeque::new()),
            downstream_listeners: Mutex::new(Vec::new()),
            active_listen_addrs: Mutex::new(HashSet::new()),
            ssh_tunnel_keepalives: Mutex::new(HashMap::new()),
            conn_seq: AtomicU64::new(1),
        }
    }
}

impl PeerRegistry {
    pub fn register_child(
        &self,
        uuid: String,
        peer_addr: String,
        tx: FrameSender,
        keepalive: Option<Arc<dyn Send + Sync>>,
    ) -> u64 {
        let conn_id = self.conn_seq.fetch_add(1, Ordering::Relaxed);
        if let Some(ka) = keepalive {
            self.ssh_tunnel_keepalives
                .lock()
                .unwrap()
                .insert(uuid.clone(), ka);
        }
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
        self.children
            .read()
            .unwrap()
            .get(uuid)
            .map(|p| p.tx.clone())
    }

    pub fn snapshot(&self) -> Vec<ChildPeer> {
        self.children.read().unwrap().values().cloned().collect()
    }

    pub fn has_child_addr(&self, peer_addr: &str) -> bool {
        self.children
            .read()
            .unwrap()
            .values()
            .any(|p| p.peer_addr == peer_addr)
    }

    pub fn has_listen_addr(&self, bind_addr: &str) -> bool {
        self.active_listen_addrs.lock().unwrap().contains(bind_addr)
    }

    pub fn register_listen_addr(&self, bind_addr: String) {
        self.active_listen_addrs.lock().unwrap().insert(bind_addr);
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
    resize_tx: Option<watch::Sender<(u16, u16)>>,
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
                resize_tx: None,
            });
        (id, stdin_rx, cancel_rx)
    }

    pub fn set_resize_tx(&self, kind: NodeSessionKind, id: u64, tx: watch::Sender<(u16, u16)>) {
        if let Some(entry) = self.slot(kind).lock().unwrap().as_mut() {
            if entry.id == id {
                entry.resize_tx = Some(tx);
            }
        }
    }

    pub fn send_resize(&self, kind: NodeSessionKind, cols: u16, rows: u16) {
        let cols = cols.clamp(10, 500);
        let rows = rows.clamp(4, 200);
        let tx = self
            .slot(kind)
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|e| e.resize_tx.clone());
        if let Some(tx) = tx {
            let _ = tx.send_replace((cols, rows));
        }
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

    pub fn is_current(&self, kind: NodeSessionKind, id: u64) -> bool {
        self.slot(kind)
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|e| e.id == id)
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
}

struct IncomingFileSlot {
    id: u64,
    slices_total: u64,
    slices_queued: Arc<AtomicU64>,
    tx: mpsc::Sender<Bytes>,
    done_rx: watch::Receiver<bool>,
}

pub(crate) struct IncomingSliceClaim {
    pub slot_id: u64,
    pub is_final_slice: bool,
    pub tx: mpsc::Sender<Bytes>,
    pub done_rx: watch::Receiver<bool>,
}

/// Cohesive owner of node-side incoming slice writers and outgoing `FILESTATRES` waiters.
pub(crate) struct NodeFileRegistry {
    incoming: Mutex<HashMap<String, IncomingFileSlot>>,
    outgoing_pending: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    outgoing_cancel: Mutex<Option<watch::Sender<bool>>>,
    outgoing_lock: tokio::sync::Mutex<()>,
    next_id: AtomicU64,
}

impl Default for NodeFileRegistry {
    fn default() -> Self {
        Self {
            incoming: Mutex::new(HashMap::new()),
            outgoing_pending: Mutex::new(HashMap::new()),
            outgoing_cancel: Mutex::new(None),
            outgoing_lock: tokio::sync::Mutex::new(()),
            next_id: AtomicU64::new(1),
        }
    }
}

impl NodeFileRegistry {
    pub async fn lock_outgoing(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.outgoing_lock.lock().await
    }

    pub fn begin_active_outgoing(&self) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Some(prev) = self.outgoing_cancel.lock().unwrap().replace(tx) {
            let _ = prev.send_replace(true);
        }
        rx
    }

    pub fn cancel_active_outgoing(&self) {
        if let Some(prev) = self.outgoing_cancel.lock().unwrap().take() {
            let _ = prev.send_replace(true);
        }
    }
    pub fn start_incoming(
        &self,
        peer: String,
        slices_total: u64,
    ) -> (u64, mpsc::Receiver<Bytes>, watch::Sender<bool>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Bytes>(512);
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
        self.cancel_active_outgoing();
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
