use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;
use undertow_core::{wait_closed, StreamMux, TunnelMetrics};
use undertow_protocol::{Header, Message, CONTROLLER_UUID};
use undertow_transport::channel::FrameSender;

use crate::app::ControllerInner;
use crate::services::allowlist::ProxyAllowlistRegistry;
use crate::services::proxy_accounts::ProxyAccountLease;

#[derive(Default)]
struct FinState {
    remote_started: bool,
    local_fin_sent: bool,
    peer_fin_received: bool,
}

/// Tracks per-seq FIN lifecycle so the controller never sends duplicate FINs, never echoes a FIN
/// back to a peer that already closed its side, and never sends a FIN for a stream the remote peer
/// never created.
#[derive(Default)]
pub struct FinTracker {
    states: Mutex<HashMap<u64, FinState>>,
}

impl FinTracker {
    pub fn register(&self, seq: u64) {
        self.states.lock().unwrap().insert(
            seq,
            FinState {
                remote_started: false,
                local_fin_sent: false,
                peer_fin_received: false,
            },
        );
    }

    pub fn mark_remote_started(&self, seq: u64) {
        if let Some(s) = self.states.lock().unwrap().get_mut(&seq) {
            s.remote_started = true;
        }
    }

    /// Called when a FIN is received from the peer. Must be paired with closing local mux stream.
    pub fn peer_fin(&self, seq: u64) {
        if let Some(s) = self.states.lock().unwrap().get_mut(&seq) {
            s.peer_fin_received = true;
        }
    }

    /// Controller-initiated close (e.g. stopsocks/stopforward): claims right to send FIN.
    pub fn claim_fin(&self, seq: u64) -> bool {
        let mut guard = self.states.lock().unwrap();
        if let Some(s) = guard.get_mut(&seq) {
            if s.remote_started && !s.local_fin_sent && !s.peer_fin_received {
                s.local_fin_sent = true;
                return true;
            }
        }
        false
    }

    /// Bridge exit point: removes entry and returns whether bridge should emit FIN now.
    pub fn bridge_exit_claim_fin(&self, seq: u64) -> bool {
        let entry = self.states.lock().unwrap().remove(&seq);
        if let Some(s) = entry {
            s.remote_started && !s.local_fin_sent && !s.peer_fin_received
        } else {
            false
        }
    }

    pub fn clear(&self) {
        self.states.lock().unwrap().clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    SocksTcp,
    Forward,
    Backward,
}

impl StreamKind {
    fn data_type(self) -> u16 {
        match self {
            Self::SocksTcp => undertow_protocol::msg_type::SOCKS_TCP_DATA,
            Self::Forward => undertow_protocol::msg_type::FORWARD_DATA,
            Self::Backward => undertow_protocol::msg_type::BACKWARD_DATA,
        }
    }

    fn fin_type(self) -> u16 {
        match self {
            Self::SocksTcp => undertow_protocol::msg_type::SOCKS_TCP_FIN,
            Self::Forward => undertow_protocol::msg_type::FORWARD_FIN,
            Self::Backward => undertow_protocol::msg_type::BACKWARD_FIN,
        }
    }

    fn data_msg(self, seq: u64, data: Bytes) -> Message {
        match self {
            Self::SocksTcp => Message::SocksTcpData { seq, data },
            Self::Forward => Message::ForwardData { seq, data },
            Self::Backward => Message::BackwardData { seq, data },
        }
    }

    fn fin_msg(self, seq: u64) -> Message {
        match self {
            Self::SocksTcp => Message::SocksTcpFin { seq },
            Self::Forward => Message::ForwardFin { seq },
            Self::Backward => Message::BackwardFin { seq },
        }
    }
}

/// Bidirectional bridge between a local TCP socket and a multiplexed tunnel stream.
/// Exits promptly on local EOF, remote stream removal (`mux.remove`/`clear_all`), or remote FIN.
pub struct BridgeParams {
    pub seq: u64,
    pub node_uuid: String,
    pub route: String,
    pub kind: StreamKind,
    pub tx: FrameSender,
    pub mux: Arc<StreamMux>,
    pub metrics: Arc<TunnelMetrics>,
    pub fin_tracker: Arc<FinTracker>,
    pub initial_rx_to_client: Bytes,
    pub initial_tx_to_node: Bytes,
    pub client_tx_closed: bool,
    pub user_traffic: Option<(Arc<ProxyAllowlistRegistry>, String)>,
    pub account_lease: Option<(Arc<ControllerInner>, ProxyAccountLease)>,
}

pub async fn bridge_local_tcp(
    stream: TcpStream,
    mut rx: mpsc::Receiver<Bytes>,
    mut close_rx: Option<watch::Receiver<bool>>,
    params: BridgeParams,
) {
    let BridgeParams {
        seq,
        node_uuid,
        route,
        kind,
        tx,
        mux,
        metrics,
        fin_tracker,
        initial_rx_to_client,
        initial_tx_to_node,
        client_tx_closed,
        user_traffic,
        account_lease,
    } = params;
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = vec![0u8; 20_480];
    let mut pre_failed = false;

    if !initial_rx_to_client.is_empty() {
        if let Some((ref inner, ref lease)) = account_lease {
            lease.throttle_bytes(initial_rx_to_client.len()).await;
            if !lease.consume_bytes(inner, 0, initial_rx_to_client.len() as u64) {
                pre_failed = true;
            }
        }
        if !pre_failed && wr.write_all(&initial_rx_to_client).await.is_err() {
            pre_failed = true;
        } else if !pre_failed {
            metrics.record_rx(initial_rx_to_client.len());
            if let Some((reg, owner)) = &user_traffic {
                reg.record_rx(owner, initial_rx_to_client.len());
            }
        }
    }

    if !pre_failed && !initial_tx_to_node.is_empty() {
        if let Some((ref inner, ref lease)) = account_lease {
            lease.throttle_bytes(initial_tx_to_node.len()).await;
            if !lease.consume_bytes(inner, initial_tx_to_node.len() as u64, 0) {
                pre_failed = true;
            }
        }
        if !pre_failed {
            metrics.record_tx(initial_tx_to_node.len());
            if let Some((reg, owner)) = &user_traffic {
                reg.record_tx(owner, initial_tx_to_node.len());
            }
            match Header::new(
                CONTROLLER_UUID,
                &node_uuid,
                kind.data_type(),
                route.clone(),
            ) {
                Ok(hdr) => {
                    if tx
                        .send_message(hdr, &kind.data_msg(seq, initial_tx_to_node))
                        .await
                        .is_err()
                    {
                        pre_failed = true;
                    } else {
                        fin_tracker.mark_remote_started(seq);
                    }
                }
                Err(_) => pre_failed = true,
            }
        }
    }

    if !pre_failed {
        loop {
            tokio::select! {
                biased;
                _ = async {
                    if let Some(w) = close_rx.as_mut() {
                        wait_closed(w).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break,
                maybe = rx.recv() => {
                    match maybe {
                        Some(data) => {
                            if let Some((ref inner, ref lease)) = account_lease {
                                lease.throttle_bytes(data.len()).await;
                                if !lease.consume_bytes(inner, 0, data.len() as u64) {
                                    break;
                                }
                            }
                            if wr.write_all(&data).await.is_err() {
                                break;
                            }
                            metrics.record_rx(data.len());
                            if let Some((reg, owner)) = &user_traffic {
                                reg.record_rx(owner, data.len());
                            }
                        }
                        None => break,
                    }
                }
                res = rd.read(&mut buf), if !client_tx_closed => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some((ref inner, ref lease)) = account_lease {
                                lease.throttle_bytes(n).await;
                                if !lease.consume_bytes(inner, n as u64, 0) {
                                    break;
                                }
                            }
                            metrics.record_tx(n);
                            if let Some((reg, owner)) = &user_traffic {
                                reg.record_tx(owner, n);
                            }
                            let hdr = match Header::new(
                                CONTROLLER_UUID,
                                &node_uuid,
                                kind.data_type(),
                                route.clone(),
                            ) {
                                Ok(h) => h,
                                Err(_) => break,
                            };
                            if tx
                                .send_message(
                                    hdr,
                                    &kind.data_msg(seq, Bytes::copy_from_slice(&buf[..n])),
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                            fin_tracker.mark_remote_started(seq);
                        }
                    }
                }
            }
        }
    }

    let _ = wr.shutdown().await;
    mux.remove(seq);
    if fin_tracker.bridge_exit_claim_fin(seq) {
        if let Ok(hdr) = Header::new(CONTROLLER_UUID, &node_uuid, kind.fin_type(), route) {
            let _ = tx.send_message(hdr, &kind.fin_msg(seq)).await;
        }
    }
    metrics.on_close();
    if let Some((reg, owner)) = &user_traffic {
        reg.record_conn_close(owner);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AckKind {
    Listen,
    Connect,
    ForwardTest,
    SocksReady,
    BackwardTest,
    BackwardStop,
    SshTunnel,
    Shell,
    Ssh,
}

const ALL_ACK_KINDS: [AckKind; 9] = [
    AckKind::Listen,
    AckKind::Connect,
    AckKind::ForwardTest,
    AckKind::SocksReady,
    AckKind::BackwardTest,
    AckKind::BackwardStop,
    AckKind::SshTunnel,
    AckKind::Shell,
    AckKind::Ssh,
];

pub(crate) struct AckTicket {
    id: u64,
    rx: oneshot::Receiver<bool>,
}

type AckQueueMap = HashMap<(AckKind, String), VecDeque<(u64, oneshot::Sender<bool>)>>;

/// Unified asynchronous request-response correlation registry keyed by `(AckKind, node_uuid)`.
/// Each registration receives a unique `AckTicket` so cancelling or timing out a single request
/// never disturbs concurrent sibling requests on the same `(AckKind, node_uuid)`.
pub(crate) struct AckRegistry {
    next_id: AtomicU64,
    inner: Mutex<AckQueueMap>,
}

impl Default for AckRegistry {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            inner: Mutex::new(HashMap::new()),
        }
    }
}

impl AckRegistry {
    pub fn register(&self, kind: AckKind, node_uuid: &str) -> AckTicket {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let mut guard = self.inner.lock().unwrap();
        let queue = guard.entry((kind, node_uuid.to_string())).or_default();
        queue.retain(|(_, existing)| !existing.is_closed());
        queue.push_back((id, tx));
        AckTicket { id, rx }
    }

    pub async fn await_ack(
        &self,
        kind: AckKind,
        node_uuid: &str,
        ticket: AckTicket,
        timeout_dur: Duration,
    ) -> bool {
        let AckTicket { id, rx } = ticket;
        match timeout(timeout_dur, rx).await {
            Ok(Ok(ok)) => ok,
            _ => {
                self.cancel_ticket_id(kind, node_uuid, id);
                false
            }
        }
    }

    pub fn cancel_ticket(&self, kind: AckKind, node_uuid: &str, ticket: AckTicket) {
        self.cancel_ticket_id(kind, node_uuid, ticket.id);
    }

    fn cancel_ticket_id(&self, kind: AckKind, node_uuid: &str, id: u64) {
        let key = (kind, node_uuid.to_string());
        let mut guard = self.inner.lock().unwrap();
        if let Some(queue) = guard.get_mut(&key) {
            queue.retain(|(entry_id, tx)| *entry_id != id && !tx.is_closed());
            if queue.is_empty() {
                guard.remove(&key);
            }
        }
    }

    pub fn complete(&self, kind: AckKind, node_uuid: &str, ok: bool) -> bool {
        let key = (kind, node_uuid.to_string());
        let mut guard = self.inner.lock().unwrap();
        if let Some(queue) = guard.get_mut(&key) {
            while let Some((_, tx)) = queue.pop_front() {
                if tx.send(ok).is_ok() {
                    if queue.is_empty() {
                        guard.remove(&key);
                    }
                    return true;
                }
            }
        }
        guard.remove(&key);
        false
    }

    pub fn cancel(&self, kind: AckKind, node_uuid: &str) {
        self.inner
            .lock()
            .unwrap()
            .remove(&(kind, node_uuid.to_string()));
    }

    pub fn cancel_node(&self, node_uuid: &str) {
        let mut guard = self.inner.lock().unwrap();
        for kind in ALL_ACK_KINDS {
            guard.remove(&(kind, node_uuid.to_string()));
        }
    }

    pub fn clear_all(&self) {
        self.inner.lock().unwrap().clear();
    }
}

pub struct ServiceStopper {
    stop_tx: Option<oneshot::Sender<()>>,
    done_rx: oneshot::Receiver<()>,
    abort: tokio::task::AbortHandle,
}

impl ServiceStopper {
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if timeout(Duration::from_secs(2), &mut self.done_rx)
            .await
            .is_err()
        {
            self.abort.abort();
        }
    }
}

/// Spawns a listener accept loop that drops the `TcpListener` before acknowledging `stop()`.
pub fn spawn_managed_listener(
    listener: TcpListener,
    on_conn: Arc<dyn Fn(TcpStream) + Send + Sync>,
) -> (SocketAddr, ServiceStopper) {
    let local_addr = listener
        .local_addr()
        .expect("bound TcpListener must have local_addr");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((conn, _)) => on_conn(conn),
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        drop(listener);
        let _ = done_tx.send(());
    });

    let stopper = ServiceStopper {
        stop_tx: Some(stop_tx),
        done_rx,
        abort: handle.abort_handle(),
    };
    (local_addr, stopper)
}

/// Normalizes a local listener spec like `"8080"` or `"127.0.0.1:8080"` (port 0 allowed for ephemeral binds).
pub fn normalize_local_bind(spec: &str) -> anyhow::Result<String> {
    undertow_core::normalize_bind_addr(spec)
        .map_err(|_| anyhow::anyhow!("invalid local bind address {spec:?}"))
}

/// Normalizes target `ip:port` (or bare port).
pub fn normalize_target_addr(spec: &str) -> anyhow::Result<String> {
    let (bind, _) = undertow_core::parse_listen_addr(spec.trim()).map_err(|_| {
        anyhow::anyhow!("invalid target address {spec:?}: expected [ip:]port (1-65535)")
    })?;
    Ok(bind)
}

pub fn local_ip_of(stream: &TcpStream) -> IpAddr {
    stream
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}
