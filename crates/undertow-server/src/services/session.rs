use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, Mutex};
use tokio::time::timeout;
use undertow_core::parse_listen_addr;
use undertow_protocol::Message;

use crate::app::ControllerInner;
use crate::services::common::AckKind;

const SESSION_EVENT_BUFFER: usize = 2048;
const SHELL_START_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_START_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionKind {
    Shell,
    Ssh,
}

impl SessionKind {
    fn ack_kind(self) -> AckKind {
        match self {
            Self::Shell => AckKind::Shell,
            Self::Ssh => AckKind::Ssh,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Output(String),
    Exited,
}

struct SessionSlot {
    id: u64,
    event_tx: mpsc::Sender<SessionEvent>,
}

/// Unified registry of active controller-side Shell and SSH sessions keyed by `(SessionKind, node_uuid)`.
#[derive(Default)]
pub(crate) struct SessionRegistry {
    slots: StdMutex<HashMap<(SessionKind, String), SessionSlot>>,
}

impl SessionRegistry {
    fn matches(&self, kind: SessionKind, node_uuid: &str, id: u64) -> bool {
        self.slots
            .lock()
            .unwrap()
            .get(&(kind, node_uuid.to_string()))
            .is_some_and(|e| e.id == id)
    }

    fn insert(
        &self,
        kind: SessionKind,
        node_uuid: &str,
        id: u64,
        event_tx: mpsc::Sender<SessionEvent>,
    ) {
        if let Some(prev) = self
            .slots
            .lock()
            .unwrap()
            .insert((kind, node_uuid.to_string()), SessionSlot { id, event_tx })
        {
            let _ = prev.event_tx.try_send(SessionEvent::Exited);
        }
    }

    fn remove_if_matches(&self, kind: SessionKind, node_uuid: &str, id: u64) -> bool {
        let removed = {
            let mut guard = self.slots.lock().unwrap();
            let key = (kind, node_uuid.to_string());
            if guard.get(&key).is_some_and(|e| e.id == id) {
                guard.remove(&key)
            } else {
                None
            }
        };
        if let Some(slot) = removed {
            let _ = slot.event_tx.try_send(SessionEvent::Exited);
            true
        } else {
            false
        }
    }

    fn remove(&self, kind: SessionKind, node_uuid: &str) -> Option<mpsc::Sender<SessionEvent>> {
        self.slots
            .lock()
            .unwrap()
            .remove(&(kind, node_uuid.to_string()))
            .map(|s| s.event_tx)
    }

    fn sender(&self, kind: SessionKind, node_uuid: &str) -> Option<mpsc::Sender<SessionEvent>> {
        self.slots
            .lock()
            .unwrap()
            .get(&(kind, node_uuid.to_string()))
            .map(|s| s.event_tx.clone())
    }

    pub fn active_nodes(&self) -> Vec<String> {
        self.slots
            .lock()
            .unwrap()
            .keys()
            .map(|(_, u)| u.clone())
            .collect()
    }
}

pub struct InteractiveSessionHandle {
    inner: Weak<ControllerInner>,
    node_uuid: String,
    kind: SessionKind,
    id: u64,
    rx: Mutex<mpsc::Receiver<SessionEvent>>,
    closed: AtomicBool,
}

impl std::fmt::Debug for InteractiveSessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractiveSessionHandle")
            .field("node_uuid", &self.node_uuid)
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl InteractiveSessionHandle {
    pub fn kind(&self) -> SessionKind {
        self.kind
    }

    pub fn node_uuid(&self) -> &str {
        &self.node_uuid
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub async fn send_bytes(&self, bytes: &[u8]) -> anyhow::Result<()> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("controller has been shut down"))?;
        let alive = inner.sessions.matches(self.kind, &self.node_uuid, self.id);
        anyhow::ensure!(alive, "interactive session is no longer active");

        let msg = match self.kind {
            SessionKind::Shell => Message::ShellCommand {
                command: bytes.to_vec(),
            },
            SessionKind::Ssh => Message::SSHCommand {
                command: bytes.to_vec(),
            },
        };
        inner.send_to_node(&self.node_uuid, &msg).await
    }

    pub async fn send_line(&self, line: &str) -> anyhow::Result<()> {
        let payload = if line.ends_with('\n') {
            line.as_bytes().to_vec()
        } else {
            format!("{line}\n").into_bytes()
        };
        self.send_bytes(&payload).await
    }

    pub async fn recv(&self) -> Option<SessionEvent> {
        let mut guard = self.rx.lock().await;
        loop {
            match guard.recv().await {
                Some(SessionEvent::Output(s)) if s.is_empty() => continue,
                Some(SessionEvent::Exited) => {
                    self.closed.store(true, Ordering::SeqCst);
                    return Some(SessionEvent::Exited);
                }
                None => {
                    self.closed.store(true, Ordering::SeqCst);
                    return None;
                }
                other => return other,
            }
        }
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(inner) = self.inner.upgrade() {
            if inner
                .sessions
                .remove_if_matches(self.kind, &self.node_uuid, self.id)
            {
                let msg = match self.kind {
                    SessionKind::Shell => Message::ShellExit { ok: 1 },
                    SessionKind::Ssh => Message::SSHExit { ok: 1 },
                };
                let _ = inner.send_to_node(&self.node_uuid, &msg).await;
            }
        }
    }
}

impl Drop for InteractiveSessionHandle {
    fn drop(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(inner) = self.inner.upgrade() {
            let was_current = inner
                .sessions
                .remove_if_matches(self.kind, &self.node_uuid, self.id);
            if was_current {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let node_uuid = self.node_uuid.clone();
                    let kind = self.kind;
                    rt.spawn(async move {
                        let msg = match kind {
                            SessionKind::Shell => Message::ShellExit { ok: 1 },
                            SessionKind::Ssh => Message::SSHExit { ok: 1 },
                        };
                        let _ = inner.send_to_node(&node_uuid, &msg).await;
                    });
                }
            }
        }
    }
}

pub(crate) async fn start_shell(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
) -> anyhow::Result<InteractiveSessionHandle> {
    anyhow::ensure!(
        inner.route_for(node_uuid).is_some(),
        "node {node_uuid} is not in topology"
    );

    let ack_kind = SessionKind::Shell.ack_kind();
    let rx_ack = inner.acks.register(ack_kind, node_uuid);
    let (event_tx, event_rx) = mpsc::channel(SESSION_EVENT_BUFFER);
    let id = inner.next_global_seq();
    inner
        .sessions
        .insert(SessionKind::Shell, node_uuid, id, event_tx);

    if let Err(e) = inner
        .send_to_node(node_uuid, &Message::ShellReq { start: 1 })
        .await
    {
        inner
            .sessions
            .remove_if_matches(SessionKind::Shell, node_uuid, id);
        inner.acks.cancel_ticket(ack_kind, node_uuid, rx_ack);
        return Err(e);
    }

    if !inner
        .acks
        .await_ack(ack_kind, node_uuid, rx_ack, SHELL_START_TIMEOUT)
        .await
    {
        inner
            .sessions
            .remove_if_matches(SessionKind::Shell, node_uuid, id);
        anyhow::bail!("Shell cannot be started!");
    }

    Ok(InteractiveSessionHandle {
        inner: Arc::downgrade(inner),
        node_uuid: node_uuid.to_string(),
        kind: SessionKind::Shell,
        id,
        rx: Mutex::new(event_rx),
        closed: AtomicBool::new(false),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_ssh(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    method: u16,
    addr: &str,
    username: &str,
    password: &str,
    certificate: Vec<u8>,
) -> anyhow::Result<InteractiveSessionHandle> {
    anyhow::ensure!(
        inner.route_for(node_uuid).is_some(),
        "node {node_uuid} is not in topology"
    );
    let (normal_addr, _) = parse_listen_addr(addr)
        .map_err(|_| anyhow::anyhow!("invalid ssh target address {addr}, expected ip:port"))?;
    anyhow::ensure!(
        method == 0 || method == 1,
        "ssh auth method must be 0 (password) or 1 (certificate)"
    );

    let ack_kind = SessionKind::Ssh.ack_kind();
    let rx_ack = inner.acks.register(ack_kind, node_uuid);
    let (event_tx, event_rx) = mpsc::channel(SESSION_EVENT_BUFFER);
    let id = inner.next_global_seq();
    inner
        .sessions
        .insert(SessionKind::Ssh, node_uuid, id, event_tx);

    let send_res = inner
        .send_to_node(
            node_uuid,
            &Message::SSHReq {
                method,
                addr: normal_addr,
                username: username.to_string(),
                password: password.to_string(),
                certificate,
            },
        )
        .await;

    if let Err(e) = send_res {
        inner
            .sessions
            .remove_if_matches(SessionKind::Ssh, node_uuid, id);
        inner.acks.cancel_ticket(ack_kind, node_uuid, rx_ack);
        return Err(e);
    }

    if !inner
        .acks
        .await_ack(ack_kind, node_uuid, rx_ack, SSH_START_TIMEOUT)
        .await
    {
        inner
            .sessions
            .remove_if_matches(SessionKind::Ssh, node_uuid, id);
        anyhow::bail!("Fail to connect to target host via ssh!");
    }

    Ok(InteractiveSessionHandle {
        inner: Arc::downgrade(inner),
        node_uuid: node_uuid.to_string(),
        kind: SessionKind::Ssh,
        id,
        rx: Mutex::new(event_rx),
        closed: AtomicBool::new(false),
    })
}

pub(crate) fn handle_session_output(
    inner: &Arc<ControllerInner>,
    kind: SessionKind,
    node_uuid: &str,
    data: Vec<u8>,
) {
    if data.is_empty() {
        return;
    }
    if let Some(tx) = inner.sessions.sender(kind, node_uuid) {
        let ev = SessionEvent::Output(String::from_utf8_lossy(&data).into_owned());
        deliver_event(tx, ev);
    }
}

pub(crate) fn handle_session_exit(
    inner: &Arc<ControllerInner>,
    kind: SessionKind,
    node_uuid: &str,
) {
    if let Some(tx) = inner.sessions.remove(kind, node_uuid) {
        deliver_event(tx, SessionEvent::Exited);
    }
}

fn deliver_event(tx: mpsc::Sender<SessionEvent>, ev: SessionEvent) {
    match tx.try_send(ev) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(ev)) => {
            tokio::spawn(async move {
                let _ = timeout(Duration::from_secs(15), tx.send(ev)).await;
            });
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

pub(crate) fn cleanup_sessions_for_node(inner: &ControllerInner, node_uuid: &str) {
    for kind in [SessionKind::Shell, SessionKind::Ssh] {
        if let Some(tx) = inner.sessions.remove(kind, node_uuid) {
            deliver_event(tx, SessionEvent::Exited);
        }
        inner.acks.cancel(kind.ack_kind(), node_uuid);
    }
}
