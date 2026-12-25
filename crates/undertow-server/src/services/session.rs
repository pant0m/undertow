use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, Mutex};
use tokio::time::timeout;
use undertow_core::parse_listen_addr;
use undertow_protocol::Message;

use crate::app::ControllerInner;

const SESSION_EVENT_BUFFER: usize = 512;
const SHELL_START_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_START_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Shell,
    Ssh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Output(String),
    Exited,
}

pub struct SessionSlot {
    pub id: u64,
    pub event_tx: mpsc::Sender<SessionEvent>,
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
        let alive = session_slot_matches(&inner, self.kind, &self.node_uuid, self.id);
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
                other => return other,
            }
        }
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let inner = self.inner.upgrade();
        if let Some(inner) = inner {
            remove_slot_if_matches(&inner, self.kind, &self.node_uuid, self.id);
            let msg = match self.kind {
                SessionKind::Shell => Message::ShellExit { ok: 1 },
                SessionKind::Ssh => Message::SSHExit { ok: 1 },
            };
            let _ = inner.send_to_node(&self.node_uuid, &msg).await;
        }
    }
}

impl Drop for InteractiveSessionHandle {
    fn drop(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(inner) = self.inner.upgrade() {
            remove_slot_if_matches(&inner, self.kind, &self.node_uuid, self.id);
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

fn session_slot_matches(
    inner: &ControllerInner,
    kind: SessionKind,
    node_uuid: &str,
    id: u64,
) -> bool {
    let map = match kind {
        SessionKind::Shell => &inner.shell_sessions,
        SessionKind::Ssh => &inner.ssh_sessions,
    };
    map.lock()
        .unwrap()
        .get(node_uuid)
        .is_some_and(|e| e.id == id)
}

fn remove_slot_if_matches(
    inner: &Arc<ControllerInner>,
    kind: SessionKind,
    node_uuid: &str,
    id: u64,
) {
    let removed = {
        let map = match kind {
            SessionKind::Shell => &inner.shell_sessions,
            SessionKind::Ssh => &inner.ssh_sessions,
        };
        let mut guard = map.lock().unwrap();
        if guard.get(node_uuid).is_some_and(|e| e.id == id) {
            guard.remove(node_uuid)
        } else {
            None
        }
    };
    if let Some(slot) = removed {
        let _ = slot.event_tx.try_send(SessionEvent::Exited);
    }
}

async fn close_existing(inner: &Arc<ControllerInner>, kind: SessionKind, node_uuid: &str) {
    let old = {
        let map = match kind {
            SessionKind::Shell => &inner.shell_sessions,
            SessionKind::Ssh => &inner.ssh_sessions,
        };
        map.lock().unwrap().remove(node_uuid)
    };
    if let Some(slot) = old {
        let _ = slot.event_tx.try_send(SessionEvent::Exited);
    }
}

pub async fn start_shell(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
) -> anyhow::Result<InteractiveSessionHandle> {
    anyhow::ensure!(
        inner.route_for(node_uuid).is_some(),
        "node {node_uuid} is not in topology"
    );
    close_existing(inner, SessionKind::Shell, node_uuid).await;

    let rx_ack = inner.shell_acks.register(node_uuid);
    let (event_tx, event_rx) = mpsc::channel(SESSION_EVENT_BUFFER);
    let id = inner.next_global_seq();
    inner
        .shell_sessions
        .lock()
        .unwrap()
        .insert(node_uuid.to_string(), SessionSlot { id, event_tx });

    if let Err(e) = inner
        .send_to_node(node_uuid, &Message::ShellReq { start: 1 })
        .await
    {
        remove_slot_if_matches(inner, SessionKind::Shell, node_uuid, id);
        inner.shell_acks.cancel(node_uuid);
        return Err(e);
    }

    let ok = match timeout(SHELL_START_TIMEOUT, rx_ack).await {
        Ok(Ok(v)) => v,
        _ => {
            inner.shell_acks.cancel(node_uuid);
            false
        }
    };
    if !ok {
        remove_slot_if_matches(inner, SessionKind::Shell, node_uuid, id);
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
pub async fn start_ssh(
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

    close_existing(inner, SessionKind::Ssh, node_uuid).await;

    let rx_ack = inner.ssh_acks.register(node_uuid);
    let (event_tx, event_rx) = mpsc::channel(SESSION_EVENT_BUFFER);
    let id = inner.next_global_seq();
    inner
        .ssh_sessions
        .lock()
        .unwrap()
        .insert(node_uuid.to_string(), SessionSlot { id, event_tx });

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
        remove_slot_if_matches(inner, SessionKind::Ssh, node_uuid, id);
        inner.ssh_acks.cancel(node_uuid);
        return Err(e);
    }

    let ok = match timeout(SSH_START_TIMEOUT, rx_ack).await {
        Ok(Ok(v)) => v,
        _ => {
            inner.ssh_acks.cancel(node_uuid);
            false
        }
    };
    if !ok {
        remove_slot_if_matches(inner, SessionKind::Ssh, node_uuid, id);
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

pub fn handle_session_output(
    inner: &Arc<ControllerInner>,
    kind: SessionKind,
    node_uuid: &str,
    data: Vec<u8>,
) {
    if data.is_empty() {
        return;
    }
    let tx = {
        let map = match kind {
            SessionKind::Shell => &inner.shell_sessions,
            SessionKind::Ssh => &inner.ssh_sessions,
        };
        map.lock()
            .unwrap()
            .get(node_uuid)
            .map(|s| s.event_tx.clone())
    };
    if let Some(tx) = tx {
        let ev = SessionEvent::Output(String::from_utf8_lossy(&data).into_owned());
        deliver_event(tx, ev);
    }
}

pub fn handle_session_exit(inner: &Arc<ControllerInner>, kind: SessionKind, node_uuid: &str) {
    let removed = {
        let map = match kind {
            SessionKind::Shell => &inner.shell_sessions,
            SessionKind::Ssh => &inner.ssh_sessions,
        };
        map.lock().unwrap().remove(node_uuid)
    };
    if let Some(slot) = removed {
        deliver_event(slot.event_tx.clone(), SessionEvent::Exited);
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

pub fn cleanup_sessions_for_node(inner: &Arc<ControllerInner>, node_uuid: &str) {
    for kind in [SessionKind::Shell, SessionKind::Ssh] {
        let removed = {
            let map = match kind {
                SessionKind::Shell => &inner.shell_sessions,
                SessionKind::Ssh => &inner.ssh_sessions,
            };
            map.lock().unwrap().remove(node_uuid)
        };
        if let Some(slot) = removed {
            deliver_event(slot.event_tx.clone(), SessionEvent::Exited);
        }
    }
    inner.shell_acks.cancel(node_uuid);
    inner.ssh_acks.cancel(node_uuid);
}
