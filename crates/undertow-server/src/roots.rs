use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use undertow_transport::channel::FrameSender;

/// Bounds simultaneous *in-flight handshakes* against half-open connection floods.
/// Released immediately upon handshake completion; total active connected root devices are unbounded.
const MAX_CONCURRENT_ROOT_HANDSHAKES: usize = 2048;

#[derive(Clone)]
pub(crate) struct RootLinkEntry {
    pub conn_id: u64,
    pub order: u64,
    pub tx: FrameSender,
    pub writer_abort: AbortHandle,
    pub reader_abort: Option<AbortHandle>,
}

impl RootLinkEntry {
    pub fn abort_io(&self) {
        self.tx.abort_writer();
        self.writer_abort.abort();
        if let Some(r) = &self.reader_abort {
            r.abort();
        }
    }
}

/// Concurrent, unbounded registry of direct root device connections (`parent_uuid == CONTROLLER_UUID`).
///
/// Uses generation `conn_id` values so a NAT-rebind reconnect from the same root `uuid` atomically
/// preempts any half-open zombie socket without letting the old socket's exit reaper clobber the
/// newly established session.
pub(crate) struct RootLinkRegistry {
    links: RwLock<HashMap<String, RootLinkEntry>>,
    conn_seq: AtomicU64,
    handshake_sem: Arc<Semaphore>,
}

impl Default for RootLinkRegistry {
    fn default() -> Self {
        Self {
            links: RwLock::new(HashMap::new()),
            conn_seq: AtomicU64::new(1),
            handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_ROOT_HANDSHAKES)),
        }
    }
}

impl RootLinkRegistry {
    pub fn handshake_semaphore(&self) -> Arc<Semaphore> {
        self.handshake_sem.clone()
    }

    pub fn next_conn_id(&self) -> u64 {
        self.conn_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Removes and aborts an existing root connection for `root_uuid` prior to installing a
    /// reconnected session, preventing the stale reader task from matching `remove_if_conn`.
    pub fn preempt(&self, root_uuid: &str) -> Option<RootLinkEntry> {
        let prev = self.links.write().unwrap().remove(root_uuid);
        if let Some(old) = &prev {
            old.abort_io();
        }
        prev
    }

    pub fn install(
        &self,
        root_uuid: String,
        conn_id: u64,
        tx: FrameSender,
        writer_abort: AbortHandle,
    ) {
        let order = conn_id;
        let prev = self.links.write().unwrap().insert(
            root_uuid,
            RootLinkEntry {
                conn_id,
                order,
                tx,
                writer_abort,
                reader_abort: None,
            },
        );
        if let Some(old) = prev {
            old.abort_io();
        }
    }

    pub fn attach_reader_abort(&self, root_uuid: &str, conn_id: u64, reader_abort: AbortHandle) {
        let mut guard = self.links.write().unwrap();
        if let Some(entry) = guard.get_mut(root_uuid) {
            if entry.conn_id == conn_id {
                entry.reader_abort = Some(reader_abort);
            }
        }
    }

    /// Removes `root_uuid` ONLY if its active `conn_id` still matches.
    /// Returns `Some((removed_entry, registry_is_now_empty))`.
    pub fn remove_if_conn(&self, root_uuid: &str, conn_id: u64) -> Option<(RootLinkEntry, bool)> {
        let mut guard = self.links.write().unwrap();
        if guard.get(root_uuid).map(|e| e.conn_id) == Some(conn_id) {
            let removed = guard.remove(root_uuid)?;
            Some((removed, guard.is_empty()))
        } else {
            None
        }
    }

    pub fn sender_for(&self, root_uuid: &str) -> Option<FrameSender> {
        self.links
            .read()
            .unwrap()
            .get(root_uuid)
            .map(|e| e.tx.clone())
    }

    pub fn active_root_uuids(&self) -> Vec<String> {
        let guard = self.links.read().unwrap();
        let mut pairs: Vec<(u64, String)> = guard
            .iter()
            .map(|(u, e)| (e.order, u.clone()))
            .collect();
        pairs.sort_by_key(|(order, _)| *order);
        pairs.into_iter().map(|(_, u)| u).collect()
    }

    pub fn first_root_uuid(&self) -> Option<String> {
        self.active_root_uuids().into_iter().next()
    }

    pub fn count(&self) -> usize {
        self.links.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.links.read().unwrap().is_empty()
    }

    pub fn disconnect_root(&self, root_uuid: &str) -> bool {
        let entry = self.links.read().unwrap().get(root_uuid).cloned();
        if let Some(e) = entry {
            e.abort_io();
            true
        } else {
            false
        }
    }

    pub fn disconnect_all(&self) {
        let entries: Vec<RootLinkEntry> =
            self.links.read().unwrap().values().cloned().collect();
        for e in entries {
            e.abort_io();
        }
    }
}
