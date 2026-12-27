use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use undertow_core::ProgressCallback;
use undertow_protocol::{Message, FILE_ERR_CANCEL_DOWNLOAD};

use crate::app::ControllerInner;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DownloadStatus {
    WaitingStat,
    Started,
    Completed(u64),
    Failed(String),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct UploadStatReply {
    pub ok: bool,
    pub resume_offset: u64,
    pub resume_sha256: Option<[u8; 32]>,
}

pub(crate) struct DownloadSession {
    pub(super) local_path: String,
    pub(super) requested_resume_offset: u64,
    pub(super) status_tx: watch::Sender<DownloadStatus>,
    pub(super) data_tx: mpsc::Sender<Bytes>,
    rx_slot: Mutex<Option<mpsc::Receiver<Bytes>>>,
    pub(super) progress_cb: Option<ProgressCallback>,
    remote_notified: AtomicBool,
}

impl DownloadSession {
    pub(super) fn new(
        local_path: String,
        requested_resume_offset: u64,
        status_tx: watch::Sender<DownloadStatus>,
        data_tx: mpsc::Sender<Bytes>,
        data_rx: mpsc::Receiver<Bytes>,
        progress_cb: Option<ProgressCallback>,
    ) -> Self {
        Self {
            local_path,
            requested_resume_offset,
            status_tx,
            data_tx,
            rx_slot: Mutex::new(Some(data_rx)),
            progress_cb,
            remote_notified: AtomicBool::new(false),
        }
    }

    pub(super) fn mark_remote_notified(&self) {
        self.remote_notified.store(true, Ordering::SeqCst);
    }

    pub(super) fn take_needs_remote_cancel(&self) -> bool {
        !self.remote_notified.swap(true, Ordering::SeqCst)
    }

    pub(super) fn take_rx(&self) -> Option<mpsc::Receiver<Bytes>> {
        self.rx_slot.lock().unwrap().take()
    }

    pub(super) fn set_status(&self, status: DownloadStatus) {
        self.status_tx.send_replace(status);
    }
}

/// Encapsulates controller-side concurrent upload guards, upload stat replies, and active downloads.
#[derive(Default)]
pub(crate) struct ServerFileRegistry {
    upload_inflight: Mutex<HashMap<String, u64>>,
    upload_stat_waiters: Mutex<HashMap<String, oneshot::Sender<UploadStatReply>>>,
    downloads: Mutex<HashMap<String, Arc<DownloadSession>>>,
}

impl ServerFileRegistry {
    pub(super) fn claim_upload(&self, node_uuid: &str, token: u64) -> anyhow::Result<()> {
        let mut inflight = self.upload_inflight.lock().unwrap();
        anyhow::ensure!(
            !inflight.contains_key(node_uuid),
            "an upload is already in progress on node {node_uuid}"
        );
        inflight.insert(node_uuid.to_string(), token);
        Ok(())
    }

    pub(super) fn release_upload_if_token(&self, node_uuid: &str, token: u64) {
        let mut map = self.upload_inflight.lock().unwrap();
        if map.get(node_uuid) == Some(&token) {
            map.remove(node_uuid);
            self.upload_stat_waiters.lock().unwrap().remove(node_uuid);
        }
    }

    pub(super) fn remove_upload(&self, node_uuid: &str) {
        self.upload_inflight.lock().unwrap().remove(node_uuid);
        self.upload_stat_waiters.lock().unwrap().remove(node_uuid);
    }

    pub(super) fn clear_uploads(&self) {
        self.upload_inflight.lock().unwrap().clear();
        self.upload_stat_waiters.lock().unwrap().clear();
    }

    pub(super) fn register_upload_stat(
        &self,
        node_uuid: &str,
    ) -> oneshot::Receiver<UploadStatReply> {
        let (tx, rx) = oneshot::channel();
        self.upload_stat_waiters
            .lock()
            .unwrap()
            .insert(node_uuid.to_string(), tx);
        rx
    }

    pub(super) fn cancel_upload_stat(&self, node_uuid: &str) {
        self.upload_stat_waiters.lock().unwrap().remove(node_uuid);
    }

    pub(super) fn complete_upload_stat(&self, node_uuid: &str, reply: UploadStatReply) {
        if let Some(tx) = self.upload_stat_waiters.lock().unwrap().remove(node_uuid) {
            let _ = tx.send(reply);
        }
    }

    pub(super) fn insert_download(
        &self,
        node_uuid: &str,
        session: Arc<DownloadSession>,
    ) -> anyhow::Result<()> {
        let mut map = self.downloads.lock().unwrap();
        anyhow::ensure!(
            !map.contains_key(node_uuid),
            "a download is already in progress on node {node_uuid}"
        );
        map.insert(node_uuid.to_string(), session);
        Ok(())
    }

    pub(super) fn get_download(&self, node_uuid: &str) -> Option<Arc<DownloadSession>> {
        self.downloads.lock().unwrap().get(node_uuid).cloned()
    }

    pub(super) fn remove_download(&self, node_uuid: &str) -> Option<Arc<DownloadSession>> {
        self.downloads.lock().unwrap().remove(node_uuid)
    }

    pub(super) fn remove_download_if_same(&self, node_uuid: &str, session: &Arc<DownloadSession>) {
        let mut map = self.downloads.lock().unwrap();
        if map
            .get(node_uuid)
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            map.remove(node_uuid);
        }
    }

    pub(super) fn download_keys(&self) -> Vec<String> {
        self.downloads.lock().unwrap().keys().cloned().collect()
    }
}

pub(super) struct UploadSlotGuard {
    pub(super) inner: Arc<ControllerInner>,
    pub(super) node_uuid: String,
    pub(super) token: u64,
}

impl Drop for UploadSlotGuard {
    fn drop(&mut self) {
        self.inner
            .files
            .release_upload_if_token(&self.node_uuid, self.token);
    }
}

pub(super) struct DownloadMapGuard {
    pub(super) inner: Arc<ControllerInner>,
    pub(super) node_uuid: String,
    pub(super) session: Arc<DownloadSession>,
}

impl Drop for DownloadMapGuard {
    fn drop(&mut self) {
        let was_incomplete = !matches!(
            *self.session.status_tx.borrow(),
            DownloadStatus::Completed(_)
        );
        self.inner
            .files
            .remove_download_if_same(&self.node_uuid, &self.session);
        if was_incomplete && self.session.take_needs_remote_cancel() {
            let inner = self.inner.clone();
            let node_uuid = self.node_uuid.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = inner
                        .send_to_node(
                            &node_uuid,
                            &Message::FileErr {
                                error: FILE_ERR_CANCEL_DOWNLOAD,
                            },
                        )
                        .await;
                });
            }
        }
    }
}
