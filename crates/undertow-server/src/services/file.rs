use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use undertow_core::file_transfer::{
    create_destination, open_source, read_chunk, report, SliceWriter,
};
use undertow_core::{FileProgress, ProgressCallback};
use undertow_protocol::Message;

use crate::app::ControllerInner;
use crate::services::common::AckKind;

const UPLOAD_START_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_STAT_TIMEOUT: Duration = Duration::from_secs(60);
const DOWNLOAD_SLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DOWNLOAD_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
enum DownloadStatus {
    WaitingStat,
    Started,
    Completed(u64),
    Failed(String),
}

pub(crate) struct DownloadSession {
    local_path: String,
    status_tx: watch::Sender<DownloadStatus>,
    data_tx: mpsc::Sender<Vec<u8>>,
    rx_slot: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    progress_cb: Option<ProgressCallback>,
}

impl DownloadSession {
    fn set_status(&self, status: DownloadStatus) {
        self.status_tx.send_replace(status);
    }
}

/// Encapsulates controller-side concurrent upload guards and active download sessions.
#[derive(Default)]
pub(crate) struct ServerFileRegistry {
    upload_inflight: Mutex<HashMap<String, u64>>,
    downloads: Mutex<HashMap<String, Arc<DownloadSession>>>,
}

impl ServerFileRegistry {
    fn claim_upload(&self, node_uuid: &str, token: u64) -> anyhow::Result<()> {
        let mut inflight = self.upload_inflight.lock().unwrap();
        anyhow::ensure!(
            !inflight.contains_key(node_uuid),
            "an upload is already in progress on node {node_uuid}"
        );
        inflight.insert(node_uuid.to_string(), token);
        Ok(())
    }

    fn release_upload_if_token(&self, node_uuid: &str, token: u64) {
        let mut map = self.upload_inflight.lock().unwrap();
        if map.get(node_uuid) == Some(&token) {
            map.remove(node_uuid);
        }
    }

    fn remove_upload(&self, node_uuid: &str) {
        self.upload_inflight.lock().unwrap().remove(node_uuid);
    }

    fn clear_uploads(&self) {
        self.upload_inflight.lock().unwrap().clear();
    }

    fn insert_download(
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

    fn get_download(&self, node_uuid: &str) -> Option<Arc<DownloadSession>> {
        self.downloads.lock().unwrap().get(node_uuid).cloned()
    }

    fn remove_download(&self, node_uuid: &str) -> Option<Arc<DownloadSession>> {
        self.downloads.lock().unwrap().remove(node_uuid)
    }

    fn remove_download_if_same(&self, node_uuid: &str, session: &Arc<DownloadSession>) {
        let mut map = self.downloads.lock().unwrap();
        if map
            .get(node_uuid)
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            map.remove(node_uuid);
        }
    }

    fn download_keys(&self) -> Vec<String> {
        self.downloads.lock().unwrap().keys().cloned().collect()
    }
}

struct UploadSlotGuard {
    inner: Arc<ControllerInner>,
    node_uuid: String,
    token: u64,
}

impl Drop for UploadSlotGuard {
    fn drop(&mut self) {
        self.inner
            .files
            .release_upload_if_token(&self.node_uuid, self.token);
    }
}

struct DownloadMapGuard {
    inner: Arc<ControllerInner>,
    node_uuid: String,
    session: Arc<DownloadSession>,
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
        if was_incomplete {
            let inner = self.inner.clone();
            let node_uuid = self.node_uuid.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = inner
                        .send_to_node(&node_uuid, &Message::FileErr { error: 1 })
                        .await;
                });
            }
        }
    }
}

async fn wait_status<F>(rx: &mut watch::Receiver<DownloadStatus>, pred: F) -> DownloadStatus
where
    F: Fn(&DownloadStatus) -> bool,
{
    loop {
        {
            let cur = rx.borrow_and_update();
            if pred(&cur) {
                return cur.clone();
            }
        }
        if rx.changed().await.is_err() {
            return rx.borrow().clone();
        }
    }
}

pub(crate) async fn upload_file(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    local_path: &str,
    remote_path: &str,
    cb: Option<ProgressCallback>,
) -> anyhow::Result<u64> {
    inner.ensure_node_online(node_uuid)?;

    let token = inner.next_global_seq();
    inner.files.claim_upload(node_uuid, token)?;
    let _guard = UploadSlotGuard {
        inner: inner.clone(),
        node_uuid: node_uuid.to_string(),
        token,
    };

    let mut src = match open_source(local_path).await {
        Ok(s) => s,
        Err(e) => {
            report(&cb, FileProgress::Failed);
            return Err(e).with_context(|| format!("unable to open local file {local_path}"));
        }
    };

    let res_rx = inner.acks.register(AckKind::UploadStat, node_uuid);
    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::FileStatReq {
                filename: remote_path.to_string(),
                file_size: src.file_size,
                slice_num: src.slice_count,
            },
        )
        .await
    {
        inner
            .acks
            .cancel_ticket(AckKind::UploadStat, node_uuid, res_rx);
        report(&cb, FileProgress::Failed);
        return Err(e).context("failed to send FILESTATREQ to node");
    }

    if !inner
        .acks
        .await_ack(AckKind::UploadStat, node_uuid, res_rx, UPLOAD_START_TIMEOUT)
        .await
    {
        report(&cb, FileProgress::Failed);
        anyhow::bail!(
            "unable to create remote file {remote_path} on node {node_uuid} (FILESTATRES not ok)"
        );
    }

    report(
        &cb,
        FileProgress::Started {
            total_bytes: src.file_size,
        },
    );

    let mut done: u64 = 0;
    for _ in 0..src.slice_count {
        let chunk = match read_chunk(&mut src.file).await {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => break,
            Err(e) => {
                let _ = inner
                    .send_to_node(node_uuid, &Message::FileErr { error: 1 })
                    .await;
                report(&cb, FileProgress::Failed);
                return Err(e).context("local file read failed during upload");
            }
        };
        let len = chunk.len();
        if let Err(e) = inner
            .send_to_node(node_uuid, &Message::FileData { data: chunk })
            .await
        {
            report(&cb, FileProgress::Failed);
            return Err(e).context("tunnel link dropped during file upload");
        }
        done += len as u64;
        report(
            &cb,
            FileProgress::Bytes {
                delta: len as u64,
                done,
                total: src.file_size,
            },
        );
        tokio::task::yield_now().await;
    }

    if done != src.file_size {
        let _ = inner
            .send_to_node(node_uuid, &Message::FileErr { error: 1 })
            .await;
        report(&cb, FileProgress::Failed);
        anyhow::bail!(
            "local source file size changed during upload (expected {} bytes, read {done} bytes)",
            src.file_size
        );
    }

    if let Some(tx) = inner.sender_for_node(node_uuid) {
        tx.flush()
            .await
            .context("tunnel writer flush failed after uploading all slices")?;
    }
    report(
        &cb,
        FileProgress::Completed {
            total_bytes: src.file_size,
        },
    );
    Ok(done)
}

pub(crate) async fn download_file(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    remote_path: &str,
    local_path: &str,
    cb: Option<ProgressCallback>,
) -> anyhow::Result<u64> {
    inner.ensure_node_online(node_uuid)?;

    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(512);
    let (status_tx, mut status_rx) = watch::channel(DownloadStatus::WaitingStat);
    let session = Arc::new(DownloadSession {
        local_path: local_path.to_string(),
        status_tx,
        data_tx,
        rx_slot: Mutex::new(Some(data_rx)),
        progress_cb: cb,
    });

    inner.files.insert_download(node_uuid, session.clone())?;
    let _guard = DownloadMapGuard {
        inner: inner.clone(),
        node_uuid: node_uuid.to_string(),
        session,
    };

    inner
        .send_to_node(
            node_uuid,
            &Message::FileDownReq {
                file_path: remote_path.to_string(),
                filename: local_path.to_string(),
            },
        )
        .await
        .context("failed to send FILEDOWNREQ to node")?;

    let first = timeout(
        DOWNLOAD_STAT_TIMEOUT,
        wait_status(&mut status_rx, |s| {
            !matches!(s, DownloadStatus::WaitingStat)
        }),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timed out waiting for remote file metadata from {node_uuid}"))?;

    match first {
        DownloadStatus::Started => {}
        DownloadStatus::Completed(bytes) => return Ok(bytes),
        DownloadStatus::Failed(msg) => anyhow::bail!("unable to download file: {msg}"),
        DownloadStatus::WaitingStat => anyhow::bail!("unexpected download state"),
    }

    let final_status = wait_status(&mut status_rx, |s| {
        matches!(s, DownloadStatus::Completed(_) | DownloadStatus::Failed(_))
    })
    .await;

    match final_status {
        DownloadStatus::Completed(bytes) => Ok(bytes),
        DownloadStatus::Failed(msg) => anyhow::bail!("file download failed: {msg}"),
        other => anyhow::bail!("unexpected terminal download status: {other:?}"),
    }
}

pub(crate) async fn handle_download_stat_req(
    inner: Arc<ControllerInner>,
    node_uuid: String,
    _filename: String,
    file_size: u64,
    slice_num: u64,
) {
    let Some(session) = inner.files.get_download(&node_uuid) else {
        let _ = inner
            .send_to_node(&node_uuid, &Message::FileStatRes { ok: 0 })
            .await;
        return;
    };

    let file = match create_destination(&session.local_path).await {
        Ok(f) => f,
        Err(e) => {
            session.set_status(DownloadStatus::Failed(format!(
                "cannot create local file {}: {e}",
                session.local_path
            )));
            let _ = inner
                .send_to_node(&node_uuid, &Message::FileStatRes { ok: 0 })
                .await;
            return;
        }
    };

    if inner
        .send_to_node(&node_uuid, &Message::FileStatRes { ok: 1 })
        .await
        .is_err()
    {
        session.set_status(DownloadStatus::Failed(
            "tunnel link dropped before FILESTATRES delivery".into(),
        ));
        return;
    }

    let Some(mut rx) = session.rx_slot.lock().unwrap().take() else {
        session.set_status(DownloadStatus::Failed(
            "download session already started".into(),
        ));
        return;
    };

    session.set_status(DownloadStatus::Started);
    report(
        &session.progress_cb,
        FileProgress::Started {
            total_bytes: file_size,
        },
    );

    tokio::spawn(async move {
        let mut status_rx_writer = session.status_tx.subscribe();
        let mut writer = SliceWriter::new(file, slice_num, file_size);
        loop {
            if matches!(
                *status_rx_writer.borrow(),
                DownloadStatus::Completed(_) | DownloadStatus::Failed(_)
            ) {
                break;
            }
            if writer.is_complete() {
                match writer.finish().await {
                    Ok(bytes) => {
                        report(
                            &session.progress_cb,
                            FileProgress::Completed { total_bytes: bytes },
                        );
                        session.set_status(DownloadStatus::Completed(bytes));
                    }
                    Err(e) => {
                        report(&session.progress_cb, FileProgress::Failed);
                        session.set_status(DownloadStatus::Failed(format!(
                            "local file flush failed: {e}"
                        )));
                    }
                }
                break;
            }

            tokio::select! {
                biased;
                _ = status_rx_writer.changed() => {
                    if matches!(
                        *status_rx_writer.borrow(),
                        DownloadStatus::Completed(_) | DownloadStatus::Failed(_)
                    ) {
                        break;
                    }
                    continue;
                }
                next = timeout(DOWNLOAD_SLICE_IDLE_TIMEOUT, rx.recv()) => match next {
                Ok(Some(data)) => {
                    let delta = data.len() as u64;
                    match writer.write_slice(&data).await {
                        Ok(_) => {
                            report(
                                &session.progress_cb,
                                FileProgress::Bytes {
                                    delta,
                                    done: writer.bytes_written,
                                    total: writer.file_size,
                                },
                            );
                        }
                        Err(e) => {
                            let _ = inner
                                .send_to_node(&node_uuid, &Message::FileErr { error: 1 })
                                .await;
                            report(&session.progress_cb, FileProgress::Failed);
                            session.set_status(DownloadStatus::Failed(format!(
                                "local write failed: {e}"
                            )));
                            break;
                        }
                    }
                }
                Ok(None) => {
                    report(&session.progress_cb, FileProgress::Failed);
                    session.set_status(DownloadStatus::Failed(
                        "file stream closed before all slices arrived".into(),
                    ));
                    break;
                }
                Err(_) => {
                    report(&session.progress_cb, FileProgress::Failed);
                    session.set_status(DownloadStatus::Failed("file transfer idle timeout".into()));
                    break;
                }
            },
            }
        }
    });
}

pub(crate) async fn handle_file_data(inner: &Arc<ControllerInner>, node_uuid: &str, data: Vec<u8>) {
    if let Some(s) = inner.files.get_download(node_uuid) {
        if !matches!(*s.status_tx.borrow(), DownloadStatus::Started) {
            return;
        }
        let send_ok = matches!(
            timeout(DOWNLOAD_BACKPRESSURE_TIMEOUT, s.data_tx.send(data)).await,
            Ok(Ok(()))
        );
        if !send_ok {
            s.set_status(DownloadStatus::Failed(
                "local disk writer stalled or closed during download".into(),
            ));
            inner.files.remove_download_if_same(node_uuid, &s);
        }
    }
}

pub(crate) fn handle_file_stat_res(inner: &Arc<ControllerInner>, node_uuid: &str, ok: u16) {
    inner.acks.complete(AckKind::UploadStat, node_uuid, ok == 1);
}

pub(crate) fn fail_download_for_node(inner: &ControllerInner, node_uuid: &str, reason: &str) {
    if let Some(s) = inner.files.remove_download(node_uuid) {
        report(&s.progress_cb, FileProgress::Failed);
        s.set_status(DownloadStatus::Failed(reason.to_string()));
    }
}

pub(crate) fn handle_file_err(inner: &ControllerInner, node_uuid: &str) {
    fail_download_for_node(inner, node_uuid, "received FILEERR from node");
}

pub(crate) fn handle_file_down_res(inner: &ControllerInner, node_uuid: &str, ok: u16) {
    if ok != 1 {
        fail_download_for_node(
            inner,
            node_uuid,
            "remote file does not exist or is unreadable (FILEDOWNRES ok=0)",
        );
    }
}

pub(crate) fn cleanup_files_for_node(inner: &ControllerInner, node_uuid: &str) {
    inner.files.remove_upload(node_uuid);
    inner.acks.cancel(AckKind::UploadStat, node_uuid);
    fail_download_for_node(inner, node_uuid, "node went offline");
}

pub(crate) fn cleanup_all_files(inner: &ControllerInner) {
    inner.files.clear_uploads();
    for k in inner.files.download_keys() {
        fail_download_for_node(inner, &k, "controller link lost");
    }
}
