mod registry;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use undertow_core::file_transfer::{
    commit_empty_destination, hash_and_advance_prefix, inspect_partial_for_resume, open_source,
    open_staging_destination, read_chunk, report, rewind_source, SliceWriter,
};
use undertow_core::{compute_slice_count, FileProgress, ProgressCallback, FILE_SLICE_SIZE};
use undertow_protocol::{
    Message, FILE_ERR_CANCEL_DOWNLOAD, FILE_ERR_CANCEL_UPLOAD, FILE_RESUME_FORCE_FRESH,
};

use crate::app::ControllerInner;

use registry::{DownloadMapGuard, DownloadStatus, UploadSlotGuard};
pub(crate) use registry::{DownloadSession, ServerFileRegistry, UploadStatReply};

const UPLOAD_START_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_COMMIT_TIMEOUT: Duration = Duration::from_secs(120);
const DOWNLOAD_STAT_TIMEOUT: Duration = Duration::from_secs(60);
const DOWNLOAD_SLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DOWNLOAD_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(60);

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

async fn request_upload_stat(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    remote_path: &str,
    file_size: u64,
    slice_num: u64,
    resume_offset: u64,
) -> anyhow::Result<UploadStatReply> {
    let stat_rx = inner.files.register_upload_stat(node_uuid);
    if let Err(e) = inner
        .send_to_node(
            node_uuid,
            &Message::FileStatReq {
                filename: remote_path.to_string(),
                file_size,
                slice_num,
                resume_offset,
            },
        )
        .await
    {
        inner.files.cancel_upload_stat(node_uuid);
        return Err(e).context("failed to send FILESTATREQ to node");
    }

    match timeout(UPLOAD_START_TIMEOUT, stat_rx).await {
        Ok(Ok(reply)) if reply.ok => Ok(reply),
        _ => {
            inner.files.cancel_upload_stat(node_uuid);
            anyhow::bail!(
                "unable to create remote file {remote_path} on node {node_uuid} (FILESTATRES not ok)"
            );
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

    let reply = match request_upload_stat(
        inner,
        node_uuid,
        remote_path,
        src.file_size,
        src.slice_count,
        0,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            report(&cb, FileProgress::Failed);
            return Err(e);
        }
    };

    let mut start_offset = 0u64;
    if reply.resume_offset > 0 {
        let valid_bounds =
            reply.resume_offset < src.file_size && reply.resume_offset % FILE_SLICE_SIZE == 0;
        let mut matched = false;
        if valid_bounds {
            if let Some(remote_hash) = reply.resume_sha256 {
                if let Ok(local_hash) =
                    hash_and_advance_prefix(&mut src.file, reply.resume_offset).await
                {
                    matched = local_hash == remote_hash;
                }
            }
        }
        if matched {
            start_offset = reply.resume_offset;
        } else {
            // Remote `.undertow.part` belonged to an older/modified source file (or invalid offset):
            // cancel the partial slot and transparently start a fresh overwrite from byte 0.
            let _ = inner
                .send_to_node(
                    node_uuid,
                    &Message::FileErr {
                        error: FILE_ERR_CANCEL_UPLOAD,
                    },
                )
                .await;
            if let Err(e) = rewind_source(&mut src.file).await {
                report(&cb, FileProgress::Failed);
                return Err(e).context("failed to rewind local file after resume hash mismatch");
            }
            let fresh = match request_upload_stat(
                inner,
                node_uuid,
                remote_path,
                src.file_size,
                src.slice_count,
                FILE_RESUME_FORCE_FRESH,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    report(&cb, FileProgress::Failed);
                    return Err(e);
                }
            };
            if fresh.resume_offset != 0 {
                let _ = inner
                    .send_to_node(
                        node_uuid,
                        &Message::FileErr {
                            error: FILE_ERR_CANCEL_UPLOAD,
                        },
                    )
                    .await;
                report(&cb, FileProgress::Failed);
                anyhow::bail!("node refused fresh upload reset after resume mismatch");
            }
        }
    }

    report(
        &cb,
        FileProgress::Started {
            total_bytes: src.file_size,
        },
    );
    if start_offset > 0 {
        report(
            &cb,
            FileProgress::Bytes {
                delta: start_offset,
                done: start_offset,
                total: src.file_size,
            },
        );
    }

    let remaining_slices = compute_slice_count(src.file_size - start_offset);
    let commit_rx = if remaining_slices > 0 {
        Some(inner.files.register_upload_stat(node_uuid))
    } else {
        None
    };

    let mut done: u64 = start_offset;
    for _ in 0..remaining_slices {
        let chunk = match read_chunk(&mut src.file).await {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => break,
            Err(e) => {
                inner.files.cancel_upload_stat(node_uuid);
                let _ = inner
                    .send_to_node(
                        node_uuid,
                        &Message::FileErr {
                            error: FILE_ERR_CANCEL_UPLOAD,
                        },
                    )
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
            inner.files.cancel_upload_stat(node_uuid);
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
        inner.files.cancel_upload_stat(node_uuid);
        let _ = inner
            .send_to_node(
                node_uuid,
                &Message::FileErr {
                    error: FILE_ERR_CANCEL_UPLOAD,
                },
            )
            .await;
        report(&cb, FileProgress::Failed);
        anyhow::bail!(
            "local source file size changed during upload (expected {} bytes, transferred {done} bytes)",
            src.file_size
        );
    }

    if let Some(tx) = inner.sender_for_node(node_uuid) {
        tx.flush()
            .await
            .context("tunnel writer flush failed after uploading all slices")?;
    }
    if let Some(rx) = commit_rx {
        match timeout(UPLOAD_COMMIT_TIMEOUT, rx).await {
            Ok(Ok(ack)) if ack.ok => {}
            Ok(Ok(_)) => {
                report(&cb, FileProgress::Failed);
                anyhow::bail!("remote node failed to flush/commit uploaded file {remote_path}");
            }
            _ => {
                inner.files.cancel_upload_stat(node_uuid);
                report(&cb, FileProgress::Failed);
                anyhow::bail!(
                    "timed out or disconnected waiting for remote commit ACK on {remote_path}"
                );
            }
        }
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

    let (cand_offset, cand_hash) =
        match inspect_partial_for_resume(Path::new(local_path), None).await {
            Some((off, h)) => (off, Some(h)),
            None => (0, None),
        };

    let (data_tx, data_rx) = mpsc::channel::<Bytes>(512);
    let (status_tx, mut status_rx) = watch::channel(DownloadStatus::WaitingStat);
    let session = Arc::new(DownloadSession::new(
        local_path.to_string(),
        cand_offset,
        status_tx,
        data_tx,
        data_rx,
        cb,
    ));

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
                resume_offset: cand_offset,
                resume_sha256: cand_hash,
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
    resume_offset: u64,
) {
    let Some(session) = inner.files.get_download(&node_uuid) else {
        let _ = inner
            .send_to_node(
                &node_uuid,
                &Message::FileStatRes {
                    ok: 0,
                    resume_offset: 0,
                    resume_sha256: None,
                },
            )
            .await;
        return;
    };

    // Enforce zero-trust validation on `resume_offset` reported by the remote node.
    let valid_resume = if resume_offset == 0 {
        compute_slice_count(file_size) == slice_num
    } else {
        resume_offset == session.requested_resume_offset
            && resume_offset < file_size
            && compute_slice_count(file_size - resume_offset) == slice_num
    };
    if !valid_resume {
        session.mark_remote_notified();
        session.set_status(DownloadStatus::Failed(
            "remote node returned invalid file slice count or unrequested resume offset".into(),
        ));
        let _ = inner
            .send_to_node(
                &node_uuid,
                &Message::FileStatRes {
                    ok: 0,
                    resume_offset: 0,
                    resume_sha256: None,
                },
            )
            .await;
        return;
    }

    if file_size == 0 && slice_num == 0 {
        if let Err(e) = commit_empty_destination(Path::new(&session.local_path)).await {
            session.mark_remote_notified();
            session.set_status(DownloadStatus::Failed(format!(
                "cannot create local file {}: {e}",
                session.local_path
            )));
            let _ = inner
                .send_to_node(
                    &node_uuid,
                    &Message::FileStatRes {
                        ok: 0,
                        resume_offset: 0,
                        resume_sha256: None,
                    },
                )
                .await;
            return;
        }
        let _ = inner
            .send_to_node(
                &node_uuid,
                &Message::FileStatRes {
                    ok: 1,
                    resume_offset: 0,
                    resume_sha256: None,
                },
            )
            .await;
        report(
            &session.progress_cb,
            FileProgress::Started { total_bytes: 0 },
        );
        report(
            &session.progress_cb,
            FileProgress::Completed { total_bytes: 0 },
        );
        session.set_status(DownloadStatus::Completed(0));
        return;
    }

    let (file, part_path) =
        match open_staging_destination(Path::new(&session.local_path), resume_offset).await {
            Ok(pair) => pair,
            Err(e) => {
                session.mark_remote_notified();
                session.set_status(DownloadStatus::Failed(format!(
                    "cannot create local staging file {}: {e}",
                    session.local_path
                )));
                let _ = inner
                    .send_to_node(
                        &node_uuid,
                        &Message::FileStatRes {
                            ok: 0,
                            resume_offset: 0,
                            resume_sha256: None,
                        },
                    )
                    .await;
                return;
            }
        };

    if inner
        .send_to_node(
            &node_uuid,
            &Message::FileStatRes {
                ok: 1,
                resume_offset: 0,
                resume_sha256: None,
            },
        )
        .await
        .is_err()
    {
        session.set_status(DownloadStatus::Failed(
            "tunnel link dropped before FILESTATRES delivery".into(),
        ));
        return;
    }

    let Some(mut rx) = session.take_rx() else {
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
    if resume_offset > 0 {
        report(
            &session.progress_cb,
            FileProgress::Bytes {
                delta: resume_offset,
                done: resume_offset,
                total: file_size,
            },
        );
    }

    let final_dest = PathBuf::from(&session.local_path);
    tokio::spawn(async move {
        let mut status_rx_writer = session.status_tx.subscribe();
        let mut writer = SliceWriter::new_staged(
            file,
            part_path,
            final_dest,
            slice_num,
            file_size,
            resume_offset,
        );
        loop {
            if matches!(
                *status_rx_writer.borrow(),
                DownloadStatus::Completed(_) | DownloadStatus::Failed(_)
            ) {
                writer.flush_partial().await;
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
                        writer.flush_partial().await;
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
                                writer.flush_partial().await;
                                session.mark_remote_notified();
                                let _ = inner
                                    .send_to_node(
                                        &node_uuid,
                                        &Message::FileErr {
                                            error: FILE_ERR_CANCEL_DOWNLOAD,
                                        },
                                    )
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
                        writer.flush_partial().await;
                        report(&session.progress_cb, FileProgress::Failed);
                        session.set_status(DownloadStatus::Failed(
                            "file stream closed before all slices arrived".into(),
                        ));
                        break;
                    }
                    Err(_) => {
                        writer.flush_partial().await;
                        report(&session.progress_cb, FileProgress::Failed);
                        session.set_status(DownloadStatus::Failed("file transfer idle timeout".into()));
                        break;
                    }
                },
            }
        }
    });
}

pub(crate) async fn handle_file_data(inner: &Arc<ControllerInner>, node_uuid: &str, data: Bytes) {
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

pub(crate) fn handle_file_stat_res(
    inner: &Arc<ControllerInner>,
    node_uuid: &str,
    ok: u16,
    resume_offset: u64,
    resume_sha256: Option<[u8; 32]>,
) {
    inner.files.complete_upload_stat(
        node_uuid,
        UploadStatReply {
            ok: ok == 1,
            resume_offset,
            resume_sha256,
        },
    );
}

pub(crate) fn fail_download_for_node(inner: &ControllerInner, node_uuid: &str, reason: &str) {
    if let Some(s) = inner.files.remove_download(node_uuid) {
        s.mark_remote_notified();
        report(&s.progress_cb, FileProgress::Failed);
        s.set_status(DownloadStatus::Failed(reason.to_string()));
    }
}

pub(crate) fn handle_file_err(inner: &ControllerInner, node_uuid: &str) {
    inner.files.complete_upload_stat(
        node_uuid,
        UploadStatReply {
            ok: false,
            resume_offset: 0,
            resume_sha256: None,
        },
    );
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
    fail_download_for_node(inner, node_uuid, "node went offline");
}

pub(crate) fn cleanup_all_files(inner: &ControllerInner) {
    inner.files.clear_uploads();
    for k in inner.files.download_keys() {
        fail_download_for_node(inner, &k, "controller link lost");
    }
}
