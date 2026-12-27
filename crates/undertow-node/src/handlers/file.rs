use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;
use undertow_core::compute_slice_count;
use undertow_core::file_transfer::{
    commit_empty_destination, hash_and_advance_prefix, inspect_partial_for_resume, open_source,
    open_staging_destination, read_chunk, report, rewind_source, SliceWriter,
};
use undertow_protocol::{Message, CONTROLLER_UUID, FILE_RESUME_FORCE_FRESH};

use crate::context::NodeContext;

const FILE_START_TIMEOUT: Duration = Duration::from_secs(30);
const FILE_SLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FILE_FLUSH_BARRIER_TIMEOUT: Duration = Duration::from_secs(60);

pub async fn handle_file_stat_req(
    ctx: Arc<NodeContext>,
    peer: String,
    filename: String,
    file_size: u64,
    slice_num: u64,
    req_resume_offset: u64,
) {
    let resolved_path = match ctx.config.sandbox.check_file_path(&filename, true) {
        Ok(p) => p,
        Err(_) => {
            ctx.files.remove_incoming(&peer);
            let _ = ctx
                .send_to_controller(&Message::FileStatRes {
                    ok: 0,
                    resume_offset: 0,
                    resume_sha256: None,
                })
                .await;
            return;
        }
    };

    if file_size == 0 || slice_num == 0 {
        ctx.files.remove_incoming(&peer);
        let ok = u16::from(commit_empty_destination(&resolved_path).await.is_ok());
        let _ = ctx
            .send_to_controller(&Message::FileStatRes {
                ok,
                resume_offset: 0,
                resume_sha256: None,
            })
            .await;
        return;
    }

    let (effective_offset, effective_hash, remaining_slices) =
        if req_resume_offset != FILE_RESUME_FORCE_FRESH {
            match inspect_partial_for_resume(&resolved_path, Some(file_size)).await {
                Some((cand_offset, part_hash)) => (
                    cand_offset,
                    Some(part_hash),
                    compute_slice_count(file_size - cand_offset),
                ),
                None => (0, None, slice_num),
            }
        } else {
            (0, None, slice_num)
        };

    let (file, part_path) = match open_staging_destination(&resolved_path, effective_offset).await {
        Ok(pair) => pair,
        Err(_) => {
            ctx.files.remove_incoming(&peer);
            let _ = ctx
                .send_to_controller(&Message::FileStatRes {
                    ok: 0,
                    resume_offset: 0,
                    resume_sha256: None,
                })
                .await;
            return;
        }
    };

    let (session_id, mut rx, done_tx) = ctx.files.start_incoming(peer.clone(), remaining_slices);

    let writer_ctx = ctx.clone();
    tokio::spawn(async move {
        let mut writer = SliceWriter::new_staged(
            file,
            part_path,
            resolved_path,
            remaining_slices,
            file_size,
            effective_offset,
        );
        tracing::debug!(
            peer = %peer,
            remaining_slices,
            file_size,
            effective_offset,
            "incoming file writer started"
        );
        loop {
            if writer.is_complete() {
                let sw = writer.slices_written;
                let bw = writer.bytes_written;
                match writer.finish().await {
                    Ok(_) => {
                        let _ = writer_ctx
                            .send_to_controller(&Message::FileStatRes {
                                ok: 1,
                                resume_offset: bw,
                                resume_sha256: None,
                            })
                            .await;
                    }
                    Err(_) => {
                        let _ = writer_ctx
                            .send_to_controller(&Message::FileErr { error: 1 })
                            .await;
                    }
                }
                tracing::debug!(%peer, slices = sw, bytes = bw, "incoming file writer completed");
                break;
            }
            match timeout(FILE_SLICE_IDLE_TIMEOUT, rx.recv()).await {
                Ok(Some(data)) => match writer.write_slice(&data).await {
                    Ok(true) => {
                        let sw = writer.slices_written;
                        let bw = writer.bytes_written;
                        match writer.finish().await {
                            Ok(_) => {
                                let _ = writer_ctx
                                    .send_to_controller(&Message::FileStatRes {
                                        ok: 1,
                                        resume_offset: bw,
                                        resume_sha256: None,
                                    })
                                    .await;
                            }
                            Err(_) => {
                                let _ = writer_ctx
                                    .send_to_controller(&Message::FileErr { error: 1 })
                                    .await;
                            }
                        }
                        tracing::debug!(%peer, slices = sw, bytes = bw, "incoming file writer completed");
                        break;
                    }
                    Ok(false) => continue,
                    Err(_) => {
                        writer.flush_partial().await;
                        let _ = writer_ctx
                            .send_to_controller(&Message::FileErr { error: 1 })
                            .await;
                        break;
                    }
                },
                Ok(None) | Err(_) => {
                    writer.flush_partial().await;
                    break;
                }
            }
        }

        // Only remove our own map slot (a newer transfer for the same peer may have superseded it).
        writer_ctx.files.remove_incoming_if_id(&peer, session_id);
        let _ = done_tx.send_replace(true);
    });

    let _ = ctx
        .send_to_controller(&Message::FileStatRes {
            ok: 1,
            resume_offset: effective_offset,
            resume_sha256: effective_hash,
        })
        .await;
}

pub fn handle_file_stat_res(ctx: Arc<NodeContext>, peer: String, ok: u16) {
    ctx.files.complete_outgoing(&peer, ok == 1);
}

pub async fn handle_file_data(ctx: Arc<NodeContext>, peer: String, data: Bytes) {
    if let Some(mut claim) = ctx.files.claim_incoming_slice(&peer) {
        if timeout(FILE_FLUSH_BARRIER_TIMEOUT, claim.tx.send(data))
            .await
            .is_err()
        {
            ctx.files.remove_incoming_if_id(&peer, claim.slot_id);
            return;
        }
        // On the final slice, wait for SliceWriter to finish flushing and atomic commit before
        // processing subsequent frames (e.g. an immediate download or shell hash check of the file).
        if claim.is_final_slice {
            let _ = timeout(FILE_FLUSH_BARRIER_TIMEOUT, async move {
                while !*claim.done_rx.borrow_and_update() {
                    if claim.done_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }
    }
}

pub fn handle_file_err(ctx: Arc<NodeContext>, peer: String, error: u16) {
    match error {
        undertow_protocol::FILE_ERR_CANCEL_DOWNLOAD => {
            ctx.files.cancel_active_outgoing();
        }
        undertow_protocol::FILE_ERR_CANCEL_UPLOAD => {
            ctx.files.remove_incoming(&peer);
        }
        _ => {
            ctx.files.remove_incoming(&peer);
            ctx.files.cancel_active_outgoing();
        }
    }
}

pub fn handle_file_down_req(
    ctx: Arc<NodeContext>,
    file_path: String,
    filename: String,
    req_resume_offset: u64,
    req_resume_sha256: Option<[u8; 32]>,
) {
    tokio::spawn(async move {
        send_file_to_controller(
            ctx,
            file_path,
            filename,
            req_resume_offset,
            req_resume_sha256,
        )
        .await;
    });
}

async fn send_file_to_controller(
    ctx: Arc<NodeContext>,
    file_path: String,
    filename: String,
    req_resume_offset: u64,
    req_resume_sha256: Option<[u8; 32]>,
) {
    ctx.files.cancel_active_outgoing();
    let _out_guard = ctx.files.lock_outgoing().await;
    let cancel_rx = ctx.files.begin_active_outgoing();

    let resolved_path = match ctx.config.sandbox.check_file_path(&file_path, false) {
        Ok(p) => p,
        Err(_) => {
            let _ = ctx
                .send_to_controller(&Message::FileDownRes { ok: 0 })
                .await;
            return;
        }
    };
    let mut src = match open_source(&resolved_path.to_string_lossy()).await {
        Ok(s) => s,
        Err(_) => {
            let _ = ctx
                .send_to_controller(&Message::FileDownRes { ok: 0 })
                .await;
            return;
        }
    };

    let mut effective_offset = 0u64;
    if req_resume_offset > 0 && req_resume_offset < src.file_size {
        if let Some(expected_hash) = req_resume_sha256 {
            match hash_and_advance_prefix(&mut src.file, req_resume_offset).await {
                Ok(actual_hash) if actual_hash == expected_hash => {
                    effective_offset = req_resume_offset;
                }
                _ => {
                    if rewind_source(&mut src.file).await.is_err() {
                        let _ = ctx
                            .send_to_controller(&Message::FileDownRes { ok: 0 })
                            .await;
                        return;
                    }
                }
            }
        }
    }
    let remaining_slices = compute_slice_count(src.file_size - effective_offset);

    let peer_key = CONTROLLER_UUID.to_string();
    let ok_rx = ctx.files.register_outgoing(peer_key.clone());

    if ctx
        .send_to_controller(&Message::FileStatReq {
            filename,
            file_size: src.file_size,
            slice_num: remaining_slices,
            resume_offset: effective_offset,
        })
        .await
        .is_err()
    {
        ctx.files.cancel_outgoing(&peer_key);
        return;
    }
    let proceed = match timeout(FILE_START_TIMEOUT, ok_rx).await {
        Ok(Ok(v)) => v,
        _ => false,
    };
    if !proceed {
        ctx.files.cancel_outgoing(&peer_key);
        return;
    }

    report(
        &None,
        undertow_core::file_transfer::FileProgress::Started {
            total_bytes: src.file_size,
        },
    );

    let mut sent_bytes: u64 = effective_offset;
    for sent in 0..remaining_slices {
        if *cancel_rx.borrow() {
            return;
        }
        let chunk = match read_chunk(&mut src.file).await {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => break,
            Err(_) => {
                let _ = ctx.send_to_controller(&Message::FileErr { error: 1 }).await;
                return;
            }
        };
        sent_bytes += chunk.len() as u64;
        if ctx
            .send_to_controller(&Message::FileData { data: chunk })
            .await
            .is_err()
        {
            return;
        }
        if sent % 8 == 0 {
            tokio::task::yield_now().await;
        }
    }
    if sent_bytes != src.file_size {
        let _ = ctx.send_to_controller(&Message::FileErr { error: 1 }).await;
    } else if let Some(tx) = ctx.upstream() {
        let _ = tx.flush().await;
    }
}
