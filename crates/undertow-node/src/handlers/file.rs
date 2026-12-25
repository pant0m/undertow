use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;
use undertow_core::file_transfer::{
    create_destination, open_source, read_chunk, report, SliceWriter,
};
use undertow_protocol::{Message, CONTROLLER_UUID};

use crate::context::{IncomingFileSlot, NodeContext};

const FILE_START_TIMEOUT: Duration = Duration::from_secs(30);
const FILE_SLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FILE_FLUSH_BARRIER_TIMEOUT: Duration = Duration::from_secs(60);

pub async fn handle_file_stat_req(
    ctx: Arc<NodeContext>,
    peer: String,
    filename: String,
    file_size: u64,
    slice_num: u64,
) {
    let mut file = match create_destination(&filename).await {
        Ok(f) => f,
        Err(_) => {
            ctx.incoming_file_txs.lock().unwrap().remove(&peer);
            let _ = ctx
                .send_to_controller(&Message::FileStatRes { ok: 0 })
                .await;
            return;
        }
    };

    if slice_num == 0 {
        let _ = tokio::io::AsyncWriteExt::flush(&mut file).await;
        let _ = file.sync_data().await;
        drop(file);
        ctx.incoming_file_txs.lock().unwrap().remove(&peer);
        let _ = ctx
            .send_to_controller(&Message::FileStatRes { ok: 1 })
            .await;
        return;
    }

    let session_id = ctx
        .next_file_session_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    let (done_tx, done_rx) = tokio::sync::watch::channel(false);
    let slices_queued = Arc::new(std::sync::atomic::AtomicU64::new(0));
    ctx.incoming_file_txs.lock().unwrap().insert(
        peer.clone(),
        IncomingFileSlot {
            id: session_id,
            slices_total: slice_num,
            slices_queued,
            tx,
            done_rx,
        },
    );

    let writer_ctx = ctx.clone();
    tokio::spawn(async move {
        let mut writer = SliceWriter::new(file, slice_num, file_size);
        tracing::debug!(peer = %peer, slice_num, file_size, "incoming file writer started");
        loop {
            if writer.is_complete() {
                let sw = writer.slices_written;
                let bw = writer.bytes_written;
                let _ = writer.finish().await;
                tracing::debug!(%peer, slices = sw, bytes = bw, "incoming file writer completed");
                break;
            }
            match timeout(FILE_SLICE_IDLE_TIMEOUT, rx.recv()).await {
                Ok(Some(data)) => match writer.write_slice(&data).await {
                    Ok(true) => {
                        let sw = writer.slices_written;
                        let bw = writer.bytes_written;
                        let _ = writer.finish().await;
                        tracing::debug!(%peer, slices = sw, bytes = bw, "incoming file writer completed");
                        break;
                    }
                    Ok(false) => continue,
                    Err(_) => {
                        let _ = writer_ctx
                            .send_to_controller(&Message::FileErr { error: 1 })
                            .await;
                        break;
                    }
                },
                Ok(None) => break,
                Err(_) => break,
            }
        }

        // Only remove our own map slot (a newer transfer for the same peer may have superseded it).
        {
            let mut map = writer_ctx.incoming_file_txs.lock().unwrap();
            if map.get(&peer).map(|s| s.id) == Some(session_id) {
                map.remove(&peer);
            }
        }
        let _ = done_tx.send_replace(true);
    });

    let _ = ctx
        .send_to_controller(&Message::FileStatRes { ok: 1 })
        .await;
}

pub fn handle_file_stat_res(ctx: Arc<NodeContext>, peer: String, ok: u16) {
    let tx = ctx.outgoing_file_pending.lock().unwrap().remove(&peer);
    if let Some(tx) = tx {
        let _ = tx.send(ok == 1);
    }
}

pub async fn handle_file_data(ctx: Arc<NodeContext>, peer: String, data: Vec<u8>) {
    let slot_info = ctx
        .incoming_file_txs
        .lock()
        .unwrap()
        .get(&peer)
        .map(|slot| {
            let queued = slot
                .slices_queued
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            (
                slot.id,
                queued >= slot.slices_total,
                slot.tx.clone(),
                slot.done_rx.clone(),
            )
        });
    if let Some((slot_id, is_final_slice, tx, mut done_rx)) = slot_info {
        if timeout(FILE_FLUSH_BARRIER_TIMEOUT, tx.send(data))
            .await
            .is_err()
        {
            let mut map = ctx.incoming_file_txs.lock().unwrap();
            if map.get(&peer).map(|s| s.id) == Some(slot_id) {
                map.remove(&peer);
            }
            return;
        }
        // On the final slice, wait for SliceWriter to finish flushing and syncing to disk before
        // processing subsequent frames (e.g. an immediate download or shell hash check of the file).
        if is_final_slice {
            let _ = timeout(FILE_FLUSH_BARRIER_TIMEOUT, async move {
                while !*done_rx.borrow_and_update() {
                    if done_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }
    }
}

pub fn handle_file_err(ctx: Arc<NodeContext>, peer: String) {
    ctx.incoming_file_txs.lock().unwrap().remove(&peer);
}

pub fn handle_file_down_req(ctx: Arc<NodeContext>, file_path: String, filename: String) {
    tokio::spawn(async move {
        send_file_to_controller(ctx, file_path, filename).await;
    });
}

async fn send_file_to_controller(ctx: Arc<NodeContext>, file_path: String, filename: String) {
    let mut src = match open_source(&file_path).await {
        Ok(s) => s,
        Err(_) => {
            let _ = ctx
                .send_to_controller(&Message::FileDownRes { ok: 0 })
                .await;
            return;
        }
    };

    let peer_key = CONTROLLER_UUID.to_string();
    let (ok_tx, ok_rx) = tokio::sync::oneshot::channel();
    ctx.outgoing_file_pending
        .lock()
        .unwrap()
        .insert(peer_key.clone(), ok_tx);

    if ctx
        .send_to_controller(&Message::FileStatReq {
            filename,
            file_size: src.file_size,
            slice_num: src.slice_count,
        })
        .await
        .is_err()
    {
        ctx.outgoing_file_pending.lock().unwrap().remove(&peer_key);
        return;
    }

    let proceed = match timeout(FILE_START_TIMEOUT, ok_rx).await {
        Ok(Ok(v)) => v,
        _ => false,
    };
    if !proceed {
        ctx.outgoing_file_pending.lock().unwrap().remove(&peer_key);
        return;
    }

    report(
        &None,
        undertow_core::file_transfer::FileProgress::Started {
            total_bytes: src.file_size,
        },
    );

    let mut sent_bytes: u64 = 0;
    for sent in 0..src.slice_count {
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
    }
}
