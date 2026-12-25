use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use undertow_core::wait_closed;
use undertow_protocol::Message;

use crate::context::{BackwardListenerEntry, NodeContext};

const READ_BUF_SIZE: usize = 20_480;
const SEQ_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Canonical key for a port spec (`"8080"`, `"0.0.0.0:8080"` map to `"8080"`).
pub fn port_key(rport: &str) -> String {
    let raw = if let Some((_, p)) = rport.rsplit_once(':') {
        p
    } else {
        rport
    };
    match raw.parse::<u16>() {
        Ok(n) => n.to_string(),
        Err(_) => raw.to_string(),
    }
}

fn bind_spec(rport: &str) -> String {
    if rport.contains(':') {
        rport.to_string()
    } else {
        format!("0.0.0.0:{rport}")
    }
}

pub async fn handle_backward_test(ctx: Arc<NodeContext>, lport: String, rport: String) {
    let key = port_key(&rport);
    let old_entry = ctx.backward_listeners.lock().unwrap().remove(&key);
    if let Some(mut old) = old_entry {
        if let Some(tx) = old.stop_tx.take() {
            let _ = tx.send(());
        }
        old.abort_handle.abort();
        tokio::task::yield_now().await;
    }

    let listener = match TcpListener::bind(&bind_spec(&rport)).await {
        Ok(l) => l,
        Err(_) => {
            let _ = ctx
                .send_to_controller(&Message::BackwardReady { ok: 0 })
                .await;
            return;
        }
    };

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let task_ctx = ctx.clone();
    let lport_for_task = lport.clone();
    let rport_for_task = rport.clone();
    let accept_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let (conn, _) = match accepted {
                        Ok(v) => v,
                        Err(_) => {
                            if task_ctx.is_shutting_down() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let conn_ctx = task_ctx.clone();
                    let lp = lport_for_task.clone();
                    let rp = rport_for_task.clone();
                    tokio::spawn(async move {
                        handle_inbound_backward_conn(conn_ctx, conn, lp, rp).await;
                    });
                }
            }
        }
    });

    ctx.backward_listeners.lock().unwrap().insert(
        key,
        BackwardListenerEntry {
            rport: rport.clone(),
            stop_tx: Some(stop_tx),
            abort_handle: accept_handle.abort_handle(),
        },
    );

    let _ = ctx
        .send_to_controller(&Message::BackwardReady { ok: 1 })
        .await;
}

async fn handle_inbound_backward_conn(
    ctx: Arc<NodeContext>,
    conn: TcpStream,
    lport: String,
    rport: String,
) {
    let key = port_key(&rport);
    let (seq_tx, seq_rx) = oneshot::channel();
    ctx.pending_backward_seqs
        .lock()
        .unwrap()
        .entry(key.clone())
        .or_default()
        .push_back(seq_tx);

    if ctx
        .send_to_controller(&Message::BackwardStart {
            uuid: ctx.uuid(),
            lport,
            rport: rport.clone(),
        })
        .await
        .is_err()
    {
        remove_pending_seq_sender(&ctx, &key);
        return;
    }

    let mut shutdown_rx = ctx.shutdown_rx.clone();
    let seq = tokio::select! {
        res = timeout(SEQ_WAIT_TIMEOUT, seq_rx) => match res {
            Ok(Ok(s)) => s,
            _ => {
                remove_pending_seq_sender(&ctx, &key);
                return;
            }
        },
        _ = shutdown_rx.changed() => {
            remove_pending_seq_sender(&ctx, &key);
            return;
        }
    };

    ctx.backward_seq_rport.lock().unwrap().insert(seq, key);
    let rx = ctx.backward_mux.register_stream(seq, ctx.uuid(), 256);
    let close_rx = ctx.backward_mux.close_watch(seq);
    run_backward_bridge(ctx.clone(), seq, conn, rx, close_rx).await;
    ctx.backward_seq_rport.lock().unwrap().remove(&seq);
}

fn remove_pending_seq_sender(ctx: &NodeContext, key: &str) {
    if let Some(queue) = ctx.pending_backward_seqs.lock().unwrap().get_mut(key) {
        queue.retain(|tx| !tx.is_closed());
    }
}

async fn run_backward_bridge(
    ctx: Arc<NodeContext>,
    seq: u64,
    stream: TcpStream,
    mut rx: mpsc::Receiver<bytes::Bytes>,
    mut close_rx: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = vec![0u8; READ_BUF_SIZE];

    loop {
        tokio::select! {
            biased;
            _ = async {
                if let Some(rx) = close_rx.as_mut() {
                    wait_closed(rx).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            maybe = rx.recv() => {
                match maybe {
                    Some(data) => {
                        if wr.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            res = rd.read(&mut buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let msg = Message::BackwardData {
                            seq,
                            data: buf[..n].to_vec(),
                        };
                        if ctx.send_to_controller(&msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = wr.shutdown().await;
    ctx.backward_mux.remove(seq);
    let _ = ctx.send_to_controller(&Message::BackwardFin { seq }).await;
}

pub async fn handle_backward_seq(ctx: Arc<NodeContext>, seq: u64, rport: String) {
    let key = port_key(&rport);
    let sender = {
        let mut guard = ctx.pending_backward_seqs.lock().unwrap();
        guard.get_mut(&key).and_then(|q| q.pop_front())
    };
    if let Some(tx) = sender {
        if tx.send(seq).is_ok() {
            return;
        }
    }
    let _ = ctx.send_to_controller(&Message::BackwardFin { seq }).await;
}

pub async fn handle_backward_stop(ctx: Arc<NodeContext>, all: u16, rport: String) {
    if all == 1 {
        let entries: Vec<_> = ctx
            .backward_listeners
            .lock()
            .unwrap()
            .drain()
            .map(|(_, e)| e)
            .collect();
        for mut entry in entries {
            if let Some(tx) = entry.stop_tx.take() {
                let _ = tx.send(());
            }
            entry.abort_handle.abort();
        }
        ctx.backward_mux.clear_all();
        ctx.backward_seq_rport.lock().unwrap().clear();
        ctx.pending_backward_seqs.lock().unwrap().clear();
    } else {
        let key = port_key(&rport);
        if let Some(mut entry) = ctx.backward_listeners.lock().unwrap().remove(&key) {
            if let Some(tx) = entry.stop_tx.take() {
                let _ = tx.send(());
            }
            entry.abort_handle.abort();
        }
        let seqs_to_close: Vec<u64> = ctx
            .backward_seq_rport
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, k)| **k == key)
            .map(|(s, _)| *s)
            .collect();
        for s in seqs_to_close {
            ctx.backward_mux.remove(s);
            ctx.backward_seq_rport.lock().unwrap().remove(&s);
        }
        ctx.pending_backward_seqs.lock().unwrap().remove(&key);
    }

    tokio::task::yield_now().await;
    let _ = ctx
        .send_to_controller(&Message::BackwardStopDone {
            all,
            uuid: ctx.uuid(),
            rport: if all == 1 { String::new() } else { rport },
        })
        .await;
}
