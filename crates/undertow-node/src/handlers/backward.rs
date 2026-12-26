use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use undertow_core::{expand_bind_spec, port_key, wait_closed};
use undertow_protocol::Message;

use crate::context::{BackwardListenerEntry, NodeContext};

const READ_BUF_SIZE: usize = 20_480;
const SEQ_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn handle_backward_test(ctx: Arc<NodeContext>, lport: String, rport: String) {
    let key = port_key(&rport);
    if ctx.backward.stop_existing_listener(&key) {
        tokio::task::yield_now().await;
    }

    let listener = match TcpListener::bind(&expand_bind_spec(&rport)).await {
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

    ctx.backward.insert_listener(
        key,
        BackwardListenerEntry {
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
    let seq_rx = ctx.backward.enqueue_pending_seq(&key);

    if ctx
        .send_to_controller(&Message::BackwardStart {
            uuid: ctx.uuid(),
            lport,
            rport: rport.clone(),
        })
        .await
        .is_err()
    {
        ctx.backward.prune_closed_pending_seqs(&key);
        return;
    }

    let mut shutdown_rx = ctx.subscribe_shutdown();
    let seq = tokio::select! {
        res = timeout(SEQ_WAIT_TIMEOUT, seq_rx) => match res {
            Ok(Ok(s)) => s,
            _ => {
                ctx.backward.prune_closed_pending_seqs(&key);
                return;
            }
        },
        _ = shutdown_rx.changed() => {
            ctx.backward.prune_closed_pending_seqs(&key);
            return;
        }
    };

    ctx.backward.bind_seq(seq, key);
    let rx = ctx.backward_mux.register_stream(seq, ctx.uuid(), 1024);
    let close_rx = ctx.backward_mux.close_watch(seq);
    run_backward_bridge(ctx.clone(), seq, conn, rx, close_rx).await;
    ctx.backward.unbind_seq(seq);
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
                            data: bytes::Bytes::copy_from_slice(&buf[..n]),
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
    if let Some(tx) = ctx.backward.pop_pending_seq(&key) {
        if tx.send(seq).is_ok() {
            return;
        }
    }
    let _ = ctx.send_to_controller(&Message::BackwardFin { seq }).await;
}

pub async fn handle_backward_stop(ctx: Arc<NodeContext>, all: u16, rport: String) {
    if all == 1 {
        ctx.backward.reset_all(&ctx.backward_mux);
    } else {
        let key = port_key(&rport);
        ctx.backward.stop_port(&key, &ctx.backward_mux);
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
