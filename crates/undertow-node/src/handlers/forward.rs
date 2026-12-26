use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use undertow_core::wait_closed;
use undertow_protocol::Message;

use crate::context::NodeContext;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_BUF_SIZE: usize = 20_480;

async fn connect_permitted(ctx: &NodeContext, addr: &str) -> Result<TcpStream, String> {
    let addrs = ctx.config.sandbox.resolve_permitted_target(addr).await?;
    let mut last_err = String::from("no addresses resolved");
    for sa in addrs {
        match TcpStream::connect(sa).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

pub fn handle_forward_test(ctx: Arc<NodeContext>, addr: String) {
    tokio::spawn(async move {
        let res = timeout(CONNECT_TIMEOUT, connect_permitted(&ctx, &addr)).await;
        let ok = match res {
            Ok(Ok(stream)) => {
                drop(stream);
                1
            }
            _ => 0,
        };
        tracing::debug!(node = %ctx.uuid(), target = %addr, ok, "forward_test handled");
        let _ = ctx.send_to_controller(&Message::ForwardReady { ok }).await;
    });
}

pub fn handle_forward_start(ctx: Arc<NodeContext>, seq: u64, addr: String) {
    let rx = ctx.forward_mux.register_stream(seq, ctx.uuid(), 1024);
    let close_rx = ctx.forward_mux.close_watch(seq);
    tokio::spawn(run_forward_stream(ctx, seq, addr, rx, close_rx));
}

async fn run_forward_stream(
    ctx: Arc<NodeContext>,
    seq: u64,
    addr: String,
    mut rx: tokio::sync::mpsc::Receiver<bytes::Bytes>,
    mut close_rx: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let stream = match timeout(CONNECT_TIMEOUT, connect_permitted(&ctx, &addr)).await {
        Ok(Ok(s)) => s,
        _ => {
            ctx.forward_mux.remove(seq);
            let _ = ctx.send_to_controller(&Message::ForwardFin { seq }).await;
            return;
        }
    };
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
                        if ctx
                            .send_to_controller(&Message::ForwardData {
                                seq,
                                data: bytes::Bytes::copy_from_slice(&buf[..n]),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = wr.shutdown().await;
    ctx.forward_mux.remove(seq);
    let _ = ctx.send_to_controller(&Message::ForwardFin { seq }).await;
}
