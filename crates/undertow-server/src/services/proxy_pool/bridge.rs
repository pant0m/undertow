//! Bridged TCP data pumps for multi-node proxy pools (direct egress & node-relayed),
//! enforcing pool-level and per-tenant-account bandwidth throttling and byte quotas.

use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use undertow_core::wait_closed;
use undertow_protocol::{Header, Message, CONTROLLER_UUID};

use crate::app::ControllerInner;
use crate::services::allowlist::ProxyAllowlistRegistry;
use crate::services::proxy_accounts::ProxyAccountLease;

use super::handler::{finish_early, PoolRuntime};

const THROTTLED_CHUNK_BYTES: usize = 16_384;
const UNTHROTTLED_CHUNK_BYTES: usize = 20_480;

pub(super) async fn cleanup_failed_attempt(
    inner: &ControllerInner,
    rt: &PoolRuntime,
    seq: u64,
    node_uuid: &str,
    route: &str,
    tx: &undertow_transport::channel::FrameSender,
) {
    inner.socks_tcp_mux.remove(seq);
    if inner.fin_tracker.bridge_exit_claim_fin(seq) {
        if let Ok(hdr) = Header::new(
            CONTROLLER_UUID,
            node_uuid,
            undertow_protocol::msg_type::SOCKS_TCP_FIN,
            route.to_string(),
        ) {
            let _ = tx.send_message(hdr, &Message::SocksTcpFin { seq }).await;
        }
    }
    rt.untrack_seq(seq, node_uuid);
    inner.socks.unbind_seq_and_abort_udp(seq);
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn bridge_direct_tcp(
    inner: &Arc<ControllerInner>,
    client: TcpStream,
    upstream: TcpStream,
    rt: &Arc<PoolRuntime>,
    client_tx_closed: bool,
    user_traffic: Option<(Arc<ProxyAllowlistRegistry>, String)>,
    account_lease: Option<ProxyAccountLease>,
) {
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut u_rd, mut u_wr) = tokio::io::split(upstream);
    let throttled = rt.throttle.is_some()
        || account_lease
            .as_ref()
            .is_some_and(|l| l.has_throttle_or_quota());
    let chunk = if throttled {
        THROTTLED_CHUNK_BYTES
    } else {
        UNTHROTTLED_CHUNK_BYTES
    };
    let mut c_buf = vec![0u8; chunk];
    let mut u_buf = vec![0u8; chunk];
    let mut stop_rx = rt.stop_rx.clone();

    loop {
        tokio::select! {
            biased;
            _ = wait_closed(&mut stop_rx) => break,
            res = u_rd.read(&mut u_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(ref tb) = rt.throttle {
                            tb.consume(n).await;
                        }
                        if let Some(ref lease) = account_lease {
                            lease.throttle_bytes(n).await;
                            if !lease.consume_bytes(inner, 0, n as u64) {
                                break;
                            }
                        }
                        if c_wr.write_all(&u_buf[..n]).await.is_err() {
                            break;
                        }
                        rt.metrics.record_rx(n);
                        if let Some((reg, owner)) = &user_traffic {
                            reg.record_rx(owner, n);
                        }
                    }
                }
            }
            res = c_rd.read(&mut c_buf), if !client_tx_closed => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(ref tb) = rt.throttle {
                            tb.consume(n).await;
                        }
                        if let Some(ref lease) = account_lease {
                            lease.throttle_bytes(n).await;
                            if !lease.consume_bytes(inner, n as u64, 0) {
                                break;
                            }
                        }
                        if u_wr.write_all(&c_buf[..n]).await.is_err() {
                            break;
                        }
                        rt.metrics.record_tx(n);
                        if let Some((reg, owner)) = &user_traffic {
                            reg.record_tx(owner, n);
                        }
                    }
                }
            }
        }
    }
    let _ = c_wr.shutdown().await;
    let _ = u_wr.shutdown().await;
    drop(account_lease);
    finish_early(rt, &user_traffic);
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn bridge_pool_node_tcp(
    inner: &Arc<ControllerInner>,
    rt: &Arc<PoolRuntime>,
    stream: TcpStream,
    mut rx: mpsc::Receiver<Bytes>,
    mut close_rx: Option<watch::Receiver<bool>>,
    seq: u64,
    node_uuid: String,
    route: String,
    tx: undertow_transport::channel::FrameSender,
    initial_rx: Bytes,
    initial_tx: Bytes,
    client_tx_closed: bool,
    user_traffic: Option<(Arc<ProxyAllowlistRegistry>, String)>,
    account_lease: Option<ProxyAccountLease>,
) {
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let throttled = rt.throttle.is_some()
        || account_lease
            .as_ref()
            .is_some_and(|l| l.has_throttle_or_quota());
    let chunk = if throttled {
        THROTTLED_CHUNK_BYTES
    } else {
        UNTHROTTLED_CHUNK_BYTES
    };
    let mut buf = vec![0u8; chunk];
    let mut stop_rx = rt.stop_rx.clone();
    let mut pre_failed = false;

    if !initial_rx.is_empty() {
        if let Some(ref tb) = rt.throttle {
            tb.consume(initial_rx.len()).await;
        }
        if let Some(ref lease) = account_lease {
            lease.throttle_bytes(initial_rx.len()).await;
            if !lease.consume_bytes(inner, 0, initial_rx.len() as u64) {
                pre_failed = true;
            }
        }
        if !pre_failed && wr.write_all(&initial_rx).await.is_err() {
            pre_failed = true;
        } else if !pre_failed {
            rt.metrics.record_rx(initial_rx.len());
            if let Some((reg, owner)) = &user_traffic {
                reg.record_rx(owner, initial_rx.len());
            }
        }
    }

    if !pre_failed && !initial_tx.is_empty() {
        if let Some(ref tb) = rt.throttle {
            tb.consume(initial_tx.len()).await;
        }
        if let Some(ref lease) = account_lease {
            lease.throttle_bytes(initial_tx.len()).await;
            if !lease.consume_bytes(inner, initial_tx.len() as u64, 0) {
                pre_failed = true;
            }
        }
        if !pre_failed {
            match Header::new(
                CONTROLLER_UUID,
                &node_uuid,
                undertow_protocol::msg_type::SOCKS_TCP_DATA,
                route.clone(),
            ) {
                Ok(hdr) => {
                    if tx
                        .send_message(
                            hdr,
                            &Message::SocksTcpData {
                                seq,
                                data: initial_tx.clone(),
                            },
                        )
                        .await
                        .is_err()
                    {
                        pre_failed = true;
                    } else {
                        inner.fin_tracker.mark_remote_started(seq);
                        rt.metrics.record_tx(initial_tx.len());
                        if let Some((reg, owner)) = &user_traffic {
                            reg.record_tx(owner, initial_tx.len());
                        }
                    }
                }
                Err(_) => pre_failed = true,
            }
        }
    }

    if !pre_failed {
        loop {
            tokio::select! {
                biased;
                _ = wait_closed(&mut stop_rx) => break,
                _ = async {
                    if let Some(w) = close_rx.as_mut() {
                        wait_closed(w).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break,
                maybe = rx.recv() => {
                    match maybe {
                        Some(data) => {
                            if let Some(ref tb) = rt.throttle {
                                tb.consume(data.len()).await;
                            }
                            if let Some(ref lease) = account_lease {
                                lease.throttle_bytes(data.len()).await;
                                if !lease.consume_bytes(inner, 0, data.len() as u64) {
                                    break;
                                }
                            }
                            if wr.write_all(&data).await.is_err() {
                                break;
                            }
                            rt.metrics.record_rx(data.len());
                            if let Some((reg, owner)) = &user_traffic {
                                reg.record_rx(owner, data.len());
                            }
                        }
                        None => break,
                    }
                }
                res = rd.read(&mut buf), if !client_tx_closed => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(ref tb) = rt.throttle {
                                tb.consume(n).await;
                            }
                            if let Some(ref lease) = account_lease {
                                lease.throttle_bytes(n).await;
                                if !lease.consume_bytes(inner, n as u64, 0) {
                                    break;
                                }
                            }
                            let hdr = match Header::new(
                                CONTROLLER_UUID,
                                &node_uuid,
                                undertow_protocol::msg_type::SOCKS_TCP_DATA,
                                route.clone(),
                            ) {
                                Ok(h) => h,
                                Err(_) => break,
                            };
                            if tx
                                .send_message(
                                    hdr,
                                    &Message::SocksTcpData {
                                        seq,
                                        data: Bytes::copy_from_slice(&buf[..n]),
                                    },
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                            inner.fin_tracker.mark_remote_started(seq);
                            rt.metrics.record_tx(n);
                            if let Some((reg, owner)) = &user_traffic {
                                reg.record_tx(owner, n);
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = wr.shutdown().await;
    drop(account_lease);
    cleanup_failed_attempt(inner, rt, seq, &node_uuid, &route, &tx).await;
    finish_early(rt, &user_traffic);
}
