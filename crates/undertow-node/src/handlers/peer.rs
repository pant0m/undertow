use std::sync::Arc;
use std::time::Duration;

use undertow_core::parse_listen_addr;
use undertow_protocol::{Message, CONTROLLER_UUID as CHILDFAKE_UUID};
use undertow_transport::listener::{
    bind_reuse_tcp_listener, peek_or_proxy_preauth_mode, proxy_stream_with_prefix, AcceptedConn,
    PreauthPeekOutcome, TransportListener,
};

use crate::context::NodeContext;
use crate::handshake::{handle_accepted_child_stream, handle_dialed_child_stream};

pub async fn handle_listen_req(ctx: Arc<NodeContext>, method: u16, addr: String) {
    match method {
        0 => normal_listen(ctx, addr).await,
        1 => iptables_reuse_listen(ctx).await,
        2 => so_reuse_listen(ctx).await,
        _ => {
            let _ = ctx.send_to_controller(&Message::ListenRes { ok: 0 }).await;
        }
    }
}

pub async fn spawn_passive_listener(ctx: &Arc<NodeContext>, addr: &str, record: bool) -> bool {
    let bind_addr = match parse_listen_addr(addr) {
        Ok((normal, _)) => normal,
        Err(_) => return false,
    };
    if ctx.peers.has_listen_addr(&bind_addr) {
        if record {
            crate::lifecycle_state::record_listener_opened(ctx, &bind_addr);
        }
        return true;
    }
    let listener = match ctx.config.downstream.bind_listener(&bind_addr, false).await {
        Ok(l) => l,
        Err(_) => return false,
    };
    ctx.peers.register_listen_addr(bind_addr.clone());
    if record {
        crate::lifecycle_state::record_listener_opened(ctx, &bind_addr);
    }
    spawn_child_accept_loop(ctx.clone(), listener, None);
    true
}

async fn normal_listen(ctx: Arc<NodeContext>, addr: String) {
    let ok = spawn_passive_listener(&ctx, &addr, true).await;
    let _ = ctx
        .send_to_controller(&Message::ListenRes { ok: u16::from(ok) })
        .await;
}

async fn iptables_reuse_listen(ctx: Arc<NodeContext>) {
    let Some(report_port) = ctx.config.report_port.clone() else {
        let _ = ctx.send_to_controller(&Message::ListenRes { ok: 0 }).await;
        return;
    };
    let root_listen = match &ctx.config.mode {
        crate::context::NodeMode::Passive { listen_addr }
        | crate::context::NodeMode::ReusePassive { listen_addr, .. } => listen_addr.clone(),
        crate::context::NodeMode::Active { .. } => String::new(),
    };
    let (_, bind_spec) = match parse_listen_addr(&root_listen) {
        Ok(pair) => pair,
        Err(_) => {
            let _ = ctx.send_to_controller(&Message::ListenRes { ok: 0 }).await;
            return;
        }
    };
    let listener = match bind_reuse_tcp_listener(&bind_spec, false).await {
        Ok(l) => TransportListener::Tcp(Arc::new(l)),
        Err(_) => {
            let _ = ctx.send_to_controller(&Message::ListenRes { ok: 0 }).await;
            return;
        }
    };
    let _ = ctx.send_to_controller(&Message::ListenRes { ok: 1 }).await;
    spawn_child_accept_loop(ctx, listener, Some(format!("127.0.0.1:{report_port}")));
}

async fn so_reuse_listen(ctx: Arc<NodeContext>) {
    let (Some(host), Some(report_port)) = (
        ctx.config.reuse_host.clone(),
        ctx.config.report_port.clone(),
    ) else {
        let _ = ctx.send_to_controller(&Message::ListenRes { ok: 0 }).await;
        return;
    };
    let bind_spec = format!("{host}:{report_port}");
    let listener = match bind_reuse_tcp_listener(&bind_spec, true).await {
        Ok(l) => TransportListener::Tcp(Arc::new(l)),
        Err(_) => {
            let _ = ctx.send_to_controller(&Message::ListenRes { ok: 0 }).await;
            return;
        }
    };
    let _ = ctx.send_to_controller(&Message::ListenRes { ok: 1 }).await;
    spawn_child_accept_loop(ctx, listener, Some(format!("127.0.0.1:{report_port}")));
}

fn spawn_child_accept_loop(
    ctx: Arc<NodeContext>,
    listener: TransportListener,
    fallback_addr: Option<String>,
) {
    let task_ctx = ctx.clone();
    let handle = tokio::spawn(async move {
        loop {
            let conn = match listener.accept().await {
                Ok(v) => v,
                Err(_) => {
                    if task_ctx.is_shutting_down() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if task_ctx.is_shutting_down() {
                break;
            }
            let peer_addr = conn.peer_addr().to_string();
            let conn_ctx = task_ctx.clone();
            let fb = fallback_addr.clone();
            tokio::spawn(async move {
                match (fb, conn) {
                    (Some(fallback), AcceptedConn::Tcp(tcp, _)) => {
                        let stream =
                            match conn_ctx.config.downstream.wrap_server_tcp(tcp, None).await {
                                Ok(s) => s,
                                Err(_) => return,
                            };
                        let accept_cert_peek = conn_ctx
                            .config
                            .downstream
                            .handshake_auth
                            .local_cert
                            .is_some()
                            || !conn_ctx
                                .config
                                .downstream
                                .handshake_auth
                                .trust_roots
                                .is_empty();
                        match peek_or_proxy_preauth_mode(
                            stream,
                            &conn_ctx.config.downstream.secret,
                            accept_cert_peek,
                        )
                        .await
                        {
                            PreauthPeekOutcome::Matched { stream, m1 } => {
                                if let Ok((reader, tx, wt)) = conn_ctx
                                    .config
                                    .downstream
                                    .accept_after_reuse_peek(stream, m1, CHILDFAKE_UUID)
                                    .await
                                {
                                    let _ = handle_accepted_child_stream(
                                        conn_ctx, reader, tx, wt, peer_addr,
                                    )
                                    .await;
                                }
                            }
                            PreauthPeekOutcome::Fallback { stream, prefix } => {
                                let _ = proxy_stream_with_prefix(stream, &prefix, &fallback).await;
                            }
                            PreauthPeekOutcome::Closed => {}
                        }
                    }
                    (_, other_conn) => {
                        match conn_ctx
                            .config
                            .downstream
                            .accept_conn(other_conn, CHILDFAKE_UUID, None)
                            .await
                        {
                            Ok((reader, tx, wt)) => {
                                if let Err(e) = handle_accepted_child_stream(
                                    conn_ctx.clone(),
                                    reader,
                                    tx,
                                    wt,
                                    peer_addr.clone(),
                                )
                                .await
                                {
                                    tracing::debug!(error = %e, "child HI handshake rejected");
                                }
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "child transport accept_conn rejected");
                            }
                        }
                    }
                }
            });
        }
    });

    ctx.peers.track_listener(handle.abort_handle());
}

pub fn handle_connect_start(ctx: Arc<NodeContext>, addr: String) {
    tokio::spawn(async move {
        if ctx.peers.has_child_addr(&addr) {
            let _ = ctx
                .send_to_controller(&Message::ConnectDone { ok: 1 })
                .await;
            return;
        }
        let dial_cfg = ctx.config.downstream.clone();
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let (reader, tx, wt) = dial_cfg.connect(&addr, CHILDFAKE_UUID, None).await?;
            handle_dialed_child_stream(ctx.clone(), reader, tx, wt, addr.clone(), None).await
        })
        .await;

        match result {
            Ok(Ok(_child_uuid)) => {
                let _ = ctx
                    .send_to_controller(&Message::ConnectDone { ok: 1 })
                    .await;
            }
            _ => {
                let _ = ctx
                    .send_to_controller(&Message::ConnectDone { ok: 0 })
                    .await;
            }
        }
    });
}
