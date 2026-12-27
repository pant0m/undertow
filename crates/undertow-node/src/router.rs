use std::sync::Arc;
use std::time::Duration;

use tokio::io::ReadHalf;
use tracing::{debug, info, warn};
use undertow_core::expand_bind_spec;
use undertow_protocol::{InboundFrame, Message, TEMP_UUID};
use undertow_transport::channel::FrameReader;
use undertow_transport::listener::TransportListener;
use undertow_transport::{BoxStream, TransportError};

use crate::context::{NodeConfig, NodeContext, NodeMode, NodeRuntimeHandle};
use crate::handlers::dispatch_local;
use crate::handshake::{
    accept_upstream_from_listener, build_my_info_message, connect_upstream_once,
    spawn_root_reuse_acceptor, FrameChannel,
};

type Session = FrameChannel;

pub async fn spawn_node(config: NodeConfig) -> Result<NodeRuntimeHandle, TransportError> {
    let passive_listener: Option<TransportListener> = match &config.mode {
        NodeMode::Passive { listen_addr } => {
            Some(config.upstream.bind_listener(listen_addr, false).await?)
        }
        NodeMode::ReusePassive { listen_addr, .. } => {
            Some(config.upstream.bind_listener(listen_addr, true).await?)
        }
        NodeMode::Active { .. } => None,
    };

    let listen_addr = passive_listener.as_ref().and_then(|l| l.local_addr().ok());
    let expected_cert_pk = config
        .upstream
        .handshake_auth
        .local_cert
        .as_ref()
        .map(|c| c.ed25519_pub);
    let ctx = NodeContext::new(config, TEMP_UUID);
    if let Some(pk) = expected_cert_pk {
        if ctx.identity_pubkey_bytes() != pk {
            return Err(TransportError::PeerIdentityRejected);
        }
    }
    if let Some(addr) = listen_addr {
        ctx.set_bound_listen_addr(addr);
        info!(%addr, "node passive upstream listener bound");
    }

    let runner_ctx = ctx.clone();
    let join = tokio::spawn(async move { run_node(runner_ctx, passive_listener).await });
    Ok(NodeRuntimeHandle::new(ctx, join))
}

fn root_fallback_addr(config: &NodeConfig, mode: &NodeMode) -> Option<String> {
    match mode {
        NodeMode::ReusePassive { fallback_port, .. } => Some(format!("127.0.0.1:{fallback_port}")),
        NodeMode::Passive { .. } => config
            .report_port
            .as_ref()
            .map(|p| format!("127.0.0.1:{p}")),
        NodeMode::Active { .. } => None,
    }
}

fn existing_uuid_opt(ctx: &NodeContext) -> Option<String> {
    let cur = ctx.uuid();
    if cur != TEMP_UUID && cur.len() == 10 {
        Some(cur)
    } else {
        None
    }
}

async fn open_initial_upstream(
    ctx: &Arc<NodeContext>,
    passive: Option<&TransportListener>,
    reuse_rx: &mut Option<tokio::sync::mpsc::Receiver<(Session, String)>>,
) -> Result<(Session, String), TransportError> {
    let mut shutdown_rx = ctx.subscribe_shutdown();
    loop {
        if ctx.is_shutting_down() {
            return Err(TransportError::ChannelClosed);
        }
        let persisted = existing_uuid_opt(ctx);
        match &ctx.config.mode {
            NodeMode::Active {
                connect_addr,
                reconnect_secs,
            } => {
                let attempt = tokio::select! {
                    r = connect_upstream_once(&ctx.config.upstream, connect_addr, persisted.as_deref()) => r,
                    _ = shutdown_rx.changed() => return Err(TransportError::ChannelClosed),
                };
                match attempt {
                    Ok(v) => {
                        ctx.set_uuid(&v.1);
                        return Ok(v);
                    }
                    Err(e) if *reconnect_secs == 0 => return Err(e),
                    Err(e) => {
                        debug!(error = %e, "initial active connect failed; retrying");
                    }
                }
                let secs = (*reconnect_secs).max(1);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    _ = shutdown_rx.changed() => return Err(TransportError::ChannelClosed),
                }
            }
            NodeMode::Passive { listen_addr } | NodeMode::ReusePassive { listen_addr, .. } => {
                if let Some(rx) = reuse_rx.as_mut() {
                    let attempt = tokio::select! {
                        r = rx.recv() => r.ok_or(TransportError::ChannelClosed),
                        _ = shutdown_rx.changed() => return Err(TransportError::ChannelClosed),
                    };
                    match attempt {
                        Ok(ch) => {
                            ctx.set_uuid(&ch.1);
                            return Ok(ch);
                        }
                        Err(e) => {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            if ctx.is_shutting_down() {
                                return Err(e);
                            }
                        }
                    }
                    continue;
                }

                let addr = listen_addr.clone();
                let attempt = tokio::select! {
                    r = accept_plain_root_once(ctx, passive, &addr, persisted.as_deref()) => r,
                    _ = shutdown_rx.changed() => return Err(TransportError::ChannelClosed),
                };
                match attempt {
                    Ok(ch) => {
                        ctx.set_uuid(&ch.1);
                        return Ok(ch);
                    }
                    Err(e) => {
                        debug!(error = %e, "initial upstream accept failed, retrying");
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                            _ = shutdown_rx.changed() => return Err(TransportError::ChannelClosed),
                        }
                    }
                }
            }
        }
    }
}

async fn accept_plain_root_once(
    ctx: &Arc<NodeContext>,
    passive: Option<&TransportListener>,
    listen_addr: &str,
    current_uuid: Option<&str>,
) -> Result<(Session, String), TransportError> {
    let ep = &ctx.config.upstream;
    if let Some(l) = passive {
        return accept_upstream_from_listener(l, ep, current_uuid)
            .await
            .map(|(ch, uuid, _)| (ch, uuid));
    }
    let listener = ep
        .bind_listener(&expand_bind_spec(listen_addr), false)
        .await?;
    accept_upstream_from_listener(&listener, ep, current_uuid)
        .await
        .map(|(ch, uuid, _)| (ch, uuid))
}

async fn reconnect_upstream(
    ctx: &Arc<NodeContext>,
    passive: Option<&TransportListener>,
    reuse_rx: &mut Option<tokio::sync::mpsc::Receiver<(Session, String)>>,
) -> Option<(Session, String)> {
    match &ctx.config.mode {
        NodeMode::Active {
            connect_addr,
            reconnect_secs,
        } => {
            if *reconnect_secs == 0 {
                return None;
            }
            let current = ctx.uuid();
            loop {
                if ctx.is_shutting_down() {
                    return None;
                }
                tokio::time::sleep(Duration::from_secs((*reconnect_secs).max(1))).await;
                if ctx.is_shutting_down() {
                    return None;
                }
                match connect_upstream_once(&ctx.config.upstream, connect_addr, Some(&current))
                    .await
                {
                    Ok(v) => return Some(v),
                    Err(e) => debug!(error = %e, "active reconnect attempt failed"),
                }
            }
        }
        NodeMode::Passive { listen_addr } | NodeMode::ReusePassive { listen_addr, .. } => {
            if let Some(rx) = reuse_rx.as_mut() {
                return rx.recv().await;
            }
            let current = ctx.uuid();
            accept_plain_root_once(ctx, passive, listen_addr, Some(&current))
                .await
                .ok()
        }
    }
}

/// Negotiates E2E `X25519 + ChaCha20-Poly1305` session keys with `CONTROLLER_UUID` and then
/// announces `MyInfo` (and re-onlined children) inside the authenticated E2E session.
pub(crate) fn spawn_e2e_and_initial_announcements(ctx: Arc<NodeContext>, is_reconnect: bool) {
    tokio::spawn(async move {
        let ready_rx = match ctx.begin_e2e_handshake().await {
            Ok(rx) => rx,
            Err(_) => return,
        };

        match tokio::time::timeout(Duration::from_secs(10), ready_rx).await {
            Ok(Ok(true)) => {}
            _ => {
                warn!(uuid = %ctx.uuid(), "E2E key establishment or --server-pubkey verification failed; disconnecting upstream");
                ctx.force_disconnect_upstream();
                return;
            }
        }

        let msg = build_my_info_message(&ctx.uuid(), &ctx.memo());
        if ctx.send_to_controller(&msg).await.is_err() {
            debug!("failed to send MYINFO to controller");
            return;
        }
        if is_reconnect {
            ctx.tell_admin_children_reonline().await;
            ctx.broadcast_to_children(&Message::UpstreamReonline { ok: 1 })
                .await;
        }
    });
}

async fn run_node(
    ctx: Arc<NodeContext>,
    passive_listener: Option<TransportListener>,
) -> Result<(), TransportError> {
    let mut shutdown_rx = ctx.subscribe_shutdown();

    let mut reuse_rx = match (
        &root_fallback_addr(&ctx.config, &ctx.config.mode),
        passive_listener.as_ref().and_then(|l| l.as_tcp()),
    ) {
        (Some(fb), Some(l)) => Some(spawn_root_reuse_acceptor(
            l.clone(),
            &ctx.config.upstream,
            fb,
            ctx.clone(),
        )),
        _ => None,
    };

    let initial = open_initial_upstream(&ctx, passive_listener.as_ref(), &mut reuse_rx).await;
    let mut pending_link = match initial {
        Ok(v) => Some(v),
        Err(e) => {
            return if ctx.is_shutting_down() {
                Ok(())
            } else {
                Err(e)
            };
        }
    };
    let mut is_first_session = true;

    loop {
        let ((mut reader, tx, writer_task), link_uuid) =
            pending_link.take().expect("pending session link available");
        ctx.set_uuid(&link_uuid);
        reader.set_local_uuid(&link_uuid);
        reader.set_keyring(Some(ctx.e2e_keyring().clone()));
        ctx.set_upstream(Some(tx.clone()));
        ctx.touch_inbound_activity();
        info!(uuid = %ctx.uuid(), "upstream session established (or restored)");
        let mut gen_rx = ctx.subscribe_upstream_gen();

        spawn_e2e_and_initial_announcements(ctx.clone(), !is_first_session);
        is_first_session = false;

        let link_dropped = run_session_loop(&ctx, &mut reader, &mut shutdown_rx, &mut gen_rx).await;

        writer_task.abort();
        tx.abort_writer();
        drop(reader);
        drop(tx);

        if ctx.is_shutting_down() || !link_dropped {
            ctx.reset_active_tunnels();
            ctx.set_upstream(None);
            ctx.trigger_shutdown();
            break;
        }

        ctx.set_upstream(None);
        ctx.reset_active_tunnels();
        ctx.broadcast_to_children(&Message::UpstreamOffline { ok: 1 })
            .await;
        warn!(uuid = %ctx.uuid(), "upstream link lost; entering reconnect flow");

        let reconnected = tokio::select! {
            v = reconnect_upstream(&ctx, passive_listener.as_ref(), &mut reuse_rx) => v,
            _ = shutdown_rx.changed() => None,
        };

        let Some(next_link) = reconnected else {
            ctx.trigger_shutdown();
            break;
        };
        if ctx.is_shutting_down() {
            next_link.0 .1.abort_writer();
            next_link.0 .2.abort();
            ctx.trigger_shutdown();
            break;
        }

        pending_link = Some(next_link);
    }

    ctx.peers.abort_all_children();
    Ok(())
}

async fn run_session_loop(
    ctx: &Arc<NodeContext>,
    reader: &mut FrameReader<ReadHalf<BoxStream>>,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    gen_rx: &mut tokio::sync::watch::Receiver<u64>,
) -> bool {
    let hb_timeout = ctx.config.heartbeat_timeout_secs;
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));
    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => return false,
            _ = gen_rx.changed() => return !ctx.is_shutting_down(),
            _ = watchdog.tick(), if hb_timeout > 0 => {
                if ctx.millis_since_last_inbound() > hb_timeout.saturating_mul(1000) {
                    warn!(uuid = %ctx.uuid(), hb_timeout, "upstream heartbeat timeout exceeded; tripping circuit breaker");
                    return true;
                }
            }
            frame = reader.read_frame() => {
                match frame {
                    Ok(InboundFrame::Local { header, message }) => {
                        ctx.touch_inbound_activity();
                        dispatch_local(ctx.clone(), header, message).await;
                    }
                    Ok(InboundFrame::Forward { mut header, opaque_payload }) => {
                        ctx.touch_inbound_activity();
                        if let Some(next_hop) = header.pop_next_hop() {
                            if let Some(child_tx) = ctx.peers.sender_for(&next_hop) {
                                let _ = child_tx.send_passthrough(&header, &opaque_payload).await;
                            } else {
                                debug!(%next_hop, "dropping transit frame for unknown child");
                            }
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "upstream reader terminated");
                        return true;
                    }
                }
            }
        }
        if ctx.is_shutting_down() {
            return false;
        }
    }
}
