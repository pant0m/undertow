use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::ReadHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use undertow_core::system_host_and_user;
use undertow_protocol::{
    msg_type, Header, InboundFrame, Message, CONTROLLER_UUID, HI_GREETING_ACTIVE,
    HI_GREETING_PASSIVE, TEMP_ROUTE, TEMP_UUID,
};
use undertow_transport::channel::{FrameReader, FrameSender};
use undertow_transport::endpoint::EndpointConfig;
use undertow_transport::listener::{
    peek_or_proxy_preauth, proxy_stream_with_prefix, PreauthPeekOutcome,
};
use undertow_transport::preauth::passive_preauth;
use undertow_transport::{BoxStream, TransportError};

use crate::context::NodeContext;

pub type FrameChannel = (
    FrameReader<ReadHalf<BoxStream>>,
    FrameSender,
    JoinHandle<Result<(), TransportError>>,
);

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

fn invalid_handshake(msg: &str) -> TransportError {
    TransportError::WebSocketUpgrade(format!("handshake failed: {msg}"))
}

pub fn normalize_bind_spec(listen_spec: &str) -> String {
    if listen_spec.contains(':') {
        listen_spec.to_string()
    } else {
        format!("0.0.0.0:{listen_spec}")
    }
}

pub async fn bind_passive_listener(listen_spec: &str) -> Result<TcpListener, TransportError> {
    Ok(TcpListener::bind(normalize_bind_spec(listen_spec)).await?)
}

/// Actively connects to an upstream controller or relay fake-admin (`NormalActive` / `normalReconnActiveReconn`).
pub async fn connect_upstream_once(
    endpoint: &EndpointConfig,
    connect_addr: &str,
    current_uuid: Option<&str>,
) -> Result<(FrameChannel, String), TransportError> {
    timeout(HANDSHAKE_TIMEOUT, async {
        connect_upstream_inner(endpoint, connect_addr, current_uuid).await
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn connect_upstream_inner(
    endpoint: &EndpointConfig,
    connect_addr: &str,
    current_uuid: Option<&str>,
) -> Result<(FrameChannel, String), TransportError> {
    let is_reconnect = current_uuid.is_some();
    let sender_id = current_uuid.unwrap_or(TEMP_UUID).to_string();

    let (mut reader, tx, writer_task) = endpoint.connect(connect_addr, TEMP_UUID, None).await?;

    let hi_hdr = Header::new(&sender_id, CONTROLLER_UUID, msg_type::HI, TEMP_ROUTE)?;
    let hi_msg = Message::Hi {
        greeting: HI_GREETING_ACTIVE.to_string(),
        uuid: sender_id.clone(),
        is_admin: 0,
        is_reconnect: u16::from(is_reconnect),
    };
    tx.send_message(hi_hdr, &hi_msg).await?;

    match reader.read_frame().await? {
        InboundFrame::Local {
            message:
                Message::Hi {
                    greeting,
                    is_admin: 1,
                    ..
                },
            ..
        } if greeting == HI_GREETING_PASSIVE => {}
        _ => {
            return Err(invalid_handshake(
                "upstream peer failed controller HI verification",
            ))
        }
    }

    let final_uuid = if let Some(existing) = current_uuid {
        existing.to_string()
    } else {
        match reader.read_frame().await? {
            InboundFrame::Local {
                message: Message::Uuid { uuid },
                ..
            } => uuid,
            _ => return Err(invalid_handshake("upstream peer did not assign node UUID")),
        }
    };

    reader.set_local_uuid(&final_uuid);
    Ok(((reader, tx, writer_task), final_uuid))
}

/// Passively accepts one valid upstream connection from `listener` (`NormalPassive` / `normalPassiveReconn`).
pub async fn accept_upstream_from_listener(
    listener: &TcpListener,
    endpoint: &EndpointConfig,
    current_uuid: Option<&str>,
) -> Result<(FrameChannel, String, SocketAddr), TransportError> {
    loop {
        let (tcp, _peer_addr) = listener.accept().await?;
        match timeout(
            HANDSHAKE_TIMEOUT,
            try_accept_once(tcp, endpoint, current_uuid),
        )
        .await
        {
            Ok(Ok(res)) => return Ok(res),
            Ok(Err(_)) | Err(_) => continue,
        }
    }
}

/// Spawns a persistent acceptor for a port-reuse root listener. It accepts connections for the
/// entire node lifetime (never leaving kernel SO_REUSEPORT backlog entries unaccepted): valid
/// controller sessions are delivered over `session_rx` (extra concurrent sessions while one is
/// already active are closed immediately), while non-protocol connections are transparently proxied
/// to `fallback_addr` regardless of controller connection state.
pub fn spawn_root_reuse_acceptor(
    listener: Arc<TcpListener>,
    endpoint: &EndpointConfig,
    fallback_addr: &str,
    ctx: Arc<NodeContext>,
) -> tokio::sync::mpsc::Receiver<(FrameChannel, String)> {
    let (res_tx, res_rx) = tokio::sync::mpsc::channel::<(FrameChannel, String)>(1);
    let endpoint = endpoint.clone();
    let fallback_addr = fallback_addr.to_string();
    let ctx_for_task = ctx.clone();

    let accept_task = tokio::spawn(async move {
        loop {
            if ctx_for_task.is_shutting_down() {
                break;
            }
            let (tcp, _peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let ep = endpoint.clone();
            let fallback = fallback_addr.clone();
            let out = res_tx.clone();
            let conn_ctx = ctx_for_task.clone();
            tokio::spawn(async move {
                let stream = match ep.wrap_server_tcp(tcp, None).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                match peek_or_proxy_preauth(stream, &ep.secret).await {
                    PreauthPeekOutcome::Matched(stream) => {
                        let cur = conn_ctx.uuid();
                        let cur_opt = if cur == TEMP_UUID { None } else { Some(cur) };
                        let hs = timeout(
                            HANDSHAKE_TIMEOUT,
                            accept_preauthed_stream(stream, &ep, cur_opt.as_deref()),
                        )
                        .await;
                        if let Ok(Ok((ch, uuid))) = hs {
                            use tokio::sync::mpsc::error::TrySendError;
                            match out.try_send((ch, uuid)) {
                                Ok(()) => {}
                                Err(TrySendError::Full(((_r, t, j), _u)))
                                | Err(TrySendError::Closed(((_r, t, j), _u))) => {
                                    j.abort();
                                    t.abort_writer();
                                }
                            }
                        }
                    }
                    PreauthPeekOutcome::Fallback { stream, prefix } => {
                        let _ = proxy_stream_with_prefix(stream, &prefix, &fallback).await;
                    }
                    PreauthPeekOutcome::Closed => {}
                }
            });
        }
    });
    ctx.downstream_listeners
        .lock()
        .unwrap()
        .push(accept_task.abort_handle());
    res_rx
}

async fn try_accept_once(
    tcp: TcpStream,
    endpoint: &EndpointConfig,
    current_uuid: Option<&str>,
) -> Result<(FrameChannel, String, SocketAddr), TransportError> {
    let peer_addr = tcp.peer_addr()?;
    let mut stream = endpoint.wrap_server_tcp(tcp, None).await?;
    passive_preauth(&mut stream, &endpoint.secret).await?;
    let (ch, uuid) = accept_preauthed_stream(stream, endpoint, current_uuid).await?;
    Ok((ch, uuid, peer_addr))
}

/// Runs the controller-facing `HI` / `UUID` handshake on a stream whose TLS/WS negotiation and
/// passive pre-auth token echo have already completed.
pub async fn accept_preauthed_stream(
    stream: BoxStream,
    endpoint: &EndpointConfig,
    current_uuid: Option<&str>,
) -> Result<(FrameChannel, String), TransportError> {
    let (mut reader, tx, writer_task) = endpoint.spawn_channel(stream, CONTROLLER_UUID);

    match reader.read_frame().await? {
        InboundFrame::Local {
            message:
                Message::Hi {
                    greeting,
                    is_admin: 1,
                    ..
                },
            ..
        } if greeting == HI_GREETING_ACTIVE => {}
        _ => {
            return Err(invalid_handshake(
                "incoming peer did not present valid controller HI",
            ))
        }
    }

    let is_reconnect = current_uuid.is_some();
    let sender_id = current_uuid.unwrap_or(TEMP_UUID).to_string();

    let hi_hdr = Header::new(&sender_id, CONTROLLER_UUID, msg_type::HI, TEMP_ROUTE)?;
    let hi_msg = Message::Hi {
        greeting: HI_GREETING_PASSIVE.to_string(),
        uuid: sender_id.clone(),
        is_admin: 0,
        is_reconnect: u16::from(is_reconnect),
    };
    tx.send_message(hi_hdr, &hi_msg).await?;

    let final_uuid = if let Some(existing) = current_uuid {
        existing.to_string()
    } else {
        match reader.read_frame().await? {
            InboundFrame::Local {
                message: Message::Uuid { uuid },
                ..
            } => uuid,
            _ => return Err(invalid_handshake("controller did not assign UUID")),
        }
    };

    reader.set_local_uuid(&final_uuid);
    Ok(((reader, tx, writer_task), final_uuid))
}

pub fn build_my_info_message(uuid: &str, memo: &str) -> Message {
    let (hostname, username) = system_host_and_user();
    Message::MyInfo {
        uuid: uuid.to_string(),
        username,
        hostname,
        memo: memo.to_string(),
    }
}

/// Registers a new child link (already handshaken) in `NodeContext` and spawns its upstream relay reader.
pub fn attach_child_peer(
    ctx: &Arc<NodeContext>,
    child_uuid: String,
    peer_addr: String,
    mut reader: FrameReader<ReadHalf<BoxStream>>,
    tx: FrameSender,
    writer_task: JoinHandle<Result<(), TransportError>>,
) {
    // Relay only decrypts frames addressed to itself; all controller-bound frames stay opaque.
    reader.set_local_uuid(ctx.uuid());
    let conn_id = ctx.next_child_conn_id();
    if let Some(prev) = ctx.children.write().unwrap().insert(
        child_uuid.clone(),
        crate::context::ChildPeer {
            uuid: child_uuid.clone(),
            peer_addr,
            tx,
            conn_id,
        },
    ) {
        prev.tx.abort_writer();
    }

    let child_ctx = ctx.clone();
    let fallback_uuid = child_uuid.clone();
    tokio::spawn(async move {
        loop {
            match reader.read_frame().await {
                Ok(InboundFrame::Forward {
                    header,
                    opaque_payload,
                }) => {
                    if let Some(up_tx) = child_ctx.upstream() {
                        if up_tx
                            .send_passthrough(&header, &opaque_payload)
                            .await
                            .is_err()
                        {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
                Ok(InboundFrame::Local { .. }) => {}
                Err(_) => break,
            }
        }
        writer_task.abort();
        let removed = {
            let mut guard = child_ctx.children.write().unwrap();
            if guard.get(&fallback_uuid).map(|p| p.conn_id) == Some(conn_id) {
                guard.remove(&fallback_uuid)
            } else {
                None
            }
        };
        if removed.is_some() {
            child_ctx
                .ssh_tunnel_handles
                .lock()
                .unwrap()
                .remove(&fallback_uuid);
        }
        if removed.is_some() && !child_ctx.is_shutting_down() {
            let _ = child_ctx
                .send_to_controller(&Message::NodeOffline {
                    uuid: fallback_uuid,
                })
                .await;
        }
    });
}

/// Shared child UUID allocation / reconnect reporting when acting as fake admin toward a child.
pub async fn allocate_or_report_child_uuid(
    ctx: &Arc<NodeContext>,
    reader_tx: &FrameSender,
    is_reconnect: u16,
    hi_uuid: &str,
    hi_sender: &str,
    peer_addr: &str,
) -> Result<String, TransportError> {
    if is_reconnect == 0 {
        let (uuid_tx, uuid_rx) = tokio::sync::oneshot::channel();
        ctx.pending_child_uuids.lock().unwrap().push_back(uuid_tx);
        if let Err(e) = ctx
            .send_to_controller(&Message::ChildUuidReq {
                parent_uuid: ctx.uuid(),
                ip: peer_addr.to_string(),
            })
            .await
        {
            ctx.pending_child_uuids
                .lock()
                .unwrap()
                .retain(|tx| !tx.is_closed());
            return Err(e);
        }

        let child_uuid = timeout(Duration::from_secs(20), uuid_rx)
            .await
            .map_err(|_| invalid_handshake("timed out waiting for CHILDUUIDRES"))?
            .map_err(|_| invalid_handshake("CHILDUUIDRES channel dropped"))?;

        let uuid_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::UUID, TEMP_ROUTE)?;
        reader_tx
            .send_message(
                uuid_hdr,
                &Message::Uuid {
                    uuid: child_uuid.clone(),
                },
            )
            .await?;
        Ok(child_uuid)
    } else {
        let child_uuid = if hi_uuid.len() == 10 && hi_uuid != TEMP_UUID {
            hi_uuid.to_string()
        } else {
            hi_sender.to_string()
        };
        ctx.send_to_controller(&Message::NodeReonline {
            parent_uuid: ctx.uuid(),
            uuid: child_uuid.clone(),
            ip: peer_addr.to_string(),
        })
        .await?;
        Ok(child_uuid)
    }
}

/// Called by a parent relay that ACCEPTED a child TCP connection (child connected actively to us).
pub async fn handle_accepted_child_stream(
    ctx: Arc<NodeContext>,
    reader: FrameReader<ReadHalf<BoxStream>>,
    tx: FrameSender,
    writer_task: JoinHandle<Result<(), TransportError>>,
    peer_addr: String,
) -> Result<String, TransportError> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let mut reader = reader;
        let (is_reconnect, hi_uuid, hi_sender) = match reader.read_frame().await? {
            InboundFrame::Local {
                header,
                message:
                    Message::Hi {
                        greeting,
                        uuid,
                        is_admin: 0,
                        is_reconnect,
                    },
            } if greeting == HI_GREETING_ACTIVE => (is_reconnect, uuid, header.sender),
            _ => return Err(invalid_handshake("accepted child sent invalid HI")),
        };

        let hi_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::HI, TEMP_ROUTE)?;
        let hi_msg = Message::Hi {
            greeting: HI_GREETING_PASSIVE.to_string(),
            uuid: CONTROLLER_UUID.to_string(),
            is_admin: 1,
            is_reconnect: 0,
        };
        tx.send_message(hi_hdr, &hi_msg).await?;

        let child_uuid = allocate_or_report_child_uuid(
            &ctx,
            &tx,
            is_reconnect,
            &hi_uuid,
            &hi_sender,
            &peer_addr,
        )
        .await?;
        attach_child_peer(&ctx, child_uuid.clone(), peer_addr, reader, tx, writer_task);
        Ok(child_uuid)
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Called by a parent relay that DIALED a passive child node (`CONNECTSTART` or `SSHTUNNELREQ`).
pub async fn handle_dialed_child_stream(
    ctx: Arc<NodeContext>,
    mut reader: FrameReader<ReadHalf<BoxStream>>,
    tx: FrameSender,
    writer_task: JoinHandle<Result<(), TransportError>>,
    peer_addr: String,
) -> Result<String, TransportError> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let hi_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::HI, TEMP_ROUTE)?;
        let hi_msg = Message::Hi {
            greeting: HI_GREETING_ACTIVE.to_string(),
            uuid: CONTROLLER_UUID.to_string(),
            is_admin: 1,
            is_reconnect: 0,
        };
        tx.send_message(hi_hdr, &hi_msg).await?;

        let (is_reconnect, hi_uuid, hi_sender) = match reader.read_frame().await? {
            InboundFrame::Local {
                header,
                message:
                    Message::Hi {
                        greeting,
                        uuid,
                        is_admin: 0,
                        is_reconnect,
                    },
            } if greeting == HI_GREETING_PASSIVE => (is_reconnect, uuid, header.sender),
            _ => return Err(invalid_handshake("dialed child replied with invalid HI")),
        };

        let child_uuid = allocate_or_report_child_uuid(
            &ctx,
            &tx,
            is_reconnect,
            &hi_uuid,
            &hi_sender,
            &peer_addr,
        )
        .await?;
        attach_child_peer(&ctx, child_uuid.clone(), peer_addr, reader, tx, writer_task);
        Ok(child_uuid)
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}
