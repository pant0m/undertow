use std::sync::Arc;
use std::time::Duration;

use tokio::io::ReadHalf;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use undertow_core::generate_node_uuid;
use undertow_protocol::{
    msg_type, Header, InboundFrame, Message, CONTROLLER_UUID, HI_GREETING_ACTIVE,
    HI_GREETING_PASSIVE, TEMP_ROUTE, TEMP_UUID,
};
use undertow_transport::channel::{FrameReader, FrameSender};
use undertow_transport::BoxStream;
use undertow_transport::TransportError;

use crate::app::ControllerInner;
use crate::config::{ControllerEvent, ControllerMode};
use crate::dispatcher;
use crate::services;

const ROOT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

struct RootLink {
    reader: FrameReader<ReadHalf<BoxStream>>,
    tx: FrameSender,
    writer_task: JoinHandle<Result<(), TransportError>>,
    node_uuid: String,
    node_ip: String,
}

pub async fn run_root_supervisor(
    inner: Arc<ControllerInner>,
    passive_listener: Option<TcpListener>,
) {
    let mut shutdown_rx = inner.shutdown_rx.clone();
    let listener_ref = passive_listener.as_ref();
    let mut had_previous_link = false;

    loop {
        if inner.is_shutdown() {
            break;
        }

        let attempt: Result<RootLink, TransportError> = match &inner.config.mode {
            ControllerMode::Passive { .. } => {
                if let Some(l) = listener_ref {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        r = establish_passive_link(&inner, l) => r,
                    }
                } else {
                    Err(TransportError::ChannelClosed)
                }
            }
            ControllerMode::Active { connect } => {
                let res = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    r = establish_active_link(&inner, connect) => r,
                };
                match res {
                    Ok(link) => Ok(link),
                    Err(e) => {
                        debug!(error = %e, "active root connect attempt failed");
                        let dur = if had_previous_link {
                            Duration::from_secs(inner.config.reconnect_interval_secs.max(1))
                        } else {
                            Duration::from_millis(300)
                        };
                        tokio::select! {
                            _ = tokio::time::sleep(dur) => {}
                            _ = shutdown_rx.changed() => break,
                        }
                        continue;
                    }
                }
            }
        };

        let RootLink {
            mut reader,
            tx,
            writer_task,
            node_uuid,
            node_ip,
        } = match attempt {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "root link establishment failed");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    _ = shutdown_rx.changed() => break,
                }
                continue;
            }
        };

        let id_num = inner.upsert_root_node(&node_uuid, &node_ip);
        inner.register_root_link(&tx, &node_uuid);
        inner.notify_event(ControllerEvent::RootOnline {
            uuid: node_uuid.clone(),
            id_num,
            reconnect: had_previous_link,
        });
        info!(uuid = %node_uuid, id_num, reconnect = had_previous_link, "root link established");
        had_previous_link = true;

        let mut link_drop_rx = inner.link_drop_tx.subscribe();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                _ = link_drop_rx.changed() => break,
                frame = reader.read_frame() => {
                    match frame {
                        Ok(InboundFrame::Local { header, message }) => {
                            dispatcher::handle_inbound(inner.clone(), header, message).await;
                        }
                        Ok(InboundFrame::Forward { .. }) => {}
                        Err(e) => {
                            debug!(error = %e, "controller upstream reader terminated");
                            break;
                        }
                    }
                }
            }
            if inner.is_shutdown() {
                break;
            }
        }

        writer_task.abort();
        tx.abort_writer();
        inner.clear_root_link(&node_uuid);
        services::cleanup_all_services(&inner).await;
        inner.notify_event(ControllerEvent::RootOffline {
            uuid: Some(node_uuid.clone()),
        });
        warn!(uuid = %node_uuid, "root link dropped");

        if inner.is_shutdown() || !inner.config.root_reconnect {
            break;
        }
        if matches!(inner.config.mode, ControllerMode::Active { .. }) {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                _ = shutdown_rx.changed() => break,
            }
        }
    }

    inner.clear_root_link("");
    services::cleanup_all_services(&inner).await;
    let _ = inner.shutdown_tx.send_replace(true);
}

async fn establish_active_link(
    inner: &Arc<ControllerInner>,
    connect_addr: &str,
) -> Result<RootLink, TransportError> {
    timeout(ROOT_HANDSHAKE_TIMEOUT, async {
        let (mut reader, tx, writer_task) = inner
            .endpoint
            .connect(connect_addr, CONTROLLER_UUID, None)
            .await?;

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
            _ => {
                writer_task.abort();
                tx.abort_writer();
                return Err(invalid_root(
                    "target node did not reply with valid passive HI",
                ));
            }
        };

        let node_uuid = if is_reconnect == 0 {
            let new_id = generate_node_uuid();
            let u_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::UUID, TEMP_ROUTE)?;
            tx.send_message(
                u_hdr,
                &Message::Uuid {
                    uuid: new_id.clone(),
                },
            )
            .await?;
            new_id
        } else if hi_uuid.len() == 10 && hi_uuid != TEMP_UUID {
            hi_uuid
        } else {
            hi_sender
        };

        reader.set_local_uuid(CONTROLLER_UUID);
        Ok(RootLink {
            reader,
            tx,
            writer_task,
            node_uuid,
            node_ip: connect_addr.to_string(),
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn establish_passive_link(
    inner: &Arc<ControllerInner>,
    listener: &TcpListener,
) -> Result<RootLink, TransportError> {
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let attempt = timeout(ROOT_HANDSHAKE_TIMEOUT, async {
            let (mut reader, tx, writer_task) =
                inner.endpoint.accept(tcp, CONTROLLER_UUID, None).await?;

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
                _ => {
                    writer_task.abort();
                    tx.abort_writer();
                    return Err(invalid_root("incoming node did not send valid active HI"));
                }
            };

            let hi_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::HI, TEMP_ROUTE)?;
            let hi_msg = Message::Hi {
                greeting: HI_GREETING_PASSIVE.to_string(),
                uuid: CONTROLLER_UUID.to_string(),
                is_admin: 1,
                is_reconnect: 0,
            };
            tx.send_message(hi_hdr, &hi_msg).await?;

            let node_uuid = if is_reconnect == 0 {
                let new_id = generate_node_uuid();
                let u_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::UUID, TEMP_ROUTE)?;
                tx.send_message(
                    u_hdr,
                    &Message::Uuid {
                        uuid: new_id.clone(),
                    },
                )
                .await?;
                new_id
            } else if hi_uuid.len() == 10 && hi_uuid != TEMP_UUID {
                hi_uuid
            } else {
                hi_sender
            };

            reader.set_local_uuid(CONTROLLER_UUID);
            Ok(RootLink {
                reader,
                tx,
                writer_task,
                node_uuid,
                node_ip: peer_addr.to_string(),
            })
        })
        .await;

        match attempt {
            Ok(Ok(link)) => return Ok(link),
            Ok(Err(e)) => {
                debug!(error = %e, "rejected invalid incoming root node candidate");
                continue;
            }
            Err(_) => continue,
        }
    }
}

fn invalid_root(msg: &str) -> TransportError {
    TransportError::WebSocketUpgrade(format!("controller root handshake failed: {msg}"))
}
