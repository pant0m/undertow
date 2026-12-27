use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::ReadHalf;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use undertow_core::generate_node_uuid;
use undertow_protocol::{
    msg_type, Header, InboundFrame, Message, CONTROLLER_UUID, HI_GREETING_ACTIVE,
    HI_GREETING_PASSIVE, TEMP_ROUTE, TEMP_UUID,
};
use undertow_transport::channel::{FrameReader, FrameSender};
use undertow_transport::endpoint::EndpointConfig;
use undertow_transport::listener::{AcceptedConn, TransportListener};
use undertow_transport::{BoxStream, TransportError};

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
    is_reconnect: bool,
}

pub(crate) async fn run_root_supervisor(
    inner: Arc<ControllerInner>,
    passive_listener: Option<TransportListener>,
) {
    match inner.config.mode.clone() {
        ControllerMode::Passive { .. } => {
            if let Some(listener) = passive_listener {
                run_passive_multiroot_listener(inner.clone(), listener).await;
            }
        }
        ControllerMode::Active { connect } => {
            run_active_target_supervisor(inner.clone(), connect).await;
        }
        ControllerMode::ActiveList { connects } => {
            let mut handles = Vec::with_capacity(connects.len());
            for target in connects {
                let target_inner = inner.clone();
                handles.push(tokio::spawn(async move {
                    run_active_target_supervisor(target_inner, target).await;
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        }
        ControllerMode::Standby => {
            let mut shutdown_rx = inner.subscribe_shutdown();
            while !inner.is_shutdown() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    inner.listeners.stop_all_and_wait().await;
    inner.roots.disconnect_all();
    for root_uuid in inner.topology_root_uuids() {
        inner.clear_root_subtree(&root_uuid).await;
    }
    services::cleanup_all_services(&inner).await;
    inner.mark_shutdown_complete();
}

async fn run_passive_multiroot_listener(inner: Arc<ControllerInner>, listener: TransportListener) {
    let (_tx, rx) = tokio::sync::watch::channel(false);
    run_managed_passive_listener(inner.clone(), listener, inner.endpoint.clone(), rx).await;
}

pub(crate) async fn run_managed_passive_listener(
    inner: Arc<ControllerInner>,
    listener: TransportListener,
    endpoint: EndpointConfig,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let sem = inner.roots.handshake_semaphore();
    let mut base_ep = endpoint;
    if base_ep.wire_mode == undertow_transport::endpoint::WireMode::Ws {
        base_ep.http_get_hook = Some(inner.bootstrap_dl.http_get_hook());
    }

    loop {
        if inner.is_shutdown() || *stop_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            _ = shutdown_rx.changed() => break,
            res = listener.accept() => res,
        };
        let conn = match accepted {
            Ok(v) => v,
            Err(e) => {
                debug!(error = %e, "passive root listener accept error");
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    _ = shutdown_rx.changed() => break,
                }
                continue;
            }
        };

        let peer_addr = conn.peer_addr();
        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let conn_inner = inner.clone();
        let ep = base_ep.clone();
        tokio::spawn(async move {
            let hs = handshake_passive_conn(&conn_inner, &ep, conn, peer_addr).await;
            drop(permit);
            match hs {
                Ok(link) => {
                    let (_tx, never_stop) = tokio::sync::watch::channel(false);
                    let _ = activate_and_serve_root(conn_inner, link, false, never_stop).await;
                }
                Err(TransportError::HttpHookServed) => {}
                Err(e) => {
                    debug!(%peer_addr, error = %e, "rejected invalid incoming root node candidate");
                }
            }
        });
    }
    drop(listener);
}

async fn run_active_target_supervisor(inner: Arc<ControllerInner>, connect_addr: String) {
    let ep = inner.endpoint_for_target(Some(&connect_addr));
    let (_tx, rx) = tokio::sync::watch::channel(false);
    run_managed_active_dial(inner, connect_addr, ep, rx).await;
}

pub(crate) async fn run_managed_active_dial(
    inner: Arc<ControllerInner>,
    connect_addr: String,
    endpoint: EndpointConfig,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let mut had_previous_link = false;

    loop {
        if inner.is_shutdown() || *stop_rx.borrow() {
            break;
        }

        let attempt = tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            _ = shutdown_rx.changed() => break,
            r = establish_active_link(&inner, &endpoint, &connect_addr) => r,
        };

        let link = match attempt {
            Ok(v) => v,
            Err(e) => {
                debug!(target = %connect_addr, error = %e, "active root connect attempt failed");
                let dur = if had_previous_link {
                    Duration::from_secs(inner.config.reconnect_interval_secs.max(1))
                } else {
                    Duration::from_millis(300)
                };
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(dur) => {}
                    _ = shutdown_rx.changed() => break,
                }
                continue;
            }
        };

        let was_prev = had_previous_link;
        had_previous_link = true;
        // Pass stop_rx directly into activate_and_serve_root (P0-03) so deleting an active dial
        // terminates reader_task, writer_task, root registration, and subtree cleanly before exit!
        activate_and_serve_root(inner.clone(), link, was_prev, stop_rx.clone()).await;

        if inner.is_shutdown() || *stop_rx.borrow() || !inner.config.root_reconnect {
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
            _ = shutdown_rx.changed() => break,
        }
    }
}

async fn activate_and_serve_root(
    inner: Arc<ControllerInner>,
    link: RootLink,
    had_previous_link: bool,
    mut dial_stop_rx: tokio::sync::watch::Receiver<bool>,
) -> bool {
    let RootLink {
        mut reader,
        tx,
        writer_task,
        node_uuid,
        node_ip,
        is_reconnect,
    } = link;

    if inner
        .security
        .is_revoked(Some(&node_uuid), reader.peer_identity_pub().as_ref())
    {
        warn!(uuid = %node_uuid, "rejected revoked root node connection");
        writer_task.abort();
        tx.abort_writer();
        return false;
    }

    let preempted = inner.roots.preempt(&node_uuid).is_some();
    if preempted {
        inner.clear_root_subtree(&node_uuid).await;
    }

    let conn_id = inner.roots.next_conn_id();
    inner.roots.install(
        node_uuid.clone(),
        conn_id,
        tx.clone(),
        writer_task.abort_handle(),
    );
    let id_num = inner.upsert_root_node(&node_uuid, &node_ip);
    inner.mark_root_online();

    let reconnect_flag = is_reconnect || had_previous_link || preempted;
    if reconnect_flag {
        inner.rtt.record_reconnect(&node_uuid);
    }
    inner.notify_event(ControllerEvent::RootOnline {
        uuid: node_uuid.clone(),
        id_num,
        reconnect: reconnect_flag,
    });
    info!(
        uuid = %node_uuid,
        id_num,
        conn_id,
        reconnect = reconnect_flag,
        "root link established"
    );
    inner.audit_event(
        crate::audit::AuditEvent::new(
            if reconnect_flag {
                crate::audit::AuditAction::NodeReonline
            } else {
                crate::audit::AuditAction::NodeOnline
            },
            crate::audit::AuditOutcome::Success,
        )
        .with_subject(node_uuid.clone()),
    );

    let reader_inner = inner.clone();
    let reader_uuid = node_uuid.clone();
    let reader_tx = tx.clone();
    let reader_task = tokio::spawn(async move {
        let mut shutdown_rx = reader_inner.subscribe_shutdown();
        let mut link_drop_rx = reader_inner.subscribe_link_drop();
        loop {
            if *dial_stop_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = dial_stop_rx.changed() => break,
                _ = shutdown_rx.changed() => break,
                _ = link_drop_rx.changed() => break,
                frame = reader.read_frame() => {
                    match frame {
                        Ok(InboundFrame::Local { header, message }) => {
                            reader_inner.roots.touch_rx(&reader_uuid);
                            dispatcher::handle_inbound(reader_inner.clone(), header, message).await;
                        }
                        Ok(InboundFrame::Forward { .. }) => {
                            reader_inner.roots.touch_rx(&reader_uuid);
                        }
                        Err(e) => {
                            debug!(uuid = %reader_uuid, error = %e, "controller root reader terminated");
                            break;
                        }
                    }
                }
            }
            if reader_inner.is_shutdown() {
                break;
            }
        }
        writer_task.abort();
        reader_tx.abort_writer();
    });

    inner
        .roots
        .attach_reader_abort(&node_uuid, conn_id, reader_task.abort_handle());
    let _ = reader_task.await;

    if let Some((_, now_empty)) = inner.roots.remove_if_conn(&node_uuid, conn_id) {
        if now_empty {
            inner.set_root_online_state(false);
        }
        inner.clear_root_subtree(&node_uuid).await;
        inner.notify_event(ControllerEvent::RootOffline {
            uuid: Some(node_uuid.clone()),
        });
        warn!(uuid = %node_uuid, conn_id, "root link dropped");
        inner.audit_event(
            crate::audit::AuditEvent::new(
                crate::audit::AuditAction::NodeOffline,
                crate::audit::AuditOutcome::Success,
            )
            .with_subject(node_uuid.clone()),
        );

        if now_empty
            && !inner.config.root_reconnect
            && matches!(inner.config.mode, ControllerMode::Passive { .. })
        {
            inner.request_shutdown();
        }
        true
    } else {
        false
    }
}

fn resolve_enrolled_node_uuid(
    inner: &ControllerInner,
    reader: &FrameReader<ReadHalf<BoxStream>>,
    is_reconnect: u16,
    hi_uuid: &str,
) -> Result<Option<String>, TransportError> {
    let Some(fleet) = &inner.config.fleet_registry else {
        if inner.config.require_cert || !inner.config.allow_legacy_psk {
            return Err(invalid_root("legacy PSK node rejected by fleet policy"));
        }
        return Ok(None);
    };
    tracing::debug!(has_peer_cert = reader.peer_cert().is_some(), is_reconnect, %hi_uuid, "resolve_enrolled_node_uuid");
    if let Some(cert) = reader.peer_cert() {
        cert.require_scope("relay")
            .map_err(|_| invalid_root("presented certificate lacks relay scope"))?;
        let pk = reader.peer_identity_pub().unwrap_or(cert.ed25519_pub);
        let enrolled = fleet
            .uuid_for_pubkey(&pk)
            .ok_or_else(|| invalid_root("node certificate public key is not enrolled"))?;
        if cert.uuid != enrolled {
            return Err(invalid_root("certificate UUID does not match registry"));
        }
        if is_reconnect != 0 && hi_uuid.len() == 10 && hi_uuid != TEMP_UUID && hi_uuid != enrolled {
            return Err(invalid_root(
                "HI UUID does not match enrolled certificate UUID",
            ));
        }
        return Ok(Some(enrolled));
    }

    if inner.config.require_cert || !inner.config.allow_legacy_psk {
        return Err(invalid_root("certificate required for node link"));
    }
    if hi_uuid.len() == 10 && hi_uuid != TEMP_UUID && fleet.contains_uuid(hi_uuid) {
        return Err(invalid_root(
            "enrolled node UUID cannot be claimed via legacy PSK handshake",
        ));
    }
    Ok(None)
}

async fn establish_active_link(
    inner: &Arc<ControllerInner>,
    ep: &EndpointConfig,
    connect_addr: &str,
) -> Result<RootLink, TransportError> {
    timeout(ROOT_HANDSHAKE_TIMEOUT, async {
        let (mut reader, tx, writer_task) = ep.connect(connect_addr, CONTROLLER_UUID, None).await?;
        if inner
            .security
            .is_revoked(None, reader.peer_identity_pub().as_ref())
        {
            writer_task.abort();
            tx.abort_writer();
            return Err(TransportError::PeerIdentityRejected);
        }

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

        let enrolled = resolve_enrolled_node_uuid(inner, &reader, is_reconnect, &hi_uuid)?;
        let node_uuid = if let Some(u) = enrolled {
            if is_reconnect == 0 {
                let u_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::UUID, TEMP_ROUTE)?;
                tx.send_message(u_hdr, &Message::Uuid { uuid: u.clone() })
                    .await?;
            }
            u
        } else if is_reconnect == 0 {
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

        if inner.security.is_revoked(Some(&node_uuid), None) {
            writer_task.abort();
            tx.abort_writer();
            return Err(TransportError::PeerIdentityRejected);
        }

        reader.set_local_uuid(CONTROLLER_UUID);
        Ok(RootLink {
            reader,
            tx,
            writer_task,
            node_uuid,
            node_ip: connect_addr.to_string(),
            is_reconnect: is_reconnect != 0,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn handshake_passive_conn(
    inner: &Arc<ControllerInner>,
    endpoint: &EndpointConfig,
    conn: AcceptedConn,
    peer_addr: SocketAddr,
) -> Result<RootLink, TransportError> {
    timeout(ROOT_HANDSHAKE_TIMEOUT, async {
        let (mut reader, tx, writer_task) = endpoint
            .accept_conn(conn, CONTROLLER_UUID, None)
            .await?;

        if inner
            .security
            .is_revoked(None, reader.peer_identity_pub().as_ref())
        {
            writer_task.abort();
            tx.abort_writer();
            return Err(TransportError::PeerIdentityRejected);
        }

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

        let enrolled = resolve_enrolled_node_uuid(inner, &reader, is_reconnect, &hi_uuid)?;

        let hi_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::HI, TEMP_ROUTE)?;
        let hi_msg = Message::Hi {
            greeting: HI_GREETING_PASSIVE.to_string(),
            uuid: CONTROLLER_UUID.to_string(),
            is_admin: 1,
            is_reconnect: 0,
        };
        tx.send_message(hi_hdr, &hi_msg).await?;

        let node_uuid = if let Some(u) = enrolled {
            if is_reconnect == 0 {
                let u_hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, msg_type::UUID, TEMP_ROUTE)?;
                tx.send_message(u_hdr, &Message::Uuid { uuid: u.clone() })
                    .await?;
            }
            u
        } else if is_reconnect == 0 {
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

        if inner.security.is_revoked(Some(&node_uuid), None) {
            writer_task.abort();
            tx.abort_writer();
            return Err(TransportError::PeerIdentityRejected);
        }

        reader.set_local_uuid(CONTROLLER_UUID);
        Ok(RootLink {
            reader,
            tx,
            writer_task,
            node_uuid,
            node_ip: peer_addr.to_string(),
            is_reconnect: is_reconnect != 0,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

fn invalid_root(msg: &str) -> TransportError {
    TransportError::WebSocketUpgrade(format!("controller root handshake failed: {msg}"))
}
