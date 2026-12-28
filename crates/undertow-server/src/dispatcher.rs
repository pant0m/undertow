use std::sync::Arc;

use tracing::{debug, warn};
use undertow_core::generate_node_uuid;
use undertow_protocol::{Header, Message, CONTROLLER_UUID};

use crate::app::ControllerInner;
use crate::config::ControllerEvent;
use crate::security::MAX_CHILDREN_PER_NODE;
use crate::services::common::AckKind;
use crate::services::session::SessionKind;
use crate::services::{backward, file, session, socks};

pub(crate) async fn handle_inbound(inner: Arc<ControllerInner>, header: Header, message: Message) {
    let sender = header.sender.clone();
    match message {
        Message::E2eKeyAnnounce {
            node_eph_pub,
            node_identity_pub,
            signature,
        } => {
            inner.security.clear_node_e2e(&sender);
            let e2e_result = if let Some(fleet) = &inner.config.fleet_registry {
                let known_in_fleet = fleet.contains_uuid(&sender)
                    || fleet.uuid_for_pubkey(&node_identity_pub).is_some();
                if inner.config.require_cert || !inner.config.allow_legacy_psk || known_in_fleet {
                    fleet
                        .validate_e2e_node(&sender, &node_identity_pub)
                        .and_then(|_| {
                            inner.security.verify_and_prepare_e2e_domain(
                                &sender,
                                &undertow_protocol::fleet::e2e_domain_key(&node_identity_pub),
                                node_eph_pub,
                                node_identity_pub,
                                &signature,
                            )
                        })
                } else {
                    inner.security.verify_and_prepare_e2e(
                        &sender,
                        &inner.config.secret,
                        node_eph_pub,
                        node_identity_pub,
                        &signature,
                    )
                }
            } else {
                inner.security.verify_and_prepare_e2e(
                    &sender,
                    &inner.config.secret,
                    node_eph_pub,
                    node_identity_pub,
                    &signature,
                )
            };
            match e2e_result {
                Ok((cipher, ctrl_eph_pub, server_signature)) => {
                    let sent = inner
                        .send_to_node(
                            &sender,
                            &Message::E2eKeyEstablish {
                                ctrl_eph_pub,
                                server_signature,
                            },
                        )
                        .await
                        .is_ok();
                    if sent {
                        // Flush `E2eKeyEstablish` onto the wire before activating the E2E key so
                        // every subsequent `0x02` frame follows key installation on the peer.
                        if let Some((_route, tx)) = inner.route_and_sender(&sender) {
                            let _ = tx.flush().await;
                        }
                        inner.security.install_prepared_e2e(&sender, cipher);
                    }
                }
                Err(reason) => {
                    warn!(node = %sender, %reason, "rejected node E2E session announcement");
                    inner.notify_event(ControllerEvent::Warning(format!(
                        "Rejected node {sender}: {reason}"
                    )));
                    if !inner.roots.disconnect_root(&sender) {
                        let _ = inner
                            .send_to_node(&sender, &Message::Shutdown { ok: 1 })
                            .await;
                        let removed = inner.remove_node_cascade(&sender);
                        for (id_num, u) in removed {
                            crate::services::cleanup_node_services(&inner, &u).await;
                            inner.notify_event(ControllerEvent::NodeOffline { id_num, uuid: u });
                        }
                    }
                }
            }
        }
        Message::MyInfo {
            username,
            hostname,
            memo,
            os,
            arch,
            lan_ips,
            ..
        } => {
            // Bind strictly to authenticated `header.sender` so a node cannot overwrite another node's metadata.
            if inner.update_node_detail(&sender, username, hostname, memo, (os, arch, lan_ips)) {
                inner.bump_epoch();
                inner.notify_event(ControllerEvent::NodeDetailUpdated {
                    uuid: sender.clone(),
                });
            }
            crate::services::desired_tunnels::maybe_restore_for_node(inner.clone(), sender.clone());
            crate::services::desired_cascades::maybe_restore_for_node(inner.clone(), sender);
        }
        Message::ChildUuidReq { parent_uuid, ip } => {
            if inner.config.require_cert || !inner.config.allow_legacy_psk {
                warn!(%sender, "blocked legacy ChildUuidReq in cert-only fleet mode");
                return;
            }
            if parent_uuid != sender {
                warn!(%sender, %parent_uuid, "blocked spoofed ChildUuidReq with mismatched parent_uuid");
                return;
            }
            if inner.security.is_revoked(Some(&sender), None) {
                return;
            }
            if inner.topology_child_count(&sender) >= MAX_CHILDREN_PER_NODE {
                warn!(%sender, "blocked ChildUuidReq exceeding per-node child quota");
                return;
            }
            let child_uuid = generate_node_uuid();
            if let Some(id_num) = inner.add_child_node(&child_uuid, &ip, &parent_uuid) {
                inner.bump_epoch();
                if let Err(e) = inner
                    .send_to_node(
                        &parent_uuid,
                        &Message::ChildUuidRes {
                            uuid: child_uuid.clone(),
                        },
                    )
                    .await
                {
                    debug!(error = %e, "failed to send CHILDUUIDRES to parent");
                }
                inner.notify_event(ControllerEvent::NodeAdded {
                    id_num,
                    uuid: child_uuid,
                    parent_uuid,
                });
            }
        }
        Message::ListenRes { ok } => {
            inner.acks.complete(AckKind::Listen, &sender, ok == 1);
        }
        Message::ConnectDone { ok } => {
            inner.acks.complete(AckKind::Connect, &sender, ok == 1);
        }
        Message::SSHTunnelRes { ok } => {
            inner.acks.complete(AckKind::SshTunnel, &sender, ok == 1);
        }
        Message::ShellRes { ok } => {
            inner.acks.complete(AckKind::Shell, &sender, ok == 1);
        }
        Message::ShellResult { result } => {
            session::handle_session_output(&inner, SessionKind::Shell, &sender, result);
        }
        Message::ShellExit { .. } => {
            session::handle_session_exit(&inner, SessionKind::Shell, &sender);
        }
        Message::SSHRes { ok } => {
            inner.acks.complete(AckKind::Ssh, &sender, ok == 1);
        }
        Message::SSHResult { result } => {
            session::handle_session_output(&inner, SessionKind::Ssh, &sender, result);
        }
        Message::SSHExit { .. } => {
            session::handle_session_exit(&inner, SessionKind::Ssh, &sender);
        }
        Message::ForwardReady { ok } => {
            inner.acks.complete(AckKind::ForwardTest, &sender, ok == 1);
        }
        Message::SocksReady { ok } => {
            inner.acks.complete(AckKind::SocksReady, &sender, ok == 1);
        }
        Message::BackwardReady { ok } => {
            inner.acks.complete(AckKind::BackwardTest, &sender, ok == 1);
        }
        Message::ForwardData { seq, data } => {
            inner
                .forward_mux
                .deliver_from_bounded(seq, &sender, data)
                .await;
        }
        Message::ForwardFin { seq } => {
            if inner.forward_mux.close_remote_if_owned_by(seq, &sender) {
                inner.fin_tracker.peer_fin(seq);
            }
        }
        Message::SocksTcpData { seq, data } => {
            inner
                .socks_tcp_mux
                .deliver_from_bounded(seq, &sender, data)
                .await;
        }
        Message::SocksTcpFin { seq } => {
            if inner.socks.is_seq_owned_by(seq, &sender)
                || inner.socks_tcp_mux.is_owned_by(seq, &sender)
            {
                socks::handle_socks_tcp_fin(&inner, seq);
            }
        }
        Message::UdpAssStart { seq, source_addr } => {
            if inner.socks.is_seq_owned_by(seq, &sender) {
                socks::handle_udp_ass_start(inner.clone(), seq, source_addr);
            }
        }
        Message::SocksUdpData { seq, data } => {
            if inner.socks.is_seq_owned_by(seq, &sender) {
                socks::handle_socks_udp_data(&inner, seq, data);
            }
        }
        Message::BackwardStart { uuid, lport, rport } => {
            backward::handle_backward_start(inner.clone(), sender, uuid, lport, rport);
        }
        Message::BackwardData { seq, data } => {
            inner
                .backward_mux
                .deliver_from_bounded(seq, &sender, data)
                .await;
        }
        Message::BackwardFin { seq } => {
            if inner.backward_mux.close_remote_if_owned_by(seq, &sender) {
                inner.fin_tracker.peer_fin(seq);
                inner.backwards.unbind_seq(seq);
            }
        }
        Message::BackwardStopDone { all, uuid, rport } => {
            backward::handle_backward_stop_done(&inner, all, &uuid, &sender, &rport);
        }
        Message::FileStatReq {
            filename,
            file_size,
            slice_num,
            resume_offset,
        } => {
            file::handle_download_stat_req(
                inner.clone(),
                sender,
                filename,
                file_size,
                slice_num,
                resume_offset,
            )
            .await;
        }
        Message::FileStatRes {
            ok,
            resume_offset,
            resume_sha256,
        } => {
            file::handle_file_stat_res(&inner, &sender, ok, resume_offset, resume_sha256);
        }
        Message::FileData { data } => {
            file::handle_file_data(&inner, &sender, data).await;
        }
        Message::FileErr { .. } => {
            file::handle_file_err(&inner, &sender);
        }
        Message::FileDownRes { ok } => {
            file::handle_file_down_res(&inner, &sender, ok);
        }
        Message::NodeOffline { uuid } => {
            if uuid != sender && !inner.is_descendant_of(&uuid, &sender) {
                warn!(%sender, %uuid, "blocked cross-branch spoofed NodeOffline");
                return;
            }
            let removed = inner.remove_node_cascade(&uuid);
            for (id_num, u) in removed {
                inner.security.clear_node_e2e(&u);
                crate::services::cleanup_node_services(&inner, &u).await;
                inner.notify_event(ControllerEvent::NodeOffline { id_num, uuid: u });
            }
            inner.bump_epoch();
        }
        Message::NodeReonline {
            parent_uuid,
            uuid,
            ip,
        } => {
            if parent_uuid != sender
                || inner.security.is_revoked(Some(&uuid), None)
                || ((inner.config.require_cert || !inner.config.allow_legacy_psk)
                    && inner
                        .config
                        .fleet_registry
                        .as_ref()
                        .is_some_and(|f| !f.contains_uuid(&uuid)))
            {
                warn!(%sender, %parent_uuid, %uuid, "rejected unauthorized or revoked NodeReonline");
                return;
            }
            let is_root = parent_uuid == CONTROLLER_UUID;
            let id_opt = inner.reonline_node(&uuid, &ip, &parent_uuid, is_root);
            inner
                .desired_cascades
                .note_child_attached(&parent_uuid, &uuid, &ip);
            inner.rtt.record_reconnect(&uuid);
            inner.bump_epoch();
            if let Some(id_num) = id_opt {
                inner.notify_event(ControllerEvent::NodeReonline { id_num, uuid });
            }
        }
        Message::HeartbeatAck { pong } => {
            if let Some(root_uuid) = inner.root_for_node(&sender) {
                inner.roots.touch_rx(&root_uuid);
            }
            if inner.rtt.record_pong(&sender, pong) {
                inner.bump_epoch();
            }
        }
        Message::Heartbeat { .. } => {
            if let Some(root_uuid) = inner.root_for_node(&sender) {
                inner.roots.touch_rx(&root_uuid);
            }
        }
        Message::UpstreamOffline { .. }
        | Message::UpstreamReonline { .. }
        | Message::Shutdown { .. } => {}
        Message::Unsupported { message_type, .. } => {
            debug!(message_type, "controller ignoring unsupported message type");
        }
        _ => {}
    }
}
