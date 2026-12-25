use std::sync::Arc;

use bytes::Bytes;
use tracing::debug;
use undertow_core::generate_node_uuid;
use undertow_protocol::{Header, Message, CONTROLLER_UUID, TEMP_UUID};

use crate::app::ControllerInner;
use crate::config::ControllerEvent;
use crate::services::session::SessionKind;
use crate::services::{backward, file, session, socks};

pub async fn handle_inbound(inner: Arc<ControllerInner>, header: Header, message: Message) {
    let sender = header.sender.clone();
    match message {
        Message::MyInfo {
            uuid,
            username,
            hostname,
            memo,
        } => {
            let target = if uuid.len() == 10 && uuid != TEMP_UUID {
                uuid
            } else {
                sender
            };
            let ok = inner
                .topology
                .write()
                .unwrap()
                .update_detail(&target, username, hostname, memo);
            if ok {
                inner.bump_epoch();
                inner.notify_event(ControllerEvent::NodeDetailUpdated { uuid: target });
            }
        }
        Message::ChildUuidReq { parent_uuid, ip } => {
            let child_uuid = generate_node_uuid();
            let added = {
                let mut topo = inner.topology.write().unwrap();
                topo.add_node(&child_uuid, &ip, &parent_uuid, false)
                    .map(|id| (id, parent_uuid.clone()))
            };
            if let Some((id_num, parent)) = added {
                inner.bump_epoch();
                if let Err(e) = inner
                    .send_to_node(
                        &parent,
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
                    parent_uuid: parent,
                });
            }
        }
        Message::ListenRes { ok } => {
            inner.listen_acks.complete(&sender, ok == 1);
        }
        Message::ConnectDone { ok } => {
            inner.connect_acks.complete(&sender, ok == 1);
        }
        Message::SSHTunnelRes { ok } => {
            inner.sshtunnel_acks.complete(&sender, ok == 1);
        }
        Message::ShellRes { ok } => {
            inner.shell_acks.complete(&sender, ok == 1);
        }
        Message::ShellResult { result } => {
            session::handle_session_output(&inner, SessionKind::Shell, &sender, result);
        }
        Message::ShellExit { .. } => {
            session::handle_session_exit(&inner, SessionKind::Shell, &sender);
        }
        Message::SSHRes { ok } => {
            inner.ssh_acks.complete(&sender, ok == 1);
        }
        Message::SSHResult { result } => {
            session::handle_session_output(&inner, SessionKind::Ssh, &sender, result);
        }
        Message::SSHExit { .. } => {
            session::handle_session_exit(&inner, SessionKind::Ssh, &sender);
        }
        Message::ForwardReady { ok } => {
            inner.forward_test_acks.complete(&sender, ok == 1);
        }
        Message::SocksReady { ok } => {
            inner.socks_ready_acks.complete(&sender, ok == 1);
        }
        Message::BackwardReady { ok } => {
            inner.backward_test_acks.complete(&sender, ok == 1);
        }
        Message::ForwardData { seq, data } => {
            inner.forward_mux.try_deliver(seq, Bytes::from(data));
        }
        Message::ForwardFin { seq } => {
            inner.fin_tracker.peer_fin(seq);
            inner.forward_mux.remove(seq);
        }
        Message::SocksTcpData { seq, data } => {
            inner.socks_tcp_mux.try_deliver(seq, Bytes::from(data));
        }
        Message::SocksTcpFin { seq } => {
            socks::handle_socks_tcp_fin(&inner, seq);
        }
        Message::UdpAssStart { seq, source_addr } => {
            socks::handle_udp_ass_start(inner.clone(), seq, source_addr);
        }
        Message::SocksUdpData { seq, data } => {
            socks::handle_socks_udp_data(&inner, seq, data);
        }
        Message::BackwardStart { uuid, lport, rport } => {
            backward::handle_backward_start(inner.clone(), sender, uuid, lport, rport);
        }
        Message::BackwardData { seq, data } => {
            inner.backward_mux.try_deliver(seq, Bytes::from(data));
        }
        Message::BackwardFin { seq } => {
            inner.fin_tracker.peer_fin(seq);
            inner.backward_mux.remove(seq);
            inner.backward_seq_rport.lock().unwrap().remove(&seq);
        }
        Message::BackwardStopDone { all, uuid, rport } => {
            backward::handle_backward_stop_done(&inner, all, &uuid, &sender, &rport);
        }
        Message::FileStatReq {
            filename,
            file_size,
            slice_num,
        } => {
            file::handle_download_stat_req(inner.clone(), sender, filename, file_size, slice_num)
                .await;
        }
        Message::FileStatRes { ok } => {
            file::handle_file_stat_res(&inner, &sender, ok);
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
            let removed = { inner.topology.write().unwrap().remove_node_cascade(&uuid) };
            for (id_num, u) in removed {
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
            let is_root = parent_uuid == CONTROLLER_UUID;
            let id_opt = {
                inner
                    .topology
                    .write()
                    .unwrap()
                    .reonline_node(&uuid, &ip, &parent_uuid, is_root)
            };
            inner.bump_epoch();
            if let Some(id_num) = id_opt {
                inner.notify_event(ControllerEvent::NodeReonline { id_num, uuid });
            }
        }
        Message::UpstreamOffline { .. }
        | Message::UpstreamReonline { .. }
        | Message::Heartbeat { .. }
        | Message::Shutdown { .. } => {}
        Message::Unsupported { message_type, .. } => {
            debug!(message_type, "controller ignoring unsupported message type");
        }
        _ => {}
    }
}
