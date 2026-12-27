pub mod backward;
#[cfg(feature = "file")]
pub mod file;
pub mod forward;
pub mod peer;
#[cfg(feature = "shell")]
pub mod shell;
pub mod socks5;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "ssh")]
pub mod ssh_tunnel;

use std::sync::Arc;

use undertow_protocol::{Header, Message};

use crate::context::NodeContext;

pub async fn dispatch_local(ctx: Arc<NodeContext>, header: Header, message: Message) {
    match message {
        Message::E2eKeyEstablish {
            ctrl_eph_pub,
            server_signature,
        } => {
            if !ctx.complete_e2e_handshake(ctrl_eph_pub, &server_signature) {
                ctx.force_disconnect_upstream();
            }
        }
        Message::MyMemo { memo } => {
            ctx.set_memo(memo);
        }
        Message::ListenReq { method, addr } => {
            peer::handle_listen_req(ctx, method, addr).await;
        }
        Message::ChildUuidRes { uuid } => {
            ctx.peers.complete_pending_uuid(uuid);
        }
        Message::ConnectStart { addr } => {
            peer::handle_connect_start(ctx, addr);
        }
        Message::ForwardTest { addr } => forward::handle_forward_test(ctx, addr),
        Message::ForwardStart { seq, addr } => forward::handle_forward_start(ctx, seq, addr),
        Message::ForwardData { seq, data } => {
            ctx.forward_mux.deliver_bounded(seq, data).await;
        }
        Message::ForwardFin { seq } => {
            ctx.forward_mux.close_remote(seq);
        }
        Message::BackwardTest { lport, rport } => {
            backward::handle_backward_test(ctx, lport, rport).await
        }
        Message::BackwardSeq { seq, rport } => backward::handle_backward_seq(ctx, seq, rport).await,
        Message::BackwardData { seq, data } => {
            ctx.backward_mux.deliver_bounded(seq, data).await;
        }
        #[cfg(feature = "shell")]
        Message::ShellReq { .. } => shell::handle_shell_req(ctx),
        #[cfg(feature = "shell")]
        Message::ShellCommand { command } => shell::handle_shell_command(&ctx, command),
        #[cfg(feature = "shell")]
        Message::ShellExit { .. } => shell::handle_shell_exit(&ctx),
        #[cfg(feature = "shell")]
        Message::ShellResize { cols, rows } => shell::handle_shell_resize(&ctx, cols, rows),
        #[cfg(not(feature = "shell"))]
        Message::ShellReq { .. } => {
            let _ = ctx.send_to_controller(&Message::ShellRes { ok: 0 }).await;
        }
        #[cfg(not(feature = "shell"))]
        Message::ShellCommand { .. } | Message::ShellExit { .. } | Message::ShellResize { .. } => {}

        #[cfg(feature = "ssh")]
        Message::SSHReq {
            method,
            addr,
            username,
            password,
            certificate,
        } => ssh::handle_ssh_req(ctx, method, addr, username, password, certificate),
        #[cfg(feature = "ssh")]
        Message::SSHCommand { command } => ssh::handle_ssh_command(&ctx, command),
        #[cfg(feature = "ssh")]
        Message::SSHExit { .. } => ssh::handle_ssh_exit(&ctx),
        #[cfg(feature = "ssh")]
        Message::SSHTunnelReq {
            method,
            addr,
            port,
            username,
            password,
            certificate,
        } => ssh_tunnel::handle_ssh_tunnel_req(
            ctx,
            method,
            addr,
            port,
            username,
            password,
            certificate,
        ),
        #[cfg(not(feature = "ssh"))]
        Message::SSHReq { .. } => {
            let _ = ctx.send_to_controller(&Message::SSHRes { ok: 0 }).await;
        }
        #[cfg(not(feature = "ssh"))]
        Message::SSHTunnelReq { .. } => {
            let _ = ctx
                .send_to_controller(&Message::SSHTunnelRes { ok: 0 })
                .await;
        }
        #[cfg(not(feature = "ssh"))]
        Message::SSHCommand { .. } | Message::SSHExit { .. } => {}

        Message::BackwardFin { seq } => {
            ctx.backward_mux.close_remote(seq);
            ctx.backward.unbind_seq(seq);
        }
        Message::BackwardStop { all, rport } => {
            backward::handle_backward_stop(ctx, all, rport).await
        }
        Message::SocksStart { username, password } => {
            socks5::handle_socks_start(ctx, username, password).await
        }
        Message::SocksTcpData { seq, data } => socks5::handle_socks_tcp_data(ctx, seq, data).await,
        Message::SocksTcpFin { seq } => {
            ctx.socks_tcp_mux.close_remote(seq);
            ctx.socks.remove_udp_session(seq);
        }
        Message::SocksUdpData { seq, data } => socks5::handle_socks_udp_data(ctx, seq, data),
        Message::UdpAssRes { seq, ok, addr } => socks5::handle_udp_ass_res(ctx, seq, ok, addr),

        #[cfg(feature = "file")]
        Message::FileStatReq {
            filename,
            file_size,
            slice_num,
            resume_offset,
        } => {
            file::handle_file_stat_req(
                ctx,
                header.sender,
                filename,
                file_size,
                slice_num,
                resume_offset,
            )
            .await
        }
        #[cfg(feature = "file")]
        Message::FileStatRes { ok, .. } => file::handle_file_stat_res(ctx, header.sender, ok),
        #[cfg(feature = "file")]
        Message::FileData { data } => file::handle_file_data(ctx, header.sender, data).await,
        #[cfg(feature = "file")]
        Message::FileErr { error } => file::handle_file_err(ctx, header.sender, error),
        #[cfg(feature = "file")]
        Message::FileDownReq {
            file_path,
            filename,
            resume_offset,
            resume_sha256,
        } => file::handle_file_down_req(ctx, file_path, filename, resume_offset, resume_sha256),
        #[cfg(not(feature = "file"))]
        Message::FileStatReq { .. } => {
            let _ = &header;
            let _ = ctx
                .send_to_controller(&Message::FileStatRes {
                    ok: 0,
                    resume_offset: 0,
                    resume_sha256: None,
                })
                .await;
        }
        #[cfg(not(feature = "file"))]
        Message::FileDownReq { .. } => {
            let _ = ctx
                .send_to_controller(&Message::FileDownRes { ok: 0 })
                .await;
        }
        #[cfg(not(feature = "file"))]
        Message::FileStatRes { .. } | Message::FileData { .. } | Message::FileErr { .. } => {}
        Message::UpstreamOffline { .. } => {
            ctx.reset_active_tunnels();
            ctx.broadcast_to_children(&Message::UpstreamOffline { ok: 1 })
                .await;
        }
        Message::UpstreamReonline { .. } => {
            crate::router::spawn_e2e_and_initial_announcements(ctx, true);
        }
        Message::Heartbeat { ping } => {
            ctx.record_heartbeat();
            let _ = ctx
                .send_to_controller(&Message::HeartbeatAck { pong: ping })
                .await;
        }
        Message::Shutdown { .. } => {
            ctx.trigger_shutdown();
        }
        _ => {}
    }
}
