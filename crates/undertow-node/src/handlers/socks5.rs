use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};
use undertow_protocol::socks5::{
    self, SocksAddr, AUTH_NO_ACCEPTABLE, AUTH_NO_AUTH, AUTH_USERPASS, CMD_CONNECT,
    CMD_UDP_ASSOCIATE, REP_GENERAL_FAILURE, REP_HOST_UNREACHABLE, REP_SUCCEEDED, SOCKS5_VERSION,
    USERPASS_VERSION,
};
use undertow_protocol::Message;

use crate::context::NodeContext;

const HANDSHAKE_STEP_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_BUF_SIZE: usize = 20_480;

const SOCKS5_HOST_UNREACHABLE: [u8; 10] = socks5::encode_reply_unspecified(REP_HOST_UNREACHABLE);
const SOCKS5_GENERAL_ERROR: [u8; 10] = socks5::encode_reply_unspecified(REP_GENERAL_FAILURE);
const SOCKS5_OK_UNSPECIFIED: [u8; 10] = socks5::encode_reply_unspecified(REP_SUCCEEDED);

pub async fn handle_socks_start(ctx: Arc<NodeContext>, username: String, password: String) {
    ctx.socks.reset_with_credentials(username, password);
    ctx.socks_tcp_mux.clear_all();
    let _ = ctx.send_to_controller(&Message::SocksReady { ok: 1 }).await;
}

pub async fn handle_socks_tcp_data(ctx: Arc<NodeContext>, seq: u64, data: Bytes) {
    if ctx.socks_tcp_mux.contains(seq) {
        ctx.socks_tcp_mux.deliver_bounded(seq, data).await;
        return;
    }
    let rx = ctx.socks_tcp_mux.register_stream(seq, ctx.uuid(), 1024);
    tokio::spawn(run_socks_session(ctx, seq, data, rx));
}

pub fn handle_socks_udp_data(ctx: Arc<NodeContext>, seq: u64, data: Bytes) {
    if let Some(tx) = ctx.socks.udp_sender(seq) {
        let _ = tx.try_send(data);
    }
}

pub fn handle_udp_ass_res(ctx: Arc<NodeContext>, seq: u64, ok: u16, addr: String) {
    ctx.socks
        .complete_udp_ready(seq, if ok == 1 { Some(addr) } else { None });
}

struct StepReader {
    buf: BytesMut,
    rx: mpsc::Receiver<Bytes>,
}

impl StepReader {
    async fn ensure(&mut self, n: usize) -> Result<(), ()> {
        while self.buf.len() < n {
            let deadline = Instant::now() + HANDSHAKE_STEP_TIMEOUT;
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(chunk)) => self.buf.extend_from_slice(&chunk),
                _ => return Err(()),
            }
        }
        Ok(())
    }

    async fn take_exact(&mut self, n: usize) -> Result<Vec<u8>, ()> {
        self.ensure(n).await?;
        Ok(self.buf.split_to(n).to_vec())
    }
}

async fn send_socks_tcp_bytes(ctx: &NodeContext, seq: u64, data: impl Into<Bytes>) -> bool {
    ctx.send_to_controller(&Message::SocksTcpData {
        seq,
        data: data.into(),
    })
    .await
    .is_ok()
}

async fn run_socks_session(
    ctx: Arc<NodeContext>,
    seq: u64,
    first_data: Bytes,
    rx: mpsc::Receiver<Bytes>,
) {
    let mut reader = StepReader {
        buf: BytesMut::from(&first_data[..]),
        rx,
    };

    // 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
    let head = match reader.take_exact(2).await {
        Ok(h) if h[0] == SOCKS5_VERSION => h,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, vec![SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let n_methods = head[1] as usize;
    if n_methods == 0 || n_methods > 64 {
        send_socks_tcp_bytes(&ctx, seq, vec![SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await;
        finish_session(&ctx, seq).await;
        return;
    }
    let methods = match reader.take_exact(n_methods).await {
        Ok(m) => m,
        Err(_) => {
            finish_session(&ctx, seq).await;
            return;
        }
    };

    let (username, password) = ctx.socks.credentials();
    let has_creds = !username.is_empty() || !password.is_empty();
    let auth_method: u8 = if has_creds {
        if methods.contains(&AUTH_USERPASS) {
            AUTH_USERPASS
        } else {
            send_socks_tcp_bytes(&ctx, seq, vec![SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    } else if methods.contains(&AUTH_NO_AUTH) {
        AUTH_NO_AUTH
    } else {
        send_socks_tcp_bytes(&ctx, seq, vec![SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await;
        finish_session(&ctx, seq).await;
        return;
    };

    if !send_socks_tcp_bytes(&ctx, seq, vec![SOCKS5_VERSION, auth_method]).await {
        finish_session(&ctx, seq).await;
        return;
    }

    if auth_method == AUTH_USERPASS {
        // RFC 1929: VER(1) ULEN(1) USER PASS_LEN(1) PASS
        let hdr = match reader.take_exact(2).await {
            Ok(h) if h[0] == USERPASS_VERSION => h,
            _ => {
                send_socks_tcp_bytes(&ctx, seq, vec![USERPASS_VERSION, 0x01]).await;
                finish_session(&ctx, seq).await;
                return;
            }
        };
        let ulen = hdr[1] as usize;
        let uname = match reader.take_exact(ulen).await {
            Ok(u) => u,
            Err(_) => {
                finish_session(&ctx, seq).await;
                return;
            }
        };
        let plen_b = match reader.take_exact(1).await {
            Ok(p) => p,
            Err(_) => {
                finish_session(&ctx, seq).await;
                return;
            }
        };
        let plen = plen_b[0] as usize;
        let pass = match reader.take_exact(plen).await {
            Ok(p) => p,
            Err(_) => {
                finish_session(&ctx, seq).await;
                return;
            }
        };
        if uname == username.as_bytes() && pass == password.as_bytes() {
            if !send_socks_tcp_bytes(&ctx, seq, vec![USERPASS_VERSION, REP_SUCCEEDED]).await {
                finish_session(&ctx, seq).await;
                return;
            }
        } else {
            send_socks_tcp_bytes(&ctx, seq, vec![USERPASS_VERSION, 0x01]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    }

    // 2. Request: VER CMD RSV ATYP ...
    let req_head = match reader.take_exact(4).await {
        Ok(h) if h[0] == SOCKS5_VERSION => h,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_HOST_UNREACHABLE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let cmd = req_head[1];
    let atyp = req_head[3];
    let mut raw_addr = Vec::with_capacity(32);
    raw_addr.push(atyp);
    match socks5::fixed_tail_len_for_atyp(atyp) {
        Ok(Some(tail_len)) => match reader.take_exact(tail_len).await {
            Ok(b) => raw_addr.extend_from_slice(&b),
            Err(_) => {
                finish_session(&ctx, seq).await;
                return;
            }
        },
        Ok(None) => {
            let dlen = match reader.take_exact(1).await {
                Ok(b) => b[0] as usize,
                Err(_) => {
                    finish_session(&ctx, seq).await;
                    return;
                }
            };
            raw_addr.push(dlen as u8);
            match reader.take_exact(dlen + 2).await {
                Ok(b) => raw_addr.extend_from_slice(&b),
                Err(_) => {
                    finish_session(&ctx, seq).await;
                    return;
                }
            }
        }
        Err(_) => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_HOST_UNREACHABLE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    }
    let target = match SocksAddr::decode_from(&raw_addr) {
        Ok((addr, _)) => addr,
        Err(_) => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_HOST_UNREACHABLE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };

    match cmd {
        CMD_CONNECT => run_tcp_connect(ctx, seq, target, reader).await,
        CMD_UDP_ASSOCIATE => run_udp_associate(ctx, seq, target, reader).await,
        _ => {
            // BIND (0x02) and unknown commands are rejected per RFC 1928 command subset.
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_HOST_UNREACHABLE.to_vec()).await;
            finish_session(&ctx, seq).await;
        }
    }
}

async fn finish_session(ctx: &NodeContext, seq: u64) {
    ctx.socks_tcp_mux.remove(seq);
    ctx.socks.remove_udp_session(seq);
    let _ = ctx.send_to_controller(&Message::SocksTcpFin { seq }).await;
}

async fn run_tcp_connect(
    ctx: Arc<NodeContext>,
    seq: u64,
    target: SocksAddr,
    mut reader: StepReader,
) {
    let target_str = target.to_host_port_string();
    let addrs = match ctx
        .config
        .sandbox
        .resolve_permitted_target(&target_str)
        .await
    {
        Ok(v) => v,
        Err(_) => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_HOST_UNREACHABLE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let connect_fut = async {
        let mut last_err = std::io::Error::other("no permitted addresses");
        for sa in addrs {
            match TcpStream::connect(sa).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    };
    let stream = match timeout(CONNECT_TIMEOUT, connect_fut).await {
        Ok(Ok(s)) => s,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_HOST_UNREACHABLE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    if !send_socks_tcp_bytes(&ctx, seq, SOCKS5_OK_UNSPECIFIED.to_vec()).await {
        finish_session(&ctx, seq).await;
        return;
    }

    let (mut tcp_rd, mut tcp_wr) = tokio::io::split(stream);
    // Flush any bytes that arrived right after the SOCKS request header (e.g. first TLS ClientHello).
    if !reader.buf.is_empty() {
        if tcp_wr.write_all(&reader.buf).await.is_err() {
            finish_session(&ctx, seq).await;
            return;
        }
        reader.buf.clear();
    }

    let mut rx = reader.rx;
    let mut close_rx = ctx.socks_tcp_mux.close_watch(seq);
    let mut buf = vec![0u8; READ_BUF_SIZE];
    loop {
        tokio::select! {
            biased;
            _ = async {
                if let Some(w) = close_rx.as_mut() {
                    undertow_core::wait_closed(w).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            incoming = rx.recv() => {
                match incoming {
                    Some(data) => {
                        if tcp_wr.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            res = tcp_rd.read(&mut buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if ctx
                            .send_to_controller(&Message::SocksTcpData {
                                seq,
                                data: Bytes::copy_from_slice(&buf[..n]),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            _ = wait_for_shutdown(&ctx) => break,
        }
    }
    let _ = tcp_wr.shutdown().await;
    finish_session(&ctx, seq).await;
}

async fn wait_for_shutdown(ctx: &NodeContext) {
    let mut rx = ctx.subscribe_shutdown();
    if *rx.borrow() {
        return;
    }
    let _ = rx.changed().await;
}

async fn run_udp_associate(
    ctx: Arc<NodeContext>,
    seq: u64,
    client_addr: SocksAddr,
    reader: StepReader,
) {
    // RFC 1928 clients typically pass `0.0.0.0:0` in UDP ASSOCIATE and subsequently send datagrams
    // to both IPv4 and IPv6 / dual-stack domain targets (e.g. `localhost` resolving to `::1`).
    // Bind both v4 and v6 outbound sockets so either address family succeeds seamlessly.
    let udp_v4 = UdpSocket::bind("0.0.0.0:0").await.ok();
    let udp_v6 = UdpSocket::bind("[::]:0").await.ok();
    if udp_v4.is_none() && udp_v6.is_none() {
        send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_ERROR.to_vec()).await;
        finish_session(&ctx, seq).await;
        return;
    }

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (udp_data_tx, mut udp_data_rx) = mpsc::channel::<Bytes>(256);
    ctx.socks.register_udp_session(seq, ready_tx, udp_data_tx);

    let source_addr = client_addr.to_host_port_string();
    if ctx
        .send_to_controller(&Message::UdpAssStart { seq, source_addr })
        .await
        .is_err()
    {
        finish_session(&ctx, seq).await;
        return;
    }

    let admin_addr = match timeout(Duration::from_secs(15), ready_rx).await {
        Ok(Ok(Some(addr))) => addr,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_ERROR.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };

    // Build RFC 1928 UDP ASSOCIATE reply pointing the client to the controller's UDP relay.
    let resolved_sa = match admin_addr.parse::<SocketAddr>() {
        Ok(sa) => Some(sa),
        Err(_) => tokio::net::lookup_host(&admin_addr)
            .await
            .ok()
            .and_then(|mut i| i.next()),
    };
    let Some(sa) = resolved_sa else {
        send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_ERROR.to_vec()).await;
        finish_session(&ctx, seq).await;
        return;
    };
    let reply_addr = socks5::encode_reply_socket_addr(REP_SUCCEEDED, &sa);

    if !send_socks_tcp_bytes(&ctx, seq, reply_addr).await {
        finish_session(&ctx, seq).await;
        return;
    }

    let mut tcp_rx = reader.rx;
    let mut buf_v4 = vec![0u8; 65_536];
    let mut buf_v6 = vec![0u8; 65_536];

    loop {
        tokio::select! {
            maybe_tcp = tcp_rx.recv() => {
                if maybe_tcp.is_none() {
                    break;
                }
            }
            maybe_dgram = udp_data_rx.recv() => {
                match maybe_dgram {
                    Some(dgram) => {
                        if let Ok((dest, payload)) = socks5::decode_udp_datagram(&dgram) {
                            let target_str = dest.to_host_port_string();
                            if let Ok(addrs) =
                                ctx.config.sandbox.resolve_permitted_target(&target_str).await
                            {
                                for target_sa in addrs {
                                    match target_sa {
                                        SocketAddr::V4(_) => {
                                            if let Some(s4) = &udp_v4 {
                                                let _ = s4.send_to(payload, target_sa).await;
                                                break;
                                            }
                                        }
                                        SocketAddr::V6(_) => {
                                            if let Some(s6) = &udp_v6 {
                                                let _ = s6.send_to(payload, target_sa).await;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
            recv4 = async {
                match &udp_v4 {
                    Some(s4) => s4.recv_from(&mut buf_v4).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, src_addr)) = recv4 {
                    let mut packet = socks5::encode_udp_header_socket_addr(&src_addr);
                    packet.extend_from_slice(&buf_v4[..n]);
                    if ctx
                        .send_to_controller(&Message::SocksUdpData {
                            seq,
                            data: Bytes::from(packet),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            recv6 = async {
                match &udp_v6 {
                    Some(s6) => s6.recv_from(&mut buf_v6).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, src_addr)) = recv6 {
                    let mut packet = socks5::encode_udp_header_socket_addr(&src_addr);
                    packet.extend_from_slice(&buf_v6[..n]);
                    if ctx
                        .send_to_controller(&Message::SocksUdpData {
                            seq,
                            data: Bytes::from(packet),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            _ = wait_for_shutdown(&ctx) => break,
        }
    }

    finish_session(&ctx, seq).await;
}
