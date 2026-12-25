use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};
use undertow_protocol::Message;

use crate::context::{NodeContext, SocksUdpSession};

const HANDSHAKE_STEP_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_BUF_SIZE: usize = 20_480;

const SOCKS5_GENERAL_FAILURE: [u8; 10] = [0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

pub async fn handle_socks_start(ctx: Arc<NodeContext>, username: String, password: String) {
    if ctx.socks_tcp_mux.active_count() > 0 {
        let _ = ctx.send_to_controller(&Message::SocksReady { ok: 0 }).await;
        return;
    }
    *ctx.socks_credentials.write().unwrap() = (username, password);
    ctx.socks_tcp_mux.clear_all();
    ctx.socks_udp_sessions.lock().unwrap().clear();
    let _ = ctx.send_to_controller(&Message::SocksReady { ok: 1 }).await;
}

pub async fn handle_socks_tcp_data(ctx: Arc<NodeContext>, seq: u64, data: Bytes) {
    if ctx.socks_tcp_mux.contains(seq) {
        ctx.socks_tcp_mux.try_deliver(seq, data);
        return;
    }
    let rx = ctx.socks_tcp_mux.register_stream(seq, ctx.uuid(), 256);
    tokio::spawn(run_socks_session(ctx, seq, data, rx));
}

pub fn handle_socks_udp_data(ctx: Arc<NodeContext>, seq: u64, data: Vec<u8>) {
    let sender = {
        ctx.socks_udp_sessions
            .lock()
            .unwrap()
            .get(&seq)
            .map(|s| s.data_tx.clone())
    };
    if let Some(tx) = sender {
        let _ = tx.try_send(Bytes::from(data));
    }
}

pub fn handle_udp_ass_res(ctx: Arc<NodeContext>, seq: u64, ok: u16, addr: String) {
    let ready = {
        ctx.socks_udp_sessions
            .lock()
            .unwrap()
            .get_mut(&seq)
            .and_then(|s| s.ready_tx.take())
    };
    if let Some(tx) = ready {
        let _ = tx.send(if ok == 1 { Some(addr) } else { None });
    }
}

struct StepReader {
    buf: BytesMut,
    rx: mpsc::Receiver<Bytes>,
}

impl StepReader {
    async fn ensure(&mut self, n: usize) -> Result<(), ()> {
        while self.buf.len() < n {
            let deadline = Instant::now() + HANDSHAKE_STEP_TIMEOUT;
            match timeout_at(deadline, self.rx.recv()).await {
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

async fn timeout_at<F: std::future::Future>(
    deadline: Instant,
    fut: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    tokio::time::timeout_at(deadline, fut).await
}

async fn send_socks_tcp_bytes(ctx: &NodeContext, seq: u64, data: Vec<u8>) -> bool {
    ctx.send_to_controller(&Message::SocksTcpData { seq, data })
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
        Ok(h) if h[0] == 0x05 => h,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0xff]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let n_methods = head[1] as usize;
    if n_methods == 0 || n_methods > 64 {
        send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0xff]).await;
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

    let (username, password) = ctx.socks_credentials.read().unwrap().clone();
    let has_creds = !username.is_empty() && !password.is_empty();
    let auth_method: u8 = if has_creds {
        if methods.contains(&0x02) {
            0x02
        } else {
            send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0xff]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    } else if methods.contains(&0x00) {
        0x00
    } else if methods.contains(&0x02) {
        // Client offered only password auth while node has none configured: still prefer no-auth only if offered.
        send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0xff]).await;
        finish_session(&ctx, seq).await;
        return;
    } else {
        send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0xff]).await;
        finish_session(&ctx, seq).await;
        return;
    };

    if !send_socks_tcp_bytes(&ctx, seq, vec![0x05, auth_method]).await {
        finish_session(&ctx, seq).await;
        return;
    }

    if auth_method == 0x02 {
        // RFC 1929: VER(1) ULEN(1) USER PASS_LEN(1) PASS
        let hdr = match reader.take_exact(2).await {
            Ok(h) if h[0] == 0x01 => h,
            _ => {
                send_socks_tcp_bytes(&ctx, seq, vec![0x01, 0x01]).await;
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
            if !send_socks_tcp_bytes(&ctx, seq, vec![0x01, 0x00]).await {
                finish_session(&ctx, seq).await;
                return;
            }
        } else {
            send_socks_tcp_bytes(&ctx, seq, vec![0x01, 0x01]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    }

    // 2. Request: VER CMD RSV ATYP ...
    let req_head = match reader.take_exact(4).await {
        Ok(h) if h[0] == 0x05 => h,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_FAILURE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let cmd = req_head[1];
    let atyp = req_head[3];
    let host = match atyp {
        0x01 => match reader.take_exact(4).await {
            Ok(b) => format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
            Err(_) => {
                finish_session(&ctx, seq).await;
                return;
            }
        },
        0x03 => {
            let len_b = match reader.take_exact(1).await {
                Ok(b) => b[0] as usize,
                Err(_) => {
                    finish_session(&ctx, seq).await;
                    return;
                }
            };
            match reader.take_exact(len_b).await {
                Ok(b) => match String::from_utf8(b) {
                    Ok(s) => s,
                    Err(_) => {
                        send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_FAILURE.to_vec()).await;
                        finish_session(&ctx, seq).await;
                        return;
                    }
                },
                Err(_) => {
                    finish_session(&ctx, seq).await;
                    return;
                }
            }
        }
        0x04 => match reader.take_exact(16).await {
            Ok(b) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&b);
                format!("{}", std::net::Ipv6Addr::from(octets))
            }
            Err(_) => {
                finish_session(&ctx, seq).await;
                return;
            }
        },
        _ => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_FAILURE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let port_bytes = match reader.take_exact(2).await {
        Ok(b) => b,
        Err(_) => {
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);

    match cmd {
        0x01 => run_tcp_connect(ctx, seq, host, port, reader).await,
        0x03 => run_udp_associate(ctx, seq, host, port, reader).await,
        _ => {
            // BIND (0x02) and unknown commands are rejected per RFC 1928 command subset.
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_FAILURE.to_vec()).await;
            finish_session(&ctx, seq).await;
        }
    }
}

async fn finish_session(ctx: &NodeContext, seq: u64) {
    ctx.socks_tcp_mux.remove(seq);
    ctx.socks_udp_sessions.lock().unwrap().remove(&seq);
    let _ = ctx.send_to_controller(&Message::SocksTcpFin { seq }).await;
}

async fn run_tcp_connect(
    ctx: Arc<NodeContext>,
    seq: u64,
    host: String,
    port: u16,
    mut reader: StepReader,
) {
    let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(s)) => s,
        _ => {
            send_socks_tcp_bytes(&ctx, seq, SOCKS5_GENERAL_FAILURE.to_vec()).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    if !send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await {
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
                        if ctx.send_to_controller(&Message::SocksTcpData {
                            seq,
                            data: buf[..n].to_vec(),
                        }).await.is_err() {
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
    let mut rx = ctx.shutdown_rx.clone();
    if *rx.borrow() {
        return;
    }
    let _ = rx.changed().await;
}

async fn run_udp_associate(
    ctx: Arc<NodeContext>,
    seq: u64,
    client_host: String,
    client_port: u16,
    reader: StepReader,
) {
    let bind_addr = if client_host.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp_sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(_) => {
            send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (udp_data_tx, mut udp_data_rx) = mpsc::channel::<Bytes>(256);
    ctx.socks_udp_sessions.lock().unwrap().insert(
        seq,
        SocksUdpSession {
            ready_tx: Some(ready_tx),
            data_tx: udp_data_tx,
        },
    );

    let source_addr = format_host_port(&client_host, client_port);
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
            send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            finish_session(&ctx, seq).await;
            return;
        }
    };

    // Build RFC 1928 UDP ASSOCIATE reply pointing the client to the controller's UDP relay.
    let reply_addr = match parse_socket_addr(&admin_addr) {
        Some(sa) => socks_addr_reply(&sa),
        None => match tokio::net::lookup_host(&admin_addr)
            .await
            .ok()
            .and_then(|mut i| i.next())
        {
            Some(sa) => socks_addr_reply(&sa),
            None => {
                send_socks_tcp_bytes(&ctx, seq, vec![0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                finish_session(&ctx, seq).await;
                return;
            }
        },
    };

    if !send_socks_tcp_bytes(&ctx, seq, reply_addr).await {
        finish_session(&ctx, seq).await;
        return;
    }

    let mut tcp_rx = reader.rx;
    let mut target_buf = vec![0u8; 65_536];

    // Single-task triplex event loop over: TCP control close, controller UDP datagrams, target UDP replies.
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
                        if let Some((host, port, payload)) = parse_socks_udp_datagram(&dgram) {
                            let _ = udp_sock.send_to(payload, (host.as_str(), port)).await;
                        }
                    }
                    None => break,
                }
            }
            recv_res = udp_sock.recv_from(&mut target_buf) => {
                if let Ok((n, src_addr)) = recv_res {
                    let mut packet = socks_udp_header_from_socket_addr(&src_addr);
                    packet.extend_from_slice(&target_buf[..n]);
                    if ctx.send_to_controller(&Message::SocksUdpData { seq, data: packet }).await.is_err() {
                        break;
                    }
                }
            }
            _ = wait_for_shutdown(&ctx) => break,
        }
    }

    finish_session(&ctx, seq).await;
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_socket_addr(s: &str) -> Option<SocketAddr> {
    s.parse::<SocketAddr>().ok()
}

fn socks_addr_reply(sa: &SocketAddr) -> Vec<u8> {
    let mut out = vec![0x05, 0x00, 0x00];
    match sa {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&sa.port().to_be_bytes());
    out
}

pub fn socks_udp_header_from_socket_addr(sa: &SocketAddr) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00];
    match sa {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&sa.port().to_be_bytes());
    out
}

/// Parses a complete SOCKS5 UDP datagram (`RSV RSV FRAG ATYP ADDR PORT DATA`) into `(host, port, payload)`.
pub fn parse_socks_udp_datagram(data: &[u8]) -> Option<(String, u16, &[u8])> {
    if data.len() < 4 || data[0] != 0x00 || data[2] != 0x00 {
        return None;
    }
    match data[3] {
        0x01 => {
            if data.len() < 10 {
                return None;
            }
            let host = format!("{}.{}.{}.{}", data[4], data[5], data[6], data[7]);
            let port = u16::from_be_bytes([data[8], data[9]]);
            Some((host, port, &data[10..]))
        }
        0x03 => {
            let dlen = data[4] as usize;
            if data.len() < 4 + 1 + dlen + 2 {
                return None;
            }
            let host = std::str::from_utf8(&data[5..5 + dlen]).ok()?.to_string();
            let port_off = 5 + dlen;
            let port = u16::from_be_bytes([data[port_off], data[port_off + 1]]);
            Some((host, port, &data[port_off + 2..]))
        }
        0x04 => {
            if data.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[4..20]);
            let host = std::net::Ipv6Addr::from(octets).to_string();
            let port = u16::from_be_bytes([data[20], data[21]]);
            Some((host, port, &data[22..]))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1928_udp_header_parsing_all_atyps() {
        let v4_pkt = [0, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90, b'h', b'i'];
        let (h, p, pl) = parse_socks_udp_datagram(&v4_pkt).unwrap();
        assert_eq!((h.as_str(), p, pl), ("127.0.0.1", 8080, &b"hi"[..]));

        let mut dom = vec![0, 0, 0, 3, 11];
        dom.extend_from_slice(b"example.com");
        dom.extend_from_slice(&53u16.to_be_bytes());
        dom.extend_from_slice(b"dns");
        let (h, p, pl) = parse_socks_udp_datagram(&dom).unwrap();
        assert_eq!((h.as_str(), p, pl), ("example.com", 53, &b"dns"[..]));

        let hdr = socks_udp_header_from_socket_addr(&"127.0.0.1:9000".parse().unwrap());
        assert_eq!(hdr, vec![0, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x28]);
    }
}
