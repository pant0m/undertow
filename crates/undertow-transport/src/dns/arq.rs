//! Reliable request-response ARQ byte stream over DNS (UDP 53) and DoH (RFC 8484).
//!
//! Because DNS is strictly client-initiated query -> server TXT reply, every poll piggybacks
//! upstream data + cumulative ACK and receives downstream data + cumulative ACK + `FLAG_MORE`.
//! Duplicate queries or dropped replies are handled idempotently with zero out-of-order hazards.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Notify};

use super::wire::{
    decode_dns_query, decode_dns_txt_response, encode_dns_nxdomain, encode_dns_query,
    encode_dns_txt_response, max_upstream_payload_for_zone,
};

pub const DNS_TUN_MAGIC: [u8; 2] = *b"UD";
pub const DNS_TUN_HDR_LEN: usize = 15;
pub const FLAG_SYN: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x02;
pub const FLAG_FIN: u8 = 0x04;
pub const FLAG_RST: u8 = 0x08;
pub const FLAG_MORE: u8 = 0x10;

/// Max raw binary bytes carried per TXT response (~426 Base64 chars -> fits well inside 512B UDP DNS).
pub const MAX_DOWNSTREAM_CHUNK: usize = 180;
const MAX_QUEUED_WRITE_BYTES: usize = 512 * 1024;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_GLOBAL_SESSIONS: usize = 256;
const MAX_SESSIONS_PER_IP: usize = 16;
const MAX_CLIENT_CONSECUTIVE_MISSES: u32 = 24;

#[derive(Debug, Clone)]
pub(super) struct TunPacket {
    pub flags: u8,
    pub session_id: u64,
    pub seq: u16,
    pub ack: u16,
    pub payload: Vec<u8>,
}

impl TunPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DNS_TUN_HDR_LEN + self.payload.len());
        out.extend_from_slice(&DNS_TUN_MAGIC);
        out.push(self.flags);
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DNS_TUN_HDR_LEN || raw[0..2] != DNS_TUN_MAGIC {
            return None;
        }
        let flags = raw[2];
        let session_id = u64::from_be_bytes(raw[3..11].try_into().ok()?);
        let seq = u16::from_be_bytes([raw[11], raw[12]]);
        let ack = u16::from_be_bytes([raw[13], raw[14]]);
        Some(Self {
            flags,
            session_id,
            seq,
            ack,
            payload: raw[DNS_TUN_HDR_LEN..].to_vec(),
        })
    }
}

struct SharedWriteQueue {
    buf: VecDeque<u8>,
    closed: bool,
    shutdown: bool,
    writer_waker: Option<Waker>,
}

/// Async byte stream (`AsyncRead + AsyncWrite + Unpin + Send`) backed by a DNS/DoH session.
pub struct DnsStream {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Vec<u8>,
    read_pos: usize,
    tx_shared: Arc<Mutex<SharedWriteQueue>>,
    tx_notify: Arc<Notify>,
    closed_rx: watch::Receiver<bool>,
}

impl DnsStream {
    fn new(
        rx: mpsc::Receiver<Bytes>,
        tx_shared: Arc<Mutex<SharedWriteQueue>>,
        tx_notify: Arc<Notify>,
        closed_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            rx,
            read_buf: Vec::new(),
            read_pos: 0,
            tx_shared,
            tx_notify,
            closed_rx,
        }
    }
}

impl Drop for DnsStream {
    fn drop(&mut self) {
        let mut g = self.tx_shared.lock().unwrap();
        g.shutdown = true;
        drop(g);
        self.tx_notify.notify_one();
    }
}

impl AsyncRead for DnsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk[n..].to_vec();
                    self.read_pos = 0;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for DnsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if *self.closed_rx.borrow() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "dns tunnel stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut g = self.tx_shared.lock().unwrap();
        if g.closed || g.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "dns tunnel stream closed",
            )));
        }
        if g.buf.len() >= MAX_QUEUED_WRITE_BYTES {
            g.writer_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let take = (MAX_QUEUED_WRITE_BYTES - g.buf.len()).min(buf.len());
        g.buf.extend(&buf[..take]);
        drop(g);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.tx_shared.lock().unwrap();
        g.shutdown = true;
        drop(g);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Server-side state for one active DNS/DoH client session.
struct ServerSession {
    peer_ip: IpAddr,
    expect_client_seq: u16,
    server_seq: u16,
    in_flight_down: Option<(u16, Vec<u8>)>,
    tx_shared: Arc<Mutex<SharedWriteQueue>>,
    rx_tx: Option<mpsc::Sender<Bytes>>,
    closed_tx: watch::Sender<bool>,
    last_seen: Instant,
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        self.mark_closed();
    }
}

impl ServerSession {
    fn pop_next_down_chunk(&mut self) -> (Option<Vec<u8>>, bool, bool) {
        let mut g = self.tx_shared.lock().unwrap();
        let chunk = if !g.buf.is_empty() {
            let n = g.buf.len().min(MAX_DOWNSTREAM_CHUNK);
            let out: Vec<u8> = g.buf.drain(..n).collect();
            if let Some(w) = g.writer_waker.take() {
                w.wake();
            }
            Some(out)
        } else {
            None
        };
        let has_more = !g.buf.is_empty();
        let fin_ready = g.shutdown && g.buf.is_empty();
        (chunk, has_more, fin_ready)
    }

    fn mark_closed(&mut self) {
        self.rx_tx.take();
        let mut g = self.tx_shared.lock().unwrap();
        g.closed = true;
        if let Some(w) = g.writer_waker.take() {
            w.wake();
        }
        let _ = self.closed_tx.send(true);
    }

    fn handle_packet(&mut self, pkt: TunPacket) -> (TunPacket, bool) {
        self.last_seen = Instant::now();

        if (pkt.flags & FLAG_RST) != 0 {
            self.mark_closed();
            return (
                TunPacket {
                    flags: FLAG_RST,
                    session_id: pkt.session_id,
                    seq: self.server_seq,
                    ack: self.expect_client_seq,
                    payload: Vec::new(),
                },
                true,
            );
        }

        // Advance server outbound window if client acknowledged our in-flight chunk.
        if let Some((sent_seq, _)) = &self.in_flight_down {
            if pkt.ack == sent_seq.wrapping_add(1) {
                self.in_flight_down = None;
            }
        }

        // Accept in-order upstream data (idempotent on duplicates).
        if !pkt.payload.is_empty() && pkt.seq == self.expect_client_seq {
            if let Some(ref rx_tx) = self.rx_tx {
                if rx_tx.try_send(Bytes::from(pkt.payload)).is_ok() {
                    self.expect_client_seq = self.expect_client_seq.wrapping_add(1);
                }
            }
        }

        // Half-close on client FIN: close upstream rx_tx only, keep draining queued downstream data!
        if (pkt.flags & FLAG_FIN) != 0 && pkt.seq == self.expect_client_seq {
            self.rx_tx.take();
        }

        // Prepare next downstream chunk if previous one was ACKed.
        let (has_more, fin_ready) = if self.in_flight_down.is_none() {
            let (maybe_chunk, more, fin) = self.pop_next_down_chunk();
            if let Some(chunk) = maybe_chunk {
                let seq = self.server_seq;
                self.server_seq = self.server_seq.wrapping_add(1);
                self.in_flight_down = Some((seq, chunk));
            }
            (more, fin)
        } else {
            let g = self.tx_shared.lock().unwrap();
            (!g.buf.is_empty(), g.shutdown && g.buf.is_empty())
        };

        let (reply_seq, reply_payload) = match &self.in_flight_down {
            Some((s, p)) => (*s, p.clone()),
            None => (self.server_seq, Vec::new()),
        };

        let mut flags = FLAG_ACK;
        if (pkt.flags & FLAG_SYN) != 0 {
            flags |= FLAG_SYN;
        }
        if has_more {
            flags |= FLAG_MORE;
        }
        // Only emit server-side FIN once the server application has actually closed/dropped its
        // DnsStream (`fin_ready`), preserving half-close request/response flows after client EOF!
        if fin_ready && self.in_flight_down.is_none() && !has_more {
            flags |= FLAG_FIN;
        }

        let done = (flags & FLAG_FIN) != 0;
        if done {
            self.mark_closed();
        }
        (
            TunPacket {
                flags,
                session_id: pkt.session_id,
                seq: reply_seq,
                ack: self.expect_client_seq,
                payload: reply_payload,
            },
            done,
        )
    }
}

/// Shared session demultiplexer used identically by both UDP DNS and DoH servers.
pub(super) struct DnsSessionTable {
    zone: String,
    sessions: Mutex<HashMap<u64, ServerSession>>,
    accept_tx: mpsc::Sender<(DnsStream, SocketAddr)>,
    stopped: watch::Receiver<bool>,
}

impl DnsSessionTable {
    pub fn new(
        zone: String,
        accept_tx: mpsc::Sender<(DnsStream, SocketAddr)>,
        stopped: watch::Receiver<bool>,
    ) -> Self {
        Self {
            zone,
            sessions: Mutex::new(HashMap::new()),
            accept_tx,
            stopped,
        }
    }

    pub fn clear_all(&self) {
        let mut g = self.sessions.lock().unwrap();
        g.clear();
    }

    pub fn reap_idle(&self) {
        let now = Instant::now();
        let mut g = self.sessions.lock().unwrap();
        g.retain(|_, s| now.saturating_duration_since(s.last_seen) < SESSION_IDLE_TIMEOUT);
    }

    /// Processes one raw RFC 1035 DNS query from `peer` and returns the raw RFC 1035 DNS response.
    /// Returns `None` only for syntactically corrupt packets (dropped silently).
    pub fn handle_raw_query(&self, peer: SocketAddr, query_bytes: &[u8]) -> Option<Vec<u8>> {
        let decoded = decode_dns_query(query_bytes, &self.zone)?;
        let Some(payload) = decoded.payload else {
            return Some(encode_dns_nxdomain(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
            ));
        };
        let Some(pkt) = TunPacket::decode(&payload) else {
            return Some(encode_dns_nxdomain(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
            ));
        };

        if *self.stopped.borrow() {
            let rst = TunPacket {
                flags: FLAG_RST,
                session_id: pkt.session_id,
                seq: 0,
                ack: 0,
                payload: Vec::new(),
            };
            return Some(encode_dns_txt_response(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
                &rst.encode(),
            ));
        }

        let now = Instant::now();
        let mut g = self.sessions.lock().unwrap();
        // Opportunistic idle reaper on session table access.
        g.retain(|_, s| now.saturating_duration_since(s.last_seen) < SESSION_IDLE_TIMEOUT);

        let sid = pkt.session_id;
        if let Some(sess) = g.get_mut(&sid) {
            // Update peer_ip seamlessly to support multi-egress recursive DNS resolvers
            // (session authentication is enforced cryptographically by Undertow's X25519+Ed25519+AEAD layer).
            sess.peer_ip = peer.ip();
            let (reply, done) = sess.handle_packet(pkt);
            if done {
                g.remove(&sid);
            }
            return Some(encode_dns_txt_response(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
                &reply.encode(),
            ));
        }

        // Only a SYN creates a new session; enforce global + per-IP session caps.
        if (pkt.flags & FLAG_SYN) == 0 {
            let rst = TunPacket {
                flags: FLAG_RST,
                session_id: sid,
                seq: 0,
                ack: 0,
                payload: Vec::new(),
            };
            return Some(encode_dns_txt_response(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
                &rst.encode(),
            ));
        }

        let per_ip = g.values().filter(|s| s.peer_ip == peer.ip()).count();
        if g.len() >= MAX_GLOBAL_SESSIONS || per_ip >= MAX_SESSIONS_PER_IP {
            return Some(encode_dns_nxdomain(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
            ));
        }

        let (rx_tx, rx_rx) = mpsc::channel::<Bytes>(256);
        let tx_shared = Arc::new(Mutex::new(SharedWriteQueue {
            buf: VecDeque::new(),
            closed: false,
            shutdown: false,
            writer_waker: None,
        }));
        let tx_notify = Arc::new(Notify::new());
        let (closed_tx, closed_rx) = watch::channel(false);
        let stream = DnsStream::new(rx_rx, tx_shared.clone(), tx_notify, closed_rx);

        if self.accept_tx.try_send((stream, peer)).is_err() {
            return Some(encode_dns_nxdomain(
                decoded.tx_id,
                decoded.flags,
                decoded.raw_question,
            ));
        }

        let mut sess = ServerSession {
            peer_ip: peer.ip(),
            expect_client_seq: pkt.seq,
            server_seq: 1,
            in_flight_down: None,
            tx_shared,
            rx_tx: Some(rx_tx),
            closed_tx,
            last_seen: now,
        };
        let (reply, done) = sess.handle_packet(pkt);
        if !done {
            g.insert(sid, sess);
        }
        Some(encode_dns_txt_response(
            decoded.tx_id,
            decoded.flags,
            decoded.raw_question,
            &reply.encode(),
        ))
    }
}

pub(super) enum ClientCarrier {
    Udp {
        sock: tokio::net::UdpSocket,
        target: SocketAddr,
    },
    Doh(Box<super::doh::DohClient>),
}

impl ClientCarrier {
    async fn exchange(
        &mut self,
        query: &[u8],
        expected_tx_id: u16,
        timeout_dur: Duration,
    ) -> io::Result<Vec<u8>> {
        match self {
            Self::Udp { sock, target } => {
                sock.send_to(query, *target).await?;
                let mut buf = [0u8; 4096];
                let n = tokio::time::timeout(timeout_dur, async {
                    loop {
                        let (n, from) = sock.recv_from(&mut buf).await?;
                        // Require exact peer socket AND matching DNS tx_id so stale delayed
                        // replies never desynchronize the request/response pipeline.
                        if from == *target
                            && n >= 2
                            && u16::from_be_bytes([buf[0], buf[1]]) == expected_tx_id
                        {
                            return Ok::<usize, io::Error>(n);
                        }
                    }
                })
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "dns udp query timed out")
                })??;
                Ok(buf[..n].to_vec())
            }
            Self::Doh(client) => client.exchange(query, timeout_dur).await,
        }
    }
}

/// Performs the DNS/DoH SYN handshake and spawns the adaptive client poll-and-piggyback driver.
pub(super) async fn connect_dns_stream(
    mut carrier: ClientCarrier,
    zone: String,
) -> io::Result<DnsStream> {
    let mut rand_bytes = [0u8; 12];
    undertow_crypto::fill_random(&mut rand_bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let session_id = u64::from_be_bytes(rand_bytes[0..8].try_into().unwrap());
    let mut nonce = u32::from_be_bytes(rand_bytes[8..12].try_into().unwrap());
    let mut tx_id = (nonce & 0xFFFF) as u16;
    let max_up = max_upstream_payload_for_zone(&zone, DNS_TUN_HDR_LEN);

    // 1. SYN handshake (up to 6 retries).
    let mut syn_ok = false;
    let syn_pkt = TunPacket {
        flags: FLAG_SYN,
        session_id,
        seq: 1,
        ack: 1,
        payload: Vec::new(),
    };
    for attempt in 0..6u32 {
        tx_id = tx_id.wrapping_add(1);
        nonce = nonce.wrapping_add(1);
        let q = encode_dns_query(tx_id, &syn_pkt.encode(), nonce, &zone)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let wait = Duration::from_millis(250 * u64::from(attempt + 1)).min(Duration::from_secs(2));
        if let Ok(resp) = carrier.exchange(&q, tx_id, wait).await {
            if let Some(raw) = decode_dns_txt_response(&resp, tx_id) {
                if let Some(rp) = TunPacket::decode(&raw) {
                    if rp.session_id == session_id
                        && (rp.flags & (FLAG_SYN | FLAG_ACK)) == (FLAG_SYN | FLAG_ACK)
                    {
                        syn_ok = true;
                        break;
                    }
                    if (rp.flags & FLAG_RST) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "dns tunnel rejected by server",
                        ));
                    }
                }
            }
        }
    }
    if !syn_ok {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "dns tunnel handshake timed out",
        ));
    }

    let (rx_tx, rx_rx) = mpsc::channel::<Bytes>(256);
    let tx_shared = Arc::new(Mutex::new(SharedWriteQueue {
        buf: VecDeque::new(),
        closed: false,
        shutdown: false,
        writer_waker: None,
    }));
    let tx_notify = Arc::new(Notify::new());
    let (closed_tx, closed_rx) = watch::channel(false);
    let tx_driver = tx_shared.clone();
    let notify_driver = tx_notify.clone();

    tokio::spawn(async move {
        let mut client_seq: u16 = 1;
        let mut expect_server_seq: u16 = 1;
        let mut in_flight_up: Option<(u16, Vec<u8>)> = None;
        let mut idle_delay = Duration::from_millis(10);
        let mut misses: u32 = 0;

        loop {
            let (has_queued, write_closed) = {
                let mut g = tx_driver.lock().unwrap();
                if in_flight_up.is_none() && !g.buf.is_empty() {
                    let n = g.buf.len().min(max_up);
                    let chunk: Vec<u8> = g.buf.drain(..n).collect();
                    let seq = client_seq;
                    client_seq = client_seq.wrapping_add(1);
                    in_flight_up = Some((seq, chunk));
                    if let Some(w) = g.writer_waker.take() {
                        w.wake();
                    }
                }
                (!g.buf.is_empty(), g.shutdown)
            };

            let sending_fin = write_closed && in_flight_up.is_none() && !has_queued;
            let (pkt_seq, pkt_payload) = match &in_flight_up {
                Some((s, p)) => (*s, p.clone()),
                None => (client_seq, Vec::new()),
            };
            let pkt = TunPacket {
                flags: if sending_fin {
                    FLAG_FIN | FLAG_ACK
                } else {
                    FLAG_ACK
                },
                session_id,
                seq: pkt_seq,
                ack: expect_server_seq,
                payload: pkt_payload,
            };

            tx_id = tx_id.wrapping_add(1);
            nonce = nonce.wrapping_add(1);
            let Ok(query) = encode_dns_query(tx_id, &pkt.encode(), nonce, &zone) else {
                break;
            };

            let rto = Duration::from_millis(300 + 150 * u64::from(misses.min(8)));
            let mut active = !pkt.payload.is_empty();
            let mut valid_reply = false;
            match carrier.exchange(&query, tx_id, rto).await {
                Ok(resp) => {
                    if let Some(raw) = decode_dns_txt_response(&resp, tx_id) {
                        if let Some(rp) = TunPacket::decode(&raw) {
                            if rp.session_id == session_id {
                                valid_reply = true;
                                misses = 0;
                                if (rp.flags & FLAG_RST) != 0 {
                                    break;
                                }
                                if let Some((sent_seq, _)) = &in_flight_up {
                                    if rp.ack == sent_seq.wrapping_add(1) {
                                        in_flight_up = None;
                                    }
                                }
                                if !rp.payload.is_empty() && rp.seq == expect_server_seq {
                                    active = true;
                                    if rx_tx.send(Bytes::from(rp.payload)).await.is_err() {
                                        break;
                                    }
                                    expect_server_seq = expect_server_seq.wrapping_add(1);
                                }
                                if (rp.flags & FLAG_MORE) != 0 {
                                    active = true;
                                }
                                if (rp.flags & FLAG_FIN) != 0 {
                                    break;
                                }
                            }
                        }
                    }
                    if !valid_reply {
                        // Treat NXDOMAIN / malformed / mismatched replies as misses with backoff
                        // so a dead/restarted server never causes a 100%-CPU query flood!
                        misses = misses.saturating_add(1);
                        if misses >= MAX_CLIENT_CONSECUTIVE_MISSES || sending_fin {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50 * u64::from(misses.min(8))))
                            .await;
                        continue;
                    }
                }
                Err(_) => {
                    misses = misses.saturating_add(1);
                    if misses >= MAX_CLIENT_CONSECUTIVE_MISSES || sending_fin {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50 * u64::from(misses.min(8)))).await;
                    continue;
                }
            }

            let still_has_work = {
                let g = tx_driver.lock().unwrap();
                !g.buf.is_empty() || g.shutdown
            };
            if active || in_flight_up.is_some() || still_has_work {
                idle_delay = Duration::from_millis(10);
                continue;
            }

            tokio::select! {
                _ = tokio::time::sleep(idle_delay) => {
                    idle_delay = (idle_delay * 2).min(Duration::from_millis(250));
                }
                _ = notify_driver.notified() => {
                    idle_delay = Duration::from_millis(10);
                }
            }
        }
        {
            let mut g = tx_driver.lock().unwrap();
            g.closed = true;
            if let Some(w) = g.writer_waker.take() {
                w.wake();
            }
        }
        let _ = closed_tx.send(true);
    });

    Ok(DnsStream::new(rx_rx, tx_shared, tx_notify, closed_rx))
}
