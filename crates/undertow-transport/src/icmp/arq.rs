//! 32-packet Selective-Repeat ARQ engine and `AsyncRead + AsyncWrite` byte-stream adapter.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::{interval, Instant};

use super::wire::{
    encode_icmp_packet, seq_le, seq_lt, IcmpTunnelPacket, FLAG_ACK, FLAG_DATA, FLAG_FIN,
    FLAG_POLL, FLAG_RST, FLAG_SYN, ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S,
    MAGIC_S2C, MAX_CHUNK_LEN,
};

const WINDOW_SIZE: usize = 32;
const MAX_OOO_PACKETS: usize = 64;
const TX_BUF_CAP: usize = 256 * 1024;
const TICK_INTERVAL: Duration = Duration::from_millis(40);
const BASE_RTO: Duration = Duration::from_millis(220);
const MAX_RTO: Duration = Duration::from_millis(1600);
const IDLE_POLL_ACTIVE: Duration = Duration::from_millis(100);
const IDLE_POLL_QUIET: Duration = Duration::from_millis(350);
const DEAD_PEER_TIMEOUT: Duration = Duration::from_secs(25);
const FAST_RETX_MIN_GAP: Duration = Duration::from_millis(20);

pub(crate) trait PacketSender: Send + Sync + 'static {
    fn send_packet(
        &self,
        dst: Ipv4Addr,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>>;
}

struct SharedTx {
    buf: BytesMut,
    closed: bool,
    shutdown_requested: bool,
    shutdown_done: bool,
    writer_waker: Option<Waker>,
}

/// Full-duplex reliable `AsyncRead + AsyncWrite` stream backed by an ICMP SR-ARQ session actor.
pub struct IcmpStream {
    rx: mpsc::Receiver<Bytes>,
    rx_buf: BytesMut,
    tx_shared: Arc<Mutex<SharedTx>>,
    tx_notify: Arc<Notify>,
    _drop_tx: oneshot::Sender<()>,
}

impl AsyncRead for IcmpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.rx_buf.is_empty() {
            let n = this.rx_buf.len().min(buf.remaining());
            buf.put_slice(&this.rx_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.rx_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for IcmpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut g = self.tx_shared.lock().unwrap();
        if g.closed || g.shutdown_requested {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ICMP stream closed",
            )));
        }
        if g.buf.len() >= TX_BUF_CAP {
            g.writer_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let avail = TX_BUF_CAP - g.buf.len();
        let take = avail.min(buf.len());
        g.buf.extend_from_slice(&buf[..take]);
        drop(g);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let g = self.tx_shared.lock().unwrap();
        if g.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ICMP stream closed",
            )));
        }
        drop(g);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.tx_shared.lock().unwrap();
        g.shutdown_requested = true;
        if g.shutdown_done || g.closed {
            return Poll::Ready(Ok(()));
        }
        g.writer_waker = Some(cx.waker().clone());
        drop(g);
        self.tx_notify.notify_one();
        Poll::Pending
    }
}

struct InFlightPkt {
    flags: u8,
    payload: Bytes,
    sent_at: Instant,
    retries: u32,
    sacked: bool,
}

#[derive(Clone, Copy)]
pub(super) struct SessionRole {
    pub is_client: bool,
    pub conn_id: u64,
    pub client_icmp_id: u16,
}

pub(super) struct SessionDriverArgs {
    pub role: SessionRole,
    pub peer_ip: Ipv4Addr,
    pub initial_token: (u16, u16),
    pub sender: Arc<dyn PacketSender>,
    pub inbound_rx: mpsc::Receiver<(Ipv4Addr, IcmpTunnelPacket)>,
    pub on_close: Option<Box<dyn FnOnce() + Send>>,
}

pub(super) fn spawn_session_driver(args: SessionDriverArgs) -> IcmpStream {
    let (plain_tx, plain_rx) = mpsc::channel::<Bytes>(256);
    let tx_shared = Arc::new(Mutex::new(SharedTx {
        buf: BytesMut::with_capacity(32 * 1024),
        closed: false,
        shutdown_requested: false,
        shutdown_done: false,
        writer_waker: None,
    }));
    let tx_notify = Arc::new(Notify::new());
    let (drop_tx, drop_rx) = oneshot::channel::<()>();

    let shared_for_task = tx_shared.clone();
    let notify_for_task = tx_notify.clone();
    tokio::spawn(async move {
        run_arq_session(
            args,
            plain_tx,
            shared_for_task,
            notify_for_task,
            drop_rx,
        )
        .await;
    });

    IcmpStream {
        rx: plain_rx,
        rx_buf: BytesMut::new(),
        tx_shared,
        tx_notify,
        _drop_tx: drop_tx,
    }
}

fn compute_sack_bits(next_rx_seq: u32, ooo: &BTreeMap<u32, Bytes>) -> u32 {
    let mut mask: u32 = 0;
    for bit in 0..32u32 {
        let target = next_rx_seq.wrapping_add(1 + bit);
        if ooo.contains_key(&target) {
            mask |= 1u32 << bit;
        }
    }
    mask
}

/// Non-blocking drain from `rx_ooo` into `plain_tx`. Never awaits on channel capacity so full
/// local buffers apply natural SR-ARQ window backpressure without deadlocking ACKs, TX, or ticks.
/// Returns `false` if the local reader was dropped.
fn flush_rx_to_plain(
    plain_tx: &Option<mpsc::Sender<Bytes>>,
    next_rx_seq: &mut u32,
    rx_ooo: &mut BTreeMap<u32, Bytes>,
) -> bool {
    let Some(ref ptx) = plain_tx else {
        return true;
    };
    while let Some(chunk) = rx_ooo.get(next_rx_seq).cloned() {
        match ptx.try_send(chunk) {
            Ok(()) => {
                rx_ooo.remove(next_rx_seq);
                *next_rx_seq = next_rx_seq.wrapping_add(1);
            }
            Err(mpsc::error::TrySendError::Full(_)) => break,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    }
    true
}

async fn run_arq_session(
    args: SessionDriverArgs,
    plain_tx: mpsc::Sender<Bytes>,
    tx_shared: Arc<Mutex<SharedTx>>,
    tx_notify: Arc<Notify>,
    mut drop_rx: oneshot::Receiver<()>,
) {
    let mut plain_tx = Some(plain_tx);
    let SessionDriverArgs {
        role,
        mut peer_ip,
        initial_token,
        sender,
        mut inbound_rx,
        on_close,
    } = args;

    let mut next_tx_seq: u32 = 1;
    let mut next_rx_seq: u32 = 1;
    let mut rx_ooo: BTreeMap<u32, Bytes> = BTreeMap::new();
    let mut tx_window: BTreeMap<u32, InFlightPkt> = BTreeMap::new();
    let mut peer_fin_seq: Option<u32> = None;
    let mut local_fin_seq: Option<u32> = None;
    let mut local_shutdown_notified = false;
    let mut rx_closed = false;

    let mut client_icmp_seq: u16 = initial_token.1.wrapping_add(1);
    let mut reply_tokens: VecDeque<(u16, u16)> = VecDeque::with_capacity(64);
    let mut last_token: (u16, u16) = initial_token;
    if !role.is_client {
        reply_tokens.push_back(initial_token);
    }

    let mut last_peer_rx = Instant::now();
    let mut last_tx_at = Instant::now();
    let mut last_data_activity = Instant::now();
    let mut tick = interval(TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let send_pkt = |sender: &Arc<dyn PacketSender>,
                    peer: Ipv4Addr,
                    flags: u8,
                    seq: u32,
                    ack: u32,
                    sack: u32,
                    payload: Bytes,
                    client_icmp_seq: &mut u16,
                    reply_tokens: &mut VecDeque<(u16, u16)>,
                    last_token: (u16, u16)| {
        let (icmp_type, magic, icmp_id, icmp_seq) = if role.is_client {
            let s = *client_icmp_seq;
            *client_icmp_seq = client_icmp_seq.wrapping_add(1);
            (ICMP_TYPE_ECHO_REQUEST, MAGIC_C2S, role.client_icmp_id, s)
        } else {
            let (id, s) = reply_tokens.pop_back().unwrap_or(last_token);
            (ICMP_TYPE_ECHO_REPLY, MAGIC_S2C, id, s)
        };
        let encoded = encode_icmp_packet(&IcmpTunnelPacket {
            icmp_type,
            icmp_id,
            icmp_seq,
            magic,
            conn_id: role.conn_id,
            flags,
            seq,
            ack,
            sack_bits: sack,
            payload,
        });
        let s_clone = sender.clone();
        async move {
            let _ = s_clone.send_packet(peer, encoded).await;
        }
    };

    loop {
        // 0. Drain any previously backpressured in-order RX packets into local reader.
        if !flush_rx_to_plain(&plain_tx, &mut next_rx_seq, &mut rx_ooo) {
            break;
        }
        if let Some(fseq) = peer_fin_seq {
            if seq_le(fseq, next_rx_seq) && !rx_closed {
                if fseq == next_rx_seq {
                    next_rx_seq = next_rx_seq.wrapping_add(1);
                }
                rx_closed = true;
                plain_tx = None;
            }
        }

        // 1. Pump outbound application bytes into the sliding window (strictly bounded by WINDOW_SIZE).
        let mut to_send: Vec<(u32, u8, Bytes)> = Vec::new();
        {
            let mut g = tx_shared.lock().unwrap();
            let mut woke_writer = false;
            while tx_window.len() + to_send.len() < WINDOW_SIZE && !g.buf.is_empty() {
                let take = g.buf.len().min(MAX_CHUNK_LEN);
                let chunk = g.buf.split_to(take).freeze();
                let seq = next_tx_seq;
                next_tx_seq = next_tx_seq.wrapping_add(1);
                to_send.push((seq, FLAG_DATA | FLAG_ACK, chunk));
                woke_writer = true;
            }
            if g.shutdown_requested
                && g.buf.is_empty()
                && tx_window.len() + to_send.len() < WINDOW_SIZE
                && local_fin_seq.is_none()
            {
                let seq = next_tx_seq;
                next_tx_seq = next_tx_seq.wrapping_add(1);
                local_fin_seq = Some(seq);
                to_send.push((seq, FLAG_FIN | FLAG_ACK, Bytes::new()));
            }
            if woke_writer && g.buf.len() < TX_BUF_CAP / 2 {
                if let Some(w) = g.writer_waker.take() {
                    w.wake();
                }
            }
        }
        let now = Instant::now();
        let sack_now = compute_sack_bits(next_rx_seq, &rx_ooo);
        for (seq, flags, payload) in to_send {
            tx_window.insert(
                seq,
                InFlightPkt {
                    flags,
                    payload: payload.clone(),
                    sent_at: now,
                    retries: 0,
                    sacked: false,
                },
            );
            send_pkt(
                &sender,
                peer_ip,
                flags,
                seq,
                next_rx_seq,
                sack_now,
                payload,
                &mut client_icmp_seq,
                &mut reply_tokens,
                last_token,
            )
            .await;
            last_tx_at = now;
            last_data_activity = now;
        }

        // Complete graceful write-half shutdown once FIN is ACKed; keep read half alive until peer FIN.
        if let Some(fin_seq) = local_fin_seq {
            let fin_acked = !tx_window.contains_key(&fin_seq);
            if fin_acked {
                if !local_shutdown_notified {
                    local_shutdown_notified = true;
                    let mut g = tx_shared.lock().unwrap();
                    g.shutdown_done = true;
                    if let Some(w) = g.writer_waker.take() {
                        w.wake();
                    }
                }
                if rx_closed {
                    break;
                }
            }
        }

        tokio::select! {
            biased;
            _ = &mut drop_rx => {
                // Stream dropped by local caller: send best-effort RST if not gracefully shut down.
                if local_fin_seq.is_none() {
                    let sack = compute_sack_bits(next_rx_seq, &rx_ooo);
                    send_pkt(
                        &sender,
                        peer_ip,
                        FLAG_RST | FLAG_ACK,
                        0,
                        next_rx_seq,
                        sack,
                        Bytes::new(),
                        &mut client_icmp_seq,
                        &mut reply_tokens,
                        last_token,
                    ).await;
                }
                break;
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if now.duration_since(last_peer_rx) >= DEAD_PEER_TIMEOUT {
                    break;
                }
                // LAST_ACK bound: if peer already sent FIN (rx_closed), we queued our FIN,
                // peer has gone silent for >=3s, and every remaining unacked packet was retried >=4 times,
                // the final ACK was lost after peer exited cleanly.
                if rx_closed
                    && local_fin_seq.is_some()
                    && now.duration_since(last_peer_rx) >= Duration::from_secs(3)
                    && !tx_window.is_empty()
                    && tx_window.values().all(|e| e.sacked || e.retries >= 4)
                {
                    break;
                }

                // Retransmit unacked, non-SACKed packets whose RTO elapsed.
                let sack = compute_sack_bits(next_rx_seq, &rx_ooo);
                let mut retransmit_list: Vec<(u32, u8, Bytes)> = Vec::new();
                for (&seq, entry) in &mut tx_window {
                    if entry.sacked {
                        continue;
                    }
                    let mult = 1u32 << entry.retries.min(4);
                    let rto = BASE_RTO.saturating_mul(mult).min(MAX_RTO);
                    if now.duration_since(entry.sent_at) >= rto {
                        entry.sent_at = now;
                        entry.retries = entry.retries.saturating_add(1);
                        retransmit_list.push((seq, entry.flags, entry.payload.clone()));
                    }
                }
                for (seq, flags, payload) in retransmit_list {
                    send_pkt(
                        &sender,
                        peer_ip,
                        flags,
                        seq,
                        next_rx_seq,
                        sack,
                        payload,
                        &mut client_icmp_seq,
                        &mut reply_tokens,
                        last_token,
                    ).await;
                    last_tx_at = now;
                }

                // Client sends adaptive keepalive/NAT-token POLL so server can push unsolicited frames.
                if role.is_client {
                    let poll_gap = if now.duration_since(last_data_activity) < Duration::from_secs(3) {
                        IDLE_POLL_ACTIVE
                    } else {
                        IDLE_POLL_QUIET
                    };
                    if now.duration_since(last_tx_at) >= poll_gap {
                        send_pkt(
                            &sender,
                            peer_ip,
                            FLAG_POLL | FLAG_ACK,
                            0,
                            next_rx_seq,
                            sack,
                            Bytes::new(),
                            &mut client_icmp_seq,
                            &mut reply_tokens,
                            last_token,
                        ).await;
                        last_tx_at = now;
                    }
                }
            }
            _ = tx_notify.notified() => {
                continue;
            }
            maybe_in = inbound_rx.recv() => {
                let Some((src_ip, pkt)) = maybe_in else {
                    break;
                };
                if !role.is_client {
                    peer_ip = src_ip;
                }
                last_peer_rx = Instant::now();
                if !role.is_client {
                    let tok = (pkt.icmp_id, pkt.icmp_seq);
                    last_token = tok;
                    if reply_tokens.len() >= 64 {
                        reply_tokens.pop_front();
                    }
                    reply_tokens.push_back(tok);
                }

                // Re-ACK duplicate SYN cleanly so lost SYN-ACK never stalls handshake.
                if (pkt.flags & FLAG_SYN) != 0 && !role.is_client {
                    let sack = compute_sack_bits(next_rx_seq, &rx_ooo);
                    send_pkt(
                        &sender,
                        peer_ip,
                        FLAG_SYN | FLAG_ACK,
                        0,
                        next_rx_seq,
                        sack,
                        Bytes::new(),
                        &mut client_icmp_seq,
                        &mut reply_tokens,
                        last_token,
                    ).await;
                    continue;
                }

                if (pkt.flags & FLAG_RST) != 0 {
                    break;
                }

                // Process cumulative ACK + 32-bit selective ACK bitmask + SACK Fast Retransmit.
                if (pkt.flags & FLAG_ACK) != 0 {
                    let ack_seq = pkt.ack;
                    tx_window.retain(|&seq, entry| {
                        if seq_lt(seq, ack_seq) {
                            return false;
                        }
                        let diff = seq.wrapping_sub(ack_seq);
                        if (1..=32).contains(&diff) && (pkt.sack_bits & (1u32 << (diff - 1))) != 0 {
                            entry.sacked = true;
                        }
                        true
                    });

                    // SACK Fast Retransmit: re-send hole packets that already have >=2 higher SACKed packets.
                    let now_ack = Instant::now();
                    let sacked_seqs: Vec<u32> = tx_window
                        .iter()
                        .filter(|(_, e)| e.sacked)
                        .map(|(&s, _)| s)
                        .collect();
                    if sacked_seqs.len() >= 2 {
                        let sack = compute_sack_bits(next_rx_seq, &rx_ooo);
                        let mut fast_retx = Vec::new();
                        for (&seq, entry) in &mut tx_window {
                            if entry.sacked || now_ack.duration_since(entry.sent_at) < FAST_RETX_MIN_GAP {
                                continue;
                            }
                            let higher_sacked = sacked_seqs.iter().filter(|&&hs| seq_lt(seq, hs)).count();
                            if higher_sacked >= 2 {
                                entry.sent_at = now_ack;
                                entry.retries = entry.retries.saturating_add(1);
                                fast_retx.push((seq, entry.flags, entry.payload.clone()));
                            }
                        }
                        for (seq, flags, payload) in fast_retx {
                            send_pkt(
                                &sender,
                                peer_ip,
                                flags,
                                seq,
                                next_rx_seq,
                                sack,
                                payload,
                                &mut client_icmp_seq,
                                &mut reply_tokens,
                                last_token,
                            )
                            .await;
                            last_tx_at = now_ack;
                        }
                    }
                }

                let mut need_ack = !role.is_client
                    && (pkt.flags & FLAG_POLL) != 0
                    && Instant::now().duration_since(last_tx_at) >= Duration::from_secs(2);
                if (pkt.flags & FLAG_DATA) != 0 && !pkt.payload.is_empty() {
                    need_ack = true;
                    last_data_activity = Instant::now();
                    if seq_le(next_rx_seq, pkt.seq) {
                        let dist = pkt.seq.wrapping_sub(next_rx_seq) as usize;
                        if dist <= MAX_OOO_PACKETS {
                            rx_ooo.entry(pkt.seq).or_insert(pkt.payload);
                        }
                    }
                    if !flush_rx_to_plain(&plain_tx, &mut next_rx_seq, &mut rx_ooo) {
                        break;
                    }
                }

                if (pkt.flags & FLAG_FIN) != 0 {
                    need_ack = true;
                    peer_fin_seq = Some(pkt.seq);
                }

                if let Some(fseq) = peer_fin_seq {
                    if seq_le(fseq, next_rx_seq) && !rx_closed {
                        if fseq == next_rx_seq {
                            next_rx_seq = next_rx_seq.wrapping_add(1);
                        }
                        rx_closed = true;
                        // Close local AsyncRead half immediately (supports TCP-style half-close).
                        plain_tx = None;
                    }
                }

                // Immediately ACK received DATA/FIN unless loop step 1 can actually send a new packet
                // right now (piggyback only when tx_window has room, avoiding full-window ACK stall!).
                let will_piggyback =
                    !tx_shared.lock().unwrap().buf.is_empty() && tx_window.len() < WINDOW_SIZE;
                if need_ack && !will_piggyback {
                    let ack_flags = if role.is_client { FLAG_ACK | FLAG_POLL } else { FLAG_ACK };
                    let sack = compute_sack_bits(next_rx_seq, &rx_ooo);
                    send_pkt(
                        &sender,
                        peer_ip,
                        ack_flags,
                        0,
                        next_rx_seq,
                        sack,
                        Bytes::new(),
                        &mut client_icmp_seq,
                        &mut reply_tokens,
                        last_token,
                    ).await;
                    last_tx_at = Instant::now();
                }

                if rx_closed && local_fin_seq.is_some_and(|fs| !tx_window.contains_key(&fs)) {
                    // Send one redundant final ACK to protect against last-ACK packet loss.
                    let ack_flags = if role.is_client { FLAG_ACK | FLAG_POLL } else { FLAG_ACK };
                    let sack = compute_sack_bits(next_rx_seq, &rx_ooo);
                    send_pkt(
                        &sender,
                        peer_ip,
                        ack_flags,
                        0,
                        next_rx_seq,
                        sack,
                        Bytes::new(),
                        &mut client_icmp_seq,
                        &mut reply_tokens,
                        last_token,
                    ).await;
                    break;
                }
            }
        }
    }

    // Tear down cleanly and wake any blocked AsyncWrite/shutdown caller.
    {
        let mut g = tx_shared.lock().unwrap();
        g.closed = true;
        g.shutdown_done = true;
        if let Some(w) = g.writer_waker.take() {
            w.wake();
        }
    }
    drop(plain_tx);
    if let Some(cb) = on_close {
        cb();
    }
}

