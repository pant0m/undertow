use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncWriteExt, ReadHalf};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use undertow_crypto::{derive_bootstrap_key, AEAD_KEY_LEN};
use undertow_protocol::{msg_type, E2eKeyring, Header, Message};

use crate::channel::{ChannelSecurity, FrameObserver, FrameReader, FrameSender};
use crate::wire_io::read_unsealed_wire_frame;
use crate::quic::QuicBiStream;
use crate::{BoxStream, TransportError};

/// Number of independent native QUIC unidirectional data lanes opened on demand per QUIC link.
pub const QUIC_DATA_LANES: usize = 16;
const MAX_INBOUND_UNI_STREAMS: usize = 64;
const CTRL_LANE_CAPACITY: usize = 64;

/// Lock-free runtime counters exposing native QUIC multi-stream & RFC 9221 Datagram utilization.
#[derive(Default, Debug)]
pub struct QuicMuxStats {
    pub uni_streams_opened: AtomicU64,
    pub uni_streams_accepted: AtomicU64,
    pub datagrams_sent: AtomicU64,
    pub datagrams_received: AtomicU64,
    pub control_frames_sent: AtomicU64,
    pub data_stream_frames_sent: AtomicU64,
}

pub(crate) enum QuicLaneItem {
    Frame(Bytes),
    Flush(oneshot::Sender<()>),
}

enum QuicRoute {
    Control,
    DataLane(usize),
    Datagram { fallback_lane: usize },
}

pub(crate) struct QuicMuxOut {
    conn: quinn::Connection,
    ctrl_tx: mpsc::Sender<QuicLaneItem>,
    lanes_tx: Vec<mpsc::Sender<QuicLaneItem>>,
    stats: Arc<QuicMuxStats>,
}

impl QuicMuxOut {
    pub fn stats(&self) -> &Arc<QuicMuxStats> {
        &self.stats
    }

    pub async fn send_classified_message(
        &self,
        header: Header,
        message: &Message,
        bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
        keyring: Option<&E2eKeyring>,
        observer: Option<&FrameObserver>,
    ) -> Result<(), TransportError> {
        let mt = message.message_type();
        let route = classify_message_route(&header, message);
        match route {
            QuicRoute::Datagram { fallback_lane } => {
                let frame = undertow_protocol::encode_message_frame_with_keyring(
                    header,
                    message,
                    bootstrap_key,
                    keyring,
                )?;
                if let Some(obs) = observer {
                    obs(mt);
                }
                if self.try_send_datagram(&frame) {
                    return Ok(());
                }
                self.lanes_tx[fallback_lane]
                    .send(QuicLaneItem::Frame(frame))
                    .await
                    .map_err(|_| TransportError::ChannelClosed)?;
                self.stats
                    .data_stream_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            QuicRoute::Control => {
                let permit = self
                    .ctrl_tx
                    .reserve()
                    .await
                    .map_err(|_| TransportError::ChannelClosed)?;
                let frame = undertow_protocol::encode_message_frame_with_keyring(
                    header,
                    message,
                    bootstrap_key,
                    keyring,
                )?;
                if let Some(obs) = observer {
                    obs(mt);
                }
                permit.send(QuicLaneItem::Frame(frame));
                self.stats
                    .control_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            QuicRoute::DataLane(lane) => {
                let permit = self.lanes_tx[lane]
                    .reserve()
                    .await
                    .map_err(|_| TransportError::ChannelClosed)?;
                let frame = undertow_protocol::encode_message_frame_with_keyring(
                    header,
                    message,
                    bootstrap_key,
                    keyring,
                )?;
                if let Some(obs) = observer {
                    obs(mt);
                }
                permit.send(QuicLaneItem::Frame(frame));
                self.stats
                    .data_stream_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    pub async fn send_classified_passthrough(
        &self,
        header: &Header,
        opaque_payload: &[u8],
        observer: Option<&FrameObserver>,
    ) -> Result<(), TransportError> {
        let mt = header.message_type;
        let route = classify_passthrough_route(header);
        match route {
            QuicRoute::Datagram { fallback_lane } => {
                let frame = undertow_protocol::encode_passthrough_frame(header, opaque_payload)?;
                if let Some(obs) = observer {
                    obs(mt);
                }
                if self.try_send_datagram(&frame) {
                    return Ok(());
                }
                self.lanes_tx[fallback_lane]
                    .send(QuicLaneItem::Frame(frame))
                    .await
                    .map_err(|_| TransportError::ChannelClosed)?;
                self.stats
                    .data_stream_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            QuicRoute::Control => {
                let permit = self
                    .ctrl_tx
                    .reserve()
                    .await
                    .map_err(|_| TransportError::ChannelClosed)?;
                let frame = undertow_protocol::encode_passthrough_frame(header, opaque_payload)?;
                if let Some(obs) = observer {
                    obs(mt);
                }
                permit.send(QuicLaneItem::Frame(frame));
                self.stats
                    .control_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            QuicRoute::DataLane(lane) => {
                let permit = self.lanes_tx[lane]
                    .reserve()
                    .await
                    .map_err(|_| TransportError::ChannelClosed)?;
                let frame = undertow_protocol::encode_passthrough_frame(header, opaque_payload)?;
                if let Some(obs) = observer {
                    obs(mt);
                }
                permit.send(QuicLaneItem::Frame(frame));
                self.stats
                    .data_stream_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn try_send_datagram(&self, frame: &Bytes) -> bool {
        let Some(max_sz) = self.conn.max_datagram_size() else {
            return false;
        };
        if frame.len() > max_sz {
            return false;
        }
        if self.conn.send_datagram(frame.clone()).is_ok() {
            self.stats.datagrams_sent.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub async fn flush_all(&self) -> Result<(), TransportError> {
        let mut waiters = Vec::with_capacity(1 + self.lanes_tx.len());
        let (ctx_tx, ctx_rx) = oneshot::channel();
        self.ctrl_tx
            .send(QuicLaneItem::Flush(ctx_tx))
            .await
            .map_err(|_| TransportError::ChannelClosed)?;
        waiters.push(ctx_rx);

        for lane_tx in &self.lanes_tx {
            let (tx, rx) = oneshot::channel();
            lane_tx
                .send(QuicLaneItem::Flush(tx))
                .await
                .map_err(|_| TransportError::ChannelClosed)?;
            waiters.push(rx);
        }
        for rx in waiters {
            rx.await.map_err(|_| TransportError::ChannelClosed)?;
        }
        Ok(())
    }
}

#[inline]
fn fnv1a_mix(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

#[inline]
fn lane_for_seq(family: u8, seq: u64) -> usize {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    h = fnv1a_mix(h, &[family]);
    h = fnv1a_mix(h, &seq.to_le_bytes());
    (h as usize) % QUIC_DATA_LANES
}

#[inline]
fn lane_for_pair(sender: &str, accepter: &str, family: u8) -> usize {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    h = fnv1a_mix(h, &[family]);
    h = fnv1a_mix(h, sender.as_bytes());
    h = fnv1a_mix(h, b"->");
    h = fnv1a_mix(h, accepter.as_bytes());
    (h as usize) % QUIC_DATA_LANES
}

fn classify_message_route(header: &Header, message: &Message) -> QuicRoute {
    match message {
        Message::SocksUdpData { seq, .. } => QuicRoute::Datagram {
            fallback_lane: lane_for_seq(3, *seq),
        },
        Message::ForwardStart { seq, .. }
        | Message::ForwardData { seq, .. }
        | Message::ForwardFin { seq } => QuicRoute::DataLane(lane_for_seq(1, *seq)),
        Message::BackwardSeq { seq, .. }
        | Message::BackwardData { seq, .. }
        | Message::BackwardFin { seq } => QuicRoute::DataLane(lane_for_seq(2, *seq)),
        Message::SocksTcpData { seq, .. } | Message::SocksTcpFin { seq } => {
            QuicRoute::DataLane(lane_for_seq(3, *seq))
        }
        Message::FileStatReq { .. }
        | Message::FileStatRes { .. }
        | Message::FileData { .. }
        | Message::FileErr { .. }
        | Message::FileDownReq { .. }
        | Message::FileDownRes { .. } => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 4))
        }
        Message::ShellReq { .. }
        | Message::ShellRes { .. }
        | Message::ShellCommand { .. }
        | Message::ShellResult { .. }
        | Message::ShellExit { .. }
        | Message::ShellResize { .. } => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 5))
        }
        Message::SSHReq { .. }
        | Message::SSHRes { .. }
        | Message::SSHCommand { .. }
        | Message::SSHResult { .. }
        | Message::SSHExit { .. } => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 6))
        }
        _ => QuicRoute::Control,
    }
}

fn classify_passthrough_route(header: &Header) -> QuicRoute {
    match header.message_type {
        msg_type::SOCKS_UDP_DATA => QuicRoute::Datagram {
            fallback_lane: lane_for_pair(&header.sender, &header.accepter, 3),
        },
        msg_type::FORWARD_START | msg_type::FORWARD_DATA | msg_type::FORWARD_FIN => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 1))
        }
        msg_type::BACKWARD_SEQ | msg_type::BACKWARD_DATA | msg_type::BACKWARD_FIN => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 2))
        }
        msg_type::SOCKS_TCP_DATA | msg_type::SOCKS_TCP_FIN => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 3))
        }
        msg_type::FILE_STAT_REQ
        | msg_type::FILE_STAT_RES
        | msg_type::FILE_DATA
        | msg_type::FILE_ERR
        | msg_type::FILE_DOWN_REQ
        | msg_type::FILE_DOWN_RES => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 4))
        }
        msg_type::SHELL_REQ
        | msg_type::SHELL_RES
        | msg_type::SHELL_COMMAND
        | msg_type::SHELL_RESULT
        | msg_type::SHELL_EXIT
        | msg_type::SHELL_RESIZE => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 5))
        }
        msg_type::SSH_REQ
        | msg_type::SSH_RES
        | msg_type::SSH_COMMAND
        | msg_type::SSH_RESULT
        | msg_type::SSH_EXIT => {
            QuicRoute::DataLane(lane_for_pair(&header.sender, &header.accepter, 6))
        }
        _ => QuicRoute::Control,
    }
}

async fn run_primary_ctrl_writer(
    mut primary_send: quinn::SendStream,
    mut ctrl_rx: mpsc::Receiver<QuicLaneItem>,
    mut close_rx: watch::Receiver<bool>,
) -> Result<quinn::SendStream, TransportError> {
    let mut watch_open = true;
    loop {
        tokio::select! {
            biased;
            res = close_rx.changed(), if watch_open => {
                match res {
                    Ok(()) if *close_rx.borrow_and_update() => break,
                    Ok(()) => {}
                    Err(_) => watch_open = false,
                }
            }
            item = ctrl_rx.recv() => {
                match item {
                    Some(QuicLaneItem::Frame(frame)) => {
                        primary_send
                            .write_all(&frame)
                            .await
                            .map_err(io::Error::from)?;
                        if ctrl_rx.is_empty() {
                            primary_send.flush().await?;
                        }
                    }
                    Some(QuicLaneItem::Flush(done)) => {
                        primary_send.flush().await?;
                        let _ = done.send(());
                    }
                    None => break,
                }
            }
        }
    }
    let _ = primary_send.flush().await;
    Ok(primary_send)
}

async fn run_lazy_data_lane_writer(
    conn: quinn::Connection,
    mut lane_rx: mpsc::Receiver<QuicLaneItem>,
    mut close_rx: watch::Receiver<bool>,
    stats: Arc<QuicMuxStats>,
) -> Result<(), TransportError> {
    let mut stream_opt: Option<quinn::SendStream> = None;
    let mut watch_open = true;
    let mut unflushed = 0usize;

    loop {
        tokio::select! {
            biased;
            res = close_rx.changed(), if watch_open => {
                match res {
                    Ok(()) if *close_rx.borrow_and_update() => break,
                    Ok(()) => {}
                    Err(_) => watch_open = false,
                }
            }
            item = lane_rx.recv() => {
                match item {
                    Some(QuicLaneItem::Frame(frame)) => {
                        let send = match stream_opt.as_mut() {
                            Some(s) => s,
                            None => {
                                let opened = conn
                                    .open_uni()
                                    .await
                                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                                stats.uni_streams_opened.fetch_add(1, Ordering::Relaxed);
                                stream_opt.insert(opened)
                            }
                        };
                        send.write_all(&frame).await.map_err(io::Error::from)?;
                        unflushed += 1;
                        if lane_rx.is_empty() || unflushed >= 16 {
                            send.flush().await?;
                            unflushed = 0;
                        }
                    }
                    Some(QuicLaneItem::Flush(done)) => {
                        if let Some(send) = stream_opt.as_mut() {
                            send.flush().await?;
                            unflushed = 0;
                        }
                        let _ = done.send(());
                    }
                    None => break,
                }
            }
        }
    }

    if let Some(mut send) = stream_opt {
        let _ = send.flush().await;
        let _ = send.finish();
    }
    Ok(())
}

async fn drain_uni_stream(
    mut recv: quinn::RecvStream,
    in_tx: mpsc::Sender<Result<(Header, Bytes), TransportError>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    while let Ok(Some(parts)) = read_unsealed_wire_frame(&mut recv).await {
        if in_tx.send(Ok(parts)).await.is_err() {
            break;
        }
    }
}

fn spawn_quic_inbound_tasks(
    mut primary_recv: quinn::RecvStream,
    conn: quinn::Connection,
    stats: Arc<QuicMuxStats>,
    in_tx: mpsc::Sender<Result<(Header, Bytes), TransportError>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let dgram_conn = conn.clone();
        let dgram_tx = in_tx.clone();
        let dgram_stats = stats.clone();
        let dgram_task = tokio::spawn(async move {
            while let Ok(dgram) = dgram_conn.read_datagram().await {
                if let Ok((hdr, payload)) = undertow_protocol::parse_wire_frame_parts(&dgram) {
                    // Zero-trust filter: only unreliable UDP data frames may enter via RFC 9221 Datagrams.
                    if hdr.message_type == msg_type::SOCKS_UDP_DATA {
                        dgram_stats
                            .datagrams_received
                            .fetch_add(1, Ordering::Relaxed);
                        if dgram_tx.send(Ok((hdr, payload))).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (stop_uni_tx, mut stop_uni_rx) = watch::channel(false);
        let uni_conn = conn;
        let uni_tx = in_tx.clone();
        let uni_stats = stats;
        let uni_accept_task = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(MAX_INBOUND_UNI_STREAMS));
            let mut readers = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop_uni_rx.changed() => break,
                    Some(_) = readers.join_next(), if !readers.is_empty() => {}
                    accepted = uni_conn.accept_uni() => {
                        match accepted {
                            Ok(recv) => {
                                let Ok(permit) = sem.clone().acquire_owned().await else {
                                    break;
                                };
                                uni_stats
                                    .uni_streams_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                                readers.spawn(drain_uni_stream(recv, uni_tx.clone(), permit));
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            // Brief grace window to pick up any uni-streams opened just prior to Stream 0 FIN
            // and drain all accepted uni-stream readers cleanly before signaling channel EOF.
            while let Ok(Ok(recv)) = timeout(Duration::from_millis(30), uni_conn.accept_uni()).await
            {
                if let Ok(permit) = sem.clone().try_acquire_owned() {
                    uni_stats
                        .uni_streams_accepted
                        .fetch_add(1, Ordering::Relaxed);
                    readers.spawn(drain_uni_stream(recv, uni_tx.clone(), permit));
                }
            }
            let _ = timeout(Duration::from_secs(2), async {
                while readers.join_next().await.is_some() {}
            })
            .await;
        });

        // Anchor lifecycle on Primary Control Stream #0.
        loop {
            match read_unsealed_wire_frame(&mut primary_recv).await {
                Ok(Some(parts)) => {
                    if in_tx.send(Ok(parts)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = in_tx.send(Err(e)).await;
                    break;
                }
            }
        }

        let _ = stop_uni_tx.send_replace(true);
        dgram_task.abort();
        let _ = uni_accept_task.await;
    })
}

/// Spawns a native multi-stream + RFC 9221 Datagram QUIC transport channel after mutual
/// cryptographic handshake has succeeded on Primary Stream #0 (`bi`).
pub fn spawn_quic_multistream_channel(
    bi: QuicBiStream,
    local_uuid: impl Into<String>,
    queue_capacity: usize,
    security: ChannelSecurity,
) -> (
    FrameReader<ReadHalf<BoxStream>>,
    FrameSender,
    JoinHandle<Result<(), TransportError>>,
) {
    let (primary_recv, primary_send, conn_opt, endpoint_opt) = bi.into_parts();
    let conn = conn_opt.expect("authenticated QuicBiStream must carry active quinn::Connection");

    let ChannelSecurity {
        bootstrap_secret,
        keyring,
        hop_sealer: _,
        hop_opener: _,
        peer_identity_pub,
        peer_cert,
        envelope_keys,
        http_mode: _,
        observer,
    } = security;

    let bootstrap_key = derive_bootstrap_key(&bootstrap_secret).map(Arc::new);
    let stats = Arc::new(QuicMuxStats::default());
    let (close_tx, close_rx) = watch::channel(false);

    let lane_cap = queue_capacity.max(16);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<QuicLaneItem>(CTRL_LANE_CAPACITY);
    let mut lanes_tx = Vec::with_capacity(QUIC_DATA_LANES);
    let mut lane_tasks = JoinSet::new();

    for _ in 0..QUIC_DATA_LANES {
        let (ltx, lrx) = mpsc::channel::<QuicLaneItem>(lane_cap);
        lanes_tx.push(ltx);
        lane_tasks.spawn(run_lazy_data_lane_writer(
            conn.clone(),
            lrx,
            close_rx.clone(),
            stats.clone(),
        ));
    }

    let (in_tx, in_rx) = mpsc::channel::<Result<(Header, Bytes), TransportError>>(512);
    let inbound_task = spawn_quic_inbound_tasks(primary_recv, conn.clone(), stats.clone(), in_tx);

    let conn_for_writer = conn.clone();
    let close_check_rx = close_rx.clone();
    let writer_task = tokio::spawn(async move {
        let _keep_inbound = inbound_task;
        let ctrl_res = run_primary_ctrl_writer(primary_send, ctrl_rx, close_rx).await;

        let mut first_err: Option<TransportError> = None;
        while let Some(joined) = lane_tasks.join_next().await {
            if let Ok(Err(e)) = joined {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }

        // Finish Primary Stream #0 AFTER all data uni-streams have emitted their FINs so the peer
        // never observes Stream 0 EOF before opened data uni-streams have queued their final bytes.
        match ctrl_res {
            Ok(mut primary_send) => {
                let _ = primary_send.finish();
            }
            Err(e) if first_err.is_none() => {
                first_err = Some(e);
            }
            Err(_) => {}
        }

        if *close_check_rx.borrow() {
            let _ = timeout(Duration::from_millis(250), conn_for_writer.closed()).await;
        } else {
            let _ = timeout(Duration::from_secs(2), conn_for_writer.closed()).await;
        }
        drop(conn_for_writer);
        drop(endpoint_opt);

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    });

    let qmux = Arc::new(QuicMuxOut {
        conn,
        ctrl_tx,
        lanes_tx,
        stats: stats.clone(),
    });

    let (dummy_a, _dummy_b) = tokio::io::duplex(1);
    let (dummy_read, _dummy_write) = tokio::io::split(Box::new(dummy_a) as BoxStream);

    let reader = FrameReader::from_quic_mux(
        dummy_read,
        local_uuid.into(),
        bootstrap_key.clone(),
        keyring.clone(),
        peer_identity_pub,
        peer_cert.clone(),
        envelope_keys.clone(),
        observer.clone(),
        in_rx,
        stats,
    );
    let sender = FrameSender::from_quic_mux(
        qmux,
        bootstrap_key,
        keyring,
        close_tx,
        peer_identity_pub,
        peer_cert,
        envelope_keys,
        observer,
    );
    (reader, sender, writer_task)
}
