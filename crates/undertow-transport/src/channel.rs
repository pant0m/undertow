use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use undertow_crypto::{
    decompress_adaptive, derive_bootstrap_key, DirectionalOpener, DirectionalSealer, AEAD_KEY_LEN,
};
use undertow_protocol::{
    encode_message_frame_with_keyring, encode_passthrough_frame, is_bootstrap_envelope_allowed,
    msg_type, open_bootstrap_envelope, open_payload_envelope, parse_wire_frame_parts, E2eKeyring,
    Header, InboundFrame, Message, ProtocolError, ENVELOPE_BOOTSTRAP_PSK, MAX_PAYLOAD_LEN,
    MAX_ROUTE_LEN,
};
use zeroize::Zeroizing;

#[cfg(feature = "quic")]
use crate::quic_mux::{QuicMuxOut, QuicMuxStats};
use crate::TransportError;

const HOP_AAD: &[u8] = b"ut-v2-hop-frame";
const MAX_ENCRYPTED_RECORD_LEN: usize = MAX_PAYLOAD_LEN + MAX_ROUTE_LEN + 1024;
const CTRL_QUEUE_CAPACITY: usize = 64;
const MAX_CTRL_BURST: usize = 16;

/// Returns `true` for latency-sensitive keepalive and child-onboarding control frames that carry
/// no ordering dependency on bulk stream/file data (`FILE_DATA`, `FORWARD_DATA`, `BACKWARD_DATA`,
/// `SOCKS_*`). Session-mutating frames (`E2E_KEY_*`, `NODE_OFFLINE`, `SHUTDOWN`, `*FIN`, `FILE_*`)
/// deliberately stay on the ordered data lane so key rotations and close signals never overtake
/// in-flight encrypted payloads.
#[inline]
fn is_priority_control_message(mt: u16) -> bool {
    matches!(
        mt,
        msg_type::HEARTBEAT
            | msg_type::HEARTBEAT_ACK
            | msg_type::CHILD_UUID_REQ
            | msg_type::CHILD_UUID_RES
    )
}

pub use crate::envelope::EnvelopeKeyResolver;
pub(crate) use crate::wire_io::read_unsealed_wire_frame;

pub type FrameObserver = Arc<dyn Fn(u16) + Send + Sync>;

pub struct ChannelSecurity {
    pub bootstrap_secret: String,
    pub keyring: Option<E2eKeyring>,
    pub hop_sealer: Option<DirectionalSealer>,
    pub hop_opener: Option<DirectionalOpener>,
    pub peer_identity_pub: Option<[u8; 32]>,
    pub peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
    pub envelope_keys: Option<EnvelopeKeyResolver>,
    pub http_mode: bool,
    pub observer: Option<FrameObserver>,
}

impl ChannelSecurity {
    pub fn plain_secret(secret: &str, http_mode: bool) -> Self {
        Self {
            bootstrap_secret: secret.to_string(),
            keyring: None,
            hop_sealer: None,
            hop_opener: None,
            peer_identity_pub: None,
            peer_cert: None,
            envelope_keys: None,
            http_mode,
            observer: None,
        }
    }
}

enum OutboundItem {
    Frame(Bytes),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct FrameSender {
    ctrl_tx: mpsc::Sender<Bytes>,
    tx: mpsc::Sender<OutboundItem>,
    #[cfg(feature = "quic")]
    quic_mux: Option<Arc<QuicMuxOut>>,
    bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
    keyring: Option<E2eKeyring>,
    close_tx: watch::Sender<bool>,
    peer_identity_pub: Option<[u8; 32]>,
    peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
    envelope_keys: Option<EnvelopeKeyResolver>,
    observer: Option<FrameObserver>,
}

impl FrameSender {
    #[cfg(feature = "quic")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_quic_mux(
        qmux: Arc<QuicMuxOut>,
        bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
        keyring: Option<E2eKeyring>,
        close_tx: watch::Sender<bool>,
        peer_identity_pub: Option<[u8; 32]>,
        peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
        envelope_keys: Option<EnvelopeKeyResolver>,
        observer: Option<FrameObserver>,
    ) -> Self {
        let (ctrl_tx, _) = mpsc::channel(1);
        let (tx, _) = mpsc::channel(1);
        Self {
            ctrl_tx,
            tx,
            quic_mux: Some(qmux),
            bootstrap_key,
            keyring,
            close_tx,
            peer_identity_pub,
            peer_cert,
            envelope_keys,
            observer,
        }
    }

    #[cfg(feature = "quic")]
    pub fn quic_stats(&self) -> Option<Arc<QuicMuxStats>> {
        self.quic_mux.as_ref().map(|q| q.stats().clone())
    }

    pub fn abort_writer(&self) {
        let _ = self.close_tx.send_replace(true);
    }

    pub fn peer_identity_pub(&self) -> Option<[u8; 32]> {
        self.peer_identity_pub
    }

    pub fn peer_cert(&self) -> Option<&undertow_protocol::fleet::NodeCertV1> {
        self.peer_cert.as_ref()
    }

    fn key_for_header(&self, header: &Header) -> Option<[u8; AEAD_KEY_LEN]> {
        self.envelope_keys.as_ref().and_then(|r| r.resolve(header))
    }

    pub fn keyring(&self) -> Option<&E2eKeyring> {
        self.keyring.as_ref()
    }

    fn key_ref(&self) -> Option<&[u8; AEAD_KEY_LEN]> {
        self.bootstrap_key.as_deref().map(|z| &**z)
    }

    pub async fn send_message(
        &self,
        header: Header,
        message: &Message,
    ) -> Result<(), TransportError> {
        let dyn_key = self.key_for_header(&header);
        let frame_bkey: Option<&[u8; AEAD_KEY_LEN]> = dyn_key.as_ref().or_else(|| self.key_ref());

        #[cfg(feature = "quic")]
        if let Some(qmux) = &self.quic_mux {
            return qmux
                .send_classified_message(
                    header,
                    message,
                    frame_bkey,
                    self.keyring.as_ref(),
                    self.observer.as_ref(),
                )
                .await;
        }

        let mt = message.message_type();
        if is_priority_control_message(mt) {
            let permit = self
                .ctrl_tx
                .reserve()
                .await
                .map_err(|_| TransportError::ChannelClosed)?;
            let frame = encode_message_frame_with_keyring(
                header,
                message,
                frame_bkey,
                self.keyring.as_ref(),
            )?;
            if let Some(obs) = &self.observer {
                obs(mt);
            }
            permit.send(frame);
            return Ok(());
        }

        let permit = self
            .tx
            .reserve()
            .await
            .map_err(|_| TransportError::ChannelClosed)?;
        let frame =
            encode_message_frame_with_keyring(header, message, frame_bkey, self.keyring.as_ref())?;
        if let Some(obs) = &self.observer {
            obs(mt);
        }
        permit.send(OutboundItem::Frame(frame));
        Ok(())
    }

    pub async fn send_passthrough(
        &self,
        header: &Header,
        opaque_payload: &[u8],
    ) -> Result<(), TransportError> {
        #[cfg(feature = "quic")]
        if let Some(qmux) = &self.quic_mux {
            return qmux
                .send_classified_passthrough(header, opaque_payload, self.observer.as_ref())
                .await;
        }

        let mt = header.message_type;
        if is_priority_control_message(mt) {
            let permit = self
                .ctrl_tx
                .reserve()
                .await
                .map_err(|_| TransportError::ChannelClosed)?;
            let frame = encode_passthrough_frame(header, opaque_payload)?;
            if let Some(obs) = &self.observer {
                obs(mt);
            }
            permit.send(frame);
            return Ok(());
        }

        let permit = self
            .tx
            .reserve()
            .await
            .map_err(|_| TransportError::ChannelClosed)?;
        let frame = encode_passthrough_frame(header, opaque_payload)?;
        if let Some(obs) = &self.observer {
            obs(mt);
        }
        permit.send(OutboundItem::Frame(frame));
        Ok(())
    }

    pub async fn flush(&self) -> Result<(), TransportError> {
        #[cfg(feature = "quic")]
        if let Some(qmux) = &self.quic_mux {
            return qmux.flush_all().await;
        }

        let (tx, rx) = oneshot::channel();
        self.tx
            .send(OutboundItem::Flush(tx))
            .await
            .map_err(|_| TransportError::ChannelClosed)?;
        rx.await.map_err(|_| TransportError::ChannelClosed)
    }
}

pub struct FrameReader<R> {
    reader: R,
    mux_rx: Option<mpsc::Receiver<Result<(Header, Bytes), TransportError>>>,
    #[cfg(feature = "quic")]
    quic_stats: Option<Arc<QuicMuxStats>>,
    local_uuid: String,
    bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
    keyring: Option<E2eKeyring>,
    hop_opener: Option<DirectionalOpener>,
    http_mode: bool,
    peer_identity_pub: Option<[u8; 32]>,
    peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
    envelope_keys: Option<EnvelopeKeyResolver>,
    observer: Option<FrameObserver>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, local_uuid: impl Into<String>, secret: &str) -> Self {
        Self {
            reader,
            mux_rx: None,
            #[cfg(feature = "quic")]
            quic_stats: None,
            local_uuid: local_uuid.into(),
            bootstrap_key: derive_bootstrap_key(secret).map(Arc::new),
            keyring: None,
            hop_opener: None,
            http_mode: false,
            peer_identity_pub: None,
            peer_cert: None,
            envelope_keys: None,
            observer: None,
        }
    }

    #[cfg(feature = "quic")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_quic_mux(
        reader: R,
        local_uuid: String,
        bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
        keyring: Option<E2eKeyring>,
        peer_identity_pub: Option<[u8; 32]>,
        peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
        envelope_keys: Option<EnvelopeKeyResolver>,
        observer: Option<FrameObserver>,
        mux_rx: mpsc::Receiver<Result<(Header, Bytes), TransportError>>,
        quic_stats: Arc<QuicMuxStats>,
    ) -> Self {
        Self {
            reader,
            mux_rx: Some(mux_rx),
            quic_stats: Some(quic_stats),
            local_uuid,
            bootstrap_key,
            keyring,
            hop_opener: None,
            http_mode: false,
            peer_identity_pub,
            peer_cert,
            envelope_keys,
            observer,
        }
    }

    #[cfg(feature = "quic")]
    pub fn quic_stats(&self) -> Option<Arc<QuicMuxStats>> {
        self.quic_stats.clone()
    }

    pub fn with_http_mode(mut self, http_mode: bool) -> Self {
        self.http_mode = http_mode;
        self
    }

    pub fn set_local_uuid(&mut self, uuid: impl Into<String>) {
        self.local_uuid = uuid.into();
    }

    pub fn set_keyring(&mut self, keyring: Option<E2eKeyring>) {
        self.keyring = keyring;
    }

    pub fn peer_identity_pub(&self) -> Option<[u8; 32]> {
        self.peer_identity_pub
    }

    pub fn peer_cert(&self) -> Option<&undertow_protocol::fleet::NodeCertV1> {
        self.peer_cert.as_ref()
    }

    fn header_bootstrap_key(
        &self,
        header: &Header,
        legacy: Option<&[u8; AEAD_KEY_LEN]>,
    ) -> Option<[u8; AEAD_KEY_LEN]> {
        self.envelope_keys
            .as_ref()
            .and_then(|r| r.resolve(header))
            .or_else(|| legacy.copied())
    }

    fn key_ref(&self) -> Option<&[u8; AEAD_KEY_LEN]> {
        self.bootstrap_key.as_deref().map(|z| &**z)
    }

    fn droppable_envelope_error(err: &ProtocolError) -> bool {
        matches!(
            err,
            ProtocolError::MissingE2eSession
                | ProtocolError::DowngradeRejected(_)
                | ProtocolError::InvalidEnvelopeTag(_)
                | ProtocolError::Crypto(_)
        )
    }

    fn finish_local_decode(
        header: Header,
        compressed: Vec<u8>,
    ) -> Result<InboundFrame, TransportError> {
        let plain = decompress_adaptive(&compressed).map_err(ProtocolError::from)?;
        let message = Message::decode_payload_bytes(header.message_type, Bytes::from(plain))?;
        Ok(InboundFrame::Local { header, message })
    }

    fn open_local_payload(
        &mut self,
        header: &Header,
        data_buf: &[u8],
        bkey: Option<&[u8; AEAD_KEY_LEN]>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        // Per-packet AEAD, downgrade, replay, or key-epoch failures drop only this frame (never
        // delivered to the application) rather than tearing down the whole transport link.
        // Stream framing errors (length, UTF-8, header parse) still fail the connection.
        if data_buf.first().copied() == Some(ENVELOPE_BOOTSTRAP_PSK)
            && !is_bootstrap_envelope_allowed(header.message_type)
            && self
                .keyring
                .as_ref()
                .is_some_and(|kr| kr.is_inbound_e2e_locked(&header.sender))
        {
            return Ok(None);
        }
        let is_e2e = data_buf.first().copied() != Some(ENVELOPE_BOOTSTRAP_PSK);
        let opened = if !is_e2e {
            open_bootstrap_envelope(header, data_buf, bkey)
        } else {
            open_payload_envelope(header, data_buf, bkey, self.keyring.as_ref())
        };
        match opened {
            Ok(v) => {
                if is_e2e {
                    if let Some(kr) = &self.keyring {
                        kr.note_inbound_e2e(&header.sender);
                    }
                }
                Ok(Some(v))
            }
            Err(e) if Self::droppable_envelope_error(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn decode_local_or_forward(
        &mut self,
        header: Header,
        data_buf: Bytes,
        legacy_bkey: Option<&[u8; AEAD_KEY_LEN]>,
    ) -> Result<Option<InboundFrame>, TransportError> {
        if !header.should_decrypt_for(&self.local_uuid) {
            return Ok(Some(InboundFrame::Forward {
                header,
                opaque_payload: data_buf,
            }));
        }
        let bkey = self.header_bootstrap_key(&header, legacy_bkey);
        match self.open_local_payload(&header, &data_buf, bkey.as_ref())? {
            Some(compressed) => Self::finish_local_decode(header, compressed).map(Some),
            None => Ok(None),
        }
    }

    pub async fn read_frame(&mut self) -> Result<InboundFrame, TransportError> {
        loop {
            let bkey = self.key_ref().copied();

            let (header, data_buf) = if let Some(mux_rx) = self.mux_rx.as_mut() {
                match mux_rx.recv().await {
                    Some(Ok(parts)) => parts,
                    Some(Err(e)) => return Err(e),
                    None => {
                        return Err(TransportError::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "QUIC multi-stream channel closed",
                        )));
                    }
                }
            } else {
                if self.http_mode {
                    crate::http::skip_http_header(&mut self.reader).await?;
                }
                if let Some(opener) = self.hop_opener.as_mut() {
                    let ct_len = self.reader.read_u32().await? as usize;
                    if ct_len == 0 || ct_len > MAX_ENCRYPTED_RECORD_LEN {
                        return Err(ProtocolError::PayloadTooLong(ct_len as u64).into());
                    }
                    let mut ct_buf = vec![0u8; ct_len];
                    self.reader.read_exact(&mut ct_buf).await?;
                    let raw_frame = opener.open(HOP_AAD, &ct_buf).map_err(ProtocolError::from)?;
                    parse_wire_frame_parts(&raw_frame)?
                } else {
                    match crate::wire_io::read_unsealed_wire_frame(&mut self.reader).await? {
                        Some(parts) => parts,
                        None => {
                            return Err(TransportError::Io(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "peer closed frame stream",
                            )));
                        }
                    }
                }
            };

            let Some(frame) = self.decode_local_or_forward(header, data_buf, bkey.as_ref())? else {
                continue;
            };

            if let Some(obs) = &self.observer {
                let mt = match &frame {
                    InboundFrame::Local { header, .. } | InboundFrame::Forward { header, .. } => {
                        header.message_type
                    }
                };
                obs(mt);
            }
            return Ok(frame);
        }
    }
}

pub fn spawn_frame_channel<S>(
    stream: S,
    local_uuid: impl Into<String>,
    secret: &str,
    queue_capacity: usize,
) -> (
    FrameReader<ReadHalf<S>>,
    FrameSender,
    JoinHandle<Result<(), TransportError>>,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_frame_channel_with_security(
        stream,
        local_uuid,
        queue_capacity,
        ChannelSecurity::plain_secret(secret, false),
    )
}

pub fn spawn_frame_channel_with_mode<S>(
    stream: S,
    local_uuid: impl Into<String>,
    secret: &str,
    queue_capacity: usize,
    http_mode: bool,
) -> (
    FrameReader<ReadHalf<S>>,
    FrameSender,
    JoinHandle<Result<(), TransportError>>,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_frame_channel_with_security(
        stream,
        local_uuid,
        queue_capacity,
        ChannelSecurity::plain_secret(secret, http_mode),
    )
}

async fn write_outbound_frame<W: AsyncWrite + Unpin>(
    write_half: &mut W,
    hop_sealer: &mut Option<DirectionalSealer>,
    http_mode: bool,
    frame: Bytes,
    unflushed_frames: &mut usize,
    force_flush: bool,
) -> Result<(), TransportError> {
    let wire_payload: Bytes = if let Some(sealer) = hop_sealer.as_mut() {
        let ct = sealer.seal(HOP_AAD, &frame).map_err(ProtocolError::from)?;
        let mut rec = Vec::with_capacity(4 + ct.len());
        rec.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        rec.extend_from_slice(&ct);
        Bytes::from(rec)
    } else {
        frame
    };
    let final_bytes = if http_mode {
        crate::http::wrap_http_frame(&wire_payload)
    } else {
        wire_payload
    };
    write_half.write_all(&final_bytes).await?;
    *unflushed_frames += 1;
    if force_flush || *unflushed_frames >= 16 {
        write_half.flush().await?;
        *unflushed_frames = 0;
    }
    Ok(())
}

pub fn spawn_frame_channel_with_security<S>(
    stream: S,
    local_uuid: impl Into<String>,
    queue_capacity: usize,
    security: ChannelSecurity,
) -> (
    FrameReader<ReadHalf<S>>,
    FrameSender,
    JoinHandle<Result<(), TransportError>>,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ChannelSecurity {
        bootstrap_secret,
        keyring,
        mut hop_sealer,
        hop_opener,
        peer_identity_pub,
        peer_cert,
        envelope_keys,
        http_mode,
        observer,
    } = security;

    let (read_half, mut write_half) = tokio::io::split(stream);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Bytes>(CTRL_QUEUE_CAPACITY);
    let (tx, mut rx) = mpsc::channel::<OutboundItem>(queue_capacity.max(16));
    let (close_tx, mut close_rx) = watch::channel(false);
    let bootstrap_key = derive_bootstrap_key(&bootstrap_secret).map(Arc::new);

    let writer_task = tokio::spawn(async move {
        let mut watch_close_open = true;
        let mut ctrl_open = true;
        let mut data_open = true;
        let mut ctrl_burst: usize = 0;
        let mut unflushed_frames: usize = 0;

        while ctrl_open || data_open {
            // Bounded priority fairness: after MAX_CTRL_BURST consecutive control frames, service
            // one ready item from the bulk data lane so control bursts can never starve data.
            if ctrl_burst >= MAX_CTRL_BURST && data_open {
                match rx.try_recv() {
                    Ok(OutboundItem::Frame(frame)) => {
                        ctrl_burst = 0;
                        let flush_now = ctrl_rx.is_empty() && rx.is_empty();
                        write_outbound_frame(
                            &mut write_half,
                            &mut hop_sealer,
                            http_mode,
                            frame,
                            &mut unflushed_frames,
                            flush_now,
                        )
                        .await?;
                        continue;
                    }
                    Ok(OutboundItem::Flush(done)) => {
                        ctrl_burst = 0;
                        while let Ok(cframe) = ctrl_rx.try_recv() {
                            write_outbound_frame(
                                &mut write_half,
                                &mut hop_sealer,
                                http_mode,
                                cframe,
                                &mut unflushed_frames,
                                false,
                            )
                            .await?;
                        }
                        write_half.flush().await?;
                        unflushed_frames = 0;
                        let _ = done.send(());
                        continue;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {
                        ctrl_burst = 0;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        data_open = false;
                        ctrl_burst = 0;
                        continue;
                    }
                }
            }

            tokio::select! {
                biased;
                res = close_rx.changed(), if watch_close_open => {
                    match res {
                        Ok(()) => {
                            if *close_rx.borrow_and_update() {
                                break;
                            }
                        }
                        Err(_) => {
                            watch_close_open = false;
                        }
                    }
                }
                cframe = ctrl_rx.recv(), if ctrl_open => {
                    match cframe {
                        Some(frame) => {
                            ctrl_burst += 1;
                            let flush_now = ctrl_rx.is_empty();
                            write_outbound_frame(
                                &mut write_half,
                                &mut hop_sealer,
                                http_mode,
                                frame,
                                &mut unflushed_frames,
                                flush_now,
                            )
                            .await?;
                        }
                        None => {
                            ctrl_open = false;
                        }
                    }
                }
                item = rx.recv(), if data_open => {
                    ctrl_burst = 0;
                    match item {
                        Some(OutboundItem::Frame(frame)) => {
                            let flush_now = ctrl_rx.is_empty() && rx.is_empty();
                            write_outbound_frame(
                                &mut write_half,
                                &mut hop_sealer,
                                http_mode,
                                frame,
                                &mut unflushed_frames,
                                flush_now,
                            )
                            .await?;
                        }
                        Some(OutboundItem::Flush(done)) => {
                            while let Ok(cframe) = ctrl_rx.try_recv() {
                                write_outbound_frame(
                                    &mut write_half,
                                    &mut hop_sealer,
                                    http_mode,
                                    cframe,
                                    &mut unflushed_frames,
                                    false,
                                )
                                .await?;
                            }
                            write_half.flush().await?;
                            unflushed_frames = 0;
                            let _ = done.send(());
                        }
                        None => {
                            data_open = false;
                        }
                    }
                }
            }
        }
        let _ = write_half.flush().await;
        let _ = write_half.shutdown().await;
        Ok(())
    });

    let reader = FrameReader {
        reader: read_half,
        mux_rx: None,
        #[cfg(feature = "quic")]
        quic_stats: None,
        local_uuid: local_uuid.into(),
        bootstrap_key: bootstrap_key.clone(),
        keyring: keyring.clone(),
        hop_opener,
        http_mode,
        peer_identity_pub,
        peer_cert: peer_cert.clone(),
        envelope_keys: envelope_keys.clone(),
        observer: observer.clone(),
    };
    let sender = FrameSender {
        ctrl_tx,
        tx,
        #[cfg(feature = "quic")]
        quic_mux: None,
        bootstrap_key,
        keyring,
        close_tx,
        peer_identity_pub,
        peer_cert,
        envelope_keys,
        observer,
    };
    (reader, sender, writer_task)
}
