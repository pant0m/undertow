use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use undertow_crypto::{decompress_adaptive, derive_bootstrap_key, DirectionalOpener, AEAD_KEY_LEN};
use undertow_protocol::{
    is_bootstrap_envelope_allowed, open_bootstrap_envelope, open_payload_envelope,
    parse_wire_frame_parts, E2eKeyring, Header, InboundFrame, Message, ProtocolError,
    ENVELOPE_BOOTSTRAP_PSK, ENVELOPE_E2E_SESSION,
};
use zeroize::Zeroizing;

#[cfg(feature = "quic")]
use crate::quic_mux::QuicMuxStats;
use crate::TransportError;

use super::{EnvelopeKeyResolver, FrameObserver, HOP_AAD, MAX_ENCRYPTED_RECORD_LEN};

const MAX_PENDING_EARLY_E2E: usize = 64;
const PENDING_EARLY_E2E_TTL: Duration = Duration::from_secs(2);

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
    pending_early_e2e: VecDeque<(Header, Bytes, Instant)>,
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
            pending_early_e2e: VecDeque::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_stream_parts(
        reader: R,
        local_uuid: String,
        bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
        keyring: Option<E2eKeyring>,
        hop_opener: Option<DirectionalOpener>,
        http_mode: bool,
        peer_identity_pub: Option<[u8; 32]>,
        peer_cert: Option<undertow_protocol::fleet::NodeCertV1>,
        envelope_keys: Option<EnvelopeKeyResolver>,
        observer: Option<FrameObserver>,
    ) -> Self {
        Self {
            reader,
            mux_rx: None,
            #[cfg(feature = "quic")]
            quic_stats: None,
            local_uuid,
            bootstrap_key,
            keyring,
            hop_opener,
            http_mode,
            peer_identity_pub,
            peer_cert,
            envelope_keys,
            observer,
            pending_early_e2e: VecDeque::new(),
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
            pending_early_e2e: VecDeque::new(),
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

    fn try_drain_ready_early_e2e(
        &mut self,
        legacy_bkey: Option<&[u8; AEAD_KEY_LEN]>,
    ) -> Result<Option<InboundFrame>, TransportError> {
        if self.pending_early_e2e.is_empty() {
            return Ok(None);
        }
        let now = Instant::now();
        self.pending_early_e2e
            .retain(|(_, _, ts)| now.duration_since(*ts) <= PENDING_EARLY_E2E_TTL);
        while let Some(pos) = self.pending_early_e2e.iter().position(|(hdr, _, _)| {
            self.keyring
                .as_ref()
                .is_some_and(|kr| kr.has_session(&hdr.sender))
        }) {
            let (header, data_buf, _) = self.pending_early_e2e.remove(pos).unwrap();
            let bkey = self.header_bootstrap_key(&header, legacy_bkey);
            if let Some(compressed) = self.open_local_payload(&header, &data_buf, bkey.as_ref())? {
                return Self::finish_local_decode(header, compressed).map(Some);
            }
        }
        Ok(None)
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
        // On multi-stream QUIC links, a newly encrypted `0x02` data-lane frame can legally
        // overtake `E2eKeyEstablish` on Control Stream #0 by milliseconds. Hold a small bounded
        // FIFO window so those frames decrypt cleanly the moment the E2E key is installed.
        if self.mux_rx.is_some()
            && data_buf.first().copied() == Some(ENVELOPE_E2E_SESSION)
            && self
                .keyring
                .as_ref()
                .is_some_and(|kr| !kr.has_session(&header.sender))
        {
            let now = Instant::now();
            self.pending_early_e2e
                .retain(|(_, _, ts)| now.duration_since(*ts) <= PENDING_EARLY_E2E_TTL);
            if self.pending_early_e2e.len() >= MAX_PENDING_EARLY_E2E {
                self.pending_early_e2e.pop_front();
            }
            self.pending_early_e2e.push_back((header, data_buf, now));
            return Ok(None);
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

            if let Some(frame) = self.try_drain_ready_early_e2e(bkey.as_ref())? {
                if let Some(obs) = &self.observer {
                    let mt = match &frame {
                        InboundFrame::Local { header, .. }
                        | InboundFrame::Forward { header, .. } => header.message_type,
                    };
                    obs(mt);
                }
                return Ok(frame);
            }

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
