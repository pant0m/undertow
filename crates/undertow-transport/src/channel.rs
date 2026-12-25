use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use undertow_crypto::{
    decompress_adaptive, derive_bootstrap_key, DirectionalOpener, DirectionalSealer, AEAD_KEY_LEN,
};
use undertow_protocol::{
    decode_frame_bytes_with_keyring, encode_message_frame_with_keyring, encode_passthrough_frame,
    open_payload_envelope, E2eKeyring, Header, InboundFrame, Message, ProtocolError,
    MAX_PAYLOAD_LEN, MAX_ROUTE_LEN, NODE_ID_LEN,
};
use zeroize::Zeroizing;

use crate::TransportError;

const HOP_AAD: &[u8] = b"ut-v2-hop-frame";
const MAX_ENCRYPTED_RECORD_LEN: usize = MAX_PAYLOAD_LEN + MAX_ROUTE_LEN + 1024;

pub type FrameObserver = Arc<dyn Fn(u16) + Send + Sync>;

pub struct ChannelSecurity {
    pub bootstrap_secret: String,
    pub keyring: Option<E2eKeyring>,
    pub hop_sealer: Option<DirectionalSealer>,
    pub hop_opener: Option<DirectionalOpener>,
    pub peer_identity_pub: Option<[u8; 32]>,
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
    tx: mpsc::Sender<OutboundItem>,
    bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
    keyring: Option<E2eKeyring>,
    close_tx: watch::Sender<bool>,
    peer_identity_pub: Option<[u8; 32]>,
    observer: Option<FrameObserver>,
}

impl FrameSender {
    pub fn abort_writer(&self) {
        let _ = self.close_tx.send_replace(true);
    }

    pub fn peer_identity_pub(&self) -> Option<[u8; 32]> {
        self.peer_identity_pub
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
        let mt = message.message_type();
        let frame = encode_message_frame_with_keyring(
            header,
            message,
            self.key_ref(),
            self.keyring.as_ref(),
        )?;
        if let Some(obs) = &self.observer {
            obs(mt);
        }
        self.tx
            .send(OutboundItem::Frame(frame))
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }

    pub async fn send_passthrough(
        &self,
        header: &Header,
        opaque_payload: &[u8],
    ) -> Result<(), TransportError> {
        let frame = encode_passthrough_frame(header, opaque_payload)?;
        if let Some(obs) = &self.observer {
            obs(header.message_type);
        }
        self.tx
            .send(OutboundItem::Frame(frame))
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }

    pub async fn flush(&self) -> Result<(), TransportError> {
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
    local_uuid: String,
    bootstrap_key: Option<Arc<Zeroizing<[u8; AEAD_KEY_LEN]>>>,
    keyring: Option<E2eKeyring>,
    hop_opener: Option<DirectionalOpener>,
    http_mode: bool,
    peer_identity_pub: Option<[u8; 32]>,
    observer: Option<FrameObserver>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, local_uuid: impl Into<String>, secret: &str) -> Self {
        Self {
            reader,
            local_uuid: local_uuid.into(),
            bootstrap_key: derive_bootstrap_key(secret).map(Arc::new),
            keyring: None,
            hop_opener: None,
            http_mode: false,
            peer_identity_pub: None,
            observer: None,
        }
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

    fn key_ref(&self) -> Option<&[u8; AEAD_KEY_LEN]> {
        self.bootstrap_key.as_deref().map(|z| &**z)
    }

    pub async fn read_frame(&mut self) -> Result<InboundFrame, TransportError> {
        if self.http_mode {
            crate::http::skip_http_header(&mut self.reader).await?;
        }

        let bkey = self.key_ref().copied();

        let frame = if let Some(opener) = self.hop_opener.as_mut() {
            let ct_len = self.reader.read_u32().await? as usize;
            if ct_len == 0 || ct_len > MAX_ENCRYPTED_RECORD_LEN {
                return Err(ProtocolError::PayloadTooLong(ct_len as u64).into());
            }
            let mut ct_buf = vec![0u8; ct_len];
            self.reader.read_exact(&mut ct_buf).await?;
            let raw_frame = opener
                .open(HOP_AAD, &ct_buf)
                .map_err(ProtocolError::from)?;
            decode_frame_bytes_with_keyring(
                &raw_frame,
                &self.local_uuid,
                bkey.as_ref(),
                self.keyring.as_ref(),
            )?
        } else {
            let mut sender_buf = [0u8; NODE_ID_LEN];
            self.reader.read_exact(&mut sender_buf).await?;
            let sender = String::from_utf8(sender_buf.to_vec()).map_err(ProtocolError::from)?;

            let mut accepter_buf = [0u8; NODE_ID_LEN];
            self.reader.read_exact(&mut accepter_buf).await?;
            let accepter = String::from_utf8(accepter_buf.to_vec()).map_err(ProtocolError::from)?;

            let message_type = self.reader.read_u16().await?;
            let route_len = self.reader.read_u32().await? as usize;
            if route_len > MAX_ROUTE_LEN {
                return Err(ProtocolError::RouteTooLong(route_len).into());
            }

            let mut route_buf = vec![0u8; route_len];
            self.reader.read_exact(&mut route_buf).await?;
            let route = String::from_utf8(route_buf).map_err(ProtocolError::from)?;

            let data_len = self.reader.read_u64().await?;
            if data_len > MAX_PAYLOAD_LEN as u64 {
                return Err(ProtocolError::PayloadTooLong(data_len).into());
            }
            let mut data_buf = vec![0u8; data_len as usize];
            self.reader.read_exact(&mut data_buf).await?;

            let header = Header {
                sender,
                accepter,
                message_type,
                route,
            };

            if header.should_decrypt_for(&self.local_uuid) {
                let compressed = open_payload_envelope(
                    &header,
                    &data_buf,
                    bkey.as_ref(),
                    self.keyring.as_ref(),
                )?;
                let plain = decompress_adaptive(&compressed).map_err(ProtocolError::from)?;
                let message = Message::decode_payload(header.message_type, &plain)?;
                InboundFrame::Local { header, message }
            } else {
                InboundFrame::Forward {
                    header,
                    opaque_payload: Bytes::from(data_buf),
                }
            }
        };

        if let Some(obs) = &self.observer {
            let mt = match &frame {
                InboundFrame::Local { header, .. } | InboundFrame::Forward { header, .. } => {
                    header.message_type
                }
            };
            obs(mt);
        }
        Ok(frame)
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
        http_mode,
        observer,
    } = security;

    let (read_half, mut write_half) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<OutboundItem>(queue_capacity.max(16));
    let (close_tx, mut close_rx) = watch::channel(false);
    let bootstrap_key = derive_bootstrap_key(&bootstrap_secret).map(Arc::new);

    let writer_task = tokio::spawn(async move {
        let mut watch_close_open = true;
        loop {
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
                item = rx.recv() => {
                    match item {
                        Some(OutboundItem::Frame(frame)) => {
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
                        }
                        Some(OutboundItem::Flush(done)) => {
                            write_half.flush().await?;
                            let _ = done.send(());
                        }
                        None => break,
                    }
                }
            }
        }
        let _ = write_half.shutdown().await;
        Ok(())
    });

    let reader = FrameReader {
        reader: read_half,
        local_uuid: local_uuid.into(),
        bootstrap_key: bootstrap_key.clone(),
        keyring: keyring.clone(),
        hop_opener,
        http_mode,
        peer_identity_pub,
        observer: observer.clone(),
    };
    let sender = FrameSender {
        tx,
        bootstrap_key,
        keyring,
        close_tx,
        peer_identity_pub,
        observer,
    };
    (reader, sender, writer_task)
}
