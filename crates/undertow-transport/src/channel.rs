use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use undertow_crypto::{aes_decrypt, gzip_decompress, pad_key, AES_KEY_LEN};
use undertow_protocol::{
    encode_message_frame, encode_passthrough_frame, Header, InboundFrame, Message, ProtocolError,
    MAX_PAYLOAD_LEN, MAX_ROUTE_LEN, NODE_ID_LEN,
};

use crate::TransportError;

enum OutboundItem {
    Frame(Bytes),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct FrameSender {
    tx: mpsc::Sender<OutboundItem>,
    crypto_key: Option<[u8; AES_KEY_LEN]>,
    close_tx: watch::Sender<bool>,
    http_mode: bool,
}

impl FrameSender {
    /// Signals the writer task to stop writing queued frames and immediately shut down the socket
    /// write half (`poll_shutdown`), sending TCP FIN even while a `ReadHalf` is still alive.
    pub fn abort_writer(&self) {
        let _ = self.close_tx.send_replace(true);
    }

    fn wrap_outbound(&self, frame: Bytes) -> Bytes {
        if self.http_mode {
            crate::http::wrap_http_frame(&frame)
        } else {
            frame
        }
    }

    pub async fn send_message(
        &self,
        header: Header,
        message: &Message,
    ) -> Result<(), TransportError> {
        let frame = encode_message_frame(header, message, self.crypto_key.as_ref())?;
        self.tx
            .send(OutboundItem::Frame(self.wrap_outbound(frame)))
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }

    pub async fn send_passthrough(
        &self,
        header: &Header,
        opaque_payload: &[u8],
    ) -> Result<(), TransportError> {
        let frame = encode_passthrough_frame(header, opaque_payload)?;
        self.tx
            .send(OutboundItem::Frame(self.wrap_outbound(frame)))
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }

    pub async fn send_raw_frame(&self, raw_frame: Bytes) -> Result<(), TransportError> {
        self.tx
            .send(OutboundItem::Frame(self.wrap_outbound(raw_frame)))
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }

    /// Waits until every frame previously queued on this sender has been written and flushed to the
    /// underlying transport stream.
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
    crypto_key: Option<[u8; AES_KEY_LEN]>,
    http_mode: bool,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, local_uuid: impl Into<String>, secret: &str) -> Self {
        Self {
            reader,
            local_uuid: local_uuid.into(),
            crypto_key: pad_key(secret.as_bytes()),
            http_mode: false,
        }
    }

    pub fn with_http_mode(mut self, http_mode: bool) -> Self {
        self.http_mode = http_mode;
        self
    }

    pub fn set_local_uuid(&mut self, uuid: impl Into<String>) {
        self.local_uuid = uuid.into();
    }

    pub async fn read_frame(&mut self) -> Result<InboundFrame, TransportError> {
        if self.http_mode {
            crate::http::skip_http_header(&mut self.reader).await?;
        }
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
            let compressed =
                aes_decrypt(&data_buf, self.crypto_key.as_ref()).map_err(ProtocolError::from)?;
            let plain = gzip_decompress(&compressed).map_err(ProtocolError::from)?;
            let message = Message::decode_payload(header.message_type, &plain)?;
            Ok(InboundFrame::Local { header, message })
        } else {
            Ok(InboundFrame::Forward {
                header,
                opaque_payload: Bytes::from(data_buf),
            })
        }
    }
}

/// Splits an async stream into a `FrameReader` and a serialized `FrameSender` backed by a
/// dedicated writer task, preventing frame interleaving under concurrent multi-stream traffic.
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
    spawn_frame_channel_with_mode(stream, local_uuid, secret, queue_capacity, false)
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
    let (read_half, mut write_half) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<OutboundItem>(queue_capacity.max(16));
    let (close_tx, mut close_rx) = watch::channel(false);
    let crypto_key = pad_key(secret.as_bytes());

    let writer_task = tokio::spawn(async move {
        let mut watch_close_open = true;
        loop {
            tokio::select! {
                biased;
                res = close_rx.changed(), if watch_close_open => {
                    match res {
                        Ok(()) => {
                            if *close_rx.borrow_and_update() {
                                // Explicit abort_writer: stop immediately and shut down write half.
                                break;
                            }
                        }
                        Err(_) => {
                            // All FrameSender handles dropped naturally: drain queued frames via rx.
                            watch_close_open = false;
                        }
                    }
                }
                item = rx.recv() => {
                    match item {
                        Some(OutboundItem::Frame(frame)) => write_half.write_all(&frame).await?,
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

    let reader = FrameReader::new(read_half, local_uuid, secret).with_http_mode(http_mode);
    let sender = FrameSender {
        tx,
        crypto_key,
        close_tx,
        http_mode,
    };
    (reader, sender, writer_task)
}
