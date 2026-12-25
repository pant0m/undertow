use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use undertow_transport::{DirectionalOpener, DirectionalSealer};

const CTRL_AAD: &[u8] = b"ut-v2-control-ipc";
const MAX_CTRL_CIPHERTEXT: usize = 5 * 1024 * 1024;

/// Wraps a TCP `--control-addr` stream in directional `ChaCha20-Poly1305` counter-nonce AEAD
/// encryption negotiated during the isolated `--admin-token` X25519 handshake.
pub struct EncryptedControlStream<S> {
    inner: S,
    sealer: DirectionalSealer,
    opener: DirectionalOpener,
    rx_wire: BytesMut,
    rx_plain: BytesMut,
    tx_wire: BytesMut,
}

impl<S> EncryptedControlStream<S> {
    pub fn new(inner: S, sealer: DirectionalSealer, opener: DirectionalOpener) -> Self {
        Self {
            inner,
            sealer,
            opener,
            rx_wire: BytesMut::with_capacity(8192),
            rx_plain: BytesMut::with_capacity(8192),
            tx_wire: BytesMut::with_capacity(8192),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EncryptedControlStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_plain.is_empty() {
                let n = self.rx_plain.len().min(buf.remaining());
                let chunk = self.rx_plain.split_to(n);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }

            if self.rx_wire.len() >= 4 {
                let ct_len = u32::from_be_bytes([
                    self.rx_wire[0],
                    self.rx_wire[1],
                    self.rx_wire[2],
                    self.rx_wire[3],
                ]) as usize;
                if ct_len == 0 || ct_len > MAX_CTRL_CIPHERTEXT {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid encrypted control frame length",
                    )));
                }
                if self.rx_wire.len() >= 4 + ct_len {
                    let _ = self.rx_wire.split_to(4);
                    let ct = self.rx_wire.split_to(ct_len);
                    let plain = self
                        .opener
                        .open(CTRL_AAD, &ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.rx_plain.extend_from_slice(&plain);
                    continue;
                }
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if self.rx_wire.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated encrypted control frame",
                        )));
                    }
                    self.rx_wire.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EncryptedControlStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Flush any pending encrypted record bytes before sealing a new record.
        let this = &mut *self;
        while !this.tx_wire.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "control stream write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.tx_wire.split_to(n);
                }
            }
        }

        let slice = &buf[..buf.len().min(65_536)];
        let ct = this
            .sealer
            .seal(CTRL_AAD, slice)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        this.tx_wire
            .extend_from_slice(&(ct.len() as u32).to_be_bytes());
        this.tx_wire.extend_from_slice(&ct);

        while !this.tx_wire.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    let _ = this.tx_wire.split_to(n);
                }
            }
        }
        Poll::Ready(Ok(slice.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.tx_wire.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "control stream flush write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.tx_wire.split_to(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
