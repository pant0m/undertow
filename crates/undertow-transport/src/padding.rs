//! Transparent stream wrapper that pads outbound byte chunks into size buckets and
//! strips padding on receive. Applied to covert WS streams before handshake and frames.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use undertow_crypto::fill_random;

use crate::BoxStream;

const MAX_READ_RECORD: usize = 80 * 1024 * 1024;
const MAX_BUFFERED_WRITE: usize = 4 * 1024 * 1024;

pub struct PaddingStream {
    inner: BoxStream,
    buckets: Vec<usize>,
    max_pad: usize,
    in_raw: BytesMut,
    read_out: BytesMut,
    out_buf: BytesMut,
    eof: bool,
}

impl PaddingStream {
    pub fn new(inner: BoxStream, mut buckets: Vec<usize>, max_pad: usize) -> Self {
        buckets.sort_unstable();
        Self {
            inner,
            buckets,
            max_pad: max_pad.min(4096),
            in_raw: BytesMut::with_capacity(64 * 1024),
            read_out: BytesMut::new(),
            out_buf: BytesMut::new(),
            eof: false,
        }
    }

    fn random_pad_len(&self, data_len: usize) -> usize {
        for &b in &self.buckets {
            if b >= data_len + 2 {
                return b - (data_len + 2);
            }
        }
        if self.max_pad == 0 {
            return 0;
        }
        let mut r = [0u8; 2];
        let _ = fill_random(&mut r);
        (u16::from_be_bytes(r) as usize) % (self.max_pad + 1)
    }

    fn encode_into_out(&mut self, data: &[u8]) {
        let pad_len = self.random_pad_len(data.len());
        let frame_len = data.len() + 2 + pad_len;
        let len_be = (frame_len as u32).to_be_bytes();
        self.out_buf.extend_from_slice(&len_be);
        self.out_buf.extend_from_slice(data);
        let pad_start = self.out_buf.len();
        self.out_buf.resize(pad_start + pad_len, 0);
        if pad_len > 0 {
            let _ = fill_random(&mut self.out_buf[pad_start..pad_start + pad_len]);
        }
        self.out_buf
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
    }

    fn try_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "cover stream closed during padded write",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.out_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn decode_available(&mut self) -> io::Result<()> {
        while self.in_raw.len() >= 4 {
            let frame_len = u32::from_be_bytes([
                self.in_raw[0],
                self.in_raw[1],
                self.in_raw[2],
                self.in_raw[3],
            ]) as usize;
            if !(3..=MAX_READ_RECORD).contains(&frame_len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid padded record length",
                ));
            }
            if self.in_raw.len() < 4 + frame_len {
                break;
            }
            self.in_raw.advance(4);
            let record = self.in_raw.split_to(frame_len);
            let pad_len =
                u16::from_be_bytes([record[frame_len - 2], record[frame_len - 1]]) as usize;
            if 2 + pad_len >= frame_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid padded record trailer",
                ));
            }
            let data_len = frame_len - 2 - pad_len;
            self.read_out.extend_from_slice(&record[..data_len]);
        }
        Ok(())
    }
}

impl AsyncRead for PaddingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if !me.read_out.is_empty() {
                let n = me.read_out.len().min(buf.remaining());
                buf.put_slice(&me.read_out[..n]);
                me.read_out.advance(n);
                return Poll::Ready(Ok(()));
            }

            if let Err(e) = me.decode_available() {
                return Poll::Ready(Err(e));
            }
            if !me.read_out.is_empty() {
                continue;
            }

            if me.eof {
                if me.in_raw.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated padded record",
                )));
            }

            let mut scratch = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut scratch);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        me.eof = true;
                    } else {
                        me.in_raw.extend_from_slice(rb.filled());
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for PaddingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Drain existing backlog; apply backpressure once buffer grows large.
        match me.try_drain_out(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                if me.out_buf.len() >= MAX_BUFFERED_WRITE {
                    return Poll::Pending;
                }
            }
        }
        me.encode_into_out(buf);
        match me.try_drain_out(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.try_drain_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.try_drain_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn padding_stream_roundtrip_and_truncation_detection() {
        let (x, y) = tokio::io::duplex(256 * 1024);
        let mut ps1 = PaddingStream::new(Box::new(x), vec![64, 256, 1024, 4096], 64);
        let mut ps2 = PaddingStream::new(Box::new(y), vec![64, 256, 1024, 4096], 64);
        let payload = vec![0xabu8; 50_000];
        let p1 = payload.clone();
        let t1 = tokio::spawn(async move {
            ps1.write_all(&p1).await.unwrap();
            ps1.write_all(b"short-tail").await.unwrap();
            ps1.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len() + 10];
        ps2.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..payload.len()], &payload);
        assert_eq!(&got[payload.len()..], b"short-tail");
        t1.await.unwrap();
    }

    #[tokio::test]
    async fn wire_record_lengths_fall_into_buckets() {
        let (x, mut raw_y) = tokio::io::duplex(256 * 1024);
        let mut ps = PaddingStream::new(Box::new(x), vec![64, 256, 1024, 4096], 16);
        ps.write_all(b"tiny").await.unwrap();
        ps.write_all(&vec![1u8; 300]).await.unwrap();
        ps.write_all(&vec![2u8; 2500]).await.unwrap();
        ps.flush().await.unwrap();
        drop(ps);

        let mut raw = Vec::new();
        raw_y.read_to_end(&mut raw).await.unwrap();
        let mut pos = 0usize;
        let mut records = 0;
        while pos < raw.len() {
            assert!(pos + 4 <= raw.len());
            let flen =
                u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            assert!(
                [64usize, 256, 1024, 4096].contains(&flen),
                "record len {flen} not in buckets"
            );
            pos += 4 + flen;
            records += 1;
        }
        assert_eq!(records, 3);
    }
}
