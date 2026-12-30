//! `tokio::io` adapters over `iroh` QUIC bidirectional streams.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;

/// Full-duplex `AsyncRead + AsyncWrite` wrapper over an `iroh` QUIC `(SendStream, RecvStream)`
/// pair, with optional pre-read prefix bytes replayed before reading from `recv` and an optional
/// per-peer quota permit held for the stream's full lifetime (including across HTTP upgrades).
#[derive(Debug)]
pub struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
    prefix: Vec<u8>,
    prefix_offset: usize,
    _permit: Option<OwnedSemaphorePermit>,
}

impl QuicBiStream {
    /// Wraps a freshly opened or accepted QUIC bidirectional stream.
    #[must_use]
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            prefix: Vec::new(),
            prefix_offset: 0,
            _permit: None,
        }
    }

    /// Wraps a QUIC stream with already-peeked `prefix` bytes replayed first on reads.
    #[must_use]
    pub fn with_prefix(send: SendStream, recv: RecvStream, prefix: Vec<u8>) -> Self {
        Self {
            send,
            recv,
            prefix,
            prefix_offset: 0,
            _permit: None,
        }
    }

    /// Attaches a per-peer quota permit so it remains held even after Hyper transfers this
    /// stream into an `Upgrade: sw-tcp` [`hyper::upgrade::Upgraded`] handle.
    #[must_use]
    pub fn with_permit(mut self, permit: OwnedSemaphorePermit) -> Self {
        self._permit = Some(permit);
        self
    }

    /// Consumes the wrapper and returns its underlying `(SendStream, RecvStream)`.
    #[must_use]
    pub fn into_parts(self) -> (SendStream, RecvStream) {
        (self.send, self.recv)
    }

    /// Immediately resets the send side and stops the receive side with `code`.
    pub fn abort(&mut self, code: VarInt) {
        let _ = self.send.reset(code);
        let _ = self.recv.stop(code);
    }

    /// Cleanly half-closes the QUIC send stream (FIN).
    pub fn finish_send(&mut self) {
        let _ = self.send.finish();
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_offset < self.prefix.len() {
            let remaining = &self.prefix[self.prefix_offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.prefix_offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}
