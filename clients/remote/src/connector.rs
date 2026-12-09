//! Synchronous [`sw_client_core::transport::StreamConnector`] and
//! [`sw_client_core::transport::ClientStream`] bridge over `iroh` `sw-client/1` QUIC bi-streams.
//!
//! Preserves `sw-client-core`'s exact uncertain-outcome semantics:
//! - Pre-request dial/stream-open failure returns `Err` from [`StreamConnector::connect`],
//!   which `sw-client-core` classifies as [`sw_client_core::http::HttpError::Connect`]
//!   (`Outcome::NotSubmitted` — nothing was sent).
//! - Post-submission stream drop/reset after `write_all` succeeded surfaces `ConnectionReset`,
//!   `BrokenPipe`, or `UnexpectedEof` on `read`, which `sw-client-core` classifies as
//!   [`sw_client_core::http::HttpError::Lost`] (`Outcome::UnknownAcceptance`), persisting the
//!   Intent as `sent` and reconciling by Intent idempotency key on reconnect without duplicating
//!   execution.
//! - `Write::flush` flushes without closing the QUIC send stream so `sw-client-core`'s HTTP/1.1
//!   keep-alive pool can reuse streams across `GET`/`HEAD` requests; clean half-close
//!   (`SendStream::finish`) runs on drop or explicit [`IrohClientStream::finish_send`].

use std::future::Future;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, ReadError, RecvStream, SendStream, VarInt, WriteError};
use sw_client_core::transport::{
    ClientStream, ForeignStream, ForeignStreamConnector, Interrupter, StreamConnector, StreamError,
};
use tokio::io::AsyncWriteExt as _;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::watch;

use crate::APP_ERR_REVOKED;
use crate::direct::{ForeignStreamAdapter, io_to_stream_error};
use crate::endpoint::{BridgeInner, RemoteError, RevocationLatch, revoked_reason_from_conn_error};
use crate::tailnet_bind::{RequestBinder, TailnetBinding};

/// Runs an async future synchronously on `handle`, safely using `block_in_place` if invoked
/// from a multi-threaded Tokio worker thread.
pub(crate) fn block_on_handle<F: Future>(handle: &Handle, fut: F) -> F::Output {
    match Handle::try_current() {
        Ok(cur) if cur.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(fut))
        }
        _ => handle.block_on(fut),
    }
}

/// Synchronous [`StreamConnector`] backed by an async [`crate::IrohClientBridge`].
#[derive(Clone)]
pub struct IrohStreamConnector {
    inner: Arc<BridgeInner>,
    handle: Handle,
    binding: Option<TailnetBinding>,
}

impl std::fmt::Debug for IrohStreamConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohStreamConnector")
            .field("endpoint", &self.inner.endpoint_label())
            .field("revoked", &self.inner.revocation().is_revoked())
            .field("binding", &self.binding)
            .finish()
    }
}

impl IrohStreamConnector {
    pub(crate) fn new(
        inner: Arc<BridgeInner>,
        handle: Handle,
        binding: Option<TailnetBinding>,
    ) -> Self {
        Self {
            inner,
            handle,
            binding,
        }
    }

    /// Opens a typed [`IrohClientStream`] directly over the cached `sw-client/1` connection.
    /// With a controller binding, every request written on it is bound to this QUIC
    /// connection's `EXPORTER-sw-tailnet-client-v1` keying material.
    pub fn connect_stream(&self, timeout: Duration) -> io::Result<IrohClientStream> {
        let (conn, send, recv) =
            block_on_handle(&self.handle, self.inner.open_bi(timeout)).map_err(remote_to_io)?;
        let binder = match &self.binding {
            None => None,
            Some(binding) => {
                let mut exporter = [0u8; 32];
                conn.export_keying_material(
                    &mut exporter,
                    sw_client_core::seat_auth::TAILNET_EXPORTER_LABEL,
                    &[],
                )
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("the QUIC connection exports no keying material to bind: {e:?}"),
                    )
                })?;
                Some(RequestBinder::new(binding.clone(), exporter))
            }
        };
        let mut stream = IrohClientStream::new(
            self.handle.clone(),
            conn,
            send,
            recv,
            Arc::clone(self.inner.revocation()),
        );
        stream.binder = binder;
        Ok(stream)
    }
}

impl StreamConnector for IrohStreamConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        Ok(Box::new(self.connect_stream(timeout)?))
    }

    fn endpoint(&self) -> String {
        self.inner.endpoint_label()
    }
}

impl ForeignStreamConnector for IrohStreamConnector {
    fn connect(&self, timeout_ms: u64) -> Result<Arc<dyn ForeignStream>, StreamError> {
        let stream = StreamConnector::connect(self, Duration::from_millis(timeout_ms))
            .map_err(io_to_stream_error)?;
        Ok(Arc::new(ForeignStreamAdapter::new(stream)?))
    }

    fn endpoint(&self) -> String {
        StreamConnector::endpoint(self)
    }
}

fn remote_to_io(err: RemoteError) -> io::Error {
    match err {
        RemoteError::TimedOut(d) => io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out connecting to swd over iroh ({d:?})"),
        ),
        RemoteError::Revoked(reason) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("mobile client device revoked: {reason}"),
        ),
        RemoteError::Connect(msg) => io::Error::new(io::ErrorKind::ConnectionRefused, msg),
        RemoteError::StreamOpen(msg) => io::Error::new(io::ErrorKind::ConnectionReset, msg),
        other => io::Error::other(other.to_string()),
    }
}

/// Synchronous `Read + Write + Send` [`ClientStream`] wrapping one `sw-client/1` QUIC
/// bidirectional stream.
pub struct IrohClientStream {
    handle: Handle,
    conn: Connection,
    send: Option<SendStream>,
    recv: Option<RecvStream>,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
    interrupted: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    cancel_rx: watch::Receiver<bool>,
    revocation: Arc<RevocationLatch>,
    binder: Option<RequestBinder>,
}

impl std::fmt::Debug for IrohClientStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohClientStream")
            .field("remote_id", &self.conn.remote_id().to_string())
            .field("stable_id", &self.conn.stable_id())
            .field("interrupted", &self.interrupted.load(Ordering::SeqCst))
            .field("bound", &self.binder.is_some())
            .finish_non_exhaustive()
    }
}

impl IrohClientStream {
    pub(crate) fn new(
        handle: Handle,
        conn: Connection,
        send: SendStream,
        recv: RecvStream,
        revocation: Arc<RevocationLatch>,
    ) -> Self {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        Self {
            handle,
            conn,
            send: Some(send),
            recv: Some(recv),
            read_timeout: Mutex::new(None),
            write_timeout: Mutex::new(None),
            interrupted: Arc::new(AtomicBool::new(false)),
            cancel_tx,
            cancel_rx,
            revocation,
            binder: None,
        }
    }

    /// Cleanly half-closes the QUIC send stream (`SendStream::finish`), allowing the peer to
    /// observe request EOF without breaking reading of the response.
    pub fn finish_send(&mut self) -> io::Result<()> {
        if let Some(mut send) = self.send.take() {
            let _ = send.finish();
        }
        Ok(())
    }

    fn abort_quic_streams(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(VarInt::from_u32(0));
        }
        if let Some(mut recv) = self.recv.take() {
            let _ = recv.stop(VarInt::from_u32(0));
        }
    }

    fn map_read_error(&self, err: ReadError) -> io::Error {
        match err {
            ReadError::Reset(code) => {
                if code == APP_ERR_REVOKED {
                    self.revocation
                        .latch(format!("stream reset with APP_ERR_REVOKED ({code})"));
                }
                io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("QUIC stream reset by peer (code {code})"),
                )
            }
            ReadError::ConnectionLost(conn_err) => {
                if let Some(reason) = revoked_reason_from_conn_error(&conn_err) {
                    self.revocation.latch(reason);
                }
                io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("QUIC connection lost while reading: {conn_err}"),
                )
            }
            ReadError::ClosedStream => io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QUIC receive stream is already closed",
            ),
            ReadError::ZeroRttRejected => io::Error::new(
                io::ErrorKind::ConnectionReset,
                "QUIC 0-RTT early data rejected",
            ),
        }
    }

    fn map_write_error(&self, err: WriteError) -> io::Error {
        match err {
            WriteError::Stopped(code) => {
                if code == APP_ERR_REVOKED {
                    self.revocation
                        .latch(format!("stream stopped with APP_ERR_REVOKED ({code})"));
                }
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("QUIC stream stopped by peer (code {code})"),
                )
            }
            WriteError::ConnectionLost(conn_err) => {
                if let Some(reason) = revoked_reason_from_conn_error(&conn_err) {
                    self.revocation.latch(reason);
                }
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("QUIC connection lost while writing: {conn_err}"),
                )
            }
            WriteError::ClosedStream => io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QUIC send stream is already closed",
            ),
            WriteError::ZeroRttRejected => io::Error::new(
                io::ErrorKind::ConnectionReset,
                "QUIC 0-RTT early data rejected",
            ),
        }
    }
}

impl Read for IrohClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.interrupted.load(Ordering::SeqCst) {
            self.abort_quic_streams();
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "QUIC stream interrupted",
            ));
        }
        let Some(recv) = self.recv.as_mut() else {
            return Ok(0);
        };
        let timeout = *self
            .read_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut cancel_rx = self.cancel_rx.clone();

        let res = block_on_handle(&self.handle, async {
            let read_fut = async {
                match timeout {
                    Some(dur) => match tokio::time::timeout(dur, recv.read(buf)).await {
                        Ok(inner) => Ok(inner),
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "QUIC stream read timed out",
                        )),
                    },
                    None => Ok(recv.read(buf).await),
                }
            };
            tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|v| *v) => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "QUIC stream interrupted",
                )),
                out = read_fut => out,
            }
        });

        match res {
            Ok(Ok(Some(n))) => Ok(n),
            Ok(Ok(None)) => {
                // Clean peer FIN on receive stream.
                self.recv = None;
                Ok(0)
            }
            Ok(Err(read_err)) => Err(self.map_read_error(read_err)),
            Err(io_err) => {
                if io_err.kind() == io::ErrorKind::ConnectionAborted {
                    self.abort_quic_streams();
                }
                Err(io_err)
            }
        }
    }
}

impl Write for IrohClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(binder) = self.binder.as_mut() else {
            return self.write_raw(buf);
        };
        let wire = binder.feed(buf)?;
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            let n = self.write_raw(rest)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "QUIC stream accepted no bytes",
                ));
            }
            rest = rest.get(n..).unwrap_or_default();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_raw()
    }
}

impl IrohClientStream {
    /// Writes `buf` as it is onto the QUIC send stream.
    fn write_raw(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.interrupted.load(Ordering::SeqCst) {
            self.abort_quic_streams();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QUIC stream interrupted",
            ));
        }
        let Some(send) = self.send.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QUIC send stream already closed",
            ));
        };
        let timeout = *self
            .write_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut cancel_rx = self.cancel_rx.clone();

        let res = block_on_handle(&self.handle, async {
            let write_fut = async {
                match timeout {
                    Some(dur) => match tokio::time::timeout(dur, send.write(buf)).await {
                        Ok(inner) => Ok(inner),
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "QUIC stream write timed out",
                        )),
                    },
                    None => Ok(send.write(buf).await),
                }
            };
            tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|v| *v) => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "QUIC stream interrupted",
                )),
                out = write_fut => out,
            }
        });

        match res {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(write_err)) => Err(self.map_write_error(write_err)),
            Err(io_err) => Err(io_err),
        }
    }

    fn flush_raw(&mut self) -> io::Result<()> {
        if self.interrupted.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QUIC stream interrupted",
            ));
        }
        let Some(send) = self.send.as_mut() else {
            return Ok(());
        };
        let timeout = *self
            .write_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        block_on_handle(&self.handle, async {
            match timeout {
                Some(dur) => tokio::time::timeout(dur, send.flush()).await.map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "QUIC stream flush timed out")
                })?,
                None => send.flush().await,
            }
        })
    }
}

impl ClientStream for IrohClientStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self
            .read_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = timeout;
        Ok(())
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self
            .write_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = timeout;
        Ok(())
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        let interrupted = Arc::clone(&self.interrupted);
        let cancel_tx = self.cancel_tx.clone();
        Ok(Interrupter::new(move || {
            interrupted.store(true, Ordering::SeqCst);
            let _ = cancel_tx.send(true);
        }))
    }

    fn idle_alive(&mut self) -> bool {
        if self.interrupted.load(Ordering::SeqCst) || self.send.is_none() || self.recv.is_none() {
            return false;
        }
        if let Some(err) = self.conn.close_reason() {
            if let Some(reason) = revoked_reason_from_conn_error(&err) {
                self.revocation.latch(reason);
            }
            return false;
        }
        true
    }
}

impl Drop for IrohClientStream {
    fn drop(&mut self) {
        if self.interrupted.load(Ordering::SeqCst) {
            self.abort_quic_streams();
        } else if let Some(mut send) = self.send.take() {
            // Send clean FIN so hyper::server::conn::http1 closes cleanly without reset noise.
            let _ = send.finish();
        }
    }
}
