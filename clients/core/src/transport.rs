//! The duplex byte stream the core speaks HTTP/1.1 over, and the connector that dials it.
//!
//! The core is blocking and links no async runtime, so the seam is synchronous: a
//! [`ClientStream`] is `Read + Write + Send` with read and write timeouts and an
//! [`Interrupter`] that shuts it down from another thread, so a cancel unblocks a stream's
//! read whatever carries it. A [`StreamConnector`] dials one. The core dials the daemon's
//! Unix socket through [`UnixStreamConnector`] by default; a Rust host passes its own
//! connector, and a Swift or Kotlin host implements [`ForeignStreamConnector`] and
//! [`ForeignStream`], which [`ForeignConnector`] adapts.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Shuts a stream down from another thread, so a read blocked on it returns.
#[derive(Clone)]
pub struct Interrupter(Arc<dyn Fn() + Send + Sync>);

impl Interrupter {
    pub fn new(shutdown: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(shutdown))
    }

    pub fn interrupt(&self) {
        (self.0)();
    }
}

impl fmt::Debug for Interrupter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Interrupter")
    }
}

/// One connection to the daemon.
pub trait ClientStream: Read + Write + Send {
    /// Bounds each read; `None` waits without bound.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// Bounds each write; `None` waits without bound.
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// A handle that shuts this stream down from another thread.
    fn interrupter(&self) -> io::Result<Interrupter>;
    /// Whether an idle pooled connection may carry another request: the peer has not closed
    /// it and has sent nothing unasked. It must not block. The default cannot tell and says
    /// yes; a stale connection is then found by its first read, which only a `GET` or
    /// `HEAD` retries.
    fn idle_alive(&mut self) -> bool {
        true
    }
    /// Optional per-request header signer applied by the core's HTTP/1.1 writer.
    fn request_signer(&self) -> Option<&dyn crate::http::RequestSigner> {
        None
    }
}

/// Dials a fresh connection to the daemon.
pub trait StreamConnector: Send + Sync {
    /// One new connection; `timeout` bounds the dial where the transport has one to bound.
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>>;
    /// What errors name as the daemon's address: a socket path, a host and port, a pipe.
    fn endpoint(&self) -> String;
}

/// Reads one byte without blocking: alive when nothing is waiting (`WouldBlock`), dead when
/// the peer closed (EOF), an error came, or bytes arrived that nothing asked for.
fn probe<S>(stream: &S, nonblocking: fn(&S, bool) -> io::Result<()>) -> bool
where
    for<'a> &'a S: Read,
{
    if nonblocking(stream, true).is_err() {
        return false;
    }
    let mut byte = [0u8; 1];
    let mut reader = stream;
    let alive = matches!(reader.read(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
    nonblocking(stream, false).is_ok() && alive
}

#[cfg(unix)]
impl ClientStream for std::os::unix::net::UnixStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_write_timeout(self, timeout)
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        let clone = self.try_clone()?;
        Ok(Interrupter::new(move || {
            let _ = clone.shutdown(Shutdown::Both);
        }))
    }

    fn idle_alive(&mut self) -> bool {
        probe(&*self, std::os::unix::net::UnixStream::set_nonblocking)
    }
}

impl ClientStream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        let clone = self.try_clone()?;
        Ok(Interrupter::new(move || {
            let _ = clone.shutdown(Shutdown::Both);
        }))
    }

    fn idle_alive(&mut self) -> bool {
        probe(&*self, TcpStream::set_nonblocking)
    }
}

/// Dials the daemon's Unix socket: the default connector.
#[derive(Debug, Clone)]
pub struct UnixStreamConnector {
    path: std::path::PathBuf,
}

impl UnixStreamConnector {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl StreamConnector for UnixStreamConnector {
    #[cfg(unix)]
    fn connect(&self, _timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        // A local socket connects or refuses at once; there is no dial to bound.
        Ok(Box::new(std::os::unix::net::UnixStream::connect(
            &self.path,
        )?))
    }

    #[cfg(not(unix))]
    fn connect(&self, _timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix sockets need a Unix host: pass a StreamConnector",
        ))
    }

    fn endpoint(&self) -> String {
        self.path.display().to_string()
    }
}

/// Why a host's stream failed, as the core reads it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum StreamError {
    /// A read or write passed its timeout.
    #[error("timed out")]
    TimedOut,
    /// Nothing listens at the endpoint: nothing was sent.
    #[error("connection refused: {detail}")]
    Refused { detail: String },
    /// The peer reset or closed the connection.
    #[error("connection reset: {detail}")]
    Reset { detail: String },
    #[error("{detail}")]
    Other { detail: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for StreamError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        StreamError::Other {
            detail: e.to_string(),
        }
    }
}

impl From<StreamError> for io::Error {
    fn from(e: StreamError) -> Self {
        let kind = match &e {
            StreamError::TimedOut => io::ErrorKind::TimedOut,
            StreamError::Refused { .. } => io::ErrorKind::ConnectionRefused,
            StreamError::Reset { .. } => io::ErrorKind::ConnectionReset,
            StreamError::Other { .. } => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}

/// A connection the host carries: a Named Pipe, a TLS session, a tunnel.
#[uniffi::export(with_foreign)]
pub trait ForeignStream: Send + Sync {
    /// Up to `max_bytes` bytes; empty at the end of the stream.
    fn read(&self, max_bytes: u32) -> Result<Vec<u8>, StreamError>;
    /// Writes all of `bytes`.
    fn write(&self, bytes: Vec<u8>) -> Result<(), StreamError>;
    fn set_read_timeout_ms(&self, ms: Option<u64>) -> Result<(), StreamError>;
    fn set_write_timeout_ms(&self, ms: Option<u64>) -> Result<(), StreamError>;
    /// Closes both directions, from any thread, so a blocked `read` returns.
    fn shutdown(&self);
}

/// Dials a [`ForeignStream`].
#[uniffi::export(with_foreign)]
pub trait ForeignStreamConnector: Send + Sync {
    fn connect(&self, timeout_ms: u64) -> Result<Arc<dyn ForeignStream>, StreamError>;
    /// What errors name as the daemon's address.
    fn endpoint(&self) -> String;
}

/// A host's connector as the core's.
pub struct ForeignConnector(pub Arc<dyn ForeignStreamConnector>);

impl fmt::Debug for ForeignConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ForeignConnector")
            .field(&self.0.endpoint())
            .finish()
    }
}

impl StreamConnector for ForeignConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        Ok(Box::new(Foreign(self.0.connect(ms)?)))
    }

    fn endpoint(&self) -> String {
        self.0.endpoint()
    }
}

fn millis(timeout: Option<Duration>) -> Option<u64> {
    timeout.map(|t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX))
}

struct Foreign(Arc<dyn ForeignStream>);

impl Read for Foreign {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let bytes = self.0.read(u32::try_from(buf.len()).unwrap_or(u32::MAX))?;
        let Some(out) = buf.get_mut(..bytes.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the host's stream returned more bytes than asked for",
            ));
        };
        out.copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

impl Write for Foreign {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf.to_vec())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ClientStream for Foreign {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        Ok(self.0.set_read_timeout_ms(millis(timeout))?)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        Ok(self.0.set_write_timeout_ms(millis(timeout))?)
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        let stream = self.0.clone();
        Ok(Interrupter::new(move || stream.shutdown()))
    }
}
