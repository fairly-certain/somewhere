//! Framing, as `cli/internal/guestcontrol/protocol.go` defines it: a one-byte
//! tag, a four-byte big-endian payload length and at most 64 KiB of payload. A protocol v2
//! session switches to [`sw_guest_protocol::v2`] frames after `READY`.

use crate::sys;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Mutex;
use std::time::Duration;
pub(crate) use sw_guest_protocol::frame::{
    ERROR_OUTPUT, EXIT, FAILURE, INPUT, INPUT_END, MAX_FRAME, OUTPUT, READY, REQUEST, RESIZE,
    SIGNAL, decode_header, encode_header,
};
use sw_guest_protocol::v2;

/// One accepted stream connection. Frames are written whole under one lock,
/// as the Go framed writer does. A deadline bounds every read and write
/// while it is set; `shutdown` releases a blocked reader in another thread.
pub(crate) struct Conn {
    fd: OwnedFd,
    deadline: Mutex<Option<sys::Deadline>>,
    writer: Mutex<()>,
}

impl Conn {
    pub(crate) fn new(fd: OwnedFd) -> Self {
        Self {
            fd,
            deadline: Mutex::new(None),
            writer: Mutex::new(()),
        }
    }

    pub(crate) fn set_deadline(&self, deadline: Option<sys::Deadline>) {
        *self.deadline.lock().unwrap_or_else(|e| e.into_inner()) = deadline;
    }

    fn ready(&self, events: libc::c_short) -> io::Result<()> {
        let deadline = *self.deadline.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(deadline) = deadline {
            while !sys::wait(
                self.fd.as_raw_fd(),
                events,
                None,
                Some(deadline.remaining()?),
            )? {}
        }
        Ok(())
    }

    pub(crate) fn read_exact(&self, mut buffer: &mut [u8]) -> io::Result<()> {
        while !buffer.is_empty() {
            self.ready(libc::POLLIN)?;
            // SAFETY: the pointer and length describe the caller's writable buffer, and the
            // descriptor is owned by this connection.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            buffer = &mut buffer[n as usize..];
        }
        Ok(())
    }

    fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            self.ready(libc::POLLOUT)?;
            // SAFETY: the pointer and length describe the caller's readable slice, and the
            // descriptor is owned by this connection.
            let n = unsafe {
                libc::send(
                    self.fd.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    pub(crate) fn frame(&self, kind: u8, data: &[u8]) -> io::Result<()> {
        let header = encode_header(kind, data.len())?;
        let _guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        self.write_all(&header)?;
        self.write_all(data)
    }

    /// Writes `data` as consecutive frames of at most 64 KiB, as the Go
    /// stream writer does for command output.
    pub(crate) fn stream(&self, kind: u8, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(MAX_FRAME) {
            self.frame(kind, chunk)?;
        }
        Ok(())
    }

    /// Reads one frame. The length is checked before the payload is
    /// allocated.
    pub(crate) fn read_frame(&self) -> io::Result<(u8, Vec<u8>)> {
        let mut header = [0u8; 5];
        self.read_exact(&mut header)?;
        let (kind, size) = decode_header(header)?;
        let mut data = vec![0u8; size];
        self.read_exact(&mut data)?;
        Ok((kind, data))
    }

    /// Writes one already-encoded frame whole within `limit`, whatever the connection's own
    /// deadline: the socket is written without blocking and polled until the time is up, so a
    /// peer that stops reading cannot hold the writer.
    pub(crate) fn send_within(&self, wire: &[u8], limit: Duration) -> io::Result<()> {
        let deadline = sys::Deadline::after(limit);
        let _guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut data = wire;
        while !data.is_empty() {
            // SAFETY: the pointer and length describe the caller's readable slice, and the
            // descriptor is owned by this connection.
            let n = unsafe {
                libc::send(
                    self.fd.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => {
                        let left = deadline.remaining()?;
                        if !sys::wait(self.fd.as_raw_fd(), libc::POLLOUT, None, Some(left))? {
                            return Err(io::Error::from(io::ErrorKind::TimedOut));
                        }
                        continue;
                    }
                    _ => return Err(error),
                }
            }
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    /// Reads one protocol v2 frame. The length is checked before the payload is allocated.
    pub(crate) fn read_v2_frame(&self) -> io::Result<(v2::Header, Vec<u8>)> {
        let mut header = [0u8; v2::HEADER_LEN];
        self.read_exact(&mut header)?;
        let header = v2::decode_header(header)?;
        let mut data = vec![0u8; header.len];
        self.read_exact(&mut data)?;
        Ok((header, data))
    }

    /// Ends both directions, which wakes a reader blocked in another thread.
    pub(crate) fn shutdown(&self) {
        // SAFETY: shutdown on a descriptor this connection owns touches no memory; a failure is
        // harmless here.
        unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR) };
    }
}
