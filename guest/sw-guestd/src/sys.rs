//! Thin wrappers over the Linux calls the agent needs. Every descriptor is
//! opened close-on-exec, so a guest command inherits only its own stdio.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Waits for `events` on `fd` or for `wake` to become readable. Returns
/// false when the timeout passed first. A wake descriptor stays readable once
/// signalled, so every waiter sees it.
pub(crate) fn wait(
    fd: RawFd,
    events: libc::c_short,
    wake: Option<RawFd>,
    timeout: Option<Duration>,
) -> io::Result<bool> {
    let mut fds = [
        libc::pollfd {
            fd,
            events,
            revents: 0,
        },
        libc::pollfd {
            fd: wake.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let count = if wake.is_some() { 2 } else { 1 };
    let milliseconds = match timeout {
        None => -1,
        // Round up so a positive remainder never becomes a busy zero wait.
        Some(duration) => duration
            .as_micros()
            .div_ceil(1000)
            .min(libc::c_int::MAX as u128) as libc::c_int,
    };
    loop {
        // SAFETY: the pointer and count describe the live pollfd array, and count is at most its
        // length.
        let result = unsafe { libc::poll(fds.as_mut_ptr(), count, milliseconds) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Ok(result > 0);
    }
}

/// A one-shot, level-triggered wake-up: a pipe whose write end is written
/// once. Pollers include its read end beside the descriptor they wait on.
pub(crate) struct Wake {
    read: OwnedFd,
    write: Mutex<Option<OwnedFd>>,
}

impl Wake {
    pub(crate) fn new() -> io::Result<Self> {
        let (read, write) = pipe(libc::O_CLOEXEC | libc::O_NONBLOCK)?;
        Ok(Self {
            read,
            write: Mutex::new(Some(write)),
        })
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }

    pub(crate) fn signal(&self) {
        let mut write = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(fd) = write.take() {
            let byte = 1u8;
            // SAFETY: the write reads one byte from a live local on a descriptor this Wake owns.
            unsafe { libc::write(fd.as_raw_fd(), (&byte as *const u8).cast(), 1) };
        }
    }
}

pub(crate) fn pipe(flags: libc::c_int) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: pipe2 writes two descriptors into the live two-element array.
    check(unsafe { libc::pipe2(fds.as_mut_ptr(), flags) })?;
    // SAFETY: pipe2 succeeded, so both descriptors are new and owned by nothing else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL takes no pointer.
    let flags = check(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    // SAFETY: F_SETFL takes an integer.
    check(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    Ok(())
}

/// A deadline on the guest's monotonic clock.
#[derive(Clone, Copy)]
pub(crate) struct Deadline(Instant);

impl Deadline {
    pub(crate) fn after(span: Duration) -> Self {
        Self(monotonic_now() + span)
    }

    /// The time left before this deadline, or zero once it has passed.
    pub(crate) fn remaining_or_zero(self) -> Duration {
        self.0.saturating_duration_since(monotonic_now())
    }

    /// The time left before this deadline, or a timeout error once it has passed.
    pub(crate) fn remaining(self) -> io::Result<Duration> {
        let left = self.remaining_or_zero();
        if left.is_zero() {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        } else {
            Ok(left)
        }
    }
}

pub(crate) fn monotonic_now() -> Instant {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(time): the guest agent's monotonic clock for deadlines and step durations"
    )]
    Instant::now()
}

/// A descriptor several threads share and any of them may close. Reads and
/// writes run non-blocking and wait in poll beside the close wake-up, so
/// closing it releases a blocked reader or writer as closing a Go file does.
/// The descriptor is only used under the lock, so its number is never reused
/// for an I/O call after it is closed.
pub(crate) struct SharedFd {
    fd: Mutex<Option<OwnedFd>>,
    closed: Wake,
}

impl SharedFd {
    pub(crate) fn new(fd: OwnedFd) -> io::Result<Self> {
        set_nonblocking(fd.as_raw_fd())?;
        Ok(Self {
            fd: Mutex::new(Some(fd)),
            closed: Wake::new()?,
        })
    }

    fn attempt<T>(
        &self,
        events: libc::c_short,
        call: impl Fn(RawFd) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let raw = {
                let guard = self.fd.lock().unwrap_or_else(|e| e.into_inner());
                let Some(fd) = guard.as_ref() else {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                };
                match call(fd.as_raw_fd()) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => fd.as_raw_fd(),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    other => return other,
                }
            };
            // A stale number here at worst wakes early; the lock is retaken.
            wait(raw, events, Some(self.closed.fd()), None)?;
        }
    }

    /// Reads into `buffer`; zero means end of stream, including the EIO a
    /// terminal master reports once every slave descriptor has closed.
    pub(crate) fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let (pointer, length) = (buffer.as_mut_ptr(), buffer.len());
        let result = self.attempt(libc::POLLIN, |fd| {
            // SAFETY: the pointer and length describe the caller's writable buffer, which outlives
            // the call.
            let n = unsafe { libc::read(fd, pointer.cast(), length) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        match result {
            Err(error) if error.raw_os_error() == Some(libc::EIO) => Ok(0),
            other => other,
        }
    }

    pub(crate) fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let written = self.attempt(libc::POLLOUT, |fd| {
                // SAFETY: the pointer and length describe the caller's readable slice.
                let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            })?;
            if written == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            data = &data[written..];
        }
        Ok(())
    }

    /// Runs `call` on the open descriptor, as for a terminal size change.
    pub(crate) fn with<T>(&self, call: impl FnOnce(RawFd) -> io::Result<T>) -> io::Result<T> {
        let guard = self.fd.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(fd) => call(fd.as_raw_fd()),
            None => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        }
    }

    pub(crate) fn close(&self) {
        drop(self.fd.lock().unwrap_or_else(|e| e.into_inner()).take());
        self.closed.signal();
    }
}
