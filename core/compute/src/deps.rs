//! The narrow dependencies a factory receives ("Provider addition"): a process runner, an
//! HTTP client for Unix sockets, a secret reader and a clock, each a trait. `forged`
//! implements them, so the only process code that needs `unsafe`, such as killing a process
//! group, stays in the composition root, and a test hands a provider fakes of each.

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::{SignedDuration, Timestamp};
use sw_kernel_types::EffectFuture;

/// The time a provider reads, and the only one.
pub trait Clock: Send + Sync + fmt::Debug {
    fn now(&self) -> Timestamp;

    /// Waits until `span` has passed on this clock: how a provider pauses between two
    /// commands, such as while a runtime helper exits. A span of zero or less answers at
    /// once.
    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()>;

    /// Whether the clock moves only when told: a driver waits for an input rather than for
    /// a wall-clock instant.
    fn manual(&self) -> bool {
        false
    }

    /// How long the host has been awake, as a monotonic clock that stops while the host
    /// sleeps reads it, from an arbitrary start. A driver compares how far this moved with
    /// how far [`Clock::now`] moved to tell a sleep or a clock set back (finding F50). The
    /// host's monotonic clock unless a clock says otherwise.
    fn awake(&self) -> std::time::Duration {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        #[expect(
            clippy::disallowed_methods,
            reason = "home(time): SystemClock's awake time starts at its first read"
        )]
        START.get_or_init(std::time::Instant::now).elapsed()
    }
}

/// The host's clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(time): SystemClock reads the wall clock"
        )]
        Timestamp::now()
    }

    /// A timer thread wakes the sleeper, so the wait needs no particular runtime. Providers
    /// pause rarely and briefly, between the commands of one transition.
    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
        Box::pin(ThreadSleep::Unstarted(
            std::time::Duration::try_from(span).unwrap_or_default(),
        ))
    }
}

/// A timer thread's side of a sleep: waiting with the waker to wake, or fired.
#[derive(Debug)]
enum Timer {
    Waiting(Waker),
    Fired,
}

/// [`SystemClock::sleep`]'s future: its first poll starts the timer thread, which moves the
/// shared [`Timer`] to fired.
enum ThreadSleep {
    Unstarted(std::time::Duration),
    Started(Arc<Mutex<Timer>>),
    Done,
}

impl Future for ThreadSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match &*self {
            ThreadSleep::Done => Poll::Ready(()),
            ThreadSleep::Unstarted(span) if span.is_zero() => {
                *self = ThreadSleep::Done;
                Poll::Ready(())
            }
            ThreadSleep::Unstarted(span) => {
                let span = *span;
                let shared = Arc::new(Mutex::new(Timer::Waiting(cx.waker().clone())));
                let timer = shared.clone();
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt(spawn): SystemClock's timer thread per sleep, detached"
                )]
                let started = std::thread::Builder::new()
                    .name("forge-clock-sleep".into())
                    .spawn(move || {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "home(time): SystemClock's timer thread waits out the sleep"
                        )]
                        std::thread::sleep(span);
                        let mut state = timer.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Timer::Waiting(waker) = std::mem::replace(&mut *state, Timer::Fired)
                        {
                            waker.wake();
                        }
                    });
                if started.is_err() {
                    // No thread for the timer: the pause is skipped rather than never ending.
                    *self = ThreadSleep::Done;
                    return Poll::Ready(());
                }
                *self = ThreadSleep::Started(shared);
                Poll::Pending
            }
            ThreadSleep::Started(shared) => {
                let fired = {
                    let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    match &*state {
                        Timer::Fired => true,
                        Timer::Waiting(_) => {
                            *state = Timer::Waiting(cx.waker().clone());
                            false
                        }
                    }
                };
                if fired {
                    *self = ThreadSleep::Done;
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

/// A clock that moves only when told, for the scenario world, the harness and tests. Its
/// awake time moves with it, so a driver reads no gap, unless [`ManualClock::doze`] puts
/// the host to sleep.
#[derive(Debug)]
pub struct ManualClock {
    now: Mutex<Timestamp>,
    /// How long the host has been awake, as [`Clock::awake`] answers it.
    awake: Mutex<std::time::Duration>,
    /// The wakers of the sleeps waiting on the clock, woken whenever it moves.
    sleepers: Mutex<Vec<Waker>>,
}

/// How a move of a [`ManualClock`] treats the host's awake time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    /// The host is awake: its awake time moves with the wall clock.
    Awake,
    /// The host sleeps: only the wall clock moves.
    Asleep,
}

impl ManualClock {
    pub fn new(at: Timestamp) -> Self {
        Self {
            now: Mutex::new(at),
            awake: Mutex::new(std::time::Duration::ZERO),
            sleepers: Mutex::new(Vec::new()),
        }
    }

    /// Sets the clock; it never moves back.
    pub fn set(&self, at: Timestamp) {
        let span = at.duration_since(self.now());
        self.moved(span, Host::Awake);
    }

    /// Moves the clock by `span` and answers the new instant.
    pub fn advance(&self, span: SignedDuration) -> Timestamp {
        self.moved(span, Host::Awake)
    }

    /// Moves the wall clock by `span` while the host sleeps, so its awake time stays where it
    /// was, and answers the new instant: a lid closed for `span`.
    pub fn doze(&self, span: SignedDuration) -> Timestamp {
        self.moved(span, Host::Asleep)
    }

    /// Moves the clock forward by `span`, never back, with the awake time as `host` says.
    fn moved(&self, span: SignedDuration, host: Host) -> Timestamp {
        let moved = {
            let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
            if let Ok(next) = now.checked_add(span)
                && next > *now
            {
                *now = next;
                if host == Host::Awake {
                    let mut awake = self.awake.lock().unwrap_or_else(PoisonError::into_inner);
                    *awake = awake.saturating_add(span.unsigned_abs());
                }
            }
            *now
        };
        self.wake();
        moved
    }

    /// Wakes every sleeper, which reads the clock again.
    fn wake(&self) {
        let sleepers =
            std::mem::take(&mut *self.sleepers.lock().unwrap_or_else(PoisonError::into_inner));
        for waker in sleepers {
            waker.wake();
        }
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers once the clock has been moved past the span; whoever moves it wakes the
    /// sleeper.
    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
        let until = self.now().checked_add(span).ok();
        Box::pin(std::future::poll_fn(move |cx| match until {
            Some(until) if self.now() < until => {
                self.sleepers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(cx.waker().clone());
                Poll::Pending
            }
            _ => Poll::Ready(()),
        }))
    }

    fn manual(&self) -> bool {
        true
    }

    fn awake(&self) -> std::time::Duration {
        *self.awake.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A command for the process runner: an argument vector, a deadline, a cap on the output
/// kept, and standard input, which is how a secret reaches a command.
#[derive(Clone, PartialEq, Eq)]
pub struct ProcessRequest {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: SignedDuration,
    /// The most bytes of each output stream kept; the rest is counted and dropped.
    pub output_cap: usize,
}

impl fmt::Debug for ProcessRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Standard input may be a secret, so it is never printed.
        f.debug_struct("ProcessRequest")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("stdin", &self.stdin.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .field("output_cap", &self.output_cap)
            .finish()
    }
}

/// What a finished command left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Output bytes dropped past the cap.
    pub truncated: u64,
}

/// Why a command did not finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessError {
    #[error("{program} did not start: {message}")]
    Spawn { program: String, message: String },
    #[error("{program} ran past its {timeout} deadline; its process group was killed")]
    Timeout {
        program: String,
        timeout: SignedDuration,
    },
    #[error("{program}: {message}")]
    Io { program: String, message: String },
}

/// Runs commands, each in its own process group, killed as a group at its deadline.
pub trait ProcessRunner: Send + Sync + fmt::Debug {
    fn run(&self, request: ProcessRequest)
    -> EffectFuture<'_, Result<ProcessOutput, ProcessError>>;
}

/// An HTTP/1 request over a Unix socket. A body is JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub socket: PathBuf,
    pub method: String,
    pub path: String,
    /// Header names and values beside `Host` and `Content-Type`, such as a protocol version.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// How long the whole exchange may take; past it the client gives up.
    pub timeout: SignedDuration,
    /// The most body bytes the client reads; a longer answer is an error, never cut.
    pub limit: usize,
    /// Whether the request's body comes from a file and the answer's goes to one, for bytes
    /// too large to hold in memory, such as a capture's.
    pub transfer: Transfer,
}

/// Where a request's body comes from and its answer's body goes. The client reads and writes
/// the files: a provider never touches the filesystem itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Transfer {
    /// Both bodies in memory, the answer's up to the request's limit.
    #[default]
    InMemory,
    /// The request's body streams from this file; `body` is unused.
    Upload(PathBuf),
    /// A successful answer's body streams into this new file, with no limit, and the
    /// answer's `body` is empty; an error's body is read into memory as usual.
    Download(PathBuf),
    /// The request's body streams the exact byte range `[offset, offset + len)` from this
    /// file without buffering the full file in memory.
    UploadRange {
        path: PathBuf,
        offset: u64,
        len: u64,
    },
    /// The request's body streams a file wrapped in `multipart/form-data` directly from disk
    /// without buffering the full file in memory.
    UploadMultipart {
        path: PathBuf,
        field: String,
        filename: String,
    },
    /// A successful answer's body streams into this new file up to `max_bytes` (when set),
    /// verifying whole-file SHA-256 against `expected_sha256` (when set) and removing the
    /// partial file on any error.
    DownloadBounded {
        path: PathBuf,
        max_bytes: Option<u64>,
        expected_sha256: Option<String>,
    },
}

/// Its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// The first value of the header `name`, matched without case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Bidirectional byte stream returned by an upgraded Unix-socket HTTP exchange (such as
/// Docker Engine `POST /exec/{id}/start` with `Connection: Upgrade`, `Upgrade: tcp`).
pub trait HttpStream: Send + Sync + fmt::Debug {
    /// Reads the next chunk of bytes from the upgraded stream, or an empty `Vec` on EOF.
    fn read(&self) -> EffectFuture<'_, Result<Vec<u8>, ProcessError>>;

    /// Writes `bytes` to the upgraded stream and flushes it.
    fn write(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProcessError>>;

    /// Half-closes the write side of the upgraded stream.
    fn close_write(&self) -> EffectFuture<'_, Result<(), ProcessError>>;
}

/// An upgraded HTTP connection on a Unix socket.
#[derive(Debug, Clone)]
pub struct HttpUpgrade {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub stream: Arc<dyn HttpStream>,
}

/// The HTTP client for Unix sockets, such as `sw-machined`'s private API.
pub trait UnixHttp: Send + Sync + fmt::Debug {
    fn request(&self, request: HttpRequest)
    -> EffectFuture<'_, Result<HttpResponse, ProcessError>>;

    /// Sends `request` and upgrades the underlying Unix-socket connection into a bidirectional
    /// raw stream (`101 Switching Protocols` or `200 OK` raw stream).
    fn upgrade(&self, request: HttpRequest) -> EffectFuture<'_, Result<HttpUpgrade, ProcessError>> {
        Box::pin(async move {
            Err(ProcessError::Io {
                program: request.socket.display().to_string(),
                message: format!(
                    "{} {}: HTTP connection upgrade is not supported by this client",
                    request.method, request.path
                ),
            })
        })
    }
}

/// Reads one named secret, such as an API token or OTP binding, from where the person keeps it.
/// A provider or family never reads a credential any other way.
pub trait SecretReader: Send + Sync + fmt::Debug {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>>;

    /// Context-scoped secret read; defaults to [`Self::secret`] for context-agnostic readers.
    fn secret_in_context<'a>(
        &'a self,
        context: &'a str,
        name: &'a str,
    ) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        let _ = context;
        self.secret(name)
    }

    /// Resolves a named secret binding (or legacy secret reference) in `context`, returning a
    /// zeroize-on-drop [`crate::ResolvedSecret`] that never implements `Serialize`.
    fn resolve_binding<'a>(
        &'a self,
        context: &'a str,
        binding: &'a str,
        expected: Option<crate::SecretKind>,
    ) -> EffectFuture<'a, Result<crate::ResolvedSecret, ProcessError>> {
        Box::pin(async move {
            let bytes = self.secret_in_context(context, binding).await?;
            let mut resolved = crate::ResolvedSecret::plain(bytes);
            if let Some(kind) = expected {
                resolved.kind = kind;
            }
            Ok(resolved)
        })
    }

    /// Returns non-secret metadata for a named binding in `context`, when known.
    fn binding_meta(&self, context: &str, binding: &str) -> Option<crate::SecretBindingMeta> {
        let _ = (context, binding);
        None
    }
}

/// Everything a factory receives, and nothing else. A dependency a kind does not need may
/// be absent.
#[derive(Clone)]
pub struct Deps {
    pub clock: Arc<dyn Clock>,
    pub process: Option<Arc<dyn ProcessRunner>>,
    pub http: Option<Arc<dyn UnixHttp>>,
    pub secrets: Option<Arc<dyn SecretReader>>,
}

impl Deps {
    /// The dependencies of a kind that needs only a clock.
    pub fn clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            process: None,
            http: None,
            secrets: None,
        }
    }
}

impl fmt::Debug for Deps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deps")
            .field("clock", &self.clock)
            .field("process", &self.process.is_some())
            .field("http", &self.http.is_some())
            .field("secrets", &self.secrets.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manual_clock_never_moves_back() {
        let start: Timestamp = "2026-11-07T09:00:00Z".parse().unwrap();
        let clock = ManualClock::new(start);
        assert_eq!(
            clock.advance(SignedDuration::from_mins(5)).to_string(),
            "2026-11-07T09:05:00Z"
        );
        clock.set(start);
        assert_eq!(clock.now().to_string(), "2026-11-07T09:05:00Z");
        assert!(clock.manual());
        assert!(!SystemClock.manual());
    }

    /// The awake time moves with the clock, and a doze moves the wall clock alone, as a
    /// host asleep under a closed lid does (F52).
    #[test]
    fn a_manual_clocks_awake_time_moves_with_it_except_in_a_doze() {
        let clock = ManualClock::new("2026-11-07T09:00:00Z".parse().unwrap());
        clock.advance(SignedDuration::from_mins(5));
        clock.set("2026-11-07T09:06:00Z".parse().unwrap());
        assert_eq!(clock.awake(), std::time::Duration::from_secs(360));
        assert_eq!(
            clock.doze(SignedDuration::from_hours(1)).to_string(),
            "2026-11-07T10:06:00Z"
        );
        assert_eq!(clock.awake(), std::time::Duration::from_secs(360));
    }

    #[test]
    fn a_manual_sleep_ends_when_the_clock_is_moved_past_it() {
        let clock = ManualClock::new("2026-11-07T09:00:00Z".parse().unwrap());
        let mut cx = Context::from_waker(Waker::noop());
        let mut sleep = clock.sleep(SignedDuration::from_secs(2));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        clock.advance(SignedDuration::from_secs(1));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        clock.advance(SignedDuration::from_secs(1));
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
        let mut none = clock.sleep(SignedDuration::ZERO);
        assert!(none.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn a_system_sleep_is_woken_by_its_timer() {
        struct Signal(std::sync::mpsc::Sender<()>);
        impl std::task::Wake for Signal {
            fn wake(self: Arc<Self>) {
                let _ = self.0.send(());
            }
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        let waker = Waker::from(Arc::new(Signal(sender)));
        let mut cx = Context::from_waker(&waker);
        // ast-grep-ignore: no-real-time-in-tests -- ok(time): times SystemClock's real sleep
        let began = std::time::Instant::now();
        let mut sleep = SystemClock.sleep(SignedDuration::from_millis(50));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
        assert!(began.elapsed() >= std::time::Duration::from_millis(50));
    }

    #[test]
    fn a_process_request_never_prints_its_input() {
        let request = ProcessRequest {
            program: "op".into(),
            args: vec!["read".into()],
            stdin: Some(b"hunter2".to_vec()),
            timeout: SignedDuration::from_secs(5),
            output_cap: 1024,
        };
        assert!(!format!("{request:?}").contains("hunter2"));
    }
}
