//! Cooperative stop-signal handling, resource ownership cleanups, and marker waits for live gates.

use std::fmt;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};

/// Marker file in the marker directory that ends runtime-kill waits without a signal.
pub const SKIP_MARKER: &str = "skip";

/// How often a marker wait polls for its marker file.
pub const MARKER_POLL: Duration = Duration::from_millis(200);

/// Panic payload raised by [`GateT::fatalf`] so a stopped gate unwinds into its cleanups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFatal(pub String);

impl fmt::Display for GateFatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Signal observed by a [`LiveStop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopSignal {
    Interrupt,
    Terminated,
}

impl fmt::Display for StopSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interrupt => f.write_str("interrupt"),
            Self::Terminated => f.write_str("terminated"),
        }
    }
}

/// How a wait for the owner's marker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerResult {
    Came,
    TimedOut,
    Skipped,
    Stopped,
}

/// Minimal test interface needed by a live gate body and its signal tests.
pub trait GateT: Send + Sync {
    fn logf(&self, msg: String);
    fn errorf(&self, msg: String);
    fn fatalf(&self, msg: String) -> !;
    fn cleanup(&self, f: Box<dyn FnOnce() + Send>);
}

/// Thread-safe writer used for capturing gate output in tests.
#[derive(Debug, Clone, Default)]
pub struct LockedBuffer(Arc<Mutex<Vec<u8>>>);

impl LockedBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contents(&self) -> String {
        let guard = lock_or_recover(&self.0);
        String::from_utf8_lossy(&guard).into_owned()
    }
}

impl Write for LockedBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = lock_or_recover(&self.0);
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// In-memory [`GateT`] double that unwinds on `fatalf` and runs cleanups in LIFO order.
#[derive(Clone, Default)]
pub struct GateDouble {
    inner: Arc<Mutex<GateDoubleInner>>,
}

#[derive(Default)]
struct GateDoubleInner {
    logs: Vec<String>,
    errors: Vec<String>,
    fatal: String,
    cleanups: Vec<Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for GateDouble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = lock_or_recover(&self.inner);
        f.debug_struct("GateDouble")
            .field("logs", &g.logs)
            .field("errors", &g.errors)
            .field("fatal", &g.fatal)
            .field("pending_cleanups", &g.cleanups.len())
            .finish()
    }
}

impl GateDouble {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn logs(&self) -> Vec<String> {
        lock_or_recover(&self.inner).logs.clone()
    }

    pub fn errors(&self) -> Vec<String> {
        lock_or_recover(&self.inner).errors.clone()
    }

    pub fn fatal(&self) -> String {
        lock_or_recover(&self.inner).fatal.clone()
    }

    /// Runs `body`, catches [`GateFatal`] unwinds, and executes registered cleanups LIFO.
    pub fn run<F: FnOnce() + std::panic::UnwindSafe>(&self, body: F) {
        let res = std::panic::catch_unwind(body);
        if let Err(payload) = res
            && payload.downcast_ref::<GateFatal>().is_none()
        {
            self.run_cleanups();
            std::panic::resume_unwind(payload);
        }
        self.run_cleanups();
    }

    fn run_cleanups(&self) {
        loop {
            let next = lock_or_recover(&self.inner).cleanups.pop();
            let Some(cleanup) = next else {
                return;
            };
            cleanup();
        }
    }
}

impl GateT for GateDouble {
    fn logf(&self, msg: String) {
        lock_or_recover(&self.inner).logs.push(msg);
    }

    fn errorf(&self, msg: String) {
        lock_or_recover(&self.inner).errors.push(msg);
    }

    fn fatalf(&self, msg: String) -> ! {
        lock_or_recover(&self.inner).fatal.clone_from(&msg);
        std::panic::resume_unwind(Box::new(GateFatal(msg)));
    }

    fn cleanup(&self, f: Box<dyn FnOnce() + Send>) {
        lock_or_recover(&self.inner).cleanups.push(f);
    }
}

type WaitingHook = Arc<dyn Fn(usize) + Send + Sync>;

struct LiveStopState {
    why: String,
    left: Vec<String>,
    waiting: Option<WaitingHook>,
}

struct LiveStopCore {
    out: Mutex<Box<dyn Write + Send>>,
    stopped: AtomicBool,
    sig_int: Arc<AtomicBool>,
    sig_term: Arc<AtomicBool>,
    state: Mutex<LiveStopState>,
}

/// Early-stop coordinator shared across a live gate and its subtests.
#[derive(Clone)]
pub struct LiveStop {
    t: Arc<dyn GateT>,
    core: Arc<LiveStopCore>,
}

impl fmt::Debug for LiveStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = lock_or_recover(&self.core.state);
        f.debug_struct("LiveStop")
            .field("stopped", &self.core.stopped.load(Ordering::Acquire))
            .field("why", &s.why)
            .field("left", &s.left)
            .finish()
    }
}

/// Handle that delivers synthetic [`StopSignal`]s to a [`LiveStop`] (used in signal tests).
#[derive(Clone, Debug)]
pub struct StopSender {
    stop: LiveStop,
}

impl StopSender {
    pub fn send(&self, sig: StopSignal) {
        self.stop.signalled(sig);
    }
}

/// Guard returned by [`LiveStop::start_real`] that triggers `exit_fn(1)` on drop if stopped.
pub struct StopGuard {
    stop: LiveStop,
    name: String,
    exit_fn: Arc<dyn Fn(i32) + Send + Sync>,
    active: bool,
    #[cfg(unix)]
    sig_ids: Vec<signal_hook::SigId>,
}

impl fmt::Debug for StopGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StopGuard")
            .field("name", &self.name)
            .field("active", &self.active)
            .finish()
    }
}

impl StopGuard {
    /// Finishes the guard explicitly (also runs automatically on drop).
    pub fn finish(mut self) {
        self.finish_inner();
    }

    fn finish_inner(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        #[cfg(unix)]
        for id in self.sig_ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
        let why = self.stop.reason();
        if !why.is_empty() {
            let mut out = lock_or_recover(&self.stop.core.out);
            let _ = write!(
                out,
                "\n==== {why}: {} cleaned up, {}; the run ends here, and no later test starts ====\n",
                self.name,
                self.stop.left_text(),
            );
            drop(out);
            (self.exit_fn)(1);
        }
    }
}

impl Drop for StopGuard {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

impl LiveStop {
    /// Creates a [`LiveStop`] driven by synthetic signals via the returned [`StopSender`].
    pub fn listen(t: Arc<dyn GateT>, out: Box<dyn Write + Send>) -> (Self, StopSender) {
        let stop = Self {
            t,
            core: Arc::new(LiveStopCore {
                out: Mutex::new(out),
                stopped: AtomicBool::new(false),
                sig_int: Arc::new(AtomicBool::new(false)),
                sig_term: Arc::new(AtomicBool::new(false)),
                state: Mutex::new(LiveStopState {
                    why: String::new(),
                    left: Vec::new(),
                    waiting: None,
                }),
            }),
        };
        let sender = StopSender { stop: stop.clone() };
        (stop, sender)
    }

    /// Registers `SIGINT` and `SIGTERM` handlers on Unix and returns a [`StopGuard`] whose
    /// drop unregisters them and calls `exit_fn(1)` if a signal stopped the gate.
    pub fn start_real(
        t: Arc<dyn GateT>,
        name: impl Into<String>,
        out: Box<dyn Write + Send>,
        exit_fn: Arc<dyn Fn(i32) + Send + Sync>,
    ) -> Result<(Self, StopGuard), String> {
        let (stop, _) = Self::listen(t, out);
        #[cfg(unix)]
        let sig_ids = {
            use signal_hook::consts::signal::{SIGINT, SIGTERM};
            let id_int = signal_hook::flag::register(SIGINT, Arc::clone(&stop.core.sig_int))
                .map_err(|e| format!("register SIGINT: {e}"))?;
            let id_term = signal_hook::flag::register(SIGTERM, Arc::clone(&stop.core.sig_term))
                .map_err(|e| format!("register SIGTERM: {e}"))?;
            vec![id_int, id_term]
        };
        let guard = StopGuard {
            stop: stop.clone(),
            name: name.into(),
            exit_fn,
            active: true,
            #[cfg(unix)]
            sig_ids,
        };
        Ok((stop, guard))
    }

    /// Returns a child [`LiveStop`] bound to subtest `t`, sharing signal state and owned list.
    pub fn for_test(&self, t: Arc<dyn GateT>) -> Self {
        Self {
            t,
            core: Arc::clone(&self.core),
        }
    }

    /// Installs a hook called right before each blocking poll inside [`Self::wait_marker`].
    pub fn set_waiting(&self, hook: impl Fn(usize) + Send + Sync + 'static) {
        lock_or_recover(&self.core.state).waiting = Some(Arc::new(hook));
    }

    /// Drains any pending OS signal flags registered by [`Self::start_real`].
    pub fn poll_signals(&self) {
        if self.core.sig_int.swap(false, Ordering::AcqRel) {
            self.signalled(StopSignal::Interrupt);
        }
        if self.core.sig_term.swap(false, Ordering::AcqRel) {
            self.signalled(StopSignal::Terminated);
        }
    }

    /// Handles receipt of `sig` synchronously under the state lock.
    pub fn signalled(&self, sig: StopSignal) {
        let mut st = lock_or_recover(&self.core.state);
        let left = if st.left.is_empty() {
            "nothing".to_owned()
        } else {
            st.left.join("; ")
        };
        let mut out = lock_or_recover(&self.core.out);
        if st.why.is_empty() {
            st.why = format!("stopped by {sig}");
            self.core.stopped.store(true, Ordering::Release);
            let _ = write!(
                out,
                "\n==== {}: the gate stops at its next check, writes its record with what did not run, and removes what it made: {left} ====\n",
                st.why,
            );
            return;
        }
        let pid = std::process::id();
        let _ = write!(
            out,
            "\n==== {sig} again: the cleanup goes on and is not skipped. Still to remove: {left}. To leave it half done, kill -KILL {pid}, then remove those by hand ====\n",
        );
    }

    /// Returns whether the gate has been stopped (polling OS signal flags first).
    pub fn is_stopped(&self) -> bool {
        self.poll_signals();
        self.core.stopped.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for a stop signal (real or synthetic).
    pub fn wait_stopped(&self, timeout: Duration) -> bool {
        let deadline = monotonic_elapsed().saturating_add(timeout);
        loop {
            if self.is_stopped() {
                return true;
            }
            if monotonic_elapsed() >= deadline {
                return false;
            }
            sleep_blocking(Duration::from_millis(10));
        }
    }

    /// Returns what the gate made that has not yet been removed.
    pub fn left_text(&self) -> String {
        let st = lock_or_recover(&self.core.state);
        if st.left.is_empty() {
            "nothing it made is left".to_owned()
        } else {
            format!("left: {}", st.left.join("; "))
        }
    }

    /// Returns why the gate stopped early, or an empty string while still running.
    pub fn reason(&self) -> String {
        self.poll_signals();
        lock_or_recover(&self.core.state).why.clone()
    }

    /// Ends the current test via [`GateT::fatalf`] if the gate has been stopped.
    pub fn check(&self) {
        if self.is_stopped() {
            let why = self.reason();
            self.t.fatalf(format!(
                "{why}: what did not run is recorded as not run, and the cleanup removes what the gate made"
            ));
        }
    }

    /// Registers `what` as owned and schedules `remove` on the test's cleanup stack.
    ///
    /// Holds only a [`Weak`](std::sync::Weak) handle to `self.t` so the cleanup stack cannot
    /// form a strong `Arc` cycle that suppresses `Drop`.
    pub fn own(&self, what: impl Into<String>, remove: impl FnOnce() -> bool + Send + 'static) {
        let what = what.into();
        lock_or_recover(&self.core.state).left.push(what.clone());
        let t = Arc::downgrade(&self.t);
        let core = Arc::clone(&self.core);
        self.t.cleanup(Box::new(move || {
            if !remove() {
                if let Some(t) = t.upgrade() {
                    t.errorf(format!("left: {what}"));
                } else {
                    let mut out = lock_or_recover(&core.out);
                    let _ = writeln!(out, "left: {what}");
                }
                return;
            }
            let mut st = lock_or_recover(&core.state);
            if let Some(pos) = st.left.iter().position(|w| w == &what) {
                st.left.remove(pos);
            }
        }));
    }

    /// Waits up to `timeout` for `name` in `dir`, stopping early on [`SKIP_MARKER`] or a signal.
    pub fn wait_marker(&self, dir: &Path, name: &str, timeout: Duration) -> MarkerResult {
        let deadline = monotonic_elapsed().saturating_add(timeout);
        let marker_path = dir.join(name);
        let skip_path = dir.join(SKIP_MARKER);
        let mut polls = 0usize;
        loop {
            if marker_path.exists() {
                return MarkerResult::Came;
            }
            if skip_path.exists() {
                return MarkerResult::Skipped;
            }
            if monotonic_elapsed() >= deadline {
                return MarkerResult::TimedOut;
            }
            let hook = lock_or_recover(&self.core.state).waiting.clone();
            if let Some(h) = hook {
                h(polls);
            }
            let poll_end = monotonic_elapsed()
                .saturating_add(MARKER_POLL)
                .min(deadline);
            loop {
                if self.is_stopped() {
                    return MarkerResult::Stopped;
                }
                let now = monotonic_elapsed();
                if now >= poll_end {
                    break;
                }
                sleep_blocking(Duration::from_millis(10).min(poll_end.saturating_sub(now)));
            }
            polls += 1;
        }
    }
}

/// Checks an optional [`LiveStop`] when present.
pub fn check_stop(stop: Option<&LiveStop>) {
    if let Some(s) = stop {
        s.check();
    }
}

/// Describes how a gate that did not finish ended, for its record.
pub fn unfinished(stop: Option<&LiveStop>, finished: bool) -> String {
    if finished {
        return String::new();
    }
    let reason = stop.map(LiveStop::reason).unwrap_or_default();
    if !reason.is_empty() {
        format!("was {reason}")
    } else {
        "ended on a failure".to_owned()
    }
}

fn lock_or_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
