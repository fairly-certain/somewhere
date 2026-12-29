//! Phase and command tracing enabled by `SOMEWHERE_CHECKS_TRACE=1`.

use std::fmt;
use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

use sw_tools_core::time::monotonic_elapsed;

/// Env var enabling per-phase millisecond trace output on stderr.
pub const TRACE_ENV: &str = "SOMEWHERE_CHECKS_TRACE";

/// Records elapsed durations for phases, plan commands, and steps.
pub struct Tracer<'a> {
    start: Duration,
    writer: Option<Mutex<&'a mut (dyn Write + Send)>>,
}

impl fmt::Debug for Tracer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tracer")
            .field("enabled", &self.writer.is_some())
            .finish()
    }
}

impl<'a> Tracer<'a> {
    /// Creates a tracer writing to `writer` when `enabled` is true.
    pub fn new(enabled: bool, writer: &'a mut (dyn Write + Send)) -> Self {
        Self {
            start: monotonic_elapsed(),
            writer: enabled.then(|| Mutex::new(writer)),
        }
    }

    /// Creates a disabled tracer that emits nothing.
    pub fn disabled() -> Self {
        Self {
            start: Duration::ZERO,
            writer: None,
        }
    }

    /// Reports whether tracing is active.
    pub fn is_enabled(&self) -> bool {
        self.writer.is_some()
    }

    /// Logs elapsed duration from `began` to now for `what`.
    pub fn since(&self, what: &str, began: Duration) {
        let Some(mutex) = self.writer.as_ref() else {
            return;
        };
        let now = monotonic_elapsed();
        let took_ms = now.saturating_sub(began).as_millis();
        let ended_ms = now.saturating_sub(self.start).as_millis();
        if let Ok(mut w) = mutex.lock() {
            let _ = writeln!(w, "trace: {took_ms:6} ms, ended at {ended_ms:6} ms: {what}");
        }
    }

    /// Traces a subprocess invocation.
    pub fn command(&self, began: Duration, name: &str, args: &[&str]) {
        if self.is_enabled() {
            self.since(&format!("run {name} {}", args.join(" ")), began);
        }
    }
}
