//! Bounded polling waits and SSE stream reading over Unix sockets.

use std::io::BufRead as _;
use std::path::Path;
use std::time::Duration;

use sw_client_core::http::{self, Streaming};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};

/// Default polling interval matching Go's `wait.interval`.
pub const DEFAULT_INTERVAL: Duration = Duration::from_millis(5);

/// Checks `cond` until it returns `true` or `timeout` elapses, polling every
/// [`DEFAULT_INTERVAL`].
pub fn wait_for<F>(timeout: Duration, cond: F) -> bool
where
    F: FnMut() -> bool,
{
    wait_for_every(timeout, DEFAULT_INTERVAL, cond)
}

/// Checks `cond` until it returns `true` or `timeout` elapses, waiting `every`
/// between checks.
pub fn wait_for_every<F>(timeout: Duration, every: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    if cond() {
        return true;
    }
    let started = monotonic_elapsed();
    let step = if every.is_zero() {
        DEFAULT_INTERVAL
    } else {
        every
    };
    loop {
        let elapsed = monotonic_elapsed().saturating_sub(started);
        if elapsed >= timeout {
            return cond();
        }
        let remaining = timeout.saturating_sub(elapsed);
        sleep_blocking(step.min(remaining));
        if cond() {
            return true;
        }
    }
}

/// Calls [`wait_for`] and panics with `message` when `cond` does not hold in time.
pub fn wait_until<F>(timeout: Duration, cond: F, message: &str)
where
    F: FnMut() -> bool,
{
    assert!(wait_for(timeout, cond), "{message}");
}

/// Calls [`wait_for_every`] and panics with `message` when `cond` does not hold in time.
pub fn wait_until_every<F>(timeout: Duration, every: Duration, cond: F, message: &str)
where
    F: FnMut() -> bool,
{
    assert!(wait_for_every(timeout, every, cond), "{message}");
}

/// One server-sent event decoded from an event stream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SseEvent {
    pub id: String,
    pub name: String,
    pub data: String,
}

impl SseEvent {
    fn is_empty(&self) -> bool {
        self.id.is_empty() && self.name.is_empty() && self.data.is_empty()
    }
}

/// An open HTTP `text/event-stream` response over a Unix domain socket.
pub struct EventStream {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    inner: Streaming,
}

impl std::fmt::Debug for EventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStream")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

impl EventStream {
    /// Opens an SSE stream at `path` on `socket`, failing unless the server responds
    /// with `200 OK` and `Content-Type: text/event-stream`.
    pub fn open(
        socket: &Path,
        path: &str,
        timeout: Duration,
        idle: Duration,
    ) -> Result<Self, String> {
        Self::open_with_headers(socket, path, &[], timeout, idle)
    }

    /// Opens an SSE stream with extra request headers on `socket`.
    pub fn open_with_headers(
        socket: &Path,
        path: &str,
        headers: &[(&str, &str)],
        timeout: Duration,
        idle: Duration,
    ) -> Result<Self, String> {
        let streaming = http::stream_with_headers(socket, path, headers, timeout, idle)
            .map_err(|e| format!("GET {path}: {e}"))?;
        let content_type = http::header(&streaming.headers, "Content-Type").unwrap_or_default();
        if streaming.status != 200 || !content_type.starts_with("text/event-stream") {
            return Err(format!(
                "GET {path} answered {} {content_type}",
                streaming.status
            ));
        }
        Ok(Self {
            status: streaming.status,
            headers: streaming.headers.clone(),
            inner: streaming,
        })
    }

    /// Reads the next raw line (without trailing `\r` or `\n`). Returns `Ok(None)` on EOF.
    pub fn next_line(&mut self) -> Result<Option<String>, String> {
        let mut line = String::new();
        let n = self
            .inner
            .body
            .read_line(&mut line)
            .map_err(|e| format!("read SSE line: {e}"))?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
    }

    /// Reads the next server-sent event, skipping comment lines (`:...`).
    /// Returns `Ok(None)` on clean EOF.
    pub fn next_event(&mut self) -> Result<Option<SseEvent>, String> {
        let mut event = SseEvent::default();
        loop {
            let Some(line) = self.next_line()? else {
                if !event.is_empty() {
                    return Ok(Some(event));
                }
                return Ok(None);
            };
            if line.is_empty() {
                if !event.is_empty() {
                    return Ok(Some(event));
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = match line.split_once(':') {
                Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
                None => (line.as_str(), ""),
            };
            match field {
                "id" => value.clone_into(&mut event.id),
                "event" => value.clone_into(&mut event.name),
                "data" => {
                    if !event.data.is_empty() {
                        event.data.push('\n');
                    }
                    event.data.push_str(value);
                }
                _ => {}
            }
        }
    }

    /// Shuts down the underlying stream socket.
    pub fn interrupt(&self) {
        self.inner.interrupt.interrupt();
    }
}
