//! Retrying GET client, observation filter, and launch-history reader for `sw-machined`.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_tools_core::time::{now_utc, sleep_blocking};

use crate::live::timings::{format_go_duration, round_duration_ms};

/// Runtime capability enabling per-machine observation filtering.
pub const MACHINE_OBSERVATION_FILTER_CAPABILITY: &str = "machine-observation-filter";

/// Runtime capability enabling per-machine launch history filtering.
pub const MACHINE_HISTORY_CAPABILITY: &str = "machine-launch-history";

/// Retry bound for a single `sw-machined` GET read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadBound {
    pub attempts: usize,
    pub first: Duration,
    pub total: Duration,
}

/// Default retry bound: 4 attempts, 1 s initial backoff, 60 s total.
pub const RUNTIME_READ_BOUND: ReadBound = ReadBound {
    attempts: 4,
    first: Duration::from_secs(1),
    total: Duration::from_secs(60),
};

/// Records retried runtime reads and tracks which lines have been attached to rows.
#[derive(Debug, Clone, Default)]
pub struct ReadLog {
    inner: Arc<Mutex<(Vec<String>, usize)>>,
}

impl ReadLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, line: impl Into<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.0.push(line.into());
    }

    /// Returns any lines added since the previous call to `take`.
    pub fn take(&self) -> Vec<String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let out = guard.0[guard.1..].to_vec();
        guard.1 = guard.0.len();
        out
    }
}

/// Tracks once-per-run capability detection for a runtime endpoint.
#[derive(Default)]
pub struct CapMode {
    once: Once,
    flag: Arc<Mutex<bool>>,
}

impl fmt::Debug for CapMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapMode")
            .field(
                "enabled",
                &*self
                    .flag
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
            .finish()
    }
}

impl CapMode {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_init(&self, init: impl FnOnce() -> bool) -> bool {
        self.once.call_once(|| {
            let val = init();
            *self
                .flag
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = val;
        });
        *self
            .flag
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// One row of the runtime's launch history.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchAttempt {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub desired: String,
    #[serde(skip)]
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSpec {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedMachine {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub spec: ObservedSpec,
}

/// The runtime's observation of one machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineObservation {
    #[serde(default)]
    pub machine: ObservedMachine,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub desired: String,
    #[serde(default)]
    pub attempt_id: String,
    #[serde(default)]
    pub retirement: Option<serde_json::Value>,
}

/// Clock override for deterministic retry tests.
pub type ClockFn = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Wait override for deterministic retry tests.
pub type WaitFn = Arc<dyn Fn(Duration) -> Result<(), String> + Send + Sync>;

/// Read-only HTTP/1.1 GET client talking to `sw-machined` over a Unix domain socket.
#[derive(Clone)]
pub struct FcRuntime {
    pub socket: PathBuf,
    pub http_timeout: Duration,
    pub bound: ReadBound,
    pub reads: ReadLog,
    pub observe: Arc<CapMode>,
    pub history: Arc<CapMode>,
    pub now: Option<ClockFn>,
    pub wait: Option<WaitFn>,
}

impl fmt::Debug for FcRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FcRuntime")
            .field("socket", &self.socket)
            .field("http_timeout", &self.http_timeout)
            .field("bound", &self.bound)
            .finish()
    }
}

impl FcRuntime {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self {
            socket: socket.as_ref().to_path_buf(),
            http_timeout: Duration::from_secs(30),
            bound: RUNTIME_READ_BOUND,
            reads: ReadLog::new(),
            observe: Arc::new(CapMode::new()),
            history: Arc::new(CapMode::new()),
            now: None,
            wait: None,
        }
    }

    /// Returns a scenario-scoped handle with its own [`ReadLog`].
    pub fn for_scenario(&self) -> Self {
        let mut copy = self.clone();
        copy.reads = ReadLog::new();
        copy
    }

    fn clock(&self) -> Timestamp {
        match &self.now {
            Some(f) => f(),
            None => now_utc(),
        }
    }

    fn pause(&self, d: Duration) -> Result<(), String> {
        match &self.wait {
            Some(f) => f(d),
            None => {
                sleep_blocking(d);
                Ok(())
            }
        }
    }

    /// Performs a retrying GET to `path`. Returns `(body, retried_summary)`.
    pub fn read(&self, path: &str) -> Result<(Vec<u8>, String), (String, String)> {
        let bound = if self.bound.attempts == 0 {
            RUNTIME_READ_BOUND
        } else {
            self.bound
        };
        let began = self.clock();
        let deadline = began
            .checked_add(jiff::SignedDuration::try_from(bound.total).unwrap_or_default())
            .unwrap_or(began);
        let mut wait = bound.first;
        let mut failures = Vec::new();
        let mut attempt = 1usize;
        loop {
            let started = self.clock();
            let remaining = diff_duration(started, deadline);
            let (body, why, again) = self.once(remaining, path);
            let took = round_duration_ms(diff_duration(started, self.clock()));
            if why.is_empty() {
                let retried = if failures.is_empty() {
                    String::new()
                } else {
                    let total_took = round_duration_ms(diff_duration(began, self.clock()));
                    let msg = format!(
                        "GET {path} answered on attempt {attempt}, {} after the first: {}",
                        format_go_duration(total_took),
                        failures.join("; "),
                    );
                    self.reads.add(msg.clone());
                    msg
                };
                return Ok((body, retried));
            }
            failures.push(format!(
                "attempt {attempt} {why} after {}",
                format_go_duration(took)
            ));
            if !again {
                return Err((failures.join("; "), String::new()));
            }
            let now = self.clock();
            let next_at = now
                .checked_add(jiff::SignedDuration::try_from(wait).unwrap_or_default())
                .unwrap_or(now);
            if attempt >= bound.attempts || next_at > deadline {
                let spent = round_duration_ms(diff_duration(began, now));
                let msg = format!(
                    "GET {path} failed {attempt} times in {}, which spent its bound of {} attempts in {}: {}",
                    format_go_duration(spent),
                    bound.attempts,
                    format_go_duration(bound.total),
                    failures.join("; "),
                );
                self.reads.add(msg.clone());
                return Err((msg.clone(), msg));
            }
            let _ = self.pause(wait);
            wait = wait.saturating_mul(2);
            attempt += 1;
        }
    }

    /// Sends GET `path` and decodes its JSON response body into `T`.
    pub fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let (body, _) = self
            .read(path)
            .map_err(|(err, _)| format!("GET {path}: {err}"))?;
        serde_json::from_slice(&body).map_err(|e| format!("GET {path}: {e}"))
    }

    fn get_json_status_has(&self, cap: &str) -> bool {
        #[derive(Deserialize)]
        struct Status {
            #[serde(default)]
            capabilities: Vec<String>,
        }
        self.get_json::<Status>("/v1/status")
            .is_ok_and(|s| s.capabilities.iter().any(|c| c == cap))
    }

    /// Observes machine `id` (verifying its name matches `name`), using filtering if supported.
    pub fn observed_id(&self, id: &str, name: &str) -> Result<Option<MachineObservation>, String> {
        let filtered = self
            .observe
            .get_or_init(|| self.get_json_status_has(MACHINE_OBSERVATION_FILTER_CAPABILITY));
        let path = if filtered {
            format!("/v1/observations?machine={}", encode_query(id))
        } else {
            "/v1/observations".to_owned()
        };
        #[derive(Deserialize)]
        struct All {
            #[serde(default)]
            machines: Vec<MachineObservation>,
        }
        let all: All = self.get_json(&path)?;
        let mut out = Vec::new();
        for m in all.machines {
            if m.machine.id == id && m.machine.spec.name != name {
                return Err(format!(
                    "the runtime names machine {id} {:?}, not {name:?}",
                    m.machine.spec.name
                ));
            }
            if m.machine.id == id {
                out.push(m);
            } else if filtered {
                return Err(format!(
                    "the runtime's observation of machine {id} holds machine {}",
                    m.machine.id
                ));
            }
        }
        if out.len() > 1 {
            return Err(format!(
                "the runtime observes machine {id} {} times",
                out.len()
            ));
        }
        let Some(first) = out.into_iter().next() else {
            return Ok(None);
        };
        let retired = first.retirement.as_ref().is_some_and(|v| !v.is_null());
        if retired || first.state == "destroyed" {
            return Ok(None);
        }
        Ok(Some(first))
    }

    /// Reads the launch history rows belonging to machine `id`, filtering server-side if supported.
    pub fn mine(&self, id: &str) -> Result<Vec<LaunchAttempt>, String> {
        let filtered = self
            .history
            .get_or_init(|| self.get_json_status_has(MACHINE_HISTORY_CAPABILITY));
        if !filtered {
            return Ok(self
                .pages("")?
                .into_iter()
                .filter(|a| a.machine_id == id)
                .collect());
        }
        let out = self.pages(&format!("&machine={}", encode_query(id)))?;
        for a in &out {
            if a.machine_id != id {
                return Err(format!(
                    "the runtime's history of machine {id} holds launch {} of machine {}",
                    a.id, a.machine_id
                ));
            }
        }
        Ok(out)
    }

    /// Reads `/v1/launches/page` until `next` is empty or a page returns no attempts.
    pub fn pages(&self, filter: &str) -> Result<Vec<LaunchAttempt>, String> {
        #[derive(Deserialize)]
        struct Page {
            #[serde(default)]
            attempts: Vec<serde_json::Value>,
            #[serde(default)]
            next: String,
        }
        let mut out = Vec::new();
        let mut path = format!("/v1/launches/page?cursor={filter}");
        loop {
            let page: Page = self.get_json(&path)?;
            if page.attempts.is_empty() {
                return Ok(out);
            }
            for raw_val in page.attempts {
                let raw = raw_val.to_string();
                let mut a: LaunchAttempt =
                    serde_json::from_value(raw_val).map_err(|e| format!("decode attempt: {e}"))?;
                a.raw = raw;
                out.push(a);
            }
            if page.next.is_empty() {
                return Ok(out);
            }
            path = format!(
                "/v1/launches/page?cursor={}{filter}",
                encode_query(&page.next)
            );
        }
    }

    #[cfg(unix)]
    fn once(&self, remaining: Duration, path: &str) -> (Vec<u8>, String, bool) {
        use std::os::unix::net::UnixStream;
        let timeout = remaining.min(self.http_timeout);
        if timeout.is_zero() {
            return (Vec::new(), "context deadline exceeded".to_owned(), true);
        }
        let mut stream = match UnixStream::connect(&self.socket) {
            Ok(s) => s,
            Err(e) => {
                let retry = is_timeout(&e);
                return (Vec::new(), e.to_string(), retry);
            }
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: sw-machined\r\nX-Sw-Runtime-Protocol: 1\r\nConnection: close\r\n\r\n"
        );
        if let Err(e) = stream.write_all(req.as_bytes()) {
            let retry = is_timeout(&e);
            return (Vec::new(), e.to_string(), retry);
        }
        let (status, body) = match read_http_response(stream) {
            Ok(pair) => pair,
            Err(e) => {
                let retry = is_timeout(&e);
                return (Vec::new(), e.to_string(), retry);
            }
        };
        if status != 200 {
            #[derive(Deserialize)]
            struct Refusal {
                #[serde(default)]
                code: String,
                #[serde(default)]
                detail: String,
            }
            let refusal = serde_json::from_slice::<Refusal>(&body).unwrap_or(Refusal {
                code: String::new(),
                detail: String::new(),
            });
            let mut why = format!("{status} {}", refusal.code);
            if !refusal.detail.is_empty() {
                why.push_str(&format!(" ({})", refusal.detail));
            }
            return (Vec::new(), why, status >= 500);
        }
        (body, String::new(), false)
    }

    #[cfg(not(unix))]
    fn once(&self, _remaining: Duration, _path: &str) -> (Vec<u8>, String, bool) {
        (
            Vec::new(),
            "unix sockets are unsupported on this platform".to_owned(),
            false,
        )
    }
}

fn diff_duration(from: Timestamp, to: Timestamp) -> Duration {
    if to <= from {
        return Duration::ZERO;
    }
    Duration::try_from(from.duration_until(to)).unwrap_or(Duration::ZERO)
}

#[cfg(unix)]
fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

#[cfg(unix)]
fn read_http_response<R: Read>(stream: R) -> std::io::Result<(u16, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty HTTP response",
        ));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad HTTP status line: {status_line:?}"),
            )
        })?;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().ok();
        }
    }
    let mut body = Vec::new();
    if let Some(len) = content_length {
        body.resize(len, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader.read_to_end(&mut body)?;
    }
    Ok((status, body))
}

fn encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{b:02X}"));
        }
    }
    out
}

/// Appends retried read lines to a row's `engine` field.
pub fn append_retried_to_engine(engine: &mut String, lines: &[String]) {
    if !lines.is_empty() {
        engine.push_str("; runtime reads retried: ");
        engine.push_str(&lines.join(" | "));
    }
}

/// Appends retried read lines to a scenario's notes.
pub fn format_read_notes(notes: &str, lines: &[String]) -> String {
    let mut out = notes.to_owned();
    for line in lines {
        out.push_str("\n- runtime read retried after the last row: ");
        out.push_str(line);
    }
    out
}

/// Holds the last settled observation for reuse by the next reset while no Intent ran since.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeptObservation {
    settled: Option<SettledObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SettledObservation {
    state: String,
    desired: String,
    sent: usize,
}

impl KeptObservation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores `now` if it is settled at rest and `ownership` is not unknown.
    pub fn keep(&mut self, now: &MachineObservation, ownership: &str, sent_len: usize) {
        self.settled = None;
        if matches!(now.state.as_str(), "" | "unknown" | "starting" | "stopping") {
            return;
        }
        if now.state != now.desired || ownership.starts_with("unknown ") {
            return;
        }
        self.settled = Some(SettledObservation {
            state: now.state.clone(),
            desired: now.desired.clone(),
            sent: sent_len,
        });
    }

    /// Returns and clears the stored observation if no Intent was sent since `keep`.
    pub fn take(&mut self, sent_len: usize) -> Option<MachineObservation> {
        let s = self.settled.take()?;
        if s.sent != sent_len {
            return None;
        }
        Some(MachineObservation {
            state: s.state,
            desired: s.desired,
            ..MachineObservation::default()
        })
    }

    /// Drops any kept observation (e.g. on daemon restart).
    pub fn clear(&mut self) {
        self.settled = None;
    }
}
