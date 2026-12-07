//! The session with the daemon on its socket: contract negotiation from the daemon View,
//! the probe, and the one retry owner every reconnection goes through.
//!
//! The readings picked where the plan is open:
//!
//!   - Negotiation reads `GET /v1/daemon` before anything else. The View must be written in
//!     contract version 2, and its row's `api` range, when the row exists, must include 2;
//!     anything else is `ContractUnsupported` and nothing is decoded. The authority is the
//!     View's `arguments.daemon`, as the Go CLI reads it; the epoch and build come from the
//!     row, which is absent until the daemon's first heartbeat.
//!   - Backoff is exponential from `base` with jitter over the upper half of each step,
//!     capped at five minutes. A failure while a wait is already scheduled shares that wait
//!     instead of lengthening it, so concurrent streams back off as one.
//!   - A connection is stable once a request succeeds `stable` after the last failure; only
//!     then does the backoff start again from `base`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use sw_contract::{ErrorResponse, View};

use crate::core::{StreamShared, decode};
use crate::error::{CoreError, Result};
use crate::http::{self, HttpError, Response, Streaming};
use crate::pool::{self, Pool};
use crate::runtime::Runtime;
use crate::store::DaemonInfo;
use crate::transport::{ClientStream, StreamConnector, UnixStreamConnector};

/// The contract version this core speaks: the one its generated types describe.
pub use sw_contract::CONTRACT_VERSION;

/// The retry owner's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct RetryPolicy {
    /// The first wait.
    pub base_ms: u64,
    /// The longest wait: five minutes by the core plan.
    pub cap_ms: u64,
    /// How long after the last failure a successful request must come to reset the backoff.
    pub stable_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base_ms: 500,
            cap_ms: 300_000,
            stable_ms: 30_000,
        }
    }
}

/// The backoff state.
#[derive(Debug)]
pub struct Backoff {
    policy: RetryPolicy,
    attempt: u32,
    last_failure_ms: Option<i64>,
    next_at_ms: Option<i64>,
}

impl Backoff {
    pub fn new(policy: RetryPolicy) -> Self {
        Self {
            policy,
            attempt: 0,
            last_failure_ms: None,
            next_at_ms: None,
        }
    }

    /// Records a failure at now and returns how long to wait before the next attempt.
    pub fn failure(&mut self, now: i64, jitter: f64) -> Duration {
        self.last_failure_ms = Some(now);
        if let Some(next) = self.next_at_ms.filter(|next| *next > now) {
            return Duration::from_millis((next - now) as u64);
        }
        let cap = self.policy.cap_ms.max(1);
        let step = self
            .policy
            .base_ms
            .max(1)
            .saturating_mul(1u64.checked_shl(self.attempt.min(40)).unwrap_or(u64::MAX))
            .min(cap);
        let jitter = jitter.clamp(0.0, 1.0);
        let delay = (step / 2 + ((step - step / 2) as f64 * jitter) as u64).min(cap);
        self.attempt = self.attempt.saturating_add(1);
        self.next_at_ms = Some(now.saturating_add(delay as i64));
        Duration::from_millis(delay)
    }

    /// Records a successful request at now. It returns true when it follows a failure: a
    /// reconnection, after which sent Intents are reconciled.
    pub fn success(&mut self, now: i64) -> bool {
        let Some(failed) = self.last_failure_ms else {
            return false;
        };
        let reconnected = self.next_at_ms.take().is_some();
        if now.saturating_sub(failed) >= self.policy.stable_ms as i64 {
            self.attempt = 0;
            self.last_failure_ms = None;
        }
        reconnected
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}

/// The one retry owner: every reconnection in a core waits through it.
#[derive(Debug)]
pub struct RetryOwner {
    backoff: Mutex<Backoff>,
    runtime: Runtime,
}

impl RetryOwner {
    pub fn new(policy: RetryPolicy, runtime: Runtime) -> Self {
        Self {
            backoff: Mutex::new(Backoff::new(policy)),
            runtime,
        }
    }

    fn backoff(&self) -> std::sync::MutexGuard<'_, Backoff> {
        self.backoff.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a failure and returns the wait before the next attempt, without waiting.
    pub fn failed(&self) -> Duration {
        let jitter = self.runtime.jitter.next();
        let now = self.runtime.now_ms();
        self.backoff().failure(now, jitter)
    }

    /// Waits as the clock does.
    pub fn wait(&self, delay: Duration) {
        self.runtime.clock.sleep_ms(delay.as_millis() as u64);
    }

    /// Waits for `delay`, waking immediately via `Condvar::wait_timeout` when `shared` is
    /// cancelled on the system clock. Custom host clocks (fixture replays) advance virtual
    /// time through `HostClock::sleep_ms`.
    pub fn wait_cancelable(&self, delay: Duration, shared: &StreamShared) {
        if shared.is_cancelled() || delay.is_zero() {
            return;
        }
        if self.runtime.system_clock {
            shared.wait_timeout(delay);
        } else {
            self.wait(delay);
        }
    }

    /// Records a success; true when it is a reconnection.
    pub fn succeeded(&self) -> bool {
        let now = self.runtime.now_ms();
        self.backoff().success(now)
    }

    pub fn attempt(&self) -> u32 {
        self.backoff().attempt()
    }
}

/// The connection to the daemon and the daemon negotiated on it.
pub struct Session {
    /// What errors name as the daemon's address: the socket path by default.
    socket: PathBuf,
    connector: Arc<dyn StreamConnector>,
    pool: Pool,
    timeout: Duration,
    daemon: Mutex<Option<DaemonInfo>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("socket", &self.socket)
            .field("pool", &self.pool)
            .field("timeout", &self.timeout)
            .field("daemon", &self.daemon)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A session on the daemon's Unix socket.
    pub fn new(socket: PathBuf, timeout: Duration) -> Self {
        Self::with_connector(Arc::new(UnixStreamConnector::new(socket)), timeout)
    }

    /// A session that dials the daemon through `connector`.
    pub fn with_connector(connector: Arc<dyn StreamConnector>, timeout: Duration) -> Self {
        Self {
            socket: PathBuf::from(connector.endpoint()),
            connector,
            pool: Pool::default(),
            timeout,
            daemon: Mutex::new(None),
        }
    }

    /// The daemon's address as errors name it.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn connector(&self) -> &Arc<dyn StreamConnector> {
        &self.connector
    }

    /// How many idle keep-alive connections the session holds.
    pub fn idle_connections(&self) -> usize {
        self.pool.len()
    }

    pub fn unreachable(&self, e: &HttpError) -> CoreError {
        CoreError::Unreachable {
            socket: self.socket.display().to_string(),
            detail: e.to_string(),
        }
    }

    /// A fresh connection of its own, never a pooled one, for a long-lived stream.
    pub fn connect(&self) -> std::result::Result<Box<dyn ClientStream>, HttpError> {
        http::dial(self.connector.as_ref(), self.timeout)
    }

    /// An event stream on a fresh connection of its own; `idle` bounds each body read.
    pub fn stream_with_headers(
        &self,
        target: &str,
        extra: &[(&str, &str)],
        idle: Duration,
    ) -> std::result::Result<Streaming, HttpError> {
        http::stream_via(self.connector.as_ref(), target, extra, self.timeout, idle)
    }

    /// One request, its transport failure kept apart from its answer.
    pub fn raw(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> std::result::Result<Response, HttpError> {
        self.raw_with_headers(method, target, body, &[])
    }

    /// One request with extra headers, its transport failure kept apart from its answer. A
    /// `GET` or `HEAD` may reuse a kept-alive connection; any other method dials afresh, so
    /// a lost answer is never replayed (see [`crate::pool`]).
    pub fn raw_with_headers(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
        extra: &[(&str, &str)],
    ) -> std::result::Result<Response, HttpError> {
        tracing::debug!(method, target, "swd request");
        let request = pool::Request {
            method,
            target,
            body,
            extra,
        };
        pool::unary(self.connector.as_ref(), &self.pool, self.timeout, &request)
    }

    /// One request whose answer must be 200 or 202 with a JSON body in this contract.
    pub fn json(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<(Response, Value)> {
        self.json_with_headers(method, target, body, &[])
    }

    /// One request with extra headers whose answer must be 200 or 202 with a JSON body.
    pub fn json_with_headers(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
        extra: &[(&str, &str)],
    ) -> Result<(Response, Value)> {
        let response = self
            .raw_with_headers(method, target, body, extra)
            .map_err(|e| self.unreachable(&e))?;
        let value = answer(&response)?;
        Ok((response, value))
    }

    /// The daemon negotiated last, negotiating now if none is.
    pub fn daemon(&self, now: i64) -> Result<DaemonInfo> {
        if let Some(d) = self
            .daemon
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(d);
        }
        self.negotiate(now)
    }

    pub fn current(&self) -> Option<DaemonInfo> {
        self.daemon
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn forget(&self) {
        *self.daemon.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Reads the daemon View and negotiates the contract with it.
    pub fn negotiate(&self, now: i64) -> Result<DaemonInfo> {
        let (response, _) = self.json("GET", "/v1/daemon", None)?;
        let info = parse_daemon(&response.body, now)?;
        let skew = crate::compat::assess_version_skew(&info);
        match skew.direction {
            crate::compat::SkewDirection::Aligned => {}
            crate::compat::SkewDirection::DaemonAhead
            | crate::compat::SkewDirection::DaemonBehind => {
                tracing::info!(
                    daemon_id = %info.id,
                    api_min = ?info.api_min,
                    api_max = ?info.api_max,
                    client_min = skew.client_min,
                    client_max = skew.client_max,
                    sync_command = skew.sync_command.unwrap_or(crate::compat::SYNC_COMMAND),
                    "{}",
                    skew.detail
                );
            }
            crate::compat::SkewDirection::Incompatible => {
                tracing::warn!(
                    daemon_id = %info.id,
                    api_min = ?info.api_min,
                    api_max = ?info.api_max,
                    client_min = skew.client_min,
                    client_max = skew.client_max,
                    "{}",
                    skew.detail
                );
            }
        }
        *self.daemon.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
        Ok(info)
    }
}

/// The contract version a body was written in, refused unless this core speaks it.
pub fn check_contract(body: &Value) -> Result<()> {
    match body.get("contract_version").and_then(Value::as_u64) {
        Some(v) if v == u64::from(CONTRACT_VERSION) => Ok(()),
        _ => Err(CoreError::ContractUnsupported {
            offered: body
                .get("contract_version")
                .map_or_else(|| "none".to_string(), Value::to_string),
            supported: CONTRACT_VERSION,
        }),
    }
}

/// A response's JSON: 200 and 202 in this contract, anything else the daemon's refusal.
pub fn answer(response: &Response) -> Result<Value> {
    if response.status != 200 && response.status != 202 {
        return Err(refusal(response));
    }
    let value: Option<Value> = serde_json::from_slice(&response.body).ok();
    let value = value.ok_or_else(|| CoreError::Protocol {
        detail: format!("a {} answer that is not JSON", response.status),
    })?;
    check_contract(&value)?;
    Ok(value)
}

/// Extracts an optional remediation `hint` from a refusal payload, preferring the decoded
/// contract `ErrorDetail` and falling back to raw JSON `error.hint` if needed.
pub(crate) fn extract_refusal_hint(
    raw: &[u8],
    error: Option<&sw_contract::ErrorDetail>,
) -> Option<String> {
    if let Some(hint) = error.and_then(|e| e.hint.clone()) {
        return Some(hint);
    }
    serde_json::from_slice::<Value>(raw)
        .ok()
        .and_then(|v| v.get("error")?.get("hint")?.as_str().map(str::to_string))
}

/// The daemon's `ErrorResponse` as an error, its body kept for the host's typed decode. A
/// body that is not one is a refusal with the code `failed`.
pub fn refusal(response: &Response) -> CoreError {
    let body = String::from_utf8_lossy(&response.body).into_owned();
    let error = serde_json::from_slice::<ErrorResponse>(&response.body)
        .ok()
        .map(|r| r.error);
    let hint = extract_refusal_hint(&response.body, error.as_ref());
    CoreError::Refused {
        status: response.status,
        code: error
            .as_ref()
            .map_or_else(|| "failed".into(), |e| e.code.to_string()),
        reason: error.as_ref().and_then(|e| e.reason.clone()),
        message: error.map_or_else(
            || format!("swd answered {}", response.status),
            |e| e.message,
        ),
        hint,
        body,
    }
}

/// What the core reads of a `daemon` View row. The contract types the View, not its rows,
/// so the core names the members it reads: the row's newest value, null until the daemon's
/// first heartbeat.
#[derive(Debug, Deserialize)]
struct DaemonViewRow {
    current: Option<DaemonRow>,
}

/// A daemon's row value: the daemon, its epoch, its build and the API range it serves.
#[derive(Debug, Deserialize)]
struct DaemonRow {
    daemon: String,
    epoch: Option<i64>,
    build: Option<String>,
    api: Option<ApiRange>,
}

#[derive(Debug, Deserialize)]
struct ApiRange {
    min: u32,
    max: u32,
}

/// Decodes a `GET /v1/daemon` View body into [`DaemonInfo`], checking `api` range overlap.
pub fn parse_daemon(body: &[u8], now: i64) -> Result<DaemonInfo> {
    let view: View = decode("daemon View", body)?;
    let id = view
        .arguments
        .get("daemon")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::Protocol {
            detail: "the daemon View names no daemon".into(),
        })?
        .to_string();
    let mut current = None;
    for row in view.rows {
        let row: DaemonViewRow =
            serde_json::from_value(Value::Object(row)).map_err(|e| CoreError::Protocol {
                detail: format!("a daemon View row the core cannot read: {e}"),
            })?;
        let Some(value) = row.current else { continue };
        if value.daemon == id {
            current = Some(value);
            break;
        }
    }
    let api = current.as_ref().and_then(|c| c.api.as_ref());
    if let Some(api) = api
        && !(api.min..=api.max).contains(&CONTRACT_VERSION)
    {
        return Err(CoreError::ContractUnsupported {
            offered: format!("{}..{}", api.min, api.max),
            supported: CONTRACT_VERSION,
        });
    }
    Ok(DaemonInfo {
        id,
        epoch: current.as_ref().and_then(|c| c.epoch),
        contract: CONTRACT_VERSION,
        api_min: api.map(|a| a.min),
        api_max: api.map(|a| a.max),
        build: current.and_then(|c| c.build),
        negotiated_ms: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> RetryPolicy {
        RetryPolicy {
            base_ms: 1000,
            cap_ms: 300_000,
            stable_ms: 30_000,
        }
    }

    #[test]
    fn backoff_doubles_with_jitter_and_caps_at_five_minutes() {
        let mut b = Backoff::new(policy());
        let mut now = 0;
        let mut waits = Vec::new();
        for _ in 0..14 {
            let wait = b.failure(now, 1.0).as_millis() as i64;
            waits.push(wait);
            now += wait;
        }
        assert_eq!(&waits[..4], &[1000, 2000, 4000, 8000]);
        assert!(waits.iter().all(|w| *w <= 300_000));
        assert_eq!(*waits.last().unwrap(), 300_000);
        // The lowest jitter waits half a step.
        let mut low = Backoff::new(policy());
        assert_eq!(low.failure(0, 0.0).as_millis(), 500);
    }

    #[test]
    fn a_failure_during_a_scheduled_wait_shares_it() {
        let mut b = Backoff::new(policy());
        assert_eq!(b.failure(0, 1.0).as_millis(), 1000);
        assert_eq!(
            b.failure(400, 1.0).as_millis(),
            600,
            "the second stream waits for the same attempt"
        );
        assert_eq!(b.attempt(), 1);
    }

    #[test]
    fn backoff_resets_only_after_a_stable_connection() {
        let mut b = Backoff::new(policy());
        let mut now = 0;
        for _ in 0..5 {
            now += b.failure(now, 1.0).as_millis() as i64;
        }
        assert!(
            b.success(now),
            "the first success after failures is a reconnection"
        );
        assert_eq!(
            b.attempt(),
            5,
            "a success right after reconnecting is not stable"
        );
        let failed = now;
        b.failure(failed, 1.0);
        assert_eq!(b.attempt(), 6);
        assert!(b.success(failed + 1000));
        assert!(!b.success(failed + 2000));
        assert_eq!(b.attempt(), 6);
        assert!(!b.success(failed + 30_000), "quiet for the stable period");
        assert_eq!(b.attempt(), 0);
        assert_eq!(b.failure(failed + 31_000, 1.0).as_millis(), 1000);
    }

    #[test]
    fn negotiation_reads_the_daemon_view_sample() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-view-daemon.json"
        );
        let body = std::fs::read(path).unwrap();
        let view: Value = serde_json::from_slice(&body).unwrap();
        let info = parse_daemon(&body, 8).unwrap();
        assert_eq!(info.id, "dmn_00000000000000000000000001");
        assert_eq!(info.epoch, Some(1));
        assert_eq!(info.build.as_deref(), Some("forge test"));
        check_contract(&view).unwrap();
    }

    #[test]
    fn negotiation_refuses_other_contracts() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-view-daemon.json"
        );
        let mut view: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        view["contract_version"] = 1.into();
        assert!(matches!(
            check_contract(&view),
            Err(CoreError::ContractUnsupported { .. })
        ));
        view["contract_version"] = (CONTRACT_VERSION + 1).into();
        assert!(matches!(
            check_contract(&view),
            Err(CoreError::ContractUnsupported { .. })
        ));
        view["contract_version"] = CONTRACT_VERSION.into();
        view["rows"][0]["current"]["api"] = serde_json::json!({"min": 1, "max": 1});
        assert!(matches!(
            parse_daemon(view.to_string().as_bytes(), 0),
            Err(CoreError::ContractUnsupported { offered, .. }) if offered == "1..1"
        ));
    }

    #[test]
    fn refusal_surfaces_hint_and_uses_swd_branding() {
        let contract_body = serde_json::json!({
            "contract_version": CONTRACT_VERSION,
            "error": {
                "code": "when-busy-rejected",
                "reason": "SW_RESOURCE_BUSY",
                "message": "Another operation holds the workspace lease.",
                "hint": "Retry once op_123 settles or pass --force."
            }
        })
        .to_string();
        let err = refusal(&Response {
            status: 409,
            headers: Vec::new(),
            body: contract_body.into_bytes(),
        });
        match err {
            CoreError::Refused {
                status,
                code,
                reason,
                message,
                hint,
                ..
            } => {
                assert_eq!(status, 409);
                assert_eq!(code, "when-busy-rejected");
                assert_eq!(reason.as_deref(), Some("SW_RESOURCE_BUSY"));
                assert_eq!(message, "Another operation holds the workspace lease.");
                assert_eq!(
                    hint.as_deref(),
                    Some("Retry once op_123 settles or pass --force.")
                );
            }
            other => panic!("expected Refused, got {other:?}"),
        }

        // Plain non-JSON error uses swd branding and hint: None.
        let plain = refusal(&Response {
            status: 503,
            headers: Vec::new(),
            body: b"service unavailable".to_vec(),
        });
        match plain {
            CoreError::Refused {
                status,
                message,
                hint,
                ..
            } => {
                assert_eq!(status, 503);
                assert_eq!(message, "swd answered 503");
                assert!(!message.contains("forged"));
                assert_eq!(hint, None);
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }
}
