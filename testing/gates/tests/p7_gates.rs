//! P7 performance measurement gates against `swd-harness`.
//!
//! Ported from `tools/internal/gates/p7_test.go` and `tools/internal/gates/p7_fleet_test.go`.
//! Select a recorded measurement mode with `SOMEWHERE_P7_MODE`:
//! - `quick`: CI's quick sizes (`run = "quick"`), recorded to the scorecard.
//! - `full`: the plan's full sizes (`run = "full"`), recorded to the scorecard.
//! - unset or empty: smoke sizes (matching Go without `-p7`/`-p7quick`), recording nothing and
//!   failing no target; tests requiring `swd-harness` return cleanly when `SOMEWHERE_SWD_HARNESS`
//!   is unset and `SOMEWHERE_GATES_REQUIRED` is not `1`.
//! - any other value: panics loudly.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead as _, BufReader, Write as _};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_core::http;
use sw_contract::{CONTRACT_VERSION, Operation, OperationState, View};
use sw_gates::cli::{run_cli, workspace_root};
use sw_gates::fleet::Fleet;
use sw_gates::harness::{ENV_SWD_HARNESS, Harness, Options, require_binary, short_root};
use sw_gates::pair::{Pair, PairSide};
use sw_gates::scorecard::{
    Better, KnownFailures, RUN_FULL, RUN_QUICK, findings_for, known_failures_beside,
    load_known_failures, quantile, record_latency,
};
use sw_gates::wait::wait_for_every;
use sw_names::{INVENTORY_OBSERVE_V1, MACHINE_START_V1, MACHINE_STOP_V1};
use sw_tools_core::process::{CommandSpec, run_captured_outcome};
use sw_tools_core::time::monotonic_elapsed;

const ENV_P7_MODE: &str = "SOMEWHERE_P7_MODE";
const ENV_P7_IDLE_MINUTES: &str = "SOMEWHERE_P7_IDLE_MINUTES";

/// Configures one fake instance holding two stopped machines.
const FAKE_CONFIG: &str = "\
instances:
  - id: fake
    kind: fake
    configuration:
      resources:
        - {name: int-9313}
        - {name: int-9299}
";

fn p7_mode() -> Option<&'static str> {
    match std::env::var(ENV_P7_MODE) {
        Ok(v) if v.is_empty() => None,
        Err(std::env::VarError::NotPresent) => None,
        Ok(v) if v == RUN_QUICK => Some(RUN_QUICK),
        Ok(v) if v == RUN_FULL => Some(RUN_FULL),
        Ok(other) => {
            panic!("{ENV_P7_MODE}={other:?} is invalid; expected \"quick\" or \"full\"");
        }
        Err(e) => panic!("read {ENV_P7_MODE}: {e}"),
    }
}

fn p7_pick(run: Option<&str>, full: usize, quick: usize, smoke: usize) -> usize {
    match run {
        Some(RUN_FULL) => full,
        Some(RUN_QUICK) => quick,
        _ => smoke,
    }
}

fn p7_fleet_size(run: Option<&str>) -> (usize, usize, usize) {
    (
        p7_pick(run, 100, 20, 3),
        p7_pick(run, 100, 50, 10),
        p7_pick(run, 200, 50, 10),
    )
}

fn thresholds_path() -> PathBuf {
    workspace_root()
        .join("tools")
        .join("testdata")
        .join("scorecard")
        .join("thresholds.json")
}

fn p7_known() -> Result<&'static KnownFailures, String> {
    static KNOWN: OnceLock<Result<KnownFailures, String>> = OnceLock::new();
    KNOWN
        .get_or_init(|| {
            let path = known_failures_beside(&thresholds_path());
            load_known_failures(&path, &findings_for(&path)).map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn fmt_duration(d: Duration) -> String {
    let us = (d.as_nanos() + 500) / 1000;
    if us >= 1_000_000 {
        format!("{:.3}s", (us as f64) / 1_000_000.0)
    } else if us >= 1_000 {
        format!("{:.3}ms", (us as f64) / 1_000.0)
    } else {
        format!("{us}us")
    }
}

/// Prints one measurement's `P7 | ...` line; at a recorded size (`quick` or `full`) records
/// its p95 to the scorecard and appends any target miss (unless held by the known-failures list)
/// to `failures`. In smoke mode (`run = None`), records nothing and fails no target.
fn p7_report(
    run: Option<&str>,
    metric: &str,
    name: &str,
    samples: &[Duration],
    target: Duration,
    detail: &str,
    failures: &mut Vec<String>,
) {
    assert!(!samples.is_empty(), "P7 {name}: no samples");
    let p50 = quantile(samples, 0.5);
    let p95 = quantile(samples, 0.95);
    let p99 = quantile(samples, 0.99);
    let max = samples.iter().copied().max().unwrap_or(Duration::ZERO);
    let mut verdict = if !target.is_zero() && p95 < target {
        format!("target p95 < {}: pass", fmt_duration(target))
    } else if !target.is_zero() {
        format!("target p95 < {}: FAIL", fmt_duration(target))
    } else {
        "no target".to_owned()
    };
    if run.is_none() {
        verdict.push_str(" (smoke size)");
    }
    eprintln!(
        "P7 | {name} | n={} p50={} p95={} p99={} max={} | {verdict} | {detail}",
        samples.len(),
        fmt_duration(p50),
        fmt_duration(p95),
        fmt_duration(p99),
        fmt_duration(max),
    );
    let Some(run) = run else {
        return;
    };

    // Harness creates every daemon home (and store) under short_root().
    let stores = short_root();
    let line = match record_latency(metric, run, samples, Some(&stores)) {
        Ok(line) => line,
        Err(e) => {
            failures.push(format!("scorecard: {e}"));
            return;
        }
    };
    if target.is_zero() || p95 < target {
        return;
    }
    let mut label = name.to_owned();
    match p7_known() {
        Ok(known) => {
            let key = line.key();
            if let Some(e) = known.worse(&key, line.value, Better::Lower) {
                let at_most = e.at_most.unwrap_or(0.0);
                label.push_str(&format!(
                    ", worse than the known failure {}, which holds at most {at_most} ms,",
                    e.finding
                ));
            }
            let target_ms = (target.as_micros() as f64) / 1000.0;
            if let Some((e, true)) = known.judge(&key, line.value, target_ms, Better::Lower) {
                eprintln!(
                    "P7 | known {}: {key} = {} against {}: {}",
                    e.finding,
                    fmt_duration(p95),
                    fmt_duration(target),
                    e.reason
                );
                return;
            }
        }
        Err(e) => failures.push(format!("known failures: {e}")),
    }
    failures.push(format!(
        "P7 target missed: {label} p95 {}, target {}",
        fmt_duration(p95),
        fmt_duration(target)
    ));
}

fn finish_failures(failures: Vec<String>) {
    if !failures.is_empty() {
        panic!("{}", failures.join("\n"));
    }
}

fn daemon_id(h: &Harness) -> String {
    let view = h.daemon();
    assert_eq!(
        view.rows.len(),
        1,
        "the daemon View has rows {:?}",
        view.rows
    );
    let key = view
        .rows
        .first()
        .and_then(|row| row.get("key"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(key.starts_with("dmn_"), "the daemon row's key is {key:?}");
    key.to_owned()
}

fn schema_in(h: &Harness, capability: &str) -> String {
    let spec = CommandSpec::new(h.binary().display().to_string())
        .args(["--print-registry", "--config"])
        .arg(&h.config)
        .env("HOME", &h.home);
    let outcome = run_captured_outcome(&spec, None)
        .unwrap_or_else(|e| panic!("--print-registry spawn failed: {e}"));
    if !outcome.output.success {
        panic!(
            "--print-registry exited {}: {}",
            outcome.output.code,
            outcome.output.stderr_trimmed()
        );
    }
    #[derive(Deserialize)]
    struct RegistryRow {
        capability: String,
        schema_in: String,
    }
    #[derive(Deserialize)]
    struct Registry {
        rows: Vec<RegistryRow>,
    }
    let reg: Registry = serde_json::from_slice(&outcome.output.stdout).unwrap_or_else(|e| {
        panic!(
            "--print-registry decode failed: {e}\n{}",
            String::from_utf8_lossy(&outcome.output.stdout)
        )
    });
    reg.rows
        .into_iter()
        .find(|row| row.capability == capability)
        .map(|row| row.schema_in)
        .unwrap_or_else(|| panic!("--print-registry lists no {capability}"))
}

/// Computes `sha256:<hex>` of the RFC 8785 canonical form of a JSON object with string/bool/null
/// values (matching Go's `kernel.DigestOf`).
fn canonical_digest_of(value: &Value) -> String {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    let digest = Sha256::digest(&out);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let encoded =
                    serde_json::to_vec(k).unwrap_or_else(|e| panic!("encode json key: {e}"));
                out.extend_from_slice(&encoded);
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        other => {
            let encoded =
                serde_json::to_vec(other).unwrap_or_else(|e| panic!("encode json value: {e}"));
            out.extend_from_slice(&encoded);
        }
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn transition(i: usize) -> &'static str {
    if i.is_multiple_of(2) {
        MACHINE_START_V1
    } else {
        MACHINE_STOP_V1
    }
}

fn lease_holder(data: &[u8]) -> (String, bool) {
    #[derive(Deserialize)]
    struct ErrorBody {
        reason: String,
        message: String,
    }
    #[derive(Deserialize)]
    struct Resp {
        error: ErrorBody,
    }
    let Ok(resp) = serde_json::from_slice::<Resp>(data) else {
        return (String::new(), false);
    };
    if resp.error.reason != "SW_LEASE_HELD" {
        return (String::new(), false);
    }
    let Some((_, after)) = resp.error.message.split_once(" is held by ") else {
        return (String::new(), true);
    };
    let id = after.split(' ').next().unwrap_or("");
    let trimmed = id.trim_end_matches(['.', ',', ';', ':']);
    (trimmed.to_owned(), true)
}

struct Intents<'a> {
    h: Option<&'a Harness>,
    authority: String,
    schemas: BTreeMap<String, String>,
    now: Option<fn() -> Timestamp>,
    held_retries: usize,
}

impl<'a> Intents<'a> {
    fn new(h: &'a Harness, authority: String) -> Self {
        let mut schemas = BTreeMap::new();
        schemas.insert(MACHINE_START_V1.to_owned(), schema_in(h, MACHINE_START_V1));
        schemas.insert(MACHINE_STOP_V1.to_owned(), schema_in(h, MACHINE_STOP_V1));
        Self {
            h: Some(h),
            authority,
            schemas,
            now: None,
            held_retries: 0,
        }
    }

    fn with_clock(now: fn() -> Timestamp) -> Self {
        Self {
            h: None,
            authority: String::new(),
            schemas: BTreeMap::new(),
            now: Some(now),
            held_retries: 0,
        }
    }

    fn clock(&self) -> Timestamp {
        self.now.map_or_else(sw_tools_core::time::now_utc, |f| f())
    }

    fn wait_operation_settled(&self, op: &str, limit: Duration) {
        let h = self
            .h
            .unwrap_or_else(|| panic!("Intents::wait_operation_settled called without a Harness"));
        let path = format!("/v1/operations/{op}/events");
        let mut stream = h
            .open_stream_with_timeout(&path, limit.max(Duration::from_secs(1)), limit)
            .unwrap_or_else(|e| panic!("GET {path}: {e}"));
        let started = monotonic_elapsed();
        loop {
            match stream.next_event() {
                Ok(Some(ev)) if ev.name == "settled" => return,
                Ok(Some(_)) => {
                    if monotonic_elapsed().saturating_sub(started) >= limit {
                        panic!("no settled entry of {op} within {limit:?}");
                    }
                }
                Ok(None) => panic!("no settled entry of {op} within {limit:?} (EOF)"),
                Err(e) => panic!("no settled entry of {op} within {limit:?} ({e})"),
            }
        }
    }

    fn send(&mut self, capability: &str, key: &str, machine: &str) -> (Operation, Duration) {
        let h = self
            .h
            .unwrap_or_else(|| panic!("Intents::send called without a Harness"));
        let arguments = json!({"machine": machine});
        let digest = canonical_digest_of(&arguments);
        let schema = self
            .schemas
            .get(capability)
            .unwrap_or_else(|| panic!("missing schema for {capability}"));
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "key": key,
            "capability": capability,
            "schema": schema,
            "authority": self.authority,
            "arguments": arguments,
            "payload_digest": digest,
        });
        let deadline = self
            .clock()
            .checked_add(jiff::SignedDuration::from_secs(30))
            .unwrap_or_else(|e| panic!("deadline overflow: {e}"));
        let (status, data, took) = loop {
            let started = monotonic_elapsed();
            let (status, data) = h
                .do_request("POST", "/v1/intents", Some(&body))
                .unwrap_or_else(|e| panic!("{capability} {key}: {e}"));
            let took = monotonic_elapsed().saturating_sub(started);
            if status == 409 {
                let (holder, held) = lease_holder(&data);
                let now = self.clock();
                if held && now < deadline {
                    if holder.is_empty() {
                        panic!(
                            "{capability} {key} answered SW_LEASE_HELD without naming the holder: {}",
                            String::from_utf8_lossy(&data)
                        );
                    }
                    self.held_retries += 1;
                    let rem =
                        Duration::try_from(deadline.duration_since(now)).unwrap_or(Duration::ZERO);
                    self.wait_operation_settled(&holder, rem);
                    continue;
                }
            }
            break (status, data, took);
        };
        if status != 202 {
            panic!(
                "{capability} {key} answered {status}: {}",
                String::from_utf8_lossy(&data)
            );
        }
        let op: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
            panic!("not an Operation: {e}\n{}", String::from_utf8_lossy(&data))
        });
        (op, took)
    }
}

struct FollowerState {
    seen: HashMap<String, Duration>,
    resnaps: usize,
    closed: bool,
}

struct FollowerHandle {
    shared: Arc<(Mutex<FollowerState>, Condvar)>,
}

struct InterruptGuard(sw_client_core::transport::Interrupter);

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        self.0.interrupt();
    }
}

fn with_follower<T, F>(h: &Harness, path: &str, f: F) -> T
where
    F: FnOnce(&FollowerHandle) -> T,
{
    let streaming = http::stream_with_headers(
        &h.socket,
        path,
        &[],
        Duration::from_secs(10),
        Duration::from_secs(600),
    )
    .unwrap_or_else(|e| panic!("GET {path}: {e}"));
    let content_type = http::header(&streaming.headers, "Content-Type").unwrap_or_default();
    assert!(
        streaming.status == 200 && content_type.starts_with("text/event-stream"),
        "GET {path} answered {} {content_type}",
        streaming.status
    );
    let interrupt = streaming.interrupt.clone();
    let mut body = streaming.body;
    let shared = Arc::new((
        Mutex::new(FollowerState {
            seen: HashMap::new(),
            resnaps: 0,
            closed: false,
        }),
        Condvar::new(),
    ));
    let shared_bg = Arc::clone(&shared);
    let follower = FollowerHandle { shared };
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut name = String::new();
            let mut data = String::new();
            let mut line = String::new();
            loop {
                line.clear();
                let Ok(n) = body.read_line(&mut line) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some(val) = trimmed.strip_prefix("event: ") {
                    name.clear();
                    name.push_str(val);
                } else if let Some(val) = trimmed.strip_prefix("data: ") {
                    data.clear();
                    data.push_str(val);
                } else if trimmed.is_empty() && !name.is_empty() {
                    let at = monotonic_elapsed();
                    #[derive(Deserialize)]
                    struct Entry {
                        #[serde(default)]
                        operation: String,
                    }
                    let op_id = serde_json::from_str::<Entry>(&data)
                        .map(|e| e.operation)
                        .unwrap_or_default();
                    let (lock, cv) = &*shared_bg;
                    let mut st = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if name == "resnapshot" {
                        st.resnaps += 1;
                    }
                    let key = format!("{op_id}/{name}");
                    st.seen.entry(key).or_insert(at);
                    cv.notify_all();
                    name.clear();
                    data.clear();
                }
            }
            let (lock, cv) = &*shared_bg;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.closed = true;
            cv.notify_all();
        });
        let _guard = InterruptGuard(interrupt);
        f(&follower)
    })
}

impl FollowerHandle {
    fn wait(&self, op: &str, kind: &str, limit: Duration) -> Duration {
        let key = format!("{op}/{kind}");
        let deadline = monotonic_elapsed() + limit;
        let (lock, cv) = &*self.shared;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(&at) = st.seen.get(&key) {
                return at;
            }
            if st.closed {
                panic!("stream closed before {kind} entry of {op}");
            }
            let now = monotonic_elapsed();
            if now >= deadline {
                panic!("no {kind} entry of {op} within {limit:?}");
            }
            let remaining = deadline.saturating_sub(now);
            let (next, _) = cv
                .wait_timeout(st, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next;
        }
    }

    fn resnaps(&self) -> usize {
        self.shared
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resnaps
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ParsedCursor {
    seq: i64,
}

fn parse_cursor(s: &str) -> Result<ParsedCursor, String> {
    let mut parts = s.split(':');
    let authority = parts
        .next()
        .ok_or_else(|| format!("cursor {s:?}: not a Forge cursor"))?;
    let epoch_s = parts
        .next()
        .ok_or_else(|| format!("cursor {s:?}: not a Forge cursor"))?;
    let seq_s = parts
        .next()
        .ok_or_else(|| format!("cursor {s:?}: not a Forge cursor"))?;
    if parts.next().is_some() || !authority.starts_with("dmn_") {
        return Err(format!("cursor {s:?}: not a Forge cursor"));
    }
    let epoch: i64 = epoch_s
        .parse()
        .map_err(|_| format!("cursor {s:?}: bad epoch"))?;
    let seq: i64 = seq_s
        .parse()
        .map_err(|_| format!("cursor {s:?}: bad sequence"))?;
    if epoch < 0 || seq < 0 {
        return Err(format!("cursor {s:?}: negative component"));
    }
    Ok(ParsedCursor { seq })
}

fn cursor_of(h: &Harness, path: &str) -> (String, ParsedCursor) {
    let (status, data) = h
        .do_request("GET", path, None)
        .unwrap_or_else(|e| panic!("GET {path}: {e}"));
    if status != 200 {
        panic!("GET {path}: {status} {}", String::from_utf8_lossy(&data));
    }
    #[derive(Deserialize)]
    struct CursorView {
        cursor: String,
    }
    let view: CursorView = serde_json::from_slice(&data).unwrap_or_else(|e| panic!("decode: {e}"));
    let parsed = parse_cursor(&view.cursor)
        .unwrap_or_else(|e| panic!("the View's cursor {:?}: {e}", view.cursor));
    (view.cursor, parsed)
}

fn operation_at(h: &Harness, id: &str) -> (u16, Option<Operation>) {
    let path = format!("/v1/operations/{id}");
    let (status, data) = h
        .do_request("GET", &path, None)
        .unwrap_or_else(|e| panic!("GET {path}: {e}"));
    if status != 200 {
        return (status, None);
    }
    let op: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "GET {path} does not decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    });
    (status, Some(op))
}

fn unsettled(state: OperationState) -> bool {
    matches!(
        state,
        OperationState::Accepted
            | OperationState::Running
            | OperationState::Waiting
            | OperationState::Completing
    )
}

fn settled_within(h: &Harness, id: &str, timeout: Duration) -> Operation {
    let mut last_op = None;
    let ok = wait_for_every(timeout, Duration::from_millis(20), || {
        let (status, op) = operation_at(h, id);
        if status != 200 {
            panic!("GET /v1/operations/{id}: {status}");
        }
        let op = op.unwrap_or_else(|| panic!("GET /v1/operations/{id}: missing body"));
        let done = !unsettled(op.state);
        last_op = Some(op);
        done
    });
    if !ok {
        panic!("{id} never settled: {last_op:?}");
    }
    last_op.unwrap_or_else(|| panic!("{id} never settled"))
}

fn append_log(h: &Harness, machine: &str, component: &str, lines: &[String]) {
    let body = json!({
        "machine": machine,
        "component": component,
        "lines": lines,
    });
    let (status, data) = h
        .control_do("POST", "/output", Some(&body))
        .unwrap_or_else(|e| panic!("POST /output: {e}"));
    if status != 200 {
        panic!(
            "the control socket appended no lines: {status} {}",
            String::from_utf8_lossy(&data)
        );
    }
}

struct OutputGuard {
    #[cfg(unix)]
    _stream: UnixStream,
}

fn open_output(h: &Harness, path: &str) -> OutputGuard {
    #[cfg(unix)]
    {
        let mut stream = UnixStream::connect(&h.socket)
            .unwrap_or_else(|e| panic!("connect {}: {e}", h.socket.display()));
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(10))))
            .unwrap_or_else(|e| panic!("set output socket timeout: {e}"));
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: forged\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .unwrap_or_else(|e| panic!("GET {path} write: {e}"));
        let mut reader = BufReader::with_capacity(
            4 << 10,
            stream
                .try_clone()
                .unwrap_or_else(|e| panic!("clone output stream: {e}")),
        );
        let (status, headers) =
            http::read_response_head(&mut reader).unwrap_or_else(|e| panic!("GET {path}: {e}"));
        let ct = http::header(&headers, "Content-Type").unwrap_or_default();
        assert!(
            status == 200 && ct == "application/x-ndjson",
            "the raw log: {status} {ct}"
        );
        OutputGuard { _stream: stream }
    }
    #[cfg(not(unix))]
    {
        let _ = (h, path);
        panic!("unix sockets are required for P7 gates");
    }
}

#[derive(Default)]
struct SlowReaderState {
    frames: usize,
    resnapshots: usize,
    first_at: usize,
    last: i64,
}

struct SlowReader {
    state: Arc<Mutex<SlowReaderState>>,
    #[cfg(unix)]
    stream_slot: Arc<Mutex<Option<UnixStream>>>,
}

impl SlowReader {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(SlowReaderState::default())),
            #[cfg(unix)]
            stream_slot: Arc::new(Mutex::new(None)),
        }
    }

    fn read(&self) -> (usize, usize, usize, i64) {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (st.frames, st.resnapshots, st.first_at, st.last)
    }

    fn shutdown(&self) {
        #[cfg(unix)]
        if let Some(stream) = self
            .stream_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn follow(
        &self,
        socket: &Path,
        path: &str,
        pace: Duration,
        resume_rx: Option<mpsc::Receiver<()>>,
        done_flag: Arc<AtomicBool>,
        done_rx: mpsc::Receiver<()>,
    ) -> Result<(), String> {
        #[cfg(unix)]
        {
            let mut stream = UnixStream::connect(socket)
                .map_err(|e| format!("connect {}: {e}", socket.display()))?;
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .map_err(|e| format!("set write timeout: {e}"))?;
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: forged\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(req.as_bytes())
                .and_then(|()| stream.flush())
                .map_err(|e| format!("GET {path} write: {e}"))?;
            let shutdown_copy = stream
                .try_clone()
                .map_err(|e| format!("clone reader stream: {e}"))?;
            *self
                .stream_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(shutdown_copy);
            if done_flag.load(Ordering::SeqCst) {
                self.shutdown();
                return Ok(());
            }
            let mut head_reader = BufReader::with_capacity(4 << 10, stream);
            let (status, headers) = http::read_response_head(&mut head_reader)
                .map_err(|e| format!("GET {path}: {e}"))?;
            if status != 200 {
                return Err(format!("GET {path}: status {status}"));
            }
            let mut body =
                BufReader::with_capacity(4 << 10, http::body_reader(head_reader, &headers));
            let mut id = String::new();
            let mut name = String::new();
            let mut line = String::new();
            let mut resume_rx = resume_rx;
            loop {
                line.clear();
                let Ok(n) = body.read_line(&mut line) else {
                    break;
                };
                if n == 0 || done_flag.load(Ordering::SeqCst) {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some(val) = trimmed.strip_prefix("id: ") {
                    id.clear();
                    id.push_str(val);
                } else if let Some(val) = trimmed.strip_prefix("event: ") {
                    name.clear();
                    name.push_str(val);
                } else if trimmed.is_empty() && !name.is_empty() {
                    let seq = parse_cursor(&id).map(|c| c.seq).unwrap_or(0);
                    {
                        let mut st = self
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        st.frames += 1;
                        if name == "resnapshot" {
                            st.resnapshots += 1;
                            if st.first_at == 0 {
                                st.first_at = st.frames;
                            }
                        }
                        st.last = seq;
                    }
                    name.clear();
                    if let Some(rx) = resume_rx.take() {
                        // Wait until resume closes or done fires.
                        let _ = rx.recv();
                        if done_flag.load(Ordering::SeqCst) {
                            return Ok(());
                        }
                        continue;
                    }
                    if !pace.is_zero() {
                        match done_rx.recv_timeout(pace) {
                            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                        }
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (socket, path, pace, resume_rx, done_flag, done_rx);
            Err("unix sockets are required for P7 gates".to_owned())
        }
    }
}

struct SlowReaderGuard {
    done_flag: Arc<AtomicBool>,
    done_txs: Vec<mpsc::Sender<()>>,
    resume_tx: Option<mpsc::Sender<()>>,
    readers: Vec<Arc<SlowReader>>,
}

impl Drop for SlowReaderGuard {
    fn drop(&mut self) {
        self.done_flag.store(true, Ordering::SeqCst);
        self.resume_tx.take();
        self.done_txs.clear();
        for reader in &self.readers {
            reader.shutdown();
        }
    }
}

fn pair_fake(name: &str) -> String {
    format!(
        "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {{name: {name}}}\n"
    )
}

fn enrol_pair(p: &Pair) -> (String, String) {
    let id_a = daemon_id(&p.a);
    let id_b = daemon_id(&p.b);
    let intents = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    for h in [&p.a, &p.b] {
        let out = run_cli(
            h,
            intents.path(),
            &[
                "daemon",
                "enroll",
                "--role",
                "authority",
                "--role",
                "catalogue",
            ],
        );
        if !out.success() {
            panic!(
                "somewhere daemon enroll: {}\n{}",
                out.err_message().unwrap_or_default(),
                out.combined()
            );
        }
    }
    for (h, node) in [(&p.a, &p.tailnet.nodes[1]), (&p.b, &p.tailnet.nodes[0])] {
        let peer = format!("{}:{}", node.name, node.port);
        let out = run_cli(
            h,
            intents.path(),
            &[
                "daemon",
                "enroll",
                "--peer",
                &peer,
                "--role",
                "authority",
                "--role",
                "catalogue",
            ],
        );
        if !out.success() {
            panic!(
                "somewhere daemon enroll --peer {}: {}\n{}",
                node.name,
                out.err_message().unwrap_or_default(),
                out.combined()
            );
        }
    }
    (id_a, id_b)
}

fn catalogue_view(h: &Harness) -> View {
    let (status, data) = h
        .do_request("GET", "/v1/views/machines", None)
        .unwrap_or_else(|e| panic!("GET /v1/views/machines: {e}"));
    if status != 200 {
        panic!(
            "GET /v1/views/machines: {status} {}",
            String::from_utf8_lossy(&data)
        );
    }
    serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the machines View does not decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    })
}

fn wait_machine_owner(h: &Harness, machine: &str, owner: &str, limit: Duration) {
    let ok = wait_for_every(limit, Duration::from_millis(100), || {
        let view = catalogue_view(h);
        view.rows.iter().any(|row| {
            let current_match = row
                .get("current")
                .and_then(|c| c.get("machine"))
                .and_then(Value::as_str)
                == Some(machine);
            let owner_match = row.get("owner").and_then(Value::as_str) == Some(owner);
            current_match && owner_match
        })
    });
    if !ok {
        let logged = std::fs::read_to_string(&h.log).unwrap_or_default();
        panic!(
            "the machines View's row of {machine} was not replicated within {limit:?}:\n{logged}"
        );
    }
}

fn relay_pair(test_name: &str, mut a: PairSide, mut b: PairSide) -> Option<(Pair, String, String)> {
    require_binary(ENV_SWD_HARNESS)?;
    a.config = format!("{}{}", pair_fake("int-9313"), a.config);
    b.config = format!(
        "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {{name: int-9299}}\n        - {{name: int-9300}}\n{}",
        b.config
    );
    let p = Pair::try_start_sides(test_name, a, b)?;
    let (id_a, id_b) = enrol_pair(&p);
    wait_machine_owner(&p.a, "fake/int-9299", &id_b, Duration::from_secs(20));
    Some((p, id_a, id_b))
}

fn stuck_config(stuck: usize) -> String {
    let mut b = String::from(FAKE_CONFIG);
    b.push_str("  - id: stuck\n    kind: fake\n    configuration:\n      resources:\n");
    for i in 0..stuck {
        b.push_str(&format!("        - {{name: int-s{i:03}}}\n"));
    }
    b
}

fn fleet_authority(resources: usize, _index: usize) -> String {
    let mut b = String::from(
        "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n",
    );
    for r in 0..resources {
        let state = if r.is_multiple_of(4) {
            "running"
        } else {
            "stopped"
        };
        b.push_str(&format!("        - {{name: int-{r:05}, state: {state}}}\n"));
    }
    b
}

fn ownership_config(total: usize, owned: usize) -> String {
    let mut b = String::from(
        "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n",
    );
    for r in 0..total {
        let state = if r < owned { "stopped" } else { "running" };
        b.push_str(&format!("        - {{name: int-{r:05}, state: {state}}}\n"));
    }
    b
}

#[derive(Deserialize)]
struct PageOmissions {
    rows: usize,
    #[serde(default)]
    continuation: Option<String>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    rows: Vec<serde::de::IgnoredAny>,
    omissions: PageOmissions,
    #[serde(default)]
    coverage: Vec<serde::de::IgnoredAny>,
}

fn read_view(
    h: &Harness,
    path: &str,
    bytes: usize,
    every: bool,
) -> (usize, usize, usize, usize, Duration) {
    let started = monotonic_elapsed();
    let mut cursor = String::new();
    let mut rows = 0usize;
    let mut pages = 0usize;
    loop {
        let mut target = format!("{path}?bytes={bytes}");
        if !cursor.is_empty() {
            target.push_str("&cursor=");
            target.push_str(&url_encode(&cursor));
        }
        let (status, data) = h
            .do_request("GET", &target, None)
            .unwrap_or_else(|e| panic!("GET {target}: {e}"));
        if status != 200 {
            let preview = String::from_utf8_lossy(&data);
            let head: String = preview.chars().take(300).collect();
            panic!("GET {target}: {status} {head}");
        }
        let p: Page = serde_json::from_slice(&data)
            .unwrap_or_else(|e| panic!("GET {target} does not decode: {e}"));
        pages += 1;
        rows += p.rows.len();
        let omitted = p.omissions.rows;
        let coverage = p.coverage.len();
        let next = p.omissions.continuation.unwrap_or_default();
        if !every || next.is_empty() || p.rows.is_empty() {
            return (
                rows,
                omitted,
                pages,
                coverage,
                monotonic_elapsed().saturating_sub(started),
            );
        }
        cursor = next;
    }
}

fn fleet_enrolled(test_name: &str, daemons: usize, resources: usize) -> Option<Fleet> {
    require_binary(ENV_SWD_HARNESS)?;
    let built = monotonic_elapsed();
    let f = Fleet::try_start(test_name, daemons, "", |i| fleet_authority(resources, i))?;
    let started = monotonic_elapsed().saturating_sub(built);
    let intents = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let enrol = |h: &Harness, args: &[&str]| {
        let mut full = Vec::with_capacity(args.len() + 2);
        full.extend_from_slice(&["daemon", "enroll"]);
        full.extend_from_slice(args);
        let out = run_cli(h, intents.path(), &full);
        if !out.success() {
            panic!(
                "somewhere daemon enroll {args:?}: {}\n{}",
                out.err_message().unwrap_or_default(),
                out.combined()
            );
        }
    };
    enrol(&f.catalogue, &["--role", "catalogue"]);
    for (i, a) in f.authorities.iter().enumerate() {
        enrol(a, &["--role", "authority"]);
        let forward = f.forward_address(i);
        enrol(a, &["--peer", &forward, "--role", "catalogue"]);
    }
    for i in 0..f.authorities.len() {
        let node = f.authority_node(i);
        let peer = format!("{}:{}", node.name, node.port);
        enrol(&f.catalogue, &["--peer", &peer, "--role", "authority"]);
    }
    let enrolled = monotonic_elapsed().saturating_sub(built);
    let want = daemons * resources;
    let mut rows = 0usize;
    let mut omitted = 0usize;
    let ok = wait_for_every(
        Duration::from_secs(30 + daemons as u64),
        Duration::from_millis(500),
        || {
            let (r, o, _, _, _) = read_view(&f.catalogue, "/v1/views/machines", 1 << 20, true);
            rows = r;
            omitted = o;
            rows == want && omitted == 0
        },
    );
    if !ok {
        let logged = std::fs::read_to_string(&f.catalogue.log).unwrap_or_default();
        let head: String = logged.chars().take(4000).collect();
        panic!("the catalogue holds {rows} machine rows ({omitted} left out), want {want}\n{head}");
    }
    eprintln!(
        "P7 | fleet | {daemons} authorities x {resources} machines: started in {}, enrolled by {}, replicated by {}",
        fmt_duration(started),
        fmt_duration(enrolled),
        fmt_duration(monotonic_elapsed().saturating_sub(built)),
    );
    Some(f)
}

fn idle_catalogue(f: &Fleet) {
    let minutes: i64 = std::env::var(ENV_P7_IDLE_MINUTES)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if minutes <= 0 {
        return;
    }
    let script = workspace_root()
        .join("tools")
        .join("scripts")
        .join("p7-idle.sh");
    let pid = f
        .catalogue
        .pid()
        .unwrap_or_else(|| panic!("catalogue daemon has no pid"));
    let spec = CommandSpec::new("bash")
        .arg(&script)
        .args(["--role", "catalogue", "--socket"])
        .arg(&f.catalogue.socket)
        .arg(pid.to_string())
        .arg(minutes.to_string());
    let outcome = run_captured_outcome(&spec, None)
        .unwrap_or_else(|e| panic!("p7-idle.sh spawn failed: {e}"));
    for line in String::from_utf8_lossy(&outcome.output.stdout).lines() {
        eprintln!("{line}");
    }
    for line in String::from_utf8_lossy(&outcome.output.stderr).lines() {
        eprintln!("{line}");
    }
    if !outcome.output.success {
        panic!("p7-idle.sh exited {}", outcome.output.code);
    }
}

/// Port of `TestP7ReadsTheKnownFailuresList`.
#[test]
fn test_p7_reads_the_known_failures_list() {
    let path = known_failures_beside(&thresholds_path());
    std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("known-failures file {}: {e}", path.display()));
    p7_known().unwrap_or_else(|e| panic!("load known failures: {e}"));
}

/// Port of `TestLeaseHolderAndIntentsClock`.
#[test]
fn test_p7_lease_holder_and_intents_clock() {
    let (id, held) = lease_holder(
        br#"{"error":{"reason":"SW_LEASE_HELD","message":"machine:fake/int-9313 is held by op_01ABC"}}"#,
    );
    assert!(
        held && id == "op_01ABC",
        "lease_holder(held) = {id:?}, {held}"
    );
    let (id, held) = lease_holder(br#"{"error":{"reason":"SW_EFFECT_FAILED","message":"failed"}}"#);
    assert!(
        !held && id.is_empty(),
        "lease_holder(other) = {id:?}, {held}"
    );

    fn fixed_clock() -> Timestamp {
        "2026-11-15T21:00:00Z"
            .parse()
            .unwrap_or_else(|e| panic!("parse fixed timestamp: {e}"))
    }
    let got = Intents::with_clock(fixed_clock).clock();
    assert_eq!(got, fixed_clock());
}

/// Port of `TestP7IntentAcceptanceAndTheDirectPathToAConnectedClient`.
#[test]
fn test_p7_intent_acceptance_and_the_direct_path_to_a_connected_client() {
    let run = p7_mode();
    let Some(h) = Harness::try_start(
        "p7-direct",
        Options {
            config: FAKE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let authority = daemon_id(&h);
    let mut send = Intents::new(&h, authority);
    let repeats = p7_pick(run, 250, 50, 5);
    let (accepted, visible, settled, resnaps) = with_follower(&h, "/v1/events", |events| {
        let mut accepted = Vec::with_capacity(repeats);
        let mut visible = Vec::with_capacity(repeats);
        let mut settled = Vec::with_capacity(repeats);
        for i in 0..repeats {
            let sent = monotonic_elapsed();
            let (op, took) = send.send(transition(i), &format!("p7-{i}"), "fake/int-9299");
            accepted.push(took);
            visible.push(
                events
                    .wait(op.id.as_str(), "accepted", Duration::from_secs(5))
                    .saturating_sub(sent),
            );
            settled.push(
                events
                    .wait(op.id.as_str(), "settled", Duration::from_secs(5))
                    .saturating_sub(sent),
            );
        }
        (accepted, visible, settled, events.resnaps())
    });
    let detail = format!(
        "{repeats} Intents one after another, alternating start and stop of one fake machine, concurrency 1, SQLite store, {resnaps} resnapshots"
    );
    let mut failures = Vec::new();
    p7_report(
        run,
        "p7.transport.intent_acceptance",
        "b: Intent acceptance over the socket",
        &accepted,
        Duration::from_millis(250),
        &detail,
        &mut failures,
    );
    p7_report(
        run,
        "p7.transport.accepted_visible",
        "c: accepted entry seen on /v1/events, from the request",
        &visible,
        Duration::from_secs(1),
        &detail,
        &mut failures,
    );
    let settled_detail = format!("{detail}; includes the fake effect");
    p7_report(
        run,
        "p7.transport.settled_visible",
        "c: settled entry seen on /v1/events, from the request",
        &settled,
        Duration::from_secs(1),
        &settled_detail,
        &mut failures,
    );
    finish_failures(failures);
}

/// Port of `TestP7TheRelayedPathToAConnectedClient`.
#[test]
fn test_p7_the_relayed_path_to_a_connected_client() {
    let run = p7_mode();
    let Some((p, id_a, _)) = relay_pair("p7-relayed", PairSide::default(), PairSide::default())
    else {
        return;
    };
    let mut send = Intents::new(&p.a, id_a);
    let repeats = p7_pick(run, 100, 20, 5);
    let mut relayed = Vec::with_capacity(repeats);
    for i in 0..repeats {
        let sent = monotonic_elapsed();
        let (op, _) = send.send(transition(i), &format!("p7-relay-{i}"), "fake/int-9299");
        let stream_path = format!("/v1/operations/{}/events", op.id.as_str());
        let waited = with_follower(&p.a, &stream_path, |events| {
            events
                .wait(op.id.as_str(), "settled", Duration::from_secs(10))
                .saturating_sub(sent)
        });
        relayed.push(waited);
    }
    let detail = format!(
        "{repeats} relayed Intents, two forged-harness daemons over TLS on loopback with a fake tailnet; the relay, B's notice, A's replication and A's stream of the Operation"
    );
    let mut failures = Vec::new();
    p7_report(
        run,
        "p7.transport.relayed_visible",
        "c: settled entry seen by A's client on the relayed path",
        &relayed,
        Duration::from_secs(1),
        &detail,
        &mut failures,
    );
    finish_failures(failures);
}

/// Port of `TestP7AStuckProviderNeitherBlocksTheViewsNorHoldsTheOtherInstancesWrites`.
#[test]
fn test_p7_a_stuck_provider_neither_blocks_the_views_nor_holds_the_other_instances_writes() {
    let run = p7_mode();
    let stuck = p7_pick(run, 32, 8, 4);
    let Some(h) = Harness::try_start(
        "p7-stuck",
        Options {
            config: stuck_config(stuck),
            ..Options::default()
        },
    ) else {
        return;
    };
    let authority = daemon_id(&h);
    let mut send = Intents::new(&h, authority);
    let mut failures = Vec::new();
    let held = with_follower(&h, "/v1/events", |events| {
        for i in 0..stuck {
            let body = json!({
                "instance": "stuck",
                "kind": "hang_before",
                "action": "start",
                "resource": format!("int-s{i:03}"),
            });
            let (status, data) = h
                .control_do("POST", "/faults", Some(&body))
                .unwrap_or_else(|e| panic!("stuck fault: {e}"));
            if status != 200 {
                panic!(
                    "the stuck instance's fault: {status} {}",
                    String::from_utf8_lossy(&data)
                );
            }
        }
        let mut held = Vec::with_capacity(stuck);
        for i in 0..stuck {
            let (op, _) = send.send(
                MACHINE_START_V1,
                &format!("stuck-{i}"),
                &format!("stuck/int-s{i:03}"),
            );
            held.push(op.id.as_str().to_owned());
        }
        for id in &held {
            events.wait(id, "effect_begun", Duration::from_secs(5));
        }

        let repeats = p7_pick(run, 500, 100, 10);
        let mut views = Vec::with_capacity(repeats * 3);
        for _ in 0..repeats {
            for view in ["machines", "daemon", "providers"] {
                let path = if view == "daemon" {
                    "/v1/daemon".to_owned()
                } else {
                    format!("/v1/views/{view}")
                };
                let started = monotonic_elapsed();
                let (status, data) = h
                    .do_request("GET", &path, None)
                    .unwrap_or_else(|e| panic!("{view} View while a provider is stuck: {e}"));
                if status != 200 {
                    panic!(
                        "{view} View while a provider is stuck: {status} {}",
                        String::from_utf8_lossy(&data)
                    );
                }
                views.push(monotonic_elapsed().saturating_sub(started));
            }
        }
        p7_report(
            run,
            "p7.transport.views_while_stuck",
            "f: Views while a provider is stuck",
            &views,
            Duration::from_millis(100),
            &format!(
                "machines, daemon and providers Views over the socket, {stuck} starts held by the stuck instance"
            ),
            &mut failures,
        );

        let writes = p7_pick(run, 100, 40, 6);
        let mut local = Vec::with_capacity(writes);
        for i in 0..writes {
            let sent = monotonic_elapsed();
            let (op, _) = send.send(transition(i), &format!("local-{i}"), "fake/int-9313");
            local.push(
                events
                    .wait(op.id.as_str(), "settled", Duration::from_secs(5))
                    .saturating_sub(sent),
            );
        }
        p7_report(
            run,
            "p7.transport.write_beside_hung_instance",
            "f: a write to the host's own instance while starts on another instance hang",
            &local,
            Duration::from_millis(100),
            &format!(
                "starts and stops of fake/int-9313, each from its request to its settled entry, while {stuck} starts on the stuck instance hang past its bulkhead of 4"
            ),
            &mut failures,
        );
        held
    });
    for id in &held {
        let (status, op) = operation_at(&h, id);
        if status != 200
            || op
                .as_ref()
                .is_none_or(|o| o.state == OperationState::Succeeded)
        {
            panic!(
                "a held start on the stuck instance: {status} {:?}",
                op.map(|o| o.state)
            );
        }
    }
    finish_failures(failures);
}

/// Port of `TestP7ASlowSubscriberIsResnapshottedAndTheLargeLogStaysOnItsChannel`.
#[test]
fn test_p7_a_slow_subscriber_is_resnapshotted_and_the_large_log_stays_on_its_channel() {
    let run = p7_mode();
    let Some(h) = Harness::try_start(
        "p7-s8",
        Options {
            config: FAKE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let authority = daemon_id(&h);
    let mut send = Intents::new(&h, authority);
    let (origin_str, origin) = cursor_of(&h, "/v1/views/machines");
    let wide = "x".repeat(1024);
    let log_lines: Vec<String> = (0..256).map(|i| format!("{i:04} {wide}")).collect();
    for _ in 0..8 {
        append_log(&h, "int-9299", "mis", &log_lines);
    }
    let _output = open_output(&h, "/v1/output/fake%2Fint-9299?components=mis&follow=true");

    let path = format!("/v1/events?after={}", url_encode(&origin_str));
    let fast = Arc::new(SlowReader::new());
    let slow = Arc::new(SlowReader::new());
    let stalled = Arc::new(SlowReader::new());
    let done_flag = Arc::new(AtomicBool::new(false));
    let (resume_tx, resume_rx) = mpsc::channel();
    let (done_tx_fast, done_rx_fast) = mpsc::channel();
    let (done_tx_slow, done_rx_slow) = mpsc::channel();
    let (done_tx_stalled, done_rx_stalled) = mpsc::channel();
    let burst = p7_pick(run, 2000, 800, 60);
    let (accepted, views, end, submitted, load, state) = thread::scope(|scope| {
        let mut guard = SlowReaderGuard {
            done_flag: Arc::clone(&done_flag),
            done_txs: vec![done_tx_fast, done_tx_slow, done_tx_stalled],
            resume_tx: Some(resume_tx),
            readers: vec![Arc::clone(&fast), Arc::clone(&slow), Arc::clone(&stalled)],
        };
        for (reader, pace, resume, done_rx) in [
            (Arc::clone(&fast), Duration::ZERO, None, done_rx_fast),
            (
                Arc::clone(&slow),
                Duration::from_millis(20),
                None,
                done_rx_slow,
            ),
            (
                Arc::clone(&stalled),
                Duration::ZERO,
                Some(resume_rx),
                done_rx_stalled,
            ),
        ] {
            let sock = h.socket.clone();
            let p = path.clone();
            let flag = Arc::clone(&done_flag);
            scope.spawn(move || {
                if let Err(e) = reader.follow(&sock, &p, pace, resume, flag, done_rx) {
                    eprintln!("P7 | slowReader error: {e}");
                }
            });
        }

        let mut accepted = Vec::with_capacity(burst);
        let mut views = Vec::with_capacity(burst / 10 + 1);
        let mut last_id = String::new();
        let load_started = monotonic_elapsed();
        for i in 0..burst {
            let (op, took) = send.send(transition(i), &format!("s8-{i}"), "fake/int-9313");
            accepted.push(took);
            last_id = op.id.as_str().to_owned();
            if i % 10 == 0 {
                let sent = monotonic_elapsed();
                let (status, data) = h
                    .do_request("GET", "/v1/views/machines", None)
                    .unwrap_or_else(|e| panic!("machines View: {e}"));
                if status != 200 {
                    panic!("machines View: {status} {}", String::from_utf8_lossy(&data));
                }
                views.push(monotonic_elapsed().saturating_sub(sent));
            }
            if i % 100 == 99 {
                append_log(&h, "int-9299", "mis", &log_lines);
            }
        }
        let submitted = monotonic_elapsed().saturating_sub(load_started);
        if send.held_retries > 0 {
            eprintln!(
                "P7 | f: {} Intents first answered SW_LEASE_HELD and were retried as the hint says",
                send.held_retries
            );
        }
        let state = settled_within(&h, &last_id, Duration::from_secs(300)).state;
        let load = monotonic_elapsed().saturating_sub(load_started);
        let (_, end) = cursor_of(&h, "/v1/views/machines");
        if let Some(steps) = h
            .daemon()
            .rows
            .first()
            .and_then(|row| row.get("load"))
            .and_then(|l| l.get("steps"))
            && let Ok(encoded) = serde_json::to_string(steps)
        {
            eprintln!(
                "P7 | f: S8 the step loop, from the daemon's load row (steps since the start, p95 over the newest 4,096) | {encoded}"
            );
        }

        // Release the stalled subscriber and allow readers to resnapshot or catch up.
        drop(guard.resume_tx.take());
        let _ = wait_for_every(Duration::from_secs(5), Duration::from_millis(50), || {
            let (_, _, _, w) = fast.read();
            let (_, a, _, x) = slow.read();
            let (_, b, _, y) = stalled.read();
            w >= end.seq && (a > 0 || x >= end.seq) && (b > 0 || y >= end.seq)
        });
        drop(guard);
        (accepted, views, end, submitted, load, state)
    });

    let detail = format!(
        "{burst} Intents submitted in {} and settled (the last {state}) in {}, log seq {}..{} ({} entries), a subscriber keeping up, one at 50 frames/s, one stalled, a raw log of {} lines of 1 KiB followed and never read",
        fmt_duration(submitted),
        fmt_duration(load),
        origin.seq,
        end.seq,
        end.seq - origin.seq,
        log_lines.len() * (8 + burst / 100)
    );
    let mut failures = Vec::new();
    p7_report(
        run,
        "p7.transport.s8_intent_acceptance",
        "f: Intent acceptance during the S8 load",
        &accepted,
        Duration::from_millis(250),
        &detail,
        &mut failures,
    );
    p7_report(
        run,
        "p7.transport.s8_machines_view",
        "f: machines View during the S8 load",
        &views,
        Duration::from_millis(100),
        &detail,
        &mut failures,
    );

    let (frames, resnapshots, first_at, seq) = fast.read();
    let fast_failed = resnapshots > 0 || seq < end.seq;
    let verdict = if fast_failed {
        format!(
            "FAIL: {resnapshots} resnapshot instructions, the first at frame {first_at}, last frame seq {seq} of {}",
            end.seq
        )
    } else {
        "pass: never told to resnapshot".to_owned()
    };
    let rate = if load.is_zero() {
        0.0
    } else {
        ((end.seq - origin.seq) as f64) / load.as_secs_f64()
    };
    eprintln!(
        "P7 | f: S8 a subscriber keeping up through the load | {verdict} | {frames} frames read, {rate:.0} entries a second"
    );
    if run.is_some() && fast_failed {
        failures.push(
            "P7 S8: a subscriber keeping up was told to resnapshot or fell behind".to_owned(),
        );
    }

    for (name, reader) in [
        ("a subscriber reading 50 frames/s", &slow),
        (
            "a subscriber stalled through the load, then reading again",
            &stalled,
        ),
    ] {
        let (frames, resnapshots, first_at, seq) = reader.read();
        let verdict = if resnapshots == 0 {
            "FAIL: no resnapshot instruction"
        } else {
            "pass: told to resnapshot"
        };
        eprintln!(
            "P7 | f: S8 {name} | {verdict} | {frames} frames read, first resnapshot at frame {first_at}, last frame seq {seq} of {}, {} entries behind",
            end.seq,
            end.seq - seq
        );
        // Only the full run fails here (F27).
        if run == Some(RUN_FULL) && resnapshots == 0 {
            failures.push(format!("P7 S8: {name} was never told to resnapshot"));
        }
    }
    finish_failures(failures);
}

/// Port of `TestP7TheCatalogueViewsAndItsRebuild`.
#[test]
fn test_p7_the_catalogue_views_and_its_rebuild() {
    let run = p7_mode();
    let (daemons, resources, repeats) = p7_fleet_size(run);
    let Some(mut f) = fleet_enrolled("p7-fleet", daemons, resources) else {
        return;
    };
    let mut failures = Vec::new();
    for (path, label, metric, bytes, every) in [
        (
            "/v1/views/machines",
            "machines, first page at the default 16 KiB",
            "machines_first_page",
            16 << 10,
            false,
        ),
        (
            "/v1/views/machines",
            "machines, every row in 1 MiB pages",
            "machines_every_row",
            1 << 20,
            true,
        ),
        (
            "/v1/views/providers",
            "providers, first page at the default 16 KiB",
            "providers_first_page",
            16 << 10,
            false,
        ),
        (
            "/v1/views/daemon",
            "daemon, first page at the default 16 KiB",
            "daemon_first_page",
            16 << 10,
            false,
        ),
        (
            "/v1/views/daemon",
            "daemon, every row in 1 MiB pages",
            "daemon_every_row",
            1 << 20,
            true,
        ),
    ] {
        let mut samples = Vec::with_capacity(repeats);
        let (mut rows, mut omitted, mut pages, mut coverage) = (0, 0, 0, 0);
        for _ in 0..repeats {
            let (r, o, p, c, took) = read_view(&f.catalogue, path, bytes, every);
            rows = r;
            omitted = o;
            pages = p;
            coverage = c;
            samples.push(took);
        }
        p7_report(
            run,
            &format!("p7.core.view.{metric}"),
            &format!("a: catalogue View {label}"),
            &samples,
            Duration::from_millis(100),
            &format!(
                "{daemons} authorities x {resources} machines, {rows} rows in {pages} pages, {omitted} left out, {coverage} coverage entries, concurrency 1, over the catalogue's socket"
            ),
            &mut failures,
        );
    }

    f.catalogue.kill();
    #[derive(Deserialize)]
    struct RebuildAuthority {
        origin: String,
        verified: bool,
        #[serde(default)]
        failure: String,
    }
    #[derive(Deserialize)]
    struct RebuildReport {
        seconds: f64,
        authorities: Vec<RebuildAuthority>,
    }
    let mut rebuilds = Vec::with_capacity(3);
    for _ in 0..3 {
        let out = f.catalogue.run_stopped(&["--rebuild-catalogue"]);
        if !out.success() {
            panic!(
                "swd --rebuild-catalogue: {}\n{}",
                out.err_message().unwrap_or_default(),
                out.combined()
            );
        }
        let report: RebuildReport = serde_json::from_str(&out.stdout)
            .unwrap_or_else(|e| panic!("the rebuild's report: {e}\n{}", out.stdout));
        let mut verified = 0usize;
        for a in &report.authorities {
            if a.verified {
                verified += 1;
            } else {
                eprintln!("P7 | e: {} was not verified: {}", a.origin, a.failure);
            }
        }
        assert_eq!(
            verified, daemons,
            "the rebuild verified {verified} of {daemons} authorities"
        );
        rebuilds.push(Duration::from_secs_f64(report.seconds.max(0.0)));
    }
    p7_report(
        run,
        "p7.core.catalogue_rebuild",
        "e: rebuild of the catalogue",
        &rebuilds,
        Duration::ZERO,
        &format!(
            "{daemons} authorities x {resources} machines, every one verified, the report's own seconds, with the daemon stopped"
        ),
        &mut failures,
    );

    f.catalogue.restart();
    let (rows, omitted, _, _, _) = read_view(&f.catalogue, "/v1/views/machines", 1 << 20, true);
    assert!(
        rows == daemons * resources && omitted == 0,
        "after the rebuild the catalogue holds {rows} machine rows ({omitted} left out), want {}",
        daemons * resources
    );
    if let Ok(logged) = std::fs::read_to_string(&f.catalogue.log) {
        let refused = logged.matches("SW_PEER_").count();
        if refused > 0 {
            eprintln!("P7 | fleet | the catalogue's log names a peer refusal {refused} times");
        }
    }
    idle_catalogue(&f);
    finish_failures(failures);
}

/// Port of `TestP7TheOwnershipView`.
#[test]
fn test_p7_the_ownership_view() {
    let run = p7_mode();
    let (daemons, resources, repeats) = p7_fleet_size(run);
    let total = daemons * resources;
    let owned = daemons;
    let built = monotonic_elapsed();
    let Some(h) = Harness::try_start(
        "p7-ownership",
        Options {
            config: ownership_config(total, owned),
            ..Options::default()
        },
    ) else {
        return;
    };
    let authority = daemon_id(&h);
    with_follower(&h, "/v1/events", |events| {
        let observe_args = json!({"instance": "fake"});
        let observe_digest = canonical_digest_of(&observe_args);
        let observe_body = json!({
            "contract_version": CONTRACT_VERSION,
            "key": "p7-observe",
            "capability": INVENTORY_OBSERVE_V1,
            "schema": schema_in(&h, INVENTORY_OBSERVE_V1),
            "authority": authority,
            "arguments": observe_args,
            "payload_digest": observe_digest,
        });
        let (status, data) = h
            .do_request("POST", "/v1/intents", Some(&observe_body))
            .unwrap_or_else(|e| panic!("inventory.observe.v1: {e}"));
        if status != 202 {
            panic!(
                "inventory.observe.v1 answered {status}: {}",
                String::from_utf8_lossy(&data)
            );
        }
        let obs: Operation = serde_json::from_slice(&data).unwrap_or_else(|e| {
            panic!("not an Operation: {e}\n{}", String::from_utf8_lossy(&data))
        });
        events.wait(obs.id.as_str(), "settled", Duration::from_secs(60));

        let mut send = Intents::new(&h, authority);
        let mut ops = Vec::with_capacity(owned);
        for i in 0..owned {
            let (op, _) = send.send(
                MACHINE_START_V1,
                &format!("p7-own-{i:05}"),
                &format!("fake/int-{i:05}"),
            );
            ops.push(op.id.as_str().to_owned());
        }
        for id in &ops {
            events.wait(id, "settled", Duration::from_secs(60));
        }
    });
    eprintln!(
        "P7 | ownership | {total} resources ({owned} owned, {} unaccounted): ready in {}",
        total - owned,
        fmt_duration(monotonic_elapsed().saturating_sub(built)),
    );

    let mut samples = Vec::with_capacity(repeats);
    let (mut rows, mut omitted, mut pages, mut coverage) = (0, 0, 0, 0);
    for _ in 0..repeats {
        let (r, o, p, c, took) = read_view(&h, "/v1/views/ownership", 1 << 20, true);
        rows = r;
        omitted = o;
        pages = p;
        coverage = c;
        assert!(
            rows == total && omitted == 0,
            "the ownership View holds {rows} rows ({omitted} left out), want {total}"
        );
        samples.push(took);
    }
    let mut failures = Vec::new();
    p7_report(
        run,
        "p7.core.view.ownership_every_row",
        "a: ownership View, every row in 1 MiB pages",
        &samples,
        Duration::from_millis(100),
        &format!(
            "{total} resources ({owned} owned, {} unaccounted), {rows} rows in {pages} pages, {omitted} left out, {coverage} coverage entries, concurrency 1, over the daemon's socket",
            total - owned
        ),
        &mut failures,
    );
    finish_failures(failures);
}
