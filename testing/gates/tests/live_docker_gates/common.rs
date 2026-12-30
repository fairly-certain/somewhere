//! Shared helpers for the live Docker, untrusted bundle, and store-floor gate tests.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use regex::Regex;
use serde_json::{Value, json};
use sw_client_core::json_digest;
use sw_contract::{CONTRACT_VERSION, Operation, OperationState};
use sw_gates::harness::{ENV_GATES_REQUIRED, Harness};
use sw_gates::live::docker_plan::WORLD_FILE;
use sw_gates::live::firecracker_run::{LockGuard, LockMode, acquire};
use sw_gates::live::stop::{GateFatal, GateT, LiveStop, StopGuard};
use sw_gates::wait::EventStream;
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};

/// Kernel Operation Intent capability names used by live gates.
pub(super) const CAP_NOTE: &str = "kernel.operation.note.v1";
pub(super) const CAP_ESTABLISH: &str = "kernel.daemon.establish.v1";

pub(super) const EXPORT_CAPABILITY: &str = "machine.checkpoint.export.v1";
pub(super) const IMPORT_CAPABILITY: &str = "machine.checkpoint.import.v1";

/// Returns `true` when `SOMEWHERE_DOCKER_LIVE=1`.
pub(super) fn docker_live_enabled() -> bool {
    std::env::var("SOMEWHERE_DOCKER_LIVE").as_deref() == Ok("1")
}

/// Returns `true` when `SOMEWHERE_HOSTILE_BUNDLE` is set and non-empty.
/// Always optional even when `SOMEWHERE_GATES_REQUIRED=1`, matching Go `untrusted_test.go`.
pub(super) fn hostile_bundle_enabled() -> bool {
    let _ = ENV_GATES_REQUIRED;
    std::env::var_os("SOMEWHERE_HOSTILE_BUNDLE").is_some_and(|v| !v.is_empty())
}

/// Computes the canonical Forge digest (`sha256:...`) of a JSON value.
pub(super) fn digest_of(value: &Value) -> String {
    let text = serde_json::to_string(value).expect("encode JSON value for digest");
    json_digest(text).expect("compute canonical payload digest")
}

/// Returns a kernel Operation Intent's input schema digest matching Go's `kernel.KernelSchema`.
pub(super) fn kernel_schema(id: &str) -> String {
    let (properties, required) = match id {
        CAP_NOTE => (
            json!({
                "text": {"type": "string", "minLength": 1, "maxLength": 2048},
                "revision": {"type": "integer", "minimum": 0},
            }),
            json!(["text", "revision"]),
        ),
        "kernel.operation.answer.v1" => (
            json!({
                "reply": {"type": "string", "enum": ["once", "always", "reject"]},
                "code": {"type": "string", "minLength": 1, "maxLength": 512},
            }),
            json!([]),
        ),
        _ => (json!({}), json!([])),
    };
    let doc = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{id}/in"),
        "capability": id,
        "type": "object",
        "properties": properties,
        "required": required,
    });
    digest_of(&doc)
}

/// Returns the daemon ID from `GET /v1/daemon`.
pub(super) fn daemon_id(h: &Harness) -> String {
    let view = h.daemon();
    let rows = &view.rows;
    assert_eq!(rows.len(), 1, "expected 1 daemon row, got {}", rows.len());
    let key = rows[0]
        .get("key")
        .and_then(Value::as_str)
        .expect("daemon row key");
    assert!(key.starts_with("dmn_"), "daemon row key was {key:?}");
    key.to_owned()
}

/// Reads `capability`'s input schema digest from `swd-harness --print-registry`.
pub(super) fn schema_in(h: &Harness, capability: &str) -> String {
    let spec = CommandSpec::new(h.binary().display().to_string())
        .args(["--print-registry", "--config"])
        .arg(&h.config)
        .env("HOME", &h.home)
        .timeout(Duration::from_secs(30));
    let outcome = run_captured_outcome(&spec, None).expect("run --print-registry");
    assert!(
        outcome.output.success,
        "--print-registry failed ({}): {}",
        outcome.output.code,
        outcome.output.stderr_trimmed()
    );
    let registry: Value =
        serde_json::from_slice(&outcome.output.stdout).expect("decode --print-registry JSON");
    let rows = registry
        .get("rows")
        .and_then(Value::as_array)
        .expect("registry rows");
    for row in rows {
        if row.get("capability").and_then(Value::as_str) == Some(capability)
            && let Some(schema) = row.get("schema_in").and_then(Value::as_str)
        {
            return schema.to_owned();
        }
    }
    panic!("--print-registry lists no {capability}");
}

/// Returns `true` when an Operation in `state` has not yet settled.
pub(super) fn unsettled(state: OperationState) -> bool {
    matches!(
        state,
        OperationState::Accepted
            | OperationState::Running
            | OperationState::Waiting
            | OperationState::Completing
    )
}

/// Fetches and decodes `GET /v1/operations/{id}`.
pub(super) fn operation_by_id(h: &Harness, id: &str) -> Operation {
    let (status, data) = h
        .do_request("GET", &format!("/v1/operations/{id}"), None)
        .unwrap_or_else(|e| panic!("GET /v1/operations/{id}: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/operations/{id}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "decode Operation {id}: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    })
}

/// Extracts the Operation ID from a JSON response body.
pub(super) fn operation_id(data: &[u8]) -> String {
    let op: Operation = serde_json::from_slice(data).unwrap_or_else(|e| {
        panic!(
            "response is not an Operation: {e}\n{}",
            String::from_utf8_lossy(data)
        )
    });
    op.id.as_str().to_owned()
}

/// Returns the child Operation ID dispatched for `stage`, if present.
pub(super) fn child_id(op: &Operation, stage: &str) -> Option<String> {
    for child in &op.children {
        if child.key == stage
            && let Some(id) = &child.id
        {
            return Some(id.as_str().to_owned());
        }
    }
    None
}

/// Builds a root Intent JSON payload.
pub(super) fn intent_body(h: &Harness, key: &str, capability: &str, arguments: &Value) -> Value {
    json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema_in(h, capability),
        "authority": daemon_id(h),
        "arguments": arguments,
        "payload_digest": digest_of(arguments),
    })
}

/// Posts a JSON body to `path` on `h`.
pub(super) fn post_json(h: &Harness, path: &str, body: &Value) -> (u16, Vec<u8>) {
    h.do_request("POST", path, Some(body))
        .unwrap_or_else(|e| panic!("POST {path}: {e}"))
}

/// Delivers `kernel.daemon.establish.v1` to `transfer`.
pub(super) fn establish(
    h: &Harness,
    transfer: &str,
    key: &str,
    arguments: &Value,
) -> (u16, Vec<u8>) {
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "capability": CAP_ESTABLISH,
        "key": key,
        "arguments": arguments,
        "authority": daemon_id(h),
        "payload_digest": digest_of(arguments),
        "schema": kernel_schema(CAP_ESTABLISH),
    });
    post_json(h, &format!("/v1/operations/{transfer}/intents"), &body)
}

/// Extracts the `sealed` object from a checkpoint Operation's result.
pub(super) fn seal_of(h: &Harness, id: &str) -> Value {
    let op = operation_by_id(h, id);
    op.result
        .get("sealed")
        .cloned()
        .unwrap_or_else(|| panic!("{id} carries no seal: {:?}", op.result))
}

/// Returns the transfer Operation ID referenced in an unestablished-restore refusal message.
pub(super) fn extract_transfer_id(body: &str) -> Option<String> {
    let re = Regex::new(r"deliver kernel\.daemon\.establish\.v1 to (op_[0-9A-Z]{26})")
        .expect("valid transfer regex");
    re.captures(body).map(|c| c[1].to_owned())
}

/// Opens an SSE event stream on `h`.
pub(super) fn open_events(h: &Harness, path: &str) -> EventStream {
    h.open_stream(path)
        .unwrap_or_else(|e| panic!("open stream {path}: {e}"))
}

/// Reads `bundle`'s row from `/v1/views/modules`, if present.
pub(super) fn module_row(h: &Harness, bundle: &str) -> Option<Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/modules", None)
        .expect("GET /v1/views/modules");
    assert_eq!(status, 200, "GET /v1/views/modules: {status}");
    let view: Value = serde_json::from_slice(&data).expect("decode modules View");
    let rows = view.get("rows").and_then(Value::as_array)?;
    rows.iter()
        .find(|row| row.get("bundle").and_then(Value::as_str) == Some(bundle))
        .cloned()
}

/// Builds `machine` argument map for the Docker instance.
pub(super) fn machine_arg(machine: &str) -> Value {
    json!({"machine": format!("docker/{machine}")})
}

/// Writes the harness's `harness-world.json` file for the next restart.
pub(super) fn write_world(h: &Harness, value: &Value) {
    let text = serde_json::to_vec(value).expect("encode harness world JSON");
    write_atomic(&h.home.join(WORLD_FILE), &text, 0o600, 0o700).expect("write harness world");
}

/// Path to `harness-boundaries.jsonl` beside the harness store.
pub(super) fn boundaries_path(h: &Harness) -> PathBuf {
    h.store
        .parent()
        .unwrap_or(&h.home)
        .join("harness-boundaries.jsonl")
}

/// One boundary entry recorded by the harness.
#[derive(Debug, Clone, serde::Deserialize)]
pub(super) struct Boundary {
    #[serde(default)]
    pub(super) capability: String,
    #[serde(default)]
    pub(super) after: String,
    #[serde(default)]
    pub(super) seq: u64,
    #[serde(default)]
    pub(super) transaction: u64,
}

/// Reads all boundaries recorded in `harness-boundaries.jsonl`.
pub(super) fn recorded_boundaries(h: &Harness) -> Vec<Boundary> {
    let data = std::fs::read_to_string(boundaries_path(h)).expect("read harness-boundaries.jsonl");
    data.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Boundary>(line).ok())
        .collect()
}

/// Path to the shared live Docker gate lock file.
pub(super) fn docker_live_lock_path() -> PathBuf {
    std::env::temp_dir().join("sw-docker-live-gate.lock")
}

/// Acquires the exclusive live Docker gates lock, waiting if another run holds it.
pub(super) fn lock_docker_live() -> LockGuard {
    let path = docker_live_lock_path();
    acquire(&path, LockMode::Exclusive, || {
        eprintln!(
            "another live gate holds {}: waiting for it to end",
            path.display()
        );
    })
    .unwrap_or_else(|e| panic!("the live gate's lock {}: {e}", path.display()))
}

/// LIFO cleanup runner matching Go's `t.Cleanup`.
pub(super) struct CleanupStack {
    items: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl std::fmt::Debug for CleanupStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("CleanupStack").field("len", &len).finish()
    }
}

impl CleanupStack {
    pub(super) fn new() -> Self {
        Self {
            items: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn push(&self, f: Box<dyn FnOnce() + Send>) {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(f);
    }

    pub(super) fn run_all(&self) {
        loop {
            let next = self
                .items
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop();
            let Some(f) = next else { return };
            f();
        }
    }
}

impl Drop for CleanupStack {
    fn drop(&mut self) {
        self.run_all();
    }
}

/// Gate test handle implementing [`GateT`] with stderr logging, deferred error reporting,
/// and LIFO cleanups executed on drop.
pub(super) struct TestGate {
    name: String,
    errors: Mutex<Vec<String>>,
    cleanups: CleanupStack,
    assert_on_drop: bool,
}

impl std::fmt::Debug for TestGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let errs = self
            .errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("TestGate")
            .field("name", &self.name)
            .field("errors", &errs)
            .finish()
    }
}

impl TestGate {
    pub(super) fn new(name: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            errors: Mutex::new(Vec::new()),
            cleanups: CleanupStack::new(),
            assert_on_drop: true,
        })
    }

    pub(super) fn child(name: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            errors: Mutex::new(Vec::new()),
            cleanups: CleanupStack::new(),
            assert_on_drop: false,
        })
    }

    pub(super) fn failed(&self) -> bool {
        !self
            .errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    pub(super) fn errors(&self) -> Vec<String> {
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn finish(&self) {
        self.cleanups.run_all();
        let errs = self.errors();
        assert!(
            errs.is_empty(),
            "{} failed with {} error(s):\n{}",
            self.name,
            errs.len(),
            errs.join("\n")
        );
    }
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.cleanups.run_all();
        if self.assert_on_drop && !std::thread::panicking() {
            let errs = self.errors();
            assert!(
                errs.is_empty(),
                "{} failed with {} error(s):\n{}",
                self.name,
                errs.len(),
                errs.join("\n")
            );
        }
    }
}

impl GateT for TestGate {
    fn logf(&self, msg: String) {
        eprintln!("[{}] {msg}", self.name);
    }

    fn errorf(&self, msg: String) {
        eprintln!("[{}] ERROR: {msg}", self.name);
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(msg);
    }

    fn fatalf(&self, msg: String) -> ! {
        eprintln!("[{}] FATAL: {msg}", self.name);
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(msg.clone());
        std::panic::resume_unwind(Box::new(GateFatal(msg)));
    }

    fn cleanup(&self, f: Box<dyn FnOnce() + Send>) {
        self.cleanups.push(f);
    }
}

/// Starts a real `SIGINT`/`SIGTERM` [`LiveStop`] bound to `gate`.
pub(super) fn start_live_stop(gate: Arc<TestGate>, name: &str) -> (LiveStop, StopGuard) {
    LiveStop::start_real(
        gate,
        name.to_owned(),
        Box::new(std::io::stderr()),
        Arc::new(|code| std::process::exit(code)),
    )
    .expect("start_real LiveStop")
}

/// Returns the SHA-256 hex digest of the file at `path`.
pub(super) fn file_sha256(path: &Path) -> Result<(String, u64), String> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((sw_tools_core::hash::hex_lower(&hasher.finalize()), total))
}

/// Percent-encodes a query string value.
pub(super) fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Writes `content` to `path` with `0o600` permissions (creating parents with `0o750`).
pub(super) fn write_record_file(path: &Path, content: &[u8]) -> Result<(), String> {
    write_atomic(path, content, 0o600, 0o750).map_err(|e| e.to_string())
}
