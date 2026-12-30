//! Shared helpers for the live Firecracker gate tests.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_client_core::json_digest;
use sw_contract::{CONTRACT_VERSION, Operation, OperationState};
use sw_gates::harness::Harness;
use sw_gates::live::stop::{GateFatal, GateT, LiveStop, StopGuard};
use sw_gates::wait::EventStream;
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};

pub(super) const WORLD_FILE: &str = ".config/somewhere/harness-world.json";
pub(super) const CAP_RESOLVE: &str = "kernel.resource.resolve.v1";

/// Returns `true` when `SOMEWHERE_FIRECRACKER_LIVE=1`.
pub(super) fn firecracker_live_enabled() -> bool {
    std::env::var("SOMEWHERE_FIRECRACKER_LIVE").as_deref() == Ok("1")
}

/// Computes the canonical Forge digest (`sha256:...`) of a JSON value.
pub(super) fn digest_of(value: &Value) -> String {
    let text = serde_json::to_string(value).expect("encode JSON value for digest");
    json_digest(text).expect("compute canonical payload digest")
}

/// Returns a kernel Operation Intent's input schema digest matching Go's `kernel.KernelSchema`.
pub(super) fn kernel_schema(id: &str) -> String {
    let doc = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{id}/in"),
        "capability": id,
        "type": "object",
        "properties": {},
        "required": [],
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
    for row in registry
        .get("rows")
        .and_then(Value::as_array)
        .expect("registry rows")
    {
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
pub(super) fn intent_body(
    authority: &str,
    schema: &str,
    key: &str,
    capability: &str,
    arguments: &Value,
) -> Value {
    json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema,
        "authority": authority,
        "arguments": arguments,
        "payload_digest": digest_of(arguments),
    })
}

/// Opens an SSE event stream on `h`.
pub(super) fn open_events(h: &Harness, path: &str) -> EventStream {
    h.open_stream(path)
        .unwrap_or_else(|e| panic!("open stream {path}: {e}"))
}

/// Writes `harness-world.json` for the next daemon start.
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

#[derive(Debug, Clone, Deserialize)]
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

pub(super) fn recorded_boundaries(h: &Harness) -> Vec<Boundary> {
    let data = std::fs::read_to_string(boundaries_path(h)).expect("read harness-boundaries.jsonl");
    data.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Boundary>(line).ok())
        .collect()
}

/// Computes the SHA-256 hex digest of the file at `path`.
pub(super) fn file_sha256(path: &Path) -> Result<String, String> {
    use sha2::{Digest as _, Sha256};
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(sw_tools_core::hash::hex_lower(&hasher.finalize()))
}

/// Generates a random hex token with `prefix` from `/dev/urandom`.
pub(super) fn random_token(prefix: &str) -> String {
    let mut buf = [0u8; 16];
    let mut file = std::fs::File::open("/dev/urandom").expect("open /dev/urandom");
    file.read_exact(&mut buf).expect("read random bytes");
    format!("{prefix}{}", sw_tools_core::hash::hex_lower(&buf))
}

pub(super) fn write_record_file(path: &Path, content: &[u8]) -> Result<(), String> {
    write_atomic(path, content, 0o600, 0o750).map_err(|e| e.to_string())
}

/// LIFO cleanup stack matching Go's `t.Cleanup`.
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

/// Gate test handle implementing [`GateT`].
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

    pub(super) fn errors(&self) -> Vec<String> {
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn drain_cleanups(&self) {
        self.cleanups.run_all();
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

/// RAII guard that drains a [`TestGate`]'s cleanup stack on drop while the `Arc` is still live.
pub(super) struct DrainOnDrop<'a>(&'a TestGate);

impl<'a> DrainOnDrop<'a> {
    pub(super) fn new(gate: &'a TestGate) -> Self {
        Self(gate)
    }
}

impl Drop for DrainOnDrop<'_> {
    fn drop(&mut self) {
        self.0.drain_cleanups();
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

pub(super) fn start_live_stop(gate: Arc<TestGate>, name: &str) -> (LiveStop, StopGuard) {
    LiveStop::start_real(
        gate,
        name.to_owned(),
        Box::new(std::io::stderr()),
        Arc::new(|code| std::process::exit(code)),
    )
    .expect("start_real LiveStop")
}
