//! Agent, boundary-drill, and extension gate tests ported from Go:
//! - `tools/internal/gates/agent_test.go` (3 tests)
//! - `tools/internal/gates/boundary_drill_test.go` (3 tests)
//! - `tools/internal/gates/extensions_test.go` (10 tests)

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_contract::{CONTRACT_VERSION, Operation, OperationState};
use sw_gates::cli::{drill_binary, run_binary, run_cli, testconn_binary, workspace_root};
use sw_gates::harness::{ENV_SWD_HARNESS, Harness, Options, require_binary};
use sw_gates::wait::wait_for_every;
use sw_names::{KERNEL_OPERATION_ANSWER_V1, MACHINE_PROVISION_V1};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::time::monotonic_elapsed;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinSet;

const LIFECYCLE_CONFIG: &str = "\
fleet:
  local_name: gate
instances:
  - id: apple
    kind: fake
    configuration:
      resources:
        - {name: int-9313, state: running}
";

const STAGES: &[&str] = &["credentials", "companion", "repositories", "build", "stack"];

const RUN_CEILING: &str = "\
layer: ceiling
version: 1
statements:
  - {id: machines, when: {action: \"machine.*\"}, effect: allow}
  - {id: notes, when: {action: \"kernel.operation.*\"}, effect: allow}
";

const RUN_APPROVALS: &str = "\
- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}
- {principal: \"*@*\", action: \"kernel.delegation.grant.*\", resources: [\"*\"], scope: user}
- {principal: \"agent:*\", action: \"machine.*\", resources: [\"*\"], scope: user}
";

const BUNDLES_CONFIG: &str = "\
fleet:
  local_name: gate
instances:
  - id: apple
    kind: fake
    configuration:
      resources:
        - {name: int-9313, state: running}
";

const TRANSPORT_BUNDLE: &str = "forge-test-transport";
const PROBE_BUNDLE: &str = "forge-test-probe";
const TESTCONN_BUNDLE: &str = "forge-test-connector";
const TESTCONN_VERSION: &str = "0.4.0";
const TESTCONN_PROBE: &str = "testconn.http.probe.v1";
const TESTCONN_CONFIRM: &str = "testconn.http.confirm.v1";
const TESTCONN_PERMITTED: &str = "http://status.internal.example.com/";
const FETCH_CAP: &str = "testconn.transport.fetch.v1";
const PROBE_CAP: &str = "testconn.compiled.probe.v1";

// Minimal JSON-RPC test connector supporting all 6 Go `testconn.Mode` values (`serve`,
// `exit-in-hello`, `silent`, `flood`, `killed`, `reach-owner`) when run inside `bwrap`
// (`sw-testconn` binary itself takes no CLI flags and only serves its embedded manifest
// against real DNS).
const TESTCONN_SCRIPT: &str = r#"import hashlib, http.client, json, os, signal, socket, sys, threading, time
from datetime import datetime, timezone

mode, manifest_path, address = sys.argv[1], sys.argv[2], sys.argv[3]
with open(manifest_path, "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
digest = "sha256:" + hashlib.sha256(canonical).hexdigest()

write_lock = threading.Lock()
pending_asks = {}
pending_lock = threading.Lock()
cancels = {}
cancels_lock = threading.Lock()
ask_counter = [0]

def send(obj):
    raw = (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    with write_lock:
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()

def notify(method, params):
    send({"jsonrpc": "2.0", "method": method, "params": params})

def fail(code, reason, message, hint=""):
    return {"code": -32000, "message": message, "data": {"code": code, "reason": reason, "message": message, "hint": hint}}

def parse_deadline(text):
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text)

def remaining_secs(deadline):
    diff = (parse_deadline(deadline) - datetime.now(timezone.utc)).total_seconds()
    return diff

def do_get(url, headers):
    if mode == "reach-owner":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.connect(address)
            req = "GET /v1/daemon HTTP/1.1\r\nHost: swd\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n"
            sock.sendall(req.encode("ascii"))
            data = b""
            while len(data) < (1 << 20):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            status = int(head.split(b"\r\n")[0].split()[1])
            return status, body
        finally:
            sock.close()
    host, port_s = address.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port_s), timeout=10)
    try:
        path = "/"
        rest = url.split("://", 1)[1]
        if "/" in rest:
            path = "/" + rest.split("/", 1)[1]
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(1 << 20)
        return resp.status, body
    finally:
        conn.close()

def do_probe(params, cancel_ev):
    args = params.get("arguments") or {}
    url = args.get("url", "")
    expect_status = args.get("expect_status") or 200
    if url not in manifest.get("network", []):
        return None, fail("failed", "TESTCONN_NOT_PERMITTED", f"{url} is not a destination this bundle's manifest permits", "Nothing was fetched.")
    notify("progress", {"operation": params["operation"], "stage": "fetching", "completed": 1, "total": 2})
    started = time.monotonic()
    try:
        status, body = do_get(url, {})
    except OSError as exc:
        msg = str(exc).lower()
        if cancel_ev.is_set() or remaining_secs(params["deadline"]) <= 0:
            return None, fail("failed", "TESTCONN_CANCELLED", f"the fetch stopped: {msg}")
        return None, fail("failed", "TESTCONN_FETCH", f"the fetch failed: {msg}", "Check that the work VPN is connected.")
    notify("progress", {"operation": params["operation"], "stage": "reading", "completed": 2, "total": 2})
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return {
        "data": {"status": status, "matched": status == expect_status, "elapsed_ms": elapsed_ms},
        "summary": f"{url} answered {status} in {elapsed_ms} ms.",
        "spill": {"body": body.decode("utf-8", errors="replace")},
    }, None

def do_confirm(params, cancel_ev):
    args = params.get("arguments") or {}
    url = args.get("url", "")
    op_id = params["operation"]
    notify("progress", {"operation": op_id, "stage": "asking", "completed": 0, "total": 2})
    ev = threading.Event()
    holder = {}
    with pending_lock:
        ask_counter[0] += 1
        ask_id = 1000 + ask_counter[0]
        pending_asks[ask_id] = (ev, holder)
    send({
        "jsonrpc": "2.0",
        "id": ask_id,
        "method": "ask",
        "params": {
            "operation": op_id,
            "kind": "confirm",
            "subject": f"url:{url}",
            "purpose": f"Confirm that forge-test-connector may fetch {url} once. Answer to fetch it; cancel the Operation to refuse.",
            "place": "app",
            "secret_path": "none",
            "expiry_seconds": 300,
        },
    })
    rem = max(0.1, remaining_secs(params["deadline"]))
    ev.wait(timeout=rem)
    with pending_lock:
        pending_asks.pop(ask_id, None)
    if "error" in holder:
        sys.stderr.write(f"forge-testconn: the ask on {op_id} was refused: {holder['error']}; nothing was fetched\n")
        sys.stderr.flush()
        return None, fail("failed", "TESTCONN_ASK", f"the ask was refused: {holder['error']}")
    res = holder.get("result")
    if not res:
        sys.stderr.write(f"forge-testconn: the ask on {op_id} was refused: deadline; nothing was fetched\n")
        sys.stderr.flush()
        return None, fail("failed", "TESTCONN_ASK", "the ask timed out")
    outcome = res.get("outcome", "")
    attempt = res.get("attempt", "")
    if outcome != "answered":
        sys.stderr.write(f"forge-testconn: the ask {attempt} on {op_id} ended {outcome}; nothing was fetched\n")
        sys.stderr.flush()
        return None, fail("failed", "TESTCONN_NOT_CONFIRMED", f"the person did not confirm the fetch: the Operation ended {outcome}")
    if remaining_secs(params["deadline"]) <= 0:
        return None, fail("failed", "TESTCONN_CANCELLED", "the fetch stopped: context deadline exceeded")
    return do_probe(params, cancel_ev)

def handle_invoke(req_id, params):
    cap = params.get("capability", "")
    op_id = params.get("operation", "")
    provided = [p["capability"] for p in manifest.get("provides", [])]
    if cap not in provided:
        send({"jsonrpc": "2.0", "id": req_id, "error": fail("unknown-capability", "TESTCONN_CAPABILITY", f"this connector does not provide {cap}")})
        return
    if mode == "silent":
        sys.stderr.write(f"forge-testconn: holds {op_id} and will not answer\n")
        sys.stderr.flush()
        while True:
            time.sleep(60)
    if mode == "flood":
        chunk = b"x" * (64 << 10)
        while True:
            with write_lock:
                try:
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                except OSError:
                    return
    if mode == "killed":
        notify("progress", {"operation": op_id, "stage": "fetching", "completed": 1, "total": 2})
        time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGKILL)
        return
    if remaining_secs(params["deadline"]) <= 0:
        send({"jsonrpc": "2.0", "id": req_id, "error": fail("failed", "TESTCONN_CANCELLED", "the invocation stopped: context deadline exceeded")})
        return
    cancel_ev = threading.Event()
    with cancels_lock:
        cancels[op_id] = cancel_ev
    try:
        if cap.endswith(".confirm.v1"):
            res, err = do_confirm(params, cancel_ev)
        else:
            res, err = do_probe(params, cancel_ev)
    finally:
        with cancels_lock:
            cancels.pop(op_id, None)
    if err is not None:
        send({"jsonrpc": "2.0", "id": req_id, "error": err})
    else:
        send({"jsonrpc": "2.0", "id": req_id, "result": res})

for raw in sys.stdin.buffer:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw.decode("utf-8"))
    if "method" not in msg and "id" in msg:
        with pending_lock:
            entry = pending_asks.get(msg["id"])
        if entry:
            ev, holder = entry
            if "error" in msg and msg["error"]:
                holder["error"] = msg["error"].get("message", str(msg["error"]))
            else:
                holder["result"] = msg.get("result")
            ev.set()
        continue
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "hello":
        if mode == "exit-in-hello":
            sys.stderr.write("forge-testconn: exiting during hello, as its mode says\n")
            sys.stderr.flush()
            sys.exit(3)
        caps = [p["capability"] for p in manifest.get("provides", [])]
        send({"jsonrpc": "2.0", "id": req_id, "result": {"protocol": 1, "bundle": digest, "capabilities": caps}})
    elif method == "probe":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"ready": True}})
    elif method == "cancel":
        if mode != "silent":
            op_id = params.get("operation", "")
            with cancels_lock:
                ev = cancels.get(op_id)
            if ev:
                ev.set()
    elif method == "invoke":
        t = threading.Thread(target=handle_invoke, args=(req_id, params), daemon=True)
        t.start()
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"{method} is not a method this connector serves"}})
"#;

#[derive(Debug, Clone, Default)]
struct ConnOpts {
    requires: Vec<&'static str>,
    secrets: Option<Vec<&'static str>>,
    timeout_seconds: u64,
    in_flight: u64,
}

#[derive(Debug, Clone)]
struct Connector {
    mode: &'static str,
    loaded: ConnOpts,
    served: Option<ConnOpts>,
    trust: &'static str,
    address: String,
    _hold: Vec<std::sync::Arc<TempDir>>,
}

impl Default for Connector {
    fn default() -> Self {
        Self {
            mode: "serve",
            loaded: ConnOpts::default(),
            served: None,
            trust: "trusted",
            address: String::new(),
            _hold: Vec::new(),
        }
    }
}

struct StatusServer {
    addr: String,
    shutdown_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl StatusServer {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("build status server runtime");
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let addr = {
            let _guard = runtime.enter();
            let std_listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind status server");
            std_listener
                .set_nonblocking(true)
                .expect("status server nonblocking");
            let addr = std_listener
                .local_addr()
                .expect("status server addr")
                .to_string();
            let listener = tokio::net::TcpListener::from_std(std_listener)
                .expect("tokio status server listener");
            let body = Arc::new(status_page());
            let app = Router::new().fallback(get({
                let body = Arc::clone(&body);
                move || {
                    let body = Arc::clone(&body);
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/html")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }));
            tasks.spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.changed().await;
                    })
                    .await;
            });
            addr
        };
        Self {
            addr,
            shutdown_tx,
            tasks,
            runtime: Some(runtime),
        }
    }
}

impl Drop for StatusServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.tasks.abort_all();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

fn status_page() -> String {
    let mut page =
        String::from("<!doctype html><html><head><title>Environment status</title></head><body>");
    for _ in 0..400 {
        page.push_str("<tr><td>qa56</td><td>running</td></tr>\n");
    }
    page.push_str("</body></html>\n");
    page
}

fn temp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .unwrap_or_else(|e| panic!("tempdir {prefix}: {e}"))
}

fn canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            out.push_str(&serde_json::to_string(value).expect("serialize JSON primitive"));
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("serialize JSON key"));
                out.push(':');
                canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

fn digest_of(value: &Value) -> String {
    let mut canonical = String::new();
    canonical_json(value, &mut canonical);
    sha256_prefixed(canonical.as_bytes())
}

fn sha256_hex(data: &[u8]) -> String {
    let sum = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for byte in sum {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn sha256_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(data))
}

fn daemon_id(h: &Harness) -> String {
    let view = h.daemon();
    assert_eq!(
        view.rows.len(),
        1,
        "the daemon View has rows {:?}",
        view.rows
    );
    let key = view.rows[0]
        .get("key")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(key.starts_with("dmn_"), "the daemon row's key is {key:?}");
    key.to_owned()
}

fn schema_in(h: &Harness, capability: &str) -> String {
    let bin = require_binary(ENV_SWD_HARNESS).unwrap_or_else(|| panic!("{ENV_SWD_HARNESS} unset"));
    let env = vec![("HOME".to_owned(), h.home.display().to_string())];
    let config_str = h.config.display().to_string();
    let out = run_binary(
        &bin,
        None,
        &env,
        &["--print-registry", "--config", &config_str],
        None,
        None,
    );
    assert!(out.success(), "--print-registry: {}", out.combined());
    let registry: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("--print-registry JSON: {e}\n{}", out.stdout));
    for key in ["rows", "operation_intents"] {
        if let Some(items) = registry.get(key).and_then(Value::as_array) {
            for row in items {
                if row.get("capability").and_then(Value::as_str) == Some(capability)
                    && let Some(schema) = row.get("schema_in").and_then(Value::as_str)
                {
                    return schema.to_owned();
                }
            }
        }
    }
    panic!("--print-registry lists no {capability}: {}", out.stdout);
}

fn operation_by_id(h: &Harness, id: &str) -> Operation {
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
            "GET /v1/operations/{id} decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    })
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
    let mut op = None;
    let done = wait_for_every(timeout, Duration::from_millis(20), || {
        let cur = operation_by_id(h, id);
        let is_done = !unsettled(cur.state);
        op = Some(cur);
        is_done
    });
    assert!(done, "{id} never settled: {op:?}");
    op.expect("settled operation")
}

fn settled(h: &Harness, id: &str) -> OperationState {
    settled_within(h, id, Duration::from_secs(10)).state
}

fn submit(h: &Harness, key: &str, capability: &str, arguments: Value) -> String {
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema_in(h, capability),
        "authority": daemon_id(h),
        "arguments": arguments,
        "payload_digest": digest,
    });
    let (status, data) = h
        .do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("submit {capability}: {e}"));
    assert_eq!(
        status,
        202,
        "submit {capability}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let op: Operation = serde_json::from_slice(&data).expect("decode submitted Operation");
    op.id.as_str().to_owned()
}

fn child_id(op: &Operation, stage: &str) -> String {
    for child in &op.children {
        if child.key == stage
            && let Some(id) = child.id.as_ref()
        {
            return id.as_str().to_owned();
        }
    }
    String::new()
}

fn running_stage(h: &Harness, parent: &str, stage: &str) -> String {
    let mut id = String::new();
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        id = child_id(&operation_by_id(h, parent), stage);
        !id.is_empty() && operation_by_id(h, &id).state == OperationState::Running
    });
    assert!(
        ok,
        "the {stage} stage of {parent} never ran: {:?}",
        operation_by_id(h, parent)
    );
    id
}

fn fault(h: &Harness, kind: &str, stage: &str) {
    let body = json!({"instance": "apple", "kind": kind, "stage": stage});
    let (status, data) = h
        .control_do("POST", "/faults", Some(&body))
        .unwrap_or_else(|e| panic!("arm {kind} on {stage}: {e}"));
    assert_eq!(
        status,
        200,
        "arm {kind} on {stage}: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn advance(h: &Harness, seconds: i64, asleep: bool) {
    let body = if asleep {
        json!({"seconds": seconds, "asleep": true})
    } else {
        json!({"seconds": seconds})
    };
    let (status, data) = h
        .control_do("POST", "/clock/advance", Some(&body))
        .unwrap_or_else(|e| panic!("advance clock: {e}"));
    assert_eq!(
        status,
        200,
        "advance clock: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn fleet_once_read(h: &Harness) {
    let ok = wait_for_every(Duration::from_secs(15), Duration::from_millis(25), || {
        let Ok((status, data)) = h.do_request("GET", "/v1/views/machines", None) else {
            return false;
        };
        if status != 200 {
            return false;
        }
        let Ok(view) = serde_json::from_slice::<Value>(&data) else {
            return false;
        };
        view.get("coverage")
            .and_then(Value::as_array)
            .is_some_and(|entries| {
                !entries.is_empty()
                    && entries
                        .iter()
                        .all(|e| e.get("status").and_then(Value::as_str) == Some("checked"))
            })
    });
    assert!(ok, "the fleet's first read never completed");
}

fn adopt_unaccounted(h: &Harness) {
    fleet_once_read(h);
    let (status, data) = h
        .do_request("GET", "/v1/views/ownership", None)
        .unwrap_or_else(|e| panic!("ownership View: {e}"));
    assert_eq!(
        status,
        200,
        "ownership View: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let view: Value = serde_json::from_slice(&data).expect("decode ownership View");
    let intents = temp_dir("adopt-");
    if let Some(rows) = view.get("rows").and_then(Value::as_array) {
        for row in rows {
            if row.get("standing").and_then(Value::as_str) == Some("unaccounted")
                && let Some(resource) = row.get("resource").and_then(Value::as_str)
            {
                let key = format!("adopt-{}", resource.replace('/', "-"));
                let r = run_cli(
                    h,
                    intents.path(),
                    &["fleet", "adopt", resource, "--key", &key],
                );
                assert!(r.success(), "adopt {resource}: {}", r.combined());
            }
        }
    }
}

fn decision_rows(h: &Harness) -> Vec<Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/decisions", None)
        .unwrap_or_else(|e| panic!("GET /v1/views/decisions: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/views/decisions: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let view: Value = serde_json::from_slice(&data).expect("decode decisions View");
    view.get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn answer_interaction(h: &Harness, id: &str, attempt: &str) {
    let arguments = json!({});
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "capability": KERNEL_OPERATION_ANSWER_V1,
        "key": attempt,
        "arguments": arguments,
        "authority": daemon_id(h),
        "payload_digest": digest,
        "schema": schema_in(h, KERNEL_OPERATION_ANSWER_V1),
    });
    let (status, data) = h
        .do_request("POST", &format!("/v1/operations/{id}/intents"), Some(&body))
        .unwrap_or_else(|e| panic!("answer {attempt}: {e}"));
    assert!(
        status < 300,
        "answer {attempt}: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn journal(h: &Harness, id: &str) -> Vec<Value> {
    let mut stream = h
        .open_stream_with_timeout(
            &format!("/v1/operations/{id}/events"),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("open journal stream {id}: {e}"));
    let mut entries = Vec::new();
    while let Some(ev) = stream
        .next_event()
        .unwrap_or_else(|e| panic!("read journal event for {id}: {e}"))
    {
        assert_ne!(
            ev.name, "resnapshot",
            "the journal of {id} was cut: {}",
            ev.data
        );
        let parsed: Value = serde_json::from_str(&ev.data)
            .unwrap_or_else(|e| panic!("decode journal entry: {e}\n{}", ev.data));
        let is_settled = parsed.get("kind").and_then(Value::as_str) == Some("settled");
        entries.push(parsed);
        if is_settled {
            break;
        }
    }
    entries
}

// ---------------------------------------------------------------------------
// agent_test.go (3 tests)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ResumeView {
    rows: Vec<ResumeRow>,
}

#[derive(Debug, Deserialize)]
struct ResumeRow {
    operation: String,
    objective: ResumeObjective,
    #[serde(default)]
    completed: Vec<ResumeStep>,
    #[serde(default)]
    active: Vec<ResumeStep>,
}

#[derive(Debug, Deserialize)]
struct ResumeObjective {
    intent_key: String,
    capability: String,
}

#[derive(Debug, Deserialize)]
struct ResumeStep {
    key: String,
    state: String,
    #[serde(default)]
    last_cursor: String,
}

fn read_resume(h: &Harness, intents: &Path, id: &str) -> ResumeView {
    let r = run_cli(h, intents, &["operation", "resume", id, "-o", "json"]);
    assert!(r.success(), "forge operation resume: {}", r.combined());
    let view: ResumeView = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("the resume View: {e}\n{}", r.stdout));
    assert_eq!(view.rows.len(), 1, "the resume View:\n{}", r.stdout);
    view
}

fn step_keys(steps: &[ResumeStep]) -> Vec<String> {
    steps
        .iter()
        .map(|s| format!("{}:{}", s.key, s.state))
        .collect()
}

#[test]
fn test_a_provision_resumes_from_its_resume_view_after_the_daemon_was_killed() {
    let Some(mut h) = Harness::try_start(
        "agent-provision-resume",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = temp_dir("agent-resume-");
    fault(&h, "hold_stage", "companion");
    let id = submit(
        &h,
        "provision-resume",
        MACHINE_PROVISION_V1,
        json!({"machine": "apple/int-9313", "branch": "INT-9313"}),
    );
    running_stage(&h, &id, "companion");

    let before = read_resume(&h, intents.path(), &id)
        .rows
        .into_iter()
        .next()
        .expect("resume row");
    assert_eq!(
        step_keys(&before.completed),
        vec!["credentials:succeeded"],
        "completed before the kill"
    );
    assert!(
        before.active.len() == 1
            && before.active[0].key == "companion"
            && !before.active[0].last_cursor.is_empty(),
        "active before the kill: {:?}",
        before.active
    );

    h.kill();
    h.restart();
    let after = read_resume(&h, intents.path(), &id)
        .rows
        .into_iter()
        .next()
        .expect("resume row after restart");
    assert!(
        after.operation == id
            && after.objective.intent_key == "provision-resume"
            && after.objective.capability == MACHINE_PROVISION_V1,
        "the objective: {after:?}"
    );
    let completed = step_keys(&after.completed);
    assert!(
        !completed.is_empty() && completed[0] == "credentials:succeeded",
        "completed after the restart: {completed:?}"
    );
    for (i, step) in after.completed.iter().enumerate() {
        assert_eq!(
            step.key, STAGES[i],
            "completed out of plan order: {completed:?}"
        );
    }
    for step in &after.active {
        assert!(
            !step.last_cursor.is_empty(),
            "an active step without its last cursor: {step:?}"
        );
    }

    let state = settled(&h, &id);
    assert_eq!(
        state,
        OperationState::Succeeded,
        "the provision ended {state:?}\n{}",
        h.stderr()
    );
    let done = read_resume(&h, intents.path(), &id)
        .rows
        .into_iter()
        .next()
        .expect("resume row done");
    let want: Vec<String> = STAGES.iter().map(|s| format!("{s}:succeeded")).collect();
    assert!(
        step_keys(&done.completed) == want && done.active.is_empty(),
        "completed {:?}, active {:?}",
        step_keys(&done.completed),
        done.active
    );
    let parent = operation_by_id(&h, &id);
    let first = operation_by_id(&h, &child_id(&parent, "credentials"));
    assert_eq!(
        first.restarts, 0,
        "the completed first stage ran again: {} restarts",
        first.restarts
    );
    let second = operation_by_id(&h, &child_id(&parent, "companion"));
    assert_eq!(
        second.restarts, 1,
        "the interrupted stage resumed with {} restarts, want 1",
        second.restarts
    );
}

#[test]
fn test_forge_operation_export_prints_a_trajectory_and_spans() {
    let Some(h) = Harness::try_start(
        "agent-operation-export",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = temp_dir("agent-export-");
    let id = submit(
        &h,
        "provision-export",
        MACHINE_PROVISION_V1,
        json!({"machine": "apple/int-9313", "branch": "INT-9313"}),
    );
    assert_eq!(settled(&h, &id), OperationState::Succeeded);

    let r = run_cli(
        &h,
        intents.path(),
        &["operation", "export", &id, "--format", "atif"],
    );
    assert!(r.success(), "export atif: {}", r.combined());
    let trajectory: Value = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("the trajectory: {e}\n{}", r.stdout));
    let steps = trajectory
        .get("steps")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing steps: {}", r.stdout));
    assert!(
        trajectory.get("schema_version").and_then(Value::as_str) == Some("ATIF-v1.7")
            && trajectory.get("session_id").and_then(Value::as_str) == Some(id.as_str())
            && !steps.is_empty()
            && steps[0].get("source").and_then(Value::as_str) == Some("user")
            && steps[0]
                .pointer("/tool_calls/0/function_name")
                .and_then(Value::as_str)
                == Some(MACHINE_PROVISION_V1),
        "the trajectory: {trajectory:?}"
    );

    let r = run_cli(
        &h,
        intents.path(),
        &["operation", "export", &id, "--format", "otlp-json"],
    );
    assert!(r.success(), "export otlp-json: {}", r.combined());
    let spans: Value =
        serde_json::from_str(&r.stdout).unwrap_or_else(|e| panic!("the spans: {e}\n{}", r.stdout));
    let resource_spans = spans
        .get("resourceSpans")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing resourceSpans: {}", r.stdout));
    assert_eq!(resource_spans.len(), 1, "the spans: {}", r.stdout);
    let all = resource_spans[0]
        .pointer("/scopeSpans/0/spans")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing spans: {}", r.stdout));
    let root_parent = all[0]
        .get("parentSpanId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let child_parent = all[1]
        .get("parentSpanId")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        all.len() == 1 + STAGES.len()
            && all[0].get("name").and_then(Value::as_str) == Some(MACHINE_PROVISION_V1)
            && root_parent.is_empty()
            && !child_parent.is_empty(),
        "the spans: {all:?}"
    );
}

#[test]
fn test_forge_mcp_call_lists_describes_and_calls_under_a_grant() {
    let mut files = BTreeMap::new();
    files.insert(
        ".config/somewhere/ceilings/own-ticket.yaml".to_owned(),
        RUN_CEILING.to_owned(),
    );
    let Some(h) = Harness::try_start(
        "agent-mcp-call-grant",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            approvals: Some(RUN_APPROVALS.to_owned()),
            files,
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = temp_dir("agent-mcp-");

    let r = run_cli(&h, intents.path(), &["mcp", "read", "registry"]);
    assert!(r.success(), "forge mcp read registry: {}", r.combined());
    let listed: Value = serde_json::from_str(&r.stdout).expect("registry JSON");
    assert!(
        listed
            .get("rows")
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty()),
        "the registry: {}",
        r.stdout
    );

    let r = run_cli(
        &h,
        intents.path(),
        &[
            "mcp",
            "read",
            "registry",
            "--arg",
            &format!("capability={MACHINE_PROVISION_V1}"),
        ],
    );
    assert!(r.success(), "describe: {}", r.combined());
    let described: Value = serde_json::from_str(&r.stdout).expect("describe JSON");
    let desc_rows = described
        .get("rows")
        .and_then(Value::as_array)
        .expect("describe rows");
    assert!(
        desc_rows.len() == 1
            && desc_rows[0].get("capability").and_then(Value::as_str) == Some(MACHINE_PROVISION_V1)
            && desc_rows[0]
                .get("summary")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
        "describe: {}",
        r.stdout
    );

    let r = run_cli(
        &h,
        intents.path(),
        &[
            "mcp",
            "call",
            MACHINE_PROVISION_V1,
            r#"{"machine": "apple/int-9313", "branch": "INT-9313"}"#,
            "--key",
            "mcp-provision",
        ],
    );
    assert!(r.success(), "forge mcp call: {}", r.combined());
    let called: Value = serde_json::from_str(&r.stdout).expect("mcp call JSON");
    assert_ne!(
        called.get("isError").and_then(Value::as_bool),
        Some(true),
        "the call: {}",
        r.stdout
    );
    let op = called
        .pointer("/_meta/dev.fairlycertain.somewhere~1operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let text = called
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        !op.is_empty() && text.starts_with(&format!("{op} succeeded")),
        "the result names no Operation: {}",
        r.stdout
    );

    let r = run_cli(
        &h,
        intents.path(),
        &[
            "agent",
            "grant",
            "--ceiling",
            "own-ticket",
            "--expires",
            "1h",
            "--run",
            "agent:claude/run-15",
        ],
    );
    assert!(r.success(), "forge agent grant: {}", r.combined());
    let granted: Value = serde_json::from_str(&r.stdout).expect("grant JSON");
    let delegation = granted
        .pointer("/delegation/granted_by")
        .and_then(Value::as_str)
        .unwrap_or("");
    let grant_op = granted
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        !delegation.is_empty() && !grant_op.is_empty(),
        "the grant: {}",
        r.stdout
    );

    let r = run_cli(
        &h,
        intents.path(),
        &["mcp", "read", "machines", "--delegation", delegation],
    );
    assert!(r.success(), "the run's read: {}", r.combined());

    let r = run_cli(
        &h,
        intents.path(),
        &[
            "mcp",
            "call",
            MACHINE_PROVISION_V1,
            r#"{"machine": "apple/int-9313", "branch": "INT-9315"}"#,
            "--key",
            "run-provision",
            "--delegation",
            delegation,
        ],
    );
    assert!(r.success(), "the run's call: {}", r.combined());
    let run_call_out = r.stdout;

    let r = run_cli(
        &h,
        intents.path(),
        &["operation", "export", grant_op, "--format", "atif"],
    );
    assert!(r.success(), "the grant's export: {}", r.combined());
    let trajectory: Value = serde_json::from_str(&r.stdout).expect("grant export JSON");
    let mut views = Vec::new();
    if let Some(steps) = trajectory.get("steps").and_then(Value::as_array) {
        for s in steps {
            if let Some(read) = s.pointer("/extra/sw/read")
                && read.get("bytes").and_then(Value::as_i64).unwrap_or(0) > 0
                && let Some(view) = read.get("view").and_then(Value::as_str)
            {
                views.push(view.to_owned());
            }
        }
    }
    assert!(
        views.iter().any(|v| v == "machines"),
        "the grant recorded the reads {views:?}"
    );

    let run_call: Value = serde_json::from_str(&run_call_out).expect("run call JSON");
    let run_op = run_call
        .pointer("/_meta/dev.fairlycertain.somewhere~1operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let got = operation_by_id(&h, run_op);
    assert_eq!(
        got.intent.principal.as_deref(),
        Some("agent:claude/run-15"),
        "the run's call ran as {:?}",
        got.intent
    );
}

// ---------------------------------------------------------------------------
// boundary_drill_test.go (3 tests)
// ---------------------------------------------------------------------------

fn drill_harness(test_name: &str) -> Option<(Harness, PathBuf)> {
    let drill_bin = match require_binary(ENV_SWD_HARNESS) {
        Some(_) => drill_binary().expect("build boundary-drill"),
        None => return None,
    };
    let h = Harness::try_start(
        test_name,
        Options {
            config: "fleet:\n  local_name: gate\n".to_owned(),
            manual_clock: "2026-11-11T09:00:00Z".to_owned(),
            ..Options::default()
        },
    )?;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(50), || {
        let Ok((status, data)) = h.do_request("GET", "/v1/views/daemon", None) else {
            return false;
        };
        if status == 200
            && let Ok(view) = serde_json::from_slice::<Value>(&data)
            && view
                .get("rows")
                .and_then(Value::as_array)
                .is_some_and(|rows| !rows.is_empty())
        {
            return true;
        }
        advance(&h, 1, false);
        false
    });
    assert!(ok, "the daemon View has no row");
    Some((h, drill_bin))
}

fn run_drill(drill_bin: &Path, args: &[&str]) -> sw_gates::cli::CliOutput {
    run_binary(drill_bin, None, &[], args, None, None)
}

fn load_drill_snapshot(h: &Harness, case: &str) -> Value {
    let path = h
        .state
        .join("drill")
        .join(format!("service-boundary-{case}.json"));
    let data = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read snapshot {}: {e}", path.display()));
    serde_json::from_str(&data).expect("decode drill snapshot")
}

fn latest_drill_evidence_json(h: &Harness, case: &str) -> Value {
    let dir = h.state.join("drill");
    let prefix = format!("service-boundary-{case}-");
    let mut matches: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read drill dir {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".json"))
        })
        .collect();
    matches.sort();
    let newest = matches
        .pop()
        .unwrap_or_else(|| panic!("no evidence JSON for {case} in {}", dir.display()));
    let data = std::fs::read_to_string(&newest)
        .unwrap_or_else(|e| panic!("read evidence {}: {e}", newest.display()));
    serde_json::from_str(&data).expect("decode drill observation JSON")
}

fn snapshot_wait(snapshot: &Value) -> Value {
    let key = snapshot
        .get("wait_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    snapshot
        .get("reads")
        .and_then(Value::as_array)
        .and_then(|reads| {
            reads
                .iter()
                .find(|r| r.get("key").and_then(Value::as_str) == Some(key))
        })
        .cloned()
        .unwrap_or_else(|| panic!("snapshot missing due wait {key}"))
}

fn clock_now(h: &Harness) -> Timestamp {
    let (status, data) = h
        .control_do("GET", "/clock", None)
        .unwrap_or_else(|e| panic!("GET /clock: {e}"));
    assert_eq!(
        status,
        200,
        "the clock: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let parsed: Value = serde_json::from_slice(&data).expect("decode clock");
    parsed
        .get("now")
        .and_then(Value::as_str)
        .expect("clock.now")
        .parse()
        .expect("parse clock.now")
}

fn wait_read(h: &Harness, key: &str, runs: i64) -> i64 {
    let mut got_runs = 0i64;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        let Ok((status, data)) = h.do_request("GET", &format!("/v1/intents/{key}"), None) else {
            return false;
        };
        if status != 200 {
            return false;
        }
        let Ok(op) = serde_json::from_slice::<Value>(&data) else {
            return false;
        };
        let state = op.get("state").and_then(Value::as_str).unwrap_or("");
        let op_runs = op
            .pointer("/retained/runs")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let Some(next_str) = op.pointer("/schedule/next_at").and_then(Value::as_str) else {
            return false;
        };
        let Ok(next_at) = next_str.parse::<Timestamp>() else {
            return false;
        };
        got_runs = op_runs;
        op_runs > runs && state == "waiting" && next_at > clock_now(h)
    });
    assert!(
        ok,
        "the due wait never read after the return to wait for a later read (runs={got_runs}, want > {runs})"
    );
    got_runs
}

fn assert_not_judged_launchd(table: &str) {
    for line in table.lines() {
        if !line.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 4 {
            continue;
        }
        let check = cols[1];
        let verdict = cols[2];
        if check.contains("launchd")
            || check.contains("before any client")
            || check.contains("named the service")
        {
            assert_eq!(
                verdict, "not judged",
                "launchd judged for a daemon that is not its job: {line}"
            );
        }
    }
}

fn expect_drill_failure(drill_bin: &Path, plant: &str, obs: &Value, want: &str) {
    let dir = temp_dir("drill-plant-");
    let path = dir.path().join("obs.json");
    write_atomic(
        &path,
        serde_json::to_vec(obs).expect("encode obs").as_slice(),
        0o600,
        0o700,
    )
    .expect("write obs");
    let path_str = path.display().to_string();
    let out = run_drill(drill_bin, &["judge", &path_str]);
    assert!(
        !out.success(),
        "planted {plant:?} passed the verdict:\n{}",
        out.combined()
    );
    let matched = out.stdout.lines().any(|line| {
        if !line.starts_with('|') {
            return false;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        cols.len() >= 4
            && cols[2].eq_ignore_ascii_case("fail")
            && cols[1].contains("the drill's due wait")
            && cols[3].contains(want)
    });
    assert!(
        matched,
        "planted {plant:?} did not fail with {want:?}:\n{}",
        out.combined()
    );
    eprintln!("planted {plant:?} fails as it should ({want})");
}

fn planted(drill_bin: &Path, obs: &Value) {
    let wait = snapshot_wait(obs.get("before").expect("before"));
    let wait_id = wait.get("id").and_then(Value::as_str).expect("wait.id");
    let before_now: Timestamp = obs
        .pointer("/before/daemon_now")
        .and_then(Value::as_str)
        .expect("before.daemon_now")
        .parse()
        .expect("parse before.daemon_now");
    let journal = obs
        .get("journal")
        .and_then(Value::as_array)
        .expect("obs.journal");
    let away_to = {
        let mut recorded: Vec<(i64, Timestamp)> = journal
            .iter()
            .filter(|e| {
                let kind = e.get("kind").and_then(Value::as_str).unwrap_or("");
                let intent = e.get("intent").and_then(Value::as_str).unwrap_or("");
                !(kind == "scheduled" || kind == "next_read" || intent == "next-read")
            })
            .filter_map(|e| {
                let seq = e.get("seq").and_then(Value::as_i64)?;
                let at = e
                    .get("at")
                    .and_then(Value::as_str)?
                    .parse::<Timestamp>()
                    .ok()?;
                Some((seq, at))
            })
            .collect();
        recorded.sort_by_key(|(seq, _)| *seq);
        let mut prev = before_now;
        let mut best_gap = SignedDuration::ZERO;
        let mut best_to = before_now;
        for (_, at) in recorded {
            let gap = at.duration_since(prev);
            if gap > best_gap {
                best_gap = gap;
                best_to = at;
            }
            if at > prev {
                prev = at;
            }
        }
        best_to
    };
    let first = journal
        .iter()
        .position(|e| {
            let is_op = e.get("operation").and_then(Value::as_str) == Some(wait_id);
            let is_result = e.get("kind").and_then(Value::as_str) == Some("effect_result")
                || e.get("kind").and_then(Value::as_str) == Some("result")
                || e.get("intent").and_then(Value::as_str) == Some("result")
                || (e.get("kind").and_then(Value::as_str) == Some("state")
                    && e.get("state").and_then(Value::as_str) == Some("succeeded"));
            let at = e
                .get("at")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Timestamp>().ok());
            is_op && is_result && at.is_some_and(|t| t >= away_to)
        })
        .unwrap_or_else(|| panic!("no result of the due wait after the return to plant a bug in"));

    let mut twice = obs.clone();
    let mut j_twice = journal[..=first].to_vec();
    j_twice.extend_from_slice(&journal[first..]);
    twice["journal"] = Value::Array(j_twice);
    expect_drill_failure(drill_bin, "ran twice", &twice, "ran 2 times");

    let mut begun = first;
    for i in (0..first).rev() {
        let e = &journal[i];
        if e.get("operation").and_then(Value::as_str) != Some(wait_id) {
            continue;
        }
        let kind = e.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "effect_result" || kind == "next_read" || kind == "scheduled" {
            break;
        }
        if kind == "effect_begun" {
            begun = i;
            break;
        }
    }
    assert_ne!(
        begun, first,
        "the run on the return has no effect_begun entry to plant a late start in"
    );

    let shift_secs = wait
        .get("every")
        .and_then(Value::as_str)
        .and_then(parse_go_duration_secs)
        .or_else(|| {
            wait.get("schedule")
                .and_then(|s| s.get("every"))
                .and_then(Value::as_str)
                .and_then(parse_go_duration_secs)
        })
        .unwrap_or(60);
    let shift = SignedDuration::from_secs(shift_secs);

    let mut j_late = journal.clone();
    for entry in &mut j_late[begun..] {
        if entry.get("operation").and_then(Value::as_str) == Some(wait_id)
            && let Some(at_s) = entry.get("at").and_then(Value::as_str)
            && let Ok(at) = at_s.parse::<Timestamp>()
        {
            let shifted = at.checked_add(shift).expect("shift timestamp");
            entry["at"] = Value::String(shifted.to_string());
        }
    }
    j_late.sort_by_key(|e| e.get("seq").and_then(Value::as_i64).unwrap_or(0));
    let mut late = obs.clone();
    late["journal"] = Value::Array(j_late);
    expect_drill_failure(drill_bin, "one interval late", &late, "one interval late");
}

fn parse_go_duration_secs(text: &str) -> Option<i64> {
    if let Some(m) = text.strip_suffix('m') {
        return m.parse::<i64>().ok().map(|v| v * 60);
    }
    if let Some(s) = text.strip_suffix('s') {
        return s.parse::<i64>().ok();
    }
    None
}

#[test]
fn test_the_service_boundary_drill_judges_a_sleep_on_the_harness() {
    let Some((h, drill_bin)) = drill_harness("drill-sleep") else {
        return;
    };
    let home = h.home.display().to_string();
    let before_out = run_drill(&drill_bin, &["-home", &home, "before", "sleep"]);
    assert!(before_out.success(), "before: {}", before_out.combined());
    eprintln!("before:\n{}", before_out.stdout);
    let before = load_drill_snapshot(&h, "sleep");
    let wait_key = before
        .get("wait_key")
        .and_then(Value::as_str)
        .expect("wait_key");
    let wait = snapshot_wait(&before);
    let mut runs = wait.get("runs").and_then(Value::as_i64).unwrap_or(0);
    if wait.get("state").and_then(Value::as_str) != Some("waiting")
        || wait
            .get("next_at")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        runs = wait_read(&h, wait_key, runs);
    }

    advance(&h, 3600, true);
    wait_read(&h, wait_key, runs);

    let after_out = run_drill(&drill_bin, &["-home", &home, "after", "sleep"]);
    assert!(
        after_out.success(),
        "the drill failed a daemon that recovered the sleep:\n{}",
        after_out.combined()
    );
    eprintln!("after:\n{}", after_out.stdout);
    assert_not_judged_launchd(&after_out.stdout);
    let obs = latest_drill_evidence_json(&h, "sleep");
    planted(&drill_bin, &obs);
}

#[test]
fn test_the_service_boundary_drill_judges_a_restart_on_the_harness() {
    let Some((mut h, drill_bin)) = drill_harness("drill-restart") else {
        return;
    };
    let home = h.home.display().to_string();
    let before_out = run_drill(&drill_bin, &["-home", &home, "before", "restart"]);
    assert!(before_out.success(), "before: {}", before_out.combined());
    let before = load_drill_snapshot(&h, "restart");
    let wait_key = before
        .get("wait_key")
        .and_then(Value::as_str)
        .expect("wait_key");
    let wait = snapshot_wait(&before);
    let mut runs = wait.get("runs").and_then(Value::as_i64).unwrap_or(0);
    if wait.get("state").and_then(Value::as_str) != Some("waiting") || wait.get("next_at").is_none()
    {
        runs = wait_read(&h, wait_key, runs);
    }

    h.restart_unattended("2026-11-11T10:00:00Z", "daemon.overdue");
    wait_read(&h, wait_key, runs);

    let after_out = run_drill(&drill_bin, &["-home", &home, "after", "restart"]);
    assert!(
        after_out.success(),
        "the drill failed a daemon that recovered the restart:\n{}",
        after_out.combined()
    );
    eprintln!("after:\n{}", after_out.stdout);
    assert_not_judged_launchd(&after_out.stdout);
    let obs = latest_drill_evidence_json(&h, "restart");
    planted(&drill_bin, &obs);
}

#[test]
fn test_the_service_boundary_drill_starts_a_wait_after_an_earlier_case_ended() {
    let Some((h, drill_bin)) = drill_harness("drill-reuse-after-end") else {
        return;
    };
    let home = h.home.display().to_string();
    let first_out = run_drill(&drill_bin, &["-home", &home, "before", "sleep"]);
    assert!(
        first_out.success(),
        "the first before half: {}",
        first_out.combined()
    );
    let first = load_drill_snapshot(&h, "sleep");
    let first_key = first
        .get("wait_key")
        .and_then(Value::as_str)
        .expect("first wait_key")
        .to_owned();

    let again_out = run_drill(&drill_bin, &["-home", &home, "before", "sleep"]);
    assert!(
        again_out.success(),
        "the second before half: {}",
        again_out.combined()
    );
    let again = load_drill_snapshot(&h, "sleep");
    assert_eq!(
        again.get("wait_key").and_then(Value::as_str),
        Some(first_key.as_str()),
        "a second before half did not reuse the running wait"
    );

    let after_out = run_drill(&drill_bin, &["-home", &home, "after", "sleep"]);
    assert!(
        !after_out.stderr.contains("no before snapshot"),
        "the after half failed unexpectedly: {}",
        after_out.combined()
    );

    for case in ["sleep", "logout", "restart"] {
        let b_out = run_drill(&drill_bin, &["-home", &home, "before", case]);
        assert!(
            b_out.success(),
            "the before half of {case} after an earlier case ended: {}",
            b_out.combined()
        );
        let next = load_drill_snapshot(&h, case);
        let next_key = next
            .get("wait_key")
            .and_then(Value::as_str)
            .expect("next wait_key");
        let wait = snapshot_wait(&next);
        assert!(
            next_key != first_key && wait.get("key").and_then(Value::as_str) == Some(next_key),
            "{case}: the wait {wait:?} under key {next_key:?}, after the first under {first_key:?}"
        );
        let a_out = run_drill(&drill_bin, &["-home", &home, "after", case]);
        assert!(
            !a_out.stderr.contains("no before snapshot"),
            "the after half of {case}: {}",
            a_out.combined()
        );
    }
}

// ---------------------------------------------------------------------------
// extensions_test.go (10 tests)
// ---------------------------------------------------------------------------

fn build_testconn_manifest(opts: &ConnOpts) -> (Value, Value) {
    let dir = workspace_root().join("tools/cmd/sw-testconn");
    let manifest_raw = std::fs::read_to_string(dir.join("manifest.json"))
        .expect("read tools/cmd/sw-testconn/manifest.json");
    let schemas_raw = std::fs::read_to_string(dir.join("schemas.json"))
        .expect("read tools/cmd/sw-testconn/schemas.json");
    let mut manifest: Value = serde_json::from_str(&manifest_raw).expect("parse manifest.json");
    let schemas: Value = serde_json::from_str(&schemas_raw).expect("parse schemas.json");
    if opts.timeout_seconds > 0
        && let Some(provides) = manifest.get_mut("provides").and_then(Value::as_array_mut)
    {
        for p in provides {
            p["timeout_seconds"] = json!(opts.timeout_seconds);
        }
    }
    manifest["requires"] = Value::Array(
        opts.requires
            .iter()
            .map(|cap| json!({"capability": cap}))
            .collect(),
    );
    if let Some(secrets) = &opts.secrets {
        manifest["secrets"] = Value::Array(secrets.iter().map(|s| json!(s)).collect());
    }
    if opts.in_flight > 0 {
        manifest["limits"] = json!({"in_flight": opts.in_flight});
    }
    (manifest, schemas)
}

fn install_connector(c: &mut Connector, o: &mut Options) {
    // Build/locate the Rust `sw-testconn` binary as requested.
    let _testconn_bin = testconn_binary().expect("build sw-testconn");
    let (manifest, schemas) = build_testconn_manifest(&c.loaded);
    let served = match &c.served {
        Some(opts) => build_testconn_manifest(opts).0,
        None => manifest.clone(),
    };
    let dir = format!(".config/somewhere/bundles/{TESTCONN_BUNDLE}/");
    o.files.insert(
        format!("{dir}manifest.json"),
        serde_json::to_string(&manifest).expect("encode manifest"),
    );
    o.files.insert(
        format!("{dir}schemas.json"),
        serde_json::to_string(&schemas).expect("encode schemas"),
    );
    let hold = Arc::new(temp_dir("testconn-"));
    let served_path = hold.path().join("served.json");
    write_atomic(
        &served_path,
        serde_json::to_vec(&served)
            .expect("encode served manifest")
            .as_slice(),
        0o600,
        0o700,
    )
    .expect("write served.json");
    let script_path = hold.path().join("connector.py");
    write_atomic(&script_path, TESTCONN_SCRIPT.as_bytes(), 0o600, 0o700)
        .expect("write connector.py");
    let wrapper = if c.mode == "reach-owner" {
        let rel =
            r#"$(printf %s "${PWD#"${PWD%/extensions/*}"/}" | sed 's|[^/][^/]*|..|g')/sw-api.sock"#;
        format!(
            "#!/bin/sh\nexec /usr/bin/python3 '{}' '{}' '{}' \"{rel}\"\n",
            script_path.display(),
            c.mode,
            served_path.display(),
        )
    } else {
        format!(
            "#!/bin/sh\nexec /usr/bin/python3 '{}' '{}' '{}' '{}'\n",
            script_path.display(),
            c.mode,
            served_path.display(),
            c.address,
        )
    };
    o.executables
        .insert(format!("{dir}connector"), wrapper.clone());
    let install = json!({
        "executable": "connector",
        "executable_sha256": sha256_hex(wrapper.as_bytes()),
        "trust": c.trust,
    });
    o.files.insert(
        format!("{dir}install.json"),
        serde_json::to_string(&install).expect("encode install.json"),
    );
    c._hold.push(hold);
}

fn bundle_harness(
    test_name: &str,
    connector: Option<&mut Connector>,
    clock: &str,
) -> Option<Harness> {
    let mut files = BTreeMap::new();
    files.insert(
        ".config/somewhere/harness-world.json".to_owned(),
        r#"{"test_bundles": true}"#.to_owned(),
    );
    let mut o = Options {
        config: BUNDLES_CONFIG.to_owned(),
        manual_clock: clock.to_owned(),
        files,
        ..Options::default()
    };
    if let Some(c) = connector {
        install_connector(c, &mut o);
    }
    Harness::try_start(test_name, o)
}

fn module_row(h: &Harness, bundle: &str) -> Option<Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/modules", None)
        .unwrap_or_else(|e| panic!("the modules View: {e}"));
    assert_eq!(
        status,
        200,
        "the modules View: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let view: Value = serde_json::from_slice(&data).expect("decode modules View");
    view.get("rows").and_then(Value::as_array).and_then(|rows| {
        rows.iter()
            .find(|r| r.get("bundle").and_then(Value::as_str) == Some(bundle))
            .cloned()
    })
}

fn change(h: &Harness, capability: &str, key: &str, bundle: &str) -> (Operation, Option<Value>) {
    let id = submit(h, key, capability, json!({"bundle": bundle}));
    let op = settled_within(h, &id, Duration::from_secs(20));
    (op, module_row(h, bundle))
}

fn descriptor(h: &Harness, capability: &str) -> Value {
    let path = format!("/v1/views/registry?capability={capability}");
    let (status, data) = h
        .do_request("GET", &path, None)
        .unwrap_or_else(|e| panic!("describe {capability}: {e}"));
    assert_eq!(
        status,
        200,
        "describe {capability}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let view: Value = serde_json::from_slice(&data).expect("decode registry");
    let rows = view
        .get("rows")
        .and_then(Value::as_array)
        .expect("registry rows");
    assert_eq!(
        rows.len(),
        1,
        "describe {capability}: {}",
        String::from_utf8_lossy(&data)
    );
    rows[0].clone()
}

fn envelope(h: &Harness, key: &str, capability: &str, arguments: Value) -> (u16, Vec<u8>) {
    let digest = digest_of(&arguments);
    let desc = descriptor(h, capability);
    let schema = desc.get("schema_in").and_then(Value::as_str).unwrap_or("");
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema,
        "authority": daemon_id(h),
        "arguments": arguments,
        "payload_digest": digest,
    });
    h.do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("POST /v1/intents {capability}: {e}"))
}

fn invoke(h: &Harness, key: &str, capability: &str, arguments: Value) -> String {
    let (status, data) = envelope(h, key, capability, arguments);
    assert_eq!(
        status,
        202,
        "{capability} {key}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let op: Operation = serde_json::from_slice(&data).expect("decode invoked Operation");
    op.id.as_str().to_owned()
}

fn reason_of(op: &Operation) -> String {
    op.result
        .get("error")
        .and_then(|e| e.get("reason"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn message_of(op: &Operation) -> String {
    op.result
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn machine_of(op: &Operation) -> Value {
    if let Some(m) = op.result.get("machine") {
        m.clone()
    } else {
        Value::Object(op.result.clone())
    }
}

fn refused_with(status: u16, data: &[u8], reason: &str) {
    let text = String::from_utf8_lossy(data);
    assert!(
        status >= 400 && text.contains(reason),
        "want a refusal {reason}: {status} {text}"
    );
}

fn bundles_ctrl(h: &Harness) -> Value {
    let (status, data) = h
        .control_do("GET", "/bundles", None)
        .unwrap_or_else(|e| panic!("GET /bundles: {e}"));
    assert_eq!(
        status,
        200,
        "/bundles: {status} {}",
        String::from_utf8_lossy(&data)
    );
    serde_json::from_slice(&data).expect("decode /bundles")
}

#[test]
fn test_a_compiled_capabilitys_timeout_bounds_its_handler() {
    let Some(h) = bundle_harness("ext-compiled-timeout", None, "") else {
        return;
    };
    let (op, row) = change(
        &h,
        "kernel.module.start.v1",
        "start-transport",
        TRANSPORT_BUNDLE,
    );
    assert!(
        op.state == OperationState::Succeeded
            && row
                .as_ref()
                .and_then(|r| r.get("state"))
                .and_then(Value::as_str)
                == Some("ready"),
        "start: {:?} {row:?}",
        op.state
    );
    let began = monotonic_elapsed();
    let slow_id = invoke(
        &h,
        "fetch-slow",
        FETCH_CAP,
        json!({"url": "http://status.test/"}),
    );
    let slow = settled_within(&h, &slow_id, Duration::from_secs(10));
    let waited = monotonic_elapsed().saturating_sub(began);
    assert!(
        slow.state == OperationState::Failed
            && reason_of(&slow) == "SW_EXTENSION_TIMEOUT"
            && message_of(&slow).contains(TRANSPORT_BUNDLE)
            && waited >= Duration::from_secs(1)
            && waited <= Duration::from_secs(5),
        "the slow fetch: {:?} {} {:?} after {waited:?}",
        slow.state,
        reason_of(&slow),
        message_of(&slow)
    );
    let fast_id = invoke(
        &h,
        "fetch-fast",
        FETCH_CAP,
        json!({"url": "http://status.test/"}),
    );
    let fast = settled_within(&h, &fast_id, Duration::from_secs(10));
    assert_eq!(
        fast.state,
        OperationState::Succeeded,
        "the fast fetch: {:?} {}",
        fast.state,
        reason_of(&fast)
    );
}

#[test]
fn test_a_wedged_compiled_handler_releases_its_worker_at_the_timeout() {
    let Some(h) = bundle_harness("ext-wedged-handler", None, "") else {
        return;
    };
    let (op, _) = change(
        &h,
        "kernel.module.start.v1",
        "start-transport",
        TRANSPORT_BUNDLE,
    );
    assert_eq!(op.state, OperationState::Succeeded, "start: {:?}", op.state);

    let fetch = |key: &str| {
        let id = invoke(&h, key, FETCH_CAP, json!({"url": "http://status.test/"}));
        settled_within(&h, &id, Duration::from_secs(10))
    };

    let mut wedged = Vec::new();
    for i in 0..2 {
        let began = monotonic_elapsed();
        let op = fetch(&format!("fetch-wedged-{i}"));
        let took = monotonic_elapsed().saturating_sub(began);
        assert!(
            op.state == OperationState::Failed
                && reason_of(&op) == "SW_EXTENSION_TIMEOUT"
                && took <= Duration::from_secs(4),
            "wedged fetch {i}: {:?} {} after {took:?}",
            op.state,
            reason_of(&op)
        );
        wedged.push(op.id.as_str().to_owned());
        if i == 0 {
            let fast = fetch("fetch-fast-0");
            assert_eq!(
                fast.state,
                OperationState::Succeeded,
                "the worker was held: {:?} {}",
                fast.state,
                reason_of(&fast)
            );
        }
    }
    let busy = fetch("fetch-refused");
    assert!(
        busy.state == OperationState::Failed && reason_of(&busy) == "SW_EXTENSION_BUSY",
        "past the detached bound: {:?} {}",
        busy.state,
        reason_of(&busy)
    );
    let (status, data) = h
        .control_do("POST", "/bundles/release", None)
        .unwrap_or_else(|e| panic!("release: {e}"));
    assert_eq!(
        status,
        200,
        "release: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let mut late = Vec::new();
    wait_for_every(Duration::from_secs(5), Duration::from_millis(20), || {
        late = bundles_ctrl(&h)
            .get("late")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        late.len() == 2
    });
    let heard = format!("{late:?}");
    assert!(
        late.len() == 2 && heard.contains(&wedged[0]) && heard.contains(&wedged[1]),
        "late answers {late:?}, wedged {wedged:?}"
    );
    for id in &wedged {
        let op = operation_by_id(&h, id);
        assert_eq!(
            reason_of(&op),
            "SW_EXTENSION_TIMEOUT",
            "a late answer replaced the timeout of {id}: {}",
            reason_of(&op)
        );
    }
    let again = fetch("fetch-again");
    assert_eq!(
        again.state,
        OperationState::Succeeded,
        "after the detached runs returned: {:?} {}",
        again.state,
        reason_of(&again)
    );
}

#[test]
fn test_a_draining_module_is_started_again_then_drained_after_a_restart() {
    let Some(mut h) = bundle_harness("ext-draining-restart", None, "2026-11-05T09:00:00Z") else {
        return;
    };
    for b in [TRANSPORT_BUNDLE, PROBE_BUNDLE] {
        let (op, row) = change(&h, "kernel.module.start.v1", &format!("start-{b}"), b);
        assert!(
            op.state == OperationState::Succeeded
                && row
                    .as_ref()
                    .and_then(|r| r.get("state"))
                    .and_then(Value::as_str)
                    == Some("ready"),
            "start {b}: {:?} {row:?}",
            op.state
        );
    }
    let read = bundles_ctrl(&h);
    assert!(
        read.get("spawned").and_then(Value::as_f64) == Some(1.0)
            && read.get("running").and_then(Value::as_bool) == Some(true),
        "the probe's process: {read:?}"
    );
    let arguments = json!({"url": "http://status.test/"});
    let probe = invoke(&h, "probe-1", PROBE_CAP, arguments.clone());
    let pinned = operation_by_id(&h, &probe).pinned;
    let (_, row) = change(&h, "kernel.module.drain.v1", "drain-probe", PROBE_BUNDLE);
    let row = row.expect("probe row after drain");
    let in_flight = row
        .get("in_flight")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        row.get("state").and_then(Value::as_str) == Some("draining")
            && in_flight.len() == 1
            && in_flight[0].as_str() == Some(probe.as_str()),
        "drain: {row:?}"
    );

    h.kill();
    h.restart();
    let (status, data) = envelope(&h, "probe-before", PROBE_CAP, arguments.clone());
    refused_with(status, &data, "SW_MODULE_DRAINING");
    let mut restored_row = None;
    wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        restored_row = module_row(&h, PROBE_BUNDLE);
        restored_row
            .as_ref()
            .and_then(|r| r.get("generation"))
            .and_then(Value::as_f64)
            == Some(3.0)
    });
    let restored_row = restored_row.expect("restored probe row");
    let restore_id = restored_row
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let restore = operation_by_id(&h, restore_id);
    assert!(
        restore.state == OperationState::Succeeded
            && restore
                .intent
                .key
                .as_str()
                .starts_with(&format!("restore-{PROBE_BUNDLE}-"))
            && restored_row.get("state").and_then(Value::as_str) == Some("draining"),
        "after the restart: {:?} {}, row {restored_row:?}",
        restore.state,
        restore.intent.key.as_str()
    );
    let read = bundles_ctrl(&h);
    assert!(
        read.get("spawned").and_then(Value::as_f64) == Some(1.0)
            && read.get("running").and_then(Value::as_bool) == Some(true),
        "the restored probe's process: {read:?}"
    );
    let (status, data) = envelope(&h, "probe-after", PROBE_CAP, arguments);
    refused_with(status, &data, "SW_MODULE_DRAINING");
    advance(&h, 61, false);
    let done = settled_within(&h, &probe, Duration::from_secs(10));
    assert!(
        done.state == OperationState::Succeeded
            && serde_json::to_string(&done.pinned).ok() == serde_json::to_string(&pinned).ok(),
        "the probe in flight across the restart: {:?} {}, pinned {:?}",
        done.state,
        reason_of(&done),
        done.pinned
    );
    let (op, row) = change(&h, "kernel.module.stop.v1", "stop-probe", PROBE_BUNDLE);
    assert!(
        op.state == OperationState::Succeeded
            && row
                .as_ref()
                .and_then(|r| r.get("state"))
                .and_then(Value::as_str)
                == Some("stopped")
            && bundles_ctrl(&h).get("running").and_then(Value::as_bool) == Some(false),
        "the stop after the drain: {:?} {row:?}",
        op.state
    );
}

#[test]
fn test_the_subprocess_host_starts_invokes_and_pauses_the_test_connector() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let srv = StatusServer::start();
    let mut c = Connector {
        mode: "serve",
        loaded: ConnOpts {
            requires: vec![FETCH_CAP],
            ..ConnOpts::default()
        },
        address: srv.addr.clone(),
        ..Connector::default()
    };
    let Some(h) = bundle_harness("ext-subprocess-host", Some(&mut c), "") else {
        return;
    };
    let _ = change(
        &h,
        "kernel.module.start.v1",
        "start-transport",
        TRANSPORT_BUNDLE,
    );
    let (op, row) = change(
        &h,
        "kernel.module.start.v1",
        "start-connector",
        TESTCONN_BUNDLE,
    );
    let row = row.expect("connector row");
    assert!(
        op.state == OperationState::Succeeded
            && row.get("state").and_then(Value::as_str) == Some("ready")
            && row.get("host").and_then(Value::as_str) == Some("subprocess")
            && row
                .pointer("/isolation/enforcement")
                .and_then(Value::as_str)
                == Some("partial")
            && row.pointer("/isolation/trust").and_then(Value::as_str) == Some("trusted"),
        "the started connector: {:?} {} {row:?}",
        op.state,
        message_of(&op)
    );
    let probe = descriptor(&h, TESTCONN_PROBE);
    assert!(
        probe.get("host").and_then(Value::as_str) == Some("subprocess")
            && probe.get("bundle").and_then(Value::as_str)
                == Some(&format!("{TESTCONN_BUNDLE}@{TESTCONN_VERSION}")),
        "the descriptor: {probe:?}"
    );
    for step in ["drain", "stop", "uninstall"] {
        let (op, _) = change(
            &h,
            &format!("kernel.module.{step}.v1"),
            &format!("{step}-transport"),
            TRANSPORT_BUNDLE,
        );
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "{step} the transport: {:?} {}",
            op.state,
            message_of(&op)
        );
    }
    let id = invoke(
        &h,
        "android-probe-subprocess",
        TESTCONN_PROBE,
        json!({"url": TESTCONN_PERMITTED, "expect_status": 200}),
    );
    let accepted = operation_by_id(&h, &id);
    let mut paused = None;
    wait_for_every(Duration::from_secs(5), Duration::from_millis(20), || {
        let cur = operation_by_id(&h, &id);
        let is_waiting = cur.state == OperationState::Waiting;
        paused = Some(cur);
        is_waiting
    });
    let paused = paused.expect("paused operation");
    let waiting = serde_json::to_string(&paused.waiting).unwrap_or_default();
    assert!(
        paused.state == OperationState::Waiting
            && waiting.contains(&format!("capability:{FETCH_CAP}:ready"))
            && waiting.contains(&format!("requires {FETCH_CAP}, which is not ready")),
        "the probe without its transport: {:?} {waiting}",
        paused.state
    );
    let _ = change(
        &h,
        "kernel.module.start.v1",
        "start-transport-again",
        TRANSPORT_BUNDLE,
    );
    let settled = settled_within(&h, &id, Duration::from_secs(10));
    assert!(
        settled.state == OperationState::Succeeded
            && serde_json::to_string(&settled.pinned).ok()
                == serde_json::to_string(&accepted.pinned).ok(),
        "the settled probe: {:?} {}, pinned {:?} and {:?}",
        settled.state,
        message_of(&settled),
        settled.pinned,
        accepted.pinned
    );
    let machine = machine_of(&settled);
    let page = status_page();
    let status = machine.get("status").and_then(Value::as_i64).unwrap_or(0);
    let matched = machine
        .get("matched")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let head = machine
        .pointer("/body/head")
        .and_then(Value::as_str)
        .unwrap_or("");
    let tail = machine
        .pointer("/body/tail")
        .and_then(Value::as_str)
        .unwrap_or("");
    let omitted = machine
        .pointer("/body/omitted_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let artifact = machine
        .pointer("/body/artifact")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        status == 200
            && matched
            && !artifact.is_empty()
            && omitted == page.len() - head.len() - tail.len()
            && page.starts_with(head)
            && page.ends_with(tail),
        "the probe's result: {machine:?}"
    );
    eprintln!(
        "the probe answered {status}; {omitted} of {} bytes kept in {artifact}",
        page.len()
    );
}

#[test]
fn test_a_connector_that_crashes_stalls_floods_or_exits_in_hello_fails_only_its_own_operations() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let srv = StatusServer::start();
    let arguments = json!({"url": TESTCONN_PERMITTED});
    let start = |h: &Harness| {
        change(
            h,
            "kernel.module.start.v1",
            "start-connector",
            TESTCONN_BUNDLE,
        )
    };

    // killed
    {
        let mut c = Connector {
            mode: "killed",
            address: srv.addr.clone(),
            ..Connector::default()
        };
        let Some(h) = bundle_harness("ext-conn-killed", Some(&mut c), "") else {
            return;
        };
        let (started, _) = start(&h);
        let id = invoke(
            &h,
            "android-probe-killed",
            TESTCONN_PROBE,
            arguments.clone(),
        );
        let died = settled_within(&h, &id, Duration::from_secs(10));
        assert!(
            died.state == OperationState::Failed
                && reason_of(&died) == "SW_EXTENSION_EXITED"
                && message_of(&died).contains("signal: killed"),
            "the killed invocation: {:?} {} {:?}",
            died.state,
            reason_of(&died),
            message_of(&died)
        );
        let mut row = None;
        wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
            row = module_row(&h, TESTCONN_BUNDLE);
            row.as_ref()
                .and_then(|r| r.get("state"))
                .and_then(Value::as_str)
                == Some("ready")
                && row
                    .as_ref()
                    .and_then(|r| r.get("operation"))
                    .and_then(Value::as_str)
                    != Some(started.id.as_str())
        });
        let row = row.expect("restarted row");
        let restart = operation_by_id(
            &h,
            row.get("operation").and_then(Value::as_str).unwrap_or(""),
        );
        assert!(
            row.get("state").and_then(Value::as_str) == Some("ready")
                && restart.intent.key.as_str() == format!("restart-{}", started.id.as_str()),
            "after the kill: {row:?}, {}",
            restart.intent.key.as_str()
        );
        let (status, data) = h
            .do_request(
                "GET",
                &format!("/v1/operations/{}", started.id.as_str()),
                None,
            )
            .unwrap_or_else(|e| panic!("daemon after kill: {e}"));
        assert_eq!(
            status,
            200,
            "the daemon after the kill: {status} {}",
            String::from_utf8_lossy(&data)
        );
    }

    // silent
    {
        let mut c = Connector {
            mode: "silent",
            loaded: ConnOpts {
                timeout_seconds: 1,
                ..ConnOpts::default()
            },
            address: srv.addr.clone(),
            ..Connector::default()
        };
        let Some(h) = bundle_harness("ext-conn-silent", Some(&mut c), "") else {
            return;
        };
        let _ = start(&h);
        let id = invoke(
            &h,
            "android-probe-silent",
            TESTCONN_PROBE,
            arguments.clone(),
        );
        let timed_out = settled_within(&h, &id, Duration::from_secs(10));
        assert!(
            timed_out.state == OperationState::Failed
                && reason_of(&timed_out) == "SW_EXTENSION_TIMEOUT",
            "the silent invocation: {:?} {}",
            timed_out.state,
            reason_of(&timed_out)
        );
        let row = module_row(&h, TESTCONN_BUNDLE).expect("silent row");
        assert_eq!(
            row.get("state").and_then(Value::as_str),
            Some("ready"),
            "the silent connector's module: {row:?}"
        );
    }

    // flood
    {
        let mut c = Connector {
            mode: "flood",
            address: srv.addr.clone(),
            ..Connector::default()
        };
        let Some(h) = bundle_harness("ext-conn-flood", Some(&mut c), "") else {
            return;
        };
        let (started, _) = start(&h);
        let id = invoke(&h, "android-probe-flood", TESTCONN_PROBE, arguments);
        let flooded = settled_within(&h, &id, Duration::from_secs(10));
        assert!(
            flooded.state == OperationState::Failed
                && reason_of(&flooded) == "SW_EXTENSION_PROTOCOL",
            "the flood: {:?} {} {:?}",
            flooded.state,
            reason_of(&flooded),
            message_of(&flooded)
        );
        let mut exited = None;
        wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
            let row = module_row(&h, TESTCONN_BUNDLE);
            if row
                .as_ref()
                .and_then(|r| r.get("operation"))
                .and_then(Value::as_str)
                == Some(started.id.as_str())
            {
                return false;
            }
            exited = row;
            true
        });
        let exited = exited.expect("exited row after flood");
        let stop = operation_by_id(
            &h,
            exited
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        assert!(
            stop.intent.key.as_str().starts_with("exited-")
                || stop.intent.key.as_str().starts_with("restart-"),
            "after the flood: {exited:?}, {}",
            stop.intent.key.as_str()
        );
    }

    // exit-in-hello
    {
        let mut c = Connector {
            mode: "exit-in-hello",
            address: srv.addr.clone(),
            ..Connector::default()
        };
        let Some(h) = bundle_harness("ext-conn-exit-hello", Some(&mut c), "") else {
            return;
        };
        let (op, row) = start(&h);
        let row = row.expect("exit-in-hello row");
        let detail = row.get("detail").and_then(Value::as_str).unwrap_or("");
        assert!(
            op.state == OperationState::Failed
                && row.get("state").and_then(Value::as_str) == Some("failed")
                && detail.contains("exit status 3")
                && detail.contains(
                    "unwound session, process, stderr, stdout, stdin, executable copy, working directory"
                ),
            "exit during hello: {:?} {row:?}",
            op.state
        );
    }

    // untrusted
    {
        let mut c = Connector {
            mode: "serve",
            trust: "untrusted",
            address: srv.addr.clone(),
            ..Connector::default()
        };
        let Some(h) = bundle_harness("ext-conn-untrusted", Some(&mut c), "") else {
            return;
        };
        let row = module_row(&h, TESTCONN_BUNDLE).expect("untrusted boot_failure row");
        let caps = row
            .get("capabilities")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            row.get("boot_failure").and_then(Value::as_bool) == Some(true)
                && row.get("state").and_then(Value::as_str) == Some("failed")
                && row.get("reason").and_then(Value::as_str) == Some("SW_EXTENSION_INSTALL")
                && caps.is_empty(),
            "an unsigned untrusted bundle must appear only as a failed boot_failure with no capabilities: {row:?}"
        );
        let mut text = String::new();
        assert!(
            wait_for_every(Duration::from_secs(10), Duration::from_millis(100), || {
                text = std::fs::read_to_string(&h.log).unwrap_or_default();
                text.contains("names no signer")
            }),
            "the log never said the untrusted bundle names no signer:\n{text}"
        );
    }
}

#[test]
fn test_a_slow_connector_holds_only_its_modules_places_and_the_control_routes_keep_answering() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let srv = StatusServer::start();
    let mut c = Connector {
        mode: "silent",
        loaded: ConnOpts {
            timeout_seconds: 3,
            in_flight: 2,
            ..ConnOpts::default()
        },
        address: srv.addr.clone(),
        ..Connector::default()
    };
    let Some(h) = bundle_harness("ext-slow-places", Some(&mut c), "") else {
        return;
    };
    let (op, _) = change(
        &h,
        "kernel.module.start.v1",
        "start-connector",
        TESTCONN_BUNDLE,
    );
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "start: {:?} {}",
        op.state,
        message_of(&op)
    );

    let mut ids = Vec::new();
    for i in 0..3 {
        let id = invoke(
            &h,
            &format!("android-probe-slow-{i}"),
            TESTCONN_PROBE,
            json!({"url": TESTCONN_PERMITTED}),
        );
        ids.push(id.clone());
        if i < 2 {
            let needle = format!("forge-testconn: holds {id}");
            let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
                std::fs::read_to_string(&h.log)
                    .unwrap_or_default()
                    .contains(&needle)
            });
            assert!(
                ok,
                "the connector never took invocation {i}: {:?} {}",
                operation_by_id(&h, &id).state,
                reason_of(&operation_by_id(&h, &id))
            );
        }
    }

    let began = monotonic_elapsed();
    for route in [
        "/v1/views/modules",
        "/v1/views/registry?domain=testconn",
        "/v1/views/machines",
    ] {
        let (status, body) = h
            .do_request("GET", route, None)
            .unwrap_or_else(|e| panic!("{route}: {e}"));
        assert_eq!(
            status,
            200,
            "{route} while the connector hangs: {status} {}",
            String::from_utf8_lossy(&body)
        );
    }
    let elapsed = monotonic_elapsed().saturating_sub(began);
    assert!(
        elapsed <= Duration::from_secs(2),
        "the routes took {elapsed:?} while the connector hung"
    );

    for (i, id) in ids.iter().enumerate() {
        let op = settled_within(&h, id, Duration::from_secs(10));
        let reason = reason_of(&op);
        let ended = settled_at(&h, id);
        let accepted_ms = Timestamp::from_millisecond(op.accepted_at.as_millisecond())
            .expect("truncate accepted_at");
        let dur = ended.duration_since(accepted_ms);
        assert!(
            dur >= SignedDuration::from_secs(3),
            "an invocation ended before its timeout: {i} {:?} {reason}, {dur:?} after it was accepted",
            op.state
        );
        assert!(
            reason == "SW_EXTENSION_TIMEOUT" || (i == 2 && reason == "SW_EXTENSION_BUSY"),
            "invocation {i}: {:?} {reason} {:?}",
            op.state,
            message_of(&op)
        );
    }

    let first_accepted =
        Timestamp::from_millisecond(operation_by_id(&h, &ids[0]).accepted_at.as_millisecond())
            .expect("truncate first accepted_at");
    let before = first_accepted
        .checked_add(SignedDuration::from_secs(3))
        .expect("add 3s");
    let held = held_before(&h, before);
    assert_eq!(
        held,
        vec![ids[0].clone(), ids[1].clone()],
        "before the first invocation's timeout the connector held {held:?}, not {:?}",
        &ids[..2]
    );
}

fn held_before(h: &Harness, before: Timestamp) -> Vec<String> {
    let log = std::fs::read_to_string(&h.log).unwrap_or_default();
    let mut held = Vec::new();
    for line in log.lines() {
        let Some((_, rest)) = line.split_once("forge-testconn: holds ") else {
            continue;
        };
        let stamp = line.split(' ').next().unwrap_or("");
        let at: Timestamp = stamp
            .parse()
            .unwrap_or_else(|e| panic!("a log line without its stamp: {line:?}: {e}"));
        let id = rest.split(' ').next().unwrap_or("");
        if at < before {
            held.push(id.to_owned());
        }
    }
    held
}

fn settled_at(h: &Harness, id: &str) -> Timestamp {
    for e in journal(h, id) {
        if e.get("kind").and_then(Value::as_str) == Some("settled")
            && let Some(at_s) = e.get("at").and_then(Value::as_str)
            && let Ok(at) = at_s.parse::<Timestamp>()
        {
            return at;
        }
    }
    panic!("the journal of {id} has no settled entry");
}

#[test]
fn test_a_bundle_that_names_a_secret_is_never_offered_and_hello_checks_the_manifest() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let srv = StatusServer::start();
    let mut c_secret = Connector {
        mode: "serve",
        loaded: ConnOpts {
            secrets: Some(vec!["accounts:test-token"]),
            ..ConnOpts::default()
        },
        address: srv.addr.clone(),
        ..Connector::default()
    };
    let Some(none) = bundle_harness("ext-secret-refused", Some(&mut c_secret), "") else {
        return;
    };
    let row = module_row(&none, TESTCONN_BUNDLE).expect("secret boot_failure row");
    let caps = row
        .get("capabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        row.get("boot_failure").and_then(Value::as_bool) == Some(true)
            && row.get("state").and_then(Value::as_str) == Some("failed")
            && row.get("reason").and_then(Value::as_str) == Some("SW_MANIFEST_SECRET")
            && caps.is_empty(),
        "a bundle that names a secret must appear only as a failed boot_failure with no capabilities: {row:?}"
    );

    let mut c_other = Connector {
        mode: "serve",
        loaded: ConnOpts {
            timeout_seconds: 5,
            ..ConnOpts::default()
        },
        served: Some(ConnOpts::default()),
        address: srv.addr.clone(),
        ..Connector::default()
    };
    let Some(other) = bundle_harness("ext-hello-manifest", Some(&mut c_other), "") else {
        return;
    };
    let (op, row) = change(
        &other,
        "kernel.module.start.v1",
        "start-connector",
        TESTCONN_BUNDLE,
    );
    let row = row.expect("other manifest row");
    let detail = row.get("detail").and_then(Value::as_str).unwrap_or("");
    assert!(
        reason_of(&op) == "SW_EXTENSION_HELLO" && detail.contains("not the manifest's"),
        "another manifest: {} {row:?}",
        reason_of(&op)
    );
}

#[test]
fn test_an_executable_replaced_after_install_does_not_start() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let srv = StatusServer::start();
    let mut c = Connector {
        mode: "serve",
        address: srv.addr.clone(),
        ..Connector::default()
    };
    let Some(h) = bundle_harness("ext-replaced-exe", Some(&mut c), "") else {
        return;
    };
    let marker_dir = temp_dir("replaced-marker-");
    let marker = marker_dir.path().join("ran");
    let path = h
        .home
        .join(".config/somewhere/bundles")
        .join(TESTCONN_BUNDLE)
        .join("connector");
    let original = std::fs::read_to_string(&path).expect("read original connector");
    let replaced = original.replacen(
        "#!/bin/sh\n",
        &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        1,
    );
    write_atomic(&path, replaced.as_bytes(), 0o700, 0o700).expect("write replaced connector");

    let (op, _) = change(
        &h,
        "kernel.module.start.v1",
        "start-replaced",
        TESTCONN_BUNDLE,
    );
    assert!(
        op.state == OperationState::Failed
            && reason_of(&op) == "SW_EXTENSION_DIGEST"
            && message_of(&op).contains(&format!(
                "not the install record's {}",
                sha256_hex(original.as_bytes())
            )),
        "the replaced executable's start: {:?} {} {:?}",
        op.state,
        reason_of(&op),
        message_of(&op)
    );
    assert!(!marker.exists(), "the replaced executable ran");
}

#[test]
fn test_a_bundle_is_not_the_owner_at_the_socket() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let mut c = Connector {
        mode: "reach-owner",
        ..Connector::default()
    };
    let Some(h) = bundle_harness("ext-reach-owner", Some(&mut c), "") else {
        return;
    };
    let (op, row) = change(
        &h,
        "kernel.module.start.v1",
        "start-connector",
        TESTCONN_BUNDLE,
    );
    let row = row.expect("reach-owner row");
    #[cfg(target_os = "linux")]
    let (confinement, refused) = ("bwrap", "no such file or directory");
    #[cfg(target_os = "macos")]
    let (confinement, refused) = ("sandbox-exec", "operation not permitted");
    assert!(
        op.state == OperationState::Succeeded
            && row
                .pointer("/isolation/confinement")
                .and_then(Value::as_str)
                == Some(confinement),
        "the start: {:?} {} {row:?}",
        op.state,
        message_of(&op)
    );
    let id = invoke(
        &h,
        "reach-owner",
        TESTCONN_PROBE,
        json!({"url": TESTCONN_PERMITTED}),
    );
    let reach = settled_within(&h, &id, Duration::from_secs(10));
    assert!(
        reach.state == OperationState::Failed
            && reason_of(&reach) == "TESTCONN_FETCH"
            && message_of(&reach).contains(refused),
        "the bundle reached the socket: {:?} {} {:?}",
        reach.state,
        reason_of(&reach),
        message_of(&reach)
    );
}

#[test]
fn test_the_confirm_ask_is_answered_and_in_a_second_call_cancelled() {
    if require_binary(ENV_SWD_HARNESS).is_none() {
        return;
    }
    let srv = StatusServer::start();
    let mut c = Connector {
        mode: "serve",
        address: srv.addr.clone(),
        ..Connector::default()
    };
    let Some(h) = bundle_harness("ext-confirm-ask", Some(&mut c), "") else {
        return;
    };
    let intents = temp_dir("ext-confirm-");
    let call = |args: &[&str]| -> Value {
        let mut full = vec!["mcp", "call"];
        full.extend_from_slice(args);
        let r = run_cli(&h, intents.path(), &full);
        serde_json::from_str(&r.stdout)
            .unwrap_or_else(|e| panic!("forge mcp call {args:?}: {e} {}", r.combined()))
    };

    let started = call(&[
        "kernel.module.start.v1",
        r#"{"bundle":"forge-test-connector"}"#,
    ]);
    let started_op = started
        .pointer("/_meta/dev.fairlycertain.somewhere~1operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        started.get("isError").and_then(Value::as_bool) != Some(true)
            && operation_by_id(&h, started_op).intent.principal.as_deref()
                == Some(daemon_id(&h).as_str()),
        "the owner's start: {started:?}"
    );

    let probe_args = format!(r#"{{"url":"{TESTCONN_PERMITTED}"}}"#);
    let probe = call(&[TESTCONN_PROBE, &probe_args]);
    let probe_sc = serde_json::to_string(probe.get("structuredContent").unwrap_or(&Value::Null))
        .unwrap_or_default();
    assert!(
        probe.get("isError").and_then(Value::as_bool) != Some(true)
            && probe_sc.contains("\"status\":200"),
        "the probe through the export: {probe:?}"
    );
    let preview: String = probe_sc.chars().take(80).collect();
    eprintln!("forge mcp call {TESTCONN_PROBE} answered {preview}");

    let asked = |key: &str| -> String {
        let id = invoke(
            &h,
            key,
            TESTCONN_CONFIRM,
            json!({"url": TESTCONN_PERMITTED}),
        );
        let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
            decision_rows(&h)
                .iter()
                .any(|r| r.get("operation").and_then(Value::as_str) == Some(id.as_str()))
        });
        assert!(
            ok,
            "the confirm {key} never waited in the decisions queue: {:?}",
            operation_by_id(&h, &id)
        );
        id
    };

    let first = asked("confirm-1");
    answer_interaction(&h, &first, "attempt-1");
    let answered = settled_within(&h, &first, Duration::from_secs(10));
    let answered_machine = serde_json::to_string(&machine_of(&answered)).unwrap_or_default();
    assert!(
        answered.state == OperationState::Succeeded && answered_machine.contains("\"status\":200"),
        "the answered confirm: {:?} {:?}",
        answered.state,
        answered.result
    );

    let second = asked("confirm-2");
    let r = run_cli(&h, intents.path(), &["operation", "cancel", &second]);
    assert!(r.success(), "cancel: {}", r.combined());
    let cancelled = settled_within(&h, &second, Duration::from_secs(10));
    assert_eq!(
        cancelled.state,
        OperationState::Cancelled,
        "the cancelled confirm: {:?} {}",
        cancelled.state,
        reason_of(&cancelled)
    );
    let ok = wait_for_every(Duration::from_secs(5), Duration::from_millis(50), || {
        let log = std::fs::read_to_string(&h.log).unwrap_or_default();
        log.contains("ended cancelled") && log.contains("nothing was fetched")
    });
    assert!(
        ok,
        "the connector did not say the cancelled ask fetched nothing"
    );
}
