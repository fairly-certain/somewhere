//! Core gate integration tests against `swd-harness` and the Rust `somewhere` CLI.
//!
//! Ported from `tools/internal/gates/`:
//! - `gates_test.go` (3 tests)
//! - `accounts_test.go` (1 test)
//! - `asks_test.go` (1 test)
//! - `machines_test.go` (2 tests)
//! - `vpn_test.go` (1 test)
//! - `docker_bundle_test.go` (1 test)
//! - `restore_test.go` (1 test)
//! - `schedules_test.go` (4 tests)
//! - `streams_test.go` (1 test)

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_client_core::json_digest;
use sw_contract::{
    AwsSession, AwsState, CONTRACT_VERSION, ErrorCode, Fleet, HostStatus, InteractionKind,
    InteractionPlace, InteractionSecretPath, Operation, OperationState, OwnershipRow,
    OwnershipStanding,
};
use sw_gates::cli::{
    CliOutput, cli_binary, cli_env, ensure_gate_config, run_binary, run_cli, workspace_root,
};
use sw_gates::harness::{
    ENV_DOCKER_BUNDLE, ENV_SWD_HARNESS, Harness, Options, assert_elf_stripped, optimised_forged,
    require_binary, short_dir,
};
use sw_gates::runtime::{FakeRuntime, RuntimeMachine};
use sw_gates::wait::{wait_for, wait_for_every, wait_until};
use sw_names::{
    AWS_LOGIN_V1, KERNEL_DAEMON_ESTABLISH_V1, KERNEL_OPERATION_TRIGGER_V1, MACHINE_CHECKPOINT_V1,
    MACHINE_START_V1, PIPELINES_OBSERVE_V1, VPN_PROFILE_DELETE_V1, VPN_PROFILE_UPSERT_V1,
};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, build_command, kill_group};
use sw_tools_core::time::monotonic_elapsed;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinSet;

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

/// Configures the harness with one fake instance, `apple`, holding `int-9313` running.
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

const ID_A: &str = "face0000000000000000000000000078";
const ID_B: &str = "f4206205b8809cada8674d6693efba21";

fn machines_config(r: &FakeRuntime) -> String {
    format!(
        "fleet:\n  local_name: gate\ninstances:\n  - id: local\n    kind: firecracker\n    configuration:\n      socket: {}\n      imported_machine_ids: [{ID_A}, {ID_B}]\n",
        r.socket.display()
    )
}

fn aws_config(credentials: &Path) -> String {
    format!(
        "fleet:\n  local_name: gate\naws:\n  profile: gate\n  region: eu-west-1\n  credentials_file: {}\n  login_command: [\"true\"]\n",
        credentials.display()
    )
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

fn digest_of(value: &Value) -> String {
    json_digest(value.to_string()).unwrap_or_else(|e| panic!("digest {value}: {e}"))
}

fn schema_in(h: &Harness, capability: &str) -> String {
    let binary =
        require_binary(ENV_SWD_HARNESS).unwrap_or_else(|| panic!("{ENV_SWD_HARNESS} is unset"));
    let env = vec![("HOME".to_owned(), h.home.display().to_string())];
    let config = h.config.display().to_string();
    let out = run_binary(
        &binary,
        None,
        &env,
        &["--print-registry", "--config", &config],
        None,
        None,
    );
    assert!(
        out.success(),
        "--print-registry: {:?}\n{}",
        out.err_message(),
        out.stderr
    );
    let parsed: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("--print-registry: {e}\n{}", out.stdout));
    let rows = parsed
        .get("rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("--print-registry missing rows: {}", out.stdout));
    for row in rows {
        if row.get("capability").and_then(Value::as_str) == Some(capability)
            && let Some(schema) = row.get("schema_in").and_then(Value::as_str)
        {
            return schema.to_owned();
        }
    }
    panic!("--print-registry lists no {capability}: {}", out.stdout);
}

fn kernel_schema_digest(capability: &str) -> String {
    let doc = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{capability}/in"),
        "capability": capability,
        "type": "object",
        "properties": {},
        "required": [],
    });
    digest_of(&doc)
}

fn intent_body(h: &Harness, key: &str, capability: &str, arguments: Value) -> Value {
    let digest = digest_of(&arguments);
    json!({
        "contract_version": CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema_in(h, capability),
        "authority": daemon_id(h),
        "arguments": arguments,
        "payload_digest": digest,
    })
}

fn submit(h: &Harness, key: &str, capability: &str, arguments: Value) -> String {
    let body = intent_body(h, key, capability, arguments);
    let (status, data) = h
        .do_request("POST", "/v1/intents", Some(&body))
        .unwrap_or_else(|e| panic!("submit {capability}: {e}"));
    assert_eq!(
        status,
        202,
        "submit {capability}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    operation_id(&data)
}

fn operation_id(data: &[u8]) -> String {
    let op: Operation = serde_json::from_slice(data)
        .unwrap_or_else(|e| panic!("not an Operation: {e}\n{}", String::from_utf8_lossy(data)));
    op.id.to_string()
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
    let ok = wait_for_every(timeout, Duration::from_millis(20), || {
        let current = operation_by_id(h, id);
        let done = !unsettled(current.state);
        op = Some(current);
        done
    });
    let op = op.unwrap_or_else(|| panic!("{id} never read"));
    assert!(ok, "{id} never settled: {op:?}");
    op
}

fn settled(h: &Harness, id: &str) -> OperationState {
    settled_within(h, id, Duration::from_secs(10)).state
}

fn by_key(h: &Harness, key: &str) -> Operation {
    let mut last_status = 0u16;
    let mut last_body = String::new();
    let mut last_err = String::new();
    let mut op = None;
    let ok = wait_for_every(
        Duration::from_secs(20),
        Duration::from_millis(20),
        || match h.do_request("GET", &format!("/v1/intents/{key}"), None) {
            Ok((status, data)) => {
                last_status = status;
                last_body = String::from_utf8_lossy(&data).into_owned();
                last_err.clear();
                if status == 200
                    && let Ok(parsed) = serde_json::from_slice::<Operation>(&data)
                    && !unsettled(parsed.state)
                {
                    op = Some(parsed);
                    return true;
                }
                false
            }
            Err(e) => {
                last_err = e;
                false
            }
        },
    );
    assert!(
        ok,
        "{key} did not settle: {last_status} {last_err} {last_body}"
    );
    op.unwrap_or_else(|| panic!("{key} settled without operation"))
}

fn waiting_on(h: &Harness, key: &str) -> Operation {
    let mut last_status = 0u16;
    let mut last_body = String::new();
    let mut last_err = String::new();
    let mut op = None;
    let ok = wait_for_every(
        Duration::from_secs(10),
        Duration::from_millis(20),
        || match h.do_request("GET", &format!("/v1/intents/{key}"), None) {
            Ok((status, data)) => {
                last_status = status;
                last_body = String::from_utf8_lossy(&data).into_owned();
                last_err.clear();
                if status == 200
                    && let Ok(parsed) = serde_json::from_slice::<Operation>(&data)
                    && parsed.state == OperationState::Waiting
                {
                    op = Some(parsed);
                    return true;
                }
                false
            }
            Err(e) => {
                last_err = e;
                false
            }
        },
    );
    assert!(
        ok,
        "{key} never waited: {last_status} {last_err} {last_body}"
    );
    op.unwrap_or_else(|| panic!("{key} waited without operation"))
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
    let view: Value = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "the decisions View: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    });
    view.get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn unaccounted(h: &Harness) -> Vec<String> {
    let (status, data) = h
        .do_request("GET", "/v1/views/ownership", None)
        .unwrap_or_else(|e| panic!("ownership View: {e}"));
    assert_eq!(
        status,
        200,
        "ownership View: {status} {}",
        String::from_utf8_lossy(&data)
    );
    #[derive(Deserialize)]
    struct OwnershipView {
        #[serde(default)]
        rows: Vec<OwnershipRow>,
    }
    let view: OwnershipView = serde_json::from_slice(&data)
        .unwrap_or_else(|e| panic!("ownership View: {e}\n{}", String::from_utf8_lossy(&data)));
    view.rows
        .into_iter()
        .filter(|row| row.standing == OwnershipStanding::Unaccounted)
        .map(|row| row.resource)
        .collect()
}

fn fleet_once_read(h: &Harness) -> Fleet {
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut last_err = None;
    let mut last_out = String::new();
    let mut last_stderr = String::new();
    let mut fleet = None;
    // A running machine on the fake Firecracker runtime triggers the 15 s idle busy probe
    // (families/machines/src/idle/probe.rs PROBE_TIMEOUT) before inventory.observe.v1 returns.
    let ok = wait_for_every(Duration::from_secs(25), Duration::from_millis(20), || {
        let r = run_cli(h, intents.path(), &["fleet", "-o", "json"]);
        last_err = r.err_message();
        last_out.clone_from(&r.stdout);
        last_stderr.clone_from(&r.stderr);
        if !r.success() {
            return false;
        }
        let parsed: Fleet = serde_json::from_str(&r.stdout)
            .unwrap_or_else(|e| panic!("parse fleet JSON: {e}\n{}", r.stdout));
        let read = !parsed.hosts.is_empty()
            && parsed
                .hosts
                .iter()
                .all(|host| host.status != HostStatus::Empty);
        if read {
            fleet = Some(parsed);
        }
        read
    });
    assert!(
        ok,
        "no read of the host arrived: {last_err:?}\n{last_out}\n{last_stderr}"
    );
    fleet.unwrap_or_else(|| panic!("fleet not populated"))
}

fn adopt_unaccounted(h: &Harness) {
    fleet_once_read(h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    for machine in unaccounted(h) {
        let key = format!("adopt-{}", machine.replace('/', "-"));
        let r = run_cli(
            h,
            intents.path(),
            &["fleet", "adopt", &machine, "--key", &key],
        );
        assert!(
            r.success(),
            "adopt {machine}: {:?}\n{}\n{}",
            r.err_message(),
            r.stdout,
            r.stderr
        );
    }
}

fn act(
    h: &Harness,
    intents: &Path,
    action: &str,
    machine: &str,
    key: &str,
    extra: &[&str],
) -> (Operation, CliOutput) {
    let mut args = vec!["fleet", action, machine, "--key", key, "-o", "json"];
    args.extend_from_slice(extra);
    let r = run_cli(h, intents, &args);
    assert!(
        r.success(),
        "{action} {machine}: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    let op: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("{action} {machine}: {e}\n{}", r.stdout));
    (op, r)
}

fn child_id(op: &Operation, stage: &str) -> String {
    for child in &op.children {
        if child.key == stage
            && let Some(id) = &child.id
        {
            return id.to_string();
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

fn advance(h: &Harness, seconds: i64) {
    let body = json!({"seconds": seconds});
    let (status, data) = h
        .control_do("POST", "/clock/advance", Some(&body))
        .unwrap_or_else(|e| panic!("advance clock: {e}"));
    assert_eq!(
        status,
        200,
        "advance the clock: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

#[derive(Debug, Clone, Deserialize)]
struct NotificationRow {
    #[serde(default)]
    rule: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    previous: Option<Value>,
    #[serde(default)]
    current: Value,
    #[serde(default)]
    alert: bool,
    #[serde(default)]
    alerted_at: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    refetch: Option<RefetchRef>,
}

#[derive(Debug, Clone, Deserialize)]
struct RefetchRef {
    view: String,
}

fn notifications(h: &Harness) -> Vec<NotificationRow> {
    let (status, data) = h
        .do_request("GET", "/v1/views/notifications", None)
        .unwrap_or_else(|e| panic!("GET /v1/views/notifications: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/views/notifications: {status} {}",
        String::from_utf8_lossy(&data)
    );
    #[derive(Deserialize)]
    struct View {
        #[serde(default)]
        rows: Vec<NotificationRow>,
    }
    let view: View = serde_json::from_slice(&data).unwrap_or_else(|e| {
        panic!(
            "GET /v1/views/notifications decode: {e}\n{}",
            String::from_utf8_lossy(&data)
        )
    });
    view.rows
}

fn pipeline_rows(rows: &[NotificationRow]) -> Vec<NotificationRow> {
    rows.iter()
        .filter(|row| row.subject.starts_with("gitlab:"))
        .cloned()
        .collect()
}

fn told(rows: &[NotificationRow]) -> Vec<String> {
    rows.iter()
        .filter(|row| row.alert)
        .map(|row| format!("{}@{}", row.subject, row.alerted_at))
        .collect()
}

fn set_pipelines(h: &Harness, rows: &[Value]) {
    let body = json!({"pipelines": rows});
    let (status, data) = h
        .control_do("POST", "/pipelines", Some(&body))
        .unwrap_or_else(|e| panic!("set the pipelines: {e}"));
    assert_eq!(
        status,
        200,
        "set the pipelines: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn pipeline_entry(id: i64, git_ref: &str, status: &str) -> Value {
    json!({
        "provider": "gitlab",
        "project": "development/frontend/frontend",
        "pipeline": id,
        "ref": git_ref,
        "status": status,
    })
}

fn reads(h: &Harness, id: &str, runs: i64) -> Operation {
    let mut op = None;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        let current = operation_by_id(h, id);
        let done = current.retained.as_ref().is_some_and(|r| r.runs >= runs)
            && current.state == OperationState::Waiting;
        op = Some(current);
        done
    });
    let op = op.unwrap_or_else(|| panic!("{id} never fetched"));
    assert!(ok, "{id} never read {runs} times: {:?}", op.retained);
    op
}

fn trigger(h: &Harness, id: &str, key: &str) -> u16 {
    let arguments = json!({});
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "capability": KERNEL_OPERATION_TRIGGER_V1,
        "key": key,
        "arguments": arguments,
        "authority": daemon_id(h),
        "payload_digest": digest,
        "schema": kernel_schema_digest(KERNEL_OPERATION_TRIGGER_V1),
    });
    let (status, data) = h
        .do_request("POST", &format!("/v1/operations/{id}/intents"), Some(&body))
        .unwrap_or_else(|e| panic!("trigger {key}: {e}"));
    assert!(
        status < 300,
        "trigger {key}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    status
}

fn seal_of(h: &Harness, id: &str) -> serde_json::Map<String, Value> {
    let (status, data) = h
        .do_request("GET", &format!("/v1/operations/{id}"), None)
        .unwrap_or_else(|e| panic!("GET /v1/operations/{id}: {e}"));
    assert_eq!(
        status,
        200,
        "GET /v1/operations/{id}: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let op: Operation = serde_json::from_slice(&data)
        .unwrap_or_else(|e| panic!("GET /v1/operations/{id} decode: {e}"));
    op.result
        .get("sealed")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(|| panic!("{id} carries no seal: {}", String::from_utf8_lossy(&data)))
}

fn establish(h: &Harness, transfer: &str, key: &str, arguments: Value) -> (u16, Vec<u8>) {
    let digest = digest_of(&arguments);
    let body = json!({
        "contract_version": CONTRACT_VERSION,
        "capability": KERNEL_DAEMON_ESTABLISH_V1,
        "key": key,
        "arguments": arguments,
        "authority": daemon_id(h),
        "payload_digest": digest,
        "schema": kernel_schema_digest(KERNEL_DAEMON_ESTABLISH_V1),
    });
    h.do_request(
        "POST",
        &format!("/v1/operations/{transfer}/intents"),
        Some(&body),
    )
    .unwrap_or_else(|e| panic!("establish {key}: {e}"))
}

fn append_log(h: &Harness, machine: &str, component: &str, lines: &[&str]) {
    let body = json!({
        "machine": machine,
        "component": component,
        "lines": lines,
    });
    let (status, data) = h
        .control_do("POST", "/output", Some(&body))
        .unwrap_or_else(|e| panic!("append log: {e}"));
    assert_eq!(
        status,
        200,
        "the control socket appended no lines: {status} {}",
        String::from_utf8_lossy(&data)
    );
}

fn recorded_docker_body(name: &str) -> String {
    let path = workspace_root()
        .join("providers")
        .join("compute")
        .join("docker")
        .join("testdata")
        .join("engine")
        .join(format!("{name}.json"));
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let exchange: Value =
        serde_json::from_slice(&data).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    exchange
        .pointer("/response/body")
        .map(Value::to_string)
        .unwrap_or_else(|| panic!("{}: missing response.body", path.display()))
}

struct FakeDockerEngine {
    socket: std::path::PathBuf,
    served: Arc<Mutex<Vec<String>>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
    runtime: Option<tokio::runtime::Runtime>,
    _dir: TempDir,
}

impl FakeDockerEngine {
    fn start() -> Self {
        let dir = short_dir("fe").unwrap_or_else(|e| panic!("{e}"));
        let socket = dir.path().join("e.sock");
        let version = Arc::new(recorded_docker_body("version"));
        let listing = Arc::new(recorded_docker_body("containers-ours"));
        let inspect = Arc::new(recorded_docker_body("inspect-running"));
        let served = Arc::new(Mutex::new(Vec::new()));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("build fake docker runtime: {e}"));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        {
            let _guard = rt.enter();
            let listener = tokio::net::UnixListener::bind(&socket)
                .unwrap_or_else(|e| panic!("bind {}: {e}", socket.display()));
            let state = (version, listing, inspect, Arc::clone(&served));
            let app = Router::new()
                .route("/version", get(docker_version))
                .route("/v1.56/containers/json", get(docker_containers))
                .route("/v1.56/containers/{id}/json", get(docker_inspect))
                .fallback(docker_not_found)
                .with_state(state);
            tasks.spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.changed().await;
                    })
                    .await;
            });
        }
        Self {
            socket,
            served,
            shutdown_tx,
            tasks,
            runtime: Some(rt),
            _dir: dir,
        }
    }

    fn served_list(&self) -> Vec<String> {
        self.served.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for FakeDockerEngine {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.tasks.abort_all();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

type DockerState = (
    Arc<String>,
    Arc<String>,
    Arc<String>,
    Arc<Mutex<Vec<String>>>,
);

fn docker_response(status: StatusCode, body: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert("api-version", HeaderValue::from_static("1.56"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (status, headers, body).into_response()
}

async fn docker_version(State((version, _, _, served)): State<DockerState>) -> Response {
    if let Ok(mut guard) = served.lock() {
        guard.push("GET /version".to_owned());
    }
    docker_response(StatusCode::OK, (*version).clone())
}

async fn docker_containers(State((_, listing, _, served)): State<DockerState>) -> Response {
    if let Ok(mut guard) = served.lock() {
        guard.push("GET /v1.56/containers/json".to_owned());
    }
    docker_response(StatusCode::OK, (*listing).clone())
}

async fn docker_inspect(
    State((_, _, inspect, served)): State<DockerState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Ok(mut guard) = served.lock() {
        guard.push(format!("GET /v1.56/containers/{id}/json"));
    }
    docker_response(StatusCode::OK, (*inspect).clone())
}

async fn docker_not_found(
    State((_, _, _, served)): State<DockerState>,
    uri: axum::http::Uri,
) -> Response {
    let path = uri.path();
    if let Ok(mut guard) = served.lock() {
        guard.push(format!("GET {path}"));
    }
    docker_response(
        StatusCode::NOT_FOUND,
        format!(r#"{{"message": "the fake engine serves no {path}"}}"#),
    )
}

// ============================================================================
// Ported from tools/internal/gates/gates_test.go (3 tests)
// ============================================================================

#[test]
fn test_forge_daemon_status_names_the_rust_daemon() {
    let Some(h) = Harness::try_start(
        "test_forge_daemon_status_names_the_rust_daemon",
        Options {
            config: FAKE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let daemon = daemon_id(&h);
    let bin = cli_binary().unwrap_or_else(|e| panic!("build somewhere CLI: {e}"));
    let env = cli_env(&h.home, &h.socket, None, None);
    let out = run_binary(
        &bin,
        None,
        &env,
        &["daemon", "status", "-o", "json"],
        None,
        None,
    );
    assert!(
        out.success(),
        "somewhere daemon status: {:?}\n{}",
        out.err_message(),
        out.stderr
    );
    #[derive(Debug, Deserialize)]
    struct DaemonStatus {
        daemon: String,
        build: String,
        epoch: i64,
    }
    let status: DaemonStatus = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("somewhere daemon status -o json: {e}\n{}", out.stdout));
    assert!(
        status.daemon == daemon && status.epoch == 1 && status.build.starts_with("swd "),
        "somewhere daemon status read {status:?}"
    );
}

#[test]
fn test_forged_rust_optimised_binary_reports_its_build_and_registry() {
    let Some((forged, profile)) = optimised_forged() else {
        return;
    };
    if profile != "dev" {
        assert_elf_stripped(&forged);
    }
    let version_out = run_binary(&forged, None, &[], &["--version"], None, None);
    assert!(
        version_out.success(),
        "--version: {:?}\n{}",
        version_out.err_message(),
        version_out.stderr
    );
    let version: BTreeMap<String, String> = serde_json::from_str(&version_out.stdout)
        .unwrap_or_else(|e| panic!("--version: {e}\n{}", version_out.stdout));
    assert!(
        version.get("command").map(String::as_str) == Some("swd")
            && version.get("implementation").map(String::as_str) == Some("rust")
            && version.get("activation").is_some_and(|s| !s.is_empty()),
        "--version printed {version:?}"
    );

    let tmp_home = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let env = vec![("HOME".to_owned(), tmp_home.path().display().to_string())];
    let reg_out = run_binary(&forged, None, &env, &["--print-registry"], None, None);
    assert!(
        reg_out.success(),
        "--print-registry: {:?}\n{}",
        reg_out.err_message(),
        reg_out.stderr
    );
    #[derive(Deserialize)]
    struct Registry {
        rows: Vec<RegistryRow>,
    }
    #[derive(Deserialize)]
    struct RegistryRow {
        capability: String,
        instance: String,
    }
    let registry: Registry = serde_json::from_str(&reg_out.stdout)
        .unwrap_or_else(|e| panic!("--print-registry: {e}\n{}", reg_out.stdout));
    let mut by_instance: HashMap<String, Vec<String>> = HashMap::new();
    for row in registry.rows {
        by_instance
            .entry(row.instance)
            .or_default()
            .push(row.capability);
    }

    let want_adapters: BTreeMap<&str, &[&str]> = BTreeMap::from([
        (
            "access",
            &["access.grant.v1", "access.observe.v1", "access.revoke.v1"][..],
        ),
        (
            "accounts",
            &[
                "accounts.observe.v1",
                "accounts.set.v1",
                "aws.login.v1",
                "aws.session.observe.v1",
                "aws.sync.v1",
                "gcloud.login.v1",
                "secrets.check.v1",
                "secrets.sync.v1",
            ][..],
        ),
        (
            "apple-proxy",
            &[
                "machine.proxy.install.v1",
                "machine.proxy.poll.v1",
                "machine.proxy.status.v1",
                "machine.proxy.uninstall.v1",
            ][..],
        ),
        ("claims", &["claims.assert.v1", "claims.retract.v1"][..]),
        (
            "compute",
            &[
                "artifacts.materialize.v1",
                "artifacts.publish.v1",
                "artifacts.retire.v1",
                "compute.advise.v1",
                "offload.capture-artifacts.v1",
                "offload.cleanup.v1",
                "offload.run.v1",
                "placement.apply.v1",
                "placement.plan.v1",
                "placement.release.v1",
                "providers.observe.v1",
            ][..],
        ),
        (
            "federation",
            &[
                "kernel.daemon.enroll.v1",
                "kernel.daemon.quarantine.v1",
                "kernel.daemon.revoke.v1",
                "kernel.delegation.proxy.v1",
            ][..],
        ),
        (
            "gitlab-mirrors",
            &["gitlab.mirror.refresh.v1", "mirror.serve.v1"][..],
        ),
        (
            "host-artifacts",
            &[
                "artifacts.fetch.v1",
                "artifacts.serve.v1",
                "artifacts.status.v1",
            ][..],
        ),
        (
            "host-bases",
            &[
                "machine.base.history.v1",
                "machine.base.select.v1",
                "machine.base.status.v1",
            ][..],
        ),
        (
            "host-gateway",
            &["gateway.start.v1", "gateway.status.v1", "gateway.stop.v1"][..],
        ),
        (
            "host-setup",
            &["host.setup.apply.v1", "host.setup.check.v1"][..],
        ),
        (
            "hostdir",
            &[
                "guest.upgrade.v1",
                "inventory.observe.v1",
                "inventory.poll.v1",
                "machine.adopt.v1",
                "machine.detach.v1",
                "machine.enroll.v1",
                "machine.exec.v1",
                "machine.forward.v1",
                "machine.reap.v1",
                "machine.recipe.run.v1",
                "machine.resize.v1",
                "machine.service.ensure.v1",
                "machine.service.inspect.v1",
                "machine.service.ready.v1",
                "machine.service.stop.v1",
                "machine.transfer.plan.v1",
                "machine.transfer.resume.v1",
                "machine.transfer.v1",
                "machine.url.v1",
                "workspace.capsule.v1",
                "workspace.eval.v1",
                "workspace.git.observe.v1",
                "workspace.git.poll.v1",
                "workspace.list.v1",
                "workspace.outline.v1",
                "workspace.patch.v1",
                "workspace.read.v1",
                "workspace.revert.v1",
                "workspace.run.v1",
                "workspace.search.v1",
                "workspace.sync.plan.v1",
                "workspace.sync.v1",
            ][..],
        ),
        (
            "ingress",
            &[
                "ingress.attach.v1",
                "ingress.bind.v1",
                "ingress.bindings.observe.v1",
                "ingress.bindings.sweep.v1",
                "ingress.detach.v1",
                "ingress.fork-share.undo.v1",
                "ingress.fork-share.v1",
                "ingress.grant.revoke.v1",
                "ingress.grant.v1",
                "ingress.grants.sweep.v1",
                "ingress.listeners.observe.v1",
                "ingress.observe.v1",
                "ingress.persona.clear.v1",
                "ingress.persona.set.v1",
                "ingress.personas.observe.v1",
                "ingress.pin.v1",
                "ingress.poll.v1",
                "ingress.rebind.v1",
                "ingress.revoke.v1",
                "ingress.share.v1",
                "ingress.shares.sweep.v1",
                "ingress.unbind.v1",
                "ingress.unpin.v1",
                "ingress.witness.v1",
            ][..],
        ),
        (
            "kernel",
            &["kernel.approval.save.v1", "kernel.delegation.grant.v1"][..],
        ),
        ("network", &["network.verify.v1"][..]),
        ("pipelines", &["pipelines.observe.v1"][..]),
        (
            "pools",
            &[
                "pool.borrow.v1",
                "pool.fill.read.v1",
                "pool.fill.v1",
                "pool.grants.read.v1",
                "pool.observe.v1",
                "pool.reset.v1",
                "pool.return.v1",
            ][..],
        ),
        (
            "secrets",
            &[
                "secrets.bind.v1",
                "secrets.bindings.observe.v1",
                "secrets.provider.delete.v1",
                "secrets.provider.items.v1",
                "secrets.provider.upsert.v1",
                "secrets.providers.observe.v1",
                "secrets.run.v1",
                "secrets.store.v1",
                "secrets.test.v1",
                "secrets.unbind.v1",
            ][..],
        ),
        (
            "swd",
            &[
                "bundle.sync.v1",
                "fleet.converge.v1",
                "host.contexts.observe.v1",
                "host.upgrade.v1",
                "kernel.module.upgrade.v1",
                "readiness.check.daemon.v1",
                "release.quarantine.v1",
                "updates.check.v1",
                "updates.client.register.v1",
                "updates.client.reload.v1",
                "updates.decision.snooze.v1",
                "updates.gc.v1",
            ][..],
        ),
        (
            "tickets",
            &["tickets.resolve.v1", "tickets.snapshots.observe.v1"][..],
        ),
        (
            "vpn",
            &[
                "vpn.gateway.reconcile.v1",
                "vpn.gateway.verify.v1",
                "vpn.observe.v1",
                "vpn.packs.observe.v1",
                "vpn.profile.connect.v1",
                "vpn.profile.delete.v1",
                "vpn.profile.disconnect.v1",
                "vpn.profile.log.v1",
                "vpn.profile.switch-default.v1",
                "vpn.profile.upsert.v1",
                "vpn.profiles.discover.v1",
                "vpn.profiles.observe.v1",
            ][..],
        ),
        (
            "work",
            &[
                "plan.apply.v1",
                "work.cleanup.v1",
                "work.cleanup.verify.v1",
                "work.continue.v1",
                "work.finish.v1",
                "work.plan.v1",
                "work.project.approve.v1",
                "work.start.v1",
            ][..],
        ),
    ]);

    assert_eq!(
        by_instance.len(),
        want_adapters.len(),
        "the registry with no instance configured: {by_instance:?}"
    );
    for (adapter, want) in want_adapters {
        let mut got = by_instance.get(adapter).cloned().unwrap_or_default();
        got.sort();
        let got_refs: Vec<&str> = got.iter().map(String::as_str).collect();
        assert_eq!(
            got_refs.as_slice(),
            want,
            "the registry adapter {adapter} with no instance configured: got {got:?}, want {want:?}"
        );
    }
}

#[test]
fn test_a_short_directory_leaves_room_for_the_deepest_socket_under_macoss_limit() {
    fn check_current_env() {
        let dir = short_dir("fg").unwrap_or_else(|e| panic!("{e}"));
        let api_sock = dir.path().join("api.sock");
        let deepest = dir
            .path()
            .join(".local")
            .join("state")
            .join("somewhere")
            .join("sw-api.sock");
        let parent = deepest
            .parent()
            .unwrap_or_else(|| panic!("missing parent of {}", deepest.display()));
        std::fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("create {}: {e}", parent.display()));
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(&deepest);
        #[cfg(not(unix))]
        let listener: std::io::Result<()> = Ok(());
        assert!(
            api_sock.as_os_str().len() < 100
                && deepest.as_os_str().len() <= 103
                && listener.is_ok(),
            "under TMPDIR {:?}: {}, {} bytes: {listener:?}",
            std::env::temp_dir(),
            deepest.display(),
            deepest.as_os_str().len()
        );
    }

    if std::env::var_os("SW_GATES_TMPDIR_SUBPROC").is_some() {
        check_current_env();
        return;
    }

    check_current_env();

    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
    for tmp in [
        std::env::temp_dir().display().to_string(),
        "/var/folders/dt/y1dn40lj5flb31vq7546v6v80000gn/T/".to_owned(),
    ] {
        let env = vec![
            ("TMPDIR".to_owned(), tmp.clone()),
            ("SW_GATES_TMPDIR_SUBPROC".to_owned(), "1".to_owned()),
        ];
        let out = run_binary(
            &exe,
            None,
            &env,
            &[
                "--exact",
                "test_a_short_directory_leaves_room_for_the_deepest_socket_under_macoss_limit",
            ],
            None,
            None,
        );
        assert!(
            out.success(),
            "under TMPDIR {tmp}: {:?}\n{}\n{}",
            out.err_message(),
            out.stdout,
            out.stderr
        );
    }
}

// ============================================================================
// Ported from tools/internal/gates/accounts_test.go (1 test)
// ============================================================================

#[test]
fn test_an_aws_login_request_names_its_account_and_purpose_and_expires_unanswered() {
    let dir = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let credentials = dir.path().join("credentials");
    let profile = "\
[gate]
aws_access_key_id = ASIAGATEEXAMPLE
aws_secret_access_key = gate-secret-key
aws_session_token = gate-session-token
expiration = 2026-11-07T08:00:00Z
";
    write_atomic(&credentials, profile.as_bytes(), 0o600, 0o700)
        .unwrap_or_else(|e| panic!("write credentials: {e}"));

    let Some(h) = Harness::try_start(
        "test_an_aws_login_request_names_its_account_and_purpose_and_expires_unanswered",
        Options {
            config: aws_config(&credentials),
            manual_clock: "2026-11-07T09:00:00Z".to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));

    let mut session = None;
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        let r = run_cli(&h, intents.path(), &["aws", "session", "-o", "json"]);
        let ready = r
            .err_message()
            .is_none_or(|e| !e.contains("SW_AWS_SESSION_UNCHECKED"));
        session = Some(r);
        ready
    });
    let session = session.unwrap_or_else(|| panic!("aws session never ran"));
    assert!(
        ok,
        "the aws View never held a read: {:?}\n{}",
        session.err_message(),
        session.stdout
    );
    let err_msg = session.err_message().unwrap_or_default();
    assert!(
        err_msg.contains("SW_AWS_SESSION_INVALID"),
        "forge aws session: {err_msg}\n{}\n{}",
        session.stdout,
        session.stderr
    );

    #[derive(Deserialize)]
    struct AwsView {
        rows: Vec<AwsViewRow>,
    }
    #[derive(Deserialize)]
    struct AwsViewRow {
        current: AwsSession,
    }
    let view: AwsView = serde_json::from_str(&session.stdout)
        .unwrap_or_else(|e| panic!("forge aws session -o json: {e}\n{}", session.stdout));
    assert_eq!(
        view.rows.len(),
        1,
        "forge aws session -o json rows: {}",
        session.stdout
    );
    let row = &view.rows[0].current;
    assert!(
        row.profile == "gate"
            && row.state == AwsState::Expired
            && row.expires_at.is_some()
            && row.problem.is_some(),
        "the aws View's row: {row:?}"
    );

    let login = submit(&h, "aws-login-1", AWS_LOGIN_V1, json!({}));
    let op = waiting_on(&h, "aws-login-1");
    let asked = op
        .interaction
        .as_ref()
        .unwrap_or_else(|| panic!("the login has no interaction: {op:?}"));
    assert!(
        asked.kind == InteractionKind::Mfa
            && asked.account.as_deref() == Some("aws")
            && asked.place == InteractionPlace::Terminal
            && asked.secret_path == InteractionSecretPath::StaysWithTool
            && asked.attempt == "attempt-1"
            && asked.purpose.contains("the session in gate is expired")
            && asked.purpose.contains("sw aws login"),
        "the login's interaction: {asked:?}"
    );
    let rows = decision_rows(&h);
    assert!(
        rows.len() == 1
            && rows[0].get("operation").and_then(Value::as_str) == Some(login.as_str())
            && rows[0].get("answer_key").and_then(Value::as_str) == Some("attempt-1"),
        "the decisions queue: {rows:?}"
    );

    advance(&h, 60);
    let again = waiting_on(&h, "aws-login-1");
    assert!(
        again
            .interaction
            .as_ref()
            .is_some_and(|i| i.attempt == "attempt-1"),
        "a check moved the attempt: {:?}",
        again.interaction
    );

    advance(&h, 15 * 60);
    assert_eq!(
        settled(&h, &login),
        OperationState::Failed,
        "the unanswered login did not end failed"
    );
    let ended = by_key(&h, "aws-login-1");
    let failure = ended
        .result
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("the expiry has no error: {:?}", ended.result));
    let timeout_code = serde_json::to_value(ErrorCode::Timeout)
        .unwrap_or_else(|e| panic!("encode ErrorCode::Timeout: {e}"));
    assert!(
        failure.get("code") == Some(&timeout_code)
            && failure.get("reason").and_then(Value::as_str) == Some("SW_INTERACTION_EXPIRED"),
        "the expiry: {:?}",
        ended.result
    );
    let rows = decision_rows(&h);
    assert!(rows.is_empty(), "the queue still lists {rows:?}");

    let wal = h.store.with_extension("db-wal");
    for path in [&h.store, &wal, &h.log] {
        let data = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("read {}: {e}", path.display()),
        };
        let text = String::from_utf8_lossy(&data);
        for secret in ["gate-secret-key", "gate-session-token", "ASIAGATEEXAMPLE"] {
            assert!(
                !text.contains(secret),
                "{} holds the session's {secret}",
                path.display()
            );
        }
    }
}

// ============================================================================
// Ported from tools/internal/gates/asks_test.go (1 test)
// ============================================================================

#[test]
fn test_a_wake_under_an_ask_waits_in_the_decisions_queue_and_an_always_answer_outlives_a_restart() {
    let Some(_) = require_binary(ENV_SWD_HARNESS) else {
        return;
    };
    let r = FakeRuntime::start(&[
        RuntimeMachine {
            id: ID_A.to_owned(),
            name: "int-9313".to_owned(),
            state: "stopped".to_owned(),
        },
        RuntimeMachine {
            id: ID_B.to_owned(),
            name: "int-9299".to_owned(),
            state: "running".to_owned(),
        },
    ]);
    let mut h = Harness::start(
        "test_a_wake_under_an_ask_waits_in_the_decisions_queue_and_an_always_answer_outlives_a_restart",
        Options {
            config: machines_config(&r),
            approvals: Some(String::new()),
            ..Options::default()
        },
    );
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fleet_once_read(&h);

    let asked = run_cli(
        &h,
        intents.path(),
        &[
            "fleet",
            "wake",
            "int-9313",
            "--key",
            "wake-1",
            "--no-wait",
            "-o",
            "json",
        ],
    );
    let op = waiting_on(&h, "wake-1");
    assert_eq!(
        r.starts(),
        0,
        "the wake ran before anyone answered: {asked:?}\n{}",
        asked.stderr
    );
    let rows = decision_rows(&h);
    assert!(
        rows.len() == 1
            && rows[0].get("operation").and_then(Value::as_str) == Some(op.id.as_str())
            && rows[0].get("answer_key").and_then(Value::as_str) == Some("attempt-1")
            && rows[0].get("action").and_then(Value::as_str) == Some(MACHINE_START_V1),
        "the decisions queue: {rows:?}"
    );
    let pattern = rows[0]
        .get("save_pattern")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(
        pattern.starts_with("machine.start.v1 for "),
        "the ask offers {pattern:?}"
    );

    let expected_subject = format!("attempt:{}/attempt-1", *op.id);
    let waiting = op
        .waiting
        .as_ref()
        .unwrap_or_else(|| panic!("the wait is missing: {op:?}"));
    assert!(
        waiting.subjects.len() == 1 && waiting.subjects[0].subject == expected_subject,
        "the wait {waiting:?}"
    );
    let wrong = run_cli(
        &h,
        intents.path(),
        &["operation", "answer", &op.id, "--attempt", "1", "--once"],
    );
    assert!(
        wrong
            .err_message()
            .is_some_and(|e| e.contains("SW_INTENT_ATTEMPT_KEY")),
        "an answer keyed 1: {:?}\n{}",
        wrong.err_message(),
        wrong.stderr
    );

    let follow_bin = cli_binary().unwrap_or_else(|e| panic!("build somewhere CLI: {e}"));
    ensure_gate_config(&h.home).unwrap_or_else(|e| panic!("{e}"));
    let follow_env = cli_env(&h.home, &h.socket, None, Some(intents.path()));
    let followed = run_binary(
        &follow_bin,
        None,
        &follow_env,
        &[
            "--context",
            "default",
            "fleet",
            "wake",
            "int-9313",
            "--key",
            "wake-1",
        ],
        None,
        Some(Duration::from_secs(10)),
    );
    let follow_err = followed.err_message().unwrap_or_default();
    assert!(
        follow_err.contains("SW_APPROVAL_REQUIRED")
            && follow_err.contains("attempt-1")
            && follow_err.contains("sw operation answer"),
        "the follow did not reach the ask: {follow_err}\n{}\n{}",
        followed.stdout,
        followed.stderr
    );

    let answered = run_cli(
        &h,
        intents.path(),
        &["operation", "answer", &op.id, "--always", "-o", "json"],
    );
    assert!(
        answered.success()
            && answered
                .stderr
                .contains(&format!("Saving the approval {pattern}")),
        "forge operation answer --always: {:?}\n{}\n{}",
        answered.err_message(),
        answered.stdout,
        answered.stderr
    );
    let settled = by_key(&h, "wake-1");
    assert!(
        settled.state == OperationState::Succeeded && r.starts() == 1,
        "the answered wake: {settled:?}, {} starts",
        r.starts()
    );
    let again = run_cli(
        &h,
        intents.path(),
        &["operation", "answer", &op.id, "--always"],
    );
    assert!(
        !again.success(),
        "a second answer to a settled ask was taken"
    );

    let file = h
        .config
        .parent()
        .unwrap_or_else(|| panic!("missing config parent"))
        .join("saved-approvals.yaml");
    let mut saved = String::new();
    let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
        saved = std::fs::read_to_string(&file).unwrap_or_default();
        saved.contains(r#"action: "machine.start.v1""#)
    });
    assert!(
        ok,
        "the approval never reached {}:\n{saved}",
        file.display()
    );
    let rows = decision_rows(&h);
    assert!(rows.is_empty(), "the queue still lists {rows:?}");

    h.restart();
    fleet_once_read(&h);
    let (woken, ran) = act(&h, intents.path(), "wake", "int-9313", "wake-2", &[]);
    assert!(
        woken.state == OperationState::Succeeded && decision_rows(&h).is_empty(),
        "the wake after the restart asked: {woken:?}\n{}",
        ran.stderr
    );
}

// ============================================================================
// Ported from tools/internal/gates/machines_test.go (2 tests)
// ============================================================================

#[test]
fn test_forged_serves_the_machines_and_wakes_by_intent() {
    let Some(_) = require_binary(ENV_SWD_HARNESS) else {
        return;
    };
    let r = FakeRuntime::start(&[
        RuntimeMachine {
            id: ID_A.to_owned(),
            name: "int-9313".to_owned(),
            state: "stopped".to_owned(),
        },
        RuntimeMachine {
            id: ID_B.to_owned(),
            name: "int-9299".to_owned(),
            state: "running".to_owned(),
        },
    ]);
    let h = Harness::start(
        "test_forged_serves_the_machines_and_wakes_by_intent",
        Options {
            config: machines_config(&r),
            ..Options::default()
        },
    );
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));

    let listed = fleet_once_read(&h);
    assert_eq!(listed.hosts.len(), 1, "fleet {listed:?}");
    let host = &listed.hosts[0];
    assert!(
        host.name == "gate"
            && host.local
            && host.status == HostStatus::Ok
            && host.machines.len() == 2
            && host.backend.as_deref() == Some("firecracker"),
        "this host {host:?}"
    );
    assert_eq!(
        unaccounted(&h),
        vec!["firecracker/int-9299".to_owned()],
        "the running machine this daemon never started is not the one unaccounted"
    );

    let out = run_cli(&h, intents.path(), &["fleet"]);
    assert!(
        out.success() && out.stdout.contains("running (unaccounted)"),
        "forge fleet does not mark the unaccounted machine: {:?}\n{}",
        out.err_message(),
        out.stdout
    );
    let (adopted, ran) = act(
        &h,
        intents.path(),
        "adopt",
        "int-9299",
        "adopt-int-9299",
        &[],
    );
    assert!(
        adopted.state == OperationState::Succeeded && r.starts() == 0 && r.state(ID_B) == "running",
        "adopt: {adopted:?}\n{}\n{}, {} starts, int-9299 {}",
        ran.stdout,
        ran.stderr,
        r.starts(),
        r.state(ID_B)
    );
    let out = run_cli(
        &h,
        intents.path(),
        &[
            "fleet",
            "adopt",
            "int-9299",
            "--key",
            "adopt-int-9299-again",
        ],
    );
    assert!(
        out.success()
            && out
                .stdout
                .contains("adopt int-9299 on gate: adopted, running"),
        "a second adoption: {:?}\n{}\n{}",
        out.err_message(),
        out.stdout,
        out.stderr
    );
    let remaining = unaccounted(&h);
    assert!(
        remaining.is_empty(),
        "the adopted machine is still unaccounted work: {remaining:?}"
    );

    let out = run_cli(
        &h,
        intents.path(),
        &[
            "fleet",
            "wake",
            "int-9313",
            "--host",
            "elsewhere",
            "-o",
            "json",
        ],
    );
    assert!(
        out.err_message().is_some_and(|e| e.contains("not a host")) && r.starts() == 0,
        "another host: {:?}",
        out.err_message()
    );
    let (woken, ran) = act(
        &h,
        intents.path(),
        "wake",
        "int-9313",
        "wake-int-9313",
        &["--host", "gate"],
    );
    assert!(
        woken.state == OperationState::Succeeded
            && woken.arguments.get("instance").and_then(Value::as_str) == Some("local")
            && r.starts() == 1,
        "a wake on this host: {woken:?}\n{}\n{}, {} starts",
        ran.stdout,
        ran.stderr,
        r.starts()
    );
    assert_eq!(
        r.state(ID_A),
        "running",
        "the runtime holds int-9313 {}",
        r.state(ID_A)
    );
}

#[test]
fn test_the_clis_wake_survives_a_killed_cli_and_a_killed_daemon() {
    let Some(_) = require_binary(ENV_SWD_HARNESS) else {
        return;
    };
    let r = FakeRuntime::start(&[
        RuntimeMachine {
            id: ID_A.to_owned(),
            name: "int-9313".to_owned(),
            state: "stopped".to_owned(),
        },
        RuntimeMachine {
            id: ID_B.to_owned(),
            name: "int-9314".to_owned(),
            state: "stopped".to_owned(),
        },
    ]);
    let (began_tx, began_rx) = mpsc::channel::<String>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let began_tx = Arc::new(Mutex::new(began_tx));
    r.on_start(move |id| {
        if let Ok(tx) = began_tx.lock() {
            let _ = tx.send(id.to_owned());
        }
        if let Ok(rx) = release_rx.lock() {
            let _ = rx.recv();
        }
    });

    let mut h = Harness::start(
        "test_the_clis_wake_survives_a_killed_cli_and_a_killed_daemon",
        Options {
            config: machines_config(&r),
            ..Options::default()
        },
    );
    let intents = h.home.join("intents");
    fleet_once_read(&h);

    let out = run_cli(&h, &intents, &["fleet", "--no-color"]);
    assert!(
        out.success()
            && out.stdout.contains("gate (this host): firecracker")
            && out.stdout.contains("0 running, 2 stopped")
            && out.stdout.contains("int-9313"),
        "forge fleet: {:?}\n{}",
        out.err_message(),
        out.stdout
    );
    let out = run_cli(&h, &intents, &["machine", "list", "-o", "json"]);
    #[derive(Deserialize)]
    struct ListedMachine {
        name: String,
        state: String,
    }
    let listed: Vec<ListedMachine> = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("forge machine list: {e}\n{}", out.stdout));
    assert!(
        out.success() && listed.len() == 2 && listed[0].name == "int-9313",
        "forge machine list: {:?}\n{}",
        out.err_message(),
        out.stdout
    );

    let cli_bin = cli_binary().unwrap_or_else(|e| panic!("build somewhere CLI: {e}"));
    ensure_gate_config(&h.home).unwrap_or_else(|e| panic!("{e}"));
    let env = cli_env(&h.home, &h.socket, None, Some(&intents));

    let key = "cli-test-wake-9313";
    let first = thread::scope(|s| {
        let (first_tx, first_rx) = mpsc::channel();
        let bin_1 = &cli_bin;
        let env_1 = &env;
        let handle_1 = s.spawn(move || {
            let out = run_binary(
                bin_1,
                None,
                env_1,
                &[
                    "--context",
                    "default",
                    "fleet",
                    "wake",
                    "int-9313",
                    "--key",
                    key,
                    "--no-wait",
                    "-o",
                    "json",
                ],
                None,
                None,
            );
            let _ = first_tx.send(out);
        });
        let id = began_rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("runtime never started int-9313"));
        assert_eq!(id, ID_A, "the runtime started {id}");
        h.kill();
        release_tx
            .send(())
            .unwrap_or_else(|e| panic!("release int-9313: {e}"));
        assert_eq!(r.starts(), 1, "starts before the restart");
        let first = first_rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("first command never returned"));
        let _ = handle_1.join();
        first
    });
    let accepted: Operation = serde_json::from_str(&first.stdout)
        .unwrap_or_else(|e| panic!("the first command: {e}\n{}\n{}", first.stdout, first.stderr));
    assert!(
        first.success() && !accepted.id.is_empty(),
        "the first command: {:?}\n{}\n{}",
        first.err_message(),
        first.stdout,
        first.stderr
    );
    eprintln!("first command: {}", first.stderr.trim());

    h.restart();
    fleet_once_read(&h);

    let (settled, again) = act(&h, &intents, "wake", "int-9313", key, &[]);
    eprintln!(
        "the same command again: {}; {} {} after {} restart(s)",
        again.stderr.trim(),
        *settled.id,
        settled.state,
        settled.restarts
    );
    assert!(
        settled.id == accepted.id
            && settled.state == OperationState::Succeeded
            && settled.restarts == 1
            && again
                .stderr
                .contains(&format!("Following {}", *accepted.id)),
        "the retry named {} {} after {} restarts, not the accepted {}",
        *settled.id,
        settled.state,
        settled.restarts,
        *accepted.id
    );
    assert_eq!(r.starts(), 1, "int-9313 was started {} times", r.starts());
    let (status, body) = h
        .do_request("GET", &format!("/v1/intents/{key}"), None)
        .unwrap_or_else(|e| panic!("GET /v1/intents/{key}: {e}"));
    let op: Operation = serde_json::from_slice(&body)
        .unwrap_or_else(|e| panic!("decode {key}: {e}\n{}", String::from_utf8_lossy(&body)));
    assert!(
        status == 200 && op.id == accepted.id,
        "the key names {status} {}",
        String::from_utf8_lossy(&body)
    );
    let left: Vec<_> = std::fs::read_dir(&intents)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    assert!(left.is_empty(), "persisted Intents left: {left:?}");

    let second = "cli-test-wake-9314";
    let followed = thread::scope(|s| {
        let (follow_tx, follow_rx) = mpsc::channel();
        let bin_2 = &cli_bin;
        let env_2 = &env;
        let handle_2 = s.spawn(move || {
            let out = run_binary(
                bin_2,
                None,
                env_2,
                &[
                    "--context",
                    "default",
                    "fleet",
                    "wake",
                    "int-9314",
                    "--key",
                    second,
                    "-o",
                    "jsonl",
                ],
                None,
                None,
            );
            let _ = follow_tx.send(out);
        });
        let id = began_rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("runtime never started int-9314"));
        assert_eq!(id, ID_B, "the runtime started {id}");
        h.kill();
        release_tx
            .send(())
            .unwrap_or_else(|e| panic!("release int-9314: {e}"));
        h.restart();
        let followed = follow_rx
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|_| panic!("following command never returned"));
        let _ = handle_2.join();
        followed
    });
    fleet_once_read(&h);
    let woken = by_key(&h, second);
    assert!(
        woken.state == OperationState::Succeeded && woken.restarts == 1,
        "the second wake ended {} after {} restarts",
        woken.state,
        woken.restarts
    );
    let out = run_cli(&h, &intents, &["machine", "list", "-o", "json"]);
    let listed: Vec<ListedMachine> = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("after both wakes: {e}\n{}", out.stdout));
    assert!(
        out.success()
            && listed.len() == 2
            && listed[0].state == "running"
            && listed[1].state == "running",
        "after both wakes: {:?}\n{}",
        out.err_message(),
        out.stdout
    );
    assert_eq!(
        r.starts(),
        2,
        "two machines were started {} times",
        r.starts()
    );
    let lines: Vec<&str> = followed.stdout.trim().lines().collect();
    assert!(
        followed.success()
            && lines.len() >= 3
            && lines[0].contains(r#""kind":"accepted""#)
            && followed.stdout.contains(r#""kind":"effect_begun""#),
        "the following command: {:?}\n{}\n{}",
        followed.err_message(),
        followed.stdout,
        followed.stderr
    );
}

// ============================================================================
// Ported from tools/internal/gates/vpn_test.go (1 test)
// ============================================================================

#[test]
fn test_multi_vpn_profile_lifecycle_and_status_through_swd() {
    let approvals = "- {principal: \"*@*\", action: \"vpn.*\", resources: [\"*\"], scope: user}\n";
    let Some(h) = Harness::try_start(
        "test_multi_vpn_profile_lifecycle_and_status_through_swd",
        Options {
            config: "fleet:\n  local_name: gate\nvpn:\n  mode: managed\n".to_owned(),
            approvals: Some(approvals.to_owned()),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));

    let upsert_id = submit(
        &h,
        "vpn-upsert-1",
        VPN_PROFILE_UPSERT_V1,
        json!({
            "id": "corp",
            "driver": "openvpn",
            "domains": ["corp.example.internal"],
            "make_default": true,
        }),
    );
    let op = settled_within(&h, &upsert_id, Duration::from_secs(15));
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "vpn.profile.upsert.v1 ended {}: {:?}",
        op.state,
        op.result
    );

    let list = run_cli(&h, intents.path(), &["vpn", "list"]);
    assert!(
        list.success()
            && list.stdout.contains("corp*")
            && list.stdout.contains("corp.example.internal"),
        "sw vpn list: {:?}\n{}\n{}",
        list.err_message(),
        list.stdout,
        list.stderr
    );
    let status = run_cli(&h, intents.path(), &["vpn", "status"]);
    assert!(
        status.success() && status.stdout.contains("corp*"),
        "sw vpn status: {:?}\n{}\n{}",
        status.err_message(),
        status.stdout,
        status.stderr
    );

    let del_id = submit(
        &h,
        "vpn-delete-1",
        VPN_PROFILE_DELETE_V1,
        json!({"id": "corp"}),
    );
    let op = settled_within(&h, &del_id, Duration::from_secs(15));
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "vpn.profile.delete.v1 ended {}: {:?}",
        op.state,
        op.result
    );
}

// ============================================================================
// Ported from tools/internal/gates/docker_bundle_test.go (1 test)
// ============================================================================

#[test]
fn test_a_docker_instance_served_by_its_bundle_lists_its_machines() {
    let Some(_) = require_binary(ENV_DOCKER_BUNDLE) else {
        return;
    };
    let Some(_) = require_binary(ENV_SWD_HARNESS) else {
        return;
    };
    let engine = FakeDockerEngine::start();
    let config = format!(
        "fleet:\n  local_name: gate\ninstances:\n  - id: recording\n    kind: docker\n    configuration:\n      socket: {}\n      image: busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec\n      prefix: forge-docker-test-\n",
        engine.socket.display()
    );
    let h = Harness::start(
        "test_a_docker_instance_served_by_its_bundle_lists_its_machines",
        Options {
            config,
            docker_bundle: true,
            ..Options::default()
        },
    );
    let mut last_status = 0u16;
    let mut last_data = String::new();
    let mut last_err = String::new();
    let ok = wait_for_every(
        Duration::from_secs(60),
        Duration::from_millis(200),
        || match h.do_request("GET", "/v1/views/machines", None) {
            Ok((status, data)) => {
                last_status = status;
                last_data = String::from_utf8_lossy(&data).into_owned();
                last_err.clear();
                if status != 200 {
                    return false;
                }
                let Ok(view) = serde_json::from_slice::<Value>(&data) else {
                    return false;
                };
                if let Some(rows) = view.get("rows").and_then(Value::as_array) {
                    for row in rows {
                        let current = row.get("current");
                        if current
                            .and_then(|c| c.get("machine"))
                            .and_then(Value::as_str)
                            == Some("docker/rec")
                            && current
                                .and_then(|c| c.get("provider_instance"))
                                .and_then(Value::as_str)
                                == Some("recording")
                        {
                            eprintln!(
                                "the bundle served the machine through the daemon: {:?}; the engine served {:?}",
                                current.and_then(|c| c.get("observed")),
                                engine.served_list()
                            );
                            return true;
                        }
                    }
                }
                false
            }
            Err(e) => {
                last_err = e;
                false
            }
        },
    );
    assert!(
        ok,
        "the machines View never listed docker/rec of the recording instance: {last_status} {last_data} {last_err}; the engine served {:?}\n{}",
        engine.served_list(),
        h.stderr()
    );
}

// ============================================================================
// Ported from tools/internal/gates/restore_test.go (1 test)
// ============================================================================

#[test]
fn test_a_restored_daemon_cannot_write_until_its_ownership_is_established() {
    let Some(mut original) = Harness::try_start(
        "test_a_restored_daemon_cannot_write_until_its_ownership_is_established_original",
        Options {
            config: FAKE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let checkpoint = submit(
        &original,
        "checkpoint-1",
        MACHINE_CHECKPOINT_V1,
        json!({"machine": "fake/int-9313"}),
    );
    assert_eq!(
        settled(&original, &checkpoint),
        OperationState::Succeeded,
        "the checkpoint did not succeed"
    );
    let from = daemon_id(&original);
    let seal = seal_of(&original, &checkpoint);
    assert!(
        seal.get("resource").and_then(Value::as_str) == Some("fake/int-9313")
            && seal
                .get("boundary")
                .and_then(Value::as_str)
                .is_some_and(|b| b.starts_with(&format!("{from}:"))),
        "the seal {seal:?}"
    );
    original.kill();

    let mut restored = Harness::start(
        "test_a_restored_daemon_cannot_write_until_its_ownership_is_established",
        Options {
            config: FAKE_CONFIG.to_owned(),
            restore_from: Some(original.store.clone()),
            ..Options::default()
        },
    );
    let to = daemon_id(&restored);
    assert_ne!(to, from, "the restored daemon kept the identity {from}");
    assert_eq!(
        seal_of(&restored, &checkpoint).get("boundary"),
        seal.get("boundary"),
        "the restored copy's seal differs from the original's"
    );

    let start = intent_body(
        &restored,
        "start-1",
        MACHINE_START_V1,
        json!({"machine": "fake/int-9313"}),
    );
    let (status, data) = restored
        .do_request("POST", "/v1/intents", Some(&start))
        .unwrap_or_else(|e| panic!("POST /v1/intents: {e}"));
    let text = String::from_utf8_lossy(&data);
    assert!(
        status >= 400 && text.contains("SW_RESTORE_UNESTABLISHED"),
        "a write before the establishment: {status} {text}"
    );
    let transfer_re = Regex::new(r"deliver kernel\.daemon\.establish\.v1 to (op_[0-9A-Z]{26})")
        .unwrap_or_else(|e| panic!("compile regex: {e}"));
    let transfer = transfer_re
        .captures(&text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| panic!("the refusal names no transfer: {text}"));

    restored.restart();
    assert_eq!(
        daemon_id(&restored),
        to,
        "a restart moved the restored identity"
    );
    let (status, data) = restored
        .do_request("POST", "/v1/intents", Some(&start))
        .unwrap_or_else(|e| panic!("POST /v1/intents after restart: {e}"));
    let text = String::from_utf8_lossy(&data);
    assert!(
        status >= 400 && text.contains("SW_RESTORE_UNESTABLISHED"),
        "a write after a restart: {status} {text}"
    );
    let (status, data) = establish(
        &restored,
        &transfer,
        "establish-0",
        json!({"evidence": " "}),
    );
    assert!(
        status >= 400,
        "an establishment without evidence: {status} {}",
        String::from_utf8_lossy(&data)
    );

    let (status, data) = establish(
        &restored,
        &transfer,
        "establish-1",
        json!({"evidence": "The original harness was killed and its store is no longer served."}),
    );
    assert!(
        status < 300,
        "the establishment: {status} {}",
        String::from_utf8_lossy(&data)
    );
    assert_eq!(
        settled(&restored, &transfer),
        OperationState::Succeeded,
        "the transfer did not succeed"
    );

    let (status, data) = restored
        .do_request("POST", "/v1/intents", Some(&start))
        .unwrap_or_else(|e| panic!("POST /v1/intents once established: {e}"));
    assert_eq!(
        status,
        202,
        "a write once established: {status} {}",
        String::from_utf8_lossy(&data)
    );
    let started = operation_id(&data);
    assert_eq!(
        settled(&restored, &started),
        OperationState::Succeeded,
        "the start did not succeed"
    );
    let owner = operation_by_id(&restored, &checkpoint).owner;
    let wrote = operation_by_id(&restored, &started).owner;
    assert!(
        owner.is_some() && owner == wrote,
        "the start acted under {wrote:?}, the checkpoint under {owner:?}"
    );
}

// ============================================================================
// Ported from tools/internal/gates/schedules_test.go (4 tests)
// ============================================================================

#[test]
fn test_s11_a_finished_pipeline_notifies_once_per_subject_across_clients_and_restarts() {
    let Some(mut h) = Harness::try_start(
        "test_s11_a_finished_pipeline_notifies_once_per_subject_across_clients_and_restarts",
        Options {
            config: "fleet:\n  local_name: gate\n".to_owned(),
            manual_clock: "2026-11-07T09:00:00Z".to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    set_pipelines(&h, &[pipeline_entry(418223, "INT-9313", "running")]);
    let id = submit(
        &h,
        "pipelines-example",
        PIPELINES_OBSERVE_V1,
        json!({"account": "gitlab/gitlab.test"}),
    );
    let op = reads(&h, &id, 1);
    let schedule = op
        .schedule
        .as_ref()
        .unwrap_or_else(|| panic!("missing schedule: {op:?}"));
    assert!(
        schedule.budget == "source:gitlab/gitlab.test" && schedule.interval_seconds.get() == 60,
        "the schedule {schedule:?}"
    );
    let first = pipeline_rows(&notifications(&h));
    assert!(
        first.len() == 1
            && !first[0].alert
            && first[0].reason == "first fold"
            && first[0].previous.is_none()
            && first[0].subject == "gitlab:development/frontend/frontend:pipeline:418223",
        "the first fold: {first:?}"
    );

    set_pipelines(
        &h,
        &[
            pipeline_entry(418223, "INT-9313", "success"),
            pipeline_entry(418240, "INT-9327", "running"),
        ],
    );
    advance(&h, 70);
    let op = reads(&h, &id, 2);
    let mac = pipeline_rows(&notifications(&h));
    let cli = pipeline_rows(&notifications(&h));
    let once = told(&mac);
    assert!(
        once.len() == 1
            && once[0].starts_with("gitlab:development/frontend/frontend:pipeline:418223@")
            && told(&cli) == once,
        "the clients were told {once:?} and {:?}",
        told(&cli)
    );
    for row in &mac {
        if row.alert {
            assert!(
                row.previous
                    .as_ref()
                    .and_then(|p| p.get("status"))
                    .and_then(Value::as_str)
                    == Some("running")
                    && row.current.get("status").and_then(Value::as_str) == Some("success")
                    && row.refetch.as_ref().is_some_and(|r| r.view == "operation"),
                "the alert {row:?}"
            );
        }
    }
    assert_eq!(
        op.retained.as_ref().map(|r| r.changes),
        Some(1),
        "retained {:?}",
        op.retained
    );

    assert_eq!(trigger(&h, &id, "webhook-forged"), 202);
    let op = reads(&h, &id, 3);
    assert_eq!(
        op.retained.as_ref().map(|r| r.changes),
        Some(1),
        "the early read changed {:?}",
        op.retained
    );
    trigger(&h, &id, "webhook-forged");
    let again = reads(&h, &id, 3);
    assert_eq!(
        again.retained.as_ref().map(|r| r.runs),
        Some(3),
        "a repeated trigger key read again: {:?}",
        again.retained
    );
    assert_eq!(
        told(&pipeline_rows(&notifications(&h))),
        once,
        "the early read told something new"
    );

    h.kill();
    h.restart();
    set_pipelines(
        &h,
        &[
            pipeline_entry(418223, "INT-9313", "success"),
            pipeline_entry(418240, "INT-9327", "running"),
        ],
    );
    assert_eq!(
        told(&pipeline_rows(&notifications(&h))),
        once,
        "after the restart"
    );
    advance(&h, 200);
    reads(&h, &id, 4);
    assert_eq!(
        told(&pipeline_rows(&notifications(&h))),
        once,
        "the restart's first read alerted again"
    );
}

#[test]
fn test_the_persons_cancel_does_not_alert() {
    let Some(h) = Harness::try_start(
        "test_the_persons_cancel_does_not_alert",
        Options {
            config: LIFECYCLE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    adopt_unaccounted(&h);
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    fault(&h, "hold_stage", "build");
    let r = run_cli(
        &h,
        intents.path(),
        &[
            "machine",
            "provision",
            "apple/int-9313",
            "--branch",
            "INT-9401",
            "--key",
            "cli-provision-int-9401",
            "--no-wait",
            "-o",
            "json",
        ],
    );
    let parent: Operation = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("provision: {e}\n{}\n{}", r.stdout, r.stderr));
    assert!(
        r.success(),
        "provision: {:?}\n{}\n{}",
        r.err_message(),
        r.stdout,
        r.stderr
    );
    running_stage(&h, &parent.id, "build");
    let subject = format!("operation:{}", *parent.id);
    let accepted: Vec<NotificationRow> = notifications(&h)
        .into_iter()
        .filter(|row| row.subject == subject)
        .collect();
    assert!(
        accepted.len() == 1
            && !accepted[0].alert
            && accepted[0].current.get("state").and_then(Value::as_str) == Some("accepted"),
        "the accepted provision: {accepted:?}"
    );
    let c = run_cli(
        &h,
        intents.path(),
        &["operation", "cancel", &parent.id, "--wait"],
    );
    assert!(c.success(), "cancel: {:?}\n{}", c.err_message(), c.stderr);
    let rows = notifications(&h);
    let row = rows
        .iter()
        .rfind(|row| row.subject == subject)
        .unwrap_or_else(|| panic!("no notification row for {subject} in {rows:?}"));
    assert!(
        !row.alert
            && row.current.get("ended_by").and_then(Value::as_str) == Some("cancel")
            && row.current.get("state").and_then(Value::as_str) == Some("cancelled")
            && row
                .previous
                .as_ref()
                .and_then(|p| p.get("state"))
                .and_then(Value::as_str)
                == Some("accepted"),
        "the cancelled provision's row: {row:?} of {rows:?}"
    );
}

#[test]
fn test_forge_readiness_daemon_shows_the_checklist_read_on_its_schedule() {
    let Some(h) = Harness::try_start(
        "test_forge_readiness_daemon_shows_the_checklist_read_on_its_schedule",
        Options {
            config: "fleet:\n  local_name: gate\n".to_owned(),
            manual_clock: "2026-11-07T09:00:00Z".to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let intents = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let checked = || -> String {
        #[derive(Deserialize)]
        struct View {
            #[serde(default)]
            rows: Vec<Row>,
        }
        #[derive(Deserialize)]
        struct Row {
            holds: bool,
            checked_at: String,
        }
        let mut last_err = None;
        let mut last_out = String::new();
        let mut last_stderr = String::new();
        let mut at = String::new();
        let ok = wait_for_every(Duration::from_secs(10), Duration::from_millis(20), || {
            let r = run_cli(&h, intents.path(), &["readiness", "daemon", "-o", "json"]);
            last_err = r.err_message();
            last_out.clone_from(&r.stdout);
            last_stderr.clone_from(&r.stderr);
            if !r.success() {
                return false;
            }
            if let Ok(view) = serde_json::from_str::<View>(&r.stdout)
                && view.rows.len() >= 10
                && view.rows[0].holds
            {
                at.clone_from(&view.rows[0].checked_at);
                return true;
            }
            false
        });
        assert!(
            ok,
            "forge readiness daemon: {last_err:?}\n{last_out}\n{last_stderr}"
        );
        at
    };

    let first = checked();
    let r = run_cli(&h, intents.path(), &["readiness", "daemon"]);
    for want in [
        "✓ heartbeat: Runs ",
        "✗ installed build: Runs ",
        "✗ socket: ",
        "✗ restart on failure: ",
        "is not installed: ",
        "✗ service boundary: ",
        "✓ disk headroom: ",
        "MiB floor",
        "✗ tailnet: ",
        "✓ schedules: ",
        "ownership: Owns ",
        "✓ host services: ",
    ] {
        assert!(
            r.success() && r.stdout.contains(want),
            "forge readiness daemon lacks {want:?}: {:?}\n{}\n{}",
            r.err_message(),
            r.stdout,
            r.stderr
        );
    }
    advance(&h, 70);
    wait_until(
        Duration::from_secs(10),
        || checked() != first,
        &format!("the checklist was not read again 70 s on: still {first}"),
    );
    eprintln!("forge readiness daemon:\n{}", r.stdout);
}

#[test]
fn test_a_readiness_step_that_stops_holding_alerts_once() {
    let Some(h) = Harness::try_start(
        "test_a_readiness_step_that_stops_holding_alerts_once",
        Options {
            config: "fleet:\n  local_name: gate\n".to_owned(),
            manual_clock: "2026-11-07T09:00:00Z".to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let subject = "readiness:daemon#host services";
    let row = || -> Option<NotificationRow> {
        notifications(&h).into_iter().find(|n| n.subject == subject)
    };
    wait_until(
        Duration::from_secs(10),
        || row().is_some_and(|r| r.current.get("holds") == Some(&Value::Bool(true))),
        "the host services step was not folded holding",
    );
    let units = h.home.join(".config").join("systemd").join("user");
    let stale = "[Service]\nExecStart=/x/somewhere host artifacts listen --address 172.31.240.1 --port 9419 --root /x/artifacts\n";
    write_atomic(
        &units.join("sw-artifact-cache.service"),
        stale.as_bytes(),
        0o600,
        0o700,
    )
    .unwrap_or_else(|e| panic!("write stale unit: {e}"));
    advance(&h, 340);
    wait_until(
        Duration::from_secs(10),
        || row().is_some_and(|r| r.alert),
        "the step that stopped holding did not alert",
    );
    let got = row().unwrap_or_else(|| panic!("missing readiness row"));
    let detail = got
        .current
        .get("detail")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        got.rule == "readiness-failed"
            && got.previous.as_ref().and_then(|p| p.get("holds")) == Some(&Value::Bool(true))
            && got.current.get("holds") == Some(&Value::Bool(false))
            && detail.contains("sw-artifact-cache.service")
            && got.refetch.as_ref().is_some_and(|r| r.view == "readiness"),
        "the alert {got:?}"
    );

    let checked_at = || -> String {
        let (status, data) = h
            .do_request("GET", "/v1/views/readiness?subject=daemon", None)
            .unwrap_or_else(|e| panic!("GET /v1/views/readiness: {e}"));
        assert_eq!(
            status,
            200,
            "GET /v1/views/readiness: {status} {}",
            String::from_utf8_lossy(&data)
        );
        #[derive(Deserialize)]
        struct View {
            #[serde(default)]
            rows: Vec<Row>,
        }
        #[derive(Deserialize)]
        struct Row {
            key: String,
            checked_at: String,
        }
        let view: View = serde_json::from_slice(&data)
            .unwrap_or_else(|e| panic!("GET /v1/views/readiness decode: {e}"));
        view.rows
            .into_iter()
            .find(|r| r.key == "daemon#host services")
            .map(|r| r.checked_at)
            .unwrap_or_default()
    };
    let first = got.alerted_at;
    let before = checked_at();
    advance(&h, 70);
    wait_until(
        Duration::from_secs(10),
        || checked_at() != before,
        "the failing step was not read again 70 s on",
    );
    let again = row();
    assert!(
        again.as_ref().is_some_and(|r| r.alerted_at == first),
        "a step that still fails alerted again: {again:?}"
    );
}

// ============================================================================
// Ported from tools/internal/gates/streams_test.go (1 test)
// ============================================================================

#[test]
fn test_forge_logs_follows_a_machines_log_from_the_rust_forged() {
    let Some(h) = Harness::try_start(
        "test_forge_logs_follows_a_machines_log_from_the_rust_forged",
        Options {
            config: FAKE_CONFIG.to_owned(),
            ..Options::default()
        },
    ) else {
        return;
    };
    let op_id = submit(
        &h,
        "wake-int-9313",
        MACHINE_START_V1,
        json!({"machine": "fake/int-9313"}),
    );
    settled(&h, &op_id);
    append_log(
        &h,
        "fake/int-9313",
        "mis",
        &[
            "2026-11-07T09:00:00Z INFO mis started",
            "2026-11-07T09:00:01Z ERROR a failure",
        ],
    );

    let home = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let bin = cli_binary().unwrap_or_else(|e| panic!("build somewhere CLI: {e}"));
    let env = cli_env(home.path(), &h.socket, None, None);
    let out = run_binary(
        &bin,
        None,
        &env,
        &["logs", "int-9313", "mis", "--filter", "error"],
        None,
        None,
    );
    assert!(
        out.success(),
        "somewhere logs: {:?}\n{}",
        out.err_message(),
        out.stderr
    );
    assert!(
        out.stdout.contains("a failure") && !out.stdout.contains("mis started"),
        "somewhere logs --filter error printed:\n{}",
        out.stdout
    );
    assert!(
        out.stderr.contains("continue with --cursor"),
        "somewhere logs did not print the cursor to continue from:\n{}",
        out.stderr
    );

    let mut spec = CommandSpec::new(bin.display().to_string()).args([
        "logs",
        "fake/int-9313",
        "mis",
        "--follow",
        "-o",
        "json",
    ]);
    for (k, v) in env {
        spec = spec.env(k, v);
    }
    let mut cmd = build_command(&spec);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn somewhere logs --follow: {e}"));
    let stdout = child
        .stdout
        .take()
        .unwrap_or_else(|| panic!("missing stdout pipe"));
    let stderr = child
        .stderr
        .take()
        .unwrap_or_else(|| panic!("missing stderr pipe"));

    let followed = Arc::new(Mutex::new(String::new()));
    let follow_errs = Arc::new(Mutex::new(String::new()));
    let (snapshot, ended) = thread::scope(|s| {
        let out_buf = Arc::clone(&followed);
        let out_thread = s.spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(mut guard) = out_buf.lock() {
                    guard.push_str(&line);
                    guard.push('\n');
                }
            }
        });
        let err_buf = Arc::clone(&follow_errs);
        let err_thread = s.spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(mut guard) = err_buf.lock() {
                    guard.push_str(&line);
                    guard.push('\n');
                }
            }
        });

        let wait_for_text = |text: &str| {
            let ok = wait_for(Duration::from_secs(10), || {
                followed.lock().is_ok_and(|buf| buf.contains(text))
            });
            if !ok {
                let out = followed.lock().map(|g| g.clone()).unwrap_or_default();
                let err = follow_errs.lock().map(|g| g.clone()).unwrap_or_default();
                panic!("forge logs --follow never printed {text:?}:\n{out}\n{err}");
            }
        };

        wait_for_text("mis started");
        let appended = monotonic_elapsed();
        append_log(
            &h,
            "fake/int-9313",
            "mis",
            &["2026-11-07T09:00:02Z INFO a later line"],
        );
        wait_for_text("a later line");
        eprintln!(
            "forge logs --follow printed an appended line after {:?}",
            monotonic_elapsed().saturating_sub(appended)
        );

        let snapshot = followed.lock().map(|g| g.clone()).unwrap_or_default();
        let ended = kill_group(&mut child, Duration::from_secs(5));
        let _ = out_thread.join();
        let _ = err_thread.join();
        (snapshot, ended)
    });

    #[derive(Deserialize)]
    struct LogLine {
        component: String,
        timestamp: Option<jiff::Timestamp>,
    }
    for text in snapshot.trim().lines() {
        let line: LogLine = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("forge logs -o json printed {text:?} ({e})"));
        assert!(
            line.component == "mis" && line.timestamp.is_some(),
            "forge logs -o json printed {text:?}"
        );
    }

    assert!(
        ended.is_some(),
        "forge logs --follow did not end when cancelled"
    );
}
