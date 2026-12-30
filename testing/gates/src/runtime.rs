//! Fake `sw-machined` Firecracker runtime served over a Unix socket.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use sw_tools_core::time::now_utc;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::harness::short_dir;

/// One machine held by a [`FakeRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeMachine {
    pub id: String,
    pub name: String,
    pub state: String,
}

type StartHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;

struct RuntimeState {
    status: Value,
    machines: HashMap<String, Value>,
    launches: Vec<Value>,
    starts: usize,
    on_start: Option<StartHook>,
}

/// A fake `sw-machined` server answering `/v1/status`, `/v1/observations`,
/// `/v1/generation-clones`, `/v1/launches/page`, and `/v1/machines/{id}/{start,stop}`.
pub struct FakeRuntime {
    pub socket: PathBuf,
    state: Arc<Mutex<RuntimeState>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
    runtime: Option<tokio::runtime::Runtime>,
    _dir: TempDir,
}

impl std::fmt::Debug for FakeRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeRuntime")
            .field("socket", &self.socket)
            .field("starts", &self.starts())
            .finish_non_exhaustive()
    }
}

impl FakeRuntime {
    /// Starts a fake runtime holding `machines`, panicking on failure.
    pub fn start(machines: &[RuntimeMachine]) -> Self {
        Self::try_start(machines).unwrap_or_else(|e| panic!("start FakeRuntime: {e}"))
    }

    /// Starts a fake runtime holding `machines`.
    pub fn try_start(machines: &[RuntimeMachine]) -> Result<Self, String> {
        let dir = short_dir("fr")?;
        let socket = dir.path().join("api.sock");
        let status = recorded_fixture("status")?;
        let stopped = recorded_fixture("observations-stopped")?;
        let template = stopped
            .get("machines")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|o| {
                    o.pointer("/machine/spec/name").and_then(Value::as_str) == Some("int-0002")
                })
            })
            .cloned()
            .ok_or_else(|| "the recorded observations hold no scratch machine".to_owned())?;

        let mut map = HashMap::with_capacity(machines.len());
        let at = now_rfc3339();
        for m in machines {
            let mut o = template.clone();
            if let Some(id_slot) = o.pointer_mut("/machine/id") {
                *id_slot = json!(m.id);
            }
            if let Some(name_slot) = o.pointer_mut("/machine/spec/name") {
                *name_slot = json!(m.name);
            }
            if let Some(obj) = o.as_object_mut() {
                obj.insert("state".to_owned(), json!(m.state));
                obj.insert("desired".to_owned(), json!(m.state));
                obj.insert("journal_updated_at".to_owned(), json!(at));
            }
            map.insert(m.id.clone(), o);
        }

        let state = Arc::new(Mutex::new(RuntimeState {
            status,
            machines: map,
            launches: Vec::new(),
            starts: 0,
            on_start: None,
        }));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("build FakeRuntime runtime: {e}"))?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        {
            let _guard = rt.enter();
            let listener = tokio::net::UnixListener::bind(&socket)
                .map_err(|e| format!("bind {}: {e}", socket.display()))?;
            let app = Router::new()
                .route("/v1/status", get(handle_status))
                .route("/v1/observations", get(handle_observations))
                .route("/v1/generation-clones", get(handle_generation_clones))
                .route("/v1/launches/page", get(handle_launches_page))
                .route("/v1/machines/{id}/{verb}", post(handle_machine_verb))
                .with_state(Arc::clone(&state));
            tasks.spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.changed().await;
                    })
                    .await;
            });
        }

        Ok(Self {
            socket,
            state,
            shutdown_tx,
            tasks,
            runtime: Some(rt),
            _dir: dir,
        })
    }

    /// Sets a hook invoked after each start's state change and before returning the response.
    pub fn on_start<F>(&self, hook: F)
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.state.lock() {
            guard.on_start = Some(Arc::new(hook));
        }
    }

    /// Returns the number of starts performed by this runtime.
    pub fn starts(&self) -> usize {
        self.state.lock().map_or(0, |g| g.starts)
    }

    /// Returns the observed state of machine `id`, or an empty string if unknown.
    pub fn state(&self, id: &str) -> String {
        self.state
            .lock()
            .ok()
            .and_then(|g| {
                g.machines
                    .get(id)
                    .and_then(|m| m.get("state"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default()
    }
}

impl Drop for FakeRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.tasks.abort_all();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

fn check_protocol(headers: &HeaderMap) -> Option<Response> {
    if headers
        .get("x-sw-runtime-protocol")
        .and_then(|v| v.to_str().ok())
        == Some("1")
    {
        None
    } else {
        Some(refuse(
            StatusCode::UPGRADE_REQUIRED,
            "protocol-mismatch",
            "client and runtime protocols differ",
        ))
    }
}

fn answer(status: StatusCode, value: &Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::HeaderName::from_static("x-sw-runtime-protocol"),
                "1",
            ),
        ],
        value.to_string(),
    )
        .into_response()
}

fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    answer(status, &json!({"code": code, "message": message}))
}

async fn handle_status(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err) = check_protocol(&headers) {
        return err;
    }
    let body = state.lock().map_or(Value::Null, |g| g.status.clone());
    answer(StatusCode::OK, &body)
}

async fn handle_observations(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err) = check_protocol(&headers) {
        return err;
    }
    let machines: Vec<Value> = state
        .lock()
        .map(|g| g.machines.values().cloned().collect())
        .unwrap_or_default();
    let at = now_rfc3339();
    answer(
        StatusCode::OK,
        &json!({
            "started_at": at,
            "completed_at": at,
            "machines": machines,
            "totals": {}
        }),
    )
}

async fn handle_generation_clones(headers: HeaderMap) -> Response {
    if let Some(err) = check_protocol(&headers) {
        return err;
    }
    answer(StatusCode::OK, &json!([]))
}

async fn handle_launches_page(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err) = check_protocol(&headers) {
        return err;
    }
    let (attempts, through) = state
        .lock()
        .map(|g| (g.launches.clone(), g.launches.len()))
        .unwrap_or_default();
    answer(
        StatusCode::OK,
        &json!({"attempts": attempts, "through": through}),
    )
}

async fn handle_machine_verb(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    AxumPath((id, verb)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(err) = check_protocol(&headers) {
        return err;
    }
    match verb.as_str() {
        "start" => {
            let parsed: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    return refuse(
                        StatusCode::BAD_REQUEST,
                        "invalid-cold-machine-request",
                        "expected a typed cold machine request",
                    );
                }
            };
            let request_id = parsed
                .get("request_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            if request_id.is_empty() {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "invalid-cold-machine-request",
                    "expected a typed cold machine request",
                );
            }
            let (launch, hook) = match state.lock() {
                Ok(mut guard) => {
                    let Some(launch) = perform_start(&mut guard, &id, request_id) else {
                        return refuse(
                            StatusCode::NOT_FOUND,
                            "machine-not-found",
                            "machine not found",
                        );
                    };
                    (launch, guard.on_start.clone())
                }
                Err(_) => {
                    return refuse(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        "runtime state lock poisoned",
                    );
                }
            };
            if let Some(cb) = hook {
                cb(&id);
            }
            answer(StatusCode::OK, &launch)
        }
        "stop" => match state.lock() {
            Ok(mut guard) => match perform_stop(&mut guard, &id) {
                Some(receipt) => answer(StatusCode::OK, &receipt),
                None => refuse(
                    StatusCode::NOT_FOUND,
                    "machine-not-found",
                    "machine not found",
                ),
            },
            Err(_) => refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "runtime state lock poisoned",
            ),
        },
        _ => refuse(StatusCode::NOT_FOUND, "not-found", "no such route"),
    }
}

fn perform_start(state: &mut RuntimeState, id: &str, request_id: &str) -> Option<Value> {
    if let Some(existing) = state.launches.iter().find(|l| {
        l.get("request_id").and_then(Value::as_str) == Some(request_id)
            && l.get("machine_id").and_then(Value::as_str) == Some(id)
    }) {
        return Some(existing.clone());
    }
    let machine = state.machines.get(id)?;
    if machine.get("state").and_then(Value::as_str) == Some("running") {
        let attempt_id = machine.get("attempt_id").and_then(Value::as_str);
        if let Some(existing) = state
            .launches
            .iter()
            .find(|l| l.get("id").and_then(Value::as_str) == attempt_id)
        {
            return Some(existing.clone());
        }
    }
    let seq = state.launches.len() + 1;
    let at = now_rfc3339();
    let launch_id = format!("{seq:032x}");
    let launch = json!({
        "id": launch_id,
        "machine_id": id,
        "request_id": request_id,
        "actor_uid": current_uid(),
        "mode": "machine",
        "stage": "running",
        "desired": "running",
        "created_at": at,
        "updated_at": at,
        "process": {
            "control_ready": true,
            "guest_boot_id": format!("boot-{seq}")
        }
    });
    state.launches.push(launch.clone());
    if let Some(obj) = state.machines.get_mut(id).and_then(Value::as_object_mut) {
        obj.insert("state".to_owned(), json!("running"));
        obj.insert("desired".to_owned(), json!("running"));
        obj.insert("stage".to_owned(), json!("running"));
        obj.insert("attempt_id".to_owned(), json!(launch_id));
        obj.insert("journal_updated_at".to_owned(), json!(at));
    }
    state.starts += 1;
    Some(launch)
}

fn perform_stop(state: &mut RuntimeState, id: &str) -> Option<Value> {
    let machine = state.machines.get_mut(id)?;
    if machine.get("state").and_then(Value::as_str) == Some("stopped") {
        return Some(json!({"machine_id": id}));
    }
    let attempt_id = machine
        .get("attempt_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(obj) = machine.as_object_mut() {
        obj.insert("state".to_owned(), json!("stopped"));
        obj.insert("desired".to_owned(), json!("stopped"));
        obj.insert("stage".to_owned(), json!("stopped"));
        obj.insert("journal_updated_at".to_owned(), json!(now_rfc3339()));
    }
    let mut receipt = json!({"machine_id": id});
    if let Some(attempt) = attempt_id {
        for l in &mut state.launches {
            if l.get("id").and_then(Value::as_str) == Some(attempt.as_str()) {
                if let Some(obj) = l.as_object_mut() {
                    obj.insert("stage".to_owned(), json!("stopped"));
                    obj.insert("desired".to_owned(), json!("stopped"));
                }
                if let Some(r) = receipt.as_object_mut() {
                    r.insert("launch".to_owned(), l.clone());
                }
            }
        }
    }
    Some(receipt)
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn now_rfc3339() -> String {
    now_utc().to_string()
}

fn recorded_fixture(name: &str) -> Result<Value, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../providers/compute/firecracker/testdata/runtime")
        .join(format!("{name}.json"));
    let data = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let exchange: Value =
        serde_json::from_slice(&data).map_err(|e| format!("parse {}: {e}", path.display()))?;
    exchange
        .pointer("/response/body")
        .cloned()
        .ok_or_else(|| format!("{}: missing response.body", path.display()))
}
