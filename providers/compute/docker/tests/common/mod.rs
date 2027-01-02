//! What the docker kind's tests share: the recorded exchanges, a fake engine that answers as
//! the recordings do, and [`Faulting`], one fault layer at the socket that takes the
//! conformance suite's fault points over the fake engine and over the live one alike. The fake
//! engine can also run each exec for real under a directory that stands for every container's
//! root file system ([`FakeEngine::run_for_real`]), so the executor fallback's guest scripts
//! run through the kind's exec and archive calls against real files.
//!
//! Every answer is ready on the first poll unless a fault holds it, so the suite can poll with
//! a no-op waker and move its manual clock.

#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sha2::Digest as _;
use sw_compute::{
    Action, Clock, Fault, FaultKind, Faults, HttpRequest, HttpResponse, ManualClock, ProcessError,
    Transfer, UnixHttp,
};
use sw_kernel_types::EffectFuture;

/// The image every test machine is created from, pinned by digest.
pub const IMAGE: &str =
    "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

/// A recorded exchange.
pub fn recorded(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/engine")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).expect("a recorded exchange");
    serde_json::from_str(&text).expect("a recorded exchange is JSON")
}

/// A recorded answer's body.
pub fn body(name: &str) -> Value {
    recorded(name)["response"]["body"].clone()
}

/// Polls a future that must answer at once.
pub fn now<T>(future: impl std::future::Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the call waited"),
    }
}

fn answer(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Api-Version".into(), "1.56".into())],
        body: if body.is_null() {
            Vec::new()
        } else {
            body.to_string().into_bytes()
        },
    }
}

fn message(status: u16, text: String) -> HttpResponse {
    answer(status, &json!({ "message": text }))
}

/// Decodes a percent-encoded query value.
fn unquote(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(Ok(b)) = text.get(i + 1..i + 3).map(|h| u8::from_str_radix(h, 16))
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits a leading `/v<major>.<minor>` API prefix from `path`, when present.
fn split_api_prefix(path: &str) -> (Option<&str>, &str) {
    let Some(rest) = path.strip_prefix("/v") else {
        return (None, path);
    };
    let (version, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if sw_provider_docker::wire::parse_api_version(version).is_some() {
        (Some(version), tail)
    } else {
        (None, path)
    }
}

/// A path's segments after any API version prefix and its query parameters.
fn route(path: &str) -> (Vec<String>, BTreeMap<String, String>) {
    let (_, path) = split_api_prefix(path);
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let segments = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(unquote)
        .collect();
    let query = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_owned(), unquote(v)))
        .collect();
    (segments, query)
}

/// The labels a `filters` query value asks for.
fn wanted(query: &BTreeMap<String, String>) -> Vec<(String, String)> {
    query
        .get("filters")
        .and_then(|f| serde_json::from_str::<Value>(f).ok())
        .and_then(|f| f["label"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn matches(labels: &Map<String, Value>, wanted: &[(String, String)]) -> bool {
    wanted
        .iter()
        .all(|(k, v)| labels.get(k).and_then(Value::as_str) == Some(v.as_str()))
}

const ZERO: &str = "0001-01-01T00:00:00Z";

#[derive(Debug, Clone)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub labels: Map<String, Value>,
    pub image: String,
    pub status: &'static str,
    pub created: Timestamp,
    pub started: Option<Timestamp>,
    pub finished: Option<Timestamp>,
    pub memory: i64,
    /// The `Mounts` its create named, as the engine reads them back in an inspection.
    pub mounts: Vec<Value>,
    pub files: BTreeMap<String, String>,
    /// Files extracted via `PUT /containers/{id}/archive`.
    pub staged: BTreeMap<String, Vec<u8>>,
    /// Unix modes for staged/committed files in memory mode.
    pub staged_modes: BTreeMap<String, u32>,
}

#[derive(Debug, Clone)]
pub struct Image {
    pub id: String,
    pub reference: Option<String>,
    pub labels: Map<String, Value>,
    pub created: Timestamp,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct Exec {
    container: String,
    argv: Vec<String>,
    /// The working directory the exec was created in.
    dir: String,
    exit: Option<i64>,
}

/// A volume: the kind's owner records and revocations (F58).
#[derive(Debug, Clone)]
pub struct Volume {
    pub name: String,
    pub labels: Map<String, Value>,
    pub created: Timestamp,
}

#[derive(Debug, Default)]
struct State {
    containers: BTreeMap<String, Container>,
    volumes: BTreeMap<String, Volume>,
    images: BTreeMap<String, Image>,
    execs: BTreeMap<String, Exec>,
    next: u64,
    tick: i64,
}

/// A Docker engine in memory, answering as the recordings do.
pub struct FakeEngine {
    state: Mutex<State>,
    clock: Arc<ManualClock>,
    /// The API version `/version` reports.
    pub api: Mutex<String>,
    /// The minimum API version `/version` reports.
    pub min_api: Mutex<String>,
    /// Lists every container, whatever the filter asks: an engine that ignores the filter.
    pub ignore_filters: Mutex<bool>,
    /// The directory standing for the containers' root file system, when execs run for real.
    real: Mutex<Option<PathBuf>>,
    /// Number of native Docker archive API requests (`HEAD`/`GET`/`PUT /containers/{id}/archive`).
    archive_calls: AtomicU64,
}

impl std::fmt::Debug for FakeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeEngine")
    }
}

impl FakeEngine {
    /// An engine holding the pinned image, on `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Arc<Self> {
        let engine = Self {
            state: Mutex::new(State::default()),
            clock,
            api: Mutex::new("1.56".into()),
            min_api: Mutex::new("1.40".into()),
            ignore_filters: Mutex::new(false),
            real: Mutex::new(None),
            archive_calls: AtomicU64::new(0),
        };
        {
            let mut state = engine.lock();
            let created = engine.clock.now();
            let id = format!(
                "sha256:{}",
                IMAGE.split_once("@sha256:").unwrap_or_default().1
            );
            state.images.insert(
                id.clone(),
                Image {
                    id,
                    reference: Some(IMAGE.into()),
                    labels: Map::new(),
                    created,
                    files: BTreeMap::new(),
                },
            );
        }
        Arc::new(engine)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs every exec from now on for real under `root`, which stands for each container's
    /// root file system: `/root/work` is `<root>/root/work`. An archive is extracted there too.
    pub fn run_for_real(&self, root: &Path) {
        *self.real.lock().unwrap_or_else(PoisonError::into_inner) = Some(root.to_owned());
    }

    pub fn archive_calls(&self) -> u64 {
        self.archive_calls.load(Ordering::SeqCst)
    }

    fn real_root(&self) -> Option<PathBuf> {
        self.real
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A container the fake holds that no instance made: someone else's, with `labels`.
    pub fn foreign(&self, name: &str, labels: Value, status: &'static str) -> String {
        let mut state = self.lock();
        let stamp = self.stamp(&mut state);
        state.next += 1;
        let id = format!("{:064x}", 0xf0_0000 + state.next);
        state.containers.insert(
            id.clone(),
            Container {
                id: id.clone(),
                name: name.into(),
                labels: labels.as_object().cloned().unwrap_or_default(),
                image: "sha256:postgres".into(),
                status,
                created: stamp,
                started: (status == "running").then_some(stamp),
                finished: None,
                memory: 0,
                files: BTreeMap::new(),
                staged: BTreeMap::new(),
                staged_modes: BTreeMap::new(),
                mounts: Vec::new(),
            },
        );
        id
    }

    /// Puts the container named `name` in `status`, as the engine does to one a person pauses.
    pub fn set_status(&self, name: &str, status: &'static str) {
        let mut state = self.lock();
        let container = state
            .containers
            .values_mut()
            .find(|c| c.name == name)
            .expect("the container");
        container.status = status;
    }

    /// The container named `name`.
    pub fn container(&self, name: &str) -> Option<Container> {
        self.lock()
            .containers
            .values()
            .find(|c| c.name == name)
            .cloned()
    }

    pub fn containers(&self) -> Vec<Container> {
        self.lock().containers.values().cloned().collect()
    }

    /// Each exec created, in order: its argument vector and its working directory.
    pub fn execs(&self) -> Vec<(Vec<String>, String)> {
        self.lock()
            .execs
            .values()
            .map(|e| (e.argv.clone(), e.dir.clone()))
            .collect()
    }

    pub fn images(&self) -> Vec<Image> {
        self.lock().images.values().cloned().collect()
    }

    /// A moment later than every one before it, on the fake's clock.
    fn stamp(&self, state: &mut State) -> Timestamp {
        state.tick += 1;
        self.clock
            .now()
            .checked_add(jiff::SignedDuration::from_micros(state.tick))
            .expect("an instant")
    }

    fn by(state: &State, key: &str) -> Option<String> {
        if state.containers.contains_key(key) {
            return Some(key.to_owned());
        }
        state
            .containers
            .values()
            .find(|c| c.name == key)
            .map(|c| c.id.clone())
    }

    fn image_by(state: &State, key: &str) -> Option<String> {
        if state.images.contains_key(key) {
            return Some(key.to_owned());
        }
        state
            .images
            .values()
            .find(|i| i.reference.as_deref() == Some(key))
            .map(|i| i.id.clone())
    }

    fn inspect(c: &Container) -> Value {
        let mut body = body("inspect-created");
        let time = |t: Option<Timestamp>| t.map_or(ZERO.to_owned(), |t| t.to_string());
        body["Id"] = json!(c.id);
        body["Name"] = json!(format!("/{}", c.name));
        body["Created"] = json!(c.created.to_string());
        body["Image"] = json!(c.image);
        body["State"]["Status"] = json!(c.status);
        body["State"]["Running"] = json!(c.status == "running");
        body["State"]["StartedAt"] = json!(time(c.started));
        body["State"]["FinishedAt"] = json!(time(c.finished));
        body["Config"]["Labels"] = Value::Object(c.labels.clone());
        body["HostConfig"]["Memory"] = json!(c.memory);
        // The engine answers a bind mount as its type, source and destination.
        body["Mounts"] = c
            .mounts
            .iter()
            .map(|m| json!({"Type": m["Type"], "Source": m["Source"], "Destination": m["Target"], "RW": !m["ReadOnly"].as_bool().unwrap_or(false)}))
            .collect();
        body
    }

    fn summary(c: &Container) -> Value {
        json!({"Id": c.id, "Names": [format!("/{}", c.name)], "Labels": c.labels, "State": c.status, "Image": c.image})
    }

    fn image_summary(i: &Image) -> Value {
        json!({"Id": i.id, "RepoTags": i.reference.iter().collect::<Vec<_>>(), "Labels": i.labels, "Created": i.created.as_second()})
    }

    fn exchange(&self, request: &HttpRequest) -> HttpResponse {
        if let (Some(req_api), _) = split_api_prefix(&request.path) {
            let max_api = self
                .api
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let min_api = self
                .min_api
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let (Some(req), Some(max), Some(min)) = (
                sw_provider_docker::wire::parse_api_version(req_api),
                sw_provider_docker::wire::parse_api_version(&max_api),
                sw_provider_docker::wire::parse_api_version(&min_api),
            ) {
                if req > max {
                    return message(
                        400,
                        format!(
                            "client version {req_api} is too new. Maximum supported API version is {max_api}"
                        ),
                    );
                }
                if req < min {
                    return message(
                        400,
                        format!(
                            "client version {req_api} is too old. Minimum supported API version is {min_api}"
                        ),
                    );
                }
            }
        }
        let (segments, query) = route(&request.path);
        let body: Value = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        let seg: Vec<&str> = segments.iter().map(String::as_str).collect();
        let mut state = self.lock();
        match (request.method.as_str(), seg.as_slice()) {
            ("GET", ["version"]) => {
                let mut version = body_of("version");
                version["ApiVersion"] = json!(
                    self.api
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                );
                version["MinAPIVersion"] = json!(
                    self.min_api
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                );
                answer(200, &version)
            }
            ("GET", ["info"]) => answer(200, &body_of("info")),
            ("GET", ["containers", "json"]) => {
                let labels = wanted(&query);
                let all = *self
                    .ignore_filters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let rows: Vec<Value> = state
                    .containers
                    .values()
                    .filter(|c| all || matches(&c.labels, &labels))
                    .map(Self::summary)
                    .collect();
                answer(200, &json!(rows))
            }
            ("GET", ["containers", key, "json"]) => match Self::by(&state, key) {
                Some(id) => answer(200, &Self::inspect(&state.containers[&id])),
                None => message(404, format!("No such container: {key}")),
            },
            ("POST", ["containers", "create"]) => {
                let name = query.get("name").cloned().unwrap_or_default();
                let image = body["Image"].as_str().unwrap_or_default();
                let Some(image) = Self::image_by(&state, image) else {
                    return message(404, format!("No such image: {image}"));
                };
                if let Some(holder) = Self::by(&state, &name) {
                    return message(
                        409,
                        format!(
                            "Conflict. The container name \"/{name}\" is already in use by container \"{holder}\". You have to remove (or rename) that container to be able to reuse that name."
                        ),
                    );
                }
                let created = self.stamp(&mut state);
                state.next += 1;
                let id = format!("{:064x}", 0xc0_0000 + state.next);
                let mut labels = state.images[&image].labels.clone();
                labels.extend(body["Labels"].as_object().cloned().unwrap_or_default());
                let files = state.images[&image].files.clone();
                state.containers.insert(
                    id.clone(),
                    Container {
                        id: id.clone(),
                        name,
                        labels,
                        image,
                        status: "created",
                        created,
                        started: None,
                        finished: None,
                        memory: body["HostConfig"]["Memory"].as_i64().unwrap_or(0),
                        mounts: body["HostConfig"]["Mounts"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default(),
                        files,
                        staged: BTreeMap::new(),
                        staged_modes: BTreeMap::new(),
                    },
                );
                answer(201, &json!({"Id": id, "Warnings": []}))
            }
            ("POST", ["containers", key, verb @ ("start" | "stop")]) => {
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let stamp = self.stamp(&mut state);
                let c = state.containers.get_mut(&id).expect("held");
                let running = c.status == "running";
                match (*verb, running) {
                    ("start", true) | ("stop", false) => answer(304, &Value::Null),
                    ("start", false) => {
                        c.status = "running";
                        c.started = Some(stamp);
                        answer(204, &Value::Null)
                    }
                    _ => {
                        c.status = "exited";
                        c.finished = Some(stamp);
                        answer(204, &Value::Null)
                    }
                }
            }
            ("DELETE", ["containers", key]) => {
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let force = query.get("force").is_some_and(|f| f == "true");
                if state.containers[&id].status == "running" && !force {
                    return message(
                        409,
                        format!(
                            "cannot remove container \"{key}\": container is running: stop the container before removing or force remove"
                        ),
                    );
                }
                state.containers.remove(&id);
                answer(204, &Value::Null)
            }
            ("POST", ["commit"]) => {
                let key = query.get("container").cloned().unwrap_or_default();
                let Some(cid) = Self::by(&state, &key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let created = self.stamp(&mut state);
                state.next += 1;
                let id = format!("sha256:{:064x}", 0x1a_0000 + state.next);
                let reference = format!(
                    "{}:{}",
                    query.get("repo").cloned().unwrap_or_default(),
                    query.get("tag").cloned().unwrap_or_default()
                );
                for image in state.images.values_mut() {
                    if image.reference.as_deref() == Some(reference.as_str()) {
                        image.reference = None;
                    }
                }
                let c = &state.containers[&cid];
                let mut labels = c.labels.clone();
                labels.extend(body["Labels"].as_object().cloned().unwrap_or_default());
                let image = Image {
                    id: id.clone(),
                    reference: Some(reference),
                    labels,
                    created,
                    files: c.files.clone(),
                };
                state.images.insert(id.clone(), image);
                answer(201, &json!({"Id": id}))
            }
            ("GET", ["images", "json"]) => {
                let labels = wanted(&query);
                let rows: Vec<Value> = state
                    .images
                    .values()
                    .filter(|i| matches(&i.labels, &labels))
                    .map(Self::image_summary)
                    .collect();
                answer(200, &json!(rows))
            }
            ("GET", ["images", key, "json"]) => match Self::image_by(&state, key) {
                Some(id) => {
                    let i = &state.images[&id];
                    answer(
                        200,
                        &json!({"Id": i.id, "RepoTags": i.reference.iter().collect::<Vec<_>>(), "Config": {"Labels": i.labels}, "Created": i.created.to_string()}),
                    )
                }
                None => message(404, format!("No such image: {key}")),
            },
            ("DELETE", ["images", key]) => match Self::image_by(&state, key) {
                Some(id) => {
                    let used = state.containers.values().any(|c| c.image == id);
                    let by_tag = state.images[&id].reference.as_deref() == Some(*key);
                    let force = query.get("force").is_some_and(|f| f == "true");
                    match (used, by_tag, force) {
                        // The engine keeps an image a container uses: a forced removal by
                        // its tag untags it (recorded in `image-untag`).
                        (true, true, true) => {
                            if let Some(image) = state.images.get_mut(&id) {
                                image.reference = None;
                            }
                            answer(200, &json!([{"Untagged": key}]))
                        }
                        (true, _, _) => message(
                            409,
                            format!(
                                "conflict: unable to delete {key} (must be forced) - container is using its referenced image {id}"
                            ),
                        ),
                        _ => {
                            state.images.remove(&id);
                            answer(200, &json!([{"Deleted": id}]))
                        }
                    }
                }
                None => message(404, format!("No such image: {key}")),
            },
            ("POST", ["containers", key, "rename"]) => {
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let name = query.get("name").cloned().unwrap_or_default();
                if let Some(holder) = Self::by(&state, &name) {
                    return message(
                        409,
                        format!(
                            "Error when allocating new name: Conflict. The container name \"/{name}\" is already in use by container \"{holder}\"."
                        ),
                    );
                }
                if let Some(c) = state.containers.get_mut(&id) {
                    c.name = name;
                }
                answer(204, &Value::Null)
            }
            ("GET", ["images", key, "get"]) => match Self::image_by(&state, key) {
                Some(id) => {
                    let i = &state.images[&id];
                    let tarball = json!({"id": i.id, "reference": i.reference, "labels": i.labels, "files": i.files});
                    HttpResponse {
                        status: 200,
                        headers: vec![("Content-Type".into(), "application/x-tar".into())],
                        body: tarball.to_string().into_bytes(),
                    }
                }
                None => message(404, format!("No such image: {key}")),
            },
            ("POST", ["images", "load"]) => {
                let raw: Value = request
                    .body
                    .as_deref()
                    .and_then(|b| serde_json::from_slice(b).ok())
                    .unwrap_or(Value::Null);
                let Some(id) = raw["id"].as_str() else {
                    return answer(
                        200,
                        &json!({"errorDetail": {"message": "unexpected EOF"}, "error": "unexpected EOF"}),
                    );
                };
                let created = self.stamp(&mut state);
                let reference = raw["reference"].as_str().map(str::to_owned);
                state.images.insert(
                    id.to_owned(),
                    Image {
                        id: id.to_owned(),
                        reference: reference.clone(),
                        labels: raw["labels"].as_object().cloned().unwrap_or_default(),
                        created,
                        files: serde_json::from_value(raw["files"].clone()).unwrap_or_default(),
                    },
                );
                answer(
                    200,
                    &json!({"stream": format!("Loaded image: {}\n", reference.unwrap_or_default())}),
                )
            }
            ("HEAD", ["containers", key, "archive"]) => {
                self.archive_calls.fetch_add(1, Ordering::SeqCst);
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let target = query.get("path").cloned().unwrap_or_default();
                let stat = if let Some(root) = self.real_root() {
                    let disk_path = root.join(target.trim_start_matches('/'));
                    match std::fs::symlink_metadata(&disk_path) {
                        Ok(meta) => {
                            let ft = meta.file_type();
                            let (mode, size, link_target) = if ft.is_symlink() {
                                let lt = std::fs::read_link(&disk_path)
                                    .ok()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_default();
                                (0x0800_0000u32 | 0o777, 0u64, lt)
                            } else if ft.is_dir() {
                                (0x8000_0000u32 | 0o755, 0u64, String::new())
                            } else {
                                #[cfg(unix)]
                                let perm = {
                                    use std::os::unix::fs::PermissionsExt as _;
                                    meta.permissions().mode() & 0o777
                                };
                                #[cfg(not(unix))]
                                let perm = 0o600u32;
                                (perm, meta.len(), String::new())
                            };
                            Some(json!({
                                "name": target.rsplit('/').next().unwrap_or(""),
                                "size": size,
                                "mode": mode,
                                "linkTarget": link_target,
                            }))
                        }
                        Err(_) => None,
                    }
                } else {
                    let c = &state.containers[&id];
                    if let Some(bytes) = c.staged.get(&target) {
                        let perm = c.staged_modes.get(&target).copied().unwrap_or(0o600);
                        Some(json!({
                            "name": target.rsplit('/').next().unwrap_or(""),
                            "size": bytes.len() as u64,
                            "mode": perm,
                            "linkTarget": "",
                        }))
                    } else {
                        let prefix = format!("{}/", target.trim_end_matches('/'));
                        let is_dir = target == "/"
                            || target == "/root"
                            || c.staged.keys().any(|k| k.starts_with(&prefix));
                        is_dir.then(|| {
                            json!({
                                "name": target.rsplit('/').next().unwrap_or(""),
                                "size": 0u64,
                                "mode": 0x8000_0000u32 | 0o755,
                                "linkTarget": "",
                            })
                        })
                    }
                };
                let Some(stat) = stat else {
                    return message(
                        404,
                        format!("Could not find the file {target} in container {id}"),
                    );
                };
                let encoded = encode_base64(stat.to_string().as_bytes());
                HttpResponse {
                    status: 200,
                    headers: vec![("X-Docker-Container-Path-Stat".into(), encoded)],
                    body: Vec::new(),
                }
            }
            ("PUT", ["containers", key, "archive"]) => {
                self.archive_calls.fetch_add(1, Ordering::SeqCst);
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let dest = query.get("path").cloned().unwrap_or_default();
                let raw = request.body.as_deref().unwrap_or_default();
                let Some((name, mode, payload)) = parse_fake_tar(raw) else {
                    return message(400, "invalid tar archive".into());
                };
                let full = format!("{}/{}", dest.trim_end_matches('/'), name);
                if let Some(root) = self.real_root() {
                    let path = root.join(full.trim_start_matches('/'));
                    if query
                        .get("noOverwriteDirNonDir")
                        .is_some_and(|v| v == "true")
                        && path.is_dir()
                    {
                        return message(409, format!("cannot overwrite directory {full}"));
                    }
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent).expect("the archive's directory");
                    }
                    std::fs::write(&path, &payload).expect("the archive's file");
                }
                let c = state.containers.get_mut(&id).expect("held");
                c.staged.insert(full.clone(), payload);
                c.staged_modes.insert(full, mode);
                answer(200, &Value::Null)
            }
            ("GET", ["containers", key, "archive"]) => {
                self.archive_calls.fetch_add(1, Ordering::SeqCst);
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                let target = query.get("path").cloned().unwrap_or_default();
                let found = if let Some(root) = self.real_root() {
                    let disk_path = root.join(target.trim_start_matches('/'));
                    std::fs::read(&disk_path).ok().map(|b| {
                        #[cfg(unix)]
                        let m = {
                            use std::os::unix::fs::PermissionsExt as _;
                            std::fs::metadata(&disk_path)
                                .map(|md| md.permissions().mode() & 0o777)
                                .unwrap_or(0o600)
                        };
                        #[cfg(not(unix))]
                        let m = 0o600u32;
                        (b, m)
                    })
                } else {
                    let c = &state.containers[&id];
                    c.staged
                        .get(&target)
                        .cloned()
                        .map(|b| (b, c.staged_modes.get(&target).copied().unwrap_or(0o600)))
                };
                let Some((bytes, mode)) = found else {
                    return message(
                        404,
                        format!("Could not find the file {target} in container {id}"),
                    );
                };
                let leaf = target.rsplit('/').next().unwrap_or("file");
                let tar = build_fake_tar(leaf, &bytes, mode);
                HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: tar,
                }
            }
            ("POST", ["containers", key, "exec"]) => {
                let Some(id) = Self::by(&state, key) else {
                    return message(404, format!("No such container: {key}"));
                };
                if state.containers[&id].status != "running" {
                    return message(409, format!("container {id} is not running"));
                }
                state.next += 1;
                let exec = format!("{:064x}", 0xe0_0000 + state.next);
                let argv = body["Cmd"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                state.execs.insert(
                    exec.clone(),
                    Exec {
                        container: id,
                        argv,
                        dir: body["WorkingDir"].as_str().unwrap_or_default().to_owned(),
                        exit: None,
                    },
                );
                answer(201, &json!({"Id": exec}))
            }
            ("POST", ["exec", exec, "start"]) => {
                let Some(e) = state.execs.get(*exec).cloned() else {
                    return message(404, format!("No such exec instance: {exec}"));
                };
                let c = state.containers.get_mut(&e.container).expect("held");
                let (status, out, err) = match self.real_root() {
                    Some(root) => run_for_real(&root, &e.argv, &e.dir),
                    None => run(&e.argv, &mut c.files, &mut c.staged, &mut c.staged_modes),
                };
                state.execs.get_mut(*exec).expect("held").exit = Some(status);
                let mut stream = Vec::new();
                for (kind, bytes) in [(2u8, err), (1u8, out)] {
                    if !bytes.is_empty() {
                        stream.push(kind);
                        stream.extend_from_slice(&[0, 0, 0]);
                        stream.extend_from_slice(
                            &u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes(),
                        );
                        stream.extend_from_slice(&bytes);
                    }
                }
                HttpResponse {
                    status: 200,
                    headers: vec![(
                        "Content-Type".into(),
                        "application/vnd.docker.raw-stream".into(),
                    )],
                    body: stream,
                }
            }
            ("GET", ["exec", exec, "json"]) => match state.execs.get(*exec) {
                Some(e) => answer(
                    200,
                    &json!({"ID": exec, "Running": false, "ExitCode": e.exit}),
                ),
                None => message(404, format!("No such exec instance: {exec}")),
            },
            ("POST", ["volumes", "create"]) => {
                let name = body["Name"].as_str().unwrap_or_default().to_owned();
                if !state.volumes.contains_key(&name) {
                    let created = self.stamp(&mut state);
                    let labels = body["Labels"].as_object().cloned().unwrap_or_default();
                    state.volumes.insert(
                        name.clone(),
                        Volume {
                            name: name.clone(),
                            labels,
                            created,
                        },
                    );
                }
                answer(201, &Self::volume(&state.volumes[&name]))
            }
            ("GET", ["volumes"]) => {
                let labels = wanted(&query);
                let all = *self
                    .ignore_filters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let rows: Vec<Value> = state
                    .volumes
                    .values()
                    .filter(|v| all || matches(&v.labels, &labels))
                    .map(Self::volume)
                    .collect();
                answer(200, &json!({"Volumes": rows, "Warnings": null}))
            }
            ("DELETE", ["volumes", name]) => match state.volumes.remove(*name) {
                Some(_) => answer(204, &Value::Null),
                None => message(404, format!("get {name}: no such volume")),
            },
            _ => message(
                404,
                format!("page not found: {} {}", request.method, request.path),
            ),
        }
    }

    /// A volume as the engine answers it: dated to the second in the host's offset, as
    /// `testdata/engine/volume-create.json` recorded it.
    fn volume(v: &Volume) -> Value {
        let created = v
            .created
            .to_zoned(jiff::tz::TimeZone::fixed(jiff::tz::offset(1)))
            .strftime("%Y-%m-%dT%H:%M:%S%:z")
            .to_string();
        json!({"Name": v.name, "Labels": v.labels, "CreatedAt": created, "Driver": "local"})
    }

    /// Adds a volume someone else made, as the engine would hold it.
    pub fn foreign_volume(&self, name: &str, labels: Value) {
        let mut state = self.lock();
        let created = self.stamp(&mut state);
        state.volumes.insert(
            name.to_owned(),
            Volume {
                name: name.to_owned(),
                labels: labels.as_object().cloned().unwrap_or_default(),
                created,
            },
        );
    }

    /// The engine's volumes.
    pub fn volumes(&self) -> Vec<Volume> {
        self.lock().volumes.values().cloned().collect()
    }
}

fn body_of(name: &str) -> Value {
    body(name)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn parse_fake_tar(raw: &[u8]) -> Option<(String, u32, Vec<u8>)> {
    let mut off = 0usize;
    let mut pax_path: Option<String> = None;
    while off + 512 <= raw.len() {
        let hdr = &raw[off..off + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let tf = hdr[156];
        let size_s = std::str::from_utf8(&hdr[124..136])
            .ok()?
            .trim_matches(['\0', ' ']);
        let size = usize::from_str_radix(size_s, 8).ok()?;
        let data = raw.get(off + 512..off + 512 + size)?;
        if tf == b'x' {
            let text = std::str::from_utf8(data).ok()?;
            for line in text.lines() {
                if let Some((_, kv)) = line.split_once(' ')
                    && let Some(val) = kv.strip_prefix("path=")
                {
                    pax_path = Some(val.to_owned());
                }
            }
            off += 512 + size.next_multiple_of(512);
            continue;
        }
        let end = hdr[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = pax_path.unwrap_or_else(|| String::from_utf8_lossy(&hdr[..end]).into_owned());
        let mode_s = std::str::from_utf8(&hdr[100..108])
            .ok()?
            .trim_matches(['\0', ' ']);
        let mode = u32::from_str_radix(mode_s, 8).unwrap_or(0o600) & 0o777;
        return Some((name, mode, data.to_vec()));
    }
    None
}

fn build_fake_tar(leaf: &str, bytes: &[u8], mode: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let header_name = if leaf.len() > 100 {
        let mut rec = format!(" path={leaf}\n");
        let mut total = rec.len() + 1;
        loop {
            let digits = total.to_string().len();
            if digits + rec.len() == total {
                break;
            }
            total = digits + rec.len();
        }
        rec = format!("{total}{rec}");
        let mut ph = [0u8; 512];
        ph[..10].copy_from_slice(b"PaxHeader/");
        ph[100..108].copy_from_slice(b"0000644\0");
        ph[108..116].copy_from_slice(b"0000000\0");
        ph[116..124].copy_from_slice(b"0000000\0");
        let psz = format!("{:011o}\0", rec.len());
        ph[124..136].copy_from_slice(psz.as_bytes());
        ph[136..148].copy_from_slice(b"00000000000\0");
        ph[148..156].fill(b' ');
        ph[156] = b'x';
        ph[257..263].copy_from_slice(b"ustar\0");
        ph[263..265].copy_from_slice(b"00");
        let pcs: u32 = ph.iter().map(|b| u32::from(*b)).sum();
        let pcs_s = format!("{pcs:06o}\0 ");
        ph[148..156].copy_from_slice(pcs_s.as_bytes());
        out.extend_from_slice(&ph);
        out.extend_from_slice(rec.as_bytes());
        out.resize(out.len().next_multiple_of(512), 0);
        "pax-entry"
    } else {
        leaf
    };
    let mut header = [0u8; 512];
    let nb = header_name.as_bytes();
    header[..nb.len()].copy_from_slice(nb);
    let mf = format!("{:07o}\0", mode & 0o777);
    header[100..108].copy_from_slice(mf.as_bytes());
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let sz = format!("{:011o}\0", bytes.len());
    header[124..136].copy_from_slice(sz.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let csum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    let csum_s = format!("{csum:06o}\0 ");
    header[148..156].copy_from_slice(csum_s.as_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(bytes);
    out.resize(out.len().next_multiple_of(512) + 1024, 0);
    out
}

/// The fake's commands: `sh -c "echo W > P"` writes a file, `cat P` reads one, `cat` echoes
/// stdin staged by the stdin wrapper, `false` fails, and anything else prints what it ran.
fn run(
    argv: &[String],
    files: &mut BTreeMap<String, String>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    staged_modes: &mut BTreeMap<String, u32>,
) -> (i64, Vec<u8>, Vec<u8>) {
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    if let Some((out, err)) = sw_conformance::binary_output_reply(argv) {
        return (0, out.to_vec(), err.to_vec());
    }
    if let [
        "sh",
        "-c",
        _,
        "sw-docker-prepare",
        parent_dir,
        dest_leaf,
        _stage_dir,
    ] = words.as_slice()
    {
        if staged.contains_key(*parent_dir) {
            return (77, Vec::new(), b"parent is a file\n".to_vec());
        }
        let full = if *parent_dir == "/" {
            format!("/{dest_leaf}")
        } else {
            format!("{parent_dir}/{dest_leaf}")
        };
        let prefix = format!("{}/", full.trim_end_matches('/'));
        if staged.keys().any(|k| k.starts_with(&prefix)) {
            return (77, Vec::new(), b"dest is dir\n".to_vec());
        }
        return (0, Vec::new(), Vec::new());
    }
    if let ["sh", "-c", _, "sw-docker-cleanup", parent_dir, stage_dir] = words.as_slice() {
        let prefix = if *parent_dir == "/" {
            format!("/{stage_dir}/")
        } else {
            format!("{parent_dir}/{stage_dir}/")
        };
        staged.retain(|k, _| !k.starts_with(&prefix));
        staged_modes.retain(|k, _| !k.starts_with(&prefix));
        return (0, Vec::new(), Vec::new());
    }
    if let [
        "sh",
        "-c",
        _,
        "sw-docker-commit",
        parent_dir,
        dest_leaf,
        stage_dir,
        stage_leaf,
        exp_size,
        exp_sha,
        mode_octal,
    ] = words.as_slice()
    {
        let stage = if *parent_dir == "/" {
            format!("/{stage_dir}/{stage_leaf}")
        } else {
            format!("{parent_dir}/{stage_dir}/{stage_leaf}")
        };
        let dest = if *parent_dir == "/" {
            format!("/{dest_leaf}")
        } else {
            format!("{parent_dir}/{dest_leaf}")
        };
        let Some(bytes) = staged.remove(&stage) else {
            return (76, Vec::new(), b"missing stage\n".to_vec());
        };
        staged_modes.remove(&stage);
        let prefix = format!("{}/", dest.trim_end_matches('/'));
        if staged.keys().any(|k| k.starts_with(&prefix)) {
            return (77, Vec::new(), b"dest is dir\n".to_vec());
        }
        let got_sha: String = sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if bytes.len().to_string() != *exp_size || got_sha != *exp_sha {
            return (76, Vec::new(), b"integrity mismatch\n".to_vec());
        }
        let mode = u32::from_str_radix(mode_octal, 8).unwrap_or(0o600) & 0o777;
        staged.insert(dest.clone(), bytes);
        staged_modes.insert(dest, mode);
        return (0, Vec::new(), Vec::new());
    }
    if let ["sh", "-c", script, "sw-transfer", operand] = words.as_slice()
        && script.contains("hash_file")
    {
        let abs = if operand.starts_with('/') {
            (*operand).to_owned()
        } else {
            format!("/root/{}", operand.trim_start_matches("./"))
        };
        if let Some(bytes) = staged.get(&abs) {
            let mode = staged_modes.get(&abs).copied().unwrap_or(0o644);
            let digest: String = sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            return (
                0,
                format!("reg\t{}\t{digest}\t{mode:o}\n", bytes.len()).into_bytes(),
                Vec::new(),
            );
        }
        let prefix = format!("{}/", abs.trim_end_matches('/'));
        if staged.keys().any(|k| k.starts_with(&prefix)) {
            return (0, b"dir\t0\t\t755\n".to_vec(), Vec::new());
        }
        return (0, b"absent\n".to_vec(), Vec::new());
    }
    if let ["sh", "-c", _, "forge-stdin", path, inner @ ..] = words.as_slice() {
        let Some(stdin) = staged.remove(*path) else {
            return (
                1,
                Vec::new(),
                format!("missing staged stdin {path}\n").into_bytes(),
            );
        };
        let inner_owned: Vec<String> = inner.iter().map(|s| (*s).to_owned()).collect();
        if let Some(reply) = sw_conformance::stdin_digest_reply(&inner_owned, Some(&stdin)) {
            return (0, reply.into_bytes(), Vec::new());
        }
        return match inner {
            ["cat"] => (0, stdin, Vec::new()),
            _ => (0, stdin, Vec::new()),
        };
    }
    match words.as_slice() {
        ["sh", "-c", script] => {
            let parts: Vec<&str> = script.split_whitespace().collect();
            match parts.as_slice() {
                ["echo", word, ">", path] => {
                    files.insert((*path).to_owned(), format!("{word}\n"));
                    (0, Vec::new(), Vec::new())
                }
                ["exit", status] if status.parse::<i64>().is_ok() => {
                    (status.parse().unwrap_or_default(), Vec::new(), Vec::new())
                }
                _ => (0, format!("ran {script}\n").into_bytes(), Vec::new()),
            }
        }
        ["cat", path] => match files.get(*path) {
            Some(text) => (0, text.clone().into_bytes(), Vec::new()),
            None => (
                1,
                Vec::new(),
                format!("cat: can't open '{path}': No such file or directory\n").into_bytes(),
            ),
        },
        ["false"] => (1, Vec::new(), Vec::new()),
        _ => (
            0,
            format!("ran {}\n", argv.join(" ")).into_bytes(),
            Vec::new(),
        ),
    }
}

/// Runs `argv` for real in `dir` under `root`, the staged standard input's path read under
/// `root` too, as the container would see its own files.
fn run_for_real(root: &Path, argv: &[String], dir: &str) -> (i64, Vec<u8>, Vec<u8>) {
    let mut argv = argv.to_vec();
    if matches!(
        argv.get(3).map(String::as_str),
        Some("forge-stdin" | "sw-docker-prepare" | "sw-docker-commit" | "sw-docker-cleanup")
    ) && let Some(container_path) = argv.get_mut(4)
    {
        let real_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        *container_path = real_root
            .join(container_path.trim_start_matches('/'))
            .display()
            .to_string();
    }
    let Some((program, args)) = argv.split_first() else {
        return (127, Vec::new(), b"no command\n".to_vec());
    };
    let dir = root.join(dir.trim_start_matches('/'));
    if !dir.is_dir() {
        let err = format!(
            "OCI runtime exec failed: chdir to {} failed\n",
            dir.display()
        );
        return (126, Vec::new(), err.into_bytes());
    }
    match std::process::Command::new(program)
        .args(args)
        .current_dir(&dir)
        .env("HOME", root.join("root"))
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(out) => (
            i64::from(out.status.code().unwrap_or(-1)),
            out.stdout,
            out.stderr,
        ),
        Err(e) => (127, Vec::new(), format!("{program}: {e}\n").into_bytes()),
    }
}

impl UnixHttp for FakeEngine {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        // A request with no time left times out unanswered, as `forged`'s client gives up on
        // one at once (finding F146).
        if request.timeout <= jiff::SignedDuration::ZERO {
            let timeout = request.timeout;
            let program = request.socket.display().to_string();
            return Box::pin(async move { Err(ProcessError::Timeout { program, timeout }) });
        }
        // The client's transfer, as forged's does it: an upload's body comes from its file, and
        // a successful download's body goes into a new file.
        let mut request = request;
        if let Transfer::Upload(path) = &request.transfer {
            match std::fs::read(path) {
                Ok(bytes) => request.body = Some(bytes),
                Err(e) => {
                    let message = format!("{}: {e}", path.display());
                    return Box::pin(async move {
                        Err(ProcessError::Io {
                            program: "fake".into(),
                            message,
                        })
                    });
                }
            }
        }
        let mut answered = self.exchange(&request);
        let dl_target = match &request.transfer {
            Transfer::Download(path) => Some((path, None)),
            Transfer::DownloadBounded {
                path, max_bytes, ..
            } => Some((path, *max_bytes)),
            _ => None,
        };
        if let Some((path, max_bytes)) = dl_target
            && (200..300).contains(&answered.status)
        {
            if let Some(limit) = max_bytes
                && (answered.body.len() as u64) > limit
            {
                let message = format!("SW_BROKER_BODY_LIMIT: response body exceeded {limit} bytes");
                return Box::pin(async move {
                    Err(ProcessError::Io {
                        program: "fake".into(),
                        message,
                    })
                });
            }
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, &answered.body));
            if let Err(e) = written {
                let message = format!("{}: {e}", path.display());
                return Box::pin(async move {
                    Err(ProcessError::Io {
                        program: "fake".into(),
                        message,
                    })
                });
            }
            answered.body = Vec::new();
        }
        Box::pin(async move { Ok(answered) })
    }
}

/// One request the fault layer saw, and the resource it named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub method: String,
    pub path: String,
}

/// The suite's fault points at the socket, over any engine: a held request is never sent, a
/// request held after its effect is sent and its answer kept back, and a lost answer is sent
/// and dropped. It learns which container ID is which machine from the answers it passes on.
pub struct Faulting {
    inner: Arc<dyn UnixHttp>,
    prefix: String,
    faults: Mutex<Vec<Fault>>,
    ids: Mutex<BTreeMap<String, String>>,
    effects: Mutex<BTreeMap<String, usize>>,
    pub seen: Mutex<Vec<Seen>>,
}

impl std::fmt::Debug for Faulting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Faulting")
    }
}

/// What a request does, as a fault names it, with the machine it names.
fn named(
    segments: &[String],
    query: &BTreeMap<String, String>,
) -> Option<(&'static str, Option<String>)> {
    let seg: Vec<&str> = segments.iter().map(String::as_str).collect();
    match seg.as_slice() {
        ["containers", "create"] => Some(("create", query.get("name").cloned())),
        ["containers", "json"] => Some(("inventory", None)),
        ["containers", key, "json"] => Some(("inventory", Some((*key).to_owned()))),
        ["containers", key, "start"] => Some(("start", Some((*key).to_owned()))),
        ["containers", key, "stop"] => Some(("stop", Some((*key).to_owned()))),
        ["containers", key] if !key.is_empty() => Some(("delete", Some((*key).to_owned()))),
        ["commit"] => Some(("checkpoint", query.get("container").cloned())),
        // A restore in place's last step names the machine it renames the staged container to.
        ["containers", _, "rename"] => Some(("restore", query.get("name").cloned())),
        ["images", _] => Some(("retire", None)),
        ["exec", _, "start"] => Some(("exec", None)),
        _ => None,
    }
}

impl Faulting {
    pub fn new(inner: Arc<dyn UnixHttp>, prefix: &str) -> Arc<Self> {
        Arc::new(Self {
            inner,
            prefix: prefix.to_owned(),
            faults: Mutex::new(Vec::new()),
            ids: Mutex::new(BTreeMap::new()),
            effects: Mutex::new(BTreeMap::new()),
            seen: Mutex::new(Vec::new()),
        })
    }

    /// The writes the layer passed on: every request but a read.
    pub fn writes(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|s| s.method != "GET" && s.method != "HEAD")
            .cloned()
            .collect()
    }

    /// The machine a container name or ID is.
    fn machine(&self, key: &str) -> Option<String> {
        let name = match self
            .ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
        {
            Some(name) => name.clone(),
            None => key.to_owned(),
        };
        name.strip_prefix(&self.prefix).map(str::to_owned)
    }

    fn learn(&self, response: &HttpResponse, created: Option<&str>) {
        let Ok(body) = serde_json::from_slice::<Value>(&response.body) else {
            return;
        };
        let mut ids = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        let rows = body
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![body.clone()]);
        for row in rows {
            let Some(id) = row["Id"].as_str() else {
                continue;
            };
            let name = row["Name"]
                .as_str()
                .or_else(|| {
                    row["Names"]
                        .as_array()
                        .and_then(|n| n.first())
                        .and_then(Value::as_str)
                })
                .or(created);
            if let Some(name) = name {
                ids.insert(id.to_owned(), name.trim_start_matches('/').to_owned());
            }
        }
    }

    fn fault(&self, action: &str, machine: Option<&str>) -> Option<FaultKind> {
        let mut faults = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        let index = faults.iter().position(|f| {
            f.action.as_str() == action
                && match (&f.resource, machine) {
                    (None, None) => true,
                    // A fault on a whole listing never fires on one resource's read.
                    (None, Some(_)) => action != "inventory",
                    (Some(r), Some(m)) => r == m,
                    (Some(_), None) => false,
                }
        })?;
        let fault = &mut faults[index];
        let kind = fault.kind.clone();
        fault.times = fault.times.saturating_sub(1);
        if fault.times == 0 {
            faults.remove(index);
        }
        Some(kind)
    }

    fn count(&self, action: &str, status: u16) {
        if matches!(
            (action, status),
            ("create", 201)
                | ("start", 204)
                | ("stop", 204)
                | ("checkpoint", 201)
                | ("restore", 204)
                | ("retire", 200)
                | ("delete", 204)
                | ("exec", 200)
        ) {
            *self
                .effects
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(action.to_owned())
                .or_default() += 1;
        }
    }
}

impl UnixHttp for Faulting {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let (segments, query) = route(&request.path);
        let named = named(&segments, &query);
        let machine = named
            .as_ref()
            .and_then(|(_, key)| key.as_deref())
            .and_then(|key| self.machine(key));
        let fault = named
            .as_ref()
            .and_then(|(action, _)| self.fault(action, machine.as_deref()));
        if fault == Some(FaultKind::HangBefore) {
            return Box::pin(std::future::pending());
        }
        if fault == Some(FaultKind::FailRead) {
            return Box::pin(async {
                Ok(message(
                    500,
                    "the engine's read failed (an injected fault)".into(),
                ))
            });
        }
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Seen {
                method: request.method.clone(),
                path: request.path.clone(),
            });
        let created = query.get("name").cloned();
        let answer = now(self.inner.request(request));
        if let Ok(response) = &answer {
            self.learn(response, created.as_deref());
            if let Some((action, _)) = &named {
                self.count(action, response.status);
            }
        }
        match fault {
            Some(FaultKind::HangAfter) => Box::pin(std::future::pending()),
            Some(FaultKind::LoseAnswer) => Box::pin(async {
                Err(ProcessError::Io {
                    program: "dockerd".into(),
                    message: "the connection closed before the answer".into(),
                })
            }),
            _ => Box::pin(async move { answer }),
        }
    }
}

impl Faults for Faulting {
    fn inject(&self, fault: Fault) {
        self.faults
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(fault);
    }

    fn clear(&self) {
        self.faults
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn effects(&self, action: &Action) -> Option<usize> {
        Some(
            self.effects
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(action.as_str())
                .copied()
                .unwrap_or(0),
        )
    }
}

/// A clock for a test.
pub fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(
        "2026-11-10T16:30:00Z".parse().expect("an instant"),
    ))
}
