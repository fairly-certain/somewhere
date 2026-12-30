//! A fake `sw-machined` behind the kind's HTTP client: the recorded status, an
//! observation per machine shaped as the recorded one, a launch history, and the cold
//! start and stop the recorded exchanges show, with the conformance suite's fault points. It
//! answers on the first poll unless a fault holds the request, so the suite can poll it with
//! a no-op waker and move its manual clock.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use sw_compute::{
    Action, Clock, Fault, FaultKind, Faults, HttpRequest, HttpResponse, ManualClock, ProcessError,
    UnixHttp,
};
use sw_kernel_types::EffectFuture;

/// A recorded exchange.
pub(crate) fn recorded(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/runtime")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).expect("a recorded exchange");
    serde_json::from_str(&text).expect("a recorded exchange is JSON")
}

/// The recorded observation of the scratch machine, which every fake machine copies.
fn template() -> Value {
    let record = recorded("observations-stopped");
    record["response"]["body"]["machines"]
        .as_array()
        .and_then(|m| {
            m.iter()
                .find(|o| o["machine"]["spec"]["name"] == "int-0002")
                .cloned()
        })
        .expect("the scratch machine's observation")
}

struct Machine {
    observation: Value,
}

#[derive(Default)]
struct State {
    machines: BTreeMap<String, Machine>,
    /// The generation-clone records `GET /v1/generation-clones` answers.
    clones: Vec<Value>,
    launches: Vec<Value>,
    faults: Vec<Fault>,
    effects: BTreeMap<String, usize>,
    next: u64,
    /// The registry schema `/v1/status` reports in place of the recorded one, after an
    /// upgrade.
    upgraded: Option<u64>,
    /// Whether the runtime serves machine captures, which the recorded status predates.
    without_captures: bool,
    /// The captures, in the order they were made, shaped as `GET /v1/captures` lists them.
    captures: Vec<Value>,
    /// The restores in place, shaped as `GET /v1/capture-restores` lists them.
    restores: Vec<Value>,
}

/// The registry identity the fake runtime reports.
pub(crate) const REGISTRY: &str = "5eed5eed5eed5eed5eed5eed5eed5eed";

/// The fake runtime.
pub(crate) struct FakeRuntime {
    state: Mutex<State>,
    clock: Arc<ManualClock>,
}

impl std::fmt::Debug for FakeRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeRuntime")
    }
}

fn answer(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("X-Sw-Runtime-Protocol".into(), "1".into())],
        body: body.to_string().into_bytes(),
    }
}

fn refusal(status: u16, code: &str, message: &str) -> HttpResponse {
    answer(status, &json!({"code": code, "message": message}))
}

impl FakeRuntime {
    /// Makes the machine `id` a ready clone of the published application base, recorded as
    /// the runtime recorded int-0006's on 10 November 2026.
    pub(crate) fn publish(&self, id: &str) {
        let mut state = self.lock();
        let machine = state.machines.get_mut(id).expect("a machine");
        machine.observation["machine"]["spec"]["purpose"] = json!("generation-clone");
        let mut clone = recorded("generation-clones")["response"]["body"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["publication_id"].is_string()).cloned())
            .expect("the recorded published clone");
        clone["machine"] = machine.observation["machine"].clone();
        state.clones.push(clone);
    }

    /// A runtime that serves no machine captures, as the build recorded on 10 November did.
    pub(crate) fn without_captures(&self) {
        self.lock().without_captures = true;
    }

    /// The captures the runtime holds, retired ones included.
    pub(crate) fn captures(&self) -> Vec<Value> {
        self.lock().captures.clone()
    }

    fn id(state: &mut State, base: u64) -> String {
        state.next += 1;
        format!("{:032x}", base + state.next)
    }

    /// A capture of the stopped machine `id` under `request`, the same one for the same
    /// request, written as `cli/internal/machined/captures.go` answers it.
    fn capture(&self, state: &mut State, id: &str, body: &Value) -> HttpResponse {
        let request = body["request_id"].as_str().unwrap_or("");
        if let Some(found) = state.captures.iter().find(|c| c["request_id"] == request) {
            return answer(200, found);
        }
        let Some(machine) = state.machines.get(id) else {
            return refusal(
                404,
                "capture-unknown-machine",
                "this runtime holds no such machine",
            );
        };
        if machine.observation["state"] != "stopped" {
            return refusal(
                409,
                "capture-machine-running",
                "stop the machine before a capture",
            );
        }
        let capture = json!({
            "id": Self::id(state, 0xc0de_0000), "request_id": request, "actor_uid": 1000,
            "name": body["name"], "machine_id": id,
            "layout_id": "1a10000000000000000000000000000a",
            "generation_id": Self::id(state, 0x9e7e_0000), "stage": "ready",
            "snapshots": [{"id": "5a00000000000000000000000000000a", "guid": "8001"}],
            "created_at": self.clock.now().to_string(), "updated_at": self.clock.now().to_string(),
        });
        state.captures.push(capture.clone());
        *state
            .effects
            .entry(Action::CHECKPOINT.as_str().into())
            .or_default() += 1;
        answer(200, &capture)
    }

    /// A restore in place: only to the machine's newest capture not retired.
    fn restore(&self, state: &mut State, capture: &str, body: &Value) -> HttpResponse {
        let request = body["request_id"].as_str().unwrap_or("");
        let machine = body["machine_id"].as_str().unwrap_or("");
        if let Some(found) = state.restores.iter().find(|r| r["request_id"] == request) {
            return answer(200, found);
        }
        let Some(held) = state.captures.iter().find(|c| c["id"] == capture).cloned() else {
            return refusal(404, "capture-unknown", "no such capture");
        };
        if held["stage"] != "ready" {
            return refusal(409, "capture-retired", "the capture is retired");
        }
        if held["machine_id"] != machine {
            return refusal(409, "capture-foreign", "the capture is of another machine");
        }
        let newest = state
            .captures
            .iter()
            .rev()
            .find(|c| c["machine_id"] == machine && c["stage"] == "ready");
        if newest.is_some_and(|n| n["id"] != capture) {
            return refusal(
                409,
                "capture-superseded",
                "a newer snapshot supersedes the capture",
            );
        }
        let Some(observed) = state.machines.get(machine).map(|m| m.observation.clone()) else {
            return refusal(404, "capture-unknown-machine", "no such machine");
        };
        if observed["state"] != "stopped" {
            return refusal(409, "capture-machine-running", "stop the machine first");
        }
        let id = Self::id(state, 0x4e57_0000);
        // The restore's instant is after every change recorded, so the Generation moves.
        let at = self.clock.now()
            + jiff::SignedDuration::from_millis(i64::try_from(state.next).unwrap_or(0));
        let restore = json!({
            "id": id, "request_id": request, "actor_uid": 1000, "capture_id": capture,
            "machine_id": machine, "generation_id": held["generation_id"], "stage": "ready",
            "rolled_back": 1, "created_at": at.to_string(), "updated_at": at.to_string(),
        });
        state.restores.push(restore.clone());
        if let Some(m) = state.machines.get_mut(machine) {
            m.observation["capture_restore"] = json!({"id": id, "capture_id": capture, "stage": "ready", "updated_at": at.to_string()});
        }
        *state
            .effects
            .entry(Action::RESTORE.as_str().into())
            .or_default() += 1;
        answer(200, &restore)
    }

    /// A retire: refused while a machine cloned from the capture stands.
    fn retire(&self, state: &mut State, capture: &str, body: &Value) -> HttpResponse {
        let request = body["request_id"].as_str().unwrap_or("");
        let Some(index) = state.captures.iter().position(|c| c["id"] == capture) else {
            return refusal(404, "capture-unknown", "no such capture");
        };
        let held = state.captures[index].clone();
        if held["stage"] == "retired" {
            return if held["retire_request_id"] == request {
                answer(200, &held)
            } else {
                refusal(409, "capture-retired", "retired by another request")
            };
        }
        let standing = state.clones.iter().any(|c| {
            c["source"]["id"] == held["generation_id"]
                && c["machine"]["id"]
                    .as_str()
                    .is_some_and(|m| state.machines.contains_key(m))
        });
        if standing {
            return refusal(
                409,
                "capture-retained-by-machine",
                "a machine made from the capture stands",
            );
        }
        let capture = &mut state.captures[index];
        capture["stage"] = json!("retired");
        capture["retire_request_id"] = json!(request);
        capture["review_sha256"] = json!("0".repeat(64));
        capture["updated_at"] = json!(self.clock.now().to_string());
        let retired = capture.clone();
        *state
            .effects
            .entry(Action::RETIRE.as_str().into())
            .or_default() += 1;
        answer(200, &retired)
    }

    /// A generation clone of the published application base: a new stopped machine with its own ID.
    fn clone_publication(&self, state: &mut State, pub_id: &str, body: &Value) -> HttpResponse {
        let request = body["request_id"].as_str().unwrap_or("");
        if let Some(found) = state
            .clones
            .iter()
            .find(|c| c["request"]["request_id"] == request)
        {
            return answer(200, found);
        }
        let name = body["name"].as_str().unwrap_or("");
        if Self::exists(state, name) {
            return refusal(409, "generation-clone-incomplete", "the name is taken");
        }
        let id = Self::id(state, 0xc10a_0000);
        let created = self
            .clock
            .now()
            .checked_add(jiff::SignedDuration::from_millis(
                i64::try_from(state.next).unwrap_or(0),
            ))
            .expect("a timestamp");
        let mut observation = template();
        observation["machine"]["id"] = json!(id);
        observation["machine"]["spec"]["name"] = json!(name);
        observation["machine"]["spec"]["purpose"] = json!("generation-clone");
        observation["machine"]["spec"]["memory_mib"] = body["memory_mib"].clone();
        observation["machine"]["spec"]["cpus"] = body["cpus"].clone();
        observation["machine"]["created_at"] = json!(created.to_string());
        observation["state"] = json!("stopped");
        observation["desired"] = json!("stopped");
        observation["journal_updated_at"] = json!(created.to_string());
        let clone = json!({
            "id": Self::id(state, 0xc1ab_0000),
            "stage": "ready",
            "publication_id": pub_id,
            "candidate_id": "22222222222222222222222222222222",
            "request": {"request_id": request},
            "source": {
                "id": "33333333333333333333333333333333",
                "machine": {
                    "id": "44444444444444444444444444444444",
                    "created_at": self.clock.now().to_string(),
                    "architecture": "amd64",
                    "spec": {"name": "source", "image_sha256": ""}
                },
                "layout": {
                    "id": "1a10000000000000000000000000000a",
                    "machine_id": "44444444444444444444444444444444",
                    "actor_uid": 1000,
                    "request_id": request,
                    "storage": {"layout": 2, "machine_id": "44444444444444444444444444444444", "volumes": []},
                    "published_at": self.clock.now().to_string()
                },
                "actor_uid": 1000,
                "request_id": request,
                "stage": "ready",
                "snapshots": [],
                "created_at": self.clock.now().to_string(),
                "updated_at": self.clock.now().to_string()
            },
            "machine": observation["machine"],
        });
        state.machines.insert(id, Machine { observation });
        state.clones.push(clone.clone());
        *state
            .effects
            .entry(Action::CREATE.as_str().into())
            .or_default() += 1;
        answer(200, &clone)
    }

    /// Destroys a stopped or broken machine and removes it from observations.
    fn destroy(&self, state: &mut State, id: &str, body: &Value) -> HttpResponse {
        let request = body["request_id"].as_str().unwrap_or("");
        let Some(removed) = state.machines.remove(id) else {
            return refusal(404, "machine-not-found", "machine not found");
        };
        *state
            .effects
            .entry(Action::DELETE.as_str().into())
            .or_default() += 1;
        answer(
            200,
            &json!({
                "retirement": {
                    "machine": removed.observation["machine"],
                    "request_id": request
                },
                "force": body["force"].as_bool().unwrap_or(false)
            }),
        )
    }

    /// A generation clone of a capture: a new stopped machine with its own ID.
    fn clone_capture(&self, state: &mut State, body: &Value) -> HttpResponse {
        let request = body["request_id"].as_str().unwrap_or("");
        if let Some(found) = state
            .clones
            .iter()
            .find(|c| c["request"]["request_id"] == request)
        {
            return answer(200, found);
        }
        let Some(held) = state
            .captures
            .iter()
            .find(|c| c["generation_id"] == body["generation_id"] && c["stage"] == "ready")
            .cloned()
        else {
            return refusal(
                409,
                "generation-clone-incomplete",
                "disk generation is unknown or retired",
            );
        };
        let name = body["name"].as_str().unwrap_or("");
        if Self::exists(state, name) {
            return refusal(409, "generation-clone-incomplete", "the name is taken");
        }
        let id = Self::id(state, 0xc10e_0000);
        let mut observation = template();
        observation["machine"]["id"] = json!(id);
        observation["machine"]["spec"]["name"] = json!(name);
        observation["machine"]["spec"]["purpose"] = json!("generation-clone");
        observation["machine"]["spec"]["memory_mib"] = body["memory_mib"].clone();
        observation["machine"]["spec"]["cpus"] = body["cpus"].clone();
        observation["machine"]["created_at"] = json!(self.clock.now().to_string());
        observation["state"] = json!("stopped");
        observation["desired"] = json!("stopped");
        observation["journal_updated_at"] = json!(self.clock.now().to_string());
        let source = state
            .machines
            .get(held["machine_id"].as_str().unwrap_or(""))
            .map(|m| m.observation["machine"].clone())
            .unwrap_or_else(|| {
                json!({
                    "id": held["machine_id"],
                    "created_at": self.clock.now().to_string(),
                    "architecture": "amd64",
                    "spec": {"name": "source", "image_sha256": ""}
                })
            });
        let clone = json!({
            "id": Self::id(state, 0xc1c1_0000), "stage": "ready", "request": {"request_id": request},
            "source": {
                "id": held["generation_id"],
                "machine": source,
                "layout": {
                    "id": "1a10000000000000000000000000000a",
                    "machine_id": held["machine_id"],
                    "actor_uid": 1000,
                    "request_id": request,
                    "storage": {"layout": 2, "machine_id": held["machine_id"], "volumes": []},
                    "published_at": self.clock.now().to_string()
                },
                "actor_uid": 1000,
                "request_id": request,
                "stage": "ready",
                "snapshots": [],
                "created_at": self.clock.now().to_string(),
                "updated_at": self.clock.now().to_string()
            },
            "machine": observation["machine"],
        });
        state.machines.insert(id, Machine { observation });
        state.clones.push(clone.clone());
        *state
            .effects
            .entry(Action::RESTORE.as_str().into())
            .or_default() += 1;
        answer(200, &clone)
    }

    fn exists(state: &State, name: &str) -> bool {
        state
            .machines
            .values()
            .any(|m| m.observation["machine"]["spec"]["name"] == name)
    }

    /// The name of the machine a capture is of.
    fn captured_name(state: &State, capture: &str) -> Option<String> {
        let machine = state.captures.iter().find(|c| c["id"] == capture)?["machine_id"]
            .as_str()?
            .to_owned();
        Self::name_of(state, &machine)
    }

    /// Upgrades the runtime to registry schema `schema`, as a release that moves it would.
    pub(crate) fn upgrade(&self, schema: u64) {
        self.lock().upgraded = Some(schema);
    }

    /// A runtime holding `machines`, each `(id, name, state)`, on `clock`.
    pub(crate) fn new(clock: Arc<ManualClock>, machines: &[(&str, &str, &str)]) -> Arc<Self> {
        let mut state = State::default();
        for (id, name, observed) in machines {
            let mut observation = template();
            observation["machine"]["id"] = json!(id);
            observation["machine"]["spec"]["name"] = json!(name);
            observation["state"] = json!(observed);
            observation["desired"] = json!(observed);
            observation["journal_updated_at"] = json!(clock.now().to_string());
            state
                .machines
                .insert((*id).to_owned(), Machine { observation });
        }
        Arc::new(Self {
            state: Mutex::new(state),
            clock,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many starts or stops the runtime performed.
    pub(crate) fn performed(&self, action: &str) -> usize {
        self.lock().effects.get(action).copied().unwrap_or(0)
    }

    /// Observes the machine `id` in `state`, its desired state unchanged: the live runtime
    /// reports a running machine `unknown` while its guest's control channel does not answer.
    pub(crate) fn observe(&self, id: &str, state: &str) {
        let mut held = self.lock();
        let machine = held.machines.get_mut(id).expect("a machine");
        machine.observation["state"] = json!(state);
    }

    /// The observed state of the machine `id`.
    pub(crate) fn state_of(&self, id: &str) -> Option<String> {
        self.lock()
            .machines
            .get(id)
            .and_then(|m| m.observation["state"].as_str().map(str::to_owned))
    }

    /// The armed fault for `action` on the machine named `name`, used up once.
    fn fault(state: &mut State, action: &str, name: Option<&str>) -> Option<FaultKind> {
        let index = state.faults.iter().position(|f| {
            f.action.as_str() == action
                && (name.is_none() || f.resource.as_deref().is_none_or(|r| Some(r) == name))
        })?;
        let fault = &mut state.faults[index];
        let kind = fault.kind.clone();
        fault.times = fault.times.saturating_sub(1);
        if fault.times == 0 {
            state.faults.remove(index);
        }
        Some(kind)
    }

    fn observations(&self, state: &mut State) -> HttpResponse {
        if Self::fault(state, "inventory", None) == Some(FaultKind::FailRead) {
            return refusal(
                500,
                "machine-read-failed",
                "cannot read runtime machine definitions",
            );
        }
        let now = self.clock.now().to_string();
        let machines: Vec<Value> = state
            .machines
            .values()
            .map(|m| m.observation.clone())
            .collect();
        answer(
            200,
            &json!({"started_at": now, "completed_at": now, "machines": machines, "totals": {}}),
        )
    }

    /// Performs a start under `request` and answers its launch.
    fn start(&self, state: &mut State, id: &str, request: &str) -> HttpResponse {
        let now = self.clock.now().to_string();
        if let Some(launch) = state
            .launches
            .iter()
            .find(|l| l["request_id"] == request && l["machine_id"] == id)
        {
            return answer(200, launch);
        }
        let Some(machine) = state.machines.get(id) else {
            return refusal(404, "machine-not-found", "machine not found");
        };
        if machine.observation["state"] == "running" {
            let attempt = machine.observation["attempt_id"].clone();
            if let Some(live) = state.launches.iter().find(|l| l["id"] == attempt) {
                return answer(200, live);
            }
        }
        state.next += 1;
        let launch_id = format!("{:032x}", 0xfeed_0000_u64 + state.next);
        let launch = json!({
            "id": launch_id, "machine_id": id, "request_id": request, "actor_uid": 1000,
            "mode": "machine", "stage": "running", "desired": "running",
            "process": {"control_ready": true, "guest_boot_id": format!("boot-{}", state.next)},
            "created_at": now, "updated_at": now,
        });
        state.launches.push(launch.clone());
        if let Some(machine) = state.machines.get_mut(id) {
            machine.observation["state"] = json!("running");
            machine.observation["desired"] = json!("running");
            machine.observation["stage"] = json!("running");
            machine.observation["attempt_id"] = json!(launch_id);
            machine.observation["journal_updated_at"] = json!(now);
        }
        *state.effects.entry("start".into()).or_default() += 1;
        answer(200, &launch)
    }

    fn stop(&self, state: &mut State, id: &str) -> HttpResponse {
        let now = self.clock.now().to_string();
        let Some(machine) = state.machines.get_mut(id) else {
            return refusal(404, "machine-not-found", "machine not found");
        };
        if machine.observation["state"] == "stopped" {
            return answer(200, &json!({"machine_id": id}));
        }
        machine.observation["state"] = json!("stopped");
        machine.observation["desired"] = json!("stopped");
        machine.observation["stage"] = json!("stopped");
        machine.observation["journal_updated_at"] = json!(now);
        let attempt = machine.observation["attempt_id"].clone();
        *state.effects.entry("stop".into()).or_default() += 1;
        let launch = state
            .launches
            .iter_mut()
            .find(|l| l["id"] == attempt)
            .map(|l| {
                l["stage"] = json!("stopped");
                l["desired"] = json!("stopped");
                l.clone()
            });
        answer(200, &json!({"machine_id": id, "launch": launch}))
    }

    fn name_of(state: &State, id: &str) -> Option<String> {
        state.machines.get(id).and_then(|m| {
            m.observation["machine"]["spec"]["name"]
                .as_str()
                .map(str::to_owned)
        })
    }

    /// What a write answers once performed, as an armed fault says.
    fn after(
        fault: Option<FaultKind>,
        performed: HttpResponse,
    ) -> Option<Result<HttpResponse, ProcessError>> {
        match fault {
            Some(FaultKind::HangAfter) => None,
            Some(FaultKind::LoseAnswer) => Some(Err(ProcessError::Io {
                program: "sw-machined".into(),
                message: "the connection closed before the answer".into(),
            })),
            _ => Some(Ok(performed)),
        }
    }

    /// Answers `request`, or holds it as a fault says: `None` holds it for ever.
    fn exchange(&self, request: &HttpRequest) -> Option<Result<HttpResponse, ProcessError>> {
        // A request with no time left times out unanswered, as `forged`'s client gives up on
        // one at once, so a kind that bounds a call by a deadline already passed is caught
        // (finding F146).
        if request.timeout <= jiff::SignedDuration::ZERO {
            return Some(Err(ProcessError::Timeout {
                program: request.socket.display().to_string(),
                timeout: request.timeout,
            }));
        }
        let protocol = request
            .headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("X-Sw-Runtime-Protocol") && v == "1");
        if !protocol {
            return Some(Ok(refusal(
                426,
                "protocol-mismatch",
                "client and runtime protocols differ",
            )));
        }
        let mut state = self.lock();
        let path = request.path.as_str();
        let body: Value = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        let response = match (request.method.as_str(), path) {
            ("GET", "/v1/status") => {
                let mut status = recorded("status")["response"]["body"].clone();
                if let Some(schema) = state.upgraded {
                    status["registry_schema"] = json!(schema);
                }
                if !state.without_captures
                    && let Some(capabilities) = status["capabilities"].as_array_mut()
                {
                    capabilities.push(json!("machine-captures"));
                    capabilities.push(json!("broker-channels"));
                    status["registry_id"] = json!(REGISTRY);
                }
                answer(200, &status)
            }
            ("GET", "/v1/observations") => self.observations(&mut state),
            ("GET", "/v1/generation-clones") => answer(200, &json!(state.clones)),
            ("GET", "/v1/captures") => answer(200, &json!(state.captures)),
            ("GET", "/v1/application-base") => answer(
                200,
                &json!({"publication": {"id": "11111111111111111111111111111111"}}),
            ),
            ("POST", p) if p.starts_with("/v1/application-bases/") && p.ends_with("/clones") => {
                let pub_id = &p["/v1/application-bases/".len()..p.len() - "/clones".len()];
                let name = body["name"].as_str().map(str::to_owned);
                let fault = Self::fault(&mut state, Action::CREATE.as_str(), name.as_deref());
                if fault == Some(FaultKind::HangBefore) {
                    return None;
                }
                let performed = self.clone_publication(&mut state, pub_id, &body);
                return Self::after(fault, performed);
            }
            ("PUT", p) if p.starts_with("/v1/machines/") && p.ends_with("/broker-channel") => {
                let id = &p["/v1/machines/".len()..p.len() - "/broker-channel".len()];
                match state.machines.get_mut(id) {
                    Some(m) => {
                        m.observation["broker_channel"] = body["directory"].clone();
                        answer(
                            200,
                            &json!({"machine_id": id, "directory": body["directory"]}),
                        )
                    }
                    None => refusal(404, "capture-unknown-machine", "no such machine"),
                }
            }
            ("GET", "/v1/capture-restores") => answer(200, &json!(state.restores)),
            ("POST", "/v1/generation-clones") => {
                let name = body["name"].as_str().map(str::to_owned);
                let fault = Self::fault(&mut state, Action::RESTORE.as_str(), name.as_deref());
                if fault == Some(FaultKind::HangBefore) {
                    return None;
                }
                let performed = self.clone_capture(&mut state, &body);
                return Self::after(fault, performed);
            }
            ("POST", p) if p.starts_with("/v1/captures/") => {
                let rest = &p["/v1/captures/".len()..];
                let (capture, verb) = rest.split_once('/').unwrap_or((rest, ""));
                let name = Self::captured_name(&state, capture);
                let action = if verb == "restores" {
                    Action::RESTORE
                } else {
                    Action::RETIRE
                };
                let fault = Self::fault(&mut state, action.as_str(), name.as_deref());
                if fault == Some(FaultKind::HangBefore) {
                    return None;
                }
                let performed = match verb {
                    "restores" => self.restore(&mut state, capture, &body),
                    "retirement" => self.retire(&mut state, capture, &body),
                    _ => refusal(404, "not-found", "no such route"),
                };
                return Self::after(fault, performed);
            }
            ("GET", p) if p.starts_with("/v1/launches/page") => {
                let through = state.launches.len();
                answer(
                    200,
                    &json!({"attempts": state.launches, "through": through}),
                )
            }
            ("POST", p) if p.starts_with("/v1/machines/") => {
                let rest = &p["/v1/machines/".len()..];
                let (id, verb) = rest.split_once('/').unwrap_or((rest, ""));
                let name = Self::name_of(&state, id);
                let checkpoint = Action::CHECKPOINT;
                let delete = Action::DELETE;
                let action = match verb {
                    "captures" => checkpoint.as_str(),
                    "destroy" => delete.as_str(),
                    _ => verb,
                };
                let fault = Self::fault(&mut state, action, name.as_deref());
                if fault == Some(FaultKind::HangBefore) {
                    return None;
                }
                let performed = match verb {
                    "start" => {
                        self.start(&mut state, id, body["request_id"].as_str().unwrap_or(""))
                    }
                    "stop" => self.stop(&mut state, id),
                    "captures" => self.capture(&mut state, id, &body),
                    "destroy" => self.destroy(&mut state, id, &body),
                    _ => refusal(404, "not-found", "no such route"),
                };
                match fault {
                    Some(FaultKind::HangAfter) => return None,
                    Some(FaultKind::LoseAnswer) => {
                        return Some(Err(ProcessError::Io {
                            program: "sw-machined".into(),
                            message: "the connection closed before the answer".into(),
                        }));
                    }
                    _ => performed,
                }
            }
            _ => refusal(404, "not-found", "no such route"),
        };
        Some(Ok(response))
    }
}

impl UnixHttp for FakeRuntime {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let answered = self.exchange(&request);
        Box::pin(async move {
            match answered {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        })
    }
}

impl Faults for FakeRuntime {
    fn inject(&self, fault: Fault) {
        self.lock().faults.push(fault);
    }

    fn clear(&self) {
        self.lock().faults.clear();
    }

    fn effects(&self, action: &sw_compute::Action) -> Option<usize> {
        Some(self.performed(action.as_str()))
    }
}
