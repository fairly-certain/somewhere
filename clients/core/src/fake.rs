//! A scripted fake daemon for the client fixtures: the kernel paths over a Unix socket with
//! the contract's JSON, built from the `contract/samples/kernel-*.json` bodies `forged`
//! really writes. It applies the kernel's Intent rules as `kernel.LookupIntent` does: an
//! unknown key is a new Operation, the same key and payload the same Operation, a receipt
//! past its `expires` or from an earlier epoch `reconciliation_required` (the
//! `Sw-Intent-Outcome` header), another payload `intent-conflict`. It counts what the
//! fixtures check, and takes the faults they name.
//!
//! It is a test double, not a daemon: one process, state in memory, no Decisions, no
//! Leases. A started Operation stays `accepted` and counts one provider effect. A test
//! scripts what a worker would do: `raise` makes an Operation wait on a person with a row
//! of the decisions View, `expire` applies that row's expiry policy, `finish` settles it
//! and `serve_view` gives a View its body. The Operation Intents follow the kernel's
//! rules as the app meets them: an answer for the open attempt is admitted and any other
//! is `attempt-superseded`; an undo reverses a settled Operation whose capability declares
//! `compensates` and is refused `no-compensation` otherwise; migrate and abandon act on
//! an Operation in flight, abandon failing it with its consequence.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use crate::core::{parse_rfc3339, rfc3339};
use crate::error::{CoreError, Result};
use crate::fixture::{DaemonFault, FixtureSetup};
use crate::http::{self, API_HEADER};
use crate::runtime::HostClock;
use crate::session::CONTRACT_VERSION;
use sw_digest::{Payload, Schema, digest};

pub mod waiting;

/// The fake daemon's lifetime Operation, which takes a give-way.
const LIFETIME_OPERATION: &str = "op_01JBQ8K3N2Z5X7Y9W1V385T7R0";

/// An Operation Intent the daemon on the socket admitted, as its journal would record it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FakeIntent {
    pub operation: String,
    pub capability: String,
    pub key: String,
    /// The arguments as JSON text.
    pub arguments: String,
}

/// What the fixtures read from the daemon on the socket.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DaemonCounters {
    pub id: String,
    pub epoch: i64,
    /// Root Intents posted to this daemon ID, across its restarts.
    pub intents_posted: u64,
    /// `GET /v1/intents/{key}` lookups.
    pub lookups: u64,
    pub operations: u64,
    /// Provider effects: one per accepted start or stop.
    pub effects: u64,
    /// Requests without `X-Sw-API: 1` or with an `Origin`.
    pub unguarded: u64,
    /// The `after` cursors event streams were opened with, in order.
    pub stream_afters: Vec<String>,
    /// Give-way Intents delivered to this daemon's lifetime Operation.
    pub give_ways: u64,
}

#[derive(Clone)]
struct Receipt {
    operation: String,
    digest: String,
    expires_ms: Option<i64>,
    epoch: i64,
}

struct Daemon {
    id: String,
    epoch: i64,
    build: String,
    seq: u64,
    operations: Vec<Value>,
    receipts: HashMap<String, Receipt>,
    journal: Vec<(u64, String, Value)>,
    counters: DaemonCounters,
    /// The decisions View's rows: one open attempt per waiting Operation.
    decisions: Vec<Value>,
    /// Operation Intents admitted, in order.
    delivered: Vec<FakeIntent>,
    /// View bodies a test serves, by name or `name?subject=<subject>`.
    views: HashMap<String, Value>,
}

impl Daemon {
    fn new(id: &str, epoch: i64, build: &str) -> Self {
        Self {
            id: id.into(),
            epoch,
            build: build.into(),
            seq: 100,
            operations: Vec::new(),
            receipts: HashMap::new(),
            journal: Vec::new(),
            decisions: Vec::new(),
            delivered: Vec::new(),
            views: HashMap::new(),
            counters: DaemonCounters {
                id: id.into(),
                epoch,
                intents_posted: 0,
                lookups: 0,
                operations: 0,
                effects: 0,
                unguarded: 0,
                stream_afters: Vec::new(),
                give_ways: 0,
            },
        }
    }

    fn cursor(&self) -> String {
        format!("{}:{}:{}", self.id, self.epoch, self.seq)
    }

    /// Appends one journal entry for `operation`.
    fn append(&mut self, operation: &str, kind: &str, at: &str, mut entry: Value) {
        self.seq += 1;
        entry["seq"] = self.seq.into();
        entry["operation"] = operation.into();
        entry["kind"] = kind.into();
        entry["at"] = at.into();
        self.journal.push((self.seq, kind.into(), entry));
    }

    /// Ends an Operation: its record's state and result, then its result and settled
    /// entries. Its open attempt, if any, closes.
    fn finish(&mut self, id: &str, state: &str, result: Value, at: &str) {
        if let Some(op) = self.operations.iter_mut().find(|o| o["id"] == id) {
            op["state"] = state.into();
            op["result"] = result.clone();
            if let Some(o) = op.as_object_mut() {
                o.remove("interaction");
                o.remove("waiting");
            }
        }
        self.decisions.retain(|r| r["operation"] != id);
        let mut entry = if result.is_object() {
            result
        } else {
            json!({})
        };
        entry["state"] = state.into();
        if entry.get("artifacts").is_none() {
            entry["artifacts"] = json!([]);
        }
        self.append(id, "result", at, entry);
        self.append(id, "settled", at, json!({}));
        drop_pinned(&mut self.views, id);
    }
}

/// Removes an Operation from the generations View a test serves, and any row it empties.
fn drop_pinned(views: &mut HashMap<String, Value>, id: &str) {
    let Some(rows) = views
        .get_mut("generations")
        .and_then(|v| v["rows"].as_array_mut())
    else {
        return;
    };
    for row in rows.iter_mut() {
        if let Some(ops) = row["operations"].as_array_mut() {
            ops.retain(|o| o["id"] != id);
        }
    }
    rows.retain(|r| r["operations"].as_array().is_some_and(|o| !o.is_empty()));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lose {
    None,
    AfterAccepted,
    BeforeAccepted,
}

struct Samples {
    daemon: Value,
    registry: Value,
    machines: Value,
    operation: Value,
    journal: Vec<Value>,
    schemas: HashMap<String, Value>,
}

struct State {
    daemon: Daemon,
    /// Daemons replaced on the socket, by ID, kept so a return finds its log.
    others: HashMap<String, Daemon>,
    drop: Lose,
    /// The raw-output bodies a test scripted, by machine, each read taking the next.
    outputs: HashMap<String, VecDeque<String>>,
    /// The raw-output reads sent, in order.
    output_reads: Vec<FakeOutputRead>,
}

/// One read of `GET /v1/output/{machine}` the fake was sent.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FakeOutputRead {
    pub machine: String,
    /// The query as decoded, by name: components, cursor, filter, since and follow.
    pub components: Option<String>,
    pub cursor: Option<String>,
    pub filter: Option<String>,
    pub follow: bool,
    /// The `Sw-Delegation` header.
    pub delegation: Option<String>,
}

struct Shared {
    socket: PathBuf,
    /// The repository root, for the samples the fake serves.
    root: PathBuf,
    samples: Samples,
    clock: Arc<dyn HostClock>,
    /// The scripted state; a change to it wakes a test waiting on the fake.
    state: waiting::Watched,
    /// The listener generation serving the socket; a partition retires it.
    serving: Mutex<Option<Arc<waiting::Stop>>>,
    /// How long `/v1/events` stays open after its last frame before it closes.
    hold_ms: u64,
}

/// The fake daemon on a socket.
#[derive(uniffi::Object)]
pub struct FakeDaemon {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for FakeDaemon {
    /// The scripted state holds the host's clock, a trait object; the socket names the fake.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeDaemon")
            .field("socket", &self.shared.socket)
            .finish_non_exhaustive()
    }
}

fn fail(detail: impl Into<String>) -> CoreError {
    CoreError::Invalid {
        detail: detail.into(),
    }
}

fn read_json(root: &Path, path: &str) -> Result<Value> {
    let full = root.join(path);
    let text =
        std::fs::read_to_string(&full).map_err(|e| fail(format!("{}: {e}", full.display())))?;
    serde_json::from_str(&text).map_err(|e| fail(format!("{}: {e}", full.display())))
}

/// The input schema document the Go daemon registered for a machine transition.
pub fn transition_schema(capability: &str) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{capability}/in"),
        "type": "object",
        "properties": {
            "instance": {"type": "string"},
            "machine": {"type": "string"},
            "resource_generation": {"type": "integer"}
        },
        "required": ["machine"]
    })
}

/// The machine lifecycle capabilities: composite Operations with one child per stage.
pub const LIFECYCLE: [&str; 3] = [
    sw_names::MACHINE_CREATE_V1,
    sw_names::MACHINE_PROVISION_V1,
    sw_names::MACHINE_REFRESH_V1,
];

/// The input schema document the Go daemon registered for a machine lifecycle capability:
/// the lifecycle request's members, the provider instance and dry_run.
pub fn lifecycle_schema(capability: &str) -> Value {
    let mut properties = serde_json::Map::new();
    for name in [
        "machine",
        "instance",
        "branch",
        "from",
        "seed",
        "resource_profile",
    ] {
        properties.insert(name.into(), json!({"type": "string"}));
    }
    properties.insert("memory_mib".into(), json!({"type": "integer"}));
    for name in [
        "offline",
        "no_credentials",
        "no_agent_credentials",
        "refresh_db",
        "resume",
        "dry_run",
    ] {
        properties.insert(name.into(), json!({"type": "boolean"}));
    }
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{capability}/in"),
        "type": "object",
        "properties": properties,
        "required": ["machine"]
    })
}

/// A lifecycle capability's input schema document as JSON text, for a test whose registry
/// sample lists the capability with its digest.
#[uniffi::export]
pub fn fake_lifecycle_schema(capability: String) -> String {
    lifecycle_schema(&capability).to_string()
}

/// An input schema that takes any object, for a capability the fake knows only by name,
/// such as `vpn.connect.v1`.
pub fn open_schema(capability: &str) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{capability}/in"),
        "type": "object"
    })
}

/// The input schema the fake serves for a capability, as JSON text: the lifecycle, machine
/// transition and kernel documents, and an open object for any other, so a test's
/// registry sample can name its digest.
#[uniffi::export]
pub fn fake_schema(capability: String) -> String {
    schema_for(&capability).to_string()
}

/// The input schema document the Go daemon registered for the writes and reads beside the
/// observations: storing an account, whose secret is only named, copying the AWS session
/// into machines, changing a hostname rule, checking a hostname, replacing the cloud
/// gateway's daemon and deploying a QA plan's tuple.
pub fn observation_write_schema(capability: &str) -> Option<Value> {
    let (properties, required) = match capability {
        sw_names::VPN_GATEWAY_RECONCILE_V1 => (
            json!({"placement": {"type": "string"}, "domains": {"type": "array"}}),
            json!([]),
        ),
        // ast-grep-ignore: no-capability-literal-rust -- home(names): vpn.client.check.v1, which the Mac's rules screen names and no registry row gives, so forge-names has no constant
        "vpn.client.check.v1" => (json!({"host": {"type": "string"}}), json!(["host"])),
        sw_names::ACCOUNTS_SET_V1 => (
            json!({"account": {"type": "string"}, "values": {"type": "object"}, "secret": {"type": "string"}}),
            json!(["account"]),
        ),
        sw_names::VPN_PROFILE_CONNECT_V1 => (json!({"id": {"type": "string"}}), json!(["id"])),
        sw_names::AWS_SYNC_V1 => (
            json!({"machine": {"type": "string"}, "all": {"type": "boolean"}, "dry_run": {"type": "boolean"}}),
            json!([]),
        ),
        _ => return None,
    };
    Some(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{capability}/in"),
        "type": "object",
        "properties": properties,
        "required": required
    }))
}

fn schema_for(capability: &str) -> Value {
    if let Some(schema) = observation_write_schema(capability) {
        schema
    } else if LIFECYCLE.contains(&capability) {
        lifecycle_schema(capability)
    } else if capability.starts_with("machine.") {
        transition_schema(capability)
    } else if capability.starts_with("kernel.operation.") {
        kernel_schema(capability)
    } else {
        open_schema(capability)
    }
}

/// The input schema document `kernel.KernelSchema` registers for a kernel capability.
pub fn kernel_schema(capability: &str) -> Value {
    let (properties, required) = match capability {
        sw_names::KERNEL_OPERATION_ANSWER_V1 => (
            json!({
                "reply": {"type": "string", "enum": ["once", "always", "reject"]},
                "code": {"type": "string", "minLength": 1, "maxLength": 512}
            }),
            json!([]),
        ),
        sw_names::KERNEL_OPERATION_GIVE_WAY_V1 => {
            (json!({"daemon": {"type": "string"}}), json!(["daemon"]))
        }
        crate::operations::UNDO => (json!({"operation": {"type": "string"}}), json!([])),
        crate::operations::MIGRATE => (json!({"to": {"type": "object"}}), json!(["to"])),
        sw_names::KERNEL_OPERATION_ABANDON_V1 => (
            json!({"consequence": {"type": "string", "minLength": 1}}),
            json!(["consequence"]),
        ),
        sw_names::KERNEL_OPERATION_NOTE_V1 => (
            json!({
                "text": {"type": "string", "minLength": 1, "maxLength": 2048},
                "revision": {"type": "integer", "minimum": 0}
            }),
            json!(["text", "revision"]),
        ),
        // A steer and a queue carry the argument members they replace.
        sw_names::KERNEL_OPERATION_STEER_V1 | sw_names::KERNEL_OPERATION_QUEUE_V1 => (
            json!({
                "arguments": {"type": "object", "minProperties": 1, "additionalProperties": true}
            }),
            json!(["arguments"]),
        ),
        _ => (json!({}), json!([])),
    };
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{capability}/in"),
        "capability": capability,
        "type": "object",
        "properties": properties,
        "required": required
    })
}

#[uniffi::export]
impl FakeDaemon {
    /// Serves the fixture's daemon on `socket_path`. `root` is the repository root the
    /// sample paths are relative to.
    #[uniffi::constructor]
    pub fn start(
        socket_path: String,
        root: String,
        setup: FixtureSetup,
        clock: Arc<dyn HostClock>,
    ) -> Result<Arc<Self>> {
        let root = PathBuf::from(root);
        let mut registry = read_json(&root, &setup.samples.registry)?;
        let mut schemas = HashMap::new();
        // Each schema document is rebuilt as the Go registry builds it, and must digest to
        // the schema_in the sample names: a cross-check of the two canonicalisers.
        for row in registry["rows"].as_array_mut().into_iter().flatten() {
            let capability = row["capability"].as_str().unwrap_or_default().to_string();
            let schema = schema_for(&capability);
            let digest = digest::<Schema>(&schema.to_string())?.to_string();
            let known = LIFECYCLE.contains(&capability.as_str())
                || capability.starts_with("machine.")
                || capability.starts_with("kernel.operation.");
            if !known {
                // Served only when the sample names the open schema's digest.
                if row["schema_in"] == digest.as_str() {
                    schemas.insert(digest, schema);
                }
                continue;
            }
            if row["schema_in"] != digest.as_str() {
                return Err(fail(format!(
                    "the {capability} schema document digests to {digest}, and the registry sample names {}",
                    row["schema_in"]
                )));
            }
            schemas.insert(digest, schema);
        }
        let journal = read_json(&root, &setup.samples.journal)?
            .as_array()
            .cloned()
            .unwrap_or_default();
        let samples = Samples {
            daemon: read_json(&root, &setup.samples.daemon)?,
            registry,
            machines: read_json(&root, &setup.samples.machines)?,
            operation: read_json(&root, &setup.samples.operation)?,
            journal,
            schemas,
        };
        let shared = Arc::new(Shared {
            socket: PathBuf::from(&socket_path),
            root: root.clone(),
            samples,
            clock,
            state: waiting::Watched::new(State {
                daemon: Daemon::new(&setup.daemon_id, setup.epoch, &setup.build),
                others: HashMap::new(),
                drop: Lose::None,
                outputs: HashMap::new(),
                output_reads: Vec::new(),
            }),
            serving: Mutex::new(None),
            hold_ms: 50,
        });
        listen(&shared)?;
        Ok(Arc::new(Self { shared }))
    }

    /// Applies one of the fixture's daemon faults.
    pub fn apply(&self, fault: DaemonFault) -> Result<()> {
        match fault {
            DaemonFault::DropAfterAccepted => self.shared.state().drop = Lose::AfterAccepted,
            DaemonFault::DropBeforeAccepted => self.shared.state().drop = Lose::BeforeAccepted,
            DaemonFault::Partition => retire(&self.shared),
            DaemonFault::Heal => listen(&self.shared)?,
            DaemonFault::Restart { epoch } => {
                let mut state = self.shared.state();
                state.daemon.epoch = epoch;
                state.daemon.counters.epoch = epoch;
                state.drop = Lose::None;
            }
            DaemonFault::Replace { id, epoch } => {
                let mut state = self.shared.state();
                let build = state.daemon.build.clone();
                let mut next = state
                    .others
                    .remove(&id)
                    .unwrap_or_else(|| Daemon::new(&id, epoch, &build));
                next.epoch = epoch;
                next.counters.epoch = epoch;
                let old = std::mem::replace(&mut state.daemon, next);
                state.others.insert(old.id.clone(), old);
                state.drop = Lose::None;
            }
        }
        Ok(())
    }

    /// The counters of the daemon now on the socket.
    pub fn counters(&self) -> DaemonCounters {
        self.shared.state().daemon.counters.clone()
    }

    /// Appends journal entries for the newest Operation, as a daemon's worker would, so a
    /// subscriber sees new frames.
    pub fn advance_journal(&self, entries: u32) {
        let mut state = self.shared.state();
        let Some(op) = state
            .daemon
            .operations
            .last()
            .and_then(|o| o["id"].as_str())
            .map(str::to_string)
        else {
            return;
        };
        for _ in 0..entries {
            state.daemon.seq += 1;
            let seq = state.daemon.seq;
            let entry = json!({"seq": seq, "operation": op, "kind": "note", "at": rfc3339(self.shared.clock.now_ms())});
            state.daemon.journal.push((seq, "note".into(), entry));
        }
    }

    /// Makes an Operation wait on a person, as a worker raising an ask or an interaction
    /// does: `row` is its decisions View row as JSON, whose `answer_key` is the attempt and
    /// whose `interaction`, when present, the record carries too. A later attempt of the
    /// same Operation replaces its row.
    pub fn raise(&self, operation: String, row: String) -> Result<()> {
        let mut row: Value = serde_json::from_str(&row).map_err(|e| fail(e.to_string()))?;
        let at = rfc3339(self.shared.clock.now_ms());
        let mut state = self.shared.state();
        let d = &mut state.daemon;
        let key = row["answer_key"]
            .as_str()
            .unwrap_or("attempt-1")
            .to_string();
        let subject = format!("attempt:{operation}/{key}");
        let interaction = row.get("interaction").cloned().unwrap_or(Value::Null);
        let Some(op) = d
            .operations
            .iter_mut()
            .find(|o| o["id"] == operation.as_str())
        else {
            return Err(fail(format!("no Operation {operation}")));
        };
        op["state"] = "waiting".into();
        op["waiting"] = json!({"on": "input", "policy": "any", "subjects": [{"subject": subject, "satisfied": false}]});
        if interaction.is_null() {
            if let Some(o) = op.as_object_mut() {
                o.remove("interaction");
            }
        } else {
            op["interaction"] = interaction.clone();
        }
        row["operation"] = operation.clone().into();
        if row.get("tree_root").is_none() {
            row["tree_root"] = operation.clone().into();
        }
        let mut entry = json!({"intent": "wait", "subjects": [{"subject": subject}]});
        if !interaction.is_null() {
            entry["interaction"] = interaction;
        }
        d.append(&operation, "admitted", &at, entry);
        d.decisions.retain(|r| r["operation"] != operation.as_str());
        d.decisions.push(row);
        Ok(())
    }

    /// Applies the expiry policy of the Operation's open ask, as the worker does at its
    /// deadline: `fail` fails the Operation, and `deny` and anything else deny it. An ask
    /// is never silently allowed.
    pub fn expire(&self, operation: String) {
        let at = rfc3339(self.shared.clock.now_ms());
        let mut state = self.shared.state();
        let d = &mut state.daemon;
        let Some(row) = d
            .decisions
            .iter()
            .find(|r| r["operation"] == operation.as_str())
            .cloned()
        else {
            return;
        };
        let error = if row["on_expiry"] == "fail" {
            json!({"code": "failed", "reason": "SW_DECISION_EXPIRED", "message": "Nobody answered the ask before its deadline."})
        } else {
            json!({"code": "decision-denied", "reason": "SW_DECISION_EXPIRED", "message": "Nobody answered the ask before its deadline, so it is denied."})
        };
        let summary = error["message"].clone();
        d.finish(
            &operation,
            "failed",
            json!({"summary": summary, "error": error}),
            &at,
        );
    }

    /// Ends an Operation in `state` with `result`, a JSON object such as
    /// `{"summary": "..."}`, as its worker would.
    pub fn finish(&self, operation: String, state: String, result: String) -> Result<()> {
        let result: Value = serde_json::from_str(&result).map_err(|e| fail(e.to_string()))?;
        let at = rfc3339(self.shared.clock.now_ms());
        self.shared
            .state()
            .daemon
            .finish(&operation, &state, result, &at);
        Ok(())
    }

    /// Serves `body` for the View `name`, for `subject` when given, in place of the
    /// samples. The fake keeps the generations View it serves in step with migrate and
    /// abandon.
    pub fn serve_view(&self, name: String, subject: Option<String>, body: String) -> Result<()> {
        let body: Value = serde_json::from_str(&body).map_err(|e| fail(e.to_string()))?;
        let key = subject.map_or(name.clone(), |s| format!("{name}?subject={s}"));
        self.shared.state().daemon.views.insert(key, body);
        Ok(())
    }

    /// Serves `body` for the View `name` as `serve_view` does, then appends a `published`
    /// entry for each recurring Operation its arguments name, as forged does when a read
    /// of an observation publishes, so a client following the event stream reads it again.
    pub fn publish_view(&self, name: String, subject: Option<String>, body: String) -> Result<()> {
        let value: Value = serde_json::from_str(&body).map_err(|e| fail(e.to_string()))?;
        self.serve_view(name.clone(), subject, body)?;
        let at = rfc3339(self.shared.clock.now_ms());
        let mut state = self.shared.state();
        for operation in value["arguments"]["operations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            state
                .daemon
                .append(operation, "published", &at, json!({"view": name}));
        }
        Ok(())
    }

    /// Scripts the raw output served for `machine`: each read of `GET /v1/output/{machine}`
    /// takes the next of `bodies`, sent line by line as it is written (empty lines are the
    /// daemon's keep-alives). A body that starts with `HTTP <status> ` is a refusal with the
    /// rest as its JSON. Once they are used up, a read is held open with keep-alive lines
    /// until the client goes.
    pub fn serve_output(&self, machine: String, bodies: Vec<String>) {
        self.shared
            .state()
            .outputs
            .insert(machine, bodies.into_iter().collect());
    }

    /// The raw-output reads sent, in order.
    pub fn output_reads(&self) -> Vec<FakeOutputRead> {
        self.shared.state().output_reads.clone()
    }

    /// The Operation Intents the daemon on the socket admitted, in order.
    pub fn delivered(&self) -> Vec<FakeIntent> {
        self.shared.state().daemon.delivered.clone()
    }

    /// Stops serving and removes the socket.
    pub fn stop(&self) {
        retire(&self.shared);
    }
}

impl Drop for FakeDaemon {
    fn drop(&mut self) {
        retire(&self.shared);
    }
}

fn retire(shared: &Shared) {
    if let Some(stop) = shared
        .serving
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        stop.stop();
        // Wake a blocking accept on the retiring listener before unlinking its socket.
        let _ = UnixStream::connect(&shared.socket);
    }
    let _ = std::fs::remove_file(&shared.socket);
}

fn listen(shared: &Arc<Shared>) -> Result<()> {
    retire(shared);
    let listener = UnixListener::bind(&shared.socket)
        .map_err(|e| fail(format!("bind {}: {e}", shared.socket.display())))?;
    let stop = Arc::new(waiting::Stop::new());
    *shared.serving.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop.clone());
    let shared = shared.clone();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): the fake daemon's accept thread, stopped by a flag"
    )]
    std::thread::spawn(move || {
        std::thread::scope(|scope| {
            for incoming in listener.incoming() {
                if stop.is_stopped() {
                    break;
                }
                let Ok(stream) = incoming else { break };
                let shared = shared.clone();
                let stop = stop.clone();
                scope.spawn(move || {
                    serve(&shared, &stop, stream);
                });
            }
        });
    });
    Ok(())
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(b) = u8::from_str_radix(&text[i + 1..i + 3], 16)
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

fn read_request(stream: &UnixStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let headers = http::read_headers(&mut reader).ok()?;
    let length = http::header(&headers, "Content-Length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let query = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (unescape(k), unescape(v))
        })
        .collect();
    Some(Request {
        method,
        path: unescape(path),
        query,
        headers,
        body,
    })
}

fn respond(mut stream: &UnixStream, status: u16, headers: &[(&str, String)], body: &Value) {
    let text = body.to_string();
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        text.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(text.as_bytes());
    let _ = stream.flush();
}

fn error(code: &str, reason: &str, message: &str) -> Value {
    json!({"contract_version": CONTRACT_VERSION, "error": {"code": code, "reason": reason, "message": message}})
}

fn serve(shared: &Shared, stop: &waiting::Stop, stream: UnixStream) {
    let Some(request) = read_request(&stream) else {
        return;
    };
    if http::header(&request.headers, API_HEADER) != Some("1")
        || http::header(&request.headers, "Origin").is_some()
    {
        shared.state().daemon.counters.unguarded += 1;
        respond(
            &stream,
            403,
            &[],
            &error(
                "decision-denied",
                "SW_API_HEADER",
                "X-Sw-API: 1 and no Origin",
            ),
        );
        return;
    }
    let segments: Vec<&str> = request.path.trim_start_matches('/').split('/').collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", ["v1", "daemon"]) => {
            let state = shared.state();
            respond(&stream, 200, &[], &daemon_view(shared, &state.daemon));
        }
        ("GET", ["v1", "views", name]) => view(shared, &stream, name, &request),
        ("GET", ["v1", "schemas", digest]) => match shared.samples.schemas.get(*digest) {
            Some(schema) => respond(
                &stream,
                200,
                &[],
                &json!({"contract_version": CONTRACT_VERSION, "digest": digest, "dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schema,
                    "limits": {"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false}}),
            ),
            None => respond(
                &stream,
                404,
                &[],
                &error("unknown-capability", "SW_SCHEMA_UNKNOWN", "no such schema"),
            ),
        },
        ("POST", ["v1", "intents"]) => submit(shared, &stream, &request),
        ("GET", ["v1", "intents", key]) => {
            let mut state = shared.state();
            state.daemon.counters.lookups += 1;
            let found = state.daemon.receipts.get(*key).map(|r| r.operation.clone());
            match found.and_then(|id| find(&state.daemon, &id)) {
                Some(op) => respond(&stream, 200, &[], &op),
                None => respond(
                    &stream,
                    404,
                    &[],
                    &error(
                        "failed",
                        "SW_INTENT_UNKNOWN",
                        &format!("no Operation for key {key}"),
                    ),
                ),
            }
        }
        ("GET", ["v1", "operations", id]) => {
            let state = shared.state();
            match find(&state.daemon, id) {
                Some(op) => respond(&stream, 200, &[], &op),
                None => respond(
                    &stream,
                    404,
                    &[],
                    &error("failed", "SW_OPERATION_UNKNOWN", "no such Operation"),
                ),
            }
        }
        ("POST", ["v1", "operations", id, "intents"]) => {
            operation_intent(shared, &stream, id, &request)
        }
        ("GET", ["v1", "operations", id, "events"]) => {
            events(shared, stop, &stream, Some(id), &request)
        }
        ("GET", ["v1", "events"]) => events(shared, stop, &stream, None, &request),
        ("GET", ["v1", "output", _, ..]) => output(shared, stop, &stream, &request),
        ("POST", ["v1", "devices", "screen", op @ ("start" | "stop")]) => respond(
            &stream,
            200,
            &[],
            &crate::devices::fake_screen(op, &request.body),
        ),
        ("GET", ["v1", "host", "tailscale", "status"]) => respond(
            &stream,
            200,
            &[],
            &crate::host_tailscale::fake_host_tailscale("status"),
        ),
        ("POST", ["v1", "host", "tailscale", "reauth"]) => respond(
            &stream,
            200,
            &[],
            &crate::host_tailscale::fake_host_tailscale("reauth"),
        ),
        _ => respond(
            &stream,
            404,
            &[],
            &error("failed", "SW_REQUEST_PATH", "no such path"),
        ),
    }
}

fn find(daemon: &Daemon, id: &str) -> Option<Value> {
    daemon.operations.iter().find(|o| o["id"] == id).cloned()
}

fn daemon_view(shared: &Shared, d: &Daemon) -> Value {
    let mut view = shared.samples.daemon.clone();
    view["arguments"] = json!({"daemon": d.id});
    view["cursor"] = d.cursor().into();
    if let Some(row) = view["rows"].get_mut(0) {
        row["key"] = d.id.clone().into();
        row["source"] = d.id.clone().into();
        row["current"]["daemon"] = d.id.clone().into();
        row["current"]["epoch"] = d.epoch.into();
        row["current"]["build"] = d.build.clone().into();
    }
    view
}

fn view(shared: &Shared, stream: &UnixStream, name: &str, request: &Request) {
    let state = shared.state();
    let served = match request.query.get("subject") {
        Some(s) => format!("{name}?subject={s}"),
        None => name.to_string(),
    };
    let mut view = match name {
        _ if state.daemon.views.contains_key(&served) => state.daemon.views[&served].clone(),
        "decisions" => match read_json(&shared.root, "contract/samples/kernel-view-decisions.json")
        {
            Ok(mut view) => {
                view["rows"] = Value::Array(state.daemon.decisions.clone());
                view
            }
            Err(e) => {
                respond(stream, 500, &[], &error("failed", "FAKE", &e.to_string()));
                return;
            }
        },
        "registry" => shared.samples.registry.clone(),
        "machines" => shared.samples.machines.clone(),
        "daemon" => daemon_view(shared, &state.daemon),
        // The observation Views forged serves from its recurring reads, as recorded.
        // Observation Views served directly from contract/samples/.
        "pipelines" | "notifications" | "vpn" => {
            match read_json(
                &shared.root,
                &format!("contract/samples/kernel-view-{name}.json"),
            ) {
                Ok(view) => view,
                Err(e) => {
                    respond(stream, 500, &[], &error("failed", "FAKE", &e.to_string()));
                    return;
                }
            }
        }
        // The recorded namespace View is staging/ns-20's; any other subject is unknown.
        "namespace"
            if request.query.get("subject").map(String::as_str) == Some("staging/ns-20") =>
        {
            match read_json(&shared.root, "contract/samples/kernel-view-namespace.json") {
                Ok(view) => view,
                Err(e) => {
                    respond(stream, 500, &[], &error("failed", "FAKE", &e.to_string()));
                    return;
                }
            }
        }
        // The recorded readiness View is the vpn subject's; any other subject is unknown.
        "readiness" if request.query.get("subject").map(String::as_str) == Some("vpn") => {
            match read_json(&shared.root, "contract/samples/kernel-view-readiness.json") {
                Ok(view) => view,
                Err(e) => {
                    respond(stream, 500, &[], &error("failed", "FAKE", &e.to_string()));
                    return;
                }
            }
        }
        _ => {
            respond(
                stream,
                404,
                &[],
                &error("unknown-capability", "SW_VIEW_UNKNOWN", "no such View"),
            );
            return;
        }
    };
    let at = state.daemon.cursor();
    view["cursor"] = at.clone().into();
    // Pages by rows, with a continuation of the kernel's form: cursor+offset.
    let offset = request
        .query
        .get("cursor")
        .and_then(|c| c.rsplit_once('+'))
        .and_then(|(_, o)| o.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = request
        .query
        .get("rows")
        .and_then(|r| r.parse::<usize>().ok())
        .unwrap_or(100);
    let rows = view["rows"].as_array().cloned().unwrap_or_default();
    let page: Vec<Value> = rows.iter().skip(offset).take(limit).cloned().collect();
    let left = rows.len().saturating_sub(offset + page.len());
    view["rows"] = Value::Array(page.clone());
    view["omissions"] = if left > 0 {
        json!({"rows": left, "continuation": format!("{at}+{}", offset + page.len())})
    } else {
        json!({"rows": 0})
    };
    respond(stream, 200, &[], &view);
}

fn submit(shared: &Shared, stream: &UnixStream, request: &Request) {
    let mut state = shared.state();
    state.daemon.counters.intents_posted += 1;
    let drop = std::mem::replace(&mut state.drop, Lose::None);
    if drop == Lose::BeforeAccepted {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    let Ok(intent) = serde_json::from_slice::<Value>(&request.body) else {
        respond(
            stream,
            400,
            &[],
            &error("failed", "SW_REQUEST_BODY", "the body is not an Intent"),
        );
        return;
    };
    let text = |k: &str| intent[k].as_str().unwrap_or_default().to_string();
    let (key, capability, authority, digest_sent) = (
        text("key"),
        text("capability"),
        text("authority"),
        text("payload_digest"),
    );
    if intent["contract_version"] != CONTRACT_VERSION {
        respond(
            stream,
            400,
            &[],
            &error("failed", "SW_REQUEST_BODY", "contract version"),
        );
        return;
    }
    if authority != state.daemon.id {
        let message =
            format!("this Intent was sent to {authority}; a retry goes to its accepting authority");
        respond(
            stream,
            400,
            &[],
            &error("failed", "SW_INTENT_OTHER_AUTHORITY", &message),
        );
        return;
    }
    let schema_in = shared.samples.registry["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["capability"] == capability.as_str())
        .and_then(|r| r["schema_in"].as_str())
        .map(str::to_string);
    let Some(schema_in) = schema_in else {
        respond(
            stream,
            404,
            &[],
            &error(
                "unknown-capability",
                "SW_CAPABILITY_UNKNOWN",
                "no such capability",
            ),
        );
        return;
    };
    if text("schema") != schema_in {
        respond(
            stream,
            409,
            &[],
            &error("stale-generation", "SW_PRECONDITION_GENERATION", "schema"),
        );
        return;
    }
    match digest::<Payload>(&intent["arguments"].to_string()).map(|d| d.to_string()) {
        Ok(d) if d == digest_sent => {}
        _ => {
            respond(
                stream,
                400,
                &[],
                &error(
                    "failed",
                    "SW_INTENT_PAYLOAD_DIGEST",
                    "the payload digest is not the arguments'",
                ),
            );
            return;
        }
    }
    let now = shared.clock.now_ms();
    if let Some(receipt) = state.daemon.receipts.get(&key).cloned() {
        let op = find(&state.daemon, &receipt.operation).unwrap_or(Value::Null);
        if receipt.expires_ms.is_some_and(|e| now >= e) || receipt.epoch != state.daemon.epoch {
            respond(
                stream,
                200,
                &[("Sw-Intent-Outcome", "reconciliation_required".into())],
                &op,
            );
        } else if receipt.digest != digest_sent {
            let mut refused = error(
                "intent-conflict",
                "SW_INTENT_PAYLOAD_MISMATCH",
                "key used for a different request",
            );
            refused["error"]["intent"] = json!({"key": key, "existing_operation": receipt.operation,
                "existing_digest": receipt.digest, "received_digest": digest_sent});
            respond(stream, 409, &[], &refused);
        } else {
            respond(
                stream,
                200,
                &[("Sw-Intent-Outcome", "existing".into())],
                &op,
            );
        }
        return;
    }
    // The setup daemon's first Operation keeps the sample's ID, so the fixture can name it.
    let first = state.daemon.operations.is_empty() && state.others.is_empty();
    let d = &mut state.daemon;
    let id = if first {
        shared.samples.operation["id"]
            .as_str()
            .unwrap_or("op_0")
            .to_string()
    } else {
        format!("op_01M6GZ0NM81S1D9JQ8GS4G{:04}", d.operations.len() + 1)
    };
    let mut op = shared.samples.operation.clone();
    op["id"] = id.clone().into();
    op["capability"] = capability.clone().into();
    op["arguments"] = intent["arguments"].clone();
    op["intent"]["key"] = key.clone().into();
    op["authority"] = json!({"daemon": d.id, "epoch": d.epoch});
    op["accepted_at"] = rfc3339(now).into();
    // The record's cursor is its intent entry's position (fixtures decision 29), so a reader
    // that follows the journal from it sees every entry after acceptance.
    let mut cursor = None;
    for entry in &shared.samples.journal {
        d.seq += 1;
        let mut entry = entry.clone();
        entry["operation"] = id.clone().into();
        entry["seq"] = d.seq.into();
        let kind = entry["kind"].as_str().unwrap_or("note").to_string();
        if kind == "accepted" {
            entry["key"] = key.clone().into();
            entry["capability"] = capability.clone().into();
        }
        if kind == "intent" {
            cursor = Some(d.cursor());
        }
        d.journal.push((d.seq, kind, entry));
    }
    op["cursor"] = cursor.unwrap_or_else(|| d.cursor()).into();
    d.operations.push(op.clone());
    d.receipts.insert(
        key,
        Receipt {
            operation: id,
            digest: digest_sent,
            expires_ms: intent["expires"].as_str().and_then(parse_rfc3339),
            epoch: d.epoch,
        },
    );
    d.counters.operations += 1;
    if capability.starts_with("machine.") {
        d.counters.effects += 1;
    }
    if drop == Lose::AfterAccepted {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    respond(stream, 202, &[("Sw-Intent-Outcome", "new".into())], &op);
}

fn operation_intent(shared: &Shared, stream: &UnixStream, id: &str, request: &Request) {
    let mut state = shared.state();
    let Ok(intent) = serde_json::from_slice::<Value>(&request.body) else {
        respond(
            stream,
            400,
            &[],
            &error("failed", "SW_REQUEST_BODY", "the body is not an Intent"),
        );
        return;
    };
    let expected = shared.samples.registry["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["capability"] == intent["capability"])
        .map(|r| r["schema_in"].clone());
    if expected.is_none_or(|e| intent["schema"] != e) {
        respond(
            stream,
            409,
            &[],
            &error("stale-generation", "SW_PRECONDITION_GENERATION", "schema"),
        );
        return;
    }
    if intent["capability"] == sw_names::KERNEL_OPERATION_GIVE_WAY_V1 && id == state.daemon.id {
        // The daemon's lifetime Operation takes the give-way, as forged's step loop does.
        state.daemon.counters.give_ways += 1;
        // The path names the daemon; the answer is its lifetime Operation, with an
        // Operation's own ID.
        let mut op = shared.samples.operation.clone();
        op["id"] = LIFETIME_OPERATION.into();
        // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's daemon lifetime Operation, which no registry row gives, so forge-names has no constant
        op["capability"] = "kernel.daemon.lifetime.v1".into();
        op["arguments"] = json!({});
        op["authority"] = json!({"daemon": state.daemon.id, "epoch": state.daemon.epoch});
        op["cursor"] = state.daemon.cursor().into();
        drop(state);
        respond(stream, 202, &[], &op);
        return;
    }
    if intent["capability"] == sw_names::KERNEL_OPERATION_TRIGGER_V1 {
        // The observation Views name recurring Operations the fake holds no record of; a
        // trigger is admitted for any of them, as forged admits one for a recurring read.
        let at = rfc3339(shared.clock.now_ms());
        let d = &mut state.daemon;
        d.delivered.push(FakeIntent {
            operation: id.to_string(),
            capability: sw_names::KERNEL_OPERATION_TRIGGER_V1.into(),
            key: intent["key"].as_str().unwrap_or_default().to_string(),
            arguments: intent["arguments"].to_string(),
        });
        d.append(id, "admitted", &at, json!({"intent": "trigger"}));
        let mut op = find(d, id).unwrap_or_else(|| shared.samples.operation.clone());
        op["id"] = id.into();
        op["cursor"] = d.cursor().into();
        drop(state);
        respond(stream, 202, &[], &op);
        return;
    }
    if find(&state.daemon, id).is_none() {
        respond(
            stream,
            404,
            &[],
            &error("failed", "SW_OPERATION_UNKNOWN", "no such Operation"),
        );
        return;
    }
    let key = intent["key"].as_str().unwrap_or_default().to_string();
    let capability = intent["capability"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let at = rfc3339(shared.clock.now_ms());
    let d = &mut state.daemon;
    let admitted = FakeIntent {
        operation: id.to_string(),
        capability: capability.clone(),
        key: key.clone(),
        arguments: intent["arguments"].to_string(),
    };
    let op = find(d, id).unwrap_or(Value::Null);
    let settled = op["state"]
        .as_str()
        .and_then(|s| s.parse::<sw_contract::OperationState>().ok())
        .is_some_and(crate::core::terminal);
    match capability.as_str() {
        sw_names::KERNEL_OPERATION_CANCEL_V1 => {
            d.delivered.push(admitted);
            let out = d.operations.iter_mut().find(|o| o["id"] == id).map(|op| {
                op["cancel_requested"] = true.into();
                op.clone()
            });
            respond(stream, 202, &[], &out.unwrap_or(Value::Null));
        }
        sw_names::KERNEL_OPERATION_ANSWER_V1 => {
            let open = d
                .decisions
                .iter()
                .position(|r| r["operation"] == id && r["answer_key"] == key.as_str());
            let Some(index) = open else {
                let mut refused = error(
                    "attempt-superseded",
                    "SW_INTENT_ATTEMPT_SUPERSEDED",
                    &format!("{key} is not the current attempt of {id}"),
                );
                refused["error"]["hint"] = "Answer the newest request.".into();
                refused["error"]["actions"] = json!([{"kind": "operation", "operation": id, "title": "Open the current request"}]);
                respond(stream, 409, &[], &refused);
                return;
            };
            d.decisions.remove(index);
            d.delivered.push(admitted);
            d.append(
                id,
                "admitted",
                &at,
                json!({"intent": "answer", "subject": format!("attempt:{id}/{key}")}),
            );
            let out = d.operations.iter_mut().find(|o| o["id"] == id).map(|op| {
                op["state"] = "running".into();
                if let Some(o) = op.as_object_mut() {
                    o.remove("interaction");
                    o.remove("waiting");
                }
                op.clone()
            });
            respond(stream, 202, &[], &out.unwrap_or(Value::Null));
        }
        sw_names::KERNEL_OPERATION_UNDO_V1 => {
            if let Some(reverse) = op["compensation"].as_str().and_then(|r| find(d, r)) {
                respond(
                    stream,
                    200,
                    &[("Sw-Intent-Outcome", "existing".into())],
                    &reverse,
                );
                return;
            }
            if !settled {
                let message = format!(
                    "{id} has not settled, so what it did is not known yet; cancel it instead"
                );
                respond(
                    stream,
                    409,
                    &[],
                    &error("failed", "SW_OPERATION_UNSETTLED", &message),
                );
                return;
            }
            let original = op["capability"].as_str().unwrap_or_default().to_string();
            let compensates = shared.samples.registry["rows"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| r["capability"] == original.as_str())
                .and_then(|r| r["compensates"].as_str())
                .map(str::to_string);
            let Some(compensates) = compensates else {
                let remains = op["result"]["summary"]
                    .as_str()
                    .unwrap_or(&original)
                    .to_string();
                let mut refused = error(
                    "no-compensation",
                    "SW_UNDO_NO_COMPENSATION",
                    &format!(
                        "{id} cannot be undone by Forge: {original} declares no compensation."
                    ),
                );
                refused["error"]["hint"] = format!("Its effect remains: {remains} Reverse it where it was made, or leave it; rewinding files or a conversation does not undo it.").into();
                refused["error"]["actions"] = json!([{"kind": "view", "title": "Show the Operation", "view": "operation", "arguments": {"operation": id}}]);
                refused["error"]["undo"] =
                    json!({"operation": id, "capability": original, "remaining_effect": remains});
                respond(stream, 409, &[], &refused);
                return;
            };
            d.delivered.push(admitted);
            let reverse = format!("op_01M6GZ0NM81S1D9JQ8GS4G{:04}", d.operations.len() + 1);
            let mut arguments = if op["arguments"].is_object() {
                op["arguments"].clone()
            } else {
                json!({})
            };
            arguments["compensates"] = id.into();
            let mut record = shared.samples.operation.clone();
            record["id"] = reverse.clone().into();
            record["capability"] = compensates.clone().into();
            record["arguments"] = arguments;
            record["intent"] = json!({"key": key, "parent": op["intent"]["parent"].clone()});
            record["authority"] = json!({"daemon": d.id, "epoch": d.epoch});
            record["accepted_at"] = at.clone().into();
            record["state"] = "accepted".into();
            d.append(
                &reverse,
                "accepted",
                &at,
                json!({"key": key, "capability": compensates}),
            );
            record["cursor"] = d.cursor().into();
            d.operations.push(record.clone());
            d.counters.operations += 1;
            if let Some(original) = d.operations.iter_mut().find(|o| o["id"] == id) {
                original["compensation"] = reverse.clone().into();
            }
            d.append(
                id,
                "admitted",
                &at,
                json!({"intent": "undo", "key": key, "compensation": reverse}),
            );
            respond(stream, 202, &[("Sw-Intent-Outcome", "new".into())], &record);
        }
        crate::operations::MIGRATE | sw_names::KERNEL_OPERATION_ABANDON_V1 if settled => {
            let message =
                format!("{id} has settled; only an Operation in flight is migrated or abandoned");
            respond(
                stream,
                409,
                &[],
                &error("failed", "SW_OPERATION_SETTLED", &message),
            );
        }
        crate::operations::MIGRATE => {
            d.delivered.push(admitted);
            d.append(
                id,
                "admitted",
                &at,
                json!({"intent": "migrate", "to": intent["arguments"]["to"].clone()}),
            );
            drop_pinned(&mut d.views, id);
            respond(stream, 202, &[], &find(d, id).unwrap_or(Value::Null));
        }
        sw_names::KERNEL_OPERATION_ABANDON_V1 => {
            let consequence = intent["arguments"]["consequence"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            d.delivered.push(admitted);
            d.append(
                id,
                "admitted",
                &at,
                json!({"intent": "abandon", "consequence": consequence}),
            );
            let result = json!({"summary": consequence, "error": {"code": "failed", "reason": "SW_OPERATION_ABANDONED", "message": consequence}});
            d.finish(id, "failed", result, &at);
            respond(stream, 202, &[], &find(d, id).unwrap_or(Value::Null));
        }
        _ => respond(
            stream,
            404,
            &[],
            &error(
                "unknown-capability",
                "SW_CAPABILITY_UNKNOWN",
                "no such Operation Intent",
            ),
        ),
    }
}

/// Serves a raw-output read from the bodies a test scripted, chunked as Go writes a stream.
fn output(shared: &Shared, stop: &waiting::Stop, stream: &UnixStream, request: &Request) {
    let machine = request
        .path
        .strip_prefix("/v1/output/")
        .unwrap_or_default()
        .to_string();
    let body = {
        let mut state = shared.state();
        state.output_reads.push(FakeOutputRead {
            machine: machine.clone(),
            components: request.query.get("components").cloned(),
            cursor: request.query.get("cursor").cloned(),
            filter: request.query.get("filter").cloned(),
            follow: request.query.get("follow").is_some_and(|f| f == "true"),
            delegation: http::header(&request.headers, "Sw-Delegation").map(str::to_string),
        });
        state
            .outputs
            .get_mut(&machine)
            .and_then(VecDeque::pop_front)
    };
    if let Some(rest) = body.as_deref().and_then(|b| b.strip_prefix("HTTP ")) {
        let (status, json) = rest.split_once(' ').unwrap_or((rest, "{}"));
        let value: Value = serde_json::from_str(json).unwrap_or(Value::Null);
        respond(stream, status.parse().unwrap_or(500), &[], &value);
        return;
    }
    let mut out = stream;
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
    if out.write_all(head.as_bytes()).is_err() {
        return;
    }
    let mut chunk = |text: &str| -> bool {
        let text = format!("{text}\n");
        let ok = out
            .write_all(format!("{:x}\r\n{text}\r\n", text.len()).as_bytes())
            .is_ok();
        let _ = out.flush();
        ok
    };
    match body {
        Some(body) => {
            for line in body.split('\n') {
                if !chunk(line) {
                    return;
                }
            }
        }
        // Nothing scripted: a follow held open with keep-alives until the client goes.
        None => {
            for _ in 0..3000 {
                if !chunk("") || stop.wait(Duration::from_millis(20)) {
                    return;
                }
            }
        }
    }
    let _ = out.write_all(b"0\r\n\r\n");
    let _ = out.flush();
}

/// Marks an Operation of the daemon on the socket with a terminal state, as its worker would.
pub fn settle(fake: &FakeDaemon, id: &str, state_name: &str) {
    let mut state = fake.shared.state();
    if let Some(op) = state.daemon.operations.iter_mut().find(|o| o["id"] == id) {
        op["state"] = state_name.into();
    }
}

/// An SSE stream with the chunked coding, as Go's server writes it.
fn events(
    shared: &Shared,
    stop: &waiting::Stop,
    stream: &UnixStream,
    operation: Option<&str>,
    request: &Request,
) {
    let after = http::header(&request.headers, "Last-Event-ID")
        .map(str::to_string)
        .or_else(|| request.query.get("after").cloned());
    let (frames, now, resnapshot) = {
        let mut state = shared.state();
        if let Some(op) = operation
            && find(&state.daemon, op).is_none()
        {
            drop(state);
            respond(
                stream,
                404,
                &[],
                &error("failed", "SW_OPERATION_UNKNOWN", "no such Operation"),
            );
            return;
        }
        state
            .daemon
            .counters
            .stream_afters
            .push(after.clone().unwrap_or_default());
        let d = &state.daemon;
        let prefix = format!("{}:{}:", d.id, d.epoch);
        let (from, resnapshot) = match &after {
            None => (if operation.is_some() { 0 } else { d.seq }, false),
            Some(a) => match a.strip_prefix(&prefix).and_then(|s| s.parse::<u64>().ok()) {
                Some(seq) if seq <= d.seq => (seq, false),
                _ => (d.seq, true),
            },
        };
        let frames: Vec<(String, String, String)> = d
            .journal
            .iter()
            .filter(|(seq, _, e)| *seq > from && operation.is_none_or(|op| e["operation"] == op))
            .map(|(seq, kind, e)| (format!("{prefix}{seq}"), kind.clone(), e.to_string()))
            .collect();
        (frames, d.cursor(), resnapshot)
    };
    let mut out = stream;
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n";
    if out.write_all(head.as_bytes()).is_err() {
        return;
    }
    let chunk = |out: &mut &UnixStream, text: &str| -> bool {
        out.write_all(format!("{:x}\r\n{text}\r\n", text.len()).as_bytes())
            .is_ok()
            && out.flush().is_ok()
    };
    let view = request
        .query
        .get("view")
        .cloned()
        .unwrap_or_else(|| "operation".into());
    if resnapshot {
        let data = json!({"cursor": now, "view": view, "budget": {"bytes": 16384}});
        if !chunk(
            &mut out,
            &format!("id: {now}\nevent: resnapshot\ndata: {data}\n\n"),
        ) {
            return;
        }
    }
    for (id, kind, data) in frames {
        if !chunk(
            &mut out,
            &format!("id: {id}\nevent: {kind}\ndata: {data}\n\n"),
        ) {
            return;
        }
    }
    if !chunk(&mut out, ": keep-alive\n\n") {
        return;
    }
    // The stream stays open a moment, then drops, so a subscriber must resume.
    stop.wait(Duration::from_millis(shared.hold_ms));
    let _ = out.shutdown(std::net::Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lifecycle_schema_takes_the_cli_flags_and_needs_a_machine() {
        let schema = lifecycle_schema("machine.create.v1");
        let check = |arguments: Value| {
            crate::intents::check_schema("machine.create.v1", &schema, &arguments)
        };
        check(json!({"machine": "int-9400", "branch": "INT-9400"})).unwrap();
        check(json!({"machine": "int-9400", "memory_mib": 8192, "dry_run": true})).unwrap();
        assert!(check(json!({"branch": "INT-9400"})).is_err());
        assert!(check(json!({"machine": "int-9400", "ticket": "INT-9400"})).is_err());
    }
}
