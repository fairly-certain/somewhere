//! Firecracker host runtime client, locking, scenario runner, and `FcDriver`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use sw_contract::{CONTRACT_VERSION, Operation, OperationState};
use sw_gates::harness::{Harness, Options};
use sw_gates::live::firecracker_reads::{
    FcRuntime, KeptObservation, LaunchAttempt, MachineObservation, append_retried_to_engine,
    format_read_notes,
};
use sw_gates::live::firecracker_run::{
    BesideWatch, FC_RUNTIME_STATE, FcScenario, FcStatus, FcTruth, LockGuard, LockMode, O6_INSTANCE,
    O6_MEMORY, O6_PREFIX, O6_SOCKET, TdCapture, TdRecord, TdState, acquire, choose_named,
    disk_free, fc_judge, fc_kill_names, fc_width, firecracker_live_lock, machine_lock,
    runtime_identity,
};
use sw_gates::live::run::{
    KillPassKey, KillPlan, KillPlanned, KillResult, LiveGate, mem_available,
};
use sw_gates::live::stop::{GateT, LiveStop, check_stop};
use sw_gates::live::timings::{KillRow, RecoveryTiming, await_standing, timed};
use sw_gates::wait::wait_for_every;
use sw_names::{MACHINE_ADOPT_V1, MACHINE_START_V1, MACHINE_STOP_V1};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};

use crate::common::{
    CAP_RESOLVE, TestGate, boundaries_path, child_id, daemon_id, digest_of, file_sha256,
    intent_body, kernel_schema, open_events, operation_by_id, operation_id, recorded_boundaries,
    schema_in, unsettled, write_world,
};

pub(super) const FORWARDER_LISTEN: &str = "0100007F:1E14";

pub(super) fn o6_config() -> String {
    format!(
        "fleet:\n  local_name: gate\ninstances:\n  - id: {O6_INSTANCE}\n    kind: firecracker\n    configuration:\n      socket: {O6_SOCKET}\n"
    )
}

pub(super) fn td_config(forge: &str) -> String {
    format!("{}      forge: {forge}\n", o6_config())
}

pub(super) fn installed_forge() -> String {
    if let Ok(path) = std::env::var("SOMEWHERE_FIRECRACKER_CLI")
        && !path.is_empty()
    {
        return path;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    format!("{home}/.local/bin/forge")
}

pub(super) fn installed_machined() -> String {
    if let Ok(path) = std::env::var("SOMEWHERE_MACHINED_CLI")
        && !path.is_empty()
    {
        return path;
    }
    if let Ok(fc_path) = std::env::var("SOMEWHERE_FIRECRACKER_CLI")
        && !fc_path.is_empty()
    {
        let sibling = Path::new(&fc_path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("sw-machined");
        if sibling.exists() {
            return sibling.display().to_string();
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let candidate = format!("{home}/.local/bin/sw-machined");
    if Path::new(&candidate).exists() {
        return candidate;
    }
    "sw-machined".to_owned()
}

/// Refuses any machine name that does not carry the `o6-test-` prefix.
pub(super) fn ours(machine: &str) {
    let name = machine.split_once('/').map_or(machine, |(_, after)| after);
    assert!(
        name.starts_with(O6_PREFIX),
        "the Firecracker gate refuses {machine:?}: it touches only machines named {O6_PREFIX}..."
    );
}

/// Computes the deterministic runtime request ID derived by the Firecracker provider.
pub(super) fn start_request_id(operation: &str) -> String {
    let bytes = sw_tools_core::hash::sha256_bytes(
        format!("forge-provider-firecracker:{operation}:0").as_bytes(),
    );
    sw_tools_core::hash::hex_lower(&bytes[..16])
}

/// Runs the installed `forge` CLI.
pub(super) fn forge_cli(stdin: &str, args: &[&str]) -> (String, bool) {
    let bin = installed_forge();
    let mut spec = sw_tools_core::process::CommandSpec::new(bin)
        .args(args)
        .timeout(Duration::from_secs(600));
    if !stdin.is_empty() {
        spec = spec.stdin(stdin.as_bytes().to_vec());
    }
    match sw_tools_core::process::run_captured_outcome(&spec, None) {
        Ok(outcome) => {
            let mut out = String::from_utf8_lossy(&outcome.output.stdout).into_owned();
            out.push_str(&String::from_utf8_lossy(&outcome.output.stderr));
            (out, outcome.output.success)
        }
        Err(e) => (e.to_string(), false),
    }
}

/// Runs the installed `sw-machined` binary.
pub(super) fn runtime_cli(stdin: &str, args: &[&str]) -> (String, bool) {
    let bin = installed_machined();
    let mut spec = sw_tools_core::process::CommandSpec::new(bin)
        .args(args)
        .timeout(Duration::from_secs(600));
    if !stdin.is_empty() {
        spec = spec.stdin(stdin.as_bytes().to_vec());
    }
    match sw_tools_core::process::run_captured_outcome(&spec, None) {
        Ok(outcome) => {
            let mut out = String::from_utf8_lossy(&outcome.output.stdout).into_owned();
            out.push_str(&String::from_utf8_lossy(&outcome.output.stderr));
            (out, outcome.output.success)
        }
        Err(e) => (e.to_string(), false),
    }
}

pub(super) fn systemd_value(unit: &str, property: &str) -> String {
    let spec = sw_tools_core::process::CommandSpec::new("systemctl")
        .args(["show", unit, "-p", property, "--value"])
        .timeout(Duration::from_secs(30));
    match sw_tools_core::process::run_captured_outcome(&spec, None) {
        Ok(outcome) if outcome.output.success => String::from_utf8_lossy(&outcome.output.stdout)
            .trim()
            .to_owned(),
        Ok(outcome) => format!("unread: exit {}", outcome.output.code),
        Err(e) => format!("unread: {e}"),
    }
}

pub(super) fn systemd_unit(machine: &str, attempt: &str) -> String {
    if attempt.is_empty() {
        return "no attempt".to_owned();
    }
    let name = format!("forge-vm-{machine}-{attempt}.service");
    let spec = sw_tools_core::process::CommandSpec::new("systemctl")
        .args([
            "show",
            &name,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
        ])
        .timeout(Duration::from_secs(30));
    let Ok(outcome) = sw_tools_core::process::run_captured_outcome(&spec, None) else {
        return "systemctl: spawn error".to_owned();
    };
    if !outcome.output.success {
        return format!("systemctl: exit {}", outcome.output.code);
    }
    let text = String::from_utf8_lossy(&outcome.output.stdout);
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            fields.insert(k.to_owned(), v.to_owned());
        }
    }
    format!(
        "{}/{}/{}",
        fields.get("LoadState").map_or("", String::as_str),
        fields.get("ActiveState").map_or("", String::as_str),
        fields.get("SubState").map_or("", String::as_str),
    )
}

pub(super) fn live_units(machine: &str) -> usize {
    let pattern = format!("forge-vm-{machine}-*");
    let spec = sw_tools_core::process::CommandSpec::new("systemctl")
        .args(["list-units", "--no-legend", "--state=active", &pattern])
        .timeout(Duration::from_secs(30));
    let outcome =
        sw_tools_core::process::run_captured_outcome(&spec, None).expect("systemctl list-units");
    assert!(
        outcome.output.success,
        "systemctl list-units failed: {}",
        outcome.output.stderr_trimmed()
    );
    let text = String::from_utf8_lossy(&outcome.output.stdout);
    text.split_whitespace().count() / 5
}

pub(super) fn lock_firecracker_gate() -> LockGuard {
    let path = firecracker_live_lock(&std::env::temp_dir());
    acquire(&path, LockMode::Shared, || {
        eprintln!(
            "another live gate holds {}: waiting for it to end before this run takes it shared",
            path.display()
        );
    })
    .unwrap_or_else(|e| panic!("the live gate's lock {}: {e}", path.display()))
}

pub(super) fn lock_firecracker_runtime() -> LockGuard {
    let path = firecracker_live_lock(&std::env::temp_dir());
    acquire(&path, LockMode::Exclusive, || {
        eprintln!(
            "another live gate holds {}: waiting for it to end before this run takes it exclusive",
            path.display()
        );
    })
    .unwrap_or_else(|e| panic!("the live gate's lock {}: {e}", path.display()))
}

pub(super) fn lock_firecracker_machine(machine: &str) -> LockGuard {
    ours(machine);
    let path = machine_lock(&std::env::temp_dir(), machine);
    acquire(&path, LockMode::Exclusive, || {
        eprintln!(
            "another live gate holds {}: waiting for it to end before this run takes it exclusive",
            path.display()
        );
    })
    .unwrap_or_else(|e| panic!("the live gate's lock {}: {e}", path.display()))
}

pub(super) fn with_beside_watch<R>(mine: &[String], body: impl FnOnce(Arc<BesideWatch>) -> R) -> R {
    let refs: Vec<&str> = mine.iter().map(String::as_str).collect();
    let watch = Arc::new(BesideWatch::new(std::env::temp_dir(), &refs));
    watch.probe();
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        struct CancelOnDrop<'a>(&'a AtomicBool);
        impl Drop for CancelOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let stop_t = Arc::clone(&stop);
        let watch_t = Arc::clone(&watch);
        let _cancel = CancelOnDrop(&stop);
        scope.spawn(move || {
            while !stop_t.load(Ordering::Acquire) {
                let end = monotonic_elapsed().saturating_add(Duration::from_secs(5));
                while !stop_t.load(Ordering::Acquire) && monotonic_elapsed() < end {
                    sleep_blocking(Duration::from_millis(200));
                }
                if !stop_t.load(Ordering::Acquire) {
                    watch_t.probe();
                }
            }
        });
        body(Arc::clone(&watch))
    })
}

pub(super) fn runtime_identity_of(r: &FcRuntime) -> Result<String, String> {
    let status: FcStatus = r.get_json("/v1/status")?;
    let spec = sw_tools_core::process::CommandSpec::new("systemctl")
        .args(["show", "-p", "ExecStart", "--value", "sw-machined.service"])
        .timeout(Duration::from_secs(30));
    let outcome = sw_tools_core::process::run_captured_outcome(&spec, None)
        .map_err(|e| format!("systemctl show sw-machined.service: {e}"))?;
    if !outcome.output.success {
        return Err(format!(
            "systemctl show sw-machined.service failed: {}",
            outcome.output.stderr_trimmed()
        ));
    }
    let exec_start = String::from_utf8_lossy(&outcome.output.stdout);
    runtime_identity(&status, &exec_start)
}

pub(super) fn require_track_d(r: &FcRuntime) {
    #[derive(serde::Deserialize)]
    struct Status {
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default)]
        registry_id: String,
    }
    let status: Status = r.get_json("/v1/status").expect("GET /v1/status");
    for need in [
        "machine-captures",
        "broker-channels",
        "complete-generation-clones",
        "disk-generation-retirement",
    ] {
        assert!(
            status.capabilities.iter().any(|c| c == need),
            "the installed runtime lists no {need}: run cli/scripts/runtime-d-install.sh first"
        );
    }
    assert!(
        !status.registry_id.is_empty(),
        "the installed runtime reports no registry identity"
    );
}

pub(super) fn read_track_d_state(r: &FcRuntime) -> TdState {
    let captures: Vec<TdCapture> = r.get_json("/v1/captures").expect("GET /v1/captures");
    let restores: Vec<TdRecord> = r
        .get_json("/v1/capture-restores")
        .expect("GET /v1/capture-restores");
    let clones: Vec<TdRecord> = r
        .get_json("/v1/generation-clones")
        .expect("GET /v1/generation-clones");
    let mut state = TdState::default();
    for c in captures {
        state.captures.insert(c.id.clone(), c);
    }
    for rec in restores {
        state.restores.insert(rec.id.clone(), rec);
    }
    for cl in clones {
        state.clones.insert(cl.id.clone(), cl);
    }
    state
}

pub(super) fn observed_by_name(r: &FcRuntime, name: &str) -> Option<MachineObservation> {
    #[derive(serde::Deserialize)]
    struct All {
        #[serde(default)]
        machines: Vec<MachineObservation>,
    }
    let all: All = r
        .get_json("/v1/observations")
        .expect("GET /v1/observations");
    all.machines.into_iter().find(|m| {
        m.machine.spec.name == name
            && m.retirement.as_ref().is_none_or(Value::is_null)
            && m.state != "destroyed"
    })
}

pub(super) fn other_launches(r: &FcRuntime, mine: &str) -> BTreeMap<String, LaunchAttempt> {
    let mut out = BTreeMap::new();
    for a in r.pages("").expect("GET /v1/launches/page") {
        if a.machine_id != mine {
            out.insert(a.id.clone(), a);
        }
    }
    out
}

pub(super) fn make_machine(gate: &TestGate, r: &FcRuntime, name: &str) {
    ours(name);
    if observed_by_name(r, name).is_some() {
        gate.logf(format!("{name} stands already: the gate reuses it"));
        return;
    }
    let request = format!(
        r#"{{"operation":"create","machine":{name:?},"branch":"master","memory_mib":{O6_MEMORY}}}"#
    );
    let began = monotonic_elapsed();
    let (out, ok) = forge_cli(
        &request,
        &["host", "runtime", "lifecycle", "run", "machine"],
    );
    assert!(ok, "make {name}: {out}");
    gate.logf(format!(
        "made {name} in {}s",
        monotonic_elapsed().saturating_sub(began).as_secs()
    ));
}

pub(super) fn remove_machine(gate: &TestGate, r: &FcRuntime, name: &str) -> bool {
    ours(name);
    if std::env::var("SOMEWHERE_FIRECRACKER_KEEP").as_deref() == Ok("1") {
        gate.logf(format!("SOMEWHERE_FIRECRACKER_KEEP=1: {name} is kept"));
        return true;
    }
    if let Some(now) = observed_by_name(r, name)
        && now.state == "running"
    {
        let (out, ok) = runtime_cli("", &["host", "runtime", "stop", &now.machine.id]);
        if !ok {
            gate.logf(format!(
                "stop {name} before its delete: {out}; the delete reads it running"
            ));
        }
    }
    let (dry, _) = forge_cli("", &["machine", "destroy", name, "--dry-run", "-o", "json"]);
    let analysis: Value = match serde_json::from_str(&dry) {
        Ok(v) => v,
        Err(e) => {
            gate.errorf(format!("the destruction analysis of {name}: {e}\n{dry}"));
            return false;
        }
    };
    let mut args = vec!["host", "runtime", "lifecycle", "delete"];
    let issues = analysis
        .get("analysis")
        .and_then(|a| a.get("issues"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for issue in &issues {
        let kind = issue.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != "not-running" {
            let detail = issue.get("detail").and_then(Value::as_str).unwrap_or("");
            gate.errorf(format!(
                "{name} is left: its destruction analysis reports {kind}: {detail}"
            ));
            return false;
        }
        if !args.contains(&"--force") {
            args.push("--force");
        }
    }
    args.push(name);
    gate.logf(format!("delete {name}: the analysis reports {issues:?}"));
    let (out, ok) = forge_cli("", &args);
    if !ok {
        gate.errorf(format!("delete {name}: {out}"));
        return false;
    }
    if observed_by_name(r, name).is_some() {
        gate.errorf(format!("{name} still stands after its delete"));
        return false;
    }
    true
}

pub(super) fn destroy_copy(gate: &TestGate, r: &FcRuntime, copied: &str) {
    ours(copied);
    let Some(observed) = observed_by_name(r, copied) else {
        return;
    };
    let bytes = sw_tools_core::hash::sha256_bytes(
        format!("o6-test-copy\0{}", observed.machine.id).as_bytes(),
    );
    let request = sw_tools_core::hash::hex_lower(&bytes[..16]);
    let _ = runtime_cli("", &["host", "runtime", "stop", &observed.machine.id]);
    let (out, ok) = runtime_cli(
        "",
        &[
            "host",
            "runtime",
            "destroy",
            "--force",
            "--request-id",
            &request,
            &observed.machine.id,
        ],
    );
    if !ok {
        gate.errorf(format!("destroy {copied}: {out}"));
    }
}

pub(super) fn guest_run(r: &FcRuntime, name: &str, stdin: &str, argv: &[&str]) -> (String, bool) {
    ours(name);
    let observed =
        observed_by_name(r, name).unwrap_or_else(|| panic!("the runtime lists no {name}"));
    let mut args = vec![
        "host",
        "runtime",
        "exec",
        "--runtime-socket",
        O6_SOCKET,
        "--",
        &observed.machine.id,
    ];
    args.extend_from_slice(argv);
    runtime_cli(stdin, &args)
}

pub(super) fn await_listening(local: &str, mut read: impl FnMut() -> String) {
    let ok = wait_for_every(Duration::from_secs(30), Duration::from_millis(100), || {
        read().lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() > 3 && fields[1] == local && fields[3] == "0A"
        })
    });
    assert!(ok, "nothing in the guest listens on {local}");
}

/// Drives one Firecracker scenario's `swd-harness` daemon.
pub(super) struct FcDriver {
    pub(super) gate: Arc<TestGate>,
    pub(super) h: Harness,
    pub(super) runtime: FcRuntime,
    pub(super) machine: String,
    pub(super) id: String,
    pub(super) schemas: BTreeMap<String, String>,
    pub(super) rows: Vec<KillRow>,
    pub(super) sent: Vec<String>,
    pub(super) others: String,
    pub(super) stop: LiveStop,
    pub(super) before: BTreeMap<String, LaunchAttempt>,
    pub(super) kept: KeptObservation,
}

impl FcDriver {
    pub(super) fn argument(&self) -> Value {
        ours(&self.machine);
        json!({"machine": format!("firecracker/{}", self.machine)})
    }

    pub(super) fn schema(&mut self, capability: &str) -> String {
        if let Some(s) = self.schemas.get(capability) {
            return s.clone();
        }
        let s = schema_in(&self.h, capability);
        self.schemas.insert(capability.to_owned(), s.clone());
        s
    }

    pub(super) fn send(
        &mut self,
        key: &str,
        capability: &str,
        arguments: &Value,
    ) -> Result<String, String> {
        check_stop(Some(&self.stop));
        let auth = daemon_id(&self.h);
        let schema = self.schema(capability);
        let body = intent_body(&auth, &schema, key, capability, arguments);
        let (status, data) = self.h.do_request("POST", "/v1/intents", Some(&body))?;
        if status != 200 && status != 202 {
            return Err(format!(
                "{capability}: {status} {}",
                String::from_utf8_lossy(&data)
            ));
        }
        let id = operation_id(&data);
        self.sent.push(id.clone());
        Ok(id)
    }

    pub(super) fn must_send(&mut self, key: &str, capability: &str, arguments: &Value) -> String {
        self.send(key, capability, arguments)
            .unwrap_or_else(|e| panic!("the same key again ({key}, {capability}): {e}"))
    }

    pub(super) fn settle_within(&self, id: &str, within: Duration) -> Operation {
        let mut op = operation_by_id(&self.h, id);
        let ok = wait_for_every(within, Duration::from_millis(250), || {
            op = operation_by_id(&self.h, id);
            !unsettled(op.state)
        });
        assert!(ok, "{id} did not settle in {within:?}: {}", op.state);
        op
    }

    pub(super) fn settle(&self, id: &str) -> Operation {
        self.settle_within(id, Duration::from_secs(180))
    }

    pub(super) fn run(&mut self, key: &str, capability: &str, arguments: &Value) -> Operation {
        let id = self
            .send(key, capability, arguments)
            .unwrap_or_else(|e| panic!("{capability}: {e}"));
        self.settle(&id)
    }

    pub(super) fn restart(&mut self, world: &Value) {
        self.kept.clear();
        write_world(&self.h, world);
        self.h.restart();
    }

    pub(super) fn observed(&self) -> Option<MachineObservation> {
        self.runtime
            .observed_id(&self.id, &self.machine)
            .expect("observed_id")
    }

    pub(super) fn ownership_row(&self) -> Option<Value> {
        let (status, data) = self
            .h
            .do_request("GET", "/v1/views/ownership?rows=1000&bytes=1048576", None)
            .expect("GET /v1/views/ownership");
        assert_eq!(status, 200, "ownership View: {status}");
        let view: Value = serde_json::from_slice(&data).expect("decode ownership View");
        let suffix = format!("/{}", self.machine);
        view.get("rows")
            .and_then(Value::as_array)?
            .iter()
            .find(|row| {
                row.get("resource")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.ends_with(&suffix))
            })
            .cloned()
    }

    pub(super) fn ownership(&self) -> String {
        let Some(row) = self.ownership_row() else {
            return "no row".to_owned();
        };
        let standing = row
            .get("standing")
            .and_then(Value::as_str)
            .unwrap_or("<none>");
        let owner = row
            .get("owner")
            .and_then(|o| o.get("operation"))
            .and_then(Value::as_str)
            .unwrap_or("<none>");
        format!("{standing} owner {owner}")
    }

    pub(super) fn listed(&self) -> bool {
        let needle = format!(r#""{O6_INSTANCE}/{}""#, self.machine);
        matches!(
            self.h
                .do_request("GET", "/v1/views/machines?rows=1000&bytes=1048576", None),
            Ok((200, data)) if String::from_utf8_lossy(&data).contains(&needle)
        )
    }

    pub(super) fn adopt(&mut self) {
        let ok = wait_for_every(Duration::from_secs(60), Duration::from_millis(250), || {
            self.listed()
        });
        assert!(
            ok,
            "the test daemon's machines View never listed {}",
            self.machine
        );
        if self.observed().is_none_or(|o| o.state != "running") {
            self.gate
                .logf(format!("{} is not running: nothing to adopt", self.machine));
            return;
        }
        let row = self.ownership_row();
        let standing = row
            .as_ref()
            .and_then(|r| r.get("standing"))
            .and_then(Value::as_str);
        if standing != Some("unaccounted") {
            self.gate
                .logf(format!("adoption: the ownership View shows {row:?}"));
            if standing == Some("confirmed") {
                return;
            }
            panic!("the test daemon does not list {} unaccounted", self.machine);
        }
        let next = row
            .as_ref()
            .and_then(|r| r.get("next_action"))
            .expect("next_action");
        let cap = next.get("capability").and_then(Value::as_str).unwrap_or("");
        let args = next.get("arguments").expect("next_action.arguments");
        assert_eq!(cap, MACHINE_ADOPT_V1, "unexpected next action: {next}");
        ours(args.get("machine").and_then(Value::as_str).unwrap_or(""));
        let adopt_key = format!("adopt-{}", self.machine);
        let op = self.run(&adopt_key, MACHINE_ADOPT_V1, args);
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "adopt {} ended {}",
            self.machine,
            op.state
        );
    }

    pub(super) fn bring(&mut self, state: &str, key: &str) {
        let mut now = match self.kept.take(self.sent.len()) {
            Some(obs) => obs,
            None => self
                .observed()
                .unwrap_or_else(|| panic!("the runtime lists no {}", self.machine)),
        };
        if now.state == state && now.desired == state {
            return;
        }
        let cap = match state {
            "running" => MACHINE_START_V1,
            "stopped" => MACHINE_STOP_V1,
            other => panic!("unexpected target state {other}"),
        };
        let op = self.run(key, cap, &self.argument());
        if op.state != OperationState::Succeeded {
            self.setup_failed(
                key,
                cap,
                &op.state.to_string(),
                "",
                &format!("{cap} ended {}", op.state),
            );
        }
        let _ = wait_for_every(Duration::from_secs(120), Duration::from_secs(2), || {
            if let Some(obs) = self.observed() {
                now = obs;
                return now.state == state;
            }
            false
        });
        if now.state != state {
            let rt = format!("{}/{}", now.state, now.desired);
            self.setup_failed(
                key,
                cap,
                &op.state.to_string(),
                &rt,
                &format!(
                    "{} is {} two minutes after its {cap} succeeded, not {state}",
                    self.machine, now.state
                ),
            );
        }
    }

    pub(super) fn setup_failed(
        &mut self,
        key: &str,
        capability: &str,
        outcome: &str,
        runtime: &str,
        why: &str,
    ) -> ! {
        let mut row = KillRow {
            scenario: "setup".to_owned(),
            capability: capability.to_owned(),
            death: format!("none: {key}"),
            outcome: outcome.to_owned(),
            ownership: self.ownership(),
            engine: runtime.to_owned(),
            verdict: format!("FAIL: {why}"),
            ..KillRow::default()
        };
        append_retried_to_engine(&mut row.engine, &self.runtime.reads.take());
        self.rows.push(row);
        panic!("setup: {why}");
    }

    pub(super) fn journal_of(&self, op: &Operation) -> String {
        let Some(machine) = child_id(op, "machine") else {
            return self.entries_of(op.id.as_str());
        };
        let mut out = self.entries_of(&machine);
        if let Some(start) = child_id(op, "start") {
            out.push_str(" | start: ");
            out.push_str(&self.entries_of(&start));
        }
        out
    }

    pub(super) fn entries_of(&self, id: &str) -> String {
        let mut stream = open_events(&self.h, &format!("/v1/operations/{id}/events"));
        let mut kinds = Vec::new();
        while let Ok(Some(ev)) = stream.next_event() {
            if let Ok(val) = serde_json::from_str::<Value>(&ev.data)
                && let Some(kind) = val.get("kind").and_then(Value::as_str)
                && !kind.is_empty()
            {
                match val.get("disposition").and_then(Value::as_str) {
                    Some(disp) if !disp.is_empty() => kinds.push(format!("{kind}({disp})")),
                    _ => kinds.push(kind.to_owned()),
                }
                if kind == "settled" {
                    break;
                }
            }
        }
        kinds.join(" ")
    }

    pub(super) fn log_size(&self) -> usize {
        std::fs::metadata(&self.h.log).map_or(0, |m| usize::try_from(m.len()).unwrap_or(usize::MAX))
    }

    pub(super) fn died(&self, before: usize) -> String {
        let Ok(data) = std::fs::read(&self.h.log) else {
            return "no log".to_owned();
        };
        if data.len() < before {
            return "no log".to_owned();
        }
        for line in String::from_utf8_lossy(&data[before..]).lines() {
            if line.contains("harness.die") {
                return line.to_owned();
            }
        }
        "no harness.die line".to_owned()
    }

    pub(super) fn why(&self, op: &Operation) -> String {
        let mut errs = Vec::new();
        self.walk_errors(op, 0, &mut errs);
        if errs.is_empty() {
            "no error recorded".to_owned()
        } else {
            errs.join("; ")
        }
    }

    fn walk_errors(&self, op: &Operation, depth: usize, errs: &mut Vec<String>) {
        if let Some(err) = op.result.get("error") {
            errs.push(format!(
                "{} {} {}: {err}",
                op.capability.as_str(),
                op.id.as_str(),
                op.state
            ));
        }
        if depth >= 3 {
            return;
        }
        for child in &op.children {
            if let Some(id) = &child.id {
                let sub = operation_by_id(&self.h, id.as_str());
                self.walk_errors(&sub, depth + 1, errs);
            }
        }
    }

    pub(super) fn attempt_ids(&self) -> BTreeSet<String> {
        self.runtime
            .mine(&self.id)
            .expect("mine")
            .into_iter()
            .map(|a| a.id)
            .collect()
    }

    pub(super) fn truth(
        &self,
        before: &BTreeSet<String>,
        operation: &str,
    ) -> (FcTruth, MachineObservation) {
        let mut out = FcTruth::default();
        let want = start_request_id(operation);
        for a in self.runtime.mine(&self.id).expect("mine") {
            if !before.contains(&a.id) {
                if a.request_id == want {
                    out.ours += 1;
                }
                out.attempts.push(a);
            }
        }
        let mut now = MachineObservation::default();
        let _ = wait_for_every(Duration::from_secs(60), Duration::from_secs(1), || {
            let obs = self
                .observed()
                .unwrap_or_else(|| panic!("the runtime no longer lists {}", self.machine));
            now = obs;
            !matches!(now.state.as_str(), "unknown" | "starting" | "stopping")
        });
        out.state.clone_from(&now.state);
        out.desired.clone_from(&now.desired);
        out.unit = systemd_unit(&self.id, &now.attempt_id);
        out.live_units = live_units(&self.id);
        (out, now)
    }

    pub(super) fn timing(&self, from: Duration) -> RecoveryTiming {
        let settled = monotonic_elapsed().saturating_sub(from);
        let (confirmed, observed) =
            await_standing(from, || self.ownership(), |s| s.starts_with("confirmed "));
        RecoveryTiming {
            settled,
            confirmed,
            observed,
        }
    }

    pub(super) fn resolve(&self) -> String {
        let row = self.ownership_row().expect("ownership row for unknown");
        let next = row.get("next_action").expect("next_action for unknown");
        let owner = next
            .get("operation")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("the unknown's next action: {next}"));
        let cap = next.get("capability").and_then(Value::as_str).unwrap_or("");
        assert_eq!(cap, CAP_RESOLVE, "the unknown's next action: {next}");
        let mut arguments = json!({
            "resolution": "observe_again",
            "evidence": "The live gate reads the runtime's launch history and observation again.",
        });
        if let Some(unknown) = next.get("arguments").and_then(|a| a.get("unknown")) {
            arguments["unknown"] = unknown.clone();
        }
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "capability": CAP_RESOLVE,
            "key": format!("resolve-{}", self.rows.len()),
            "arguments": arguments,
            "authority": daemon_id(&self.h),
            "payload_digest": digest_of(&arguments),
            "schema": kernel_schema(CAP_RESOLVE),
        });
        let (status, data) = self
            .h
            .do_request(
                "POST",
                &format!("/v1/operations/{owner}/intents"),
                Some(&body),
            )
            .expect("POST resolve");
        assert!(
            status < 300,
            "resolve: {status} {}",
            String::from_utf8_lossy(&data)
        );
        let mut standing = String::new();
        if wait_for_every(Duration::from_secs(60), Duration::from_millis(250), || {
            standing = self.ownership();
            !standing.starts_with("unknown ")
        }) {
            format!("observed again: {standing}")
        } else {
            format!("observed again: still {}", self.ownership())
        }
    }

    pub(super) fn record_fc_row(
        &mut self,
        s: &FcScenario,
        death: &str,
        op: &Operation,
        tr: &FcTruth,
        obs: &MachineObservation,
        timing: RecoveryTiming,
    ) {
        let mut ownership = self.ownership();
        let engine_str = format!(
            "new launches {} (under its request {}), {}/{}, unit {}, live units {}",
            tr.attempts.len(),
            tr.ours,
            tr.state,
            tr.desired,
            tr.unit,
            tr.live_units
        );
        let mut row = KillRow {
            scenario: s.name.to_owned(),
            capability: s.capability.to_owned(),
            death: death.to_owned(),
            journal: self.journal_of(op),
            outcome: op.state.to_string(),
            ownership: ownership.clone(),
            engine: engine_str,
            verdict: fc_judge(s, op, tr, &ownership),
            ..KillRow::default()
        };
        timed(&mut row, timing);
        append_retried_to_engine(&mut row.engine, &self.runtime.reads.take());
        if row.verdict != "pass" {
            self.gate.errorf(format!(
                "{} {death}: {} (Forge {}, runtime {})",
                s.name, row.verdict, op.state, row.engine
            ));
        }
        if ownership.starts_with("unknown ") {
            ownership.push_str("; ");
            ownership.push_str(&self.resolve());
            row.ownership.clone_from(&ownership);
        }
        self.rows.push(row);
        self.kept.keep(obs, &ownership, self.sent.len());
    }

    pub(super) fn once_fc(&mut self, s: &FcScenario, n: usize, death: &str, die: Value) -> bool {
        let setup_key = format!("setup-{}-{n}", s.name);
        self.bring(s.from, &setup_key);
        let key = format!("kill-{}-{n}", s.name);
        let before = self.attempt_ids();
        let logged = self.log_size();
        self.restart(&json!({"die": die}));
        let args = self.argument();
        let _ = self.send(&key, s.capability, &args);
        let wait_res = self.h.wait(Duration::from_secs(180));
        let died = monotonic_elapsed();
        let Ok(code) = wait_res else {
            let id = self.must_send(&key, s.capability, &args);
            let op = self.settle(&id);
            if op.state != OperationState::Succeeded {
                self.gate.errorf(format!(
                    "{} {death}: the undisturbed run ended {}",
                    s.name, op.state
                ));
            }
            return false;
        };
        let why = self.died(logged);
        if !why.contains("harness.die") || code != -1 {
            self.gate.errorf(format!(
                "{} {death}: the daemon exited {code} without the harness's death: {why}",
                s.name
            ));
        }
        self.restart(&json!({}));
        let id = self.must_send(&key, s.capability, &args);
        let op = self.settle(&id);
        let timing = self.timing(died);
        let (tr, obs) = self.truth(&before, op.id.as_str());
        self.record_fc_row(s, death, &op, &tr, &obs, timing);
        true
    }

    pub(super) fn lost_fc(&mut self, s: &FcScenario) {
        self.bring(s.from, &format!("setup-{}-lost", s.name));
        let before = self.attempt_ids();
        self.restart(&json!({"lose": {"method": s.method, "path": s.path}}));
        let sent = monotonic_elapsed();
        let op = self.run(&format!("lost-{}", s.name), s.capability, &self.argument());
        let timing = self.timing(sent);
        let (tr, obs) = self.truth(&before, op.id.as_str());
        let death = format!("none: the answer to {} {} lost", s.method, s.path);
        self.record_fc_row(s, &death, &op, &tr, &obs, timing);
        self.restart(&json!({}));
    }

    pub(super) fn dry_fc(&mut self, s: &FcScenario) -> usize {
        self.bring(s.from, &format!("setup-{}-dry", s.name));
        let _ = std::fs::remove_file(boundaries_path(&self.h));
        self.restart(&json!({"record_boundaries": true}));
        let op = self.run(&format!("dry-{}", s.name), s.capability, &self.argument());
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "the dry run of {} ended {}",
            s.name,
            op.state
        );
        let mut count = 0usize;
        for b in recorded_boundaries(&self.h) {
            if b.capability == s.capability {
                count += 1;
                self.gate.logf(format!(
                    "{} boundary {count}: after {} (seq {}, transaction {})",
                    s.name, b.after, b.seq, b.transaction
                ));
            }
        }
        self.restart(&json!({}));
        count
    }

    pub(super) fn compare_others(&mut self) {
        let requests: BTreeSet<String> = self.sent.iter().map(|op| start_request_id(op)).collect();
        let after = other_launches(&self.runtime, &self.id);
        let mut changed = Vec::new();
        for (id, a) in &after {
            match self.before.get(id) {
                None => changed.push(format!(
                    "new {id} of machine {} under request {}, now {}",
                    a.machine_id, a.request_id, a.stage
                )),
                Some(b) if b.raw != a.raw => changed.push(format!(
                    "changed {id} of machine {} under request {}, {} to {}",
                    a.machine_id, a.request_id, b.stage, a.stage
                )),
                Some(_) => continue,
            }
            if requests.contains(&a.request_id) {
                self.gate.errorf(format!(
                    "another machine's launch {id} carries a request ID this run made"
                ));
            }
        }
        for id in self.before.keys() {
            if !after.contains_key(id) {
                self.gate
                    .errorf(format!("another machine's launch {id} left the history"));
            }
        }
        changed.sort();
        self.gate.logf(format!(
            "other machines' launch history: {} rows before, {} after, {} changed: {changed:?}",
            self.before.len(),
            after.len(),
            changed.len()
        ));
        let mut summary = format!(
            "Other machines' launch history: {} rows before, {} after, {} new or changed, none under a request ID this run made.",
            self.before.len(),
            after.len(),
            changed.len()
        );
        for c in &changed {
            summary.push_str("\n- ");
            summary.push_str(c);
        }
        self.others = summary;
    }

    pub(super) fn finish_scenario(&mut self, result: &mut KillResult) {
        self.compare_others();
        result.complete = true;
        result.rows = self.rows.clone();
        result.notes = format_read_notes(&self.others, &self.runtime.reads.take());
    }
}

pub(super) fn with_plan_firecracker_run<S: Clone, R>(
    r: &FcRuntime,
    gate: LiveGate,
    all: &[S],
    name: fn(&S) -> &str,
    machine: impl Fn(&str) -> String,
    mode: impl Fn(&str) -> String,
    body: impl FnOnce(KillPlan<S>) -> R,
) -> R {
    let only = std::env::var("SOMEWHERE_FIRECRACKER_KILL_ONLY").unwrap_or_default();
    let chosen = choose_named(&only, all, name, &fc_kill_names()).expect("choose_named");
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let rule = fc_width();
    let par_env = std::env::var(&rule.env).unwrap_or_default();
    let (parallel, why) = rule
        .width(
            &par_env,
            cpus,
            mem_available(),
            disk_free(Path::new(FC_RUNTIME_STATE)),
        )
        .expect("fc_width");
    let harness_path = std::env::var("SOMEWHERE_SWD_HARNESS").unwrap_or_default();
    let self_exe = std::env::current_exe().expect("current_exe");
    let cli_path = installed_forge();
    let mut tested = KillPassKey {
        harness: file_sha256(Path::new(&harness_path)).expect("hash SOMEWHERE_SWD_HARNESS"),
        gate: file_sha256(&self_exe).expect("hash gate test binary"),
        cli: file_sha256(Path::new(&cli_path)).expect("hash installed forge CLI"),
        ..KillPassKey::default()
    };
    let mut passes_env = std::env::var(&gate.passes_env).unwrap_or_default();
    let identity_res = runtime_identity_of(r);
    let identity_err = identity_res.as_ref().err().cloned();
    match identity_res {
        Ok(id) => tested.runtime = id,
        Err(e) => {
            eprintln!("the runtime's identity: {e}; no pass record is read or kept");
            passes_env.clear();
        }
    }
    let passes = (!passes_env.is_empty()).then(|| PathBuf::from(passes_env));
    let fresh = std::env::var(&gate.fresh_env).as_deref() == Ok("1");
    let mut plan = KillPlan::new(
        gate,
        chosen,
        |s| name(s).to_owned(),
        |n| {
            let mut key = tested.clone();
            key.mode = mode(n);
            key
        },
        passes.as_deref(),
        fresh,
    );
    if identity_err.is_some() {
        for p in &mut plan.scenarios {
            p.why = "runs now: the runtime's identity cannot be read, so no pass record is read or kept"
                .to_owned();
        }
    }
    plan.parallel = parallel;
    plan.why = why;
    let mine: Vec<String> = all.iter().map(|s| machine(name(s))).collect();
    with_beside_watch(&mine, |watch| {
        plan.beside = Some(Box::new(move || watch.names()));
        plan.announce();
        body(plan)
    })
}

pub(super) fn start_firecracker_scenario<S>(
    sub_gate: Arc<TestGate>,
    sub_stop: LiveStop,
    r: &FcRuntime,
    plan: &KillPlan<S>,
    p: &KillPlanned<S>,
    machine: &str,
    options: Options,
) -> (FcDriver, LockGuard) {
    sub_stop.check();
    if let Some(dir) = plan.passes.as_deref() {
        sw_gates::live::run::forget_pass(dir, &p.name).expect("forget_pass");
    }
    let r = r.for_scenario();
    let m_lock = lock_firecracker_machine(machine);
    make_machine(&sub_gate, &r, machine);
    let made =
        observed_by_name(&r, machine).unwrap_or_else(|| panic!("the runtime lists no {machine}"));
    let before = other_launches(&r, &made.machine.id);
    let h = Harness::start(&format!("fc-{}", p.name), options);
    let mut d = FcDriver {
        gate: sub_gate,
        h,
        runtime: r,
        machine: machine.to_owned(),
        id: made.machine.id,
        schemas: BTreeMap::new(),
        rows: Vec::new(),
        sent: Vec::new(),
        others: String::new(),
        stop: sub_stop,
        before,
        kept: KeptObservation::new(),
    };
    d.adopt();
    (d, m_lock)
}
