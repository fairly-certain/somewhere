//! `KillDriver`, Docker kill scenario execution, verification hooks, and planner wiring.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_contract::{CONTRACT_VERSION, Operation, OperationState};
use sw_gates::harness::{Harness, Options};
use sw_gates::live::docker_plan::{
    BreachTracker, DockerPlan, EnginePoint, Expectation, KillScenario, WORLD_FILE,
    docker_kill_plan, drop_pass, ended_at, open_cut, run_rows, start_scenario,
};
use sw_gates::live::docker_run::{
    DockerTruth, judge_docker, kill_config_for, kill_parallel, scenario_instance,
};
use sw_gates::live::run::{KillPassKey, KillPlanned, KillResult, all_passed, mem_available};
use sw_gates::live::stop::{GateT, LiveStop, check_stop};
use sw_gates::live::timings::{
    KillRow, OpTiming, RecoveryTiming, await_standing, op_timing_from_entries, timed,
};
use sw_gates::wait::wait_for_every;
use sw_names::{
    MACHINE_CHECKPOINT_RETIRE_V1, MACHINE_CHECKPOINT_V1, MACHINE_CREATE_V1, MACHINE_DELETE_V1,
    MACHINE_FORK_V1, MACHINE_START_V1, MACHINE_STOP_V1,
};
use sw_tools_core::time::{monotonic_elapsed, now_utc};

use crate::common::{
    TestGate, boundaries_path, child_id, daemon_id, digest_of, establish, extract_transfer_id,
    file_sha256, intent_body, machine_arg, open_events, operation_by_id, operation_id, post_json,
    recorded_boundaries, schema_in, seal_of, unsettled, write_world,
};
use crate::engine::{Engine, bundles_left};

/// Drives one `swd-harness` daemon across a Docker live gate test.
pub(super) struct KillDriver {
    pub(super) gate: Arc<TestGate>,
    pub(super) h: Harness,
    pub(super) engine: Engine,
    pub(super) schemas: BTreeMap<String, String>,
    pub(super) rows: Vec<KillRow>,
    pub(super) stop: Option<LiveStop>,
    pub(super) tracker: BreachTracker,
    pub(super) current: String,
}

impl std::fmt::Debug for KillDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillDriver")
            .field("rows", &self.rows.len())
            .field("current", &self.current)
            .finish()
    }
}

impl KillDriver {
    pub(super) fn new(
        gate: Arc<TestGate>,
        h: Harness,
        engine: Engine,
        stop: Option<LiveStop>,
    ) -> Self {
        Self {
            gate,
            h,
            engine,
            schemas: BTreeMap::new(),
            rows: Vec::new(),
            stop,
            tracker: BreachTracker::default(),
            current: String::new(),
        }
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
        check_stop(self.stop.as_ref());
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "key": key,
            "capability": capability,
            "schema": self.schema(capability),
            "authority": daemon_id(&self.h),
            "arguments": arguments,
            "payload_digest": digest_of(arguments),
        });
        let (status, data) = self.h.do_request("POST", "/v1/intents", Some(&body))?;
        if status != 200 && status != 202 {
            return Err(format!(
                "{capability}: {status} {}",
                String::from_utf8_lossy(&data)
            ));
        }
        Ok(operation_id(&data))
    }

    pub(super) fn must_send(&mut self, key: &str, capability: &str, arguments: &Value) -> String {
        self.send(key, capability, arguments)
            .unwrap_or_else(|e| panic!("the same key again ({key}, {capability}): {e}"))
    }

    pub(super) fn settle(&self, id: &str) -> Operation {
        let mut op = operation_by_id(&self.h, id);
        let ok = wait_for_every(Duration::from_secs(180), Duration::from_millis(50), || {
            op = operation_by_id(&self.h, id);
            !unsettled(op.state)
        });
        assert!(ok, "{id} did not settle in 3 minutes: {}", op.state);
        op
    }

    pub(super) fn run(&mut self, key: &str, capability: &str, arguments: &Value) -> Operation {
        let id = self
            .send(key, capability, arguments)
            .unwrap_or_else(|e| panic!("{capability}: {e}"));
        self.settle(&id)
    }

    pub(super) fn restart(&mut self, world: &Value) {
        write_world(&self.h, world);
        self.collect();
        self.tracker.started(self.current.clone());
        self.h.restart();
    }

    pub(super) fn collect(&mut self) {
        self.h.kill();
        self.tracker.read_stderr(&self.h.stderr());
    }

    pub(super) fn judge_breaches(&mut self, s: &KillScenario) {
        self.tracker.rows = std::mem::take(&mut self.rows);
        let errs = self.tracker.judge_breaches(s);
        self.rows = std::mem::take(&mut self.tracker.rows);
        for e in errs {
            self.gate.errorf(e);
        }
    }

    pub(super) fn ownership(&self, machine: &str) -> String {
        let (status, data) = self
            .h
            .do_request("GET", "/v1/views/ownership?rows=1000&bytes=1048576", None)
            .expect("GET /v1/views/ownership");
        assert_eq!(status, 200, "ownership View: {status}");
        let view: Value = serde_json::from_slice(&data).expect("decode ownership View");
        let target = format!("{}/{machine}", self.engine.instance);
        if let Some(rows) = view.get("rows").and_then(Value::as_array) {
            for row in rows {
                if row.get("resource").and_then(Value::as_str) == Some(target.as_str()) {
                    let standing = row
                        .get("standing")
                        .and_then(Value::as_str)
                        .unwrap_or("<none>");
                    let owner = row
                        .get("owner")
                        .and_then(|o| o.get("operation"))
                        .and_then(Value::as_str)
                        .unwrap_or("<none>");
                    return format!("{standing} owner {owner}");
                }
            }
        }
        "no row".to_owned()
    }

    pub(super) fn ownership_location(&self, machine: &str) -> String {
        let (status, data) = self
            .h
            .do_request("GET", "/v1/views/ownership?rows=1000&bytes=1048576", None)
            .expect("GET /v1/views/ownership");
        assert_eq!(status, 200, "ownership View: {status}");
        let view: Value = serde_json::from_slice(&data).expect("decode ownership View");
        let target = format!("{}/{machine}", self.engine.instance);
        if let Some(rows) = view.get("rows").and_then(Value::as_array) {
            for row in rows {
                if row.get("resource").and_then(Value::as_str) == Some(target.as_str()) {
                    return row
                        .get("checkpoint")
                        .and_then(|c| c.get("location"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                }
            }
        }
        String::new()
    }

    pub(super) fn journal_of(&self, op: &Operation) -> String {
        let Some(machine) = child_id(op, "machine") else {
            return self.entries_of(op.id.as_str());
        };
        let mut journal = self.entries_of(&machine);
        if let Some(start) = child_id(op, "start") {
            let _ = write!(journal, " | start: {}", self.entries_of(&start));
        }
        journal
    }

    pub(super) fn raw_entries_of(&self, id: &str) -> Vec<String> {
        let mut stream = open_events(&self.h, &format!("/v1/operations/{id}/events"));
        let mut out = Vec::new();
        while let Ok(Some(ev)) = stream.next_event() {
            if let Ok(val) = serde_json::from_str::<Value>(&ev.data)
                && let Some(kind) = val.get("kind").and_then(Value::as_str)
                && !kind.is_empty()
            {
                out.push(ev.data);
                if kind == "settled" {
                    break;
                }
            }
        }
        out
    }

    pub(super) fn entries_of(&self, id: &str) -> String {
        let mut kinds = Vec::new();
        for raw in self.raw_entries_of(id) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw)
                && let Some(kind) = val.get("kind").and_then(Value::as_str)
            {
                match val.get("disposition").and_then(Value::as_str) {
                    Some(disp) if !disp.is_empty() => kinds.push(format!("{kind}({disp})")),
                    _ => kinds.push(kind.to_owned()),
                }
            }
        }
        kinds.join(" ")
    }

    pub(super) fn op_timing(&self, id: &str) -> OpTiming {
        let entries = self.raw_entries_of(id);
        op_timing_from_entries(&entries)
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
        let slice = String::from_utf8_lossy(&data[before..]);
        for line in slice.lines() {
            if line.contains("harness.die") {
                return line.to_owned();
            }
        }
        "no harness.die line".to_owned()
    }

    pub(super) fn logged(&self, before: usize, marker: &str) -> bool {
        let Ok(data) = std::fs::read(&self.h.log) else {
            return false;
        };
        if data.len() < before {
            return false;
        }
        String::from_utf8_lossy(&data[before..]).contains(marker)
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

    pub(super) fn refused_with(&self, op: &Operation, reason: &str) -> bool {
        if op.state != OperationState::Failed {
            return false;
        }
        let Ok((_, data)) =
            self.h
                .do_request("GET", &format!("/v1/operations/{}", op.id.as_str()), None)
        else {
            return false;
        };
        String::from_utf8_lossy(&data).contains(reason)
    }

    pub(super) fn made(&mut self, machine: &str) {
        let op = self.run(
            &format!("setup-create-{machine}"),
            MACHINE_CREATE_V1,
            &machine_arg(machine),
        );
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "setup: create {machine} ended {}: {}",
            op.state,
            self.why(&op)
        );
    }

    pub(super) fn stopped(&mut self, machine: &str) {
        self.made(machine);
        let op = self.run(
            &format!("setup-stop-{machine}"),
            MACHINE_STOP_V1,
            &machine_arg(machine),
        );
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "setup: stop {machine} ended {}: {}",
            op.state,
            self.why(&op)
        );
    }

    pub(super) fn sealed_checkpoint(&mut self, key: &str, machine: &str) -> String {
        let op = self.run(key, MACHINE_CHECKPOINT_V1, &machine_arg(machine));
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "checkpoint {machine} ended {}: {}",
            op.state,
            self.why(&op)
        );
        op.id.as_str().to_owned()
    }

    pub(super) fn captured(&mut self, machine: &str) -> String {
        let source = format!("{machine}-src");
        self.stopped(&source);
        let cp = self.sealed_checkpoint(&format!("setup-checkpoint-{source}"), &source);
        let seal = seal_of(&self.h, &cp);
        let image = seal
            .get("capture")
            .and_then(|c| c.get("capture"))
            .and_then(|c| c.get("image"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("setup: the seal names no capture image: {seal}"))
            .to_owned();
        let del = self.run(
            &format!("setup-delete-{source}"),
            MACHINE_DELETE_V1,
            &json!({"machine": format!("docker/{source}"), "force": true}),
        );
        assert_eq!(
            del.state,
            OperationState::Succeeded,
            "setup: delete {source} ended {}: {}",
            del.state,
            self.why(&del)
        );
        image
    }

    pub(super) fn establish(&mut self) {
        let start = intent_body(
            &self.h,
            "probe-unestablished",
            MACHINE_START_V1,
            &json!({"machine": "docker/none"}),
        );
        let (status, data) = post_json(&self.h, "/v1/intents", &start);
        let text = String::from_utf8_lossy(&data);
        let transfer = extract_transfer_id(&text).unwrap_or_else(|| {
            panic!("the restored daemon wrote before its establishment: {status} {text}")
        });
        assert!(
            status >= 400,
            "the restored daemon wrote before its establishment: {status} {text}"
        );
        let (est_status, est_data) = establish(
            &self.h,
            &transfer,
            "establish-1",
            &json!({"evidence": "The original harness was killed and its home, container and images removed."}),
        );
        assert!(
            est_status < 300,
            "the establishment: {est_status} {}",
            String::from_utf8_lossy(&est_data)
        );
        let op = self.settle(&transfer);
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "the transfer ended {}",
            op.state
        );
    }

    pub(super) fn imported_from(&self, op: &Operation) -> String {
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "the import ended {}",
            op.state
        );
        op.result
            .get("import")
            .and_then(|i| i.get("from"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("the import's result names no from: {:?}", op.result))
            .to_owned()
    }

    pub(super) fn tagged(&self, machine: &str) -> usize {
        self.engine
            .images()
            .into_iter()
            .filter(|i| {
                i.labels
                    .get("dev.fairlycertain.somewhere.resource")
                    .map(String::as_str)
                    == Some(machine)
                    && i.labels
                        .get("dev.fairlycertain.somewhere.capture")
                        .is_some_and(|c| !c.is_empty())
                    && i.tagged()
            })
            .count()
    }

    pub(super) fn inspected(&self, name: &str) -> (String, String) {
        #[derive(serde::Deserialize)]
        struct Inspected {
            #[serde(rename = "Id", default)]
            id: String,
            #[serde(rename = "Image", default)]
            image: String,
        }
        let c: Inspected = self
            .engine
            .do_req("GET", &format!("/containers/{name}/json"))
            .unwrap_or_else(|e| panic!("inspect {name}: {e}"))
            .unwrap_or_else(|| panic!("container {name} missing"));
        (c.id, c.image)
    }

    pub(super) fn reverted(&self, machine: &str, op: &Operation) -> Vec<String> {
        let mut problems = Vec::new();
        for c in self.engine.containers() {
            if let Some(staged) = c.labels.get("dev.fairlycertain.somewhere.staging")
                && !staged.is_empty()
                && c.names.iter().any(|n| n == &format!("/{staged}"))
            {
                problems.push(format!("a staged container is left: {staged}"));
            }
        }
        if op.state != OperationState::Succeeded {
            return problems;
        }
        let (id, image) = self.inspected(&format!("{}{machine}", self.engine.prefix()));
        let want_capture = op
            .result
            .get("revert")
            .and_then(|r| r.get("capture"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if image != want_capture {
            problems.push(format!(
                "the container is made from {image}, not the capture {want_capture}"
            ));
        }
        let owned = self.engine.volumes().into_iter().any(|v| {
            v.labels
                .get("dev.fairlycertain.somewhere.resource")
                .map(String::as_str)
                == Some(machine)
                && v.labels
                    .get("dev.fairlycertain.somewhere.container")
                    .map(String::as_str)
                    == Some(id.as_str())
        });
        if !owned {
            problems.push("no owner record names the new container".to_owned());
        }
        problems
    }

    pub(super) fn forked(&self, machine: &str, op: &Operation) -> Vec<String> {
        let mut problems = Vec::new();
        if op.state != OperationState::Succeeded {
            return problems;
        }
        let containers = self.engine.containers();
        for suffix in ["-copy-a", "-copy-b"] {
            let name = format!("{}{machine}{suffix}", self.engine.prefix());
            let mut count = 0usize;
            let mut status = String::new();
            for c in &containers {
                if c.names.iter().any(|n| n == &format!("/{name}")) {
                    count += 1;
                    status.clone_from(&c.state);
                }
            }
            if count != 1 || status != "running" {
                problems.push(format!("{name}: {count} containers, {status}"));
            }
        }
        let mut ids = BTreeSet::new();
        if let Some(copies) = op
            .result
            .get("fork")
            .and_then(|f| f.get("copies"))
            .and_then(Value::as_array)
        {
            for copy in copies {
                if let Some(mid) = copy
                    .get("identity")
                    .and_then(|i| i.get("machine_id"))
                    .and_then(Value::as_str)
                    && !mid.is_empty()
                {
                    ids.insert(mid.to_owned());
                }
            }
        }
        if ids.len() != 2 {
            problems.push(format!(
                "the copies report {} distinct machine IDs: {:?}",
                ids.len(),
                op.result.get("fork")
            ));
        }
        let tagged = self.tagged(machine);
        if tagged != 0 {
            problems.push(format!("{tagged} tagged captures of the source are left"));
        }
        let now_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let tr = self.engine.truth_of(machine, now_ns);
        if tr.captures != 1 {
            problems.push(format!(
                "{} capture images of the source, not one commit",
                tr.captures
            ));
        }
        problems
    }

    pub(super) fn filled(&self, machine: &str, op: &Operation) -> Vec<String> {
        let mut problems = Vec::new();
        if op.state != OperationState::Succeeded {
            return problems;
        }
        let member = format!("{machine}-1");
        let target = format!("/{}{member}", self.engine.prefix());
        let mut count = 0usize;
        let mut status = String::new();
        for c in self.engine.containers() {
            if c.names.iter().any(|n| n == &target) {
                count += 1;
                status = c.state;
            }
        }
        if count != 1 || status != "running" {
            problems.push(format!("{member}: {count} containers, {status}"));
        }
        let members = op
            .result
            .get("fill")
            .and_then(|f| f.get("members"))
            .and_then(Value::as_array);
        let expected_machine = format!("{}/{member}", self.engine.instance);
        let valid_member = members.is_some_and(|list| {
            list.len() == 1
                && list[0].get("machine").and_then(Value::as_str) == Some(expected_machine.as_str())
                && list[0]
                    .get("checkpoint")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
        });
        if !valid_member {
            problems.push(format!(
                "the fill names {:?}, not {member} with its checkpoint",
                op.result.get("fill")
            ));
        }
        let m_tagged = self.tagged(&member);
        if m_tagged != 1 {
            problems.push(format!(
                "{m_tagged} tagged captures of the member, not its clean checkpoint's alone"
            ));
        }
        let s_tagged = self.tagged(machine);
        if s_tagged != 0 {
            problems.push(format!("{s_tagged} tagged captures of the source are left"));
        }
        problems
    }

    pub(super) fn verify_scenario(
        &self,
        s: &KillScenario,
        machine: &str,
        op: &Operation,
    ) -> Vec<String> {
        match s.name {
            "revert" | "revert-running" | "pool-reset" => self.reverted(machine, op),
            "fork" => self.forked(machine, op),
            "pool-fill" => self.filled(machine, op),
            "retire" => {
                if op.state == OperationState::Succeeded && self.tagged(machine) != 1 {
                    vec![format!(
                        "retired with {} tagged captures, not the last seal's alone",
                        self.tagged(machine)
                    )]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    pub(super) fn setup_scenario(&mut self, s: &KillScenario, machine: &str) -> Value {
        match s.name {
            "create" | "start" => {
                if s.name == "start" {
                    self.stopped(machine);
                }
                machine_arg(machine)
            }
            "restore" => {
                let from = self.captured(machine);
                json!({"machine": format!("docker/{machine}"), "from": from})
            }
            "stop" => {
                self.made(machine);
                machine_arg(machine)
            }
            "checkpoint" => {
                self.stopped(machine);
                machine_arg(machine)
            }
            "delete" => {
                self.stopped(machine);
                machine_arg(machine)
            }
            "delete-running" => {
                self.made(machine);
                json!({"machine": format!("docker/{machine}"), "force": true})
            }
            "revert" => {
                self.stopped(machine);
                self.sealed_checkpoint(&format!("setup-checkpoint-{machine}"), machine);
                machine_arg(machine)
            }
            "revert-running" => {
                self.stopped(machine);
                self.sealed_checkpoint(&format!("setup-checkpoint-{machine}"), machine);
                let op = self.run(
                    &format!("setup-start-{machine}"),
                    MACHINE_START_V1,
                    &machine_arg(machine),
                );
                assert_eq!(
                    op.state,
                    OperationState::Succeeded,
                    "setup: start {machine} ended {}: {}",
                    op.state,
                    self.why(&op)
                );
                machine_arg(machine)
            }
            "fork" => {
                self.stopped(machine);
                json!({
                    "machine": format!("docker/{machine}"),
                    "copies": [format!("{machine}-copy-a"), format!("{machine}-copy-b")],
                })
            }
            "retire" => {
                self.stopped(machine);
                let older =
                    self.sealed_checkpoint(&format!("setup-checkpoint-1-{machine}"), machine);
                let last =
                    self.sealed_checkpoint(&format!("setup-checkpoint-2-{machine}"), machine);
                let before = self.tagged(machine);
                let op = self.run(
                    &format!("setup-retire-last-{machine}"),
                    MACHINE_CHECKPOINT_RETIRE_V1,
                    &json!({"checkpoint": last}),
                );
                assert!(
                    self.refused_with(&op, "SW_CHECKPOINT_PINNED")
                        && self.tagged(machine) == before,
                    "setup: a retire of {machine}'s last seal ended {} with {} tagged captures, not refused SW_CHECKPOINT_PINNED with {before}",
                    op.state,
                    self.tagged(machine)
                );
                json!({"checkpoint": older})
            }
            "pool-reset" => {
                self.stopped(machine);
                let seal = self.sealed_checkpoint(&format!("setup-checkpoint-{machine}"), machine);
                let op = self.run(
                    &format!("setup-start-{machine}"),
                    MACHINE_START_V1,
                    &machine_arg(machine),
                );
                assert_eq!(
                    op.state,
                    OperationState::Succeeded,
                    "setup: start {machine} ended {}: {}",
                    op.state,
                    self.why(&op)
                );
                json!({
                    "pool": "kill",
                    "member": format!("docker/{machine}"),
                    "instance": self.engine.instance,
                    "checkpoint": seal,
                    "borrow": format!("kill-borrow-{machine}"),
                })
            }
            "pool-fill" => {
                self.stopped(machine);
                json!({"pool": machine})
            }
            other => panic!("unknown Docker kill scenario {other}"),
        }
    }

    pub(super) fn verdict(
        &self,
        s: &KillScenario,
        want: &Expectation,
        machine: &str,
        op: &Operation,
        tr: &DockerTruth,
        ownership: &str,
    ) -> String {
        let base = judge_docker(s, want, op, tr, ownership);
        let problems = self.verify_scenario(s, machine, op);
        if problems.is_empty() {
            return base;
        }
        if base == "pass" {
            format!("FAIL: {}", problems.join("; "))
        } else {
            format!("{base}; {}", problems.join("; "))
        }
    }

    pub(super) fn docker_standing(
        &self,
        s: &KillScenario,
        machine: &str,
        from: Duration,
    ) -> (Duration, bool) {
        await_standing(
            from,
            || self.ownership(machine),
            |standing| {
                if s.deletes() {
                    standing == "no row"
                } else {
                    standing.starts_with("confirmed ")
                }
            },
        )
    }

    pub(super) fn once(
        &mut self,
        s: &KillScenario,
        want: &Expectation,
        machine: &str,
        death: &str,
        die: Value,
    ) -> bool {
        let arguments = self.setup_scenario(s, machine);
        self.once_with_args(s, want, machine, death, &arguments, die)
    }

    pub(super) fn once_with_args(
        &mut self,
        s: &KillScenario,
        want: &Expectation,
        machine: &str,
        death: &str,
        arguments: &Value,
        die: Value,
    ) -> bool {
        let before = self.log_size();
        self.restart(&json!({"die": die}));
        let since_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let key = format!("kill-{machine}");
        let _ = self.send(&key, s.capability, arguments);
        let wait_res = self.h.wait(Duration::from_secs(120));
        let died = monotonic_elapsed();
        let mut orphans = String::new();
        if let Ok(code) = wait_res {
            let why = self.died(before);
            if !why.contains("harness.die") || code != -1 {
                self.gate.errorf(format!(
                    "{} {death}: the daemon exited {code} without the harness's death: {why}",
                    s.name
                ));
            }
            let left = bundles_left(&self.h.home, Duration::from_secs(2));
            if !left.is_empty() {
                orphans = format!("bundle processes outlived the daemon: {left:?}");
            }
        } else {
            self.restart(&json!({}));
            let id = self.must_send(&key, s.capability, arguments);
            let op = self.settle(&id);
            if op.state != OperationState::Succeeded {
                self.gate.errorf(format!(
                    "{} {death}: the undisturbed run ended {}",
                    s.name, op.state
                ));
            }
            return false;
        }
        self.restart(&json!({}));
        let id = self.must_send(&key, s.capability, arguments);
        let op = self.settle(&id);
        let settled = monotonic_elapsed().saturating_sub(died);
        let (confirmed, observed) = self.docker_standing(s, machine, died);
        let tr = self.engine.truth_of(machine, since_ns);
        let ownership = self.ownership(machine);
        let mut verdict = self.verdict(s, want, machine, &op, &tr, &ownership);
        if !orphans.is_empty() {
            verdict = format!("{orphans}; {verdict}");
        }
        let mut row = KillRow {
            scenario: s.name.to_owned(),
            capability: s.capability.to_owned(),
            death: death.to_owned(),
            journal: self.journal_of(&op),
            outcome: op.state.to_string(),
            ownership,
            engine: tr.to_string(),
            verdict,
            ..KillRow::default()
        };
        timed(
            &mut row,
            RecoveryTiming {
                settled,
                confirmed,
                observed,
            },
        );
        if row.verdict != "pass" {
            self.gate.errorf(format!(
                "{} {death}: {} (Forge {}, engine {tr})",
                s.name, row.verdict, op.state
            ));
        }
        self.rows.push(row);
        true
    }

    pub(super) fn process_killed(
        &mut self,
        s: &KillScenario,
        machine: &str,
        death: &str,
        point: EnginePoint,
    ) {
        let arguments = self.setup_scenario(s, machine);
        let before = self.log_size();
        self.restart(&json!({
            "die": {"at": "process", "method": point.method, "path": point.path}
        }));
        let since_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let started = monotonic_elapsed();
        let op = self.run(&format!("process-{machine}"), s.capability, &arguments);
        let settled = monotonic_elapsed().saturating_sub(started);
        let (confirmed, observed) = self.docker_standing(s, machine, started);
        let tr = self.engine.truth_of(machine, since_ns);
        let ownership = self.ownership(machine);
        let mut verdict = self.verdict(s, &s.expected(), machine, &op, &tr, &ownership);
        if !self.logged(before, "harness.process") {
            verdict = format!("the bundle's process was never killed; {verdict}");
        }
        let mut row = KillRow {
            scenario: s.name.to_owned(),
            capability: s.capability.to_owned(),
            death: death.to_owned(),
            journal: self.journal_of(&op),
            outcome: op.state.to_string(),
            ownership,
            engine: tr.to_string(),
            verdict,
            ..KillRow::default()
        };
        timed(
            &mut row,
            RecoveryTiming {
                settled,
                confirmed,
                observed,
            },
        );
        if row.verdict != "pass" {
            self.gate.errorf(format!(
                "{} {death}: {} (Forge {}, engine {tr})",
                s.name, row.verdict, op.state
            ));
        }
        self.rows.push(row);
        self.restart(&json!({}));
    }

    pub(super) fn lost(
        &mut self,
        s: &KillScenario,
        machine: &str,
        death: &str,
        point: EnginePoint,
    ) {
        let arguments = self.setup_scenario(s, machine);
        self.restart(&json!({
            "lose": {"method": point.method, "path": point.path}
        }));
        let since_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let started = monotonic_elapsed();
        let op = self.run(&format!("lost-{machine}"), s.capability, &arguments);
        let settled = monotonic_elapsed().saturating_sub(started);
        let (confirmed, observed) = self.docker_standing(s, machine, started);
        let tr = self.engine.truth_of(machine, since_ns);
        let ownership = self.ownership(machine);
        let verdict = self.verdict(s, &s.expected(), machine, &op, &tr, &ownership);
        let mut row = KillRow {
            scenario: s.name.to_owned(),
            capability: s.capability.to_owned(),
            death: death.to_owned(),
            journal: self.journal_of(&op),
            outcome: op.state.to_string(),
            ownership,
            engine: tr.to_string(),
            verdict,
            ..KillRow::default()
        };
        timed(
            &mut row,
            RecoveryTiming {
                settled,
                confirmed,
                observed,
            },
        );
        if row.verdict != "pass" {
            self.gate.errorf(format!(
                "{} {death}: {} (Forge {}, engine {tr})",
                s.name, row.verdict, op.state
            ));
        }
        self.rows.push(row);
        self.restart(&json!({}));
    }

    pub(super) fn dry(&mut self, s: &KillScenario) -> usize {
        let machine = format!("{}-dry", s.name);
        let arguments = self.setup_scenario(s, &machine);
        self.dry_with_args(s, &machine, &arguments)
    }

    pub(super) fn dry_with_args(
        &mut self,
        s: &KillScenario,
        machine: &str,
        arguments: &Value,
    ) -> usize {
        let _ = std::fs::remove_file(boundaries_path(&self.h));
        self.restart(&json!({"record_boundaries": true}));
        let op = self.run(&format!("dry-{machine}"), s.capability, arguments);
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "the dry run of {} ended {}: {}",
            s.name,
            op.state,
            self.why(&op)
        );
        let mut count = 0usize;
        for b in recorded_boundaries(&self.h) {
            if s.counted.contains(&b.capability.as_str()) {
                count += 1;
                self.gate.logf(format!(
                    "{} boundary {count}: {} after {} (seq {}, transaction {})",
                    s.name, b.capability, b.after, b.seq, b.transaction
                ));
            }
        }
        count
    }
}

/// Generates `pools.yaml` with one-member pools for `pool-fill` kill rows.
pub(super) fn fill_pools(name: &str, instance: &str) -> String {
    let mut b = String::from("pools:\n");
    let mut add = |suffix: &str| {
        let pool = format!("{name}-{suffix}");
        let _ = writeln!(
            b,
            "  - {{name: {pool}, instance: {instance}, source: docker/{pool}, size: 1}}"
        );
    };
    add("dry");
    add("answer");
    for n in 0..10 {
        for kind in ["answer", "engine", "lost", "process"] {
            add(&format!("{kind}-{n}"));
        }
    }
    for n in 1..=400 {
        add(&n.to_string());
    }
    b
}

/// Builds harness [`Options`] for a Docker kill scenario.
pub(super) fn scenario_options(s: &KillScenario, instance: &str) -> Options {
    let mut files = BTreeMap::new();
    files.insert(WORLD_FILE.to_owned(), "{}".to_owned());
    if s.name == "pool-fill" {
        files.insert(
            ".config/somewhere/pools.yaml".to_owned(),
            fill_pools("pool-fill", instance),
        );
    }
    let approvals = matches!(s.name, "pool-reset" | "pool-fill")
        .then(|| sw_gates::live::docker_plan::POOL_APPROVALS.to_owned());
    Options {
        config: kill_config_for(instance),
        docker_bundle: true,
        approvals,
        files,
        ..Options::default()
    }
}

/// Plans the Docker kill-gate run and opens a cut when `FRESH=1` runs the whole gate.
pub(super) fn plan_kill_run(e: &Engine) -> (DockerPlan, KillPassKey) {
    let only = std::env::var("SOMEWHERE_DOCKER_KILL_ONLY").unwrap_or_default();
    let passes_env = std::env::var("SOMEWHERE_DOCKER_KILL_PASSES").unwrap_or_default();
    let passes = (!passes_env.is_empty()).then(|| Path::new(&passes_env));
    let fresh = std::env::var("SOMEWHERE_DOCKER_KILL_FRESH").as_deref() == Ok("1");
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let par_env = std::env::var("SOMEWHERE_DOCKER_KILL_PARALLEL").unwrap_or_default();
    let (parallel, why) = kill_parallel(&par_env, cpus, mem_available()).expect("kill_parallel");
    let harness_path = std::env::var("SOMEWHERE_SWD_HARNESS").unwrap_or_default();
    let bundle_path = std::env::var("SOMEWHERE_DOCKER_BUNDLE").unwrap_or_default();
    let self_exe = std::env::current_exe().expect("current_exe");
    let tested = KillPassKey {
        harness: file_sha256(Path::new(&harness_path))
            .map(|(h, _)| h)
            .expect("hash SOMEWHERE_SWD_HARNESS"),
        bundle: file_sha256(Path::new(&bundle_path))
            .map(|(h, _)| h)
            .expect("hash SOMEWHERE_DOCKER_BUNDLE"),
        gate: file_sha256(&self_exe)
            .map(|(h, _)| h)
            .expect("hash gate test binary"),
        engine: e.version(),
        ..KillPassKey::default()
    };
    let mut plan = docker_kill_plan(&only, passes, fresh, &tested).expect("docker_kill_plan");
    if fresh
        && only.is_empty()
        && let Some(dir) = passes
    {
        open_cut(dir, &plan).expect("open_cut");
    }
    plan.parallel = parallel;
    plan.why = format!("{why}; {}", plan.why);
    plan.announce();
    (plan, tested)
}

/// Executes one Docker kill scenario on its own instance and daemon.
pub(super) fn run_kill_scenario(
    parent_gate: &TestGate,
    stop: &LiveStop,
    base: &Engine,
    plan: &DockerPlan,
    p: &KillPlanned<KillScenario>,
) -> KillResult {
    let s = &p.scenario;
    let sub_gate = TestGate::child(format!("docker-kill-{}", s.name));
    let sub_stop = stop.for_test(sub_gate.clone() as Arc<dyn GateT>);
    let mut result = KillResult {
        started: true,
        ..KillResult::default()
    };
    sub_stop.check();
    start_scenario(plan.passes.as_deref(), s).expect("start_scenario");
    let instance = scenario_instance(s.name);
    let mut e = base.scoped(&instance);
    e.clone().with_follow(|event_log| {
        e.log = Some(event_log);
        let h = Harness::start(
            &format!("docker-kill-{}", s.name),
            scenario_options(s, &instance),
        );
        let mut d = KillDriver::new(Arc::clone(&sub_gate), h, e.clone(), Some(sub_stop.clone()));
        d.tracker.started("the dry run");
        d.current = "the dry run".to_owned();

        let total = d.dry(s);
        sub_gate.logf(format!("{}: {total} boundaries", s.name));
        if total != s.boundaries {
            result.notes = format!(
                "its dry run counted {total} boundaries, and the plan {} (killScenario.boundaries). ",
                s.boundaries
            );
        }
        if s.sample.every != 0 {
            result.notes.push_str(&format!(
                "Sampled: {} of {total} boundaries, remainder {} of {}; this pass does not stand for a cut.",
                s.sample.boundaries(total).len(),
                s.sample.remainder,
                s.sample.every
            ));
        }

        let mut deaths: Vec<String> = Vec::new();
        let mut kinds: Vec<StepKind> = Vec::new();
        for n in s.sample.boundaries(total) {
            let death = format!("boundary {n} of {total}");
            deaths.push(death);
            kinds.push(StepKind::Boundary(n, total));
        }
        for (i, &cap) in s.answered.iter().enumerate() {
            let (machine, death) = if s.answered.len() > 1 {
                (
                    format!("{}-answer-{i}", s.name),
                    format!("after the {cap} answer, before its receipt"),
                )
            } else {
                (
                    format!("{}-answer", s.name),
                    "after the answer, before the receipt".to_owned(),
                )
            };
            deaths.push(death);
            kinds.push(StepKind::Answer(machine, cap));
        }
        for (i, &point) in s.engine.iter().enumerate() {
            let what = format!("{} {}", point.method, point.path);
            deaths.push(format!("after the engine answered {what}"));
            kinds.push(StepKind::EngineAnswer(i, point));
            deaths.push(format!("none: the answer to {what} lost"));
            kinds.push(StepKind::Lost(i, point));
            deaths.push(format!(
                "the bundle's process, after the engine answered {what}"
            ));
            kinds.push(StepKind::Process(i, point));
        }

        let death_refs: Vec<&str> = deaths.iter().map(String::as_str).collect();
        let mut idx = 0usize;
        let (stopped, not_run) = run_rows(
            &death_refs,
            |death| {
                sub_stop.check();
                d.current = death.to_owned();
                match kinds[idx] {
                    StepKind::Boundary(n, dry_total) => {
                        if !d.once(
                            s,
                            &s.expected(),
                            &format!("{}-{n}", s.name),
                            death,
                            json!({"at": "boundary", "capabilities": s.counted, "nth": n}),
                        ) {
                            sub_gate.errorf(format!(
                                "{}: boundary {n} of the dry run's {dry_total} was never reached",
                                s.name
                            ));
                        }
                    }
                    StepKind::Answer(ref machine, cap) => {
                        d.once(
                            s,
                            &s.expected(),
                            machine,
                            death,
                            json!({"at": "answer", "capability": cap}),
                        );
                    }
                    StepKind::EngineAnswer(i, point) => {
                        let what = format!("{} {}", point.method, point.path);
                        if !d.once(
                            s,
                            &s.expected(),
                            &format!("{}-engine-{i}", s.name),
                            death,
                            json!({"at": "engine_answer", "method": point.method, "path": point.path}),
                        ) {
                            sub_gate.errorf(format!("{}: the engine never answered {what}", s.name));
                        }
                    }
                    StepKind::Lost(i, point) => {
                        d.lost(s, &format!("{}-lost-{i}", s.name), death, point);
                    }
                    StepKind::Process(i, point) => {
                        d.process_killed(s, &format!("{}-process-{i}", s.name), death, point);
                    }
                }
                d.judge_breaches(s);
                idx += 1;
            },
            || sub_gate.failed(),
        );

        let judged_before = d.tracker.breaches.len();
        d.collect();
        d.judge_breaches(s);
        if d.tracker.breaches.len() > judged_before {
            let _ = drop_pass(plan.passes.as_deref(), s.name, &plan.run);
        }
        e.sweep(&sub_gate);
        result.complete = stopped.is_empty();
        result.stopped = ended_at(&d.rows, &stopped);
        result.not_run = not_run;
        result.rows = d.rows;

        if all_passed(sub_gate.failed(), &result.rows) {
            d.h.discard();
            if let Err(err) = plan.keep_pass(p, false, &result.rows, &result.notes) {
                sub_gate.errorf(format!("keep pass {}: {err}", p.name));
            }
        } else {
            d.h.keep();
        }
    });
    for err in sub_gate.errors() {
        parent_gate.errorf(err);
    }
    let _ = MACHINE_FORK_V1;
    result
}

enum StepKind {
    Boundary(usize, usize),
    Answer(String, &'static str),
    EngineAnswer(usize, EnginePoint),
    Lost(usize, EnginePoint),
    Process(usize, EnginePoint),
}
