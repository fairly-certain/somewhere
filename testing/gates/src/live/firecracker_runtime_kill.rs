//! Snapshot judges, record table, and interactive runner for the Firecracker runtime-kill gate.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as IoWrite;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sw_contract::{Operation, OperationState};
use sw_tools_core::atomic::write_atomic;

use crate::live::firecracker_run::O6_MACHINE;
use crate::live::stop::{GateT, LiveStop, MarkerResult, SKIP_MARKER};
use crate::live::timings::format_go_duration;

/// Snapshot of `sw-machined` and systemd used by the runtime-kill gate judges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeSnapshot {
    pub runtime_pid: String,
    pub state: String,
    pub desired: String,
    pub attempt: String,
    pub invocation: String,
    pub launches: BTreeMap<String, String>,
    pub other_units: BTreeMap<String, String>,
}

/// Returns problems for any foreign VM unit that stopped or changed invocation ID.
pub fn others_unchanged(before: &RuntimeSnapshot, after: &RuntimeSnapshot) -> Vec<String> {
    let mut problems = Vec::new();
    for (unit, invocation) in &before.other_units {
        match after.other_units.get(unit) {
            None => problems.push(format!("{unit} is no longer active")),
            Some(now) if now != invocation => problems.push(format!(
                "{unit} changed its invocation from {invocation} to {now}"
            )),
            Some(_) => {}
        }
    }
    problems.sort();
    problems
}

/// Returns `(total_new_launches, new_under_request)` between `before` and `after`.
pub fn new_launches(
    before: &RuntimeSnapshot,
    after: &RuntimeSnapshot,
    request: &str,
) -> (usize, usize) {
    let (mut all, mut under) = (0usize, 0usize);
    for (id, req) in &after.launches {
        if !before.launches.contains_key(id) {
            all += 1;
            if req == request {
                under += 1;
            }
        }
    }
    (all, under)
}

/// Judges the `runtime-kill` case from before/after snapshots.
pub fn judge_runtime_kill(
    before: &RuntimeSnapshot,
    after: &RuntimeSnapshot,
    op: &Operation,
    request: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    if after.runtime_pid == before.runtime_pid {
        problems.push(format!(
            "sw-machined's main process is still {}: the runtime did not die",
            before.runtime_pid
        ));
    }
    if after.invocation.is_empty() || after.invocation != before.invocation {
        problems.push(format!(
            "the VM unit's invocation went from {:?} to {:?}",
            before.invocation, after.invocation
        ));
    }
    if after.attempt != before.attempt || after.state != "running" {
        problems.push(format!(
            "the restarted runtime holds attempt {:?} {}, not {:?} running",
            after.attempt, after.state, before.attempt
        ));
    }
    let under = after
        .launches
        .values()
        .filter(|r| r.as_str() == request)
        .count();
    let (all, _) = new_launches(before, after, request);
    if all != 0 || under != 1 {
        problems.push(format!(
            "{under} launches under the request and {all} new since the kill"
        ));
    }
    if op.state != OperationState::Succeeded {
        problems.push(format!("the start ended {}", op.state));
    }
    problems.extend(others_unchanged(before, after));
    problems
}

/// Judges the `runtime-pause` case from before/after snapshots.
pub fn judge_runtime_pause(
    before: &RuntimeSnapshot,
    after: &RuntimeSnapshot,
    op: &Operation,
    request: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let (all, under) = new_launches(before, after, request);
    if all != 1 || under != 1 {
        problems.push(format!("{all} new launches, {under} under the request"));
    }
    if op.state != OperationState::Succeeded || op.restarts != 0 {
        problems.push(format!(
            "the start ended {} with {} restarts",
            op.state, op.restarts
        ));
    }
    if after.state != "running" {
        problems.push(format!("the machine is {}", after.state));
    }
    problems.extend(others_unchanged(before, after));
    problems
}

/// Judges the `vm-kill` case from before/killed/after snapshots.
pub fn judge_vm_kill(
    before: &RuntimeSnapshot,
    killed: &RuntimeSnapshot,
    after: &RuntimeSnapshot,
    op: &Operation,
    request: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    if killed.state == "running" && killed.attempt == before.attempt {
        problems.push("the runtime still observes the killed attempt running".to_owned());
    }
    let (all, under) = new_launches(killed, after, request);
    if all != 1 || under != 1 {
        problems.push(format!(
            "{all} new launches after the kill, {under} under the request"
        ));
    }
    if op.state != OperationState::Succeeded || after.state != "running" {
        problems.push(format!(
            "the start ended {} and the machine is {}",
            op.state, after.state
        ));
    }
    problems.extend(others_unchanged(before, after));
    problems
}

/// One case of the interactive runtime-kill gate.
pub struct RuntimeKillCase {
    pub name: String,
    pub marker: String,
    pub when: String,
    pub unit: Option<Box<dyn Fn() -> String + Send>>,
    pub setup: Box<dyn FnMut() + Send>,
    pub signalled: Box<dyn FnMut() -> (String, Vec<String>) + Send>,
    pub after: Option<Box<dyn FnMut() + Send>>,
}

impl fmt::Debug for RuntimeKillCase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeKillCase")
            .field("name", &self.name)
            .field("marker", &self.marker)
            .field("when", &self.when)
            .finish()
    }
}

/// Markdown table record for the runtime-kill gate.
#[derive(Clone)]
pub struct RuntimeKillRecord {
    t: Arc<dyn GateT>,
    dry: bool,
    wanted: Vec<String>,
    inner: Arc<Mutex<RuntimeKillRecordInner>>,
}

#[derive(Default)]
struct RuntimeKillRecordInner {
    rows: BTreeMap<String, String>,
    order: Vec<String>,
    before: Vec<String>,
}

impl fmt::Debug for RuntimeKillRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("RuntimeKillRecord")
            .field("dry", &self.dry)
            .field("wanted", &self.wanted)
            .field("rows", &g.rows)
            .finish()
    }
}

impl RuntimeKillRecord {
    pub fn new(t: Arc<dyn GateT>, dry: bool, wanted: Vec<String>) -> Self {
        Self {
            t,
            dry,
            wanted,
            inner: Arc::new(Mutex::new(RuntimeKillRecordInner::default())),
        }
    }

    pub fn add_before(&self, line: String) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .before
            .push(line);
    }

    pub fn add(&self, case_name: &str, outcome: &str, verdict: &str) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.rows.insert(
            case_name.to_owned(),
            format!("| {case_name} | {outcome} | {verdict} |"),
        );
        g.order.push(case_name.to_owned());
    }

    pub fn judged(&self, case_name: &str, outcome: &str, problems: &[String]) {
        let verdict = if problems.is_empty() {
            "pass".to_owned()
        } else {
            let v = format!("FAIL: {}", problems.join("; "));
            self.t.errorf(format!("{case_name}: {v}"));
            v
        };
        self.add(case_name, outcome, &verdict);
    }

    pub fn not_signalled(&self, case_name: &str, outcome: &str) {
        if self.dry {
            self.add(
                case_name,
                &format!("{outcome}, as a dry run expects"),
                "dry",
            );
            return;
        }
        self.judged(
            case_name,
            outcome,
            &["the owner's script never wrote its marker".to_owned()],
        );
    }

    pub fn table(&self, why: &str) -> String {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut rows = g.before.clone();
        for c in &g.order {
            if let Some(line) = g.rows.get(c) {
                rows.push(line.clone());
            }
        }
        let reason = if why.is_empty() {
            "the gate ended before it"
        } else {
            why
        };
        for c in &self.wanted {
            if !g.rows.contains_key(c) {
                rows.push(format!("| {c} | not run: {reason} | not run |"));
            }
        }
        format!(
            "| Case | What the runtime and Forge show | Verdict |\n| --- | --- | --- |\n{}\n",
            rows.join("\n"),
        )
    }

    pub fn write(&self, path: Option<&Path>, why: &str) {
        let table = self.table(why);
        self.t.logf(format!("the runtime kills:\n{table}"));
        if let Some(p) = path
            && let Err(e) = write_atomic(p, table.as_bytes(), 0o600, 0o750)
        {
            self.t.errorf(format!("write the record: {e}"));
        }
    }
}

/// Executes each runtime-kill case sequentially, handling stops, skip markers, and timeouts.
pub fn run_runtime_kills(
    s: &LiveStop,
    rec: &RuntimeKillRecord,
    cases: &mut [RuntimeKillCase],
    marker: &Path,
    wait: Duration,
    mut instruct: impl FnMut(&RuntimeKillCase),
) {
    let mut skipped = false;
    for c in cases {
        s.check();
        if skipped {
            rec.not_signalled(
                &c.name,
                "not signalled: the skip marker was written before this case",
            );
            continue;
        }
        (c.setup)();
        s.check();
        instruct(c);
        match s.wait_marker(marker, &c.marker, wait) {
            MarkerResult::Stopped => s.check(),
            MarkerResult::Skipped => {
                skipped = true;
                rec.not_signalled(
                    &c.name,
                    "not signalled: the skip marker was written while the gate waited",
                );
            }
            MarkerResult::TimedOut => {
                rec.not_signalled(
                    &c.name,
                    &format!("no signal within {}", format_go_duration(wait)),
                );
            }
            MarkerResult::Came => {
                let (outcome, problems) = (c.signalled)();
                rec.judged(&c.name, &outcome, &problems);
            }
        }
        if let Some(after) = c.after.as_mut() {
            after();
        }
    }
}

/// Prints the owner's runtime-kill instruction to `out`.
pub fn ask(out: &mut dyn IoWrite, script: &str, marker: &Path, c: &RuntimeKillCase) {
    let mut command = format!("sudo {script} {} --marker {}", c.name, marker.display());
    if let Some(unit) = &c.unit {
        command.push(' ');
        command.push_str(&unit());
    }
    let _ = write!(
        out,
        "\n==== O6 runtime kill: {} ====\nRun now, in another terminal, {}:\n\n    {command}\n\nThe gate waits for {}/{}. If nobody will run it, end the waits with\n\n    touch {}/{SKIP_MARKER}\n\nand the gate records this case and the ones after it as not signalled, then removes {O6_MACHINE}.\n\n",
        c.name,
        c.when,
        marker.display(),
        c.marker,
        marker.display(),
    );
}
