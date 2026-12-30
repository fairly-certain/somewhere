//! Firecracker live gate locking, identity, scenario selection, and track D judges.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};
use sw_contract::{Operation, OperationState};
use sw_names::{
    MACHINE_CHECKPOINT_RETIRE_V1, MACHINE_CHECKPOINT_V1, MACHINE_FORK_V1, MACHINE_REVERT_V1,
    MACHINE_STAGE_MACHINE_V1, MACHINE_STAGE_RETIRE_V1, MACHINE_STAGE_REVERT_V1, MACHINE_START_V1,
    MACHINE_STOP_V1,
};
use sw_tools_core::fs::{flock_exclusive, flock_shared, flock_unlock, free_bytes, open_lock_file};

use crate::live::run::{LiveGate, WidthRule};

#[path = "firecracker_runtime_kill.rs"]
mod firecracker_runtime_kill;
pub use firecracker_runtime_kill::{
    RuntimeKillCase, RuntimeKillRecord, RuntimeSnapshot, ask, judge_runtime_kill,
    judge_runtime_pause, judge_vm_kill, new_launches, others_unchanged, run_runtime_kills,
};

pub const O6_PREFIX: &str = "o6-test-";
pub const O6_MACHINE: &str = "o6-test-kill";
pub const O6_INSTANCE: &str = "o6-test-firecracker";
pub const O6_SOCKET: &str = "/run/sw-machined/api.sock";
pub const O6_MEMORY: u64 = 2048;

pub const TD_MACHINE: &str = "o6-test-trackd";
pub const TD_BROKER: &str = "o6-test-broker";
pub const TD_FORK_EVERY: &str =
    "the fork killed at every boundary (SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY=1)";

pub const FIRECRACKER_LIVE_LOCK_NAME: &str = "forge-firecracker-live-gate.lock";
pub const MACHINE_LOCK_PREFIX: &str = "forge-firecracker-live-machine-";
pub const MACHINE_LOCK_SUFFIX: &str = ".lock";

pub const FC_SCENARIO_MEMORY: u64 = 2 * O6_MEMORY * (1 << 20) + (512 << 20);
pub const FC_SCENARIO_DISK: u64 = 32 << 30;
pub const FC_NEW_MACHINE_HEADROOM: u64 = 64 << 30;
pub const FC_RUNTIME_STATE: &str = "/var/lib/sw-machined";

static PINNED_RUNTIME: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(r"path=\S*/runtime/([0-9a-f]{64})/(?:somewhere|sw-machined)\b") {
        Ok(re) => re,
        Err(e) => panic!("invalid pinned_runtime regex: {e}"),
    }
});

/// Returns the shared/exclusive Firecracker live gate lock path inside `dir`.
pub fn firecracker_live_lock(dir: &Path) -> PathBuf {
    dir.join(FIRECRACKER_LIVE_LOCK_NAME)
}

/// Returns the exclusive per-machine lock path inside `dir`.
pub fn machine_lock(dir: &Path, machine: &str) -> PathBuf {
    dir.join(format!(
        "{MACHINE_LOCK_PREFIX}{machine}{MACHINE_LOCK_SUFFIX}"
    ))
}

/// Returns the disposable machine name for a Firecracker kill scenario.
pub fn fc_kill_machine(scenario: &str) -> String {
    format!("{O6_MACHINE}-{scenario}")
}

/// Returns the disposable machine name for a track D scenario.
pub fn td_machine_for(scenario: &str) -> String {
    format!("{TD_MACHINE}-{scenario}")
}

/// Width rule shared by the Firecracker kill and track D gates.
pub fn fc_width() -> WidthRule {
    WidthRule {
        env: "SOMEWHERE_FIRECRACKER_KILL_PARALLEL".to_owned(),
        memory: FC_SCENARIO_MEMORY,
        disk: FC_SCENARIO_DISK,
        headroom: FC_NEW_MACHINE_HEADROOM,
        most: 4,
    }
}

/// Track D live gate metadata.
pub fn fc_trackd_gate() -> LiveGate {
    let mut weights = BTreeMap::new();
    weights.insert("revert".to_owned(), 958);
    weights.insert("retire".to_owned(), 496);
    weights.insert("fork".to_owned(), 472);
    weights.insert("checkpoint".to_owned(), 269);
    LiveGate {
        title: "track D's kill rows on the Firecracker kind".to_owned(),
        record_env: "SOMEWHERE_FIRECRACKER_TRACKD_RECORD".to_owned(),
        column: "Runtime".to_owned(),
        metric: "durability.firecracker_trackd".to_owned(),
        parallel_env: fc_width().env,
        fresh_env: "SOMEWHERE_FIRECRACKER_KILL_FRESH".to_owned(),
        passes_env: "SOMEWHERE_FIRECRACKER_KILL_PASSES".to_owned(),
        weights,
    }
}

/// Advisory `flock` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    Shared,
    Exclusive,
}

/// Held advisory file lock; unlocks automatically on drop.
#[derive(Debug)]
pub struct LockGuard {
    #[cfg(unix)]
    file: File,
}

#[cfg(unix)]
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = flock_unlock(&self.file);
    }
}

/// Acquires an advisory `flock` on `path`, invoking `waiting` once if another holder blocks it.
#[cfg(unix)]
pub fn acquire(
    path: &Path,
    mode: LockMode,
    mut waiting: impl FnMut(),
) -> Result<LockGuard, String> {
    let file = open_lock_file(path, 0o600, 0o700).map_err(|e| e.to_string())?;
    let got = match mode {
        LockMode::Shared => flock_shared(&file, true),
        LockMode::Exclusive => flock_exclusive(&file, true),
    }
    .map_err(|e| e.to_string())?;
    if !got {
        waiting();
        match mode {
            LockMode::Shared => flock_shared(&file, false),
            LockMode::Exclusive => flock_exclusive(&file, false),
        }
        .map_err(|e| e.to_string())?;
    }
    Ok(LockGuard { file })
}

#[cfg(not(unix))]
pub fn acquire(_path: &Path, _mode: LockMode, _waiting: impl FnMut()) -> Result<LockGuard, String> {
    Ok(LockGuard {})
}

/// Watches other Firecracker gates' machine locks in `dir`.
pub struct BesideWatch {
    dir: PathBuf,
    mine: BTreeSet<String>,
    seen: Mutex<BTreeSet<String>>,
}

impl fmt::Debug for BesideWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("BesideWatch")
            .field("dir", &self.dir)
            .field("mine", &self.mine)
            .field("seen", &*seen)
            .finish()
    }
}

impl BesideWatch {
    pub fn new(dir: impl AsRef<Path>, mine: &[&str]) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
            mine: mine.iter().map(|s| (*s).to_owned()).collect(),
            seen: Mutex::new(BTreeSet::new()),
        }
    }

    /// Probes every foreign machine lock file in `dir` without blocking holders.
    #[cfg(unix)]
    pub fn probe(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let Some(rest) = name_str.strip_prefix(MACHINE_LOCK_PREFIX) else {
                continue;
            };
            let Some(machine) = rest.strip_suffix(MACHINE_LOCK_SUFFIX) else {
                continue;
            };
            if self.mine.contains(machine) {
                continue;
            }
            let Ok(file) = File::open(entry.path()) else {
                continue;
            };
            match flock_shared(&file, true) {
                Ok(false) => {
                    self.seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(machine.to_owned());
                }
                Ok(true) => {
                    let _ = flock_unlock(&file);
                }
                Err(_) => {}
            }
        }
    }

    #[cfg(not(unix))]
    pub fn probe(&self) {}

    /// Returns sorted labels for every foreign machine seen held.
    pub fn names(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|m| format!("a gate on {m}"))
            .collect()
    }
}

/// Returns free unprivileged bytes on `path`, falling back to `/`, or `0`.
pub fn disk_free(path: &Path) -> u64 {
    for p in [path, Path::new("/")] {
        if let Ok(bytes) = free_bytes(p) {
            return bytes;
        }
    }
    0
}

/// Identity slice of `sw-machined`'s `GET /v1/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcStatus {
    #[serde(default)]
    pub protocol: i64,
    #[serde(default)]
    pub registry_schema: i64,
    #[serde(default)]
    pub registry_id: String,
}

/// Formats the pass-record runtime identity string from `status` and `ExecStart`.
pub fn runtime_identity(status: &FcStatus, exec_start: &str) -> Result<String, String> {
    let Some(caps) = PINNED_RUNTIME.captures(exec_start) else {
        return Err(format!(
            "sw-machined.service runs no pinned runtime binary: ExecStart is {:?}",
            exec_start.trim()
        ));
    };
    if status.protocol == 0 || status.registry_schema == 0 || status.registry_id.is_empty() {
        return Err(format!(
            "the runtime's status names no protocol, registry schema or registry: {status:?}"
        ));
    }
    Ok(format!(
        "binary sha256 {}, protocol {}, registry schema {}, registry {}",
        &caps[1], status.protocol, status.registry_schema, status.registry_id,
    ))
}

/// One Firecracker kill-gate scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FcScenario {
    pub name: &'static str,
    pub capability: &'static str,
    pub from: &'static str,
    pub to: &'static str,
    pub method: &'static str,
    pub path: &'static str,
}

/// The Firecracker kill gate scenarios (`start`, `stop`).
pub fn fc_scenarios() -> Vec<FcScenario> {
    vec![
        FcScenario {
            name: "start",
            capability: MACHINE_START_V1,
            from: "stopped",
            to: "running",
            method: "POST",
            path: "/start",
        },
        FcScenario {
            name: "stop",
            capability: MACHINE_STOP_V1,
            from: "running",
            to: "stopped",
            method: "POST",
            path: "/stop",
        },
    ]
}

/// Runtime and systemd truth observed for one Firecracker kill row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FcTruth {
    pub attempts: Vec<crate::live::firecracker_reads::LaunchAttempt>,
    pub ours: usize,
    pub state: String,
    pub desired: String,
    pub unit: String,
    pub live_units: usize,
}

/// Compares a Firecracker Operation outcome with `tr` and `ownership`.
pub fn fc_judge(s: &FcScenario, op: &Operation, tr: &FcTruth, ownership: &str) -> String {
    let mut problems = Vec::new();
    if op.state == OperationState::OutcomeUnknown && !ownership.starts_with("unknown ") {
        problems.push(format!("unknown and the ownership View shows {ownership}"));
    } else if op.state == OperationState::Succeeded && !ownership.starts_with("confirmed ") {
        problems.push(format!(
            "succeeded and the ownership View shows {ownership}"
        ));
    }
    if tr.live_units > 1 {
        problems.push(format!("{} live units", tr.live_units));
    }
    if s.name == "start" {
        if tr.attempts.len() > 1 {
            problems.push(format!("{} launches", tr.attempts.len()));
        }
        if tr.attempts.len() != tr.ours {
            problems.push("a launch under another request ID".to_owned());
        }
    } else if !tr.attempts.is_empty() {
        problems.push(format!("a stop made {} launches", tr.attempts.len()));
    }
    match op.state {
        OperationState::Succeeded => {
            if tr.state != s.to {
                problems.push(format!("succeeded and the machine is {}", tr.state));
            }
            if s.name == "start" && (tr.ours != 1 || !tr.unit.ends_with("/active/running")) {
                problems.push(format!(
                    "succeeded with {} launches under its request and unit {}",
                    tr.ours, tr.unit
                ));
            }
            if s.name == "stop" && tr.live_units != 0 {
                problems.push("stopped and a unit is live".to_owned());
            }
        }
        OperationState::OutcomeUnknown => {}
        other => {
            if s.name == "start" && !tr.attempts.is_empty() {
                problems.push(format!("{other} and the runtime made a launch"));
            }
        }
    }
    if problems.is_empty() {
        "pass".to_owned()
    } else {
        format!("FAIL: {}", problems.join("; "))
    }
}

/// One track D scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdScenario {
    pub name: &'static str,
    pub capability: &'static str,
    pub answered: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub every: bool,
}

/// The track D scenarios in canonical gate order.
pub fn td_scenarios() -> Vec<TdScenario> {
    vec![
        TdScenario {
            name: "checkpoint",
            capability: MACHINE_CHECKPOINT_V1,
            answered: MACHINE_CHECKPOINT_V1,
            method: "POST",
            path: "/captures",
            every: true,
        },
        TdScenario {
            name: "revert",
            capability: MACHINE_REVERT_V1,
            answered: MACHINE_STAGE_REVERT_V1,
            method: "POST",
            path: "/restores",
            every: true,
        },
        TdScenario {
            name: "retire",
            capability: MACHINE_CHECKPOINT_RETIRE_V1,
            answered: MACHINE_STAGE_RETIRE_V1,
            method: "POST",
            path: "/retirement",
            every: true,
        },
        TdScenario {
            name: "fork",
            capability: MACHINE_FORK_V1,
            answered: MACHINE_STAGE_MACHINE_V1,
            method: "POST",
            path: "/generation-clones",
            every: false,
        },
    ]
}

/// All valid Firecracker kill and track D scenario names.
pub fn fc_kill_names() -> Vec<String> {
    fc_scenarios()
        .into_iter()
        .map(|s| s.name.to_owned())
        .chain(td_scenarios().into_iter().map(|s| s.name.to_owned()))
        .collect()
}

/// Selects scenarios from `all` matching `only` while validating every name against `known`.
pub fn choose_named<S: Clone>(
    only: &str,
    all: &[S],
    name: impl Fn(&S) -> &str,
    known: &[String],
) -> Result<Vec<S>, String> {
    if only.is_empty() {
        return Ok(all.to_vec());
    }
    let named: BTreeSet<&str> = only
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let unknown: Vec<&str> = named
        .iter()
        .copied()
        .filter(|n| !known.iter().any(|k| k == n))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "SOMEWHERE_FIRECRACKER_KILL_ONLY names {unknown:?}, which no Firecracker kill scenario is"
        ));
    }
    Ok(all
        .iter()
        .filter(|s| named.contains(name(s)))
        .cloned()
        .collect())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdCapture {
    pub id: String,
    pub machine_id: String,
    pub name: String,
    pub stage: String,
    pub request_id: String,
    pub retire_request_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdRecord {
    pub id: String,
    pub machine_id: String,
    pub capture_id: String,
    pub stage: String,
    pub machine: crate::live::firecracker_reads::ObservedMachine,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TdState {
    pub captures: BTreeMap<String, TdCapture>,
    pub restores: BTreeMap<String, TdRecord>,
    pub clones: BTreeMap<String, TdRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TdTruth {
    pub new_captures: Vec<String>,
    pub new_restores: Vec<String>,
    pub new_clones: Vec<String>,
    pub retired: Vec<String>,
    pub stuck: Vec<String>,
    pub state: String,
    pub copies: Vec<String>,
}

impl fmt::Display for TdTruth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "new captures {}, restores {}, clones {}; retired {:?}; unfinished {:?}; {}; copies {:?}",
            self.new_captures.len(),
            self.new_restores.len(),
            self.new_clones.len(),
            self.retired,
            self.stuck,
            self.state,
            self.copies,
        )
    }
}

/// Computes the track D truth delta for machine `id` (named `machine`).
pub fn truth_for(id: &str, machine: &str, before: &TdState, now: &TdState) -> TdTruth {
    let mut tr = TdTruth::default();
    for (cid, c) in &now.captures {
        if c.machine_id != id {
            continue;
        }
        let was = before.captures.get(cid);
        if was.is_none() {
            tr.new_captures.push(cid.clone());
        }
        if c.stage == "retired" && was.is_none_or(|w| w.stage != "retired") {
            tr.retired.push(cid.clone());
        }
        if c.stage == "planned" || c.stage == "retiring" {
            tr.stuck.push(format!("capture {cid} {}", c.stage));
        }
    }
    for (rid, r) in &now.restores {
        if r.machine_id != id {
            continue;
        }
        if !before.restores.contains_key(rid) {
            tr.new_restores.push(rid.clone());
        }
        if r.stage != "ready" {
            tr.stuck.push(format!("restore {rid} {}", r.stage));
        }
    }
    let copy_prefix = format!("{machine}-copy-");
    for (cid, c) in &now.clones {
        let cap_owner = now
            .captures
            .get(&c.capture_id)
            .map(|cap| cap.machine_id.as_str());
        if cap_owner != Some(id) && !c.machine.spec.name.starts_with(&copy_prefix) {
            continue;
        }
        if !before.clones.contains_key(cid) {
            tr.new_clones.push(cid.clone());
            tr.copies.push(c.machine.spec.name.clone());
        }
    }
    tr.new_captures.sort();
    tr.new_restores.sort();
    tr.new_clones.sort();
    tr.retired.sort();
    tr.stuck.sort();
    tr.copies.sort();
    tr
}
