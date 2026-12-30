//! Shared live kill-gate planner, pass-record persistence, and parallel worker runner.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::time::now_utc;

use crate::live::timings::KillRow;

#[path = "run_record.rs"]
mod run_record;
pub use run_record::{KillRecordScenario, ran_text};

static LONG_DIGEST: LazyLock<Regex> = LazyLock::new(|| match Regex::new(r"\b[0-9a-f]{64}\b") {
    Ok(re) => re,
    Err(e) => panic!("invalid long_digest regex: {e}"),
});

/// Static configuration for one live kill gate.
#[derive(Debug, Clone, Default)]
pub struct LiveGate {
    pub title: String,
    pub record_env: String,
    pub column: String,
    pub metric: String,
    pub parallel_env: String,
    pub fresh_env: String,
    pub passes_env: String,
    pub weights: BTreeMap<String, i64>,
}

/// What a scenario's rows were judged against; used as the pass-record cache key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillPassKey {
    pub scenario: String,
    #[serde(rename = "harness_sha256")]
    pub harness: String,
    #[serde(
        rename = "bundle_sha256",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub bundle: String,
    #[serde(rename = "gate_sha256")]
    pub gate: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine: String,
    #[serde(
        rename = "cli_sha256",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub cli: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
}

impl KillPassKey {
    fn parts(&self) -> [(&'static str, &str); 7] {
        [
            ("forged-harness", &self.harness),
            ("sw-kind-docker bundle", &self.bundle),
            ("gate test binary", &self.gate),
            ("Docker engine", &self.engine),
            ("forge CLI", &self.cli),
            ("Firecracker runtime", &self.runtime),
            ("mode", &self.mode),
        ]
    }

    /// Names the first field where `other` differs from `self`, or `""` when equal.
    pub fn differs(&self, other: &Self) -> &'static str {
        if self.scenario != other.scenario {
            return "scenario";
        }
        let theirs = other.parts();
        for ((name, val), (_, other_val)) in self.parts().iter().zip(theirs.iter()) {
            if val != other_val {
                return name;
            }
        }
        ""
    }

    /// Lists non-empty parts in prose form (`"a, b and c"`).
    pub fn named(&self) -> String {
        let names: Vec<&str> = self
            .parts()
            .into_iter()
            .filter_map(|(name, val)| (!val.is_empty()).then_some(name))
            .collect();
        match names.as_slice() {
            [] => "nothing".to_owned(),
            [only] => (*only).to_owned(),
            [head @ .., last] => format!("{} and {last}", head.join(", ")),
        }
    }
}

impl fmt::Display for KillPassKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (name, val) in self.parts() {
            if val.is_empty() {
                continue;
            }
            if !first {
                f.write_str("; ")?;
            }
            first = false;
            let short =
                LONG_DIGEST.replace_all(val, |caps: &regex::Captures<'_>| caps[0][..12].to_owned());
            write!(f, "{name} {short}")?;
        }
        Ok(())
    }
}

/// Go's zero `time.Time{}` (`0001-01-01T00:00:00Z`).
pub fn zero_timestamp() -> Timestamp {
    match "0001-01-01T00:00:00Z".parse::<Timestamp>() {
        Ok(ts) => ts,
        Err(e) => panic!("invalid zero timestamp constant: {e}"),
    }
}

fn default_zero_timestamp() -> Timestamp {
    zero_timestamp()
}

/// Formats `ts` as `YYYYMMDDTHHMMSSZ` (UTC).
pub fn format_run_id(ts: Timestamp) -> String {
    let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

/// Formats `ts` as RFC 3339 seconds (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_seconds(ts: Timestamp) -> String {
    let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

/// One scenario's persisted pass record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillPass {
    pub key: KillPassKey,
    pub run: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    #[serde(default = "default_zero_timestamp")]
    pub at: Timestamp,
    #[serde(default)]
    pub parallel: usize,
    #[serde(default)]
    pub rows: Vec<KillRow>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
}

impl Default for KillPass {
    fn default() -> Self {
        Self {
            key: KillPassKey::default(),
            run: String::new(),
            commit: String::new(),
            at: zero_timestamp(),
            parallel: 0,
            rows: Vec::new(),
            notes: String::new(),
        }
    }
}

/// Returns the pass-record JSON path for `scenario` inside `dir`.
pub fn pass_path(dir: &Path, scenario: &str) -> PathBuf {
    dir.join(format!("{scenario}.json"))
}

/// Returns a reusable pass record in `dir` matching `key`, or `None` and the reason why.
pub fn resume_from(
    dir: &Path,
    key: &KillPassKey,
    fresh_env: &str,
    fresh: bool,
) -> (Option<KillPass>, String) {
    if fresh {
        return (
            None,
            format!("runs now: {fresh_env}=1 ignores every pass record"),
        );
    }
    let data = match std::fs::read(pass_path(dir, &key.scenario)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (None, "runs now: no pass record".to_owned());
        }
        Err(e) => {
            return (
                None,
                format!("runs now: its pass record cannot be read: {e}"),
            );
        }
    };
    let pass: KillPass = match serde_json::from_slice(&data) {
        Ok(p) => p,
        Err(e) => {
            return (
                None,
                format!("runs now: its pass record does not decode: {e}"),
            );
        }
    };
    let part = pass.key.differs(key);
    if !part.is_empty() {
        return (
            None,
            format!(
                "runs now: its pass record from run {} tested another {part}",
                pass.run
            ),
        );
    }
    if pass.rows.is_empty() {
        return (
            None,
            format!(
                "runs now: its pass record from run {} holds no rows",
                pass.run
            ),
        );
    }
    if pass.rows.iter().any(|r| r.verdict != "pass") {
        return (
            None,
            format!(
                "runs now: its record from run {} holds a failed row",
                pass.run
            ),
        );
    }
    let why = format!(
        "carried over from run {} (commit {}): the same {} passed all {} kills; not run now",
        pass.run,
        pass.commit,
        key.named(),
        pass.rows.len(),
    );
    (Some(pass), why)
}

/// Atomically writes `pass` into `dir` (`0o600` file, `0o750` directory).
pub fn write_pass(dir: &Path, pass: &KillPass) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(pass).map_err(|e| format!("encode pass: {e}"))?;
    write_atomic(&pass_path(dir, &pass.key.scenario), &data, 0o600, 0o750)
        .map_err(|e| format!("write pass: {e}"))
}

/// Reads the pass record named `name` from `dir`, or `Ok(None)` if missing.
pub fn read_pass(dir: &Path, name: &str) -> Result<Option<KillPass>, String> {
    let data = match std::fs::read(pass_path(dir, name)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("the record {name}: {e}")),
    };
    let pass = serde_json::from_slice(&data).map_err(|e| format!("the record {name}: {e}"))?;
    Ok(Some(pass))
}

/// Removes `scenario`'s pass record from `dir`; a missing record is not an error.
pub fn forget_pass(dir: &Path, scenario: &str) -> Result<(), String> {
    match std::fs::remove_file(pass_path(dir, scenario)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove pass {scenario}: {e}")),
    }
}

/// Host-based concurrency rule for a live kill gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WidthRule {
    pub env: String,
    pub memory: u64,
    pub disk: u64,
    pub headroom: u64,
    pub most: usize,
}

impl WidthRule {
    /// Computes how many scenarios run concurrently and why.
    pub fn width(
        &self,
        env: &str,
        cpus: usize,
        available: u64,
        free: u64,
    ) -> Result<(usize, String), String> {
        if !env.is_empty() {
            let n = env
                .parse::<usize>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| {
                    format!(
                        "{}={env:?}: give a whole number of scenarios to run at once, 1 or more",
                        self.env
                    )
                })?;
            return Ok((n, format!("{n} at once, as {} sets", self.env)));
        }
        let mut n = cpus / 4;
        let mut why = format!("one for every four of {cpus} CPUs");
        if available > 0 && self.memory > 0 {
            let by_mem = usize::try_from(available / self.memory).unwrap_or(usize::MAX);
            if by_mem < n {
                n = by_mem;
                why = format!(
                    "as many as {} MiB of available memory holds at {} MiB each",
                    available >> 20,
                    self.memory >> 20,
                );
            }
        }
        if free > 0 && self.disk > 0 {
            let room = free.saturating_sub(self.headroom);
            let by_disk = usize::try_from(room / self.disk).unwrap_or(usize::MAX);
            if by_disk < n {
                n = by_disk;
                why = format!(
                    "as many as {} GiB free holds at {} GiB each above {} GiB kept free",
                    free >> 30,
                    self.disk >> 30,
                    self.headroom >> 30,
                );
            }
        }
        if n > self.most {
            n = self.most;
            why = format!("the default's ceiling of {}", self.most);
        }
        if n < 1 {
            n = 1;
        }
        Ok((
            n,
            format!(
                "{n} at once by default: {why}; {}=1 runs one at a time",
                self.env
            ),
        ))
    }
}

/// Reads `MemAvailable` from `/proc/meminfo` in bytes, returning `0` when unavailable.
pub fn mem_available() -> u64 {
    let Ok(data) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:")
            && let Ok(kb) = rest.trim().trim_end_matches(" kB").trim().parse::<u64>()
        {
            return kb << 10;
        }
    }
    0
}

/// Returns `true` when the scenario test did not fail and every row passed.
pub fn all_passed(failed: bool, rows: &[KillRow]) -> bool {
    !failed && rows.iter().all(|r| r.verdict == "pass")
}

/// One planned scenario in a [`KillPlan`].
#[derive(Debug, Clone)]
pub struct KillPlanned<S> {
    pub name: String,
    pub scenario: S,
    pub key: KillPassKey,
    pub resumed: Option<KillPass>,
    pub why: String,
}

/// Outcome of one scenario in a [`KillPlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KillResult {
    pub rows: Vec<KillRow>,
    pub started: bool,
    pub complete: bool,
    pub resumed: Option<KillPass>,
    pub notes: String,
    pub stopped: String,
    pub not_run: Vec<String>,
}

/// A planned run of one live kill gate.
pub struct KillPlan<S> {
    pub gate: LiveGate,
    pub run: String,
    pub commit: String,
    pub parallel: usize,
    pub why: String,
    pub passes: Option<PathBuf>,
    pub scenarios: Vec<KillPlanned<S>>,
    pub beside: Option<Box<dyn Fn() -> Vec<String> + Send + Sync>>,
    pub partial: String,
}

impl<S: fmt::Debug> fmt::Debug for KillPlan<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KillPlan")
            .field("gate", &self.gate)
            .field("run", &self.run)
            .field("commit", &self.commit)
            .field("parallel", &self.parallel)
            .field("why", &self.why)
            .field("passes", &self.passes)
            .field("scenarios", &self.scenarios)
            .field("partial", &self.partial)
            .finish()
    }
}

impl<S> KillPlan<S> {
    /// Builds a plan using the current UTC wall clock and `SOMEWHERE_SCORECARD_COMMIT`.
    pub fn new(
        gate: LiveGate,
        chosen: Vec<S>,
        name: impl Fn(&S) -> String,
        tested: impl Fn(&str) -> KillPassKey,
        passes: Option<&Path>,
        fresh: bool,
    ) -> Self {
        let commit = std::env::var("SOMEWHERE_SCORECARD_COMMIT").unwrap_or_default();
        Self::new_at(
            gate,
            chosen,
            name,
            tested,
            passes,
            fresh,
            (now_utc(), commit),
        )
    }

    /// Deterministic constructor taking an explicit `(timestamp, commit)` pair.
    pub fn new_at(
        gate: LiveGate,
        chosen: Vec<S>,
        name: impl Fn(&S) -> String,
        tested: impl Fn(&str) -> KillPassKey,
        passes: Option<&Path>,
        fresh: bool,
        run_meta: (Timestamp, String),
    ) -> Self {
        let (now, commit) = run_meta;
        let run = format_run_id(now);
        let mut scenarios = Vec::with_capacity(chosen.len());
        for scenario in chosen {
            let sname = name(&scenario);
            let mut key = tested(&sname);
            key.scenario.clone_from(&sname);
            let (resumed, why) = match passes {
                Some(dir) => resume_from(dir, &key, &gate.fresh_env, fresh),
                None => (
                    None,
                    format!(
                        "runs now: {} is unset, so no pass record is read or kept",
                        gate.passes_env
                    ),
                ),
            };
            scenarios.push(KillPlanned {
                name: sname,
                scenario,
                key,
                resumed,
                why,
            });
        }
        Self {
            gate,
            run,
            commit,
            parallel: 1,
            why: String::new(),
            passes: passes.map(Path::to_path_buf),
            scenarios,
            beside: None,
            partial: String::new(),
        }
    }

    /// Writes the plan announcement to `out`.
    pub fn announce_to(&self, out: &mut dyn IoWrite) {
        let _ = writeln!(
            out,
            "{}, run {}: {} scenarios, {}",
            self.gate.title,
            self.run,
            self.scenarios.len(),
            self.why
        );
        for p in &self.scenarios {
            let _ = writeln!(out, "  {}: {}", p.name, p.why);
        }
    }

    /// Writes the plan announcement to stderr.
    pub fn announce(&self) {
        let mut stderr = std::io::stderr();
        self.announce_to(&mut stderr);
    }

    /// Returns scenario indices in start order: gate order for width 1, longest first otherwise.
    pub fn start_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.scenarios.len()).collect();
        if self.parallel > 1 {
            order.sort_by(|&a, &b| {
                let wa = self
                    .gate
                    .weights
                    .get(&self.scenarios[a].name)
                    .copied()
                    .unwrap_or(0);
                let wb = self
                    .gate
                    .weights
                    .get(&self.scenarios[b].name)
                    .copied()
                    .unwrap_or(0);
                wb.cmp(&wa)
            });
        }
        order
    }

    /// Runs every non-resumed scenario across `self.parallel` scoped worker threads, longest first.
    pub fn each<F>(&self, results: &mut [KillResult], run_fn: F)
    where
        S: Sync,
        F: Fn(&KillPlanned<S>) -> KillResult + Sync,
    {
        let mut queue = Vec::new();
        for i in self.start_order() {
            let p = &self.scenarios[i];
            if let Some(pass) = &p.resumed {
                results[i] = KillResult {
                    rows: pass.rows.clone(),
                    notes: pass.notes.clone(),
                    resumed: Some(pass.clone()),
                    ..KillResult::default()
                };
            } else {
                queue.push(i);
            }
        }
        let cursor = AtomicUsize::new(0);
        let worker_results: Mutex<Vec<(usize, KillResult)>> = Mutex::new(Vec::new());
        let workers = self.parallel.max(1);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let (q, c, out, f) = (&queue, &cursor, &worker_results, &run_fn);
                scope.spawn(move || {
                    loop {
                        let pos = c.fetch_add(1, Ordering::Relaxed);
                        let Some(&idx) = q.get(pos) else { return };
                        let res = f(&self.scenarios[idx]);
                        out.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push((idx, res));
                    }
                });
            }
        });
        for (idx, res) in worker_results
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            results[idx] = res;
        }
    }

    /// Persists `p`'s pass record when `self.passes` is set, `rows` is non-empty, and all passed.
    pub fn keep_pass(
        &self,
        p: &KillPlanned<S>,
        failed: bool,
        rows: &[KillRow],
        notes: &str,
    ) -> Result<(), String> {
        self.keep_pass_at(p, failed, rows, notes, now_utc())
    }

    /// Deterministic variant of [`Self::keep_pass`] taking an explicit timestamp.
    pub fn keep_pass_at(
        &self,
        p: &KillPlanned<S>,
        failed: bool,
        rows: &[KillRow],
        notes: &str,
        at: Timestamp,
    ) -> Result<(), String> {
        let Some(dir) = self.passes.as_deref() else {
            return Ok(());
        };
        if rows.is_empty() || !all_passed(failed, rows) {
            return Ok(());
        }
        write_pass(
            dir,
            &KillPass {
                key: p.key.clone(),
                run: self.run.clone(),
                commit: self.commit.clone(),
                at,
                parallel: self.parallel,
                rows: rows.to_vec(),
                notes: notes.to_owned(),
            },
        )
    }
}
