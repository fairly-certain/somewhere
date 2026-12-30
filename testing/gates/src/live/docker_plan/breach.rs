//! Cut-marker helpers, row stop-rule runner, and invariant-breach tracker for Docker kill gates.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use sw_tools_core::time::now_utc;

use crate::live::docker_plan::{DockerPlan, KillScenario, kill_scenarios};
use crate::live::run::{KillPass, KillPassKey, forget_pass, read_pass, resume_from, write_pass};
use crate::live::timings::KillRow;

static BREACH_LINE: LazyLock<Regex> =
    LazyLock::new(
        || match Regex::new(r"(?m)^invariant ([a-z][a-z0-9_]*): .+$") {
            Ok(re) => re,
            Err(e) => panic!("invalid breach_line regex: {e}"),
        },
    );

/// Writes the open-cut marker record among the pass records.
pub fn open_cut(passes: &Path, plan: &DockerPlan) -> Result<(), String> {
    write_pass(
        passes,
        &KillPass {
            key: KillPassKey {
                scenario: "cut".to_owned(),
                ..KillPassKey::default()
            },
            run: plan.run.clone(),
            commit: plan.commit.clone(),
            at: now_utc(),
            ..KillPass::default()
        },
    )
}

/// Closes an open cut once every scenario has a whole pass from a run at or after the cut.
pub fn close_cut(passes: Option<&Path>, tested: &KillPassKey) -> Result<bool, String> {
    let Some(dir) = passes else { return Ok(false) };
    let Some(cut) = read_pass(dir, "cut")? else {
        return Ok(false);
    };
    for s in kill_scenarios() {
        let mut key = tested.clone();
        key.scenario = s.name.to_owned();
        key.mode.clear();
        let (pass, _) = resume_from(dir, &key, "", false);
        if !matches!(pass, Some(p) if p.run >= cut.run) {
            return Ok(false);
        }
    }
    forget_pass(dir, "cut")?;
    Ok(true)
}

/// Forgets `s`'s record before it runs whole; sampled records stay so failures repeat.
pub fn start_scenario(passes: Option<&Path>, s: &KillScenario) -> Result<(), String> {
    let Some(dir) = passes else { return Ok(()) };
    if s.sample.every != 0 {
        return Ok(());
    }
    forget_pass(dir, s.name)
}

/// Forgets `scenario`'s pass record only if it was written by `run`.
pub fn drop_pass(passes: Option<&Path>, scenario: &str, run: &str) -> Result<(), String> {
    let Some(dir) = passes else { return Ok(()) };
    match read_pass(dir, scenario)? {
        Some(pass) if pass.run == run => forget_pass(dir, scenario),
        _ => Ok(()),
    }
}

/// Returns the first failed row's death when a scenario stopped, or `stopped`.
pub fn ended_at(rows: &[KillRow], stopped: &str) -> String {
    if !stopped.is_empty()
        && let Some(row) = rows.iter().find(|r| r.verdict != "pass")
    {
        return row.death.clone();
    }
    stopped.to_owned()
}

/// Runs `deaths` in order, stopping after the first step where `failed()` returns `true`.
pub fn run_rows<F>(
    deaths: &[&str],
    mut run_step: F,
    mut failed: impl FnMut() -> bool,
) -> (String, Vec<String>)
where
    F: FnMut(&str),
{
    for (i, &death) in deaths.iter().enumerate() {
        run_step(death);
        if failed() {
            let not_run = deaths[i + 1..].iter().map(|s| (*s).to_owned()).collect();
            return (death.to_owned(), not_run);
        }
    }
    (String::new(), Vec::new())
}

/// Extracts kernel invariant-breach lines from daemon stderr.
pub fn invariant_breaches(stderr: &str) -> Vec<String> {
    BREACH_LINE
        .find_iter(stderr)
        .map(|m| m.as_str().to_owned())
        .collect()
}

/// One invariant breach paired with the death label of the daemon that printed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillBreach {
    pub daemon: String,
    pub line: String,
}

/// Tracks invariant breaches read incrementally from daemon stderr across restarts.
#[derive(Debug, Clone, Default)]
pub struct BreachTracker {
    pub daemon: String,
    pub rows: Vec<KillRow>,
    pub breaches: Vec<KillBreach>,
    read: usize,
    judged: usize,
}

impl BreachTracker {
    /// Marks a new daemon starting for `death`, resetting the stderr read cursor.
    pub fn started(&mut self, death: impl Into<String>) {
        self.daemon = death.into();
        self.read = 0;
    }

    /// Scans complete new lines of `stderr` for invariant breaches.
    pub fn read_stderr(&mut self, stderr: &str) {
        let end = stderr
            .rfind('\n')
            .map_or(self.read, |i| (i + 1).max(self.read));
        for line in invariant_breaches(&stderr[self.read..end]) {
            self.breaches.push(KillBreach {
                daemon: self.daemon.clone(),
                line,
            });
        }
        self.read = end;
    }

    /// Applies unjudged breaches to matching rows (or appends a new failed row).
    pub fn judge_breaches(&mut self, s: &KillScenario) -> Vec<String> {
        let mut errors = Vec::new();
        for b in self.breaches[self.judged..].iter().cloned() {
            errors.push(format!("{} {}: {}", s.name, b.daemon, b.line));
            if let Some(row) = self.rows.iter_mut().find(|r| r.death == b.daemon) {
                row.verdict = format!("FAIL: {}; {}", b.line, row.verdict);
            } else {
                self.rows.push(KillRow {
                    scenario: s.name.to_owned(),
                    capability: s.capability.to_owned(),
                    death: b.daemon,
                    verdict: format!("FAIL: {}", b.line),
                    ..KillRow::default()
                });
            }
        }
        self.judged = self.breaches.len();
        errors
    }
}
