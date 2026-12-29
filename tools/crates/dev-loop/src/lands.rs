//! Parallel-work metrics from the merge queue's `lands.jsonl`.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use sw_scorecard::Line;

use crate::DevLoopError;
use crate::measure::GitFn;

/// Metric reporting the distinct worktrees that landed a commit in the last 24 hours.
pub(crate) const METRIC_PARALLEL: &str = "devloop.parallel.agents";
/// Metric reporting merge-queue faults in the last 24 hours.
pub(crate) const METRIC_FAULTS: &str = "devloop.parallel.faults";

/// Window counted by [`parallel_work`] (24 hours ending at the measured commit).
pub(crate) const MEASURE_WINDOW: SignedDuration = SignedDuration::from_hours(24);
/// Maximum lock wait (ms) that is not counted as a fault.
pub(crate) const MAX_LOCK_WAIT_MS: i64 = 60_000;

const RESULT_LANDED: &str = "landed";
const RESULT_RECOVERED: &str = "recovered";
const RESULT_CHANGED_DURING_CHECK: &str = "changed-during-check";

/// Subset of `landqueue.Record` read from `lands.jsonl`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct LandRecord {
    pub(crate) at: Timestamp,
    #[serde(default)]
    pub(crate) worktree: String,
    #[serde(default)]
    pub(crate) result: String,
    #[serde(default)]
    pub(crate) commits: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) lock_wait_ms: i64,
    #[serde(default)]
    pub(crate) unrestored: bool,
}

/// Aggregated parallel-work metrics for one 24-hour window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Parallel {
    pub(crate) agents: i64,
    pub(crate) faults: i64,
    pub(crate) lands: i64,
}

/// Reads `lands.jsonl`, returning empty if missing and skipping malformed lines with a warning.
pub(crate) fn read_land_records(
    path: &Path,
    warn: &mut dyn Write,
) -> Result<Vec<LandRecord>, DevLoopError> {
    let data = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(DevLoopError::msg(format!("{}: {e}", path.display()))),
    };
    let mut out = Vec::new();
    for (idx, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<LandRecord>(line) {
            Ok(rec) => out.push(rec),
            Err(e) => {
                let _ = writeln!(
                    warn,
                    "land: skipping line {} of {}, which does not parse: {e}",
                    idx + 1,
                    path.display()
                );
            }
        }
    }
    Ok(out)
}

/// Aggregates [`Parallel`] over records in `(end - 24h, end]`.
pub(crate) fn aggregate_parallel(records: &[LandRecord], end: Timestamp) -> Parallel {
    let start = end.checked_sub(MEASURE_WINDOW).unwrap_or(end);
    let mut worktrees = BTreeSet::new();
    let mut m = Parallel::default();
    for r in records {
        if r.at <= start || r.at > end {
            continue;
        }
        let has_commits = r.commits.as_ref().is_some_and(|c| !c.is_empty());
        if r.result == RESULT_LANDED && has_commits {
            m.lands += 1;
            worktrees.insert(r.worktree.as_str());
        }
        if r.lock_wait_ms > MAX_LOCK_WAIT_MS
            || (r.result == RESULT_RECOVERED && r.unrestored)
            || r.result == RESULT_CHANGED_DURING_CHECK
        {
            m.faults += 1;
        }
    }
    m.agents = (worktrees.len() as i64).max(1);
    m
}

/// Produces the `devloop.parallel.agents` and `devloop.parallel.faults` lines for `commit`.
pub(crate) fn parallel_work(
    lands_path: &str,
    git: &mut GitFn<'_>,
    log: &mut dyn Write,
    commit: &str,
    short: &str,
) -> Result<Vec<Line>, DevLoopError> {
    let m = if lands_path.is_empty() {
        Parallel {
            agents: 1,
            faults: 0,
            lands: 0,
        }
    } else {
        let records = read_land_records(Path::new(lands_path), log)?;
        let secs_str = git(&["log", "-1", "--format=%ct", commit])?;
        let secs: i64 = secs_str
            .trim()
            .parse()
            .map_err(|e| DevLoopError::msg(format!("the commit time of {commit}: {e}")))?;
        let end = Timestamp::from_second(secs)
            .map_err(|e| DevLoopError::msg(format!("the commit time of {commit}: {e}")))?;
        let m = aggregate_parallel(&records, end);
        let _ = writeln!(
            log,
            "sw-dev-loop: {} worktrees landed {} times in the 24 hours to {short}, with {} faults",
            m.agents, m.lands, m.faults
        );
        m
    };
    let n = m.lands.max(1);
    Ok(vec![
        Line {
            metric: METRIC_PARALLEL.to_owned(),
            value: m.agents as f64,
            unit: "count".to_owned(),
            stat: "value".to_owned(),
            n,
            ..Line::default()
        },
        Line {
            metric: METRIC_FAULTS.to_owned(),
            value: m.faults as f64,
            unit: "count".to_owned(),
            stat: "value".to_owned(),
            n,
            ..Line::default()
        },
    ])
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::*;
    use crate::measure::{Deps, measure};
    use crate::suites::SuiteReports;
    use crate::test_support::{
        FakeRepo, baseline_reviews, end_time, no_edit_fn, no_read, no_smoke, no_unedit, one_commit,
    };

    #[derive(Serialize)]
    struct TestRec {
        at: Timestamp,
        worktree: &'static str,
        result: &'static str,
        commits: Vec<&'static str>,
        lock_wait_ms: i64,
    }

    #[test]
    fn parallel_work_reads_the_lands() {
        let dir = tempfile::tempdir().expect("tempdir");
        let end = end_time();
        let h = |n| SignedDuration::from_hours(n);
        let recs = [
            TestRec {
                at: end - h(1),
                worktree: "a",
                result: "landed",
                commits: vec!["c1"],
                lock_wait_ms: 0,
            },
            TestRec {
                at: end - h(2),
                worktree: "b",
                result: "landed",
                commits: vec!["c1"],
                lock_wait_ms: 30_000,
            },
            TestRec {
                at: end - h(3),
                worktree: "c",
                result: "landed",
                commits: vec![],
                lock_wait_ms: 0,
            },
            TestRec {
                at: end - h(4),
                worktree: "d",
                result: "landed",
                commits: vec!["c1"],
                lock_wait_ms: 90_000,
            },
            TestRec {
                at: end - h(5),
                worktree: "c",
                result: "changed-during-check",
                commits: vec![],
                lock_wait_ms: 0,
            },
            TestRec {
                at: end - h(30),
                worktree: "e",
                result: "landed",
                commits: vec!["c1"],
                lock_wait_ms: 0,
            },
        ];
        let mut text = String::new();
        for r in &recs {
            text.push_str(&serde_json::to_string(r).expect("marshal"));
            text.push('\n');
        }
        let lands = dir.path().join("lands.jsonl");
        std::fs::write(&lands, &text).expect("write lands");

        let old = dir.path().join("old.jsonl");
        let last_line = text.trim_end().rsplit('\n').next().expect("last line");
        std::fs::write(&old, format!("{last_line}\n")).expect("write old");

        let reviews = baseline_reviews(&dir);
        let suites = SuiteReports::default();
        for (path, agents, faults, n) in [
            (lands.to_string_lossy().into_owned(), 3.0, 2.0, 3),
            (String::new(), 1.0, 0.0, 1),
            (old.to_string_lossy().into_owned(), 1.0, 0.0, 1),
        ] {
            let repo = FakeRepo {
                log: one_commit(),
                ..FakeRepo::default()
            };
            let mut git = repo.git_fn();
            let mut smoke = no_smoke();
            let mut edit = no_edit_fn();
            let mut unedit = no_unedit();
            let mut log = Vec::new();
            let mut d = Deps {
                known: 0,
                lands: &path,
                suites: &suites,
                tracked: None,
                git: &mut git,
                read: &no_read,
                smoke: &mut smoke,
                edit: &mut edit,
                unedit: &mut unedit,
                log: &mut log,
            };
            let lines = measure(&mut d, "HEAD", &reviews, 0).expect("measure");
            let a = &lines[lines.len() - 2];
            let f = &lines[lines.len() - 1];
            assert_eq!(a.metric, METRIC_PARALLEL);
            assert_eq!(a.value, agents);
            assert_eq!(a.n, n);
            assert_eq!(f.metric, METRIC_FAULTS);
            assert_eq!(f.value, faults);
        }
    }
}
