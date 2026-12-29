//! Scorecard checking, retry selection, stale-commit detection, and missing-key reporting.

use std::collections::{BTreeMap, BTreeSet};

use crate::record::{Better, Cause, Line, Status, Verdict};
use crate::thresholds::{Threshold, Thresholds, worse_by};

pub(crate) struct Judged {
    pub(crate) line: Line,
    pub(crate) runs: Vec<f64>,
}

/// Picks the judged line per key in sorted key order: the newest line, or for quick/dev-loop
/// latencies the best line according to the threshold's direction (lower when untracked).
pub(crate) fn judge(th: &Thresholds, lines: &[Line]) -> Vec<Judged> {
    let mut by_key: BTreeMap<String, Vec<&Line>> = BTreeMap::new();
    for line in lines {
        by_key.entry(line.key()).or_default().push(line);
    }
    let mut out = Vec::with_capacity(by_key.len());
    for (key, all) in by_key {
        let Some(&last) = all.last() else {
            continue;
        };
        if !last.best_of_runs() || all.len() == 1 {
            out.push(Judged {
                line: last.clone(),
                runs: Vec::new(),
            });
            continue;
        }
        let higher = th.get(&key).is_some_and(|t| t.better == Better::Higher);
        let mut pick = last;
        let mut runs = Vec::with_capacity(all.len());
        for l in all {
            runs.push(l.value);
            if (higher && l.value > pick.value) || (!higher && l.value < pick.value) {
                pick = l;
            }
        }
        out.push(Judged {
            line: pick.clone(),
            runs,
        });
    }
    out
}

/// Returns the lines that `commit` did not measure (empty commit, or neither prefix of the
/// other). An empty `commit` marks no line stale.
pub fn stale(lines: &[Line], commit: &str) -> Vec<Line> {
    if commit.is_empty() {
        return Vec::new();
    }
    lines
        .iter()
        .filter(|l| {
            l.commit.is_empty() || (!l.commit.starts_with(commit) && !commit.starts_with(&l.commit))
        })
        .cloned()
        .collect()
}

/// Compares the judged line of every key in `lines` against `th`, using `host` as fallback
/// when a line records no OS.
pub fn check(th: &Thresholds, lines: &[Line], host: &str) -> Vec<Verdict> {
    let mut out = Vec::new();
    for j in judge(th, lines) {
        let line = j.line;
        let Some(shared) = th.get(&line.key()) else {
            out.push(Verdict {
                line,
                threshold: Threshold {
                    limit: 0.0,
                    unit: String::new(),
                    better: Better::Lower,
                    noise: 0.0,
                    floor: 0.0,
                    reason: String::new(),
                    target: 0.0,
                    hosts: Default::default(),
                },
                host: String::new(),
                status: Status::Untracked,
                cause: None,
                runs: j.runs,
                known: None,
            });
            continue;
        };
        let (effective, own_host) = shared.for_host(&line.host_of(host));
        let (status, cause) = if line.on_ram_disk() {
            (Status::Fail, Some(Cause::OnRAMDisk))
        } else if worse_by(&effective, line.value) > effective.noise {
            (Status::Fail, Some(Cause::PastLimit))
        } else {
            (Status::Pass, None)
        };
        out.push(Verdict {
            line,
            threshold: effective,
            host: own_host,
            status,
            cause,
            runs: j.runs,
            known: None,
        });
    }
    out
}

/// Returns verdicts that another run of the quick gate could change: a quick/dev-loop
/// latency that failed past its limit (never a RAM-disk failure).
pub fn retry(verdicts: &[Verdict]) -> Vec<Verdict> {
    verdicts
        .iter()
        .filter(|v| {
            v.status == Status::Fail && v.cause == Some(Cause::PastLimit) && v.line.best_of_runs()
        })
        .cloned()
        .collect()
}

/// Returns the threshold keys for `run` kind that no line in `lines` measured, in sorted
/// key order.
pub fn missing(th: &Thresholds, lines: &[Line], run: &str) -> Vec<String> {
    let measured: BTreeSet<String> = lines.iter().map(Line::key).collect();
    let suffix = format!("@{run}");
    th.keys()
        .filter(|key| key.ends_with(&suffix) && !measured.contains(*key))
        .cloned()
        .collect()
}
