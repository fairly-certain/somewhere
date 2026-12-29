//! Known-failure loading, strict validation against open findings, and verdict application.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ScorecardError;
use crate::record::{Better, Cause, Status, Verdict};
use crate::thresholds::{Thresholds, is_finding_name, worse_by};

/// Dev-loop metric counting the entries in `known-failures.json`.
pub const METRIC_KNOWN_FAILURES: &str = "quality.known_failures";
/// Filename of the known-failures list beside `thresholds.json`.
pub const KNOWN_FAILURES_FILE: &str = "known-failures.json";
/// Repository-relative folder holding one `F<n>.md` file per open finding.
pub const FINDINGS_DIR: &str = "docs/proposals/forge/core-platform/findings";

const KNOWN_KEYS: &[&str] = &["id", "kind", "finding", "reason", "at_most"];

/// Kind of item named by a [`KnownFailure`]. Only `"metric"` is built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownKind(pub String);

impl KnownKind {
    /// The metric known-failure kind (`"metric"`).
    pub const METRIC: &str = "metric";

    /// Returns whether this kind is `"metric"`.
    pub fn is_metric(&self) -> bool {
        self.0 == Self::METRIC
    }
}

/// One known-failure entry linked to an open finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownFailure {
    /// Metric key (`metric@run`).
    pub id: String,
    /// Kind (currently only `"metric"`).
    pub kind: KnownKind,
    /// Open finding name (`F<number>`).
    pub finding: String,
    /// Explanation for why the failure is held.
    pub reason: String,
    /// Worst value held by this entry; worse values fail as unlisted misses.
    pub at_most: Option<f64>,
}

/// List of known-failure entries.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KnownFailures(pub Vec<KnownFailure>);

/// Returns the path to `known-failures.json` in the same directory as `thresholds`.
pub fn known_failures_beside(thresholds: &Path) -> PathBuf {
    let dir = thresholds.parent().unwrap_or_else(|| Path::new(""));
    dir.join(KNOWN_FAILURES_FILE)
}

/// Returns the findings folder three directories above `known`'s parent directory.
pub fn findings_for(known: &Path) -> PathBuf {
    let dir = known.parent().unwrap_or_else(|| Path::new(""));
    let mut out = dir.join("..").join("..").join("..");
    for seg in FINDINGS_DIR.split('/') {
        out.push(seg);
    }
    out
}

/// Loads and validates `known-failures.json` at `path` against the `findings` directory.
/// A missing file returns an empty list.
pub fn load_known_failures(path: &Path, findings: &Path) -> Result<KnownFailures, ScorecardError> {
    let data = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(KnownFailures::default()),
        Err(e) => return Err(ScorecardError::io(path, e)),
    };
    let known = decode_known(&data)
        .map_err(|e| ScorecardError::Message(format!("{}: {e}", path.display())))?;
    let mut seen = BTreeSet::new();
    for entry in &known.0 {
        entry
            .validate(findings)
            .map_err(|e| ScorecardError::Message(format!("{}: {e}", path.display())))?;
        if !seen.insert(entry.id.clone()) {
            return Err(ScorecardError::Message(format!(
                "{}: the id {} is listed twice",
                path.display(),
                entry.id
            )));
        }
    }
    Ok(known)
}

/// Decodes a known-failures JSON blob strictly and returns its entry count without checking
/// the findings directory on disk.
pub fn count_known_failures(data: &[u8]) -> Result<usize, ScorecardError> {
    Ok(decode_known(data)?.0.len())
}

fn decode_known(data: &[u8]) -> Result<KnownFailures, ScorecardError> {
    // Require exactly one JSON value (an array) and nothing trailing.
    let mut de = serde_json::Deserializer::from_slice(data);
    let raw = Value::deserialize(&mut de).map_err(|e| ScorecardError::Message(e.to_string()))?;
    de.end()
        .map_err(|e| ScorecardError::Message(format!("data after top-level value: {e}")))?;

    let entries = match raw {
        Value::Null => return Ok(KnownFailures::default()),
        Value::Array(arr) => arr,
        _ => {
            return Err(ScorecardError::Message(
                "expected a JSON array of known failures".to_owned(),
            ));
        }
    };

    let allowed = KNOWN_KEYS.join(", ");
    for (idx, item) in entries.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(ScorecardError::Message(format!(
                "entry {}: expected a JSON object",
                idx + 1
            )));
        };
        for key in obj.keys() {
            if !KNOWN_KEYS.contains(&key.as_str()) {
                return Err(ScorecardError::Message(format!(
                    "entry {}: the member {:?} is none of {allowed}, spelt exactly",
                    idx + 1,
                    key
                )));
            }
        }
    }

    let list: Vec<KnownFailure> = serde_json::from_value(Value::Array(entries))
        .map_err(|e| ScorecardError::Message(e.to_string()))?;
    Ok(KnownFailures(list))
}

impl KnownFailure {
    fn validate(&self, findings: &Path) -> Result<(), ScorecardError> {
        if self.id.is_empty() {
            return Err(ScorecardError::Message("an entry has no id".to_owned()));
        }
        if !self.kind.is_metric() {
            return Err(ScorecardError::Message(format!(
                "{}: the kind {:?} is not {:?}, the only kind built",
                self.id,
                self.kind.0,
                KnownKind::METRIC
            )));
        }
        if self.id.matches('@').count() != 1 || self.id.starts_with('@') || self.id.ends_with('@') {
            return Err(ScorecardError::Message(format!(
                "{}: a metric's id is its line's key, metric@run",
                self.id
            )));
        }
        if self.reason.trim().is_empty() {
            return Err(ScorecardError::Message(format!(
                "{}: an entry needs a reason",
                self.id
            )));
        }
        if self.at_most.is_none() {
            return Err(ScorecardError::Message(format!(
                "{}: an entry needs at_most, the worst value it holds",
                self.id
            )));
        }
        if !is_finding_name(&self.finding) {
            return Err(ScorecardError::Message(format!(
                "{}: an entry names its finding as F and a number, not {:?}",
                self.id, self.finding
            )));
        }
        let file = findings.join(format!("{}.md", self.finding));
        match std::fs::metadata(&file) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Err(ScorecardError::Message(format!(
                "{}: {} is closed, its file {} is gone, so it excuses nothing: remove the entry",
                self.id,
                self.finding,
                file.display()
            ))),
            Err(e) => Err(ScorecardError::io(&file, e)),
        }
    }

    pub(crate) fn is_worse(&self, value: f64, better: Better) -> bool {
        let Some(at_most) = self.at_most else {
            return false;
        };
        match better {
            Better::Higher => value < at_most,
            Better::Lower => value > at_most,
        }
    }
}

impl KnownFailures {
    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Looks up the entry holding `key` (`metric@run`).
    pub fn metric(&self, key: &str) -> Option<&KnownFailure> {
        self.0.iter().find(|e| e.kind.is_metric() && e.id == key)
    }

    /// Validates that every metric entry names an existing threshold and that its `at_most`
    /// is strictly past the threshold's limit.
    pub fn validate(&self, th: &Thresholds) -> Result<(), ScorecardError> {
        for e in &self.0 {
            if !e.kind.is_metric() {
                continue;
            }
            let Some(t) = th.get(&e.id) else {
                return Err(ScorecardError::Message(format!(
                    "{}: the known failure {} names a metric with no threshold",
                    e.id, e.finding
                )));
            };
            let at_most = e.at_most.unwrap_or(0.0);
            if worse_by(t, at_most) <= 0.0 {
                return Err(ScorecardError::Message(format!(
                    "{}: at_most {} is not past the limit {}, so the entry holds nothing",
                    e.id,
                    crate::record::fmt_g(at_most),
                    crate::record::fmt_g(t.limit)
                )));
            }
        }
        Ok(())
    }

    /// Judges `key`'s `value` against `limit` in direction `better`.
    /// Returns `(entry, held)` if listed, or `None` if unlisted.
    pub fn judge(
        &self,
        key: &str,
        value: f64,
        limit: f64,
        better: Better,
    ) -> Option<(&KnownFailure, bool)> {
        let e = self.metric(key)?;
        let met = match better {
            Better::Higher => value > limit,
            Better::Lower => value < limit,
        };
        let held = !met && !e.is_worse(value, better);
        Some((e, held))
    }

    /// Returns the entry if `key`'s `value` is worse than its `at_most`.
    pub fn worse(&self, key: &str, value: f64, better: Better) -> Option<&KnownFailure> {
        let e = self.metric(key)?;
        e.is_worse(value, better).then_some(e)
    }

    /// Applies known failures to `verdicts`, returning a new vector.
    pub fn apply(&self, verdicts: &[Verdict]) -> Vec<Verdict> {
        let mut out = Vec::with_capacity(verdicts.len());
        for v in verdicts {
            let mut next = v.clone();
            if v.status == Status::Untracked
                || (v.status == Status::Fail && v.cause != Some(Cause::PastLimit))
            {
                out.push(next);
                continue;
            }
            if let Some((e, held)) = self.judge(
                &v.line.key(),
                v.line.value,
                v.threshold.limit,
                v.threshold.better,
            ) {
                if e.is_worse(v.line.value, v.threshold.better) {
                    next.status = Status::Fail;
                    next.cause = Some(Cause::WorseThanKnown);
                    next.known = Some(e.clone());
                } else if held {
                    next.status = Status::Known;
                    next.cause = None;
                    next.known = Some(e.clone());
                } else {
                    next.status = Status::Fail;
                    next.cause = Some(Cause::MeetsLimit);
                    next.known = Some(e.clone());
                }
            }
            out.push(next);
        }
        out
    }
}
