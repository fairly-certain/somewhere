//! Descriptor coverage counter migrated from `tools/internal/scorecard/descriptors_test.go`.

use std::fs;
use std::io::Write;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::ScorecardError;
use crate::record::{ENV_PATH, Line, RUN_QUICK, append_lines, stamp};

const NEVER_DIRECTLY: &str = "Never directly";

/// Selection guidance on a capability registry row.
#[derive(Debug, Default, Deserialize)]
struct Selection {
    #[serde(default)]
    use_when: String,
}

/// Minimal view of a row emitted by `swd --print-registry`.
#[derive(Debug, Deserialize)]
struct RegistryRow {
    capability: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    selection: Selection,
    #[serde(default)]
    prerequisites: Vec<Value>,
    #[serde(default)]
    example: Option<Value>,
}

/// Minimal view of `swd --print-registry`.
#[derive(Debug, Deserialize)]
struct Registry {
    #[serde(default)]
    rows: Vec<RegistryRow>,
    #[serde(default)]
    operation_intents: Vec<RegistryRow>,
}

/// Counts summary of callable capabilities missing examples or prerequisites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorCounts {
    /// Total callable capabilities inspected.
    pub total: usize,
    /// Callable capabilities lacking an example (absent or `null`).
    pub without_example: usize,
    /// Callable capabilities lacking prerequisites.
    pub without_prerequisites: usize,
}

/// Parses `swd --print-registry` JSON, verifies every callable row carries a summary and
/// `selection.use_when`, and counts rows missing an example or prerequisites.
pub fn count_descriptors(registry_json: &[u8]) -> Result<DescriptorCounts, ScorecardError> {
    let reg: Registry = serde_json::from_slice(registry_json)
        .map_err(|e| ScorecardError::Message(format!("the registry swd printed: {e}")))?;
    if reg.rows.is_empty() {
        return Err(ScorecardError::Message(
            "the registry swd printed has no rows".to_owned(),
        ));
    }

    let mut callable: Vec<RegistryRow> = reg
        .rows
        .into_iter()
        .chain(reg.operation_intents)
        .filter(|r| !r.selection.use_when.starts_with(NEVER_DIRECTLY))
        .collect();
    callable.sort_by(|a, b| a.capability.cmp(&b.capability));

    let mut missing_guidance = Vec::new();
    let mut without_example = 0usize;
    let mut without_prerequisites = 0usize;
    for r in &callable {
        if r.summary.trim().is_empty() || r.selection.use_when.is_empty() {
            missing_guidance.push(format!(
                "{} has no summary or selection guidance",
                r.capability
            ));
        }
        let has_example = matches!(&r.example, Some(v) if !v.is_null());
        if !has_example {
            without_example += 1;
        }
        if r.prerequisites.is_empty() {
            without_prerequisites += 1;
        }
    }
    if !missing_guidance.is_empty() {
        return Err(ScorecardError::Message(missing_guidance.join("\n")));
    }

    Ok(DescriptorCounts {
        total: callable.len(),
        without_example,
        without_prerequisites,
    })
}

/// Handles `sw-scorecard descriptor-counts --registry PATH [--out FILE] [--commit SHA]`.
pub(crate) fn run_descriptor_counts(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, ScorecardError> {
    let mut registry = String::new();
    let mut out_path = String::new();
    let mut commit = String::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let stripped = match arg.strip_prefix("--") {
            Some(s) => s,
            None => match arg.strip_prefix('-') {
                Some(s) => s,
                None => {
                    let _ = writeln!(
                        err,
                        "sw-scorecard descriptor-counts: unexpected arg {arg:?}"
                    );
                    return Ok(2);
                }
            },
        };
        let (name, inline) = match stripped.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (stripped, None),
        };
        let target = match name {
            "registry" => &mut registry,
            "out" => &mut out_path,
            "commit" => &mut commit,
            _ => {
                let _ = writeln!(err, "flag provided but not defined: -{name}");
                return Ok(2);
            }
        };
        let val = match inline {
            Some(v) => v.to_owned(),
            None => {
                i += 1;
                let Some(next) = args.get(i) else {
                    let _ = writeln!(err, "flag needs an argument: -{name}");
                    return Ok(2);
                };
                next.clone()
            }
        };
        *target = val;
        i += 1;
    }

    if registry.is_empty() {
        let _ = writeln!(
            err,
            "usage: sw-scorecard descriptor-counts --registry FILE [--out FILE] [--commit SHA]"
        );
        return Ok(2);
    }

    let raw = fs::read(&registry).map_err(|e| ScorecardError::io(Path::new(&registry), e))?;
    let counts = count_descriptors(&raw)?;
    let _ = writeln!(
        out,
        "quality | descriptors | {} capabilities, {} without an example, {} without prerequisites",
        counts.total, counts.without_example, counts.without_prerequisites
    );

    let dest = if !out_path.is_empty() {
        out_path
    } else {
        std::env::var(ENV_PATH).unwrap_or_default()
    };
    if !dest.is_empty() {
        let build_line = |metric: &str, value: usize| {
            let mut line = stamp(Line {
                metric: metric.to_owned(),
                run: RUN_QUICK.to_owned(),
                value: value as f64,
                unit: "count".to_owned(),
                stat: "value".to_owned(),
                n: counts.total as i64,
                ..Line::default()
            });
            if !commit.is_empty() {
                line.commit = commit.clone();
            }
            line
        };
        append_lines(
            Path::new(&dest),
            &[
                build_line(
                    "quality.descriptors.without_example",
                    counts.without_example,
                ),
                build_line(
                    "quality.descriptors.without_prerequisites",
                    counts.without_prerequisites,
                ),
            ],
        )?;
    }
    Ok(0)
}
