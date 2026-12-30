//! Scorecard JSONL recording wrapper over `sw_scorecard` for P7 and live gate records.

use std::path::Path;
use std::time::Duration;

pub use sw_scorecard::{
    Better, Cause, ENV_ATTEMPT, ENV_COMMIT, ENV_PATH, ENV_RUNNER, KnownFailure, KnownFailures,
    Line, RUN_DEV_LOOP, RUN_EVAL, RUN_FULL, RUN_MUTANTS, RUN_MUTANTS_TRIAL, RUN_QUICK, RUN_RUST,
    RUNNER_THROTTLED, filesystem_of, findings_for, known_failures_beside, latency,
    load_known_failures, quantile, read_lines, stamp,
};

/// Appends validated scorecard JSONL lines to `path` via `sw_tools_core::atomic::append_line`.
/// An empty path or empty slice writes nothing.
pub fn append_lines(path: &Path, lines: &[Line]) -> Result<(), String> {
    sw_scorecard::append_lines(path, lines).map_err(|e| e.to_string())
}

/// Appends validated scorecard JSONL lines to the file named by `SOMEWHERE_SCORECARD`, if set.
pub fn record(lines: &[Line]) -> Result<(), String> {
    sw_scorecard::record(lines).map_err(|e| e.to_string())
}

/// Appends a single validated scorecard line to `SOMEWHERE_SCORECARD`, if set.
pub fn record_one(line: Line) -> Result<(), String> {
    record(&[line])
}

/// Appends a single validated scorecard line to `path`.
pub fn record_line(path: &Path, line: &Line) -> Result<(), String> {
    append_lines(path, std::slice::from_ref(line))
}

/// Builds a stamped p95 latency [`Line`], attaches the filesystem of `stores_path` when given,
/// appends it to `SOMEWHERE_SCORECARD` if set, and returns the stamped line.
pub fn record_latency(
    metric: &str,
    run: &str,
    samples: &[Duration],
    stores_path: Option<&Path>,
) -> Result<Line, String> {
    let mut line = latency(metric, run, samples);
    if let Some(path) = stores_path {
        line.stores = filesystem_of(path);
    }
    record(std::slice::from_ref(&line))?;
    Ok(line)
}
