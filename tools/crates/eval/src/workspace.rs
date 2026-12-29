//! Workspace time decomposition, context hygiene, and Tier 2/3 live evaluation rows.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::append_line;

use crate::EvalError;

/// JSONL schema tag for Tier 2 and Tier 3 live evaluation rows.
pub const LIVE_SCHEMA: &str = "forge-eval.live.v1";

/// Optional time decomposition and context hygiene metrics reported by a live hook.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceMetrics {
    /// Time spent setting up the sandbox (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_setup_ms: Option<i64>,
    /// Time spent executing tools (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_exec_ms: Option<i64>,
    /// Time spent running final verification (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_wall_ms: Option<i64>,
    /// Model thinking time (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_thinking_ms: Option<i64>,
    /// Model output generation time (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_output_ms: Option<i64>,
    /// Number of tool outputs spilled to disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_to_disk_count: Option<i64>,
    /// Number of jq/ad-hoc unpacks of spilled results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jq_unpack_count: Option<i64>,
    /// Number of tool calls that errored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_error_count: Option<i64>,
    /// Total patch attempts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_attempts: Option<i64>,
    /// Patch attempts succeeding on the first try.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_first_try_count: Option<i64>,
    /// Derived first-try patch rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_first_try_rate: Option<f64>,
    /// Input tokens reported by the harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_in: Option<i64>,
    /// Cached input tokens reported by the harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_cached: Option<i64>,
    /// Output tokens reported by the harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_out: Option<i64>,
    /// Estimated USD cost reported by the harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd: Option<f64>,
}

impl WorkspaceMetrics {
    /// Computes `patch_first_try_rate` when both counts are present and attempts > 0.
    pub fn derive(&mut self) {
        if let (Some(attempts), Some(first)) = (self.patch_attempts, self.patch_first_try_count)
            && attempts > 0
        {
            self.patch_first_try_rate = Some(first as f64 / attempts as f64);
        }
    }
}

/// One trial of a live evaluation (`forge-eval.live.v1`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LiveRow {
    /// Schema identifier (`"forge-eval.live.v1"`).
    #[serde(default)]
    pub schema: String,
    /// Optional suite name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suite: String,
    /// Task name.
    pub task: String,
    /// Environment name.
    pub environment: String,
    /// Model name.
    pub model: String,
    /// Optional surface name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub surface: String,
    /// Optional round identifier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub round: String,
    /// Optional commit SHA.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    /// Trial number.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub trial: i64,
    /// Date string.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub date: String,
    /// Whether the grader passed the trial.
    pub passed: bool,
    /// Wall clock duration in milliseconds.
    pub wall_ms: i64,
    /// Total transcript items.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub items: i64,
    /// Optional passed tests count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_passed: Option<i64>,
    /// Optional total tests count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_total: Option<i64>,
    /// Optional findings count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<i64>,
    /// Optional notes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Optional per-probe step timings (ms).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub step_ms: BTreeMap<String, i64>,
    /// Optional workspace metrics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceMetrics>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

impl LiveRow {
    /// Refuses a live row missing required fields or with negative `wall_ms`.
    pub fn validate(&self) -> Result<(), EvalError> {
        let mut missing = Vec::new();
        for (name, val) in [
            ("task", self.task.as_str()),
            ("environment", self.environment.as_str()),
            ("model", self.model.as_str()),
        ] {
            if val.trim().is_empty() {
                missing.push(name);
            }
        }
        if !missing.is_empty() {
            return Err(EvalError::Message(format!(
                "live row lacks {}",
                missing.join(", ")
            )));
        }
        if self.wall_ms < 0 {
            return Err(EvalError::Message(
                "live row has a negative wall_ms".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Appends `rows` atomically to a JSONL scorecard file.
pub fn append_live_rows(path: &Path, rows: &[LiveRow]) -> Result<(), EvalError> {
    let mut buf = Vec::new();
    for raw in rows {
        let mut row = raw.clone();
        if row.schema.is_empty() {
            row.schema = LIVE_SCHEMA.to_owned();
        }
        if let Some(ws) = &mut row.workspace {
            ws.derive();
        }
        row.validate()?;
        let line = serde_json::to_vec(&row)
            .map_err(|e| EvalError::Message(format!("encode live row: {e}")))?;
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }
    if buf.is_empty() {
        return Ok(());
    }
    append_line(path, &buf, 0o600, 0o700)?;
    Ok(())
}

/// Reads all `forge-eval.live.v1` rows from JSONL text, skipping other schemas.
pub fn read_live_rows(text: &str) -> Result<Vec<LiveRow>, EvalError> {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        schema: String,
    }
    let mut rows = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let probe: Probe = serde_json::from_str(trimmed)
            .map_err(|e| EvalError::Message(format!("line {}: {e}", idx + 1)))?;
        if probe.schema != LIVE_SCHEMA {
            continue;
        }
        let row: LiveRow = serde_json::from_str(trimmed)
            .map_err(|e| EvalError::Message(format!("line {}: {e}", idx + 1)))?;
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_metrics_derive_first_try_rate() {
        let mut w = WorkspaceMetrics {
            patch_attempts: Some(4),
            patch_first_try_count: Some(3),
            ..Default::default()
        };
        w.derive();
        assert_eq!(w.patch_first_try_rate, Some(0.75));

        let mut none = WorkspaceMetrics {
            patch_attempts: Some(0),
            patch_first_try_count: Some(0),
            ..Default::default()
        };
        none.derive();
        assert_eq!(none.patch_first_try_rate, None);
    }

    #[test]
    fn live_rows_round_trip_and_validate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("live.jsonl");
        let row = LiveRow {
            task: "turn8".to_owned(),
            environment: "firecracker".to_owned(),
            model: "claude-opus-5-5".to_owned(),
            passed: true,
            wall_ms: 426_000,
            workspace: Some(WorkspaceMetrics {
                patch_attempts: Some(2),
                patch_first_try_count: Some(2),
                ..Default::default()
            }),
            ..Default::default()
        };
        append_live_rows(&path, &[row]).expect("append");
        let mut content = std::fs::read_to_string(&path).expect("read");
        content.push_str(
            r#"{"metric":"eval.correct","value":1,"unit":"ratio","stat":"mean","n":1,"run":"eval-scripted"}"#,
        );
        content.push('\n');
        let parsed = read_live_rows(&content).expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].schema, LIVE_SCHEMA);
        assert_eq!(
            parsed[0]
                .workspace
                .as_ref()
                .and_then(|w| w.patch_first_try_rate),
            Some(1.0)
        );
        let bad = LiveRow {
            task: "turn8".to_owned(),
            ..Default::default()
        };
        let err = append_live_rows(&path, &[bad]).expect_err("incomplete row");
        assert!(err.to_string().contains("environment, model"));
    }
}
