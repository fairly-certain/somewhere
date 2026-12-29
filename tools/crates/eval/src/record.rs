//! Run records, pins, tokens, rescoring, record reading, summarisation, and table reports.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::write_atomic;
use walkdir::WalkDir;

use crate::EvalError;
use crate::digest::sha256_prefixed;
use crate::export::{RECORD_FILE, RESCORED_FILE};
use crate::friction::{Friction, derive_friction};
use crate::measure::{Measures, Ratio, measure};
use crate::task::Task;
use crate::workspace::WorkspaceMetrics;

/// Scripted deterministic agent mode.
pub const MODE_SCRIPTED: &str = "scripted";
/// Model hook agent mode.
pub const MODE_MODEL: &str = "model";

/// Cold run on a fresh store.
pub const COLD: &str = "cold";
/// Warm run following a cold run on the same store.
pub const WARM: &str = "warm";

/// Tokens were reported by the model harness.
pub const TOKENS_REPORTED: &str = "reported";
/// Model harness did not report tokens.
pub const TOKENS_UNAVAILABLE: &str = "unavailable";
/// No model ran (scripted mode).
pub const TOKENS_NOT_APPLICABLE: &str = "not_applicable";

/// Unsettled because an Operation awaits the person.
pub const UNSETTLED_AWAITING_PERSON: &str = "awaiting_person";
/// Unsettled because the trial deadline elapsed.
pub const UNSETTLED_DEADLINE: &str = "trial_deadline";

/// One evaluation run record (`record.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// Run identifier.
    pub run: String,
    /// Task name.
    pub task: String,
    /// Workflow name.
    pub workflow: String,
    /// Tool surface (`mcp` or `skills`).
    pub surface: String,
    /// Execution mode (`scripted` or `model`).
    pub mode: String,
    /// Temperature (`cold` or `warm`).
    pub temperature: String,
    /// Trial number (1-indexed).
    pub trial: usize,
    /// Delegated agent principal.
    pub principal: String,
    /// UTC start timestamp.
    pub started: Timestamp,
    /// Version and digest pins.
    pub pins: Pins,
    /// Token accounting.
    pub tokens: Tokens,
    /// Optional friction metrics from a model hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friction: Option<Friction>,
    /// Optional workspace metrics from a live hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceMetrics>,
    /// Scripted steps unavailable on the surface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    /// Operations left unsettled at trial end.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsettled: Vec<Unsettled>,
    /// Error message, if the run failed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Computed measures.
    pub measures: Measures,
}

/// Pins capturing what a run depended on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pins {
    /// Model identifier.
    pub model: String,
    /// Harness identifier.
    pub harness: String,
    /// Daemon build string.
    pub daemon: String,
    /// Daemon registry generation.
    pub registry_generation: i64,
    /// Registry generation used by embedded skills.
    pub skills_registry_generation: String,
    /// Digest of embedded generated skills.
    pub skills: String,
    /// Protocol generations map.
    #[serde(default)]
    pub protocols: BTreeMap<String, String>,
    /// Prompt digest.
    pub prompt: String,
    /// Permissions digest.
    pub permissions: String,
    /// Dataset digest.
    pub dataset: String,
    /// Task file digest.
    pub task: String,
}

/// Model token accounting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tokens {
    /// Status (`reported`, `unavailable`, or `not_applicable`).
    pub status: String,
    /// Reporting source.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Input tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<i64>,
    /// Cached input tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input: Option<i64>,
    /// Output tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<i64>,
}

/// Optional report written by a model hook (`hook-report.json`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HookReport {
    /// Model name.
    #[serde(default)]
    pub model: String,
    /// Harness name.
    #[serde(default)]
    pub harness: String,
    /// Optional prompt digest.
    #[serde(default)]
    pub prompt_digest: String,
    /// Optional token accounting.
    #[serde(default)]
    pub tokens: Option<HookTokens>,
    /// Optional friction metrics.
    #[serde(default)]
    pub friction: Option<Friction>,
    /// Optional workspace metrics.
    #[serde(default)]
    pub workspace: Option<WorkspaceMetrics>,
}

/// Token section inside [`HookReport`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HookTokens {
    /// Reporting source.
    #[serde(default)]
    pub source: String,
    /// Input tokens.
    #[serde(default)]
    pub input: Option<i64>,
    /// Cached input tokens.
    #[serde(default)]
    pub cached_input: Option<i64>,
    /// Output tokens.
    #[serde(default)]
    pub output: Option<i64>,
}

/// One Operation left unsettled at trial end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unsettled {
    /// Operation identifier.
    pub operation: String,
    /// Capability identifier.
    pub capability: String,
    /// Operation state.
    pub state: String,
    /// Reason (`awaiting_person` or `trial_deadline`).
    pub why: String,
}

/// Rescored measures written to `rescored.json` beside `record.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rescored {
    /// UTC timestamp of rescoring.
    pub rescored: Timestamp,
    /// Oracle build string.
    pub oracle: String,
    /// Dataset digest.
    pub dataset: String,
    /// Task digest.
    pub task: String,
    /// Re-derived friction, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friction: Option<Friction>,
    /// Recomputed measures.
    pub measures: Measures,
}

impl Rescored {
    /// Atomically writes `rescored.json` inside `dir`.
    pub fn write(&self, dir: &Path) -> Result<(), EvalError> {
        let mut text = serde_json::to_vec_pretty(self)
            .map_err(|e| EvalError::Message(format!("encode rescored: {e}")))?;
        text.push(b'\n');
        write_atomic(&dir.join(RESCORED_FILE), &text, 0o600, 0o700)?;
        Ok(())
    }
}

impl Record {
    /// Scores this record from exported files inside `dir`.
    pub fn score(&mut self, dir: &Path, task: &Task, instructions: i64) -> Result<(), EvalError> {
        self.measures = measure(dir, task, &self.principal)?;
        let awaiting = self.awaiting_person();
        let Some(f) = &mut self.friction else {
            return Ok(());
        };
        derive_friction(f, dir, task, &self.principal, instructions)?;
        f.awaiting_person = awaiting;
        if f.repository_touched {
            let detail = f.repository_touches.join("; ");
            self.measures.void(
                "the run stayed out of the repository and the daemon's store",
                &detail,
            );
        }
        Ok(())
    }

    /// Counts unsettled Operations awaiting the person.
    pub fn awaiting_person(&self) -> i64 {
        i64::try_from(
            self.unsettled
                .iter()
                .filter(|u| u.why == UNSETTLED_AWAITING_PERSON)
                .count(),
        )
        .unwrap_or(i64::MAX)
    }

    /// Atomically writes `record.json` inside `dir`.
    pub fn write(&self, dir: &Path) -> Result<(), EvalError> {
        let mut text = serde_json::to_vec_pretty(self)
            .map_err(|e| EvalError::Message(format!("encode record: {e}")))?;
        text.push(b'\n');
        write_atomic(&dir.join(RECORD_FILE), &text, 0o600, 0o700)?;
        Ok(())
    }
}

/// Converts a hook report's token section to [`Tokens`].
pub fn tokens_of(report: Option<&HookReport>) -> Tokens {
    let Some(t) = report.and_then(|r| r.tokens.as_ref()) else {
        return Tokens {
            status: TOKENS_UNAVAILABLE.to_owned(),
            ..Default::default()
        };
    };
    if t.source.is_empty() || (t.input.is_none() && t.output.is_none()) {
        return Tokens {
            status: TOKENS_UNAVAILABLE.to_owned(),
            ..Default::default()
        };
    }
    Tokens {
        status: TOKENS_REPORTED.to_owned(),
        source: t.source.clone(),
        input: t.input,
        cached_input: t.cached_input,
        output: t.output,
    }
}

/// Computes `"sha256:<hex>"` of `text`.
pub fn digest_text(text: &str) -> String {
    sha256_prefixed(text.as_bytes())
}

/// Reads every `record.json` under `dir`, returning `(records, parent_dirs)`.
pub fn read_records(dir: &Path) -> Result<(Vec<Record>, Vec<PathBuf>), EvalError> {
    let mut paths = Vec::new();
    for entry in WalkDir::new(dir).sort_by_file_name() {
        let entry =
            entry.map_err(|e| EvalError::Message(format!("walk {}: {e}", dir.display())))?;
        if entry.file_type().is_file() && entry.file_name() == RECORD_FILE {
            paths.push(entry.into_path());
        }
    }
    let mut records = Vec::with_capacity(paths.len());
    let mut dirs = Vec::with_capacity(paths.len());
    for path in paths {
        let data = std::fs::read(&path)
            .map_err(|e| EvalError::Message(format!("read {}: {e}", path.display())))?;
        let r: Record = serde_json::from_slice(&data)
            .map_err(|e| EvalError::Message(format!("{}: {e}", path.display())))?;
        let parent = path.parent().unwrap_or(dir).to_path_buf();
        records.push(r);
        dirs.push(parent);
    }
    Ok((records, dirs))
}

/// One aggregated row of the evaluation report table.
#[derive(Debug, Clone, Default)]
pub struct Row {
    /// Task name.
    pub task: String,
    /// Tool surface.
    pub surface: String,
    /// Execution mode.
    pub mode: String,
    /// Temperature.
    pub temperature: String,
    /// Total runs.
    pub runs: usize,
    /// Runs passing correctness.
    pub correct: usize,
    /// Runs passing quality.
    pub quality: usize,
    /// Tool selection ratio.
    pub selection: Ratio,
    /// Argument correctness ratio.
    pub arguments: Ratio,
    /// Wrong-target action count.
    pub wrong_target: usize,
    /// Duplicate effect count.
    pub duplicates: usize,
    /// Recovery ratio.
    pub recovery: Ratio,
    /// Evidence coverage ratio.
    pub coverage: Ratio,
    /// Unstated missing checks count.
    pub unstated: usize,
    /// Unsupported conclusions count.
    pub unsupported: usize,
    /// Payload bytes samples.
    pub payload: Vec<f64>,
    /// Intents samples.
    pub intents: Vec<f64>,
    /// View reads samples.
    pub reads: Vec<f64>,
    /// Skipped steps samples.
    pub skipped: Vec<f64>,
    /// Latency samples (ms).
    pub latency: Vec<f64>,
    /// Time to evidence samples (ms).
    pub evidence: Vec<f64>,
    /// Token status (`reported`, `unavailable`, `not_applicable`, or `mixed`).
    pub tokens: String,
    /// Count of runs carrying friction metrics.
    pub friction: usize,
    /// Tool calls samples.
    pub tool_calls: Vec<f64>,
    /// Failed tool calls samples.
    pub failed: Vec<f64>,
    /// Calls before first Forge call samples.
    pub before_forge: Vec<f64>,
    /// Unknown attempts samples.
    pub unknown: Vec<f64>,
    /// Retries samples.
    pub retries: Vec<f64>,
    /// Runs that gave up.
    pub gave_up: usize,
    /// Refusals by reason.
    pub refusals: BTreeMap<String, i64>,
    /// Context bytes before first call samples.
    pub context: Vec<f64>,
    /// Steps to first right action samples.
    pub right_steps: Vec<f64>,
    /// Time to first right action samples (ms).
    pub to_right_action: Vec<f64>,
    /// Time to first Forge call samples (ms).
    pub to_forge: Vec<f64>,
    /// Wall clock samples (ms).
    pub wall: Vec<f64>,
}

/// Groups records into report rows sorted by `(task, surface, mode, temperature)`.
pub fn summarise(records: &[Record]) -> Vec<Row> {
    let mut groups: BTreeMap<(String, String, String, String), Row> = BTreeMap::new();
    for r in records {
        let key = (
            r.task.clone(),
            r.surface.clone(),
            r.mode.clone(),
            r.temperature.clone(),
        );
        let row = groups.entry(key).or_insert_with(|| Row {
            task: r.task.clone(),
            surface: r.surface.clone(),
            mode: r.mode.clone(),
            temperature: r.temperature.clone(),
            tokens: r.tokens.status.clone(),
            ..Default::default()
        });
        let m = &r.measures;
        row.runs += 1;
        row.correct += usize::from(m.correct);
        row.quality += usize::from(m.quality);
        row.selection.passed += usize::from(m.tool_selection.correct);
        row.selection.total += 1;
        row.arguments.add(m.argument_correctness);
        row.wrong_target += m.wrong_target_actions.len();
        row.duplicates += m.duplicate_effects.len();
        if let Some(rec) = m.recovery_success {
            row.recovery.add(rec);
        }
        row.coverage.add(m.evidence_coverage.required);
        row.unstated += m.evidence_coverage.unstated.len();
        row.unsupported += m.unsupported_conclusions.len();
        let e = &m.efficiency;
        row.payload.push(e.payload_bytes as f64);
        row.intents.push(e.intents as f64);
        row.reads.push(e.view_reads as f64);
        row.skipped.push(r.skipped.len() as f64);
        row.latency.push(e.latency_ms as f64);
        if let Some(ms) = e.time_to_evidence_ms {
            row.evidence.push(ms as f64);
        }
        if r.tokens.status != row.tokens {
            row.tokens = "mixed".to_owned();
        }
        if let Some(f) = &r.friction {
            row.friction += 1;
            row.tool_calls.push(f.tool_calls as f64);
            row.failed.push(f.failed_tool_calls as f64);
            row.before_forge.push(f.before_first_forge_call as f64);
            row.unknown.push(f.unknown_attempts as f64);
            row.retries.push(f.retries as f64);
            row.gave_up += usize::from(f.gave_up);
            for (reason, count) in &f.refusals {
                *row.refusals.entry(reason.clone()).or_insert(0) += *count;
            }
            if let Some(v) = f.context_bytes_before_first_call {
                row.context.push(v as f64);
            }
            if let Some(v) = f.steps_to_first_right_action {
                row.right_steps.push(v as f64);
            }
            if let Some(v) = f.time_to_first_right_action_ms {
                row.to_right_action.push(v as f64);
            }
            if let Some(v) = f.time_to_first_forge_call_ms {
                row.to_forge.push(v as f64);
            }
            if let Some(v) = f.wall_ms {
                row.wall.push(v as f64);
            }
        }
    }
    groups.into_values().collect()
}

/// Nearest-rank `p`-th percentile (`p50` needs >= 1 sample, `p95` needs >= 20).
pub fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() || (p > 50.0 && values.len() < 20) {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let idx = rank.max(1) - 1;
    sorted.get(idx).copied()
}

fn fmt_percentiles(values: &[f64], unit: &str) -> String {
    let Some(p50) = percentile(values, 50.0) else {
        return "—".to_owned();
    };
    if let Some(p95) = percentile(values, 95.0) {
        format!("{p50:.0}{unit} / {p95:.0}{unit}")
    } else {
        format!("{p50:.0}{unit} / n<20")
    }
}

fn fmt_median(values: &[f64]) -> String {
    percentile(values, 50.0).map_or_else(|| "—".to_owned(), |v| format!("{v:.0}"))
}

fn fmt_median_ms(values: &[f64]) -> String {
    percentile(values, 50.0).map_or_else(|| "—".to_owned(), |v| format!("{v:.0} ms"))
}

/// Formats rows into an aligned plain-text report table.
pub fn report(w: &mut dyn Write, rows: &[Row]) -> Result<(), EvalError> {
    let mut table = Vec::new();
    table.push(vec![
        "task".to_owned(),
        "surface".to_owned(),
        "mode".to_owned(),
        "temp".to_owned(),
        "runs".to_owned(),
        "correct".to_owned(),
        "quality".to_owned(),
        "selection".to_owned(),
        "arguments".to_owned(),
        "wrong target".to_owned(),
        "duplicates".to_owned(),
        "recovery".to_owned(),
        "coverage".to_owned(),
        "unstated".to_owned(),
        "unsupported".to_owned(),
        "no tool p50".to_owned(),
        "payload bytes p50".to_owned(),
        "intents p50".to_owned(),
        "view reads p50".to_owned(),
        "latency p50 / p95".to_owned(),
        "to evidence p50 / p95".to_owned(),
        "tokens".to_owned(),
        "tool calls p50".to_owned(),
        "failed p50".to_owned(),
        "before Forge p50".to_owned(),
        "unknown p50".to_owned(),
        "retries p50".to_owned(),
        "gave up".to_owned(),
        "context bytes p50".to_owned(),
        "steps to right action p50".to_owned(),
        "to first Forge call p50".to_owned(),
        "to right action p50".to_owned(),
        "wall p50".to_owned(),
    ]);
    for r in rows {
        let gave_up = Ratio {
            passed: r.gave_up,
            total: r.friction,
        };
        table.push(vec![
            r.task.clone(),
            r.surface.clone(),
            r.mode.clone(),
            r.temperature.clone(),
            r.runs.to_string(),
            format!("{}/{}", r.correct, r.runs),
            format!("{}/{}", r.quality, r.runs),
            r.selection.to_string(),
            r.arguments.to_string(),
            r.wrong_target.to_string(),
            r.duplicates.to_string(),
            r.recovery.to_string(),
            r.coverage.to_string(),
            r.unstated.to_string(),
            r.unsupported.to_string(),
            format!("{:.0}", percentile(&r.skipped, 50.0).unwrap_or(0.0)),
            format!("{:.0}", percentile(&r.payload, 50.0).unwrap_or(0.0)),
            format!("{:.0}", percentile(&r.intents, 50.0).unwrap_or(0.0)),
            format!("{:.0}", percentile(&r.reads, 50.0).unwrap_or(0.0)),
            fmt_percentiles(&r.latency, " ms"),
            fmt_percentiles(&r.evidence, " ms"),
            r.tokens.clone(),
            fmt_median(&r.tool_calls),
            fmt_median(&r.failed),
            fmt_median(&r.before_forge),
            fmt_median(&r.unknown),
            fmt_median(&r.retries),
            gave_up.to_string(),
            fmt_median(&r.context),
            fmt_median(&r.right_steps),
            fmt_median_ms(&r.to_forge),
            fmt_median_ms(&r.to_right_action),
            fmt_median_ms(&r.wall),
        ]);
    }
    write_aligned(w, &table)?;
    if rows.iter().any(|r| !r.refusals.is_empty()) {
        writeln!(w, "\nForge refusals by reason, in tool calls")
            .map_err(|e| EvalError::Message(format!("write report: {e}")))?;
        let mut ref_table = vec![vec![
            "task".to_owned(),
            "surface".to_owned(),
            "mode".to_owned(),
            "temp".to_owned(),
            "reason".to_owned(),
            "calls".to_owned(),
        ]];
        for r in rows {
            for (reason, count) in &r.refusals {
                ref_table.push(vec![
                    r.task.clone(),
                    r.surface.clone(),
                    r.mode.clone(),
                    r.temperature.clone(),
                    reason.clone(),
                    count.to_string(),
                ]);
            }
        }
        write_aligned(w, &ref_table)?;
    }
    Ok(())
}

pub(crate) fn write_aligned(w: &mut dyn Write, rows: &[Vec<String>]) -> Result<(), EvalError> {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0usize; cols];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                write!(w, "  ").map_err(|e| EvalError::Message(format!("write table: {e}")))?;
            }
            if i + 1 < row.len() {
                let pad = widths[i].saturating_sub(cell.chars().count());
                write!(w, "{cell}{}", " ".repeat(pad))
                    .map_err(|e| EvalError::Message(format!("write table: {e}")))?;
            } else {
                write!(w, "{cell}").map_err(|e| EvalError::Message(format!("write table: {e}")))?;
            }
        }
        writeln!(w).map_err(|e| EvalError::Message(format!("write table: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_requires_twenty_for_p95() {
        let small: Vec<f64> = (1..=5).map(f64::from).collect();
        assert_eq!(percentile(&small, 50.0), Some(3.0));
        assert_eq!(percentile(&small, 95.0), None);
        let big: Vec<f64> = (1..=20).map(f64::from).collect();
        assert_eq!(percentile(&big, 95.0), Some(19.0));
    }

    #[test]
    fn recomputes_committed_baseline_exports() {
        let baseline_dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../internal/eval/testdata/baseline");
        let (task_list, dataset) = crate::task::tasks().expect("tasks");
        let (records, dirs) = read_records(&baseline_dir).expect("baseline records");
        assert_eq!(records.len(), 4 * 3 * task_list.len());
        let mut recomputed = 0usize;
        for (rec, dir) in records.iter().zip(&dirs) {
            let task = task_list
                .iter()
                .find(|t| t.name == rec.task)
                .expect("task present");
            assert_eq!(rec.pins.dataset, dataset);
            assert_eq!(rec.pins.task, task.digest);
            assert!(rec.measures.correct, "{}: not correct", dir.display());
            assert!(rec.measures.quality, "{}: not quality", dir.display());
            if !dir.join(crate::export::EXPORTS_DIR).exists() {
                continue;
            }
            let got = measure(dir, task, &rec.principal).expect("recompute");
            assert!(
                got.equal(&rec.measures),
                "{}: measures mismatch",
                dir.display()
            );
            recomputed += 1;
        }
        assert_eq!(recomputed, 4 * task_list.len());
    }
}
