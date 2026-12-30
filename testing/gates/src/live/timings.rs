//! Recovery timings, markdown row tables, and scorecard summaries for live kill gates.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_scorecard::{Line, quantile, stamp};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};

/// Scorecard run kind for the live gates.
pub const RUN_LIVE: &str = "live";

/// Recovery budget declared by every machine capability (`core/kernel/src/registry.rs`).
pub const RECOVERY_BUDGET: Duration = Duration::from_secs(10 * 60);

/// How long a row waits for the ownership View to show its machine's standing after settlement.
pub const CONFIRMED_WITHIN: Duration = Duration::from_secs(60);

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// One kill row's record: what died where, what the journal held, how the daemon ended,
/// and what the provider shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillRow {
    pub scenario: String,
    pub capability: String,
    pub death: String,
    pub journal: String,
    pub outcome: String,
    pub ownership: String,
    pub engine: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub settled_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub confirmed_ms: i64,
}

/// One kill row's restart-to-observation timing from daemon death to settlement and standing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryTiming {
    pub settled: Duration,
    pub confirmed: Duration,
    /// `false` when the ownership View never showed the standing within [`CONFIRMED_WITHIN`].
    pub observed: bool,
}

/// Polls `standing` until `done` holds, up to [`CONFIRMED_WITHIN`], returning elapsed time since `from`.
pub fn await_standing(
    from: Duration,
    mut standing: impl FnMut() -> String,
    mut done: impl FnMut(&str) -> bool,
) -> (Duration, bool) {
    let deadline = monotonic_elapsed().saturating_add(CONFIRMED_WITHIN);
    loop {
        if done(&standing()) {
            return (monotonic_elapsed().saturating_sub(from), true);
        }
        if monotonic_elapsed() >= deadline {
            return (Duration::ZERO, false);
        }
        sleep_blocking(Duration::from_millis(50));
    }
}

/// Rounds `d` to the nearest millisecond, matching Go's `d.Round(time.Millisecond)`.
pub fn round_duration_ms(d: Duration) -> Duration {
    let nanos = d.as_nanos();
    let ms = (nanos + 500_000) / 1_000_000;
    let clamped = u64::try_from(ms).unwrap_or(u64::MAX);
    Duration::from_millis(clamped)
}

/// Formats `d` in Go's `time.Duration.String()` form (e.g. `10m0s`, `10m1s`, `70ms`, `2s`).
pub fn format_go_duration(d: Duration) -> String {
    let total_nanos = d.as_nanos();
    if total_nanos == 0 {
        return "0s".to_owned();
    }
    if total_nanos < 1_000 {
        return format!("{total_nanos}ns");
    }
    if total_nanos < 1_000_000 {
        let us = total_nanos / 1_000;
        let rem = total_nanos % 1_000;
        return if rem == 0 {
            format!("{us}µs")
        } else {
            format!("{us}.{}µs", trim_frac(rem, 3))
        };
    }
    if total_nanos < 1_000_000_000 {
        let ms = total_nanos / 1_000_000;
        let rem = total_nanos % 1_000_000;
        return if rem == 0 {
            format!("{ms}ms")
        } else {
            format!("{ms}.{}ms", trim_frac(rem, 6))
        };
    }
    let total_secs = d.as_secs();
    let sub_nanos = d.subsec_nanos();
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    let mut out = String::new();
    if hours > 0 {
        let _ = write!(out, "{hours}h{mins}m");
    } else if mins > 0 {
        let _ = write!(out, "{mins}m");
    }
    if sub_nanos == 0 {
        let _ = write!(out, "{secs}s");
    } else {
        let _ = write!(out, "{secs}.{}s", trim_frac(u128::from(sub_nanos), 9));
    }
    out
}

fn trim_frac(rem: u128, width: usize) -> String {
    let s = format!("{rem:0width$}");
    s.trim_end_matches('0').to_owned()
}

/// Fills `row`'s timing fields and fails the row when it settled past [`RECOVERY_BUDGET`].
pub fn timed(row: &mut KillRow, timing: RecoveryTiming) {
    row.settled_ms = i64::try_from(timing.settled.as_millis()).unwrap_or(i64::MAX);
    row.confirmed_ms = if timing.observed {
        i64::try_from(timing.confirmed.as_millis()).unwrap_or(i64::MAX)
    } else {
        -1
    };
    if timing.settled > RECOVERY_BUDGET {
        let problem = format!(
            "settled {} after the death, past the {} recovery budget",
            format_go_duration(round_duration_ms(timing.settled)),
            format_go_duration(RECOVERY_BUDGET),
        );
        if row.verdict == "pass" {
            row.verdict = format!("FAIL: {problem}");
        } else {
            row.verdict.push_str("; ");
            row.verdict.push_str(&problem);
        }
    }
}

/// Formats a millisecond value for the record table (`-1` becomes `"not shown"`).
pub fn fmt_ms(v: i64) -> String {
    if v < 0 {
        "not shown".to_owned()
    } else {
        format!("{v} ms")
    }
}

/// Renders the kill rows as a markdown table and returns `(table, failed_count)`.
pub fn rows_table(rows: &[KillRow], column: &str) -> (String, usize) {
    let mut table = String::new();
    let _ = write!(
        table,
        "| Scenario | Death | Journal after recovery | Forge | Ownership | {column} | Settled | Standing shown | Verdict |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n"
    );
    let mut failed = 0usize;
    for r in rows {
        if r.verdict != "pass" {
            failed += 1;
        }
        let _ = writeln!(
            table,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.scenario,
            r.death,
            r.journal,
            r.outcome,
            r.ownership,
            r.engine,
            fmt_ms(r.settled_ms),
            fmt_ms(r.confirmed_ms),
            r.verdict,
        );
    }
    (table, failed)
}

/// Formats the restart-to-observation summary table and builds stamped scorecard lines.
pub fn timing_summary(rows: &[KillRow], metric: &str) -> (String, Vec<Line>) {
    let mut settled: BTreeMap<String, Vec<Duration>> = BTreeMap::new();
    let mut confirmed: BTreeMap<String, Vec<Duration>> = BTreeMap::new();
    for r in rows {
        if r.settled_ms == 0 && r.confirmed_ms == 0 {
            continue;
        }
        let entry = settled.entry(r.scenario.clone()).or_default();
        if r.settled_ms >= 0 {
            entry.push(Duration::from_millis(
                u64::try_from(r.settled_ms).unwrap_or(0),
            ));
        } else {
            entry.push(Duration::ZERO);
        }
        if r.confirmed_ms >= 0 {
            confirmed
                .entry(r.scenario.clone())
                .or_default()
                .push(Duration::from_millis(
                    u64::try_from(r.confirmed_ms).unwrap_or(0),
                ));
        }
    }
    if settled.is_empty() {
        return (String::new(), Vec::new());
    }
    let fmt_q = |samples: &[Duration]| -> String {
        if samples.is_empty() {
            return "none".to_owned();
        }
        format!(
            "{} / {} / {}",
            format_go_duration(round_duration_ms(quantile(samples, 0.5))),
            format_go_duration(round_duration_ms(quantile(samples, 0.95))),
            format_go_duration(round_duration_ms(quantile(samples, 1.0))),
        )
    };
    let budget_str = format_go_duration(RECOVERY_BUDGET);
    let mut out = String::from(
        "\nRestart to observation, from the daemon's death (or, with an answer lost, the Intent) to the Operation settled and to the ownership View showing the machine's standing:\n\n| Scenario | Runs | Settled p50 / p95 / max | Standing shown p50 / p95 / max | Recovery budget |\n| --- | --- | --- | --- | --- |\n",
    );
    let mut lines = Vec::new();
    for (scenario, settled_samples) in &settled {
        let confirmed_samples = confirmed
            .get(scenario)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "| {scenario} | {} | {} | {} | {budget_str} |",
            settled_samples.len(),
            fmt_q(settled_samples),
            fmt_q(confirmed_samples),
        );
        if metric.is_empty() {
            continue;
        }
        for (name, samples) in [
            ("restart_to_settled", settled_samples.as_slice()),
            ("restart_to_standing", confirmed_samples),
        ] {
            if !samples.is_empty() {
                let p95 = quantile(samples, 0.95);
                lines.push(stamp(Line {
                    metric: format!("{metric}.{scenario}.{name}"),
                    run: RUN_LIVE.to_owned(),
                    stat: "p95".to_owned(),
                    unit: "ms".to_owned(),
                    value: (p95.as_micros() as f64) / 1000.0,
                    n: i64::try_from(samples.len()).unwrap_or(i64::MAX),
                    ..Line::default()
                }));
            }
        }
    }
    lines.sort_by(|a, b| a.metric.cmp(&b.metric));
    (out, lines)
}

/// An Operation's duration from its journal (`accepted` to `settled`) and exclusive hold time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpTiming {
    pub duration: Duration,
    pub held: Duration,
    pub accepted: Option<Timestamp>,
    pub result: Option<Timestamp>,
}

/// Parses the first and last RFC 3339 instant of each journal entry kind.
pub fn journal_times(
    entries: &[String],
) -> (BTreeMap<String, Timestamp>, BTreeMap<String, Timestamp>) {
    #[derive(Deserialize)]
    struct Entry {
        #[serde(default)]
        kind: String,
        #[serde(default)]
        at: String,
    }
    let mut first = BTreeMap::new();
    let mut last = BTreeMap::new();
    for data in entries {
        let Ok(entry) = serde_json::from_str::<Entry>(data) else {
            continue;
        };
        if entry.kind.is_empty() {
            continue;
        }
        let Ok(at) = entry.at.parse::<Timestamp>() else {
            continue;
        };
        first.entry(entry.kind.clone()).or_insert(at);
        last.insert(entry.kind, at);
    }
    (first, last)
}

/// Computes an [`OpTiming`] from raw JSON journal entries.
pub fn op_timing_from_entries(entries: &[String]) -> OpTiming {
    let (first, last) = journal_times(entries);
    let accepted = first.get("accepted").copied();
    let result = last.get("result").copied();
    let duration = match (accepted, last.get("settled").copied()) {
        (Some(a), Some(s)) => positive_span(a, s),
        _ => Duration::ZERO,
    };
    let taken = first.get("intent").copied().or(accepted);
    let held = match (taken, result) {
        (Some(t), Some(r)) => positive_span(t, r),
        _ => Duration::ZERO,
    };
    OpTiming {
        duration,
        held,
        accepted,
        result,
    }
}

fn positive_span(from: Timestamp, to: Timestamp) -> Duration {
    let d = from.duration_until(to);
    if d.is_negative() {
        Duration::ZERO
    } else {
        Duration::try_from(d).unwrap_or(Duration::ZERO)
    }
}

/// The export gate's release-record timing measurements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckpointTimings {
    pub checkpoint: Duration,
    pub pause: Duration,
    pub export: Duration,
    pub imported: Duration,
    pub restore: Duration,
    pub start_to_answer: Duration,
    pub recovery_point_age: Duration,
    pub export_bytes: i64,
    pub manifest: String,
}

impl CheckpointTimings {
    /// Renders the checkpoint timings markdown table and builds stamped scorecard lines.
    pub fn table(&self) -> (String, Vec<Line>) {
        let rows = [
            (
                "Checkpoint",
                "checkpoint",
                "machine.checkpoint.v1, accepted to settled",
                self.checkpoint,
            ),
            (
                "Pause",
                "checkpoint_pause",
                "the checkpoint's Lease held: its intent entry to its result, while the machine's writes are refused",
                self.pause,
            ),
            (
                "Export",
                "export",
                "machine.checkpoint.export.v1, accepted to settled",
                self.export,
            ),
            (
                "Import",
                "import",
                "machine.checkpoint.import.v1 in the restored daemon, accepted to settled",
                self.imported,
            ),
            (
                "Restore",
                "restore",
                "forged --restore-from started to the restored machine answering, establishment, import and create included",
                self.restore,
            ),
            (
                "Restore start",
                "restore_start",
                "forged --restore-from started to its socket answering",
                self.start_to_answer,
            ),
            (
                "Recovery point age",
                "recovery_point_age",
                "the restored checkpoint's seal to the restore's start",
                self.recovery_point_age,
            ),
        ];
        let mut out = String::from(
            "\nTimings for the release record:\n\n| Measure | Value | What it times |\n| --- | --- | --- |\n",
        );
        let mut lines = Vec::new();
        for (name, metric, what, value) in rows {
            let _ = writeln!(
                out,
                "| {name} | {} | {what} |",
                format_go_duration(round_duration_ms(value)),
            );
            lines.push(stamp(Line {
                metric: format!("durability.docker_export.{metric}"),
                run: RUN_LIVE.to_owned(),
                stat: "value".to_owned(),
                unit: "ms".to_owned(),
                value: (value.as_micros() as f64) / 1000.0,
                n: 1,
                ..Line::default()
            }));
        }
        let _ = writeln!(
            out,
            "| Export size | {} bytes | the export directory: store snapshot, capture and manifest |",
            self.export_bytes,
        );
        let manifest = self.manifest.trim();
        if !manifest.is_empty() {
            let _ = write!(
                out,
                "\nThe manifest of the export the independent destination restored from:\n\n```json\n{manifest}\n```\n",
            );
        }
        lines.push(stamp(Line {
            metric: "durability.docker_export.export_bytes".to_owned(),
            run: RUN_LIVE.to_owned(),
            stat: "value".to_owned(),
            unit: "bytes".to_owned(),
            value: self.export_bytes as f64,
            n: 1,
            ..Line::default()
        }));
        (out, lines)
    }
}
