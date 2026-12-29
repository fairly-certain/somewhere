//! JSONL scorecard comparison (`sw-eval compare`).

use std::collections::BTreeMap;
use std::io::Write;

use serde::{Deserialize, Serialize};

use crate::EvalError;
pub use crate::compare_print::compare_scorecards;
use crate::compare_print::print_comparison;
use crate::scorecard_line::ScorecardLine;
use crate::vpn_scorecard::{VPN_EVAL_SCHEMA, VpnEvalRow};
use crate::workspace::{LIVE_SCHEMA, LiveRow};

pub(crate) const METRIC_PASS_RATE: &str = "pass_rate";
const METRIC_WALL: &str = "wall_ms";
pub(crate) const METRIC_TOOL_EXEC: &str = "tool_exec_ms";
pub(crate) const METRIC_VERIFY_WALL: &str = "verify_wall_ms";
const METRIC_ITEMS: &str = "items";
pub(crate) const METRIC_SPILL: &str = "spill_count";
pub(crate) const METRIC_TOOL_ERRORS: &str = "tool_errors";
const METRIC_USD: &str = "estimated_usd";
const METRIC_VALUE: &str = "value";

pub(crate) const METRIC_VPN_FALSE_GREENS: &str = "vpn_false_greens";
pub(crate) const METRIC_VPN_LEAKS: &str = "vpn_leaks";
pub(crate) const METRIC_VPN_DNS_CLOBBERS: &str = "vpn_dns_clobbers";
pub(crate) const METRIC_VPN_LOST_IDENTITIES: &str = "vpn_lost_identities";
pub(crate) const METRIC_VPN_COMPOSITE_SCORE: &str = "vpn_composite_score";
pub(crate) const METRIC_VPN_COLD_CONNECT_MS: &str = "vpn_cold_connect_ms";
pub(crate) const METRIC_VPN_COLD_CONNECT_SCORE: &str = "vpn_cold_connect_score";
pub(crate) const METRIC_VPN_DNS_ISOLATION_SCORE: &str = "vpn_dns_isolation_score";
pub(crate) const METRIC_VPN_WAKE_RECOVERY_MS: &str = "vpn_wake_recovery_ms";
pub(crate) const METRIC_VPN_WAKE_RECOVERY_SCORE: &str = "vpn_wake_recovery_score";
pub(crate) const METRIC_VPN_UPGRADE_CONTINUITY_SCORE: &str = "vpn_upgrade_continuity_score";
pub(crate) const METRIC_VPN_FRESH_HOST_FRICTION_SCORE: &str = "vpn_fresh_host_friction_score";

pub(crate) const VPN_HARD_GATE_METRICS: &[&str] = &[
    METRIC_VPN_FALSE_GREENS,
    METRIC_VPN_LEAKS,
    METRIC_VPN_DNS_CLOBBERS,
    METRIC_VPN_LOST_IDENTITIES,
];

pub(crate) const COMPARE_METRICS: &[&str] = &[
    METRIC_WALL,
    METRIC_TOOL_EXEC,
    METRIC_VERIFY_WALL,
    METRIC_ITEMS,
    METRIC_SPILL,
    METRIC_TOOL_ERRORS,
    METRIC_USD,
    METRIC_VPN_FALSE_GREENS,
    METRIC_VPN_LEAKS,
    METRIC_VPN_DNS_CLOBBERS,
    METRIC_VPN_LOST_IDENTITIES,
    METRIC_VPN_COMPOSITE_SCORE,
    METRIC_VPN_COLD_CONNECT_MS,
    METRIC_VPN_COLD_CONNECT_SCORE,
    METRIC_VPN_DNS_ISOLATION_SCORE,
    METRIC_VPN_WAKE_RECOVERY_MS,
    METRIC_VPN_WAKE_RECOVERY_SCORE,
    METRIC_VPN_UPGRADE_CONTINUITY_SCORE,
    METRIC_VPN_FRESH_HOST_FRICTION_SCORE,
    METRIC_VALUE,
];

pub(crate) const EPSILON: f64 = 1e-9;

/// Grouping key for scorecard comparison.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CompareKey {
    /// Task or metric name.
    pub task: String,
    /// Environment or run kind.
    pub environment: String,
    /// Model or OS name.
    pub model: String,
}

/// Summary statistics over one group's samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stat {
    /// Sample count.
    pub n: usize,
    /// Median value.
    pub median: f64,
    /// Minimum value.
    pub min: f64,
    /// Maximum value.
    pub max: f64,
}

/// Aggregated metrics for one group in one scorecard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Aggregate {
    /// Number of trials in this group.
    pub trials: usize,
    /// Pass rate (`None` for scalar metric lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_rate: Option<f64>,
    /// Per-metric statistics.
    pub metrics: BTreeMap<String, Stat>,
    #[serde(skip)]
    passed: usize,
    #[serde(skip)]
    samples: BTreeMap<String, Vec<f64>>,
}

impl Aggregate {
    fn new() -> Self {
        Self {
            trials: 0,
            pass_rate: None,
            metrics: BTreeMap::new(),
            passed: 0,
            samples: BTreeMap::new(),
        }
    }

    fn push(&mut self, metric: &str, value: f64) {
        self.samples
            .entry(metric.to_owned())
            .or_default()
            .push(value);
    }

    fn add_live(&mut self, row: &LiveRow) {
        self.trials += 1;
        if row.passed {
            self.passed += 1;
        }
        if self.pass_rate.is_none() {
            self.pass_rate = Some(0.0);
        }
        self.push(METRIC_WALL, row.wall_ms as f64);
        if row.items > 0 {
            self.push(METRIC_ITEMS, row.items as f64);
        }
        if let Some(w) = &row.workspace {
            if let Some(v) = w.tool_exec_ms {
                self.push(METRIC_TOOL_EXEC, v as f64);
            }
            if let Some(v) = w.verify_wall_ms {
                self.push(METRIC_VERIFY_WALL, v as f64);
            }
            if let Some(v) = w.spill_to_disk_count {
                self.push(METRIC_SPILL, v as f64);
            }
            if let Some(v) = w.tool_error_count {
                self.push(METRIC_TOOL_ERRORS, v as f64);
            }
            if let Some(v) = w.estimated_usd {
                self.push(METRIC_USD, v);
            }
        }
    }

    fn add_vpn(&mut self, row: &VpnEvalRow) {
        self.trials += 1;
        if row.passed {
            self.passed += 1;
        }
        if self.pass_rate.is_none() {
            self.pass_rate = Some(0.0);
        }
        self.push(METRIC_WALL, row.wall_ms as f64);
        self.push(
            METRIC_VPN_FALSE_GREENS,
            row.hard_gates.false_green_count as f64,
        );
        self.push(
            METRIC_VPN_LEAKS,
            row.hard_gates.unbound_or_wrong_profile_leak_count as f64,
        );
        self.push(
            METRIC_VPN_DNS_CLOBBERS,
            row.hard_gates.foreign_dns_clobber_count as f64,
        );
        self.push(
            METRIC_VPN_LOST_IDENTITIES,
            row.hard_gates.lost_identity_on_reauth_count as f64,
        );
        self.push(METRIC_VPN_COMPOSITE_SCORE, row.dimensions.composite_score);
        self.push(
            METRIC_VPN_COLD_CONNECT_MS,
            row.dimensions.cold_connect_ms as f64,
        );
        self.push(
            METRIC_VPN_COLD_CONNECT_SCORE,
            row.dimensions.cold_connect_score,
        );
        self.push(
            METRIC_VPN_DNS_ISOLATION_SCORE,
            row.dimensions.dns_isolation_score,
        );
        self.push(
            METRIC_VPN_WAKE_RECOVERY_MS,
            row.dimensions.wake_recovery_ms as f64,
        );
        self.push(
            METRIC_VPN_WAKE_RECOVERY_SCORE,
            row.dimensions.wake_recovery_score,
        );
        self.push(
            METRIC_VPN_UPGRADE_CONTINUITY_SCORE,
            row.dimensions.upgrade_continuity_score,
        );
        self.push(
            METRIC_VPN_FRESH_HOST_FRICTION_SCORE,
            row.dimensions.fresh_host_friction_score,
        );
    }

    fn finish(&mut self) {
        if self.pass_rate.is_some() && self.trials > 0 {
            self.pass_rate = Some(self.passed as f64 / self.trials as f64);
        }
        self.metrics.clear();
        for (metric, values) in &self.samples {
            self.metrics.insert(metric.clone(), stat_of(values));
        }
    }
}

/// Comparison of one group between baseline and candidate scorecards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    /// Group task name.
    pub task: String,
    /// Group environment name.
    pub environment: String,
    /// Group model name.
    pub model: String,
    /// Baseline aggregate if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Aggregate>,
    /// Candidate aggregate if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<Aggregate>,
    /// Per-metric median deltas (candidate - baseline).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deltas: BTreeMap<String, f64>,
    /// Regression messages for this group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regressions: Vec<String>,
}

/// Top-level JSON report emitted by `sw-eval compare --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareReport {
    /// Baseline file path.
    pub baseline: String,
    /// Candidate file path.
    pub candidate: String,
    /// Regression threshold percentage.
    pub threshold_pct: f64,
    /// Per-group comparisons.
    pub groups: Vec<Comparison>,
    /// Total regression count across all groups.
    pub regressions: usize,
}

fn stat_of(values: &[f64]) -> Stat {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let n = v.len();
    let median = if n.is_multiple_of(2) {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    } else {
        v[n / 2]
    };
    Stat {
        n,
        median,
        min: v[0],
        max: v[n - 1],
    }
}

/// Runs the `compare` subcommand.
pub fn compare_command(args: &[String], out: &mut dyn Write) -> Result<(), EvalError> {
    let mut fail_on = false;
    let mut threshold = 20.0_f64;
    let mut as_json = false;
    let mut rounds = Vec::new();
    let mut base_rounds = Vec::new();
    let mut cand_rounds = Vec::new();
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, EvalError> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| EvalError::Message(format!("{flag} requires a value")))
        };
        if arg == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        } else if arg == "--fail-on-regression" || arg == "-fail-on-regression" {
            fail_on = true;
        } else if arg == "--json" || arg == "-json" {
            as_json = true;
        } else if arg == "--threshold-pct" || arg == "-threshold-pct" {
            let v = next_val(&mut i, arg)?;
            threshold = v
                .parse()
                .map_err(|e| EvalError::Message(format!("invalid --threshold-pct {v:?}: {e}")))?;
        } else if let Some(v) = arg
            .strip_prefix("--threshold-pct=")
            .or_else(|| arg.strip_prefix("-threshold-pct="))
        {
            threshold = v
                .parse()
                .map_err(|e| EvalError::Message(format!("invalid --threshold-pct {v:?}: {e}")))?;
        } else if arg == "--round" || arg == "-round" {
            rounds.push(next_val(&mut i, arg)?);
        } else if let Some(v) = arg
            .strip_prefix("--round=")
            .or_else(|| arg.strip_prefix("-round="))
        {
            rounds.push(v.to_owned());
        } else if arg == "--baseline-round" || arg == "-baseline-round" {
            base_rounds.push(next_val(&mut i, arg)?);
        } else if let Some(v) = arg
            .strip_prefix("--baseline-round=")
            .or_else(|| arg.strip_prefix("-baseline-round="))
        {
            base_rounds.push(v.to_owned());
        } else if arg == "--candidate-round" || arg == "-candidate-round" {
            cand_rounds.push(next_val(&mut i, arg)?);
        } else if let Some(v) = arg
            .strip_prefix("--candidate-round=")
            .or_else(|| arg.strip_prefix("-candidate-round="))
        {
            cand_rounds.push(v.to_owned());
        } else if arg.starts_with('-') && arg != "-" {
            return Err(EvalError::Message(format!("unknown flag {arg}")));
        } else {
            positional.push(arg.to_owned());
        }
        i += 1;
    }

    if positional.len() != 2 {
        return Err(EvalError::Message(
            "usage: forge-eval compare [--fail-on-regression] [--threshold-pct 20] [--round <round>] [-json] <baseline.jsonl> <candidate.jsonl>".to_owned(),
        ));
    }
    if threshold < 0.0 {
        return Err(EvalError::Message(
            "--threshold-pct is not negative".to_owned(),
        ));
    }
    if base_rounds.is_empty() {
        base_rounds.clone_from(&rounds);
    }
    if cand_rounds.is_empty() {
        cand_rounds = rounds;
    }

    let baseline = read_scorecard_file(&positional[0], &base_rounds)?;
    let candidate = read_scorecard_file(&positional[1], &cand_rounds)?;
    let mut report = compare_scorecards(&baseline, &candidate, threshold);
    report.baseline = positional[0].clone();
    report.candidate = positional[1].clone();

    if as_json {
        let mut text = serde_json::to_vec_pretty(&report)
            .map_err(|e| EvalError::Message(format!("encode comparison: {e}")))?;
        text.push(b'\n');
        out.write_all(&text)
            .map_err(|e| EvalError::Message(format!("write comparison: {e}")))?;
    } else {
        print_comparison(out, &report)?;
    }

    if fail_on && report.regressions > 0 {
        return Err(EvalError::Message(format!(
            "{} regressions against {}",
            report.regressions, positional[0]
        )));
    }
    Ok(())
}

fn read_scorecard_file(
    path: &str,
    rounds: &[String],
) -> Result<BTreeMap<CompareKey, Aggregate>, EvalError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| EvalError::Message(format!("read {path}: {e}")))?;
    let groups =
        read_scorecard(&text, rounds).map_err(|e| EvalError::Message(format!("{path}: {e}")))?;
    if groups.is_empty() {
        return Err(EvalError::Message(format!("{path} has no scorecard rows")));
    }
    Ok(groups)
}

/// Parses JSONL scorecard lines into grouped aggregates.
pub fn read_scorecard(
    text: &str,
    rounds: &[String],
) -> Result<BTreeMap<CompareKey, Aggregate>, EvalError> {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        schema: String,
        #[serde(default)]
        metric: Option<String>,
    }
    let mut groups: BTreeMap<CompareKey, Aggregate> = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let probe: Probe = serde_json::from_str(trimmed)
            .map_err(|e| EvalError::Message(format!("line {line_no}: {e}")))?;
        if probe.schema == LIVE_SCHEMA {
            let row: LiveRow = serde_json::from_str(trimmed)
                .map_err(|e| EvalError::Message(format!("line {line_no}: {e}")))?;
            row.validate()
                .map_err(|e| EvalError::Message(format!("line {line_no}: {e}")))?;
            if !rounds.is_empty() && !rounds.iter().any(|r| r == &row.round) {
                continue;
            }
            let key = CompareKey {
                task: row.task.clone(),
                environment: row.environment.clone(),
                model: row.model.clone(),
            };
            groups
                .entry(key)
                .or_insert_with(Aggregate::new)
                .add_live(&row);
        } else if probe.schema == VPN_EVAL_SCHEMA {
            let row: VpnEvalRow = serde_json::from_str(trimmed)
                .map_err(|e| EvalError::Message(format!("line {line_no}: {e}")))?;
            row.validate()
                .map_err(|e| EvalError::Message(format!("line {line_no}: {e}")))?;
            if !rounds.is_empty() && !rounds.iter().any(|r| r == &row.round) {
                continue;
            }
            let model = if row.model.is_empty() {
                "none".to_owned()
            } else {
                row.model.clone()
            };
            let key = CompareKey {
                task: row.task.clone(),
                environment: row.environment.clone(),
                model,
            };
            groups
                .entry(key)
                .or_insert_with(Aggregate::new)
                .add_vpn(&row);
        } else if probe.metric.is_some() {
            let sc: ScorecardLine = serde_json::from_str(trimmed)
                .map_err(|e| EvalError::Message(format!("line {line_no}: {e}")))?;
            let task = if sc.stat.is_empty() {
                sc.metric
            } else {
                format!("{} ({})", sc.metric, sc.stat)
            };
            let environment = if sc.run.is_empty() {
                "-".to_owned()
            } else {
                sc.run
            };
            let model = if sc.os.is_empty() {
                "-".to_owned()
            } else {
                sc.os
            };
            let key = CompareKey {
                task,
                environment,
                model,
            };
            let agg = groups.entry(key).or_insert_with(Aggregate::new);
            agg.trials += 1;
            agg.push(METRIC_VALUE, sc.value);
        } else {
            return Err(EvalError::Message(format!(
                "line {line_no} is neither a {LIVE_SCHEMA}/{VPN_EVAL_SCHEMA} row nor a scorecard metric line"
            )));
        }
    }
    for agg in groups.values_mut() {
        agg.finish();
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE_A1: &str = r#"{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":true,"wall_ms":400000,"items":80,"workspace":{"tool_exec_ms":1000,"verify_wall_ms":9000,"spill_to_disk_count":0,"tool_error_count":1,"estimated_usd":1.5}}"#;
    const LIVE_A2: &str = r#"{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":true,"wall_ms":420000,"items":82,"workspace":{"tool_exec_ms":1200,"verify_wall_ms":9400,"spill_to_disk_count":0,"tool_error_count":1,"estimated_usd":1.7}}"#;
    const METRIC: &str = r#"{"metric":"eval.correct","value":1,"unit":"ratio","stat":"mean","n":3,"run":"eval-scripted","os":"linux"}"#;

    #[test]
    fn compare_self_is_clean_and_aggregates_medians() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sc.jsonl");
        std::fs::write(&path, format!("{LIVE_A1}\n{LIVE_A2}\n{METRIC}\n")).expect("write");
        let p = path.to_string_lossy().into_owned();
        let mut out = Vec::new();
        compare_command(
            &["--fail-on-regression".to_owned(), p.clone(), p.clone()],
            &mut out,
        )
        .expect("clean");
        let text = String::from_utf8(out).expect("utf8");
        for want in [
            "turn8 · firecracker · opus  (trials 2 -> 2)",
            "eval.correct (mean) · eval-scripted · linux",
            "410000",
            "2 groups, no regressions",
        ] {
            assert!(text.contains(want), "missing {want:?} in:\n{text}");
        }
    }

    #[test]
    fn compare_detects_regressions_and_threshold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.jsonl");
        let cand = dir.path().join("cand.jsonl");
        std::fs::write(&base, format!("{LIVE_A1}\n")).expect("base");
        std::fs::write(
            &cand,
            r#"{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":false,"wall_ms":400000,"workspace":{"tool_exec_ms":1300,"verify_wall_ms":9100,"spill_to_disk_count":2,"tool_error_count":3}}"#,
        )
        .expect("cand");
        let b = base.to_string_lossy().into_owned();
        let c = cand.to_string_lossy().into_owned();
        let mut out = Vec::new();
        let err = compare_command(
            &[b.clone(), c.clone(), "--fail-on-regression".to_owned()],
            &mut out,
        )
        .expect_err("should regress");
        assert!(err.to_string().contains("4 regressions"));
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("tool_exec_ms rose 30.0%"));
    }
}
