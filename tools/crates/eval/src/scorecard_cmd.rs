//! `sw-eval scorecard` command and metric line builders.

use std::io::Write;
use std::path::Path;

use crate::EvalError;
use crate::cli::{default_state, latest_run};
use crate::record::{MODE_MODEL, Record, read_records};
use crate::scorecard_line::{ScorecardLine, append_lines, stamp};

/// Runs `sw-eval scorecard --out <scorecard.jsonl> [<run directory>]`.
pub fn scorecard_command(args: &[String], out: &mut dyn Write) -> Result<(), EvalError> {
    let mut out_path = String::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--out" || arg == "-out" {
            i += 1;
            out_path = args
                .get(i)
                .cloned()
                .ok_or_else(|| EvalError::Message("--out requires a value".to_owned()))?;
        } else if let Some(v) = arg
            .strip_prefix("--out=")
            .or_else(|| arg.strip_prefix("-out="))
        {
            out_path = v.to_owned();
        } else if arg.starts_with('-') && arg != "-" {
            return Err(EvalError::Message(format!("unknown flag {arg}")));
        } else {
            positional.push(arg.to_owned());
        }
        i += 1;
    }
    if out_path.is_empty() {
        return Err(EvalError::Message(
            "name the scorecard file with --out".to_owned(),
        ));
    }
    let dir = match positional.first() {
        Some(p) => std::path::PathBuf::from(p),
        None => latest_run(&default_state())?,
    };
    let (records, _) = read_records(&dir)?;
    let lines = eval_lines(&records)?;
    append_lines(Path::new(&out_path), &lines)?;
    writeln!(
        out,
        "{} scorecard lines from {} records in {}",
        lines.len(),
        records.len(),
        dir.display()
    )
    .map_err(|e| EvalError::Message(format!("write output: {e}")))?;
    Ok(())
}

/// Computes stamped scorecard lines for a homogeneous-mode slice of records.
pub fn eval_lines(records: &[Record]) -> Result<Vec<ScorecardLine>, EvalError> {
    let Some(first) = records.first() else {
        return Err(EvalError::Message("the run has no records".to_owned()));
    };
    let mode = first.mode.as_str();
    let mut correct = 0usize;
    let mut quality = 0usize;
    let mut selected = 0usize;
    let mut wrong = 0usize;
    let mut duplicate = 0usize;
    let mut unsupported = 0usize;
    let mut payload = 0usize;
    let mut tools = 0usize;
    let mut input = 0i64;
    let mut output = 0i64;
    let mut reported = 0usize;

    for r in records {
        if r.mode != mode {
            return Err(EvalError::Message(format!(
                "the run mixes {mode} and {} records",
                r.mode
            )));
        }
        let m = &r.measures;
        correct += usize::from(m.correct);
        quality += usize::from(m.quality);
        selected += usize::from(m.tool_selection.correct);
        wrong += m.wrong_target_actions.len();
        duplicate += m.duplicate_effects.len();
        unsupported += m.unsupported_conclusions.len();
        payload += m.efficiency.payload_bytes;
        tools += m.efficiency.tool_executions;
        if r.tokens.status == crate::record::TOKENS_REPORTED
            && let (Some(inp), Some(out)) = (r.tokens.input, r.tokens.output)
        {
            input += inp;
            output += out;
            reported += 1;
        }
    }

    let run = if mode == MODE_MODEL {
        "eval-model"
    } else {
        "eval-scripted"
    };
    let n = records.len();
    let make = |metric: &str, unit: &str, stat: &str, value: f64| {
        stamp(ScorecardLine {
            metric: metric.to_owned(),
            run: run.to_owned(),
            value,
            unit: unit.to_owned(),
            stat: stat.to_owned(),
            n,
            ..Default::default()
        })
    };
    let mut lines = vec![
        make("eval.correct", "ratio", "mean", correct as f64 / n as f64),
        make("eval.quality", "ratio", "mean", quality as f64 / n as f64),
        make(
            "eval.tool_selection",
            "ratio",
            "mean",
            selected as f64 / n as f64,
        ),
        make("eval.wrong_target_actions", "count", "value", wrong as f64),
        make("eval.duplicate_effects", "count", "value", duplicate as f64),
        make(
            "eval.unsupported_conclusions",
            "count",
            "value",
            unsupported as f64,
        ),
        make(
            "eval.payload_bytes",
            "bytes",
            "mean",
            payload as f64 / n as f64,
        ),
        make(
            "eval.tool_executions",
            "count",
            "mean",
            tools as f64 / n as f64,
        ),
    ];
    if reported > 0 {
        lines.push(make(
            "eval.input_tokens",
            "tokens",
            "mean",
            input as f64 / reported as f64,
        ));
        lines.push(make(
            "eval.output_tokens",
            "tokens",
            "mean",
            output as f64 / reported as f64,
        ));
    }
    lines.extend(friction_lines(records, run));
    lines.extend(workspace_lines(records, run));
    Ok(lines)
}

fn friction_lines(records: &[Record], run: &str) -> Vec<ScorecardLine> {
    let mut n = 0usize;
    let mut calls = 0i64;
    let mut failed = 0i64;
    let mut before = 0i64;
    let mut refusals = 0i64;
    let mut unknown = 0i64;
    let mut retries = 0i64;
    let mut gave_up = 0usize;
    for r in records {
        let Some(f) = &r.friction else { continue };
        n += 1;
        calls += f.tool_calls;
        failed += f.failed_tool_calls;
        before += f.before_first_forge_call;
        refusals += f.refusal_count();
        unknown += f.unknown_attempts;
        retries += f.retries;
        gave_up += usize::from(f.gave_up);
    }
    if n == 0 {
        return Vec::new();
    }
    let make = |metric: &str, unit: &str, value: f64, count: usize| {
        stamp(ScorecardLine {
            metric: metric.to_owned(),
            run: run.to_owned(),
            value,
            unit: unit.to_owned(),
            stat: "mean".to_owned(),
            n: count,
            ..Default::default()
        })
    };
    let mut lines = vec![
        make(
            "eval.friction.tool_calls",
            "count",
            calls as f64 / n as f64,
            n,
        ),
        make(
            "eval.friction.failed_tool_calls",
            "count",
            failed as f64 / n as f64,
            n,
        ),
        make(
            "eval.friction.before_first_forge_call",
            "count",
            before as f64 / n as f64,
            n,
        ),
        make(
            "eval.friction.refusals",
            "count",
            refusals as f64 / n as f64,
            n,
        ),
        make(
            "eval.friction.unknown_attempts",
            "count",
            unknown as f64 / n as f64,
            n,
        ),
        make(
            "eval.friction.retries",
            "count",
            retries as f64 / n as f64,
            n,
        ),
        make(
            "eval.friction.gave_up",
            "ratio",
            gave_up as f64 / n as f64,
            n,
        ),
    ];
    type FrictionMetric = (
        &'static str,
        &'static str,
        fn(&crate::friction::Friction) -> Option<i64>,
    );
    let opt_metrics: &[FrictionMetric] = &[
        (
            "eval.friction.context_bytes_before_first_call",
            "bytes",
            |f| f.context_bytes_before_first_call,
        ),
        ("eval.friction.steps_to_first_right_action", "count", |f| {
            f.steps_to_first_right_action
        }),
        ("eval.friction.time_to_first_forge_call_ms", "ms", |f| {
            f.time_to_first_forge_call_ms
        }),
        ("eval.friction.time_to_first_right_action_ms", "ms", |f| {
            f.time_to_first_right_action_ms
        }),
        ("eval.friction.wall_ms", "ms", |f| f.wall_ms),
    ];
    for &(metric, unit, extract) in opt_metrics {
        let mut total = 0.0;
        let mut k = 0usize;
        for r in records {
            if let Some(f) = &r.friction
                && let Some(v) = extract(f)
            {
                total += v as f64;
                k += 1;
            }
        }
        if k > 0 {
            lines.push(make(metric, unit, total / k as f64, k));
        }
    }
    lines
}

fn workspace_lines(records: &[Record], run: &str) -> Vec<ScorecardLine> {
    type WorkspaceMetric = (
        &'static str,
        &'static str,
        fn(&crate::workspace::WorkspaceMetrics) -> Option<f64>,
    );
    let metrics: &[WorkspaceMetric] = &[
        ("eval.workspace.sandbox_setup_ms", "ms", |w| {
            w.sandbox_setup_ms.map(|v| v as f64)
        }),
        ("eval.workspace.tool_exec_ms", "ms", |w| {
            w.tool_exec_ms.map(|v| v as f64)
        }),
        ("eval.workspace.verify_wall_ms", "ms", |w| {
            w.verify_wall_ms.map(|v| v as f64)
        }),
        ("eval.workspace.llm_thinking_ms", "ms", |w| {
            w.llm_thinking_ms.map(|v| v as f64)
        }),
        ("eval.workspace.llm_output_ms", "ms", |w| {
            w.llm_output_ms.map(|v| v as f64)
        }),
        ("eval.workspace.spill_to_disk", "count", |w| {
            w.spill_to_disk_count.map(|v| v as f64)
        }),
        ("eval.workspace.jq_unpacks", "count", |w| {
            w.jq_unpack_count.map(|v| v as f64)
        }),
        ("eval.workspace.tool_errors", "count", |w| {
            w.tool_error_count.map(|v| v as f64)
        }),
        ("eval.workspace.patch_attempts", "count", |w| {
            w.patch_attempts.map(|v| v as f64)
        }),
        ("eval.workspace.patch_first_try_rate", "ratio", |w| {
            w.patch_first_try_rate
        }),
        ("eval.workspace.estimated_usd", "usd", |w| w.estimated_usd),
    ];
    let mut lines = Vec::new();
    for &(metric, unit, extract) in metrics {
        let mut total = 0.0;
        let mut k = 0usize;
        for r in records {
            if let Some(w) = &r.workspace
                && let Some(v) = extract(w)
            {
                total += v;
                k += 1;
            }
        }
        if k > 0 {
            lines.push(stamp(ScorecardLine {
                metric: metric.to_owned(),
                run: run.to_owned(),
                value: total / k as f64,
                unit: unit.to_owned(),
                stat: "mean".to_owned(),
                n: k,
                ..Default::default()
            }));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::friction::Friction;
    use crate::measure::{Efficiency, Measures, Selection};
    use crate::record::{Pins, TOKENS_REPORTED, TOKENS_UNAVAILABLE, Tokens};
    use crate::workspace::WorkspaceMetrics;

    fn sample_record(mode: &str) -> Record {
        Record {
            run: "r".to_owned(),
            task: "t".to_owned(),
            workflow: "w".to_owned(),
            surface: "mcp".to_owned(),
            mode: mode.to_owned(),
            temperature: "cold".to_owned(),
            trial: 1,
            principal: "p".to_owned(),
            started: jiff::Timestamp::UNIX_EPOCH,
            pins: Pins::default(),
            tokens: Tokens::default(),
            friction: None,
            workspace: None,
            skipped: Vec::new(),
            unsettled: Vec::new(),
            error: String::new(),
            measures: Measures::default(),
        }
    }

    #[test]
    fn eval_lines_rates_quality_friction_and_workspace() {
        let mut r1 = sample_record(MODE_MODEL);
        r1.measures = Measures {
            correct: true,
            quality: true,
            tool_selection: Selection {
                correct: true,
                ..Default::default()
            },
            efficiency: Efficiency {
                payload_bytes: 1000,
                tool_executions: 4,
                ..Default::default()
            },
            ..Default::default()
        };
        r1.tokens = Tokens {
            status: TOKENS_REPORTED.to_owned(),
            source: "hook".to_owned(),
            input: Some(100),
            output: Some(20),
            ..Default::default()
        };
        r1.friction = Some(Friction {
            tool_calls: 20,
            failed_tool_calls: 4,
            before_first_forge_call: 12,
            retries: 1,
            refusals: BTreeMap::from([
                ("SW_DAEMON_NOT_INSTALLED".to_owned(), 1),
                ("SW_MCP_ERROR".to_owned(), 2),
            ]),
            ..Default::default()
        });
        let mut ws = WorkspaceMetrics {
            tool_exec_ms: Some(1000),
            spill_to_disk_count: Some(2),
            patch_attempts: Some(4),
            patch_first_try_count: Some(3),
            estimated_usd: Some(1.25),
            ..Default::default()
        };
        ws.derive();
        r1.workspace = Some(ws);

        let mut r2 = sample_record(MODE_MODEL);
        r2.measures = Measures {
            wrong_target_actions: vec!["apple/other".to_owned()],
            duplicate_effects: vec!["op_1".to_owned()],
            efficiency: Efficiency {
                payload_bytes: 3000,
                tool_executions: 6,
                ..Default::default()
            },
            ..Default::default()
        };
        r2.tokens = Tokens {
            status: TOKENS_UNAVAILABLE.to_owned(),
            ..Default::default()
        };

        let lines = eval_lines(&[r1, r2]).expect("eval lines");
        let by_metric: BTreeMap<&str, f64> =
            lines.iter().map(|l| (l.metric.as_str(), l.value)).collect();
        assert_eq!(by_metric["eval.correct"], 0.5);
        assert_eq!(by_metric["eval.quality"], 0.5);
        assert_eq!(by_metric["eval.payload_bytes"], 2000.0);
        assert_eq!(by_metric["eval.tool_executions"], 5.0);
        assert_eq!(by_metric["eval.input_tokens"], 100.0);
        assert_eq!(by_metric["eval.friction.refusals"], 3.0);
        assert_eq!(by_metric["eval.workspace.patch_first_try_rate"], 0.75);

        assert!(eval_lines(&[]).is_err());
        assert!(eval_lines(&[sample_record("scripted"), sample_record("model")]).is_err());
    }
}
