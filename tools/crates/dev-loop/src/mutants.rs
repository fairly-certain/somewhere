//! Weekly `cargo-mutants` `outcomes.json` reporter (`sw-dev-loop mutants`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;
use sw_scorecard::{Line, RUN_MUTANTS, RUN_MUTANTS_TRIAL, append_lines, stamp};
use sw_tools_core::atomic::write_atomic;

use crate::cli::parse_go_bool;
use crate::{DevLoopError, fmt_g};

const MUTANTS_PACKAGE: &str = "sw-kernel";
const MUTANTS_PREFIX: &str = "quality.mutants.kernel.";

const SUMMARY_SUCCESS: &str = "Success";
const SUMMARY_CAUGHT: &str = "CaughtMutant";
const SUMMARY_MISSED: &str = "MissedMutant";
const SUMMARY_UNVIABLE: &str = "Unviable";
const SUMMARY_FAILURE: &str = "Failure";
const SUMMARY_TIMEOUT: &str = "Timeout";

#[derive(Debug, Deserialize)]
struct Outcomes {
    #[serde(default)]
    outcomes: Vec<ScenarioOutcome>,
    #[serde(default)]
    total_mutants: i64,
    #[serde(default)]
    missed: i64,
    #[serde(default)]
    caught: i64,
    #[serde(default)]
    timeout: i64,
    #[serde(default)]
    unviable: i64,
    #[serde(default)]
    success: i64,
    #[serde(default)]
    end_time: Option<Timestamp>,
    #[serde(default)]
    cargo_mutants_version: String,
}

#[derive(Debug, Deserialize)]
struct ScenarioOutcome {
    scenario: Value,
    #[serde(default)]
    summary: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Mutant {
    #[serde(default)]
    name: String,
    #[serde(default)]
    package: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    span: Span,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Span {
    #[serde(default)]
    start: Position,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Position {
    #[serde(default)]
    line: i64,
    #[serde(default)]
    column: i64,
}

/// Parsed mutants report: unstamped scorecard lines and sorted missed mutant names.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MutantReport {
    pub(crate) lines: Vec<Line>,
    pub(crate) missed: Vec<String>,
}

struct MutantsFlags {
    commit: String,
    trial: bool,
    missed_path: String,
    outcomes_path: String,
    scorecard_path: String,
}

fn parse_mutants_flags(args: &[String], stderr: &mut dyn Write) -> Result<MutantsFlags, i32> {
    let mut flags = MutantsFlags {
        commit: String::new(),
        trial: false,
        missed_path: String::new(),
        outcomes_path: String::new(),
        scorecard_path: String::new(),
    };

    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            positional.extend_from_slice(&args[i + 1..]);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            positional.extend_from_slice(&args[i..]);
            break;
        }
        let stripped = arg.strip_prefix("--").unwrap_or_else(|| &arg[1..]);
        let (name, inline_val) = match stripped.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (stripped, None),
        };
        if name == "trial" {
            match inline_val {
                Some(v) => match parse_go_bool(v) {
                    Some(b) => flags.trial = b,
                    None => {
                        let _ = writeln!(
                            stderr,
                            "invalid boolean value {v:?} for -trial: parse error"
                        );
                        return Err(2);
                    }
                },
                None => flags.trial = true,
            }
            i += 1;
            continue;
        }
        let value = match inline_val {
            Some(v) => v.to_owned(),
            None => {
                i += 1;
                let Some(next) = args.get(i) else {
                    let _ = writeln!(stderr, "flag needs an argument: -{name}");
                    return Err(2);
                };
                next.clone()
            }
        };
        match name {
            "commit" => flags.commit = value,
            "missed" => flags.missed_path = value,
            _ => {
                let _ = writeln!(stderr, "flag provided but not defined: -{name}");
                return Err(2);
            }
        }
        i += 1;
    }

    if positional.len() != 2 || flags.commit.is_empty() {
        let _ = writeln!(
            stderr,
            "sw-dev-loop mutants: give --commit and name the outcomes.json and the scorecard file"
        );
        return Err(2);
    }
    flags.outcomes_path = positional.remove(0);
    flags.scorecard_path = positional.remove(0);
    Ok(flags)
}

/// Runs the `sw-dev-loop mutants` subcommand, returning the exit code (`0`, `1`, or `2`).
pub(crate) fn run_mutants(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let flags = match parse_mutants_flags(args, stderr) {
        Ok(f) => f,
        Err(code) => return code,
    };
    let data = match std::fs::read(&flags.outcomes_path) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(stderr, "sw-dev-loop mutants: {}: {e}", flags.outcomes_path);
            return 2;
        }
    };
    let run = if flags.trial {
        RUN_MUTANTS_TRIAL
    } else {
        RUN_MUTANTS
    };
    let mut report = match read_mutants(&data, run, &flags.commit) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(stderr, "sw-dev-loop mutants: {}: {e}", flags.outcomes_path);
            return 1;
        }
    };
    if !flags.missed_path.is_empty() {
        let mut list = String::new();
        for name in &report.missed {
            list.push_str(name);
            list.push('\n');
        }
        if let Err(e) = write_atomic(Path::new(&flags.missed_path), list.as_bytes(), 0o644, 0o755) {
            let _ = writeln!(stderr, "sw-dev-loop mutants: {e}");
            return 1;
        }
        let _ = writeln!(
            stdout,
            "{run}  {} missed mutant(s) listed in {}",
            report.missed.len(),
            flags.missed_path
        );
    }
    for line in &mut report.lines {
        *line = stamp(line.clone());
        let _ = writeln!(
            stdout,
            "{run}  {} = {} {} ({}, n={})",
            line.key(),
            fmt_g(line.value),
            line.unit,
            line.stat,
            line.n
        );
    }
    if let Err(e) = append_lines(Path::new(&flags.scorecard_path), &report.lines) {
        let _ = writeln!(stderr, "sw-dev-loop mutants: {e}");
        return 1;
    }
    0
}

/// Parses and validates a `cargo-mutants` `outcomes.json` payload.
pub(crate) fn read_mutants(
    data: &[u8],
    run: &str,
    commit: &str,
) -> Result<MutantReport, DevLoopError> {
    let o: Outcomes = serde_json::from_slice(data).map_err(|e| DevLoopError::msg(e.to_string()))?;
    if o.cargo_mutants_version.is_empty() {
        return Err(DevLoopError::msg(
            "no cargo_mutants_version: not an outcomes.json of cargo-mutants",
        ));
    }
    let Some(end_time) = o.end_time else {
        return Err(DevLoopError::msg(
            "the run has no end time: it was stopped, or is still running",
        ));
    };

    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    let mut baselines = 0i64;
    let mut missed: Vec<Mutant> = Vec::new();

    for out in &o.outcomes {
        if let Some(name) = out.scenario.as_str() {
            if name != "Baseline" {
                return Err(DevLoopError::msg(format!("an unknown scenario {name:?}")));
            }
            if out.summary != SUMMARY_SUCCESS {
                return Err(DevLoopError::msg(format!(
                    "the unmutated baseline ended {}, so no mutant's result means anything",
                    out.summary
                )));
            }
            baselines += 1;
            continue;
        }
        let mutant_val = out
            .scenario
            .as_object()
            .and_then(|obj| obj.get("Mutant"))
            .filter(|v| v.is_object());
        let Some(mv) = mutant_val else {
            return Err(DevLoopError::msg(format!(
                "a scenario that is neither the baseline nor a mutant: {}",
                out.scenario
            )));
        };
        let m: Mutant = serde_json::from_value(mv.clone()).map_err(|e| {
            DevLoopError::msg(format!(
                "a scenario that is neither the baseline nor a mutant: {e}"
            ))
        })?;
        if m.package != MUTANTS_PACKAGE {
            return Err(DevLoopError::msg(format!(
                "the mutant {:?} is in {}, not {MUTANTS_PACKAGE}",
                m.name, m.package
            )));
        }
        match out.summary.as_str() {
            SUMMARY_CAUGHT | SUMMARY_UNVIABLE | SUMMARY_TIMEOUT => {
                *counts.entry(out.summary.as_str()).or_insert(0) += 1;
            }
            SUMMARY_SUCCESS | SUMMARY_FAILURE => {
                return Err(DevLoopError::msg(format!(
                    "the mutant {:?} ended {}, which is not a result of a test run",
                    m.name, out.summary
                )));
            }
            SUMMARY_MISSED => {
                *counts.entry(SUMMARY_MISSED).or_insert(0) += 1;
                missed.push(m);
            }
            other => {
                return Err(DevLoopError::msg(format!(
                    "the mutant {:?} has an unknown summary {other:?}",
                    m.name
                )));
            }
        }
    }

    if baselines == 0 && o.total_mutants > 0 {
        return Err(DevLoopError::msg(
            "no baseline: a run with --baseline skip is not a report",
        ));
    }
    for (summary, total) in [
        (SUMMARY_CAUGHT, o.caught),
        (SUMMARY_MISSED, o.missed),
        (SUMMARY_UNVIABLE, o.unviable),
        (SUMMARY_TIMEOUT, o.timeout),
        (SUMMARY_SUCCESS, o.success),
    ] {
        let seen = counts.get(summary).copied().unwrap_or(0);
        if seen != total {
            return Err(DevLoopError::msg(format!(
                "{seen} outcome(s) are {summary} but the counts say {total}"
            )));
        }
    }
    let listed: i64 = counts.values().sum();
    if listed != o.total_mutants {
        return Err(DevLoopError::msg(format!(
            "{listed} mutant outcome(s) but the counts say {} mutants",
            o.total_mutants
        )));
    }
    if o.total_mutants == 0 {
        return Err(DevLoopError::msg("no mutant was tested"));
    }

    missed.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.span.start.line.cmp(&b.span.start.line))
            .then_with(|| a.span.start.column.cmp(&b.span.start.column))
    });

    let judged = o.caught + o.missed + o.timeout;
    if judged == 0 {
        return Err(DevLoopError::msg(format!(
            "no test judged any of the {} mutant(s): all were unviable",
            o.total_mutants
        )));
    }
    let share = (1000.0 * (o.missed as f64) / (judged as f64)).round() / 10.0;
    let count_line = |name: &str, value: i64| Line {
        metric: format!("{MUTANTS_PREFIX}{name}"),
        value: value as f64,
        unit: "count".to_owned(),
        stat: "value".to_owned(),
        n: o.total_mutants,
        run: run.to_owned(),
        commit: commit.to_owned(),
        at: end_time,
        ..Line::default()
    };
    let lines = vec![
        count_line("caught", o.caught),
        count_line("missed", o.missed),
        count_line("unviable", o.unviable),
        count_line("timeout", o.timeout),
        Line {
            metric: format!("{MUTANTS_PREFIX}missed_share"),
            value: share,
            unit: "percent".to_owned(),
            stat: "value".to_owned(),
            n: judged,
            run: run.to_owned(),
            commit: commit.to_owned(),
            at: end_time,
            ..Line::default()
        },
    ];
    Ok(MutantReport {
        lines,
        missed: missed.into_iter().map(|m| m.name).collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::test_support::go_testdata;

    fn fixture() -> Vec<u8> {
        let path = go_testdata().join("mutants").join("outcomes.json");
        std::fs::read(&path).expect("read outcomes.json")
    }

    fn edited(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut doc: Value = serde_json::from_slice(&fixture()).expect("parse");
        edit(&mut doc);
        serde_json::to_vec(&doc).expect("encode")
    }

    #[test]
    fn mutants_lines_from_a_real_run() {
        let report = read_mutants(&fixture(), RUN_MUTANTS, "4025b0d0").expect("read_mutants");
        let want: BTreeMap<&str, f64> = [
            ("quality.mutants.kernel.caught@mutants", 4.0),
            ("quality.mutants.kernel.missed@mutants", 2.0),
            ("quality.mutants.kernel.unviable@mutants", 4.0),
            ("quality.mutants.kernel.timeout@mutants", 0.0),
            ("quality.mutants.kernel.missed_share@mutants", 33.3),
        ]
        .into_iter()
        .collect();
        assert_eq!(report.lines.len(), want.len());
        for l in &report.lines {
            assert_eq!(want.get(l.key().as_str()).copied(), Some(l.value));
            assert_eq!(l.commit, "4025b0d0");
            assert!(l.at.as_second() > 0);
        }
        assert_eq!(
            report.missed,
            vec![
                "core/kernel/src/cursor.rs:31:21: replace + with * in Seq::next",
                "core/kernel/src/cursor.rs:31:21: replace + with - in Seq::next",
            ]
        );
    }

    #[test]
    fn mutants_trial_has_its_own_run_kind() {
        let report = read_mutants(&fixture(), RUN_MUTANTS_TRIAL, "c").expect("read_mutants");
        for l in &report.lines {
            assert_eq!(l.run, RUN_MUTANTS_TRIAL);
        }
    }

    #[test]
    fn mutants_refuses_an_incomplete_or_inconsistent_run() {
        type EditFn = Box<dyn FnOnce(&mut Value)>;
        let cases: Vec<(&str, EditFn, &str)> = vec![
            (
                "stopped",
                Box::new(|d| d["end_time"] = Value::Null),
                "no end time",
            ),
            (
                "not cargo",
                Box::new(|d| {
                    d.as_object_mut()
                        .expect("obj")
                        .remove("cargo_mutants_version");
                }),
                "cargo_mutants_version",
            ),
            (
                "counts disagree",
                Box::new(|d| d["missed"] = serde_json::json!(1)),
                "MissedMutant but the counts say 1",
            ),
            (
                "total disagrees",
                Box::new(|d| d["total_mutants"] = serde_json::json!(11)),
                "the counts say 11 mutants",
            ),
            (
                "baseline failed",
                Box::new(|d| d["outcomes"][0]["summary"] = serde_json::json!("Failure")),
                "baseline ended Failure",
            ),
            (
                "baseline skipped",
                Box::new(|d| {
                    d["outcomes"].as_array_mut().expect("arr").remove(0);
                }),
                "no baseline",
            ),
            (
                "another crate",
                Box::new(|d| {
                    d["outcomes"][1]["scenario"]["Mutant"]["package"] =
                        serde_json::json!("sw-store");
                }),
                "in sw-store, not sw-kernel",
            ),
            (
                "unknown summary",
                Box::new(|d| d["outcomes"][1]["summary"] = serde_json::json!("Exploded")),
                "unknown summary \"Exploded\"",
            ),
            (
                "a mutant failed",
                Box::new(|d| d["outcomes"][1]["summary"] = serde_json::json!("Failure")),
                "ended Failure, which is not a result",
            ),
            (
                "nothing built",
                Box::new(|d| {
                    let arr = d["outcomes"].as_array_mut().expect("arr");
                    for item in arr.iter_mut().skip(1) {
                        item["summary"] = serde_json::json!("Unviable");
                    }
                    d["caught"] = serde_json::json!(0);
                    d["missed"] = serde_json::json!(0);
                    d["unviable"] = serde_json::json!(10);
                }),
                "no test judged any of the 10 mutant(s)",
            ),
        ];

        for (name, edit, want) in cases {
            let err = read_mutants(&edited(edit), RUN_MUTANTS, "c")
                .expect_err(&format!("{name} should fail"));
            assert!(
                err.to_string().contains(want),
                "{name}: err = {err}, want {want:?}"
            );
        }
    }
}
