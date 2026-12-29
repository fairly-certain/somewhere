//! Command-line parsing and entrypoint matching `tools/cmd/sw-dev-loop/main.go`.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use jiff::tz::TimeZone;
use sw_scorecard::{Line, append_lines, read_lines, stamp};

use crate::commits::DEFAULT_REVIEWS;
use crate::measure::{DEFAULT_THRESHOLDS, Deps, known_failures, measure};
use crate::mutants::run_mutants;
use crate::process::{git_output, smoke_runner};
use crate::smoke::{append_line, remove_line};
use crate::suites::read_suites;
use crate::{DevLoopError, fmt_g, fmt_g_signed, read_repo_file};

struct MeasureFlags {
    commit: String,
    reviews: String,
    smoke: bool,
    runs: i64,
    lands: String,
    rust_junit: Vec<String>,
    go_json: Vec<String>,
    thresholds: String,
    history: String,
    scorecard_path: String,
}

/// Parses a boolean flag value using Go's `strconv.ParseBool` rules.
pub(crate) fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn parse_measure_flags(args: &[String], stderr: &mut dyn Write) -> Result<MeasureFlags, i32> {
    let mut flags = MeasureFlags {
        commit: "HEAD".to_owned(),
        reviews: DEFAULT_REVIEWS.to_owned(),
        smoke: true,
        runs: 3,
        lands: String::new(),
        rust_junit: Vec::new(),
        go_json: Vec::new(),
        thresholds: DEFAULT_THRESHOLDS.to_owned(),
        history: String::new(),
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
        if name == "smoke" {
            match inline_val {
                Some(v) => match parse_go_bool(v) {
                    Some(b) => flags.smoke = b,
                    None => {
                        let _ = writeln!(
                            stderr,
                            "invalid boolean value {v:?} for -smoke: parse error"
                        );
                        return Err(2);
                    }
                },
                None => flags.smoke = true,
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
            "reviews" => flags.reviews = value,
            "runs" => match value.parse::<i64>() {
                Ok(n) => flags.runs = n,
                Err(_) => {
                    let _ = writeln!(stderr, "invalid value {value:?} for flag -runs");
                    return Err(2);
                }
            },
            "lands" => flags.lands = value,
            "rust-junit" => flags.rust_junit.push(value),
            "go-json" => flags.go_json.push(value),
            "thresholds" => flags.thresholds = value,
            "history" => flags.history = value,
            _ => {
                let _ = writeln!(stderr, "flag provided but not defined: -{name}");
                return Err(2);
            }
        }
        i += 1;
    }

    if positional.len() != 1 || flags.runs < 1 {
        let _ = writeln!(
            stderr,
            "sw-dev-loop: name one scorecard file, and at least one run"
        );
        return Err(2);
    }
    flags.scorecard_path = positional.remove(0);
    Ok(flags)
}

/// Runs the `sw-dev-loop` CLI entrypoint, returning the process exit code (`0`, `1`, or `2`).
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, DevLoopError> {
    run_cli_with_cancel(args, out, err, Arc::new(AtomicBool::new(false)))
}

/// Runs the `sw-dev-loop` CLI entrypoint with an externally controlled cancellation flag.
pub fn run_cli_with_cancel(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    cancel: Arc<AtomicBool>,
) -> Result<i32, DevLoopError> {
    if args.first().map(String::as_str) == Some("mutants") {
        return Ok(run_mutants(&args[1..], out, err));
    }
    let flags = match parse_measure_flags(args, err) {
        Ok(f) => f,
        Err(code) => return Ok(code),
    };

    let root = match git_output(&["rev-parse", "--show-toplevel"], &cancel) {
        Ok(s) => s.trim().to_owned(),
        Err(e) => {
            let _ = writeln!(err, "sw-dev-loop: {e}");
            return Ok(2);
        }
    };
    let root_path = Path::new(&root);

    let (suites, tracked) = match read_suites(&flags.rust_junit, &flags.go_json, &flags.thresholds)
    {
        Ok(res) => res,
        Err(e) => {
            let _ = writeln!(err, "sw-dev-loop: {e}");
            return Ok(2);
        }
    };

    let known = match known_failures(&flags.thresholds) {
        Ok(n) => n,
        Err(e) => {
            let _ = writeln!(err, "sw-dev-loop: {e}");
            return Ok(1);
        }
    };

    let git_cancel = Arc::clone(&cancel);
    let mut git_cb = |git_args: &[&str]| git_output(git_args, &git_cancel);
    let read_cb = |name: &str| read_repo_file(root_path, name);
    let mut edit_cb = append_line(root_path, crate::smoke::FAMILY_FILE);
    let mut unedit_cb = remove_line(root_path, crate::smoke::FAMILY_FILE);
    let mut smoke_logs = Vec::<u8>::new();
    let smoke_cancel = Arc::clone(&cancel);
    let mut run_smoke = || {
        let mut runner = smoke_runner(root_path, &mut smoke_logs, Arc::clone(&smoke_cancel));
        runner()
    };

    let smoke_runs = if flags.smoke {
        usize::try_from(flags.runs).unwrap_or(usize::MAX)
    } else {
        0
    };

    let mut lines = {
        let mut deps = Deps {
            known: known as i64,
            lands: &flags.lands,
            suites: &suites,
            tracked: Some(&tracked),
            git: &mut git_cb,
            read: &read_cb,
            smoke: &mut run_smoke,
            edit: &mut edit_cb,
            unedit: &mut unedit_cb,
            log: err,
        };
        match measure(&mut deps, &flags.commit, &flags.reviews, smoke_runs) {
            Ok(l) => l,
            Err(e) => {
                let _ = err.write_all(&smoke_logs);
                let _ = writeln!(err, "sw-dev-loop: {e}");
                return Ok(1);
            }
        }
    };
    let _ = err.write_all(&smoke_logs);

    let earlier = if !flags.history.is_empty() {
        match read_lines(Path::new(&flags.history)) {
            Ok(h) => h,
            Err(e) => {
                let _ = writeln!(err, "sw-dev-loop: the history, so no change is shown: {e}");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    for line in &mut lines {
        *line = stamp(line.clone());
        let attempt = if line.attempt > 0 {
            format!(", run {}", line.attempt)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "dev-loop  {} = {} {} ({}, n={}{attempt}){}",
            line.key(),
            fmt_g(line.value),
            line.unit,
            line.stat,
            line.n,
            change_since(&earlier, line)
        );
    }

    if let Err(e) = append_lines(Path::new(&flags.scorecard_path), &lines) {
        let _ = writeln!(err, "sw-dev-loop: {e}");
        return Ok(1);
    }
    Ok(0)
}

/// Formats how a `devloop.tests.*` line moved since the newest earlier line of the same key.
pub(crate) fn change_since(history: &[Line], line: &Line) -> String {
    if !line.metric.starts_with("devloop.tests.") {
        return String::new();
    }
    let key = line.key();
    for h in history.iter().rev() {
        if h.key() == key {
            let date = h.at.to_zoned(TimeZone::UTC).date();
            return format!(
                ", {} since {} at {} on {date}",
                fmt_g_signed(line.value - h.value),
                fmt_g(h.value),
                h.commit
            );
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;
    use sw_scorecard::RUN_DEV_LOOP;

    use super::*;
    use crate::smoke::METRIC_SMOKE_NONE;
    use crate::test_support::end_time;
    use crate::testlines::{METRIC_LINES_GATES, METRIC_LINES_RUST};

    #[test]
    fn test_line_shows_its_change_since_the_history() {
        let at = end_time();
        let h = |n| SignedDuration::from_hours(n);
        let history = vec![
            Line {
                metric: METRIC_LINES_GATES.to_owned(),
                run: RUN_DEV_LOOP.to_owned(),
                value: 19000.0,
                commit: "aaaa1111".to_owned(),
                at: at - h(48),
                ..Line::default()
            },
            Line {
                metric: METRIC_LINES_GATES.to_owned(),
                run: RUN_DEV_LOOP.to_owned(),
                value: 18950.0,
                commit: "bbbb2222".to_owned(),
                at: at - h(24),
                ..Line::default()
            },
            Line {
                metric: METRIC_LINES_GATES.to_owned(),
                run: "other".to_owned(),
                value: 1.0,
                commit: "cccc3333".to_owned(),
                at,
                ..Line::default()
            },
            Line {
                metric: METRIC_SMOKE_NONE.to_owned(),
                run: RUN_DEV_LOOP.to_owned(),
                value: 900.0,
                commit: "bbbb2222".to_owned(),
                at,
                ..Line::default()
            },
        ];
        let now = Line {
            metric: METRIC_LINES_GATES.to_owned(),
            run: RUN_DEV_LOOP.to_owned(),
            value: 18934.0,
            ..Line::default()
        };
        assert_eq!(
            change_since(&history, &now),
            ", -16 since 18950 at bbbb2222 on 2026-11-15"
        );
        assert_eq!(
            change_since(
                &history,
                &Line {
                    metric: METRIC_LINES_RUST.to_owned(),
                    run: RUN_DEV_LOOP.to_owned(),
                    value: 5.0,
                    ..Line::default()
                }
            ),
            ""
        );
        assert_eq!(
            change_since(
                &history,
                &Line {
                    metric: METRIC_SMOKE_NONE.to_owned(),
                    run: RUN_DEV_LOOP.to_owned(),
                    value: 5.0,
                    ..Line::default()
                }
            ),
            ""
        );
        assert_eq!(change_since(&[], &now), "");
    }
}
