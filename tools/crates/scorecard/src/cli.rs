//! Command-line entrypoint matching `tools/cmd/sw-scorecard/main.go`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use jiff::fmt::temporal::DateTimePrinter;

use crate::ScorecardError;
use crate::check::{check, missing, retry, stale};
use crate::known::{
    KNOWN_FAILURES_FILE, KnownFailures, findings_for, known_failures_beside, load_known_failures,
};
use crate::record::{
    Better, Cause, Status, Verdict, fmt_g, fmt_g_full, go_os, read_lines, throttle_notes,
};
use crate::thresholds::{Threshold, Thresholds, load_thresholds, write_thresholds};
use crate::tighten::ratchet;

const DEFAULT_THRESHOLDS: &str = "testdata/scorecard/thresholds.json";

struct CliFlags {
    thresholds: String,
    commit: String,
    complete: String,
    host: String,
    known_path: String,
    findings: String,
    scorecard_path: String,
}

/// Parses flags with Go's `flag.FlagSet` conventions (`-flag`/`--flag`, `=value`, stops at
/// first non-flag argument or `--`).
fn parse_flags(args: &[String], stderr: &mut dyn Write) -> Result<CliFlags, i32> {
    let mut flags = CliFlags {
        thresholds: DEFAULT_THRESHOLDS.to_owned(),
        commit: String::new(),
        complete: String::new(),
        host: go_os().to_owned(),
        known_path: String::new(),
        findings: String::new(),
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
        let target = match name {
            "thresholds" => &mut flags.thresholds,
            "commit" => &mut flags.commit,
            "complete" => &mut flags.complete,
            "host" => &mut flags.host,
            "known" => &mut flags.known_path,
            "findings" => &mut flags.findings,
            _ => {
                let _ = writeln!(stderr, "flag provided but not defined: -{name}");
                return Err(2);
            }
        };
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
        *target = value;
        i += 1;
    }

    if positional.len() != 1 {
        let _ = writeln!(stderr, "sw-scorecard: name one scorecard file");
        return Err(2);
    }
    flags.scorecard_path = positional.remove(0);
    Ok(flags)
}

/// Runs the `sw-scorecard` CLI (`check`, `retry`, or `ratchet`), returning the process exit
/// code (`0`, `1`, or `2`).
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, ScorecardError> {
    let Some((verb, rest)) = args.split_first() else {
        let _ = writeln!(
            err,
            "usage: sw-scorecard check|retry|ratchet|descriptor-counts [--thresholds FILE] SCORECARD"
        );
        return Ok(2);
    };

    if verb == "descriptor-counts" {
        return crate::descriptors::run_descriptor_counts(rest, out, err);
    }

    let mut flags = match parse_flags(rest, err) {
        Ok(f) => f,
        Err(code) => return Ok(code),
    };

    let th = match load_thresholds(Path::new(&flags.thresholds)) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "sw-scorecard: {e}");
            return Ok(2);
        }
    };
    let lines = match read_lines(Path::new(&flags.scorecard_path)) {
        Ok(l) => l,
        Err(e) => {
            let _ = writeln!(err, "sw-scorecard: {e}");
            return Ok(2);
        }
    };

    let mut known = KnownFailures::default();
    if verb == "check" || verb == "retry" {
        if flags.known_path.is_empty() {
            flags.known_path = known_failures_beside(Path::new(&flags.thresholds))
                .to_string_lossy()
                .into_owned();
        }
        if flags.findings.is_empty() {
            flags.findings = findings_for(Path::new(&flags.known_path))
                .to_string_lossy()
                .into_owned();
        }
        match load_known(
            Path::new(&flags.known_path),
            Path::new(&flags.findings),
            &th,
        ) {
            Ok(k) => known = k,
            Err(e) => {
                let _ = writeln!(out, "known-failures: {e}");
                // retry's 1 means "measure again"; a broken list is final, so 2 stops it.
                return Ok(if verb == "retry" { 2 } else { 1 });
            }
        }
    }

    match verb.as_str() {
        "check" => {
            let stale_lines = stale(&lines, &flags.commit);
            if !stale_lines.is_empty() {
                return Ok(run_stale_exact(
                    &stale_lines,
                    &flags.commit,
                    &flags.scorecard_path,
                    out,
                ));
            }
            let mut status = write_check(&th, &known, &lines, &flags.host, out);
            if !flags.complete.is_empty() {
                let missing_keys = missing(&th, &lines, &flags.complete);
                for key in &missing_keys {
                    let held = match known.metric(key) {
                        Some(e) => {
                            format!(", though {}'s known failure names it", e.finding)
                        }
                        None => String::new(),
                    };
                    let _ = writeln!(
                        out,
                        "missing   {key}: the run wrote no line for this threshold{held}"
                    );
                }
                if !missing_keys.is_empty() {
                    let _ = writeln!(
                        out,
                        "{} threshold(s) of run kind {} have no line; a measurement stopped writing",
                        missing_keys.len(),
                        flags.complete
                    );
                    status = 1;
                }
            }
            Ok(status)
        }
        "retry" => {
            let verdicts = known.apply(&check(&th, &lines, &flags.host));
            let again = retry(&verdicts);
            if again.is_empty() {
                return Ok(0);
            }
            for v in &again {
                let key = v.line.key();
                let _ = writeln!(
                    out,
                    "again     {key} = {} {} against {} {} within {}%{}{}",
                    fmt_g(v.line.value),
                    v.line.unit,
                    limit_word(v.threshold.better),
                    fmt_g(v.threshold.limit),
                    fmt_g(v.threshold.noise * 100.0),
                    whose(th.get(&key), v),
                    runs(v)
                );
            }
            let _ = writeln!(
                out,
                "{} quick latency line(s) missed their limit on their best run so far; the quick gate measures again",
                again.len()
            );
            Ok(1)
        }
        "ratchet" => {
            let (next, changes) = ratchet(&th, &lines, &flags.host);
            if changes.is_empty() {
                let _ = writeln!(out, "no limit moved");
                return Ok(0);
            }
            if let Err(e) = write_thresholds(Path::new(&flags.thresholds), &next) {
                let _ = writeln!(err, "sw-scorecard: {e}");
                return Ok(2);
            }
            for c in &changes {
                if !c.host.is_empty() {
                    let _ = writeln!(
                        out,
                        "{}, {}'s own limit: {} -> {}",
                        c.key,
                        c.host,
                        fmt_g(c.from),
                        fmt_g(c.to)
                    );
                } else {
                    let _ = writeln!(out, "{}: {} -> {}", c.key, fmt_g(c.from), fmt_g(c.to));
                }
            }
            Ok(0)
        }
        other => {
            let _ = writeln!(
                err,
                "sw-scorecard: unknown command {other:?}; use check, retry, ratchet or descriptor-counts"
            );
            Ok(2)
        }
    }
}

fn run_stale_exact(
    stale_lines: &[crate::record::Line],
    commit: &str,
    scorecard_path: &str,
    out: &mut dyn Write,
) -> i32 {
    for l in stale_lines {
        let at_rfc3339 = format_rfc3339(l.at);
        let _ = writeln!(
            out,
            "stale     {} = {} {}, measured at commit {:?} on {at_rfc3339}, not {commit}",
            l.key(),
            fmt_g(l.value),
            l.unit,
            l.commit
        );
    }
    let _ = writeln!(
        out,
        "{scorecard_path} holds {} line(s) this commit did not measure; start it again with make p7-quick, then add eval-quick",
        stale_lines.len()
    );
    1
}

fn format_rfc3339(ts: jiff::Timestamp) -> String {
    let whole = jiff::Timestamp::from_second(ts.as_second()).unwrap_or(ts);
    DateTimePrinter::new().timestamp_to_string(&whole)
}

fn load_known(
    path: &Path,
    findings: &Path,
    th: &Thresholds,
) -> Result<KnownFailures, ScorecardError> {
    let known = load_known_failures(path, findings)?;
    known.validate(th)?;
    Ok(known)
}

fn write_check(
    th: &Thresholds,
    known: &KnownFailures,
    lines: &[crate::record::Line],
    host: &str,
    out: &mut dyn Write,
) -> i32 {
    for note in throttle_notes(lines) {
        let _ = writeln!(out, "note      {note} (F174)");
    }
    let mut failed: BTreeMap<Cause, usize> = BTreeMap::new();
    let mut held = 0usize;

    for v in known.apply(&check(th, lines, host)) {
        let key = v.line.key();
        match v.status {
            Status::Untracked => {
                let _ = writeln!(
                    out,
                    "untracked {key} = {} {} ({}, n={})",
                    fmt_g(v.line.value),
                    v.line.unit,
                    v.line.stat,
                    v.line.n
                );
            }
            Status::Known => {
                held += 1;
                if let Some(k) = &v.known {
                    let _ = writeln!(
                        out,
                        "known     {}: {key} = {} {} against {} {} within {}%{}{}: {}",
                        k.finding,
                        fmt_g(v.line.value),
                        v.line.unit,
                        limit_word(v.threshold.better),
                        fmt_g(v.threshold.limit),
                        fmt_g(v.threshold.noise * 100.0),
                        whose(th.get(&key), &v),
                        runs(&v),
                        k.reason
                    );
                }
            }
            Status::Pass | Status::Fail => {
                let _ = writeln!(
                    out,
                    "{:<9} {key} = {} {} against {} {} within {}%{}{}{}{}",
                    v.status.as_str(),
                    fmt_g(v.line.value),
                    v.line.unit,
                    limit_word(v.threshold.better),
                    fmt_g(v.threshold.limit),
                    fmt_g(v.threshold.noise * 100.0),
                    whose(th.get(&key), &v),
                    runs(&v),
                    ram_disk(&v),
                    fixed(&v)
                );
                if v.status == Status::Fail
                    && let Some(cause) = v.cause
                {
                    *failed.entry(cause).or_insert(0) += 1;
                }
            }
        }
    }

    if held > 0 {
        let _ = writeln!(
            out,
            "{held} known failure(s) recorded and not failed, each held by its open finding in {KNOWN_FAILURES_FILE}"
        );
    }
    if let Some(&n) = failed.get(&Cause::WorseThanKnown)
        && n > 0
    {
        let _ = writeln!(
            out,
            "{n} known failure(s) are worse than their entry's at_most in {KNOWN_FAILURES_FILE}"
        );
    }
    if let Some(&n) = failed.get(&Cause::MeetsLimit)
        && n > 0
    {
        let _ = writeln!(
            out,
            "{n} known failure(s) now meet their limit; remove each entry from {KNOWN_FAILURES_FILE}"
        );
    }
    if let Some(&n) = failed.get(&Cause::PastLimit)
        && n > 0
    {
        let _ = writeln!(out, "{n} metric(s) regressed past their limit");
    }
    if let Some(&n) = failed.get(&Cause::OnRAMDisk)
        && n > 0
    {
        let _ = writeln!(
            out,
            "{n} latency line(s) were measured with the stores on a RAM disk, where a commit's sync costs nothing; measure on a disk (F173)"
        );
    }
    if failed.is_empty() { 0 } else { 1 }
}

fn whose(t: Option<&Threshold>, v: &Verdict) -> String {
    let Some(t) = t else {
        return String::new();
    };
    if !v.host.is_empty() {
        let finding = t
            .hosts
            .get(&v.host)
            .map(|h| h.finding.as_str())
            .unwrap_or("");
        return format!(", {}'s own limit ({finding})", v.host);
    }
    if t.hosts.is_empty() {
        return String::new();
    }
    let hosts: Vec<&str> = t.hosts.keys().map(String::as_str).collect();
    if hosts.len() == 1 {
        return format!(", the shared limit ({} has its own)", hosts[0]);
    }
    let prefix = hosts[..hosts.len() - 1].join(", ");
    let last = hosts[hosts.len() - 1];
    format!(", the shared limit ({prefix} and {last} have their own)")
}

fn runs(v: &Verdict) -> String {
    if v.runs.len() < 2 {
        return String::new();
    }
    let values: Vec<String> = v.runs.iter().copied().map(fmt_g_full).collect();
    format!(", the best of {} runs: {}", v.runs.len(), values.join(", "))
}

fn fixed(v: &Verdict) -> String {
    let Some(k) = &v.known else {
        return String::new();
    };
    match v.cause {
        Some(Cause::MeetsLimit) => format!(
            ": it meets its limit, so remove the entry {} ({}) from {KNOWN_FAILURES_FILE}",
            k.id, k.finding
        ),
        Some(Cause::WorseThanKnown) => format!(
            ": worse than the known failure {}, which holds at most {}",
            k.finding,
            fmt_g(k.at_most.unwrap_or(0.0))
        ),
        Some(Cause::PastLimit | Cause::OnRAMDisk) | None => String::new(),
    }
}

fn ram_disk(v: &Verdict) -> String {
    if v.cause != Some(Cause::OnRAMDisk) {
        return String::new();
    }
    format!(
        ": the stores were on {}, a RAM disk, and the limit was taken on a disk",
        v.line.stores
    )
}

fn limit_word(b: Better) -> &'static str {
    match b {
        Better::Higher => "at least",
        Better::Lower => "at most",
    }
}
