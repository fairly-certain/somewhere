//! CLI entrypoint (`sw-lane`) matching `tools/cmd/sw-lane/main.go`.

use std::io::Write;
use std::path::PathBuf;

use serde::Serialize;
use sw_tools_core::time::now_utc;

use crate::LaneError;
use crate::check::{CheckRequest, CheckResult, check_repo, skip_check};
use crate::gitsafe::git_run;
use crate::grant::{
    Caller, Grant, GrantRequest, grant_file, read_grants, revoke_grants, write_grant,
};
use crate::map::embedded;
use crate::newpath::quote_ascii;

const USAGE: &str = "usage: forge-lane check [-C DIR] [--range BASE..HEAD --lane LANE [--exception GLOBS]] [--json] | skip [-C DIR] | show PATH [PATH] | grant [-C DIR] (--branch BRANCH --head SHA [--owner OWNER] PATH... | --from-refusal ID) | grants [-C DIR] --branch BRANCH | revoke [-C DIR] --branch BRANCH";

const PASSED: i32 = 0;
const REFUSED: i32 = 1;
const MISUSE: i32 = 2;
const UNJUDGED: i32 = 3;

#[derive(Serialize)]
struct Judgement<'a> {
    passed: bool,
    lane: &'a str,
    refused: Vec<&'a str>,
    unowned: Vec<&'a str>,
    ratchet: &'a [String],
    map: &'a [String],
    needs: &'a [crate::check::Need],
}

/// Runs the `sw-lane` CLI entrypoint with arguments and writers.
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, LaneError> {
    Ok(run_cli_with_env(
        args,
        &|k| std::env::var(k).unwrap_or_default(),
        out,
        err,
    ))
}

/// Runs the `sw-lane` CLI with an injectable environment lookup (for tests).
pub(crate) fn run_cli_with_env(
    args: &[String],
    getenv: &dyn Fn(&str) -> String,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let map = match embedded() {
        Ok(m) => m,
        Err(e) => {
            let _ = writeln!(err, "sw-lane: {e}");
            return UNJUDGED;
        }
    };
    let Some(cmd) = args.first().map(String::as_str) else {
        let _ = writeln!(err, "{USAGE}");
        return MISUSE;
    };
    let rest = &args[1..];
    match cmd {
        "show" => run_show(&map, rest, out, err),
        "check" | "skip" => run_check_or_skip(cmd, map, rest, getenv, out, err),
        "grant" | "grants" | "revoke" => run_grant_cmd(cmd, rest, getenv, out, err),
        _ => {
            let _ = writeln!(err, "{USAGE}");
            MISUSE
        }
    }
}

fn run_show(
    map: &crate::map::Map,
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if args.is_empty() {
        let _ = writeln!(err, "{USAGE}");
        return MISUSE;
    }
    let mut rows: Vec<(&str, String, String)> = Vec::with_capacity(args.len());
    let mut status = PASSED;
    for path in args {
        match map.owner(path) {
            Ok((owner, rule)) => {
                rows.push((
                    path.as_str(),
                    owner.to_owned(),
                    format!("({})", rule.pattern),
                ));
            }
            Err(e) => {
                let _ = writeln!(err, "sw-lane: {e}");
                status = UNJUDGED;
            }
        }
    }
    let w1 = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    let w2 = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
    for (p, o, pat) in rows {
        let _ = writeln!(out, "{p:<w1$}  {o:<w2$}  {pat}");
    }
    status
}

fn run_check_or_skip(
    cmd: &str,
    map: crate::map::Map,
    args: &[String],
    getenv: &dyn Fn(&str) -> String,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let mut dir = String::from(".");
    let mut span = String::new();
    let mut name = String::new();
    let mut exception = String::new();
    let mut as_json = false;
    let mut i = 0;
    let mut positional = Vec::new();
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            positional.extend_from_slice(&args[i + 1..]);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            positional.extend_from_slice(&args[i..]);
            break;
        }
        let stripped = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or(arg);
        let (flag, inline_val) = match stripped.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (stripped, None),
        };
        let next_val = |idx: &mut usize| -> Result<String, ()> {
            if let Some(v) = inline_val {
                return Ok(v.to_owned());
            }
            if *idx + 1 >= args.len() {
                return Err(());
            }
            *idx += 1;
            Ok(args[*idx].clone())
        };
        match flag {
            "C" => match next_val(&mut i) {
                Ok(v) => dir = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -C\n{USAGE}");
                    return MISUSE;
                }
            },
            "range" => match next_val(&mut i) {
                Ok(v) => span = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -range\n{USAGE}");
                    return MISUSE;
                }
            },
            "lane" => match next_val(&mut i) {
                Ok(v) => name = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -lane\n{USAGE}");
                    return MISUSE;
                }
            },
            "exception" => match next_val(&mut i) {
                Ok(v) => exception = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -exception\n{USAGE}");
                    return MISUSE;
                }
            },
            "json" => match inline_val {
                None | Some("true") | Some("1") => as_json = true,
                Some("false") | Some("0") => as_json = false,
                Some(v) => {
                    let _ = writeln!(err, "invalid boolean value {v:?} for -json\n{USAGE}");
                    return MISUSE;
                }
            },
            _ => {
                let _ = writeln!(err, "flag provided but not defined: -{flag}\n{USAGE}");
                return MISUSE;
            }
        }
        i += 1;
    }

    let bad_combo = !positional.is_empty()
        || (cmd == "skip"
            && (!span.is_empty() || !name.is_empty() || !exception.is_empty() || as_json))
        || (span.is_empty() != name.is_empty())
        || (!exception.is_empty() && span.is_empty());
    if bad_combo {
        let _ = writeln!(err, "{USAGE}");
        return MISUSE;
    }

    let mut req = CheckRequest {
        dir: PathBuf::from(dir),
        env_lane: getenv("SOMEWHERE_AGENT_LANE"),
        exception: getenv("SOMEWHERE_LANE_EXCEPTION"),
        range: span.clone(),
        lane: name,
        map,
        now: now_utc(),
    };
    if !span.is_empty() {
        req.env_lane.clear();
        req.exception = exception;
    }

    if cmd == "skip" {
        return match skip_check(&req) {
            Ok((lane, logged)) => {
                if !lane.is_empty() {
                    let _ = writeln!(
                        err,
                        "lane: skipped by SOMEWHERE_HOOK_SKIP in the {lane} lane; the skip is recorded in {logged}"
                    );
                }
                PASSED
            }
            Err(e) => {
                let _ = writeln!(err, "sw-lane: {e}");
                UNJUDGED
            }
        };
    }

    match check_repo(&req) {
        Ok(result) => {
            result.report(err);
            if as_json && let Err(e) = write_json(out, &result) {
                let _ = writeln!(err, "sw-lane: {e}");
                return UNJUDGED;
            }
            if result.passed() { PASSED } else { REFUSED }
        }
        Err(e) => {
            let _ = writeln!(err, "sw-lane: {e}");
            if as_json {
                let obj = serde_json::json!({ "passed": false, "error": e.to_string() });
                let _ = writeln!(out, "{obj}");
            }
            if matches!(e, LaneError::Usage(_)) {
                MISUSE
            } else {
                UNJUDGED
            }
        }
    }
}

fn write_json(out: &mut dyn Write, result: &CheckResult) -> Result<(), LaneError> {
    let mut refused = Vec::new();
    let mut unowned = Vec::new();
    for r in &result.refused {
        if r.owner.is_empty() {
            unowned.push(r.path.as_str());
        } else {
            refused.push(r.path.as_str());
        }
    }
    let j = Judgement {
        passed: result.passed(),
        lane: &result.lane,
        refused,
        unowned,
        ratchet: &result.ratchet,
        map: &result.map_refused,
        needs: &result.needs,
    };
    let line = serde_json::to_vec(&j)
        .map_err(|e| LaneError::Message(format!("marshal judgement: {e}")))?;
    out.write_all(&line)
        .and_then(|()| out.write_all(b"\n"))
        .map_err(|e| LaneError::Message(format!("write judgement: {e}")))
}

fn run_grant_cmd(
    cmd: &str,
    args: &[String],
    getenv: &dyn Fn(&str) -> String,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let mut dir = String::from(".");
    let mut branch = getenv("SOMEWHERE_LANE_GRANT_BRANCH");
    let mut owner = getenv("SOMEWHERE_LANE_GRANT_OWNER");
    let mut refusal = getenv("SOMEWHERE_LANE_GRANT_REFUSAL");
    let mut head = getenv("SOMEWHERE_LANE_GRANT_HEAD");
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            paths.extend_from_slice(&args[i + 1..]);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            paths.extend_from_slice(&args[i..]);
            break;
        }
        let stripped = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or(arg);
        let (flag, inline_val) = match stripped.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (stripped, None),
        };
        let next_val = |idx: &mut usize| -> Result<String, ()> {
            if let Some(v) = inline_val {
                return Ok(v.to_owned());
            }
            if *idx + 1 >= args.len() {
                return Err(());
            }
            *idx += 1;
            Ok(args[*idx].clone())
        };
        match flag {
            "C" => match next_val(&mut i) {
                Ok(v) => dir = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -C\n{USAGE}");
                    return MISUSE;
                }
            },
            "branch" => match next_val(&mut i) {
                Ok(v) => branch = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -branch\n{USAGE}");
                    return MISUSE;
                }
            },
            "owner" => match next_val(&mut i) {
                Ok(v) => owner = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -owner\n{USAGE}");
                    return MISUSE;
                }
            },
            "from-refusal" => match next_val(&mut i) {
                Ok(v) => refusal = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -from-refusal\n{USAGE}");
                    return MISUSE;
                }
            },
            "head" => match next_val(&mut i) {
                Ok(v) => head = v,
                Err(()) => {
                    let _ = writeln!(err, "flag needs an argument: -head\n{USAGE}");
                    return MISUSE;
                }
            },
            _ => {
                let _ = writeln!(err, "flag provided but not defined: -{flag}\n{USAGE}");
                return MISUSE;
            }
        }
        i += 1;
    }

    if paths.is_empty() {
        paths = getenv("SOMEWHERE_LANE_GRANT_PATHS")
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
    }
    let bad = (cmd == "grant"
        && refusal.is_empty()
        && (branch.is_empty() || head.is_empty() || paths.is_empty()))
        || (cmd != "grant"
            && (branch.is_empty()
                || !paths.is_empty()
                || !owner.is_empty()
                || !refusal.is_empty()
                || !head.is_empty()));
    if bad {
        let _ = writeln!(err, "{USAGE}");
        return MISUSE;
    }

    let req = GrantRequest {
        dir: PathBuf::from(&dir),
        caller: current_caller(getenv),
        branch: if refusal.is_empty() {
            branch.clone()
        } else {
            String::new()
        },
        owner,
        paths,
        refusal,
        head,
        now: now_utc(),
    };

    let fail = |e: LaneError, err: &mut dyn Write| -> i32 {
        let _ = writeln!(err, "sw-lane: {e}");
        if matches!(e, LaneError::Usage(_)) {
            MISUSE
        } else {
            UNJUDGED
        }
    };

    match cmd {
        "grant" => {
            let mut show = |g: &Grant, changes: &[crate::grant::Change]| {
                let short_base: String = g.base.chars().take(12).collect();
                let _ = writeln!(
                    out,
                    "granting {} at {} (merge base with main {short_base}):",
                    quote_ascii(&g.branch),
                    g.head
                );
                for c in changes {
                    let _ = writeln!(
                        out,
                        "  {}: {}, {}",
                        quote_ascii(&c.path),
                        quote_ascii(&c.kind),
                        c.entry
                    );
                }
                for n in &g.needs {
                    let _ = writeln!(
                        out,
                        "  the pattern {} for the owner {}",
                        quote_ascii(&n.path),
                        quote_ascii(&n.owner)
                    );
                }
            };
            match write_grant(&req, Some(&mut show)) {
                Ok((g, file)) => {
                    let short_head: String = g.head.chars().take(12).collect();
                    let _ = writeln!(
                        out,
                        "granted {} at {short_head}, recorded in {}",
                        quote_ascii(&g.branch),
                        file.display()
                    );
                    PASSED
                }
                Err(e) => fail(e, err),
            }
        }
        "revoke" => match revoke_grants(&req) {
            Ok(file) => {
                let _ = writeln!(
                    out,
                    "revoked the grants of {branch:?}; recorded in {}",
                    file.display()
                );
                PASSED
            }
            Err(e) => fail(e, err),
        },
        _ => {
            let common = match git_run(
                &req.dir,
                &["rev-parse", "--path-format=absolute", "--git-common-dir"],
            ) {
                Ok(c) => c,
                Err(e) => return fail(e, err),
            };
            let grants = match read_grants(&grant_file(&PathBuf::from(common)), &branch) {
                Ok(g) => g,
                Err(e) => return fail(e, err),
            };
            for g in grants {
                let short_head: String = g.head.chars().take(12).collect();
                let _ = writeln!(
                    out,
                    "{} at {short_head}, from {}:",
                    g.time,
                    quote_ascii(&g.by.cwd)
                );
                for p in &g.paths {
                    let _ = writeln!(out, "  {}", quote_ascii(p));
                }
                for n in &g.needs {
                    let _ = writeln!(
                        out,
                        "  {} for the owner {}",
                        quote_ascii(&n.path),
                        quote_ascii(&n.owner)
                    );
                }
            }
            PASSED
        }
    }
}

fn current_caller(getenv: &dyn Fn(&str) -> String) -> Caller {
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let parent = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| {
            let after_comm = stat.rsplit_once(')')?.1;
            let ppid = after_comm.split_whitespace().nth(1)?;
            std::fs::read_to_string(format!("/proc/{ppid}/comm"))
                .ok()
                .map(|s| s.trim().to_owned())
        })
        .unwrap_or_default();
    Caller {
        cwd,
        env_lane: getenv("SOMEWHERE_AGENT_LANE"),
        terminal,
        parent,
    }
}
