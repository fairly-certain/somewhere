//! CLI argument parsing and subcommand dispatch for `sw-land`.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::LandError;
use crate::harness_build::{checkout_keys, harness_run, populate_harness};
use crate::queue::Queue;
use crate::state::Tier;

const USAGE: &str = "usage: sw-land land|check [--tier smoke|targeted] [--no-harness] BRANCH | harness -- COMMAND [ARG...] | harness-key | harness-populate [REV]";

/// Runs the `sw-land` CLI with arguments after argv[0].
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, LandError> {
    run_cli_with_cancel(args, out, err, None)
}

/// Runs the `sw-land` CLI with an optional cooperative cancellation flag.
pub fn run_cli_with_cancel(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<i32, LandError> {
    let Some(first) = args.first().map(String::as_str) else {
        let _ = writeln!(err, "{USAGE}");
        return Ok(2);
    };
    let dir = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(err, "sw-land: {e}");
            return Ok(1);
        }
    };
    match first {
        "land" | "check" => run_queue_cmd(&dir, args, out, err, cancel),
        "harness" => {
            if args.len() < 3 || args[1] != "--" {
                let _ = writeln!(err, "{USAGE}");
                return Ok(2);
            }
            if let Err(e) = harness_run(&dir, &args[2..], out, err, cancel.as_ref()) {
                let _ = writeln!(err, "sw-land: {e}");
                return Ok(1);
            }
            Ok(0)
        }
        "harness-key" => {
            if args.len() != 1 {
                let _ = writeln!(err, "{USAGE}");
                return Ok(2);
            }
            let (working, head) = match checkout_keys(&dir) {
                Ok(keys) => keys,
                Err(e) => {
                    let _ = writeln!(err, "sw-land: {e}");
                    return Ok(1);
                }
            };
            let _ = writeln!(
                out,
                "working tree binary {} tests {}\nHEAD         binary {} tests {}",
                working.binary.hex, working.tests.hex, head.binary.hex, head.tests.hex
            );
            Ok(0)
        }
        "harness-populate" => {
            if args.len() > 2 {
                let _ = writeln!(err, "{USAGE}");
                return Ok(2);
            }
            let rev = args.get(1).map_or("HEAD", String::as_str);
            if let Err(e) = populate_harness(&dir, rev, out, cancel.as_ref()) {
                let _ = writeln!(err, "sw-land: {e}");
                return Ok(1);
            }
            Ok(0)
        }
        _ => {
            let _ = writeln!(err, "{USAGE}");
            Ok(2)
        }
    }
}

fn run_queue_cmd(
    dir: &Path,
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<i32, LandError> {
    let is_land = args[0] == "land";
    let mut tier_name = Tier::Smoke.as_str().to_owned();
    let mut no_harness = false;
    let mut positional = Vec::new();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        } else if arg == "--tier" || arg == "-tier" {
            let Some(val) = args.get(i + 1) else {
                let _ = writeln!(err, "flag needs an argument: {arg}\n{USAGE}");
                return Ok(2);
            };
            tier_name = val.clone();
            i += 2;
        } else if let Some(val) = arg
            .strip_prefix("--tier=")
            .or_else(|| arg.strip_prefix("-tier="))
        {
            tier_name = val.to_owned();
            i += 1;
        } else if is_land && (arg == "--no-harness" || arg == "-no-harness") {
            no_harness = true;
            i += 1;
        } else if arg == "-h" || arg == "--help" {
            let _ = writeln!(err, "{USAGE}");
            return Ok(2);
        } else if arg.starts_with('-') && arg != "-" {
            let _ = writeln!(err, "flag provided but not defined: {arg}\n{USAGE}");
            return Ok(2);
        } else {
            positional.push(arg.to_owned());
            i += 1;
        }
    }

    let tier = match Tier::parse(&tier_name) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "{e}\n{USAGE}");
            return Ok(2);
        }
    };
    if positional.len() != 1 || positional[0].is_empty() {
        let _ = writeln!(err, "{USAGE}");
        return Ok(2);
    }
    let branch = &positional[0];
    let prune_hook = |repo_dir: &Path| -> Result<String, LandError> {
        let env = sw_worktree::Env::host(repo_dir);
        let opts = sw_worktree::PruneOptions::defaults(sw_tools_core::time::now_utc());
        let mut sink = std::io::sink();
        let res = sw_worktree::prune(&env, &opts, &mut sink)
            .map_err(|e| LandError::Message(format!("prune caches: {e}")))?;
        Ok(res.summary())
    };
    let mut q = Queue::new(dir.to_path_buf(), out);
    q.cancel = cancel;
    if std::env::var("SOMEWHERE_LAND_PRUNE").as_deref() != Ok("0") {
        q.prune = Some(&prune_hook);
    }
    if no_harness {
        q.harness = None;
    }
    let res = if is_land {
        q.land(branch, tier)
    } else {
        q.check(branch, tier)
    };
    if let Err(e) = res {
        let _ = writeln!(err, "sw-land: {e}");
        return Ok(1);
    }
    Ok(0)
}
