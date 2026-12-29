//! CLI entrypoint (`sw-register`) matching `tools/cmd/sw-register/main.go`.

use std::io::Write;
use std::path::PathBuf;

use sw_tools_core::process::{CommandSpec, run_stdout};
use sw_tools_core::time::now_utc;

use crate::RegisterError;
use crate::allocate::{new_finding, new_log};
use crate::exceptions::exceptions;
use crate::lint::lint_excepting;
use crate::migrate::{migrate, prepare};
use crate::types::{DEFAULT_ROOT, FINDINGS, LOG, generate, stale, write_indexes};

const USAGE: &str = "usage: sw-register migrate [--prepare] | generate | check | lint [--base REF] | new-finding --section SLUG | new-log --slice SLICE, each with [--root DIR]";

/// Runs the `sw-register` CLI entrypoint.
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, RegisterError> {
    let Some(cmd) = args.first().map(String::as_str) else {
        let _ = writeln!(err, "sw-register: {USAGE}");
        return Ok(2);
    };
    if !matches!(
        cmd,
        "migrate" | "generate" | "check" | "lint" | "new-finding" | "new-log"
    ) {
        let _ = writeln!(err, "sw-register: {USAGE}");
        return Ok(2);
    }
    let mut root = String::new();
    let mut do_prepare = false;
    let mut base = String::new();
    let mut section = String::new();
    let mut slice = String::new();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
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
            "root" => match next_val(&mut i) {
                Ok(v) => root = v,
                Err(()) => {
                    let _ = writeln!(err, "sw-register: flag needs an argument: -root\n{USAGE}");
                    return Ok(2);
                }
            },
            "prepare" => match inline_val {
                None | Some("true") | Some("1") => do_prepare = true,
                Some("false") | Some("0") => do_prepare = false,
                Some(v) => {
                    let _ = writeln!(
                        err,
                        "sw-register: invalid boolean value {v:?} for -prepare\n{USAGE}"
                    );
                    return Ok(2);
                }
            },
            "base" => match next_val(&mut i) {
                Ok(v) => base = v,
                Err(()) => {
                    let _ = writeln!(err, "sw-register: flag needs an argument: -base\n{USAGE}");
                    return Ok(2);
                }
            },
            "section" => match next_val(&mut i) {
                Ok(v) => section = v,
                Err(()) => {
                    let _ = writeln!(
                        err,
                        "sw-register: flag needs an argument: -section\n{USAGE}"
                    );
                    return Ok(2);
                }
            },
            "slice" => match next_val(&mut i) {
                Ok(v) => slice = v,
                Err(()) => {
                    let _ = writeln!(err, "sw-register: flag needs an argument: -slice\n{USAGE}");
                    return Ok(2);
                }
            },
            _ => {
                let _ = writeln!(
                    err,
                    "sw-register: flag provided but not defined: -{flag}\n{USAGE}"
                );
                return Ok(2);
            }
        }
        i += 1;
    }

    let root_path = if root.is_empty() {
        let top = match run_stdout(&CommandSpec::new("git").args(["rev-parse", "--show-toplevel"]))
        {
            Ok(t) => t,
            Err(e) => {
                let _ = writeln!(err, "sw-register: not in a checkout; pass --root: {e}");
                return Ok(1);
            }
        };
        PathBuf::from(top).join(DEFAULT_ROOT)
    } else {
        PathBuf::from(root)
    };

    let not_migrated = |out: &mut dyn Write| -> Result<i32, RegisterError> {
        let _ = writeln!(
            out,
            "sw-register: the registers are not migrated yet (no {}/ or {}/ in {}); nothing to do",
            FINDINGS.folder,
            LOG.folder,
            root_path.display()
        );
        Ok(0)
    };

    match cmd {
        "migrate" => {
            if do_prepare {
                let changes = prepare(&root_path)?;
                for c in &changes {
                    let _ = writeln!(out, "{c}");
                }
                let _ = writeln!(
                    out,
                    "sw-register: prepared, {} changes; review and commit them, then run migrate",
                    changes.len()
                );
                Ok(0)
            } else {
                let done = migrate(&root_path)?;
                for m in done {
                    let _ = writeln!(
                        out,
                        "sw-register: {}: {} rows, {} entries in {}/, {} generated",
                        m.kind.name, m.rows, m.entries, m.kind.folder, m.kind.index
                    );
                }
                Ok(0)
            }
        }
        "generate" => match generate(&root_path) {
            Ok(indexes) => {
                write_indexes(&root_path, &indexes)?;
                let _ = writeln!(out, "sw-register: generated {} indexes", indexes.len());
                Ok(0)
            }
            Err(RegisterError::NotMigrated) => not_migrated(out),
            Err(e) => Err(e),
        },
        "check" => match stale(&root_path) {
            Ok(list) => {
                if !list.is_empty() {
                    for s in list {
                        let _ = writeln!(out, "{s}");
                    }
                    let _ = writeln!(
                        err,
                        "sw-register: an index is stale: make registers-generate writes it"
                    );
                    Ok(1)
                } else {
                    let _ = writeln!(out, "sw-register: the indexes match their entries");
                    Ok(0)
                }
            }
            Err(RegisterError::NotMigrated) => not_migrated(out),
            Err(e) => Err(e),
        },
        "lint" => {
            let excs = exceptions()?;
            match lint_excepting(&root_path, &base, &excs) {
                Ok((problems, excepted)) => {
                    if !problems.is_empty() {
                        let count = problems.len();
                        for p in problems {
                            let _ = writeln!(out, "{p}");
                        }
                        let _ = writeln!(err, "sw-register: {count} problems in the registers");
                        Ok(1)
                    } else {
                        for e in excepted {
                            let _ = writeln!(out, "{e}");
                        }
                        let _ = writeln!(out, "sw-register: the entries the change touches pass");
                        Ok(0)
                    }
                }
                Err(RegisterError::NotMigrated) => not_migrated(out),
                Err(e) => Err(e),
            }
        }
        "new-finding" => {
            let (id, path) = new_finding(&root_path, &section)?;
            let _ = writeln!(out, "{id} {}", path.display());
            Ok(0)
        }
        "new-log" => {
            let (id, path) = new_log(&root_path, &slice, now_utc())?;
            let _ = writeln!(out, "{id} {}", path.display());
            Ok(0)
        }
        _ => {
            let _ = writeln!(err, "sw-register: {USAGE}");
            Ok(2)
        }
    }
}
