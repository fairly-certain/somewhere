//! Go `flag.FlagSet`-compatible flag parsing and CLI formatting helpers.

use std::io::Write;

use crate::WorktreeError;
use crate::worktree::GIB;

pub(crate) const USAGE: &str = "usage: sw-worktree add --lane LANE --name NAME [--adopt BRANCH] [--remote] [--min-free-gb N] [--reserve-gb N] | remove [--force] LANE-NAME | list [--json] | prune [--dry-run] [--legacy --older-than DAYS] [--target-budget-gb N] [--primary-target-budget-gb N] [--total-target-budget-gb N] [--incremental-days N] [--go-cache-budget-gb N] [--go-mod-cache-budget-gb N] [--docker-volumes=false] | sccache-setup [--dry-run] | sccache-unset [--dry-run] | sccache-check";

/// Parses flags with Go `flag.FlagSet` semantics and verifies exact positional argument count.
pub(crate) fn parse_flags(
    subcmd: &str,
    args: &[String],
    expected_positional: usize,
    mut handle: impl FnMut(&str, FlagValue<'_>) -> Result<bool, WorktreeError>,
) -> Result<Vec<String>, WorktreeError> {
    let mut i = 0;
    let mut positionals = Vec::new();
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            positionals.extend_from_slice(&args[i + 1..]);
            break;
        }
        if !arg.starts_with('-') || arg.len() < 2 {
            positionals.extend_from_slice(&args[i..]);
            break;
        }
        let stripped = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or(arg);
        let (name, inline_val) = match stripped.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (stripped, None),
        };
        let consumes_next = inline_val.is_none() && i + 1 < args.len();
        let mut consumed = false;
        let flag_val = match inline_val {
            Some(v) => FlagValue::Inline(v),
            None => FlagValue::Track {
                next: args.get(i + 1).map(String::as_str),
                consumed: &mut consumed,
            },
        };
        let known = handle(name, flag_val)
            .map_err(|e| WorktreeError::Message(format!("{subcmd}: {e}; {USAGE}")))?;
        if !known {
            return Err(WorktreeError::Message(format!(
                "{subcmd}: flag provided but not defined: -{name}; {USAGE}"
            )));
        }
        if consumes_next && consumed {
            i += 2;
        } else {
            i += 1;
        }
    }
    if positionals.len() != expected_positional {
        return Err(WorktreeError::Message(format!(
            "{subcmd} takes {expected_positional} arguments after its flags; {USAGE}"
        )));
    }
    Ok(positionals)
}

pub(crate) enum FlagValue<'a> {
    Inline(&'a str),
    Track {
        next: Option<&'a str>,
        consumed: &'a mut bool,
    },
}

pub(crate) fn take_value(flag: &str, val: FlagValue<'_>) -> Result<String, WorktreeError> {
    match val {
        FlagValue::Inline(v) => Ok(v.to_owned()),
        FlagValue::Track {
            next: Some(v),
            consumed,
        } => {
            *consumed = true;
            Ok(v.to_owned())
        }
        FlagValue::Track { next: None, .. } => Err(WorktreeError::Message(format!(
            "flag needs an argument: -{flag}"
        ))),
    }
}

pub(crate) fn parse_bool_flag(val: FlagValue<'_>) -> Result<bool, WorktreeError> {
    match val {
        FlagValue::Inline(v) => match v {
            "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
            "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
            _ => Err(WorktreeError::Message(format!(
                "invalid boolean value {v:?}"
            ))),
        },
        FlagValue::Track { .. } => Ok(true),
    }
}

pub(crate) fn parse_u64_flag(flag: &str, val: FlagValue<'_>) -> Result<u64, WorktreeError> {
    let raw = take_value(flag, val)?;
    raw.parse::<u64>()
        .map_err(|_| WorktreeError::Message(format!("invalid value {raw:?} for flag -{flag}")))
}

pub(crate) fn parse_i64_flag(flag: &str, val: FlagValue<'_>) -> Result<i64, WorktreeError> {
    let raw = take_value(flag, val)?;
    raw.parse::<i64>()
        .map_err(|_| WorktreeError::Message(format!("invalid value {raw:?} for flag -{flag}")))
}

pub(crate) fn dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Formats a byte count in GiB with one decimal place.
pub(crate) fn gib(n: i64) -> String {
    format!("{:.1} GiB", (n as f64) / (GIB as f64))
}

/// Formats a byte count in the largest binary unit that keeps it at or over 1.
pub(crate) fn size(n: i64) -> String {
    const UNIT: f64 = 1024.0;
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    let mut suffix = "";
    for s in ["KiB", "MiB", "GiB", "TiB"] {
        if value < UNIT {
            break;
        }
        value /= UNIT;
        suffix = s;
    }
    format!("{value:.1} {suffix}")
}

/// Formats rows aligned like Go `text/tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)`.
pub(crate) fn write_tab_table(out: &mut dyn Write, rows: &[Vec<String>]) {
    let ncols = rows.iter().map(Vec::len).max().unwrap_or(0);
    if ncols == 0 {
        return;
    }
    let mut widths = vec![0usize; ncols];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i + 1 < ncols {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let _ = write!(out, "{cell}");
            if i + 1 < row.len() {
                let pad = widths[i].saturating_sub(cell.chars().count()) + 2;
                for _ in 0..pad {
                    let _ = write!(out, " ");
                }
            }
        }
        let _ = writeln!(out);
    }
}
