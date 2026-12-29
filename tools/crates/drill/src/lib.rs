//! Service-boundary drill (`boundary-drill`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod awake;
pub mod client;
pub mod judge;
mod judge_spans;
pub mod launchd;
pub mod log;
pub mod paths;
pub mod report;
mod sha256;
pub mod take;
pub mod types;

use std::fs;
use std::io::Write;

pub use crate::awake::awake;
pub use crate::client::Client;
pub use crate::judge::{away_of, dues_of, judge, launchd_rows, passed, spans_of, unread};
pub use crate::launchd::{LAUNCHD_LABEL, parse_disabled, parse_print, plist_socket, read_launchd};
pub use crate::log::{log_since, parse_log};
pub use crate::paths::Paths;
pub use crate::report::{away_for, evidence, instructions, table};
pub use crate::take::{after, before, recurring, take};
pub use crate::types::{
    Agent, Away, COMPACT_CAPABILITY, Case, Entry, Identity, Launchd, Load, LogLine, Observation,
    PROMPT, Pending, Position, Read, Row, Snapshot, Step, Verdict, WAIT_CAPABILITY, WAIT_KEY,
    new_wait_key, parse_cursor,
};

const USAGE: &str = "usage: boundary-drill [-home DIR] before|after sleep|logout|restart\n       boundary-drill judge OBSERVATION.json";

/// Error returned by `boundary-drill`.
#[derive(Debug, thiserror::Error)]
pub enum DrillError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Non-2xx response from the daemon socket.
    #[error("{message}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Formatted refusal message.
        message: String,
    },
    /// Daemon event stream emitted `resnapshot` because the cursor aged out.
    #[error("the daemon's feed no longer holds the journal after that cursor")]
    NotRetained,
    /// Drill observation or judgment error.
    #[error("{0}")]
    Message(String),
}

/// Runs the `boundary-drill` CLI entrypoint.
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, DrillError> {
    let mut home = std::env::var("HOME").unwrap_or_default();
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            for rest in &args[i + 1..] {
                positional.push(rest);
            }
            break;
        }
        if arg == "-h" || arg == "-help" || arg == "--help" {
            let _ = writeln!(err, "{USAGE}");
            return Ok(2);
        }
        if let Some(val) = arg
            .strip_prefix("--home=")
            .or_else(|| arg.strip_prefix("-home="))
        {
            home = val.to_owned();
        } else if arg == "--home" || arg == "-home" {
            let Some(next) = args.get(i + 1) else {
                let _ = writeln!(err, "{USAGE}");
                return Ok(2);
            };
            home = next.clone();
            i += 1;
        } else if arg.starts_with('-') && arg != "-" {
            let _ = writeln!(err, "unknown flag: {arg}\n{USAGE}");
            return Ok(2);
        } else {
            positional.push(arg);
        }
        i += 1;
    }

    if positional.len() != 2 {
        let _ = writeln!(err, "{USAGE}");
        return Ok(2);
    }

    let cmd = positional[0];
    let target = positional[1];
    if cmd == "judge" {
        let data = match fs::read(target) {
            Ok(d) => d,
            Err(e) => {
                let _ = writeln!(err, "{e}");
                return Ok(1);
            }
        };
        let obs: Observation = match serde_json::from_slice(&data) {
            Ok(o) => o,
            Err(e) => {
                let _ = writeln!(err, "{e}");
                return Ok(1);
            }
        };
        let rows = judge(&obs);
        let _ = writeln!(out, "{}", table(&rows));
        if !passed(&rows) {
            let _ = writeln!(out, "Verdict: FAIL.");
            return Ok(1);
        }
        let _ = writeln!(out, "Verdict: pass.");
        return Ok(0);
    }

    let case = match Case::parse(target) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return Ok(2);
        }
    };
    let paths = Paths::of(home);
    match cmd {
        "before" => match before(&paths, case, out) {
            Ok(_) => Ok(0),
            Err(e) => {
                let _ = writeln!(err, "{e}");
                Ok(1)
            }
        },
        "after" => match after(&paths, case, out) {
            Ok((_, rows)) => Ok(if passed(&rows) { 0 } else { 1 }),
            Err(e) => {
                let _ = writeln!(err, "{e}");
                Ok(1)
            }
        },
        _ => {
            let _ = writeln!(err, "{USAGE}");
            Ok(2)
        }
    }
}

#[cfg(test)]
mod tests;
