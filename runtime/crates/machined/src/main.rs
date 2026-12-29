//! Standalone Linux host runtime service and administration CLI (`sw-machined`).
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

mod cli;
mod cmd_tree;
mod cmd_tree_base;
mod cmd_tree_runtime;
mod dispatch_base;
mod dispatch_internal;
mod dispatch_runtime;
mod dispatch_storage;
mod guest_cli;
mod guest_stream;
mod output;
mod role;
mod verify_bin;

#[cfg(test)]
mod tests;

use std::io::Write as _;
use std::process::ExitCode;

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

fn main() -> ExitCode {
    init_tracing();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Never hold stdin/stdout/stderr locks across cli::run: `internal machined` emits
    // tracing events to stderr on Tokio workers and would deadlock on stderr.lock().
    match cli::run(args, std::io::stdin(), std::io::stdout(), std::io::stderr()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.quiet {
                let mut out = std::io::stderr().lock();
                let _ = writeln!(out, "{:#}", err.source);
            }
            ExitCode::from(err.exit_code)
        }
    }
}
