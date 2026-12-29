//! Binary entrypoint for `sw-checks`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::io::{self, Write as _};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cancel = Arc::new(AtomicBool::new(false));
    let _ = sw_tools_core::signal::install_cancel_signals(Arc::clone(&cancel));
    let mut stdin = io::stdin().lock();
    let mut out = io::stdout();
    let mut err = io::stderr();
    match sw_checks::cli::run_cli_with_cancel(&args, &mut stdin, &mut out, &mut err, cancel) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            let _ = writeln!(err, "sw-checks: {e}");
            ExitCode::from(1)
        }
    }
}
