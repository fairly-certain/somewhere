//! Binary entrypoint for `sw-eval`.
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
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    let cancel = Arc::new(AtomicBool::new(false));
    if let Err(e) = sw_tools_core::signal::install_cancel_signals(Arc::clone(&cancel)) {
        let _ = writeln!(err, "sw-eval: install cancel signals: {e}");
        return ExitCode::from(1);
    }
    match sw_eval::cli::run_cli_with_cancel(&args, &mut out, &mut err, cancel) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            let _ = writeln!(err, "sw-eval: {e}");
            ExitCode::from(1)
        }
    }
}
