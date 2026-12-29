//! Binary entrypoint for `sw-dev-loop`.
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
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    match sw_dev_loop::run_cli_with_cancel(&args, &mut out, &mut err, cancel) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            let _ = writeln!(err, "sw-dev-loop: {e}");
            ExitCode::from(1)
        }
    }
}
