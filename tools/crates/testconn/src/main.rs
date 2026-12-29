//! Binary entrypoint for `sw-testconn`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::io::{self, Write as _};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut err = io::stderr();
    if !args.is_empty() {
        let _ = writeln!(
            err,
            "sw-testconn takes no arguments: swd starts it and speaks to it on stdin and stdout"
        );
        return ExitCode::from(2);
    }
    let mut stdin = io::stdin().lock();
    let stdout = Box::new(io::stdout());
    match sw_testconn::run_stdio(&mut stdin, stdout, &mut err) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(err, "sw-testconn: {e}");
            ExitCode::from(1)
        }
    }
}
