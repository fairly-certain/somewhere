//! `forged-harness`: `forged` with the fake kind, a manual clock and a control socket, for
//! the gate suites in `cli/internal/gates`. No dist build enables the `harness` feature.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::io::Write as _;
use std::process::ExitCode;

use sw_core::Exit;
use swd::harness::Harness;
use swd::serve::{Paths, run};

fn main() -> ExitCode {
    let flags = match swd::flags::parse(std::env::args_os().skip(1), true) {
        Ok(flags) => flags,
        Err(error) => return fail(&error),
    };
    let paths = match Paths::of(&flags) {
        Ok(paths) => paths,
        Err(error) => return fail(&error),
    };
    match run(&flags, &Harness::new(paths.store, &paths.config)) {
        Ok(Exit::GaveWay | Exit::Stopped) => ExitCode::SUCCESS,
        Ok(Exit::Failed(why)) => fail(&swd::SwdError::Failed(why)),
        Err(error) => fail(&error),
    }
}

fn fail(error: &swd::SwdError) -> ExitCode {
    tracing::error!(reason = %error.reason(), "{error}");
    let _ = writeln!(std::io::stderr().lock(), "swd-harness: {error}");
    ExitCode::FAILURE
}
