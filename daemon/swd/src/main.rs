//! `forged`, the shipped daemon.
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
use swd::serve::{Shipped, run};

fn main() -> ExitCode {
    swd::configure_allocator();
    let flags = match swd::flags::parse(std::env::args_os().skip(1), false) {
        Ok(flags) => flags,
        Err(error) => return fail(&error),
    };
    if flags.serve_artifacts {
        let address = flags.address.as_deref().unwrap_or("");
        let port = flags.port.unwrap_or(swd::artifacts::PORT);
        let network = flags.network.as_deref().unwrap_or("");
        let root = flags.root.unwrap_or_default();
        return match swd::artifacts::server::run(address, port, network, root) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(&error),
        };
    }
    if flags.serve_apple_proxy {
        swd::web_proxy::retire();
        return ExitCode::SUCCESS;
    }
    match run(&flags, &Shipped) {
        Ok(Exit::GaveWay | Exit::Stopped) => ExitCode::SUCCESS,
        Ok(Exit::Failed(why)) => fail(&swd::SwdError::Failed(why)),
        Err(error) => fail(&error),
    }
}

/// Writes the failure to standard error, where the init system's journal keeps it.
fn fail(error: &swd::SwdError) -> ExitCode {
    tracing::error!(reason = %error.reason(), "{error}");
    let _ = writeln!(std::io::stderr().lock(), "swd: {error}");
    ExitCode::FAILURE
}
