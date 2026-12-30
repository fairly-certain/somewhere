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

/// Exit status for invalid or missing CLI flags or configuration (`EX_CONFIG` in
/// `sysexits(3)`), matched by `RestartPreventExitStatus=78` in host systemd units.
const EX_CONFIG: u8 = 78;

fn exit_code_for(error: &swd::SwdError) -> ExitCode {
    match error {
        swd::SwdError::Flags(_) | swd::SwdError::Config { .. } => ExitCode::from(EX_CONFIG),
        _ => ExitCode::FAILURE,
    }
}

/// Writes the failure to standard error, where the init system's journal keeps it.
fn fail(error: &swd::SwdError) -> ExitCode {
    tracing::error!(reason = %error.reason(), "{error}");
    let _ = writeln!(std::io::stderr().lock(), "swd: {error}");
    exit_code_for(error)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn invalid_config_and_flags_exit_with_ex_config_78() {
        let ex_config = ExitCode::from(EX_CONFIG);
        let flag_err =
            swd::flags::parse([std::ffi::OsString::from("--serve-mirror")], false).unwrap_err();
        assert_eq!(exit_code_for(&flag_err), ex_config);

        for (address, network, root) in [
            ("", "172.31.240.0/24", Path::new("/tmp/artifacts")),
            ("172.31.240.1", "", Path::new("/tmp/artifacts")),
            ("172.31.240.1", "172.31.240.0/24", Path::new("")),
            ("172.31.240.1", "172.31.240.0/24", Path::new("relative")),
            ("not-an-ip", "172.31.240.0/24", Path::new("/tmp/artifacts")),
            ("172.31.240.1", "not-a-cidr", Path::new("/tmp/artifacts")),
        ] {
            let err = swd::artifacts::server::validate_config(address, network, root).unwrap_err();
            assert_eq!(
                exit_code_for(&err),
                ex_config,
                "expected EX_CONFIG (78) for ({address:?}, {network:?}, {root:?}), got {err:?}"
            );
        }

        assert_eq!(
            exit_code_for(&swd::SwdError::Failed("runtime failure".into())),
            ExitCode::FAILURE
        );
    }
}
