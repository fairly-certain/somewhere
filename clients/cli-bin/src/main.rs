//! Multicall `somewhere` / `sw` CLI entrypoint.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod app;
mod errors;
mod fast_path;
mod registry_mount;
#[cfg(test)]
mod tests;

use std::io::{self, IsTerminal};
use std::process::ExitCode;
use std::sync::Arc;

use sw_client_cli_core::context::{CliIo, DaemonPaths, resolve_binary_name};
use sw_client_cli_core::process::{ExecRunner, install_cancel_signals};
use sw_client_cli_core::role::current as current_role;

use crate::app::{AppDeps, run_app};

fn main() -> ExitCode {
    let raw_argv: Vec<String> = std::env::args().collect();
    let binary_name = resolve_binary_name(raw_argv.first().map(String::as_str), "somewhere");
    let raw_args: Vec<String> = raw_argv.into_iter().skip(1).collect();

    let deps = AppDeps {
        binary_name,
        daemon: DaemonPaths::from_env(),
        role: current_role(),
        runner: Arc::new(ExecRunner),
        mount_registry: true,
        registry_cache_path: None,
        cancel: install_cancel_signals(),
        cwd: std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
        home_dir: std::env::var_os("HOME").map(std::path::PathBuf::from),
        env_context: std::env::var("SOMEWHERE_CONTEXT").ok(),
        env_backend: std::env::var("SOMEWHERE_BACKEND").ok(),
    };

    let mut stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let interactive_stdin = stdin.is_terminal();
    let io_handles =
        CliIo::new(&mut stdin, &mut stdout, &mut stderr).with_interactive_stdin(interactive_stdin);

    let code = run_app(deps, &raw_args, io_handles);
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}
