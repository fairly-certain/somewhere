//! Workspace, execution, filesystem, logs, fanout, offload, context, and doctor commands.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod attach;
pub mod context_cmd;
pub mod dev;
mod dev_gc;
mod dev_plan;
pub mod dev_state;
pub mod dev_sync;
pub mod doctor;
pub mod down;
mod down_guard;
pub mod exec;
pub mod fanout;
pub mod fs;
pub mod fs_ops;
pub mod fs_sync;
mod helpers;
pub mod init;
pub mod init_docker;
pub mod legacy;
pub mod logs;
pub mod offload;
pub mod open;
pub mod run;
pub mod sh;
pub mod status;
pub mod transfer_artifacts;
pub mod up;
mod up_helpers;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_dev;
#[cfg(test)]
mod tests_schemas;
#[cfg(test)]
mod tests_status;

use clap::{ArgMatches, Command};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::CliResult;

/// Visible core workspace commands: `init`, `up`, `down`, `status`, `sh`, `run`, `logs`, `open`,
/// `fs`, `context`, `doctor`.
pub fn core_commands() -> Vec<Command> {
    vec![
        init::command(),
        up::command(),
        down::command(),
        status::command(),
        sh::command(),
        run::command(),
        logs::command(),
        open::command(),
        fs::command(),
        context_cmd::command(),
        doctor::command(),
    ]
}

/// Visible plumbing commands owned by this crate: `fanout`, `attach`.
pub fn plumbing_commands() -> Vec<Command> {
    vec![fanout::command(), attach::command()]
}

/// Hidden legacy commands owned by this crate: `connect`, `exec`, `env`, `dev`, `offload`,
/// `readiness`, `transfer`, `artifacts`.
pub fn legacy_commands() -> Vec<Command> {
    vec![
        legacy::connect_command(),
        exec::command(),
        legacy::env_command(),
        dev::command(),
        offload::command(),
        legacy::readiness_command(),
        transfer_artifacts::transfer_command().hide(true),
        transfer_artifacts::artifacts_command().hide(true),
    ]
}

/// Dispatches any command owned by `sw-client-cli-workspace`.
///
/// Returns `Ok(true)` when handled, or `Ok(false)` when `cmd_name` belongs to another crate.
pub fn dispatch(ctx: &mut CliCtx<'_>, cmd_name: &str, matches: &ArgMatches) -> CliResult<bool> {
    match cmd_name {
        "init" => init::run(ctx, matches)?,
        "up" => up::run(ctx, matches)?,
        "down" => down::run(ctx, matches)?,
        "status" | "ps" => status::run(ctx, matches)?,
        "sh" | "ssh" => sh::run(ctx, matches)?,
        "run" => run::run(ctx, matches)?,
        "logs" => logs::run(ctx, matches)?,
        "open" | "url" => open::run(ctx, matches)?,
        "fs" => fs::run(ctx, matches)?,
        "context" => context_cmd::run(ctx, matches)?,
        "doctor" => doctor::run(ctx, matches)?,
        "fanout" => fanout::run(ctx, matches)?,
        "attach" => attach::run(ctx, matches)?,
        "connect" => legacy::run_connect(ctx, matches)?,
        "exec" => exec::run(ctx, matches)?,
        "env" => legacy::run_env(ctx, matches)?,
        "dev" => dev::run(ctx, matches)?,
        "offload" => offload::run(ctx, matches)?,
        "readiness" => legacy::run_readiness(ctx, matches)?,
        "transfer" | "transfers" => transfer_artifacts::run_transfer(ctx, matches)?,
        "artifacts" | "artifact" => transfer_artifacts::run_artifacts(ctx, matches)?,
        _ => return Ok(false),
    }
    Ok(true)
}
