//! Provider, machine, mobile, fleet, and compute CLI command groups.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod compute;
mod fleet;
mod helpers;
mod machine;
mod mobile;
mod provider;
mod stream;
#[cfg(test)]
mod test_mock;

use clap::Command;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::CliResult;

pub use crate::compute::{
    ComputeBrief, decode_compute_brief_rows, discover_local_manifest_summary,
    render_compute_brief_table, render_compute_brief_table_with_source,
};
pub use crate::machine::{
    UNKNOWN_MACHINE_USERNAME, default_machine_username, is_local_compute_provider,
    machine_username_from_bundle, resolve_machine_username,
};
pub use crate::provider::render_providers_view_table;

/// Returns the visible core command groups owned by this crate (`provider`).
pub fn core_commands() -> Vec<Command> {
    vec![provider::command()]
}

/// Returns the visible plumbing command groups owned by this crate (`mobile`).
pub fn plumbing_commands() -> Vec<Command> {
    vec![mobile::command()]
}

/// Returns the hidden legacy top-level command groups owned by this crate
/// (`machine`, `fleet`, `compute`).
pub fn legacy_commands() -> Vec<Command> {
    vec![
        machine::command().hide(true),
        fleet::command().hide(true),
        compute::command().hide(true),
    ]
}

/// Dispatches a command handled by this crate.
///
/// Returns `Ok(true)` when `cmd_name` belongs to this crate and ran, or `Ok(false)` when
/// another CLI crate owns `cmd_name`.
pub fn dispatch(
    ctx: &mut CliCtx<'_>,
    cmd_name: &str,
    matches: &clap::ArgMatches,
) -> CliResult<bool> {
    match cmd_name {
        "provider" => {
            provider::dispatch(ctx, matches)?;
            Ok(true)
        }
        "mobile" => {
            mobile::dispatch(ctx, matches)?;
            Ok(true)
        }
        "machine" => {
            machine::dispatch(ctx, matches)?;
            Ok(true)
        }
        "fleet" => {
            fleet::dispatch(ctx, matches)?;
            Ok(true)
        }
        "compute" => {
            compute::dispatch(ctx, matches)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_groups_expose_expected_names_and_visibility() {
        let core = core_commands();
        assert_eq!(core.len(), 1);
        assert_eq!(core[0].get_name(), "provider");
        assert!(!core[0].is_hide_set());

        let plumbing = plumbing_commands();
        assert_eq!(plumbing.len(), 1);
        assert_eq!(plumbing[0].get_name(), "mobile");
        assert!(!plumbing[0].is_hide_set());

        let legacy = legacy_commands();
        let names: Vec<&str> = legacy.iter().map(Command::get_name).collect();
        assert_eq!(names, vec!["machine", "fleet", "compute"]);
        assert!(legacy.iter().all(Command::is_hide_set));
    }

    #[test]
    fn dispatch_returns_false_for_unknown_command() {
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: Default::default(),
            daemon: Default::default(),
            runner: std::sync::Arc::new(sw_client_cli_core::process::ExecRunner),
            io: sw_client_cli_core::context::CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let matches = Command::new("other").get_matches_from(["other"]);
        assert!(!dispatch(&mut ctx, "other", &matches).expect("dispatch"));
    }
}
