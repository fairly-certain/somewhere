//! `sw provider` core command group.

pub(crate) mod allowance;
pub(crate) mod conform;
pub(crate) mod feed;
pub(crate) mod format;
pub(crate) mod hash;
pub(crate) mod install;
pub(crate) mod install_fs;
pub(crate) mod list;
pub(crate) mod manage;
pub(crate) mod registry;
pub(crate) mod sign;

#[cfg(test)]
#[path = "conform_tests.rs"]
mod conform_tests;

#[cfg(test)]
#[path = "feed_tests.rs"]
mod feed_tests;

use clap::{ArgMatches, Command};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

pub use self::list::render_providers_view_table;

/// Builds the visible `sw provider` clap command tree.
pub(crate) fn command() -> Command {
    Command::new("provider")
        .about("Manage compute providers, pricing, quotas, benchmarks, and bundles")
        .subcommand(list::list_command())
        .subcommand(list::status_command())
        .subcommand(list::inspect_command())
        .subcommand(list::health_command())
        .subcommand(list::test_command())
        .subcommand(allowance::command())
        .subcommand(manage::add_command())
        .subcommand(manage::install_command())
        .subcommand(manage::remove_command())
        .subcommand(manage::enable_command())
        .subcommand(manage::disable_command())
        .subcommand(manage::setup_command())
        .subcommand(manage::bench_command())
        .subcommand(manage::new_command())
        .subcommand(manage::conform_command())
        .subcommand(registry::search_command())
        .subcommand(registry::outdated_command())
        .subcommand(registry::update_command())
        .subcommand(registry::rollback_command())
        .subcommand(registry::lock_command())
        .subcommand(sign::signer_command())
        .subcommand(sign::sign_command())
}

/// Dispatches `sw provider <subcommand>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("list", sub)) => list::cmd_list(
            ctx,
            sub.get_flag("refresh"),
            sub.get_flag("include-previous"),
        ),
        Some(("status", sub)) => list::cmd_status(ctx, sub),
        Some(("inspect", sub)) => list::cmd_inspect(ctx, sub),
        Some(("health", sub)) => list::cmd_health(ctx, sub),
        Some(("test", sub)) => list::cmd_test(ctx, sub),
        Some(("allowance", sub)) => allowance::dispatch(ctx, sub),
        Some(("add", sub)) => manage::cmd_add(ctx, sub),
        Some(("install", sub)) => install::cmd_install(ctx, sub),
        Some(("remove", sub)) => manage::cmd_remove(ctx, sub),
        Some(("enable", sub)) => manage::cmd_toggle(ctx, sub, true),
        Some(("disable", sub)) => manage::cmd_toggle(ctx, sub, false),
        Some(("setup", sub)) => manage::cmd_setup(ctx, sub),
        Some(("bench", sub)) => manage::cmd_bench(ctx, sub),
        Some(("new", sub)) => manage::cmd_new(ctx, sub),
        Some(("conform", sub)) => conform::cmd_conform(ctx, sub),
        Some(("search", sub)) => registry::cmd_search(ctx, sub),
        Some(("outdated", _)) => registry::cmd_outdated(ctx),
        Some(("update", sub)) => install::cmd_update(ctx, sub),
        Some(("rollback", sub)) => registry::cmd_rollback(ctx, sub),
        Some(("lock", _)) => registry::cmd_lock(ctx),
        Some(("signer", sub)) => sign::cmd_signer(ctx, sub),
        Some(("sign", sub)) => sign::cmd_sign(ctx, sub),
        None => list::cmd_list(ctx, false, false),
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown provider subcommand {other:?}"),
        )),
    }
}
