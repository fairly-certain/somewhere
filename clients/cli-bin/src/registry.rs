//! Static top-level command registry and lazy command builders.

use std::sync::OnceLock;

use clap::{Arg, Command};

/// How a static top-level command is built.
#[derive(Clone, Copy)]
pub(crate) enum TopLevelBuild {
    /// A dedicated command builder.
    Fn(fn() -> Command),
    /// A command owned by `cli-admin`'s legacy set.
    AdminLegacy(&'static str),
}

/// Which crate or special handler dispatches a static top-level command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TopLevelDispatch {
    Version,
    Completion,
    Update,
    Rollback,
    Dev,
    Admin,
    Internal,
    Workspace,
    Compute,
    AdminLeaf,
}

/// One canonical static top-level command, in root help order.
pub(crate) struct TopLevelCommand {
    pub(crate) name: &'static str,
    pub(crate) aliases: &'static [&'static str],
    pub(crate) build: TopLevelBuild,
    pub(crate) dispatch: TopLevelDispatch,
}

impl TopLevelCommand {
    pub(crate) fn build(&self) -> Command {
        match self.build {
            TopLevelBuild::Fn(build) => build(),
            TopLevelBuild::AdminLegacy(name) => admin_legacy_command(name),
        }
    }
}

static ADMIN_PLUMBING_COMMANDS: OnceLock<Vec<Command>> = OnceLock::new();
static ADMIN_LEGACY_COMMANDS: OnceLock<Vec<Command>> = OnceLock::new();
static COMPUTE_LEGACY_COMMANDS: OnceLock<Vec<Command>> = OnceLock::new();

fn cached_command(
    cache: &'static OnceLock<Vec<Command>>,
    source: fn() -> Vec<Command>,
    name: &'static str,
) -> Command {
    let commands = cache.get_or_init(source);
    commands
        .iter()
        .find(|cmd| cmd.get_name() == name)
        .unwrap_or_else(|| panic!("missing top-level command {name}"))
        .clone()
}

fn find_command_matching(commands: Vec<Command>, target: &str) -> Option<Command> {
    commands
        .into_iter()
        .find(|cmd| cmd.get_name() == target || cmd.get_all_aliases().any(|alias| alias == target))
}

fn admin_plumbing_command(name: &'static str) -> Command {
    cached_command(
        &ADMIN_PLUMBING_COMMANDS,
        sw_client_cli_admin::plumbing_commands,
        name,
    )
}

fn admin_legacy_command(name: &'static str) -> Command {
    cached_command(
        &ADMIN_LEGACY_COMMANDS,
        sw_client_cli_admin::legacy_commands,
        name,
    )
}

fn compute_legacy_command(name: &'static str) -> Command {
    cached_command(
        &COMPUTE_LEGACY_COMMANDS,
        sw_client_cli_compute::legacy_commands,
        name,
    )
}

fn build_provider() -> Command {
    find_command_matching(sw_client_cli_compute::core_commands(), "provider")
        .expect("cli-compute core command provider")
}

fn build_admin() -> Command {
    admin_plumbing_command("admin")
        .subcommand(compute_legacy_command("fleet").hide(false))
        .subcommand(sw_client_cli_updater::update_command().hide(false))
        .subcommand(sw_client_cli_updater::rollback_command().hide(false))
}

fn build_network() -> Command {
    admin_plumbing_command("network")
}

fn build_mobile() -> Command {
    find_command_matching(sw_client_cli_compute::plumbing_commands(), "mobile")
        .expect("cli-compute plumbing command mobile")
}

fn build_update_hidden() -> Command {
    sw_client_cli_updater::update_command().hide(true)
}

fn build_rollback_hidden() -> Command {
    sw_client_cli_updater::rollback_command().hide(true)
}

fn build_exec_hidden() -> Command {
    sw_client_cli_workspace::exec::command().hide(true)
}

fn build_dev_hidden() -> Command {
    sw_client_cli_workspace::dev::command()
        .subcommand(sw_client_cli_updater::dev_push_command())
        .subcommand(sw_client_cli_updater::dev_reset_command())
        .hide(true)
}

fn build_offload_hidden() -> Command {
    sw_client_cli_workspace::offload::command().hide(true)
}

fn build_transfer_hidden() -> Command {
    sw_client_cli_workspace::transfer_artifacts::transfer_command().hide(true)
}

fn build_artifacts_hidden() -> Command {
    sw_client_cli_workspace::transfer_artifacts::artifacts_command().hide(true)
}

fn build_machine() -> Command {
    compute_legacy_command("machine")
}

fn build_fleet() -> Command {
    compute_legacy_command("fleet")
}

fn build_compute() -> Command {
    compute_legacy_command("compute")
}

const NO_ALIASES: &[&str] = &[];

const fn top(
    name: &'static str,
    aliases: &'static [&'static str],
    build: TopLevelBuild,
    dispatch: TopLevelDispatch,
) -> TopLevelCommand {
    TopLevelCommand {
        name,
        aliases,
        build,
        dispatch,
    }
}

const fn ws(
    name: &'static str,
    aliases: &'static [&'static str],
    build: fn() -> Command,
) -> TopLevelCommand {
    top(
        name,
        aliases,
        TopLevelBuild::Fn(build),
        TopLevelDispatch::Workspace,
    )
}

const fn compute_cmd(
    name: &'static str,
    aliases: &'static [&'static str],
    build: fn() -> Command,
) -> TopLevelCommand {
    top(
        name,
        aliases,
        TopLevelBuild::Fn(build),
        TopLevelDispatch::Compute,
    )
}

const fn admin_leaf(name: &'static str) -> TopLevelCommand {
    top(
        name,
        NO_ALIASES,
        TopLevelBuild::AdminLegacy(name),
        TopLevelDispatch::AdminLeaf,
    )
}

/// The single canonical static top-level command registry, in root help order.
pub(crate) const TOP_LEVEL_COMMANDS: &[TopLevelCommand] = &[
    ws("init", NO_ALIASES, sw_client_cli_workspace::init::command),
    ws("up", NO_ALIASES, sw_client_cli_workspace::up::command),
    ws("down", NO_ALIASES, sw_client_cli_workspace::down::command),
    ws("status", &["ps"], sw_client_cli_workspace::status::command),
    ws("sh", &["ssh"], sw_client_cli_workspace::sh::command),
    ws("run", NO_ALIASES, sw_client_cli_workspace::run::command),
    ws("logs", NO_ALIASES, sw_client_cli_workspace::logs::command),
    ws("open", &["url"], sw_client_cli_workspace::open::command),
    ws("fs", NO_ALIASES, sw_client_cli_workspace::fs::command),
    ws(
        "context",
        NO_ALIASES,
        sw_client_cli_workspace::context_cmd::command,
    ),
    ws(
        "doctor",
        NO_ALIASES,
        sw_client_cli_workspace::doctor::command,
    ),
    compute_cmd("provider", NO_ALIASES, build_provider),
    top(
        "admin",
        NO_ALIASES,
        TopLevelBuild::Fn(build_admin),
        TopLevelDispatch::Admin,
    ),
    top(
        "network",
        NO_ALIASES,
        TopLevelBuild::Fn(build_network),
        TopLevelDispatch::AdminLeaf,
    ),
    compute_cmd("mobile", NO_ALIASES, build_mobile),
    ws(
        "fanout",
        NO_ALIASES,
        sw_client_cli_workspace::fanout::command,
    ),
    ws(
        "attach",
        NO_ALIASES,
        sw_client_cli_workspace::attach::command,
    ),
    top(
        "version",
        NO_ALIASES,
        TopLevelBuild::Fn(version_command),
        TopLevelDispatch::Version,
    ),
    top(
        "completion",
        NO_ALIASES,
        TopLevelBuild::Fn(completion_command),
        TopLevelDispatch::Completion,
    ),
    top(
        "internal",
        NO_ALIASES,
        TopLevelBuild::Fn(internal_command),
        TopLevelDispatch::Internal,
    ),
    top(
        "update",
        NO_ALIASES,
        TopLevelBuild::Fn(build_update_hidden),
        TopLevelDispatch::Update,
    ),
    top(
        "rollback",
        NO_ALIASES,
        TopLevelBuild::Fn(build_rollback_hidden),
        TopLevelDispatch::Rollback,
    ),
    ws(
        "connect",
        NO_ALIASES,
        sw_client_cli_workspace::legacy::connect_command,
    ),
    ws("exec", NO_ALIASES, build_exec_hidden),
    top(
        "dev",
        NO_ALIASES,
        TopLevelBuild::Fn(build_dev_hidden),
        TopLevelDispatch::Dev,
    ),
    ws("offload", NO_ALIASES, build_offload_hidden),
    ws(
        "readiness",
        NO_ALIASES,
        sw_client_cli_workspace::legacy::readiness_command,
    ),
    ws("transfer", &["transfers"], build_transfer_hidden),
    ws("artifacts", &["artifact"], build_artifacts_hidden),
    compute_cmd("machine", NO_ALIASES, build_machine),
    compute_cmd("fleet", &["ls"], build_fleet),
    compute_cmd("compute", NO_ALIASES, build_compute),
    admin_leaf("config"),
    admin_leaf("daemon"),
    admin_leaf("bundle"),
    admin_leaf("host"),
    admin_leaf("devices"),
    admin_leaf("seat"),
    admin_leaf("mcp"),
    admin_leaf("skills"),
    admin_leaf("operation"),
    admin_leaf("generations"),
    admin_leaf("ownership"),
    admin_leaf("claim"),
    admin_leaf("view"),
    admin_leaf("dashboard"),
    admin_leaf("access"),
    admin_leaf("accounts"),
    admin_leaf("aws"),
    admin_leaf("auth"),
    admin_leaf("secrets"),
    admin_leaf("ingress"),
    admin_leaf("pool"),
    admin_leaf("vpn"),
    admin_leaf("gateway"),
    admin_leaf("pipelines"),
    admin_leaf("agent"),
    admin_leaf("uninstall"),
];

/// Resolves a top-level name or alias to its canonical registry entry.
pub(crate) fn top_level_command_for(token: &str) -> Option<&'static TopLevelCommand> {
    TOP_LEVEL_COMMANDS
        .iter()
        .find(|spec| spec.name == token || spec.aliases.contains(&token))
}

pub(crate) fn version_command() -> Command {
    Command::new("version").about("Show Somewhere build and runtime identity")
}

fn completion_command() -> Command {
    Command::new("completion")
        .about("Generate shell completion")
        .arg(
            Arg::new("shell")
                .required(true)
                .value_name("SHELL")
                .help("Target shell: bash, zsh, or fish"),
        )
}

pub(crate) fn internal_command() -> Command {
    let mut cmd = Command::new("internal")
        .hide(true)
        .about("Internal release verification, host role, and code generation helpers")
        .subcommand_required(true)
        .arg_required_else_help(true);
    for sub in sw_client_cli_admin::internal_admin_subcommands() {
        cmd = cmd.subcommand(sub);
    }
    for sub in sw_client_cli_updater::internal_updater_commands() {
        cmd = cmd.subcommand(sub);
    }
    cmd
}
