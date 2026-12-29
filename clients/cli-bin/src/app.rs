//! Multicall root command assembly and top-level dispatch across domain CLI crates.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, Command};
use clap_complete::{Shell, generate};
use sw_client_cli_core::context::{
    CliCtx, CliIo, DaemonPaths, GlobalOptions, resolve_backend_name,
};
use sw_client_cli_core::error::{CliError, CliResult, TrackingWriter};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::CommandRunner;
use sw_client_cli_core::registry::{
    RegistryEntry, run_dynamic_capability, should_skip_registry_mount,
};
use sw_client_cli_core::role::Role;
use sw_client_cli_core::shorthand::rewrite_shorthand;
use sw_client_cli_core::usage::unknown_command_error;
use sw_client_cli_core::version;

use crate::errors::{
    collect_subcommand_names, convert_clap_error, emit_error, prescan_global_flags,
    resolve_output_format,
};
use crate::fast_path::{
    STATIC_TOP_LEVEL_NAMES, build_root_command_for, cli_version_str,
    extract_first_subcommand_token, static_bin_name, try_fast_version, write_version,
};
use crate::registry_mount::{
    collect_command_path, mount_dynamic_registry, resolve_startup_context, walk_subcommand_path,
};

pub(crate) fn build_root_shell(binary_name: &str) -> Command {
    let bin = static_bin_name(binary_name);
    let ver_str = cli_version_str();

    Command::new(bin)
        .about("Manage isolated development workspaces and remote compute")
        .version(ver_str)
        .disable_help_subcommand(false)
        .subcommand_negates_reqs(false)
        .arg(
            Arg::new("config")
                .long("config")
                .global(true)
                .value_name("FILE")
                .help("Explicit Somewhere configuration file"),
        )
        .arg(
            Arg::new("context")
                .long("context")
                .global(true)
                .value_name("NAME")
                .help("Workspace context name (overrides SOMEWHERE_CONTEXT and directory detection)"),
        )
        .arg(
            Arg::new("backend")
                .long("backend")
                .global(true)
                .value_name("BACKEND")
                .help("Machine provider: apple or firecracker (default: host detection)"),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .global(true)
                .value_name("FORMAT")
                .help("Output format: table|json|yaml|jsonl|quiet"),
        )
        .arg(
            Arg::new("quiet")
                .short('q')
                .long("quiet")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Suppress non-essential diagnostic banners and output"),
        )
        .arg(
            Arg::new("non-interactive")
                .long("non-interactive")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Never prompt on a terminal; fail fast with a structured approval or interaction error"),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Show detailed progress and diagnostics"),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Disable terminal colour"),
        )
}

/// Injectable runtime dependencies for [`run_app`].
pub(crate) struct AppDeps {
    /// Invoked binary name (`"sw"` or `"somewhere"`).
    pub(crate) binary_name: String,
    /// Resolved daemon socket, store, state dir, intents dir, and context.
    pub(crate) daemon: DaemonPaths,
    /// Current host vs guest role.
    pub(crate) role: Role,
    /// Process runner (`home(process)`).
    pub(crate) runner: Arc<dyn CommandRunner>,
    /// Whether to mount dynamic commands from `swd`'s registry View.
    pub(crate) mount_registry: bool,
    /// Optional explicit registry cache path (primarily for tests).
    pub(crate) registry_cache_path: Option<PathBuf>,
    /// Cooperative cancellation flag wired to signals in production.
    pub(crate) cancel: Arc<AtomicBool>,
    /// Working directory used for context directory-prefix matching.
    pub(crate) cwd: PathBuf,
    /// Home directory override (hermetic tests set a tempdir).
    pub(crate) home_dir: Option<PathBuf>,
    /// `SOMEWHERE_CONTEXT` value, when set.
    pub(crate) env_context: Option<String>,
    /// `SOMEWHERE_BACKEND` value, when set.
    pub(crate) env_backend: Option<String>,
}

/// Builds the complete multicall root [`Command`], optionally including dynamic registry commands.
pub(crate) fn build_root_command(binary_name: &str, dynamic_commands: Vec<Command>) -> Command {
    let mut root = build_root_shell(binary_name);

    for cmd in sw_client_cli_workspace::core_commands() {
        root = root.subcommand(cmd);
    }
    for cmd in sw_client_cli_compute::core_commands() {
        root = root.subcommand(cmd);
    }

    let mut compute_legacy = Vec::new();
    let mut admin_fleet: Option<Command> = None;
    for cmd in sw_client_cli_compute::legacy_commands() {
        if cmd.get_name() == "fleet" {
            admin_fleet = Some(cmd.clone().hide(false));
        }
        compute_legacy.push(cmd);
    }

    for mut cmd in sw_client_cli_admin::plumbing_commands() {
        if cmd.get_name() == "admin" {
            if let Some(fleet) = admin_fleet.take() {
                cmd = cmd.subcommand(fleet);
            }
            cmd = cmd
                .subcommand(sw_client_cli_updater::update_command().hide(false))
                .subcommand(sw_client_cli_updater::rollback_command().hide(false));
        }
        root = root.subcommand(cmd);
    }
    for cmd in sw_client_cli_compute::plumbing_commands() {
        root = root.subcommand(cmd);
    }
    for cmd in sw_client_cli_workspace::plumbing_commands() {
        root = root.subcommand(cmd);
    }

    root = root
        .subcommand(version_command())
        .subcommand(completion_command())
        .subcommand(internal_command())
        .subcommand(sw_client_cli_updater::update_command().hide(true))
        .subcommand(sw_client_cli_updater::rollback_command().hide(true));

    for mut cmd in sw_client_cli_workspace::legacy_commands() {
        if cmd.get_name() == "dev" {
            cmd = cmd
                .subcommand(sw_client_cli_updater::dev_push_command())
                .subcommand(sw_client_cli_updater::dev_reset_command());
        }
        root = root.subcommand(cmd);
    }
    for cmd in compute_legacy {
        root = root.subcommand(cmd);
    }
    for cmd in sw_client_cli_admin::legacy_commands() {
        root = root.subcommand(cmd);
    }
    for cmd in dynamic_commands {
        root = root.subcommand(cmd);
    }
    root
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

/// Runs a full CLI invocation and returns the process exit status.
pub(crate) fn run_app(mut deps: AppDeps, raw_args: &[String], io: CliIo<'_>) -> i32 {
    if matches!(raw_args, [flag] if flag == "--version" || flag == "-V") {
        let _ = writeln!(
            io.stdout,
            "{} {}",
            static_bin_name(&deps.binary_name),
            cli_version_str()
        );
        return 0;
    }

    let rewritten = rewrite_shorthand(raw_args);
    if let Some((output_raw, quiet)) = try_fast_version(&rewritten) {
        let mut tracker = TrackingWriter::new(io.stdout);
        let format = match resolve_output_format(&output_raw, quiet) {
            Ok(fmt) => fmt,
            Err(cli_err) => return emit_error(&mut tracker, io.stderr, None, &cli_err),
        };
        return match write_version(&mut tracker, &deps.binary_name, format) {
            Ok(()) => 0,
            Err(cli_err) => {
                let structured =
                    matches!(format, Format::Json | Format::Yaml | Format::Jsonl).then_some(format);
                emit_error(&mut tracker, io.stderr, structured, &cli_err)
            }
        };
    }

    let pre = prescan_global_flags(&rewritten);
    let skip_registry =
        !deps.mount_registry || should_skip_registry_mount(&rewritten, STATIC_TOP_LEVEL_NAMES);

    let (mut root, mut dynamic_map, startup_ctx) = if skip_registry {
        let cmd = extract_first_subcommand_token(&rewritten)
            .and_then(|first| build_root_command_for(&deps.binary_name, first))
            .unwrap_or_else(|| build_root_command(&deps.binary_name, Vec::new()));
        (cmd, BTreeMap::new(), None)
    } else {
        let startup_ctx = resolve_startup_context(
            pre.context.as_deref(),
            deps.env_context.as_deref(),
            pre.config.as_deref(),
            deps.home_dir.as_deref(),
            &deps.cwd,
        );
        deps.daemon.context_name = startup_ctx.clone();
        if let Some(explicit) = pre.context.as_deref().filter(|s| !s.trim().is_empty()) {
            deps.daemon.explicit_context = Some(explicit.trim().to_owned());
        }
        let base_root = build_root_command(&deps.binary_name, Vec::new());
        let (mounted, map) =
            mount_dynamic_registry(base_root, &deps.daemon, deps.registry_cache_path.as_deref());
        (mounted, map, Some(startup_ctx))
    };

    let mut argv = Vec::with_capacity(rewritten.len() + 1);
    argv.push(deps.binary_name.clone());
    argv.extend(rewritten.iter().cloned());

    let interactive = io.interactive_stdin;
    let stdin = io.stdin;
    let stdout = io.stdout;
    let stderr = io.stderr;

    let mut tracker = TrackingWriter::new(stdout);
    let mut matches = match root.clone().try_get_matches_from(&argv) {
        Ok(m) => m,
        Err(clap_err) => {
            if matches!(
                clap_err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = write!(tracker, "{clap_err}");
                return 0;
            }
            let cli_err = convert_clap_error(&root, &deps.binary_name, &rewritten, &clap_err);
            return emit_error(
                &mut tracker,
                stderr,
                pre.requested_structured_format(),
                &cli_err,
            );
        }
    };

    let output_flag = matches
        .get_one::<String>("output")
        .map(String::as_str)
        .unwrap_or("");
    let quiet = matches.get_flag("quiet");
    let format = match resolve_output_format(output_flag, quiet) {
        Ok(fmt) => fmt,
        Err(cli_err) => return emit_error(&mut tracker, stderr, None, &cli_err),
    };

    let config_path = matches
        .get_one::<String>("config")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let context_flag = matches
        .get_one::<String>("context")
        .filter(|s| !s.trim().is_empty())
        .cloned();
    let backend_flag = matches
        .get_one::<String>("backend")
        .filter(|s| !s.trim().is_empty())
        .cloned();

    let final_ctx = if let Some(prev) = startup_ctx.as_deref()
        && context_flag.as_deref()
            == pre
                .context
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        && config_path.as_deref() == pre.config.as_deref().filter(|p| !p.as_os_str().is_empty())
    {
        prev.to_owned()
    } else {
        resolve_startup_context(
            context_flag.as_deref(),
            deps.env_context.as_deref(),
            config_path.as_deref(),
            deps.home_dir.as_deref(),
            &deps.cwd,
        )
    };
    deps.daemon.context_name = final_ctx.clone();
    deps.daemon.explicit_context = context_flag.clone();

    if deps.mount_registry
        && !dynamic_map.is_empty()
        && startup_ctx.as_deref() != Some(final_ctx.as_str())
    {
        let fresh_base = build_root_command(&deps.binary_name, Vec::new());
        let (remounted, map) = mount_dynamic_registry(
            fresh_base,
            &deps.daemon,
            deps.registry_cache_path.as_deref(),
        );
        root = remounted;
        dynamic_map = map;
        matches = match root.clone().try_get_matches_from(&argv) {
            Ok(m) => m,
            Err(clap_err) => {
                if matches!(
                    clap_err.kind(),
                    ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
                ) {
                    let _ = write!(tracker, "{clap_err}");
                    return 0;
                }
                let cli_err = convert_clap_error(&root, &deps.binary_name, &rewritten, &clap_err);
                let structured =
                    matches!(format, Format::Json | Format::Yaml | Format::Jsonl).then_some(format);
                return emit_error(&mut tracker, stderr, structured, &cli_err);
            }
        };
    }

    let command_path = collect_command_path(&deps.binary_name, &matches);
    let resolved_backend = resolve_backend_name(
        backend_flag.as_deref().unwrap_or(""),
        "",
        deps.env_backend.as_deref(),
    );

    let opts = GlobalOptions {
        config_path,
        context_name: context_flag,
        backend: backend_flag.or(Some(resolved_backend)),
        output: format.as_str().to_owned(),
        format,
        verbose: matches.get_flag("verbose"),
        quiet,
        non_interactive: matches.get_flag("non-interactive"),
        no_color: matches.get_flag("no-color"),
        command_path,
        binary_name: deps.binary_name.clone(),
        role: deps.role,
        config_json: None,
    };

    let home_dir = deps.home_dir.clone();
    let result = {
        let mut ctx = CliCtx {
            opts,
            daemon: deps.daemon,
            runner: deps.runner,
            io: CliIo::new(stdin, &mut tracker, stderr).with_interactive_stdin(interactive),
            cancel: deps.cancel,
        };
        dispatch_root(
            &mut ctx,
            &mut root,
            &matches,
            &dynamic_map,
            home_dir.as_deref(),
        )
    };

    match result {
        Ok(()) => 0,
        Err(cli_err) => {
            let structured =
                matches!(format, Format::Json | Format::Yaml | Format::Jsonl).then_some(format);
            emit_error(&mut tracker, stderr, structured, &cli_err)
        }
    }
}

fn dispatch_root(
    ctx: &mut CliCtx<'_>,
    root: &mut Command,
    matches: &ArgMatches,
    dynamic_map: &BTreeMap<Vec<String>, RegistryEntry>,
    home_override: Option<&std::path::Path>,
) -> CliResult<()> {
    let Some((cmd_name, sub_m)) = matches.subcommand() else {
        if ctx.opts.format == Format::Quiet {
            return Ok(());
        }
        root.write_help(&mut ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
        writeln!(ctx.io.stdout).map_err(|e| CliError::new("SW_IO", e.to_string()))?;
        return Ok(());
    };

    // Dynamic leaves merged under static groups (e.g. `network verify` under `network`)
    // take precedence over the static group's catch-all dispatch; exact static commands are
    // never present in `dynamic_map`.
    let (dyn_path, leaf_matches) = walk_subcommand_path(cmd_name, sub_m);
    if let Some(entry) = dynamic_map.get(&dyn_path) {
        return run_dynamic_capability(ctx, entry, leaf_matches);
    }

    match cmd_name {
        "version" => run_version(ctx),
        "completion" => run_completion(ctx, root, sub_m),
        "update" => run_updater_with(ctx, sub_m, home_override, sw_client_cli_updater::run_update),
        "rollback" => run_updater_with(
            ctx,
            sub_m,
            home_override,
            sw_client_cli_updater::run_rollback,
        ),
        "dev" => match sub_m.subcommand() {
            Some(("push", s)) => {
                run_updater_with(ctx, s, home_override, sw_client_cli_updater::run_dev_push)
            }
            Some(("reset", s)) => {
                run_updater_with(ctx, s, home_override, sw_client_cli_updater::run_dev_reset)
            }
            _ => {
                let _ = sw_client_cli_workspace::dispatch(ctx, "dev", sub_m)?;
                Ok(())
            }
        },
        "admin" => match sub_m.subcommand() {
            Some(("update", s)) => {
                run_updater_with(ctx, s, home_override, sw_client_cli_updater::run_update)
            }
            Some(("rollback", s)) => {
                run_updater_with(ctx, s, home_override, sw_client_cli_updater::run_rollback)
            }
            Some(("fleet", s)) => {
                let _ = sw_client_cli_compute::dispatch(ctx, "fleet", s)?;
                Ok(())
            }
            _ => {
                let _ = sw_client_cli_admin::dispatch(ctx, "admin", sub_m)?;
                Ok(())
            }
        },
        "internal" => {
            if sw_client_cli_admin::dispatch(ctx, "internal", sub_m)? {
                return Ok(());
            }
            if let Some((sub_name, s)) = sub_m.subcommand() {
                let home = home_override
                    .map(PathBuf::from)
                    .unwrap_or_else(user_home_dir);
                if sw_client_cli_updater::run_internal_updater(sub_name, s, &home, ctx.io.stdout)? {
                    return Ok(());
                }
            }
            Err(CliError::new(
                "SW_UNKNOWN_COMMAND",
                "unknown internal subcommand",
            ))
        }
        other => {
            if sw_client_cli_workspace::dispatch(ctx, other, sub_m)? {
                return Ok(());
            }
            if sw_client_cli_compute::dispatch(ctx, other, sub_m)? {
                return Ok(());
            }
            if sw_client_cli_admin::dispatch(ctx, other, sub_m)? {
                return Ok(());
            }
            let candidates = collect_subcommand_names(root);
            Err(unknown_command_error(
                &ctx.opts.binary_name,
                other,
                &candidates,
            ))
        }
    }
}

fn user_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn run_updater_with<F>(
    ctx: &mut CliCtx<'_>,
    matches: &ArgMatches,
    home_override: Option<&std::path::Path>,
    f: F,
) -> CliResult<()>
where
    F: FnOnce(
        &ArgMatches,
        &sw_client_cli_updater::UpdaterOptions<'_>,
        Format,
        &mut dyn Write,
        &mut dyn Write,
    ) -> CliResult<()>,
{
    let home = home_override
        .map(PathBuf::from)
        .unwrap_or_else(user_home_dir);
    let info = version::current();
    let mut opts = sw_client_cli_updater::UpdaterOptions::new(&home, info.version);
    opts.daemon_socket = Some(ctx.daemon.socket.clone());
    opts.runner = Some(Arc::clone(&ctx.runner));
    if let Ok(resolved) =
        sw_client_cli_core::config::resolve(&sw_client_cli_core::config::Options {
            explicit_path: ctx.opts.config_path.as_deref(),
            global_path: None,
            home_dir: Some(&home),
            role: Some(ctx.opts.role),
            lookup_env: None,
        })
    {
        opts.allow_dev_signers = resolved.config.updates.allow_dev_signers;
        opts.default_channel = resolved.config.updates.channel.clone();
        opts.return_channel = resolved.config.updates.channel;
        opts.default_manifest_url = resolved.config.updates.manifest_url;
    }
    f(
        matches,
        &opts,
        ctx.opts.format,
        ctx.io.stdout,
        ctx.io.stderr,
    )
}

fn run_version(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    write_version(ctx.io.stdout, &ctx.opts.binary_name, ctx.opts.format)
}

fn run_completion(ctx: &mut CliCtx<'_>, root: &mut Command, matches: &ArgMatches) -> CliResult<()> {
    let raw_shell = matches
        .get_one::<String>("shell")
        .map(String::as_str)
        .unwrap_or("");
    let shell = match raw_shell {
        "bash" => Shell::Bash,
        "zsh" => Shell::Zsh,
        "fish" => Shell::Fish,
        other => {
            return Err(CliError::new(
                "SW_COMPLETION_SHELL_INVALID",
                format!("unsupported shell {other:?}; expected bash, zsh, or fish"),
            )
            .with_suggestions([format!("{} completion zsh", ctx.opts.binary_name)]));
        }
    };
    let bin_name = ctx.opts.binary_name.clone();
    generate(shell, root, bin_name, &mut ctx.io.stdout);
    Ok(())
}
