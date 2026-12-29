//! Zero-clap version fast paths and lazy single-command clap tree assembly.

use std::io::Write;
use std::sync::OnceLock;

use clap::Command;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::version;

use crate::app::{build_root_shell, internal_command, version_command};

/// Every static top-level command name and alias (verified against `build_root_command` in tests).
pub(crate) const STATIC_TOP_LEVEL_NAMES: &[&str] = &[
    "access",
    "accounts",
    "admin",
    "agent",
    "artifact",
    "artifacts",
    "attach",
    "auth",
    "aws",
    "bundle",
    "claim",
    "completion",
    "compute",
    "config",
    "connect",
    "context",
    "daemon",
    "dashboard",
    "dev",
    "devices",
    "doctor",
    "down",
    "env",
    "exec",
    "fanout",
    "fleet",
    "fs",
    "gateway",
    "generations",
    "help",
    "host",
    "ingress",
    "init",
    "internal",
    "logs",
    "ls",
    "machine",
    "mcp",
    "mobile",
    "network",
    "offload",
    "open",
    "operation",
    "ownership",
    "pipelines",
    "pool",
    "provider",
    "ps",
    "readiness",
    "rollback",
    "run",
    "seat",
    "secrets",
    "sh",
    "skills",
    "ssh",
    "status",
    "transfer",
    "transfers",
    "uninstall",
    "up",
    "update",
    "url",
    "version",
    "view",
    "vpn",
];

/// Returns the canonical static binary name for clap and `--version`.
pub(crate) fn static_bin_name(binary_name: &str) -> &'static str {
    match binary_name {
        "somewhere" => "somewhere",
        _ => "sw",
    }
}

/// Returns the compiled CLI version string cached in a [`OnceLock`] (no `Box::leak`).
pub(crate) fn cli_version_str() -> &'static str {
    static VER: OnceLock<String> = OnceLock::new();
    VER.get_or_init(|| version::current().version).as_str()
}

/// Writes the `version` subcommand output in the requested [`Format`].
pub(crate) fn write_version(
    out: &mut dyn Write,
    binary_name: &str,
    format: Format,
) -> CliResult<()> {
    let info = version::current();
    match format {
        Format::Json | Format::Yaml | Format::Jsonl => encode(out, format, &info),
        Format::Quiet => {
            writeln!(out, "{}", info.version).map_err(|e| CliError::new("SW_IO", e.to_string()))
        }
        Format::Table => writeln!(
            out,
            "{} {} (commit: {}, built: {}, {}/{}, {})",
            binary_name,
            info.version,
            info.commit,
            info.build_date,
            info.os,
            info.arch,
            info.go_version
        )
        .map_err(|e| CliError::new("SW_IO", e.to_string())),
    }
}

fn find_command_matching(commands: Vec<Command>, target: &str) -> Option<Command> {
    commands
        .into_iter()
        .find(|cmd| cmd.get_name() == target || cmd.get_all_aliases().any(|alias| alias == target))
}

/// Builds a minimal root [`Command`] containing only the single targeted static subcommand,
/// avoiding constructing the entire multicall tree on hot invocations. Returns `None` for
/// `"help"`, `"completion"`, and unknown targets so callers fall back to `build_root_command`.
pub(crate) fn build_root_command_for(binary_name: &str, target: &str) -> Option<Command> {
    let single = match target {
        "help" | "completion" => return None,
        "version" => version_command(),
        "internal" => internal_command(),
        "update" => sw_client_cli_updater::update_command().hide(true),
        "rollback" => sw_client_cli_updater::rollback_command().hide(true),
        "dev" => sw_client_cli_workspace::dev::command()
            .subcommand(sw_client_cli_updater::dev_push_command())
            .subcommand(sw_client_cli_updater::dev_reset_command()),
        "admin" => {
            let mut admin =
                find_command_matching(sw_client_cli_admin::plumbing_commands(), "admin")?;
            if let Some(fleet) =
                find_command_matching(sw_client_cli_compute::legacy_commands(), "fleet")
            {
                admin = admin.subcommand(fleet.hide(false));
            }
            admin
                .subcommand(sw_client_cli_updater::update_command().hide(false))
                .subcommand(sw_client_cli_updater::rollback_command().hide(false))
        }
        "init" => sw_client_cli_workspace::init::command(),
        "up" => sw_client_cli_workspace::up::command(),
        "down" => sw_client_cli_workspace::down::command(),
        "status" | "ps" => sw_client_cli_workspace::status::command(),
        "sh" | "ssh" => sw_client_cli_workspace::sh::command(),
        "run" => sw_client_cli_workspace::run::command(),
        "logs" => sw_client_cli_workspace::logs::command(),
        "open" | "url" => sw_client_cli_workspace::open::command(),
        "fs" => sw_client_cli_workspace::fs::command(),
        "context" => sw_client_cli_workspace::context_cmd::command(),
        "doctor" => sw_client_cli_workspace::doctor::command(),
        "fanout" => sw_client_cli_workspace::fanout::command(),
        "attach" => sw_client_cli_workspace::attach::command(),
        "connect" => sw_client_cli_workspace::legacy::connect_command(),
        "exec" => sw_client_cli_workspace::exec::command(),
        "env" => sw_client_cli_workspace::legacy::env_command(),
        "offload" => sw_client_cli_workspace::offload::command(),
        "readiness" => sw_client_cli_workspace::legacy::readiness_command(),
        "transfer" | "transfers" => {
            sw_client_cli_workspace::transfer_artifacts::transfer_command().hide(true)
        }
        "artifacts" | "artifact" => {
            sw_client_cli_workspace::transfer_artifacts::artifacts_command().hide(true)
        }
        "provider" => find_command_matching(sw_client_cli_compute::core_commands(), "provider")?,
        "mobile" => find_command_matching(sw_client_cli_compute::plumbing_commands(), "mobile")?,
        "machine" | "fleet" | "ls" | "compute" => {
            find_command_matching(sw_client_cli_compute::legacy_commands(), target)?
        }
        "network" => find_command_matching(sw_client_cli_admin::plumbing_commands(), "network")?,
        other => find_command_matching(sw_client_cli_admin::legacy_commands(), other)?,
    };
    Some(build_root_shell(binary_name).subcommand(single))
}

/// Extracts the first positional subcommand token before `--`, returning `None` if a root
/// help/version flag appears first.
pub(crate) fn extract_first_subcommand_token(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            return None;
        }
        if matches!(s, "-h" | "--help" | "-V" | "--version") {
            return None;
        }
        if matches!(
            s,
            "--config" | "--context" | "--backend" | "--output" | "-o"
        ) {
            i += 2;
            continue;
        }
        if s.starts_with('-') {
            i += 1;
            continue;
        }
        if !s.is_empty() {
            return Some(s);
        }
        i += 1;
    }
    None
}

/// Returns `Some((output_raw, quiet))` when `args` invokes `version` with only known global
/// flags, no `-h`/`--help`/`-V`/`--version`, no duplicate value flags, and no extra args.
pub(crate) fn try_fast_version(args: &[String]) -> Option<(String, bool)> {
    let mut saw_version = false;
    let mut output: Option<String> = None;
    let mut saw_config = false;
    let mut saw_context = false;
    let mut saw_backend = false;
    let mut quiet = false;

    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            return None;
        }
        if let Some(v) = s.strip_prefix("--output=") {
            if output.replace(v.to_owned()).is_some() {
                return None;
            }
        } else if let Some(v) = s.strip_prefix("-o").filter(|v| !v.is_empty()) {
            let val = v.strip_prefix('=').unwrap_or(v);
            if output.replace(val.to_owned()).is_some() {
                return None;
            }
        } else if s == "--output" || s == "-o" {
            if i + 1 >= args.len() || output.replace(args[i + 1].clone()).is_some() {
                return None;
            }
            i += 2;
            continue;
        } else if s.starts_with("--config=") {
            if saw_config {
                return None;
            }
            saw_config = true;
        } else if s == "--config" {
            if saw_config || i + 1 >= args.len() {
                return None;
            }
            saw_config = true;
            i += 2;
            continue;
        } else if s.starts_with("--context=") {
            if saw_context {
                return None;
            }
            saw_context = true;
        } else if s == "--context" {
            if saw_context || i + 1 >= args.len() {
                return None;
            }
            saw_context = true;
            i += 2;
            continue;
        } else if s.starts_with("--backend=") {
            if saw_backend {
                return None;
            }
            saw_backend = true;
        } else if s == "--backend" {
            if saw_backend || i + 1 >= args.len() {
                return None;
            }
            saw_backend = true;
            i += 2;
            continue;
        } else if s == "-q" || s == "--quiet" {
            quiet = true;
        } else if matches!(s, "-v" | "--verbose" | "--no-color" | "--non-interactive") {
            // Known global boolean flag; does not affect version output.
        } else if s == "version" && !saw_version {
            saw_version = true;
        } else {
            return None;
        }
        i += 1;
    }

    saw_version.then_some((output.unwrap_or_default(), quiet))
}
