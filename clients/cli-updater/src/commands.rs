//! `clap::Command` builders and runners for `update`, `rollback`, `dev push`, and `dev reset`.

use std::io::Write;
use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};

use crate::anti_rollback::RollbackOptions;
use crate::layout::{normalize_return_channel, read_dev_override};
use crate::manifest::{CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE};
use crate::transaction::{
    InstallOptions, UpdateResult, UpdaterOptions, check_update, install_with_options,
};
use crate::transaction_rollback::{finalize_privileged, rollback};

/// Builds the `update` subcommand (including `finalize-privileged`).
pub fn update_command() -> Command {
    Command::new("update")
        .about("Check for or install a verified Somewhere release")
        .arg(Arg::new("check").long("check").action(ArgAction::SetTrue))
        .arg(Arg::new("version").long("version").value_name("VERSION"))
        .arg(Arg::new("from").long("from").value_name("DIR"))
        .arg(
            Arg::new("apply-daemon")
                .long("apply-daemon")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("signers").long("signers").value_name("FILE"))
        .arg(Arg::new("channel").long("channel").value_name("CHANNEL"))
        .arg(
            Arg::new("stage-only")
                .long("stage-only")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("wait-for-drain")
                .long("wait-for-drain")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("if-idle")
                .long("if-idle")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("staged").long("staged").value_name("DIR"))
        .arg(
            Arg::new("expect-manifest-digest")
                .long("expect-manifest-digest")
                .value_name("DIGEST"),
        )
        .arg(Arg::new("mirror-url").long("mirror-url").value_name("URL"))
        .arg(
            Arg::new("allow-downgrade")
                .long("allow-downgrade")
                .action(ArgAction::SetTrue),
        )
        .subcommand(
            Command::new("finalize-privileged")
                .about("Install the root-owned helper a release changed, from the current release"),
        )
}

/// Builds the `rollback` subcommand.
pub fn rollback_command() -> Command {
    Command::new("rollback")
        .about("Switch to the previously active installed version")
        .arg(
            Arg::new("allow-downgrade")
                .long("allow-downgrade")
                .action(ArgAction::SetTrue),
        )
}

/// Builds the `dev push` subcommand.
pub fn dev_push_command() -> Command {
    Command::new("push")
        .about("Build, dev-sign, and push local changes to a peer in an isolated temp directory")
        .arg(Arg::new("peer").required(true))
        .arg(
            Arg::new("components")
                .long("components")
                .default_value("core"),
        )
        .arg(Arg::new("dirty").long("dirty").action(ArgAction::SetTrue))
        .arg(Arg::new("key").long("key").value_name("PATH"))
        .arg(
            Arg::new("ssh-target")
                .long("ssh-target")
                .value_name("TARGET"),
        )
        .arg(
            Arg::new("no-wait-for-drain")
                .long("no-wait-for-drain")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

/// Builds the `dev reset` subcommand.
pub fn dev_reset_command() -> Command {
    Command::new("reset")
        .about("Return this host or a peer from a dev override to its signed channel release")
        .arg(Arg::new("peer"))
        .arg(Arg::new("channel").long("channel").value_name("CHANNEL"))
        .arg(
            Arg::new("ssh-target")
                .long("ssh-target")
                .value_name("TARGET"),
        )
        .arg(
            Arg::new("no-wait-for-drain")
                .long("no-wait-for-drain")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

/// Runs `update` (or `update finalize-privileged`).
pub fn run_update(
    matches: &ArgMatches,
    opts: &UpdaterOptions<'_>,
    format: Format,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> CliResult<()> {
    if let Some(("finalize-privileged", _)) = matches.subcommand() {
        let res = finalize_privileged(opts)?;
        let text = format!(
            "Installed the privileged helpers of Somewhere {}",
            res.version
        );
        return write_result(out, format, &res, &res.version, &text);
    }

    let check = matches.get_flag("check");
    let from = opt_str(matches, "from");
    let requested = opt_str(matches, "version");
    let channel = opt_str(matches, "channel");
    let mirror_url = opt_str(matches, "mirror-url");
    let stage_only = matches.get_flag("stage-only");
    let wait_for_drain = matches.get_flag("wait-for-drain");
    let if_idle = matches.get_flag("if-idle");
    let apply_daemon = matches.get_flag("apply-daemon");
    let staged = opt_str(matches, "staged");
    let expect_digest = opt_str(matches, "expect-manifest-digest");
    let allow_downgrade = matches.get_flag("allow-downgrade");

    validate_update_flags(
        check,
        &from,
        &requested,
        &channel,
        &mirror_url,
        stage_only,
        wait_for_drain,
        if_idle,
        apply_daemon,
        &staged,
        &expect_digest,
    )?;

    let effective_channel = if !channel.is_empty() || !from.is_empty() {
        channel
    } else {
        opts.default_channel.clone()
    };
    let effective_mirror_url = if !mirror_url.is_empty() || !from.is_empty() || !staged.is_empty() {
        mirror_url
    } else {
        opts.default_manifest_url.clone()
    };
    let effective_return_channel = if !opts.return_channel.is_empty() {
        normalize_return_channel(&opts.return_channel).to_owned()
    } else if !opts.default_channel.is_empty() {
        normalize_return_channel(&opts.default_channel).to_owned()
    } else {
        normalize_return_channel(CHANNEL_STABLE).to_owned()
    };

    let install = InstallOptions {
        version: requested,
        from,
        apply_daemon,
        signers_path: opt_str(matches, "signers"),
        allow_dev_signers: (!opts.allow_dev_signers.is_empty())
            .then(|| opts.allow_dev_signers.clone()),
        channel: effective_channel,
        mirror_url: effective_mirror_url,
        stage_only,
        wait_for_drain,
        if_idle,
        staged,
        expect_manifest_digest: expect_digest,
        return_channel: effective_return_channel,
        allow_downgrade,
    };

    if check {
        let status = check_update(opts, &install)?;
        let text = if status.update_available {
            format!(
                "Somewhere {} is available (current: {})",
                status.available, status.current
            )
        } else {
            "Somewhere is up to date".to_owned()
        };
        return write_result(out, format, &status, &status.available, &text);
    }

    let res = install_with_options(opts, &install, err)?;
    write_result(out, format, &res, &res.version, &format_update_result(&res))
}

/// Runs `rollback`.
pub fn run_rollback(
    matches: &ArgMatches,
    opts: &UpdaterOptions<'_>,
    format: Format,
    out: &mut dyn Write,
    _err: &mut dyn Write,
) -> CliResult<()> {
    let allow_downgrade = matches.get_flag("allow-downgrade");
    let res = rollback(opts, RollbackOptions { allow_downgrade })?;
    let text = format!("Rolled back to Somewhere {}", res.version);
    write_result(out, format, &res, &res.version, &text)
}

/// Runs `dev push` (`--dry-run` planning locally).
pub fn run_dev_push(
    matches: &ArgMatches,
    opts: &UpdaterOptions<'_>,
    format: Format,
    out: &mut dyn Write,
    _err: &mut dyn Write,
) -> CliResult<()> {
    let peer = opt_str(matches, "peer");
    let components = parse_dev_push_components(&opt_str(matches, "components"))?;
    let target = {
        let explicit = opt_str(matches, "ssh-target");
        if explicit.is_empty() {
            peer.clone()
        } else {
            explicit
        }
    };
    let dirty = matches.get_flag("dirty");
    let wait_for_drain = !matches.get_flag("no-wait-for-drain");
    let key_path = {
        let explicit = opt_str(matches, "key");
        if explicit.is_empty() {
            opts.home_dir
                .join(".config")
                .join("somewhere")
                .join("dev-signing-key")
        } else {
            PathBuf::from(explicit)
        }
    };
    if !matches.get_flag("dry-run") {
        return Err(CliError::new(
            "SW_DEV_PUSH_UNSUPPORTED",
            "live remote dev push is not yet wired in the standalone updater runner; pass --dry-run",
        ));
    }
    let payload = serde_json::json!({
        "peer": peer,
        "ssh_target": target,
        "components": components,
        "dirty": dirty,
        "key_path": key_path.display().to_string(),
        "wait_for_drain": wait_for_drain,
        "dry_run": true,
    });
    let text = format!(
        "action=push peer={peer} target={target} components={} dirty={dirty} wait_for_drain={wait_for_drain}",
        components.join(",")
    );
    write_result(out, format, &payload, &peer, &text)
}

/// Runs `dev reset` locally or prints the remote SSH dry-run plan.
pub fn run_dev_reset(
    matches: &ArgMatches,
    opts: &UpdaterOptions<'_>,
    format: Format,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> CliResult<()> {
    let channel_flag = opt_str(matches, "channel");
    if !channel_flag.is_empty()
        && !matches!(
            channel_flag.as_str(),
            CHANNEL_STABLE | CHANNEL_BETA | CHANNEL_CANARY
        )
    {
        return Err(CliError::new(
            "SW_UPDATE_CHANNEL_INVALID",
            format!("--channel {channel_flag:?} must be stable, beta, or canary"),
        ));
    }
    let wait_for_drain = !matches.get_flag("no-wait-for-drain");
    let dry_run = matches.get_flag("dry-run");
    let peer = opt_str(matches, "peer");
    if peer.is_empty() {
        let ch = if !channel_flag.is_empty() {
            channel_flag
        } else {
            read_dev_override(opts.home_dir)
                .ok()
                .flatten()
                .filter(|d| d.active)
                .map(|d| d.return_channel)
                .or_else(|| {
                    (!opts.return_channel.is_empty())
                        .then(|| normalize_return_channel(&opts.return_channel).to_owned())
                })
                .or_else(|| {
                    (!opts.default_channel.is_empty())
                        .then(|| normalize_return_channel(&opts.default_channel).to_owned())
                })
                .unwrap_or_else(|| CHANNEL_STABLE.to_owned())
        };
        if dry_run {
            let mut cmd = format!("sw update --channel {ch}");
            if wait_for_drain {
                cmd.push_str(" --wait-for-drain");
            }
            cmd.push_str(" --apply-daemon");
            let payload = serde_json::json!({
                "scope": "local", "channel": ch, "wait_for_drain": wait_for_drain,
                "dry_run": true, "planned_command": cmd,
            });
            return write_result(
                out,
                format,
                &payload,
                &ch,
                &format!("action=reset scope=local channel={ch} command={cmd}"),
            );
        }
        let res = install_with_options(
            opts,
            &InstallOptions {
                channel: ch.clone(),
                wait_for_drain,
                apply_daemon: true,
                ..InstallOptions::default()
            },
            err,
        )?;
        let text = format!(
            "reset local host to {} (channel={ch}, cleared_dev_override={})",
            res.version, res.cleared_dev_override
        );
        return write_result(out, format, &res, &res.version, &text);
    }
    let target = {
        let explicit = opt_str(matches, "ssh-target");
        if explicit.is_empty() {
            peer.clone()
        } else {
            explicit
        }
    };
    let mut remote_cmd = "sw dev reset -o json".to_owned();
    if !channel_flag.is_empty() {
        remote_cmd.push_str(&format!(" --channel {channel_flag}"));
    }
    if !wait_for_drain {
        remote_cmd.push_str(" --no-wait-for-drain");
    }
    let planned = format!("ssh -o BatchMode=yes -- {target} {remote_cmd}");
    if !dry_run {
        return Err(CliError::new(
            "SW_DEV_RESET_FAILED",
            "live remote dev reset requires the CLI SSH runner; pass --dry-run",
        ));
    }
    let payload = serde_json::json!({
        "peer": peer, "ssh_target": target, "scope": "remote",
        "channel": if channel_flag.is_empty() { "auto" } else { &channel_flag },
        "wait_for_drain": wait_for_drain, "dry_run": true, "planned_command": planned,
    });
    write_result(
        out,
        format,
        &payload,
        &peer,
        &format!("action=reset scope=remote peer={peer} target={target} command={planned}"),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the exact update CLI flag matrix for conflict checking"
)]
fn validate_update_flags(
    check: bool,
    from: &str,
    requested: &str,
    channel: &str,
    mirror_url: &str,
    stage_only: bool,
    wait_for_drain: bool,
    if_idle: bool,
    apply_daemon: bool,
    staged: &str,
    expect_digest: &str,
) -> CliResult<()> {
    if !from.is_empty()
        && (check || !requested.is_empty() || !channel.is_empty() || !mirror_url.is_empty())
    {
        return Err(CliError::new(
            "SW_UPDATE_FLAGS_CONFLICT",
            "--from cannot be combined with --check, --version, --channel, or --mirror-url",
        ));
    }
    if !staged.is_empty() && (!from.is_empty() || check || stage_only || !mirror_url.is_empty()) {
        return Err(CliError::new(
            "SW_UPDATE_FLAGS_CONFLICT",
            "--staged cannot be combined with --from, --check, --stage-only, or --mirror-url",
        ));
    }
    if !expect_digest.is_empty() && check {
        return Err(CliError::new(
            "SW_UPDATE_FLAGS_CONFLICT",
            "--expect-manifest-digest cannot be combined with --check",
        ));
    }
    if stage_only && (wait_for_drain || if_idle) {
        return Err(CliError::new(
            "SW_UPDATE_FLAGS_CONFLICT",
            "--stage-only cannot be combined with --wait-for-drain or --if-idle",
        ));
    }
    if check && (stage_only || wait_for_drain || if_idle || apply_daemon) {
        return Err(CliError::new(
            "SW_UPDATE_FLAGS_CONFLICT",
            "--check cannot be combined with apply flags",
        ));
    }
    if !channel.is_empty() && !matches!(channel, CHANNEL_STABLE | CHANNEL_BETA | CHANNEL_CANARY) {
        return Err(CliError::new(
            "SW_UPDATE_CHANNEL_INVALID",
            format!("--channel {channel:?} is not stable, beta or canary"),
        ));
    }
    Ok(())
}

fn parse_dev_push_components(csv: &str) -> CliResult<Vec<String>> {
    let mut out = Vec::new();
    for raw in csv.split(',') {
        let tok = raw.trim();
        if !matches!(tok, "core" | "bundles") {
            return Err(CliError::new(
                "SW_USAGE",
                format!("unknown component {tok:?} in --components"),
            ));
        }
        if !out.iter().any(|x| x == tok) {
            out.push(tok.to_owned());
        }
    }
    if out.iter().any(|x| x == "bundles") && !out.iter().any(|x| x == "core") {
        return Err(CliError::new(
            "SW_DEV_PUSH_UNSUPPORTED_COMPONENT",
            "bundles requires core",
        ));
    }
    Ok(out)
}

fn format_update_result(res: &UpdateResult) -> String {
    let mut text = if res.deferred {
        format!(
            "Staged Somewhere {} at {}; deferred: {}.",
            res.version, res.release_dir, res.defer_reason
        )
    } else if res.staged {
        format!("Staged Somewhere {} at {}.", res.version, res.release_dir)
    } else {
        format!("Installed Somewhere {} at {}", res.version, res.active_path)
    };
    if let Some(dev) = &res.dev_override
        && dev.active
    {
        text.push_str(&format!(
            "\nDev override active (return channel: {}).",
            normalize_return_channel(&dev.return_channel)
        ));
    }
    if res.cleared_dev_override {
        text.push_str("\nCleared dev override.");
    }
    if res.pending_privileged {
        text.push_str(&format!(
            "\nA root-owned helper changed. Install it with: {}",
            res.privileged_hint
        ));
    }
    text
}

pub(crate) fn opt_str(matches: &ArgMatches, name: &str) -> String {
    matches.get_one::<String>(name).cloned().unwrap_or_default()
}

fn write_result<T: Serialize>(
    out: &mut dyn Write,
    format: Format,
    value: &T,
    quiet: &str,
    text: &str,
) -> CliResult<()> {
    match format {
        Format::Json | Format::Yaml | Format::Jsonl => encode(out, format, value),
        Format::Quiet => {
            let _ = writeln!(out, "{quiet}");
            Ok(())
        }
        Format::Table => {
            let _ = writeln!(out, "{text}");
            Ok(())
        }
    }
}
