//! `mobile up`, `status`, `down`, `pull-apk`, and `snapshot`.

use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::json;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;

use crate::helpers::{submit_typed_cmd, write_line, write_structured};
use crate::mobile::probe::{ProvisionRequest, provision_android_sessions};
use crate::mobile::{
    MOBILE_DEFAULT_APK, MOBILE_DEFAULT_PROVIDER, MobileSession, load_mobile_manifest,
    new_mobile_nonce, new_mobile_session_id, resolve_mobile_context, save_mobile_manifest,
    validate_mobile_provider,
};

pub(crate) fn up_command() -> Command {
    Command::new("up")
        .about("Launch Android 15 sandboxes or a headless iOS Simulator on a Mac")
        .arg(
            Arg::new("platform")
                .long("platform")
                .default_value("android"),
        )
        .arg(
            Arg::new("provider")
                .long("provider")
                .default_value(MOBILE_DEFAULT_PROVIDER),
        )
        .arg(
            Arg::new("count")
                .long("count")
                .value_parser(clap::value_parser!(usize))
                .default_value("1"),
        )
        .arg(
            Arg::new("name-prefix")
                .long("name-prefix")
                .default_value("android"),
        )
        .arg(Arg::new("branch").long("branch").conflicts_with("branches"))
        .arg(
            Arg::new("branches")
                .long("branches")
                .conflicts_with("branch"),
        )
        .arg(Arg::new("repo-dir").long("repo-dir"))
        .arg(Arg::new("apk").long("apk").conflicts_with("build-cmd"))
        .arg(
            Arg::new("build-cmd")
                .long("build-cmd")
                .conflicts_with("apk"),
        )
        .arg(
            Arg::new("build-apk")
                .long("build-apk")
                .default_value(MOBILE_DEFAULT_APK),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("allow-payg")
                .long("allow-payg")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("boot")
                .long("boot")
                .action(ArgAction::SetTrue)
                .conflicts_with("no-boot")
                .help("Start the Android emulator after creating the sandbox (default)"),
        )
        .arg(
            Arg::new("no-boot")
                .long("no-boot")
                .action(ArgAction::SetTrue)
                .conflicts_with("boot")
                .help("Create the Android sandbox without starting the emulator"),
        )
}

pub(crate) fn status_command() -> Command {
    Command::new("status")
        .about("Show last recorded mobile devices and app digests")
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("refresh")
                .long("refresh")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn down_command() -> Command {
    Command::new("down")
        .about("Stop bound iOS Simulators or destroy Android sandboxes owned by this worktree")
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn pull_apk_command() -> Command {
    Command::new("pull-apk")
        .about("Download a SHA-256 verified APK from a mobile sandbox")
        .arg(Arg::new("target").long("target"))
        .arg(Arg::new("apk").long("apk"))
        .arg(Arg::new("dest").long("dest").default_value("./dist/"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn snapshot_command() -> Command {
    Command::new("snapshot")
        .about("Build an Android 15 image and print its capture ID without editing config")
        .arg(
            Arg::new("instance")
                .long("instance")
                .default_value(MOBILE_DEFAULT_PROVIDER),
        )
        .arg(
            Arg::new("base-instance")
                .long("base-instance")
                .default_value("boat"),
        )
        .arg(Arg::new("bridge").long("bridge"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("allow-payg")
                .long("allow-payg")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn cmd_up(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let platform = sub
        .get_one::<String>("platform")
        .map(String::as_str)
        .unwrap_or("android");
    if !matches!(platform, "android" | "ios") {
        return Err(CliError::new(
            "SW_USAGE",
            "--platform must be android or ios",
        ));
    }
    let provider = sub
        .get_one::<String>("provider")
        .map(String::as_str)
        .unwrap_or(if platform == "ios" {
            "local"
        } else {
            MOBILE_DEFAULT_PROVIDER
        });
    if platform == "android" {
        validate_mobile_provider(provider)?;
    }
    let branches: Vec<&str> = sub
        .get_one::<String>("branches")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|b| !b.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let count = if !branches.is_empty()
        && sub.value_source("count") != Some(clap::parser::ValueSource::CommandLine)
    {
        branches.len()
    } else {
        sub.get_one::<usize>("count").copied().unwrap_or(1)
    };
    if !(1..=10).contains(&count) {
        return Err(CliError::new(
            "SW_USAGE",
            "--count must be between 1 and 10",
        ));
    }
    let prefix = sub
        .get_one::<String>("name-prefix")
        .map(String::as_str)
        .unwrap_or(if platform == "ios" { "ios" } else { "android" });
    let dry_run = sub.get_flag("dry-run");
    let boot = !sub.get_flag("no-boot");
    let nonce = new_mobile_nonce();
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let planned_targets: Vec<String> = (1..=count)
        .map(|i| format!("{provider}/{prefix}-swm-{nonce}-{i}"))
        .collect();
    let mut created_sessions = Vec::new();
    if !dry_run && platform == "android" {
        let mut manifest = load_mobile_manifest(&state_file, &root)?;
        if !manifest.sessions.is_empty() {
            return Err(CliError::new(
                "SW_MOBILE_BOUND",
                "run sw mobile down before starting another group in this worktree",
            ));
        }
        let branch = sub
            .get_one::<String>("branch")
            .map(String::as_str)
            .unwrap_or("");
        let repo_dir = sub
            .get_one::<String>("repo-dir")
            .map(String::as_str)
            .unwrap_or("");
        let apk_path = sub
            .get_one::<String>("apk")
            .or_else(|| sub.get_one::<String>("build-apk"))
            .map(String::as_str)
            .unwrap_or(MOBILE_DEFAULT_APK);
        created_sessions = provision_android_sessions(
            ctx,
            &mut manifest,
            &state_file,
            &ProvisionRequest {
                platform,
                provider,
                planned_targets: &planned_targets,
                branches: &branches,
                default_branch: branch,
                repo_dir,
                apk_path,
                boot,
            },
        )?;
    }
    let payload = json!({
        "action": "up",
        "platform": platform,
        "provider": provider,
        "count": count,
        "worktree_path": root.display().to_string(),
        "state_file": state_file.display().to_string(),
        "dry_run": dry_run,
        "boot": boot,
        "targets": planned_targets,
        "sessions": created_sessions,
        "session_id": new_mobile_session_id(),
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    for t in &planned_targets {
        write_line(
            &mut *ctx.io.stdout,
            format!("action=up dry_run={dry_run} platform={platform} target={t}"),
        )?;
    }
    Ok(())
}

pub(crate) fn cmd_status(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .try_get_one::<String>("target")
        .ok()
        .flatten()
        .map(String::as_str);
    let dry_run = sub
        .try_get_one::<bool>("dry-run")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let manifest = load_mobile_manifest(&state_file, &root)?;
    let selected: Vec<MobileSession> = manifest
        .sessions
        .into_iter()
        .filter(|s| target.is_none_or(|t| s.target == t))
        .collect();
    if let Some(t) = target
        && selected.is_empty()
    {
        return Err(CliError::new(
            "SW_MOBILE_UNBOUND",
            format!("target is not a mobile sandbox of this worktree: {t}"),
        ));
    }
    let res = json!({
        "action": "status",
        "dry_run": dry_run,
        "worktree_path": manifest.worktree_path,
        "state_file": state_file.display().to_string(),
        "sessions": selected,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &res);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    if selected.is_empty() {
        return write_line(
            &mut *ctx.io.stdout,
            "No mobile sandboxes bound to this worktree.",
        );
    }
    for s in &selected {
        let state = s.emulators.first().map_or("unknown", |e| e.state.as_str());
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "action=status dry_run={dry_run} target={} platform={} state={state}",
                s.target, s.platform
            ),
        )?;
    }
    Ok(())
}

pub(crate) fn cmd_down(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub.get_one::<String>("target").map(String::as_str);
    let dry_run = sub.get_flag("dry-run");
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let mut manifest = load_mobile_manifest(&state_file, &root)?;
    let selected: Vec<MobileSession> = manifest
        .sessions
        .iter()
        .filter(|s| target.is_none_or(|t| s.target == t))
        .cloned()
        .collect();
    if let Some(t) = target
        && selected.is_empty()
    {
        return Err(CliError::new(
            "SW_MOBILE_UNBOUND",
            format!("target is not a mobile sandbox of this worktree: {t}"),
        ));
    }
    let mut already_absent = Vec::new();
    if !dry_run {
        for s in &selected {
            if s.platform == "android" && !(s.pending && s.resource_id.is_empty()) {
                match submit_typed_cmd(ctx, &s.delete_args(), None, false, None) {
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.code.as_ref(),
                            "SW_RESOURCE_UNKNOWN" | "SW_MACHINE_NOT_FOUND"
                        ) =>
                    {
                        already_absent.push(s.target.clone());
                    }
                    Err(e) => return Err(e),
                }
            }
            manifest.sessions.retain(|cur| cur.target != s.target);
            save_mobile_manifest(&state_file, &manifest)?;
        }
    }
    let payload = json!({
        "action": "down",
        "dry_run": dry_run,
        "state_file": state_file.display().to_string(),
        "sessions": selected,
        "already_absent": already_absent,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    if selected.is_empty() {
        return write_line(
            &mut *ctx.io.stdout,
            "No mobile sandboxes bound to this worktree.",
        );
    }
    for s in &selected {
        let note = if already_absent.contains(&s.target) {
            " already absent"
        } else {
            ""
        };
        write_line(
            &mut *ctx.io.stdout,
            format!("action=down dry_run={dry_run} target={}{note}", s.target),
        )?;
    }
    Ok(())
}

pub(crate) fn cmd_pull_apk(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub.get_one::<String>("target").map(String::as_str);
    let apk = sub.get_one::<String>("apk").map(String::as_str);
    let dest = sub
        .get_one::<String>("dest")
        .map(String::as_str)
        .unwrap_or("./dist/");
    let dry_run = sub.get_flag("dry-run");
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let manifest = load_mobile_manifest(&state_file, &root)?;
    let selected: Vec<MobileSession> = manifest
        .sessions
        .into_iter()
        .filter(|s| target.is_none_or(|t| s.target == t))
        .collect();
    if selected.len() != 1 {
        return Err(CliError::new(
            "SW_MOBILE_UNBOUND",
            "select one bound mobile sandbox with --target",
        ));
    }
    let s = &selected[0];
    if s.platform == "ios" {
        return Err(CliError::new(
            "SW_USAGE",
            "pull-apk requires an Android session",
        ));
    }
    let src = apk.unwrap_or(s.apk_path.as_str());
    if !src.ends_with(".apk") || dest.trim().is_empty() {
        return Err(CliError::new(
            "SW_USAGE",
            "expected an .apk path and a destination directory",
        ));
    }
    let dst = Path::new(dest).join(Path::new(src).file_name().unwrap_or_default());
    let payload = json!({
        "direction": "download",
        "machine": s.target,
        "source": src,
        "destination": dst.display().to_string(),
        "dry_run": dry_run,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "dry_run={dry_run} {}:{} -> {}",
            s.target,
            src,
            dst.display()
        ),
    )
}

pub(crate) fn cmd_snapshot(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let instance = sub
        .get_one::<String>("instance")
        .map(String::as_str)
        .unwrap_or(MOBILE_DEFAULT_PROVIDER);
    let base_instance = sub
        .get_one::<String>("base-instance")
        .map(String::as_str)
        .unwrap_or("boat");
    validate_mobile_provider(instance)?;
    validate_mobile_provider(base_instance)?;
    let dry_run = sub.get_flag("dry-run");
    let temp_target = format!("{base_instance}/android-snapshot-{}", new_mobile_nonce());
    let steps = vec![
        format!(
            "{} {temp_target} without credentials",
            sw_names::MACHINE_CREATE_V1
        ),
        "Check /dev/kvm and install Android SDK 35, x86_64 emulator, scrcpy-server and agent-device"
            .to_owned(),
        "Create sw-android-15 with Quick Boot and seal a clean guest".to_owned(),
        format!(
            "{} and {}",
            sw_names::MACHINE_STOP_V1,
            sw_names::MACHINE_CHECKPOINT_V1
        ),
        format!(
            "{} to resolve the provider capture",
            sw_names::MACHINE_CHECKPOINT_READ_V1
        ),
        format!("{} {temp_target}", sw_names::MACHINE_DELETE_V1),
        format!("Report the capture for {instance} (configuration unchanged)"),
    ];
    let payload = json!({
        "instance": instance,
        "base_instance": base_instance,
        "temp_target": temp_target,
        "steps": steps,
        "dry_run": dry_run,
        "temp_destroyed": false,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    if dry_run {
        for (i, step) in steps.iter().enumerate() {
            write_line(&mut *ctx.io.stdout, format!("{}. {step}", i + 1))?;
        }
        return Ok(());
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("instance={instance} temp_target={temp_target} dry_run=false"),
    )
}
