//! `mobile devices`, `ios`, `android`, `tunnel`, and `simulator`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::json;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::{
    open_daemon, resolve_machine, submit_intent_cmd, write_line, write_structured,
};
use crate::mobile::{
    MOBILE_SESSIONS_PATH, MobileSession, load_mobile_manifest, resolve_mobile_context,
};

pub(crate) fn devices_command() -> Command {
    Command::new("devices")
        .about("List bound mobile sandboxes and active managed mobile sessions")
        .arg(Arg::new("local").long("local").action(ArgAction::SetTrue))
}

pub(crate) fn ios_command() -> Command {
    Command::new("ios")
        .about("Inspect or manage bound iOS Simulator sessions")
        .arg(
            Arg::new("action")
                .default_value("status")
                .value_name("ACTION"),
        )
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn android_command() -> Command {
    Command::new("android")
        .about("Inspect or manage bound Android emulator sessions")
        .arg(
            Arg::new("action")
                .default_value("status")
                .value_name("ACTION"),
        )
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn tunnel_command() -> Command {
    Command::new("tunnel")
        .about("Forward a mobile device or simulator stream port over swd")
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("port")
                .long("port")
                .value_parser(clap::value_parser!(u16))
                .default_value("5555"),
        )
        .arg(
            Arg::new("listen-port")
                .long("listen-port")
                .value_parser(clap::value_parser!(u16)),
        )
}

pub(crate) fn simulator_command() -> Command {
    Command::new("simulator")
        .about("Inspect or control iOS Simulators on the active host or peer")
        .arg(
            Arg::new("action")
                .default_value("list")
                .value_name("ACTION"),
        )
        .arg(Arg::new("udid").long("udid"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn cmd_devices(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let local_only = sub.get_flag("local");
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let manifest = load_mobile_manifest(&state_file, &root)?;
    let mut adb_devices = Vec::new();
    if local_only {
        let spec = CommandSpec::new("adb").args(["devices", "-l"]);
        if let Ok(out) = ctx.runner.run(&spec)
            && out.success
        {
            for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                let t = line.trim();
                if !t.is_empty() {
                    adb_devices.push(t.to_owned());
                }
            }
        }
    }
    let daemon_sessions = if !local_only {
        open_daemon(ctx)
            .and_then(|c| c.observe_json(MOBILE_SESSIONS_PATH))
            .ok()
    } else {
        None
    };
    let payload = json!({
        "bound_sessions": manifest.sessions,
        "local_adb": adb_devices,
        "managed_sessions": daemon_sessions,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    if manifest.sessions.is_empty() && adb_devices.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no mobile devices found");
    }
    for s in &manifest.sessions {
        write_line(
            &mut *ctx.io.stdout,
            format!("bound {} ({})", s.target, s.platform),
        )?;
    }
    for d in &adb_devices {
        write_line(&mut *ctx.io.stdout, format!("adb {d}"))?;
    }
    Ok(())
}

pub(crate) fn cmd_platform(
    ctx: &mut CliCtx<'_>,
    platform: &str,
    sub: &ArgMatches,
) -> CliResult<()> {
    let action = sub
        .get_one::<String>("action")
        .map(String::as_str)
        .unwrap_or("status");
    match action {
        "status" | "list" => {
            let (root, state_file) = resolve_mobile_context(ctx)?;
            let manifest = load_mobile_manifest(&state_file, &root)?;
            let target = sub.get_one::<String>("target").map(String::as_str);
            let sessions: Vec<MobileSession> = manifest
                .sessions
                .into_iter()
                .filter(|s| s.platform == platform && target.is_none_or(|t| s.target == t))
                .collect();
            if ctx.opts.format.is_structured() {
                return write_structured(
                    ctx,
                    &json!({ "platform": platform, "sessions": sessions }),
                );
            }
            if sessions.is_empty() {
                return write_line(
                    &mut *ctx.io.stdout,
                    format!("No {platform} mobile sandboxes bound to this worktree."),
                );
            }
            for s in &sessions {
                write_line(
                    &mut *ctx.io.stdout,
                    format!("{} platform={platform}", s.target),
                )?;
            }
            Ok(())
        }
        other => Err(CliError::new(
            "SW_USAGE",
            format!("unsupported {platform} action {other:?} (supported: status, list)"),
        )),
    }
}

pub(crate) fn cmd_tunnel(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub.get_one::<String>("target").map(String::as_str);
    let port = sub.get_one::<u16>("port").copied().unwrap_or(5555);
    let listen_port = sub.get_one::<u16>("listen-port").copied().unwrap_or(port);
    let (resolved, bound_provider) = if let Some(t) = target {
        (t.to_owned(), None)
    } else {
        let (root, state_file) = resolve_mobile_context(ctx)?;
        let manifest = load_mobile_manifest(&state_file, &root)?;
        manifest
            .sessions
            .first()
            .map(|s| {
                let provider = (!s.provider.trim().is_empty()).then(|| s.provider.clone());
                (s.target.clone(), provider)
            })
            .ok_or_else(|| {
                CliError::new(
                    "SW_MOBILE_UNBOUND",
                    "select a bound mobile sandbox with --target",
                )
            })?
    };
    let machine = {
        let client = open_daemon(ctx)?;
        resolve_machine(&client, &resolved, bound_provider.as_deref())?
    };
    let mut args = machine.intent_args();
    args.insert("guest_port".into(), serde_json::Value::from(port));
    args.insert("listen_port".into(), serde_json::Value::from(listen_port));
    let args = serde_json::Value::Object(args);
    let op = submit_intent_cmd(ctx, sw_names::MACHINE_FORWARD_V1, &args, None, false, None)?;
    crate::helpers::render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "tunnel {}:{port} -> localhost:{listen_port} ({})",
                machine.machine, op.id
            ),
        )
    })
}

pub(crate) fn cmd_simulator(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let action = sub
        .get_one::<String>("action")
        .map(String::as_str)
        .unwrap_or("list");
    let dry_run = sub.get_flag("dry-run");
    if dry_run {
        let payload = json!({ "action": action, "dry_run": true });
        if ctx.opts.format.is_structured() {
            return write_structured(ctx, &payload);
        }
        return write_line(
            &mut *ctx.io.stdout,
            format!("simulator action={action} dry_run=true"),
        );
    }
    match action {
        "list" => {
            let spec = CommandSpec::new("xcrun").args(["simctl", "list", "devices", "-j"]);
            let out = ctx.runner.run(&spec)?;
            if !out.success {
                return Err(CliError::new(
                    "SW_IOS_SESSION",
                    format!(
                        "xcrun simctl list failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ));
            }
            ctx.io
                .stdout
                .write_all(&out.stdout)
                .map_err(|e| CliError::new("SW_IO", e.to_string()))
        }
        "boot" | "shutdown" => {
            let udid = sub.get_one::<String>("udid").ok_or_else(|| {
                CliError::new("SW_USAGE", format!("simulator {action} requires --udid"))
            })?;
            let spec = CommandSpec::new("xcrun").args(["simctl", action, udid]);
            let out = ctx.runner.run(&spec)?;
            if !out.success {
                return Err(CliError::new(
                    "SW_IOS_SESSION",
                    format!(
                        "xcrun simctl {action} {udid} failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ));
            }
            write_line(&mut *ctx.io.stdout, format!("simulator {action} {udid} ok"))
        }
        other => Err(CliError::new(
            "SW_USAGE",
            format!("unsupported simulator action {other:?} (supported: list, boot, shutdown)"),
        )),
    }
}
