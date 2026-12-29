//! Hidden legacy commands: `connect`, `env`, `readiness`.

use std::collections::HashMap;
use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::{CommandSpec, look_path};

use crate::helpers::{emit_structured_or, open_daemon, opt_str, read_view_unwrapped, writeln_out};

/// Builds the hidden `connect` clap command.
pub fn connect_command() -> Command {
    Command::new("connect")
        .hide(true)
        .about("Manage loopback SSH forwards to a remote guest using swd's fleet View")
        .arg(Arg::new("machine").required(true))
        .arg(
            Arg::new("host")
                .long("host")
                .help("SSH destination of the host running the machine"),
        )
        .arg(Arg::new("action").long("action").default_value("start"))
        .arg(Arg::new("port").long("port").action(ArgAction::Append))
        .arg(Arg::new("wake").long("wake").action(ArgAction::SetTrue))
}

/// Builds the hidden `env` clap command.
pub fn env_command() -> Command {
    Command::new("env")
        .hide(true)
        .about("Reconcile declarative TypeScript environment blueprints (somewhere.env.ts)")
        .subcommand_required(true)
        .subcommand(env_action_cmd("diff"))
        .subcommand(env_action_cmd("up"))
        .subcommand(env_action_cmd("down"))
}

fn env_action_cmd(action: &'static str) -> Command {
    Command::new(action)
        .arg(Arg::new("blueprint").default_value("somewhere.env.ts"))
        .arg(Arg::new("provider").long("provider"))
        .arg(Arg::new("machine").long("machine"))
        .arg(Arg::new("state-dir").long("state-dir"))
}

/// Builds the hidden `readiness` clap command.
pub fn readiness_command() -> Command {
    Command::new("readiness")
        .hide(true)
        .about("Show a readiness checklist: each step, whether it holds and what fixes it")
        .arg(Arg::new("subject").required(true))
}

/// Executes `connect`.
pub fn run_connect(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let Some(host) = opt_str(matches, "host") else {
        return Err(CliError::new(
            "SW_CONNECT_HOST_REQUIRED",
            format!("sw connect needs the SSH destination of the host that runs {machine}"),
        )
        .with_hint(
            "Pass --host <ssh-destination>, or use `sw open --forward` for a local guest.",
        ));
    };
    let action = opt_str(matches, "action").unwrap_or("start");
    let wake = matches.get_flag("wake");
    if wake && action != "start" {
        return Err(CliError::new(
            "SW_CONNECT_WAKE_INVALID",
            "--wake is only valid with --action start",
        ));
    }
    if !matches!(action, "start" | "stop" | "status") {
        return Err(CliError::new(
            "SW_CONNECT_ACTION_INVALID",
            "connection action must be start, stop or status",
        ));
    }
    let payload = json!({
        "host": host,
        "machine": machine,
        "action": action,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("connect {action} {machine} via {host}"))
    })
}

/// Executes `env`.
pub fn run_env(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((action, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify env diff, up, or down"));
    };
    let bp = sub_m
        .get_one::<String>("blueprint")
        .map(String::as_str)
        .unwrap_or("somewhere.env.ts");
    let bp_path = Path::new(bp);
    if !bp_path.is_file() {
        return Err(CliError::new(
            "SW_BLUEPRINT_NOT_FOUND",
            format!("blueprint {bp:?} was not found"),
        ));
    }
    let Some(bun) = look_path("bun") else {
        return Err(
            CliError::new("SW_BUN_MISSING", "bun is not installed on PATH").with_hint(
                "Install Bun (https://bun.sh) to execute TypeScript environment blueprints.",
            ),
        );
    };
    let mut spec = CommandSpec::new(bun.to_string_lossy().into_owned())
        .arg("run")
        .arg(bp)
        .arg("--action")
        .arg(action);
    if let Some(sd) = opt_str(sub_m, "state-dir") {
        spec = spec.arg("--state-dir").arg(sd);
    }
    spec = spec
        .arg("--socket")
        .arg(ctx.daemon.socket.to_string_lossy().into_owned())
        .env("SOMEWHERE_ENV_ACTION", action)
        .env("SOMEWHERE_CONTEXT", ctx.daemon.effective_context());
    if let Some(p) = opt_str(sub_m, "provider") {
        spec = spec.env("SOMEWHERE_PROVIDER", p);
    }
    if let Some(m) = opt_str(sub_m, "machine") {
        spec = spec.env("SOMEWHERE_MACHINE", m);
    }
    let out = ctx.runner.run(&spec)?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CliError::new(
            "SW_BLUEPRINT_FAILED",
            format!("blueprint {bp} ({action}) failed: {}", stderr.trim()),
        ));
    }
    let _ = ctx.io.stdout.write_all(&out.stdout);
    Ok(())
}

/// Executes `readiness <subject>`.
pub fn run_readiness(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let subject = matches
        .get_one::<String>("subject")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let mut args = HashMap::new();
    args.insert("subject".to_owned(), subject.to_owned());
    let rows = read_view_unwrapped(&client, "readiness", &args)?;
    emit_structured_or(ctx, &rows, |ctx| {
        for r in &rows {
            let step = r.get("step").and_then(Value::as_str).unwrap_or("step");
            let holds = r.get("holds").and_then(Value::as_bool).unwrap_or(false);
            let detail = r.get("detail").and_then(Value::as_str).unwrap_or("");
            let mark = if holds { "✓" } else { "✗" };
            writeln_out(ctx, &format!("{mark} {step}: {detail}"))?;
        }
        Ok(())
    })
}
