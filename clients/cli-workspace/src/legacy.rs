//! Hidden legacy commands: `connect`, `env`, `readiness`.

use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::{CommandSpec, look_path};

use crate::helpers::{emit_structured_or, open_daemon, opt_str, writeln_out};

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
    let page = client.view_of("readiness", subject, None, Some(1000), Some(1 << 20))?;
    let view: Value = serde_json::from_str(&page.body)
        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", format!("view readiness: {e}")))?;
    emit_structured_or(ctx, &view, |ctx| render_readiness(ctx.io.stdout, &view))
}

fn render_readiness(out: &mut dyn std::io::Write, view: &Value) -> CliResult<()> {
    let mut checked = std::collections::HashSet::new();
    if let Some(rows) = view.get("rows").and_then(Value::as_array) {
        for r in rows {
            let step = r.get("step").and_then(Value::as_str).unwrap_or("");
            let holds = r.get("holds").and_then(Value::as_bool).unwrap_or(false);
            let detail = r.get("detail").and_then(Value::as_str).unwrap_or("");
            let freshness = r.get("freshness").and_then(Value::as_str).unwrap_or("");
            checked.insert(step_slug(step));
            let mark = if holds { "✓" } else { "✗" };
            let stale = if !freshness.is_empty() && freshness != "current" {
                format!(" ({freshness})")
            } else {
                String::new()
            };
            writeln!(out, "{mark} {step}: {detail}{stale}")
                .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))?;
            if let Some(fix) = r.get("fix").filter(|v| !v.is_null()) {
                writeln!(out, "  fix: {}", describe_action(fix))
                    .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))?;
            }
        }
    }
    if let Some(coverage) = view.get("coverage").and_then(Value::as_array) {
        for entry in coverage {
            let source = entry.get("source").and_then(Value::as_str).unwrap_or("");
            let Some((_, step)) = source.split_once('/') else {
                continue;
            };
            let status = entry.get("status").and_then(Value::as_str).unwrap_or("");
            if checked.contains(step) || status == "checked" {
                continue;
            }
            let detail = match entry.get("detail").and_then(Value::as_str) {
                Some(d) => format!(": {d}"),
                None => String::new(),
            };
            writeln!(out, "? {step} {status}{detail}")
                .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))?;
        }
    }
    Ok(())
}

/// Formats a step name as a lower-case hyphen-separated capability/coverage segment,
/// matching Go's `kernel.StepSlug`.
fn step_slug(name: &str) -> String {
    let mut out = String::new();
    let mut hyphen = false;
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_lowercase() || (ch.is_ascii_digit() && !out.is_empty()) {
            if hyphen && !out.is_empty() {
                out.push('-');
            }
            out.push(ch);
            hyphen = false;
        } else {
            hyphen = true;
        }
    }
    out
}

fn describe_action(action: &Value) -> String {
    let kind = action.get("kind").and_then(Value::as_str).unwrap_or("");
    let title = action.get("title").and_then(Value::as_str).unwrap_or("");
    let args = action
        .get("args")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty());
    if kind == "copy"
        && let Some(arr) = args
    {
        return arr[0].as_str().unwrap_or("").to_owned();
    }
    if kind == "operation"
        && let Some(cap) = action.get("capability").and_then(Value::as_str)
    {
        return format!("{title} ({cap})");
    }
    if kind == "interaction"
        && let Some(op) = action.get("operation").and_then(Value::as_str)
    {
        let attempt = action
            .get("arguments")
            .and_then(|a| a.get("attempt"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return format!("{title} ({op} {attempt})");
    }
    if let Some(arr) = args {
        let joined = arr
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        return format!("{title}: {joined}");
    }
    title.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_renders_rows_fixes_staleness_and_unchecked_coverage() {
        let view: Value = serde_json::from_str(
            r#"{"rows":[
                {"step":"profile","holds":true,"detail":"in place","fix":null,"freshness":"current"},
                {"step":"root helper","holds":false,"detail":"not running","fix":{"kind":"interaction","title":"Answer","operation":"op_01M6GZ0NM81S1D9JQ8GS4GHR61","arguments":{"attempt":"attempt-2"}},"freshness":"stale"}
            ],
            "coverage":[
                {"source":"vpn/profile","status":"checked","freshness":"current","complete":true},
                {"source":"vpn/split-dns","status":"unchecked","freshness":"unknown","complete":false,"detail":"Not checked yet."}
            ]}"#,
        )
        .expect("valid view json");
        let mut stdout = Vec::new();
        render_readiness(&mut stdout, &view).expect("render readiness");
        let got = String::from_utf8(stdout).expect("utf8");
        let want = "✓ profile: in place\n✗ root helper: not running (stale)\n  fix: Answer (op_01M6GZ0NM81S1D9JQ8GS4GHR61 attempt-2)\n? split-dns unchecked: Not checked yet.\n";
        assert_eq!(got, want);
    }
}
