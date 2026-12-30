//! `machine service` and `machine component` command handlers.

use clap::ArgMatches;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    open_daemon, render_operation_outcome, resolve_machine, submit_intent_cmd, write_line,
};

pub(crate) fn cmd_service(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let action = sub
        .get_one::<String>("action")
        .map(String::as_str)
        .unwrap_or("");
    let slot = sub
        .get_one::<String>("component")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if slot.is_empty() {
        return Err(CliError::new(
            "SW_SERVICE_SLOT_INVALID",
            "service slot must not be empty",
        ));
    }
    let (cap, needs_argv) = match action {
        "stop" => (sw_names::MACHINE_SERVICE_STOP_V1, false),
        "start" | "restart" => (sw_names::MACHINE_SERVICE_ENSURE_V1, true),
        "inspect" | "status" => (sw_names::MACHINE_SERVICE_INSPECT_V1, false),
        "ready" => (sw_names::MACHINE_SERVICE_READY_V1, false),
        other => {
            return Err(CliError::new(
                "SW_SERVICE_ACTION_INVALID",
                format!(
                    "unknown service action {other:?}; expected start, stop, restart, inspect, status, or ready"
                ),
            ));
        }
    };
    let argv: Vec<String> = sub
        .get_many::<String>("command")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if needs_argv && argv.is_empty() {
        return Err(CliError::new(
            "SW_SERVICE_ARGV_REQUIRED",
            format!("`{action}` requires a service command argv; pass `-- <command> [args...]`"),
        ));
    }
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(&client, target, None)?
    };
    if action == "restart" {
        let stop_args = json!({
            "machine": m.machine,
            "slot": slot,
        });
        let _ = submit_intent_cmd(
            ctx,
            sw_names::MACHINE_SERVICE_STOP_V1,
            &stop_args,
            None,
            false,
            None,
        )?;
    }
    let mut args = serde_json::Map::new();
    args.insert("machine".to_owned(), json!(m.machine));
    args.insert("slot".to_owned(), json!(slot));
    if needs_argv {
        args.insert("argv".to_owned(), json!(argv));
    }
    let op = submit_intent_cmd(ctx, cap, &Value::Object(args), None, false, None)?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("service {action} {slot} on {} ({})", m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_component(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    cmd_service(ctx, sub)
}
