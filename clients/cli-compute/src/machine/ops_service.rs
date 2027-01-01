//! `machine service` and `machine component` command handlers.

use clap::ArgMatches;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_intent_types::machines::{
    MachineServiceEnsure, MachineServiceInspect, MachineServiceReady, MachineServiceStop,
};

use crate::helpers::{
    open_daemon, render_operation_outcome, resolve_machine, submit_typed_cmd, write_line,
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
    let needs_argv = match action {
        "stop" | "inspect" | "status" | "ready" => false,
        "start" | "restart" => true,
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
    let instance = m.instance();
    let machine = m.machine;
    if action == "restart" {
        let stop_args = MachineServiceStop {
            machine: machine.clone(),
            instance: instance.clone(),
            slot: slot.to_owned(),
            ..MachineServiceStop::default()
        };
        let _ = submit_typed_cmd(ctx, &stop_args, None, false, None)?;
    }
    let op = match action {
        "stop" => submit_typed_cmd(
            ctx,
            &MachineServiceStop {
                machine: machine.clone(),
                instance,
                slot: slot.to_owned(),
                ..MachineServiceStop::default()
            },
            None,
            false,
            None,
        )?,
        "start" | "restart" => submit_typed_cmd(
            ctx,
            &MachineServiceEnsure {
                machine: machine.clone(),
                instance,
                slot: slot.to_owned(),
                argv,
                ..MachineServiceEnsure::default()
            },
            None,
            false,
            None,
        )?,
        "inspect" | "status" => submit_typed_cmd(
            ctx,
            &MachineServiceInspect {
                machine: machine.clone(),
                instance,
                slot: slot.to_owned(),
                ..MachineServiceInspect::default()
            },
            None,
            false,
            None,
        )?,
        "ready" => submit_typed_cmd(
            ctx,
            &MachineServiceReady {
                machine: machine.clone(),
                instance,
                slot: slot.to_owned(),
                ..MachineServiceReady::default()
            },
            None,
            false,
            None,
        )?,
        _ => unreachable!("action validated above"),
    };
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("service {action} {slot} on {machine} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_component(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    cmd_service(ctx, sub)
}
