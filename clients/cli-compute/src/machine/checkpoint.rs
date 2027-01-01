//! `machine checkpoint`, `capture`, `restore`, `revert`, `fork`, `base`, and `upgrade-guest`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    confirm_destructive, key_arg, no_wait_arg, open_daemon, operation_result_value,
    render_operation_outcome, resolve_machine, submit_intent_cmd, write_line,
};

/// Resolves `target` against the `machines` View so every intent carries the canonical
/// `<instance>/<name>` reference and its provider instance.
fn resolve_target(ctx: &CliCtx<'_>, target: &str) -> CliResult<crate::helpers::ResolvedMachine> {
    let client = open_daemon(ctx)?;
    resolve_machine(&client, target, None)
}

pub(crate) fn checkpoint_command() -> Command {
    Command::new("checkpoint")
        .about("Act on a machine's sealed checkpoints")
        .subcommand(
            Command::new("create")
                .visible_alias("seal")
                .about("Seal a checkpoint of a stopped machine through swd")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("instance").long("instance"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("retire")
                .about("Retire a sealed checkpoint so nothing restores from it again")
                .arg(Arg::new("operation").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
}

pub(crate) fn capture_command() -> Command {
    Command::new("capture")
        .about("Capture a stopped machine's disk state as a sealed checkpoint")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("instance").long("instance"))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn restore_command() -> Command {
    Command::new("restore")
        .about("Restore a machine from a sealed checkpoint")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("checkpoint").long("checkpoint"))
        .arg(Arg::new("start").long("start").action(ArgAction::SetTrue))
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn revert_command() -> Command {
    Command::new("revert")
        .about("Put a machine back to a sealed checkpoint in place")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("checkpoint").long("checkpoint"))
        .arg(Arg::new("start").long("start").action(ArgAction::SetTrue))
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn fork_command() -> Command {
    Command::new("fork")
        .about("Fork a stopped machine into copies with their own identity")
        .arg(Arg::new("machine").required(true))
        .arg(
            Arg::new("copy")
                .long("copy")
                .required(true)
                .action(ArgAction::Append),
        )
        .arg(Arg::new("checkpoint").long("checkpoint"))
        .arg(Arg::new("keep").long("keep").action(ArgAction::SetTrue))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn base_command() -> Command {
    Command::new("base")
        .about("Inspect base freshness and select retained imported generations")
        .subcommand(
            Command::new("status")
                .about("Read cached base evidence without starting a guest")
                .arg(
                    Arg::new("check-remotes")
                        .long("check-remotes")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(Command::new("history").about("List all admitted imported generations"))
        .subcommand(
            Command::new("rollback")
                .about("Select an admitted generation for future ticket clones")
                .arg(Arg::new("generation-id").required(true)),
        )
}

pub(crate) fn upgrade_guest_command() -> Command {
    Command::new("upgrade-guest")
        .about("Stage and activate the latest guest companion inside a machine")
        .arg(Arg::new("machine").required(true))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn dispatch_checkpoint(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    match sub.subcommand() {
        Some(("create", s)) => cmd_capture(ctx, s),
        Some(("retire", s)) => {
            let op_id = s
                .get_one::<String>("operation")
                .map(String::as_str)
                .unwrap_or("");
            let op = submit_intent_cmd(
                ctx,
                sw_names::MACHINE_CHECKPOINT_RETIRE_V1,
                &json!({ "checkpoint": op_id }),
                s.get_one::<String>("key").map(String::as_str),
                s.get_flag("no-wait"),
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(
                    &mut *ctx.io.stdout,
                    format!("retired checkpoint {op_id} ({})", op.id),
                )
            })
        }
        _ => Err(CliError::new(
            "SW_USAGE",
            "expected `checkpoint create <machine>` or `checkpoint retire <operation>`",
        )),
    }
}

pub(crate) fn cmd_capture(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let m = if let Some(instance) = sub.get_one::<String>("instance") {
        let (prefix, name) = target
            .split_once('/')
            .map_or((None, target), |(q, n)| (Some(q), n));
        let m = resolve_target(ctx, &format!("{instance}/{name}"))?;
        if !m.provider_instance.eq_ignore_ascii_case(instance)
            || prefix.is_some_and(|q| {
                !q.eq_ignore_ascii_case(instance) && !q.eq_ignore_ascii_case(&m.provider)
            })
        {
            return Err(CliError::new(
                "SW_MACHINE_NAME_INVALID",
                format!("{target:?} does not name a machine on instance {instance:?}"),
            ));
        }
        m
    } else {
        resolve_target(ctx, target)?
    };
    let machine = &m.machine;
    let args = m.intent_args();
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_CHECKPOINT_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        let res = operation_result_value(op);
        let capture = res
            .get("sealed")
            .and_then(|s| s.get("capture"))
            .or_else(|| res.get("machine").and_then(|m| m.get("capture")))
            .and_then(Value::as_str)
            .unwrap_or("");
        let extra = if capture.is_empty() {
            String::new()
        } else {
            format!(" capture={capture}")
        };
        write_line(
            &mut *ctx.io.stdout,
            format!("checkpoint {machine} ({}){extra}", op.id),
        )
    })
}

pub(crate) fn cmd_restore(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    cmd_revert(ctx, sub)
}

pub(crate) fn cmd_revert(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let m = resolve_target(ctx, target)?;
    let machine = &m.machine;
    let checkpoint = sub.get_one::<String>("checkpoint").map(String::as_str);
    let yes = sub.get_flag("yes");
    let target_desc = checkpoint.unwrap_or("its last sealed checkpoint");
    confirm_destructive(
        ctx,
        yes,
        &format!("Revert {machine} disk state in place to {target_desc}?"),
        &format!("Re-run with `sw machine revert {machine} --yes` to skip confirmation."),
    )?;
    let mut args = m.intent_args();
    if let Some(cp) = checkpoint {
        args.insert("checkpoint".to_owned(), json!(cp));
    }
    if sub.get_flag("start") {
        args.insert("start".to_owned(), json!(true));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_REVERT_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("reverted {machine} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_fork(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let m = resolve_target(ctx, target)?;
    let machine = &m.machine;
    let copies: Vec<String> = sub
        .get_many::<String>("copy")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if copies.is_empty() {
        return Err(CliError::new(
            "SW_MACHINE_NAME_INVALID",
            "name at least one copy with --copy",
        ));
    }
    let mut args = m.intent_args();
    args.insert("copies".to_owned(), json!(copies));
    if let Some(cp) = sub.get_one::<String>("checkpoint") {
        args.insert("checkpoint".to_owned(), json!(cp));
    }
    if sub.get_flag("keep") {
        args.insert("keep".to_owned(), json!(true));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_FORK_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("forked {machine} -> {} ({})", copies.join(", "), op.id),
        )
    })
}

pub(crate) fn dispatch_base(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    match sub.subcommand() {
        Some(("status", s)) => {
            let check = s.get_flag("check-remotes");
            let op = submit_intent_cmd(
                ctx,
                sw_names::MACHINE_BASE_STATUS_V1,
                &json!({ "check_remotes": check }),
                None,
                false,
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(&mut *ctx.io.stdout, format!("base status ({})", op.id))
            })
        }
        Some(("history", _)) => {
            let op = submit_intent_cmd(
                ctx,
                sw_names::MACHINE_BASE_HISTORY_V1,
                &json!({}),
                None,
                false,
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(&mut *ctx.io.stdout, format!("base history ({})", op.id))
            })
        }
        Some(("rollback", s)) => {
            let generation = s
                .get_one::<String>("generation-id")
                .map(String::as_str)
                .unwrap_or("");
            let op = submit_intent_cmd(
                ctx,
                sw_names::MACHINE_BASE_SELECT_V1,
                &json!({ "generation_id": generation }),
                None,
                false,
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(
                    &mut *ctx.io.stdout,
                    format!("selected base {generation} ({})", op.id),
                )
            })
        }
        _ => Err(CliError::new(
            "SW_USAGE",
            "expected `base status`, `base history`, or `base rollback <generation-id>`",
        )),
    }
}

pub(crate) fn cmd_upgrade_guest(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let m = resolve_target(ctx, target)?;
    let machine = &m.machine;
    let op = submit_intent_cmd(
        ctx,
        sw_names::GUEST_UPGRADE_V1,
        &Value::Object(m.intent_args()),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("upgraded guest companion on {machine} ({})", op.id),
        )
    })
}
