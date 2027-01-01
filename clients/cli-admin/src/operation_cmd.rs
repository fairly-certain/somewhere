//! `operation`, `generations`, `ownership`, `claim`, and `view` commands.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::{FollowOptions, refusal_to_cli};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    emit_json_default, emit_operation, emit_view, flag_bool, key_arg, many_str, no_wait_arg,
    observe_view, open_daemon, opt_str, parse_json_object, refresh_arg, submit_and_emit,
    write_line,
};
use crate::operation_extra;

/// Builds the `operation` command tree.
pub(crate) fn operation_command() -> Command {
    Command::new("operation")
        .about("List swd Operations or act on one: follow, cancel, answer, undo, abandon, migrate, trigger, note, events")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("list")
                .alias("ls")
                .about("List Operations")
                .arg(Arg::new("limit").long("limit"))
                .arg(Arg::new("state").long("state"))
                .arg(Arg::new("running").long("running").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("get")
                .alias("show")
                .about("Show one Operation record")
                .arg(Arg::new("id").required(true)),
        )
        .subcommand(
            Command::new("follow")
                .alias("watch")
                .about("Follow an Operation until it settles")
                .arg(Arg::new("id").required(true)),
        )
        .subcommand(
            Command::new("cancel")
                .about("Request cancellation of an Operation")
                .arg(Arg::new("id").required(true))
                .arg(
                    Arg::new("wait")
                        .long("wait")
                        .action(ArgAction::SetTrue)
                        .help("Wait until the Operation settles"),
                ),
        )
        .subcommand(
            Command::new("answer")
                .about("Answer a waiting Operation ask: --once, --always, or --reject")
                .arg(Arg::new("id").required(true))
                .arg(Arg::new("attempt").long("attempt"))
                .arg(Arg::new("once").long("once").action(ArgAction::SetTrue))
                .arg(Arg::new("always").long("always").action(ArgAction::SetTrue))
                .arg(Arg::new("reject").long("reject").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("wait")
                        .long("wait")
                        .action(ArgAction::SetTrue)
                        .help("Follow the Operation until it settles"),
                ),
        )
        .subcommand(operation_extra::resume_command())
        .subcommand(operation_extra::export_command())
        .subcommand(operation_extra::steer_command())
        .subcommand(operation_extra::queue_command())
        .subcommand(
            Command::new("undo")
                .about("Undo a settled Operation")
                .arg(Arg::new("id").required(true))
                .arg(
                    Arg::new("wait")
                        .long("wait")
                        .action(ArgAction::SetTrue)
                        .help("Wait until the reverse Operation settles"),
                ),
        )
        .subcommand(
            Command::new("abandon")
                .about("Abandon an in-flight Operation")
                .arg(Arg::new("id").required(true))
                .arg(Arg::new("consequence").long("consequence").required(true)),
        )
        .subcommand(
            Command::new("migrate")
                .about("Migrate an in-flight Operation to a Generation")
                .arg(Arg::new("id").required(true))
                .arg(Arg::new("to").long("to").required(true)),
        )
        .subcommand(
            Command::new("trigger")
                .about("Trigger a recurring Operation to run now")
                .arg(Arg::new("id").required(true)),
        )
        .subcommand(
            Command::new("note")
                .about("Attach a note to an Operation")
                .arg(Arg::new("id").required(true))
                .arg(Arg::new("text").required(true)),
        )
        .subcommand(
            Command::new("events")
                .about("Show journal events for an Operation")
                .arg(Arg::new("id").required(true)),
        )
}

/// Validates that exactly one of `--once`, `--always`, `--reject` is selected.
pub(crate) fn resolve_answer_reply(
    once: bool,
    always: bool,
    reject: bool,
) -> CliResult<&'static str> {
    let mut chosen: Option<&'static str> = None;
    for (set, name) in [(once, "once"), (always, "always"), (reject, "reject")] {
        if !set {
            continue;
        }
        if chosen.is_some() {
            return Err(CliError::new(
                "SW_INTENT_ARGUMENTS",
                "give one of --once, --always and --reject",
            ));
        }
        chosen = Some(name);
    }
    chosen.ok_or_else(|| {
        CliError::new(
            "SW_INTENT_ARGUMENTS",
            "give one of --once, --always and --reject",
        )
    })
}

/// Dispatches `operation <sub>`.
pub(crate) fn dispatch_operation(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("list", sub)) => {
            let mut extra = Vec::new();
            if let Some(l) = opt_str(sub, "limit") {
                extra.push(("limit", l));
            }
            if let Some(s) = opt_str(sub, "state") {
                extra.push(("state", s));
            }
            if flag_bool(sub, "running") {
                extra.push(("state", "running"));
            }
            let doc = observe_view(ctx, "operations", false, &extra)?;
            emit_view(
                ctx,
                &doc,
                &[
                    ("ID", "id"),
                    ("CAPABILITY", "capability"),
                    ("STATE", "state"),
                ],
            )
        }
        Some(("get", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let op = open_daemon(ctx)?.hydrated_operation(id)?;
            emit_operation(ctx, &op)
        }
        Some(("follow", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let client = open_daemon(ctx)?;
            let cancel = std::sync::Arc::clone(&ctx.cancel);
            let opts = FollowOptions {
                non_interactive: ctx.opts.non_interactive,
                quiet: ctx.opts.quiet || ctx.opts.format != Format::Table,
                timeout: None,
                poll_interval_ms: 50,
            };
            let op = client.follow_operation(id, opts, &mut ctx.io, cancel.as_ref())?;
            emit_operation(ctx, &op)
        }
        Some(("cancel", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let wait = flag_bool(sub, "wait");
            let client = open_daemon(ctx)?;
            let status = client.cancel_operation(id)?;
            if let Some(ref refusal) = status.refusal {
                emit_structured_refusal(ctx, refusal)?;
                return Err(refusal_to_cli(refusal, None));
            }
            if wait {
                let cancel = std::sync::Arc::clone(&ctx.cancel);
                let opts = FollowOptions {
                    non_interactive: ctx.opts.non_interactive,
                    quiet: ctx.opts.quiet || ctx.opts.format != Format::Table,
                    timeout: None,
                    poll_interval_ms: 50,
                };
                let op = client.follow_operation(id, opts, &mut ctx.io, cancel.as_ref())?;
                return emit_operation(ctx, &op);
            }
            if let Some(op) = status.operation {
                return emit_operation(ctx, &op);
            }
            emit_json_default(
                ctx,
                &json!({ "id": id, "status": format!("{:?}", status.outcome) }),
            )
        }
        Some(("resume", sub)) => operation_extra::dispatch_resume(ctx, sub),
        Some(("export", sub)) => operation_extra::dispatch_export(ctx, sub),
        Some(("steer", sub)) => operation_extra::dispatch_steer_or_queue(
            ctx,
            sub,
            sw_names::KERNEL_OPERATION_STEER_V1,
            "steer",
        ),
        Some(("queue", sub)) => operation_extra::dispatch_steer_or_queue(
            ctx,
            sub,
            sw_names::KERNEL_OPERATION_QUEUE_V1,
            "queue",
        ),
        Some(("answer", sub)) => operation_extra::dispatch_answer(ctx, sub),
        Some(("undo", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let wait = flag_bool(sub, "wait");
            let client = open_daemon(ctx)?;
            let res = client.undo_operation(id)?;
            if let Some(ref refusal) = res.refusal {
                emit_structured_refusal(ctx, refusal)?;
                return Err(refusal_to_cli(refusal, None));
            }
            if let Some(op) = res.operation {
                if wait {
                    let cancel = std::sync::Arc::clone(&ctx.cancel);
                    let opts = FollowOptions {
                        non_interactive: ctx.opts.non_interactive,
                        quiet: ctx.opts.quiet || ctx.opts.format != Format::Table,
                        timeout: None,
                        poll_interval_ms: 50,
                    };
                    let settled =
                        client.follow_operation(&op.id, opts, &mut ctx.io, cancel.as_ref())?;
                    return emit_operation(ctx, &settled);
                }
                return emit_operation(ctx, &op);
            }
            emit_json_default(
                ctx,
                &json!({ "id": id, "outcome": format!("{:?}", res.outcome) }),
            )
        }
        Some(("abandon", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let consequence = opt_str(sub, "consequence").unwrap_or_default();
            let res = open_daemon(ctx)?.abandon_operation(id, consequence)?;
            if let Some(ref refusal) = res.refusal {
                emit_structured_refusal(ctx, refusal)?;
                return Err(refusal_to_cli(refusal, None));
            }
            emit_json_default(
                ctx,
                &json!({ "id": id, "outcome": format!("{:?}", res.outcome) }),
            )
        }
        Some(("migrate", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let to = opt_str(sub, "to").unwrap_or("current");
            let to_json = if let Ok(n) = to.parse::<u64>() {
                json!({ "registry": n }).to_string()
            } else {
                json!({ "to": to }).to_string()
            };
            let client = open_daemon(ctx)?;
            let res = client
                .core()?
                .migrate(id.to_owned(), to_json)
                .map_err(sw_client_cli_core::daemon::core_err_to_cli)?;
            emit_json_default(
                ctx,
                &json!({ "id": id, "outcome": format!("{:?}", res.outcome) }),
            )
        }
        Some(("trigger", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let res = open_daemon(ctx)?.trigger_operation(id)?;
            emit_json_default(
                ctx,
                &json!({ "id": id, "outcome": format!("{:?}", res.outcome) }),
            )
        }
        Some(("note", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let text = opt_str(sub, "text").unwrap_or_default();
            submit_and_emit(
                ctx,
                sw_names::KERNEL_OPERATION_NOTE_V1,
                &json!({ "operation": id, "note": text }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("events", sub)) => {
            let id = opt_str(sub, "id").unwrap_or_default();
            let op = open_daemon(ctx)?.operation_raw(id)?;
            emit_operation(ctx, &op)
        }
        _ => Err(CliError::new("SW_USAGE", "choose an operation subcommand")),
    }
}

/// Builds the `generations` command.
pub(crate) fn generations_command() -> Command {
    Command::new("generations")
        .about("Show pinned registry and schema Generations in swd")
        .arg(refresh_arg())
}

/// Dispatches `generations`.
pub(crate) fn dispatch_generations(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let doc = observe_view(ctx, "generations", flag_bool(matches, "refresh"), &[])?;
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &doc.first_page);
    }
    if doc.rows.is_empty() {
        return write_line(ctx.io.stdout, "(none)");
    }
    let mut table = HumanTable::new(ctx.opts.no_color, ["CAPABILITY", "OPERATIONS", "MIGRATION"]);
    for row in &doc.rows {
        let cap = row
            .get("capability")
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_owned();
        let ops = row
            .get("operations")
            .and_then(Value::as_array)
            .map(|arr| {
                let ids: Vec<&str> = arr
                    .iter()
                    .filter_map(|o| o.get("id").and_then(Value::as_str))
                    .collect();
                if ids.is_empty() {
                    "-".to_owned()
                } else {
                    ids.join(", ")
                }
            })
            .unwrap_or_else(|| "-".to_owned());
        let mig = match row.get("migration") {
            Some(Value::Null) | None => "-".to_owned(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        };
        table.add_row([cap, ops, mig]);
    }
    table
        .render(ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

pub(crate) fn emit_structured_refusal(
    ctx: &mut CliCtx<'_>,
    refusal: &sw_client_core::Refusal,
) -> CliResult<()> {
    if ctx.opts.format.is_structured() && !refusal.body.trim().is_empty() {
        if let Ok(val) = serde_json::from_str::<Value>(&refusal.body) {
            encode(ctx.io.stdout, ctx.opts.format, &val)?;
        } else {
            write_line(ctx.io.stdout, &refusal.body)?;
        }
    }
    Ok(())
}

/// Builds the `ownership` command tree.
pub(crate) fn ownership_command() -> Command {
    Command::new("ownership")
        .about("Show what swd owns, what stands unknown, and what is unaccounted")
        .subcommand(Command::new("list").about("List ownership rows"))
        .subcommand(
            Command::new("resolve")
                .about("Resolve an unknown Operation on an owned resource or kept Lease")
                .arg(Arg::new("resource").required(true))
                .arg(Arg::new("resolution").long("resolution").required(true))
                .arg(Arg::new("evidence").long("evidence").required(true))
                .arg(Arg::new("unknown").long("unknown")),
        )
}

/// Dispatches `ownership`.
pub(crate) fn dispatch_ownership(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("resolve", sub)) => {
            let res = opt_str(sub, "resolution").unwrap_or_default();
            let ev = opt_str(sub, "evidence").unwrap_or_default();
            let mut payload = json!({
                "resource": opt_str(sub, "resource").unwrap_or_default(),
                "resolution": res,
                "evidence": ev
            });
            if let Some(u) = opt_str(sub, "unknown") {
                payload["unknown"] = json!(u);
            }
            submit_and_emit(
                ctx,
                sw_names::KERNEL_RESOURCE_RESOLVE_V1,
                &payload,
                None,
                false,
            )?;
            Ok(())
        }
        _ => {
            let doc = observe_view(ctx, "ownership", false, &[])?;
            emit_view(
                ctx,
                &doc,
                &[("RESOURCE", "resource"), ("STANDING", "standing")],
            )
        }
    }
}

/// Builds the `claim` command tree.
pub(crate) fn claim_command() -> Command {
    Command::new("claim")
        .about("Assert, retract, and list principal claims in swd's claims View")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("assert")
                .about("Assert a principal claim via claims.assert.v1")
                .arg(Arg::new("subject").required(true))
                .arg(Arg::new("type").required(true))
                .arg(Arg::new("value"))
                .arg(Arg::new("object").long("object"))
                .arg(Arg::new("value-flag").long("value"))
                .arg(Arg::new("note").long("note"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("retract")
                .about("Retract a principal claim via claims.retract.v1")
                .arg(Arg::new("subject").required(true))
                .arg(Arg::new("type").required(true))
                .arg(Arg::new("value"))
                .arg(Arg::new("object").long("object"))
                .arg(Arg::new("value-flag").long("value"))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("list")
                .alias("ls")
                .about("List claims from swd's claims View")
                .arg(refresh_arg()),
        )
}

/// Dispatches `claim <sub>`.
pub(crate) fn dispatch_claim(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("assert", sub)) => {
            let subject = opt_str(sub, "subject").unwrap_or_default();
            let ctype = opt_str(sub, "type").unwrap_or_default();
            let obj = if let Some(raw_obj) = opt_str(sub, "object") {
                Value::Object(parse_json_object(raw_obj, "--object")?)
            } else {
                let val = opt_str(sub, "value-flag")
                    .or_else(|| opt_str(sub, "value"))
                    .unwrap_or("");
                if val.trim().is_empty() {
                    return Err(CliError::new(
                        "SW_CLAIM_VALUE_REQUIRED",
                        "pass a claim value argument, --value, or --object JSON",
                    ));
                }
                json!({ "kind": "value", "value": val })
            };
            let mut payload = json!({ "subject": subject, "type": ctype, "object": obj });
            if let Some(note) = opt_str(sub, "note") {
                payload["note"] = json!(note);
            }
            submit_and_emit(
                ctx,
                sw_names::CLAIMS_ASSERT_V1,
                &payload,
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("retract", sub)) => {
            let subject = opt_str(sub, "subject").unwrap_or_default();
            let ctype = opt_str(sub, "type").unwrap_or_default();
            let mut payload = json!({ "subject": subject, "type": ctype });
            if let Some(raw_obj) = opt_str(sub, "object") {
                payload["object"] = Value::Object(parse_json_object(raw_obj, "--object")?);
            } else if let Some(val) = opt_str(sub, "value-flag").or_else(|| opt_str(sub, "value"))
                && !val.trim().is_empty()
            {
                payload["object"] = json!({ "kind": "value", "value": val });
            }
            submit_and_emit(
                ctx,
                sw_names::CLAIMS_RETRACT_V1,
                &payload,
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("list", sub)) => {
            let doc = observe_view(ctx, "claims", flag_bool(sub, "refresh"), &[])?;
            emit_view(ctx, &doc, &[])
        }
        _ => Err(CliError::new(
            "SW_USAGE",
            "choose claim assert, retract, or list",
        )),
    }
}

/// Builds the `view` command.
pub(crate) fn view_command() -> Command {
    Command::new("view")
        .about("Read a named swd View")
        .arg(Arg::new("name").required(true))
        .arg(
            Arg::new("arg")
                .long("arg")
                .action(ArgAction::Append)
                .help("Query argument as name=value"),
        )
        .arg(refresh_arg())
}

/// Dispatches `view <name>`.
pub(crate) fn dispatch_view(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let name = opt_str(matches, "name").unwrap_or_default();
    let mut owned_pairs = Vec::new();
    for raw in many_str(matches, "arg") {
        let Some((k, v)) = raw.split_once('=') else {
            return Err(CliError::new(
                "SW_USAGE",
                format!("--arg {raw:?} must be name=value"),
            ));
        };
        owned_pairs.push((k.to_owned(), v.to_owned()));
    }
    let refs: Vec<(&str, &str)> = owned_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let doc = observe_view(ctx, name, flag_bool(matches, "refresh"), &refs)?;
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &doc.first_page);
    }
    if doc.rows.is_empty() {
        return write_line(ctx.io.stdout, "(none)");
    }
    emit_view(ctx, &doc, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_answer_requires_single_explicit_decision() {
        assert_eq!(
            resolve_answer_reply(false, false, false).unwrap_err().code,
            "SW_INTENT_ARGUMENTS"
        );
        assert_eq!(
            resolve_answer_reply(true, true, false).unwrap_err().code,
            "SW_INTENT_ARGUMENTS"
        );
        assert_eq!(
            resolve_answer_reply(true, false, true).unwrap_err().code,
            "SW_INTENT_ARGUMENTS"
        );
        assert_eq!(
            resolve_answer_reply(false, true, true).unwrap_err().code,
            "SW_INTENT_ARGUMENTS"
        );
        assert_eq!(resolve_answer_reply(true, false, false).unwrap(), "once");
        assert_eq!(resolve_answer_reply(false, true, false).unwrap(), "always");
        assert_eq!(resolve_answer_reply(false, false, true).unwrap(), "reject");
    }
}
