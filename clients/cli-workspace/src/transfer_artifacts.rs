//! `transfer` and `artifacts` commands (mounted under `sw fs` and as hidden legacy root aliases).

use std::collections::HashMap;
use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, read_view_unwrapped,
    submit_and_follow_json, writeln_out,
};

/// Builds the `transfer` clap command.
pub fn transfer_command() -> Command {
    Command::new("transfer")
        .alias("transfers")
        .about("Inspect, resume, and cancel verified file transfers recorded by swd")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .arg(
                    Arg::new("refresh")
                        .long("refresh")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("machine").long("machine"))
                .arg(Arg::new("state").long("state")),
        )
        .subcommand(
            Command::new("show").arg(Arg::new("id").required(true)).arg(
                Arg::new("refresh")
                    .long("refresh")
                    .action(ArgAction::SetTrue),
            ),
        )
        .subcommand(
            Command::new("resume")
                .arg(Arg::new("transfer-id").required(true))
                .arg(Arg::new("machine").long("machine"))
                .arg(Arg::new("instance").long("instance"))
                .arg(Arg::new("remote-path").long("remote-path"))
                .arg(Arg::new("expected-sha256").long("expected-sha256"))
                .arg(
                    Arg::new("no-wait")
                        .long("no-wait")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(Command::new("cancel").arg(Arg::new("operation-id").required(true)))
}

/// Builds the `artifacts` clap command.
pub fn artifacts_command() -> Command {
    Command::new("artifacts")
        .alias("artifact")
        .about("List, download, publish, materialize, and retire Context-scoped durable artefacts")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .arg(
                    Arg::new("refresh")
                        .long("refresh")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("state").long("state")),
        )
        .subcommand(
            Command::new("get")
                .arg(Arg::new("artifact-id").required(true))
                .arg(Arg::new("dest-path").required(true))
                .arg(Arg::new("expected-sha256").long("expected-sha256")),
        )
        .subcommand(
            Command::new("publish")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("guest-path").required(true))
                .arg(Arg::new("expected-sha256").long("expected-sha256"))
                .arg(
                    Arg::new("no-wait")
                        .long("no-wait")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("materialize")
                .arg(Arg::new("artifact-id").required(true))
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("guest-path").required(true))
                .arg(Arg::new("mode").long("mode"))
                .arg(
                    Arg::new("no-wait")
                        .long("no-wait")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("retire")
                .arg(Arg::new("artifact-id").required(true))
                .arg(
                    Arg::new("no-wait")
                        .long("no-wait")
                        .action(ArgAction::SetTrue),
                ),
        )
}

/// Dispatches `transfer <subcommand>`.
pub fn run_transfer(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((sub, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify a transfer subcommand"));
    };
    let client = open_daemon(ctx)?;
    match sub {
        "ls" => {
            let mut args = HashMap::new();
            if sub_m.get_flag("refresh") {
                args.insert("max_age".to_owned(), "0".to_owned());
            }
            let rows = read_view_unwrapped(&client, "transfers", &args)?;
            let want_m = opt_str(sub_m, "machine");
            let want_s = opt_str(sub_m, "state");
            let filtered: Vec<Value> = rows
                .into_iter()
                .filter(|r| {
                    want_m.is_none_or(|m| r.get("machine").and_then(Value::as_str) == Some(m))
                        && want_s.is_none_or(|s| {
                            r.get("state")
                                .and_then(Value::as_str)
                                .is_some_and(|st| st.eq_ignore_ascii_case(s))
                        })
                })
                .collect();
            emit_structured_or(ctx, &filtered, |ctx| {
                let mut table = HumanTable::new(
                    ctx.opts.no_color,
                    ["ID", "MACHINE", "DIRECTION", "STATE", "PATH"],
                );
                for r in &filtered {
                    table.add_row([
                        r.get("transfer_id").and_then(Value::as_str).unwrap_or("-"),
                        r.get("machine").and_then(Value::as_str).unwrap_or("-"),
                        r.get("direction").and_then(Value::as_str).unwrap_or("-"),
                        r.get("state").and_then(Value::as_str).unwrap_or("-"),
                        r.get("remote_path").and_then(Value::as_str).unwrap_or("-"),
                    ]);
                }
                table
                    .render(ctx.io.stdout)
                    .map_err(|e| CliError::new("SW_IO", e.to_string()))
            })
        }
        "show" => {
            let id = sub_m
                .get_one::<String>("id")
                .map(String::as_str)
                .unwrap_or("");
            let rows = read_view_unwrapped(&client, "transfers", &HashMap::new())?;
            if let Some(found) = rows
                .into_iter()
                .find(|r| r.get("transfer_id").and_then(Value::as_str) == Some(id))
            {
                return emit_structured_or(ctx, &found, |ctx| writeln_out(ctx, &found.to_string()));
            }
            if id.starts_with("op_") {
                let op = client.hydrated_operation(id)?;
                let doc: Value = serde_json::from_str(&op.body).unwrap_or(Value::Null);
                return emit_structured_or(ctx, &doc, |ctx| writeln_out(ctx, &doc.to_string()));
            }
            Err(CliError::new(
                "SW_TRANSFER_NOT_FOUND",
                format!("transfer {id:?} was not found in the transfers View"),
            ))
        }
        "resume" => {
            let tid = sub_m
                .get_one::<String>("transfer-id")
                .map(String::as_str)
                .unwrap_or("");
            let mut args = json!({ "transfer_id": tid });
            if let Some(m) = opt_str(sub_m, "machine") {
                args["machine"] = json!(m);
            }
            if let Some(i) = opt_str(sub_m, "instance") {
                args["instance"] = json!(i);
            }
            if let Some(rp) = opt_str(sub_m, "remote-path") {
                args["remote_path"] = json!(rp);
            }
            if let Some(sha) = opt_str(sub_m, "expected-sha256") {
                args["expected_sha256"] = json!(sha);
            }
            let no_wait = sub_m.get_flag("no-wait");
            let (op, _) = submit_and_follow_json(
                ctx,
                &client,
                sw_names::MACHINE_TRANSFER_RESUME_V1,
                &args,
                None,
                no_wait,
            )?;
            let res = extract_op_result(&op);
            emit_structured_or(ctx, &res, |ctx| {
                writeln_out(ctx, &format!("Resumed transfer {tid} (op={})", op.id))
            })
        }
        "cancel" => {
            let op_id = sub_m
                .get_one::<String>("operation-id")
                .map(String::as_str)
                .unwrap_or("");
            let status = client.cancel_operation(op_id)?;
            let payload = json!({ "operation": op_id, "status": format!("{status:?}") });
            emit_structured_or(ctx, &payload, |ctx| {
                writeln_out(ctx, &format!("Requested cancel for {op_id}"))
            })
        }
        other => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown transfer subcommand {other:?}"),
        )),
    }
}

/// Dispatches `artifacts <subcommand>`.
pub fn run_artifacts(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((sub, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify an artifacts subcommand"));
    };
    let client = open_daemon(ctx)?;
    match sub {
        "ls" => {
            let mut args = HashMap::new();
            if sub_m.get_flag("refresh") {
                args.insert("max_age".to_owned(), "0".to_owned());
            }
            let rows = read_view_unwrapped(&client, "artifacts", &args)?;
            let want_s = opt_str(sub_m, "state");
            let filtered: Vec<Value> = rows
                .into_iter()
                .filter(|r| {
                    want_s.is_none_or(|s| {
                        r.get("state")
                            .and_then(Value::as_str)
                            .is_some_and(|st| st.eq_ignore_ascii_case(s))
                    })
                })
                .collect();
            emit_structured_or(ctx, &filtered, |ctx| {
                let mut table =
                    HumanTable::new(ctx.opts.no_color, ["ID", "STATE", "BYTES", "PATH"]);
                for r in &filtered {
                    table.add_row([
                        r.get("artifact_id").and_then(Value::as_str).unwrap_or("-"),
                        r.get("state").and_then(Value::as_str).unwrap_or("-"),
                        &r.get("size_bytes")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .to_string(),
                        r.get("path").and_then(Value::as_str).unwrap_or("-"),
                    ]);
                }
                table
                    .render(ctx.io.stdout)
                    .map_err(|e| CliError::new("SW_IO", e.to_string()))
            })
        }
        "get" => {
            let aid = sub_m
                .get_one::<String>("artifact-id")
                .map(String::as_str)
                .unwrap_or("");
            let dest = sub_m
                .get_one::<String>("dest-path")
                .map(String::as_str)
                .unwrap_or("");
            let expected = opt_str(sub_m, "expected-sha256");
            let resp = client.raw_get(&format!("/v1/offload/artifacts/{aid}"), &[])?;
            if resp.status != 200 {
                return Err(CliError::new(
                    "SW_RUN_ARTIFACT_MISSING",
                    format!("artifact {aid} fetch failed with HTTP {}", resp.status),
                ));
            }
            let got_sha = crate::fs_sync::format_hex(&Sha256::digest(&resp.body));
            if let Some(exp) = expected {
                let clean = exp.trim().strip_prefix("sha256:").unwrap_or(exp.trim());
                if !clean.eq_ignore_ascii_case(&got_sha) {
                    return Err(CliError::new(
                        "SW_RUN_ARTIFACT_DIGEST",
                        format!("artifact {aid} digest {got_sha} does not match expected {clean}"),
                    ));
                }
            }
            write_atomic(Path::new(dest), &resp.body, 0o600, 0o700)?;
            let payload = json!({
                "artifact_id": aid,
                "dest_path": dest,
                "size_bytes": resp.body.len(),
                "sha256": got_sha,
            });
            emit_structured_or(ctx, &payload, |ctx| {
                writeln_out(
                    ctx,
                    &format!("Downloaded {aid} -> {dest} ({} bytes)", resp.body.len()),
                )
            })
        }
        "publish" => {
            let machine = sub_m
                .get_one::<String>("machine")
                .map(String::as_str)
                .unwrap_or("");
            let guest_path = sub_m
                .get_one::<String>("guest-path")
                .map(String::as_str)
                .unwrap_or("");
            let mut args = json!({ "machine": machine, "path": guest_path });
            if let Some(exp) = opt_str(sub_m, "expected-sha256") {
                args["expected_sha256"] = json!(exp);
            }
            let no_wait = sub_m.get_flag("no-wait");
            let (op, _) = submit_and_follow_json(
                ctx,
                &client,
                sw_names::ARTIFACTS_PUBLISH_V1,
                &args,
                None,
                no_wait,
            )?;
            let res = extract_op_result(&op);
            emit_structured_or(ctx, &res, |ctx| {
                writeln_out(
                    ctx,
                    &format!("Published {machine}:{guest_path} (op={})", op.id),
                )
            })
        }
        "materialize" => {
            let aid = sub_m
                .get_one::<String>("artifact-id")
                .map(String::as_str)
                .unwrap_or("");
            let machine = sub_m
                .get_one::<String>("machine")
                .map(String::as_str)
                .unwrap_or("");
            let guest_path = sub_m
                .get_one::<String>("guest-path")
                .map(String::as_str)
                .unwrap_or("");
            let mut args = json!({ "artifact_id": aid, "machine": machine, "path": guest_path });
            if let Some(m) = opt_str(sub_m, "mode") {
                args["mode"] = json!(m);
            }
            let no_wait = sub_m.get_flag("no-wait");
            let (op, _) = submit_and_follow_json(
                ctx,
                &client,
                sw_names::ARTIFACTS_MATERIALIZE_V1,
                &args,
                None,
                no_wait,
            )?;
            let res = extract_op_result(&op);
            emit_structured_or(ctx, &res, |ctx| {
                writeln_out(
                    ctx,
                    &format!(
                        "Materialized {aid} -> {machine}:{guest_path} (op={})",
                        op.id
                    ),
                )
            })
        }
        "retire" => {
            let aid = sub_m
                .get_one::<String>("artifact-id")
                .map(String::as_str)
                .unwrap_or("");
            let args = json!({ "artifact_id": aid });
            let no_wait = sub_m.get_flag("no-wait");
            let (op, _) = submit_and_follow_json(
                ctx,
                &client,
                sw_names::ARTIFACTS_RETIRE_V1,
                &args,
                None,
                no_wait,
            )?;
            let res = extract_op_result(&op);
            emit_structured_or(ctx, &res, |ctx| {
                writeln_out(ctx, &format!("Retired artifact {aid} (op={})", op.id))
            })
        }
        other => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown artifacts subcommand {other:?}"),
        )),
    }
}
