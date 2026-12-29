//! `sw offload` command (hidden legacy): `advise`, `run`, `status`, `artifacts`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::json;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, parse_timeout_arg,
    submit_and_follow_json, writeln_out,
};

/// Builds the hidden `sw offload` clap command.
pub fn command() -> Command {
    Command::new("offload")
        .hide(true)
        .about("Route and execute repo workloads locally or on remote Somewhere compute")
        .subcommand_required(true)
        .subcommand(
            Command::new("advise")
                .about("Advise local, bound-sandbox, included-pool, or PAYG placement")
                .arg(Arg::new("workload"))
                .arg(Arg::new("instance").long("instance"))
                .arg(Arg::new("mode").long("mode"))
                .arg(Arg::new("residency").long("residency"))
                .arg(
                    Arg::new("shards")
                        .long("shards")
                        .value_parser(clap::value_parser!(u32)),
                )
                .arg(
                    Arg::new("allow-payg")
                        .long("allow-payg")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("budget-per-hour")
                        .long("budget-per-hour")
                        .value_parser(clap::value_parser!(f64)),
                )
                .arg(Arg::new("manifest").long("manifest"))
                .arg(Arg::new("argv").last(true).num_args(0..)),
        )
        .subcommand(
            Command::new("run")
                .about("Execute a workload locally or on a remote sandbox")
                .arg(Arg::new("workload"))
                .arg(Arg::new("mode").long("mode"))
                .arg(Arg::new("instance").long("instance"))
                .arg(Arg::new("strategy").long("strategy"))
                .arg(Arg::new("repo-dir").long("repo-dir"))
                .arg(Arg::new("manifest").long("manifest"))
                .arg(Arg::new("dest").long("dest"))
                .arg(
                    Arg::new("shards")
                        .long("shards")
                        .value_parser(clap::value_parser!(u32)),
                )
                .arg(Arg::new("residency").long("residency"))
                .arg(
                    Arg::new("timeout")
                        .long("timeout")
                        .help("Timeout (integer seconds or Go duration)"),
                )
                .arg(Arg::new("keep").long("keep").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("allow-payg")
                        .long("allow-payg")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("budget-per-hour")
                        .long("budget-per-hour")
                        .value_parser(clap::value_parser!(f64)),
                )
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("argv").last(true).num_args(0..)),
        )
        .subcommand(
            Command::new("status")
                .about("Show the current worktree's bound remote offload sandbox")
                .arg(Arg::new("target").long("target")),
        )
        .subcommand(crate::transfer_artifacts::artifacts_command())
}

/// Dispatches `sw offload <subcommand>`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((sub, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify an offload subcommand"));
    };
    match sub {
        "advise" => {
            let mut args = json!({
                "allow_payg": sub_m.get_flag("allow-payg"),
            });
            if let Some(w) = opt_str(sub_m, "workload") {
                args["workload"] = json!(w);
            }
            if let Some(i) = opt_str(sub_m, "instance") {
                args["instance"] = json!(i);
            }
            if let Some(m) = opt_str(sub_m, "mode") {
                args["mode"] = json!(m);
            }
            if let Some(r) = opt_str(sub_m, "residency") {
                args["residency"] = json!(r);
            }
            if let Some(s) = sub_m.get_one::<u32>("shards") {
                args["shards"] = json!(s);
            }
            if let Some(b) = sub_m.get_one::<f64>("budget-per-hour") {
                args["budget_per_hour"] = json!(b);
            }
            let client = open_daemon(ctx)?;
            let (op, _) = submit_and_follow_json(
                ctx,
                &client,
                sw_names::COMPUTE_ADVISE_V1,
                &args,
                None,
                false,
            )?;
            let res = extract_op_result(&op);
            emit_structured_or(ctx, &res, |ctx| writeln_out(ctx, &res.to_string()))
        }
        "run" => {
            let mut args = json!({
                "allow_payg": sub_m.get_flag("allow-payg"),
                "keep": sub_m.get_flag("keep"),
            });
            if let Some(w) = opt_str(sub_m, "workload") {
                args["workload"] = json!(w);
            }
            if let Some(i) = opt_str(sub_m, "instance") {
                args["instance"] = json!(i);
            }
            if let Some(m) = opt_str(sub_m, "mode") {
                args["mode"] = json!(m);
            }
            if let Some(rd) = opt_str(sub_m, "repo-dir") {
                args["checkout_dir"] = json!(rd);
            }
            if let Some(r) = opt_str(sub_m, "residency") {
                args["residency"] = json!(r);
            }
            if let Some(s) = sub_m.get_one::<u32>("shards") {
                args["shards"] = json!(s);
            }
            if let Some(b) = sub_m.get_one::<f64>("budget-per-hour") {
                args["budget_per_hour"] = json!(b);
            }
            if let Some(raw_t) = opt_str(sub_m, "timeout") {
                let dur = parse_timeout_arg(raw_t)?;
                args["timeout_seconds"] = json!(dur.as_secs().max(1));
            }
            if let Some(argv) = sub_m.get_many::<String>("argv") {
                args["command"] = json!(argv.cloned().collect::<Vec<_>>());
            }
            if sub_m.get_flag("dry-run") {
                let payload = json!({ "dry_run": true, "arguments": args });
                return emit_structured_or(ctx, &payload, |ctx| {
                    writeln_out(ctx, &format!("dry-run: offload.run.v1 {args}"))
                });
            }
            let client = open_daemon(ctx)?;
            let (op, _) =
                submit_and_follow_json(ctx, &client, sw_names::OFFLOAD_RUN_V1, &args, None, false)?;
            let res = extract_op_result(&op);
            emit_structured_or(ctx, &res, |ctx| {
                writeln_out(ctx, &format!("Offload {} ({})", op.id, op.state))
            })
        }
        "status" => {
            let target = opt_str(sub_m, "target");
            let payload = json!({ "bound": target.is_some(), "target": target.unwrap_or("") });
            emit_structured_or(ctx, &payload, |ctx| match target {
                Some(t) => writeln_out(ctx, &format!("target={t}")),
                None => writeln_out(ctx, "unbound"),
            })
        }
        "artifacts" => crate::transfer_artifacts::run_artifacts(ctx, sub_m),
        other => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown offload subcommand {other:?}"),
        )),
    }
}
