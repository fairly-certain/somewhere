//! `machine create`, `provision`, `refresh`, `wake`/`start`, `stop`/`sleep`,
//! `resize`, `rename`, `claim`, `release`, and `pool`.

use std::collections::HashMap;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    host_arg, key_arg, no_wait_arg, open_daemon, operation_result_value, parse_optional_duration,
    read_view, render_operation_outcome, resolve_machine, submit_intent_cmd, submit_typed_cmd,
    write_line, write_structured,
};
use crate::stream::{
    StreamOptions, emit_lifecycle_frame, render_lifecycle_outcome, submit_and_stream_cmd,
};

fn lifecycle_shared_args(cmd: Command) -> Command {
    cmd.arg(Arg::new("name").required(true).value_name("NAME"))
        .arg(Arg::new("instance").long("instance"))
        .arg(Arg::new("branch").long("branch"))
        .arg(Arg::new("resume").long("resume").action(ArgAction::SetTrue))
        .arg(Arg::new("seed").long("seed"))
        .arg(
            Arg::new("offline")
                .long("offline")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-credentials")
                .long("no-credentials")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-agent-credentials")
                .long("no-agent-credentials")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("refresh-db")
                .long("refresh-db")
                .action(ArgAction::SetTrue),
        )
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn create_command() -> Command {
    lifecycle_shared_args(
        Command::new("create").about("Create or clone and provision a development machine"),
    )
    .arg(
        Arg::new("memory-mib")
            .long("memory-mib")
            .value_parser(clap::value_parser!(i64)),
    )
    .arg(
        Arg::new("metadata")
            .long("metadata")
            .action(ArgAction::Append),
    )
    .arg(
        Arg::new("from")
            .long("from")
            .conflicts_with("from-snapshot"),
    )
    .arg(
        Arg::new("from-snapshot")
            .long("from-snapshot")
            .conflicts_with("from"),
    )
    .arg(
        Arg::new("ttl")
            .long("ttl")
            .help("Auto-delete lease duration (e.g. 30m, 2h)"),
    )
    .arg(
        Arg::new("ttl-fixed")
            .long("ttl-fixed")
            .action(ArgAction::SetTrue),
    )
    .arg(Arg::new("resource-profile").long("resource-profile"))
    .arg(Arg::new("plan").long("plan").action(ArgAction::SetTrue))
    .arg(Arg::new("apply-plan").long("apply-plan"))
    .arg(
        Arg::new("count")
            .long("count")
            .value_parser(clap::value_parser!(usize)),
    )
    .arg(
        Arg::new("start-wait")
            .long("start-wait")
            .default_value("5m"),
    )
}

pub(crate) fn provision_command() -> Command {
    lifecycle_shared_args(
        Command::new("provision").about("Provision an existing development machine"),
    )
    .arg(Arg::new("repair").long("repair").action(ArgAction::SetTrue))
}

pub(crate) fn refresh_command() -> Command {
    lifecycle_shared_args(
        Command::new("refresh")
            .about("Refresh code; prepare a replacement base for future ticket machines"),
    )
}

pub(crate) fn wake_command() -> Command {
    Command::new("wake")
        .visible_alias("start")
        .about("Start a sleeping machine through swd (alias: start)")
        .arg(Arg::new("name").required(true).value_name("NAME"))
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn stop_command() -> Command {
    Command::new("stop")
        .visible_alias("sleep")
        .about("Put a running machine to sleep through swd (alias: sleep)")
        .arg(Arg::new("name").required(true).value_name("NAME"))
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn resize_command() -> Command {
    Command::new("resize")
        .about("Change a machine's memory cap, restarting it if it is running")
        .arg(Arg::new("name").required(true).value_name("NAME"))
        .arg(
            Arg::new("memory-mib")
                .long("memory-mib")
                .required(true)
                .value_parser(clap::value_parser!(i64)),
        )
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn rename_command() -> Command {
    Command::new("rename")
        .about("Set a display label for a machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("new-name").required(true))
}

pub(crate) fn claim_command() -> Command {
    Command::new("claim")
        .about("Assert a claim on a machine subject")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("type").required(true))
        .arg(Arg::new("value").required(true))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn release_command() -> Command {
    Command::new("release")
        .about("Release a placement or pool borrow")
        .arg(Arg::new("target").required(true))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn pool_command() -> Command {
    Command::new("pool")
        .about("Inspect and manage warm machine pools")
        .subcommand(
            Command::new("list")
                .visible_alias("ls")
                .about("List configured warm pools"),
        )
        .subcommand(
            Command::new("fill")
                .about("Fill a warm machine pool")
                .arg(Arg::new("pool").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("borrow")
                .about("Borrow a machine from a warm pool")
                .arg(Arg::new("pool").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("return")
                .about("Return a borrowed machine to its warm pool")
                .arg(Arg::new("borrow").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
}

pub(crate) fn cmd_lifecycle(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    sub: &ArgMatches,
) -> CliResult<()> {
    let raw_name = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let instance = sub
        .get_one::<String>("instance")
        .map(String::as_str)
        .unwrap_or("");
    let machine_arg = if !instance.is_empty() && !raw_name.contains('/') {
        format!("{instance}/{raw_name}")
    } else {
        raw_name.to_owned()
    };
    let mut args = serde_json::Map::new();
    args.insert("machine".to_owned(), json!(machine_arg));
    if !instance.is_empty() {
        args.insert("instance".to_owned(), json!(instance));
    }
    for (flag, key) in [
        ("branch", "branch"),
        ("from", "from"),
        ("from-snapshot", "from"),
        ("seed", "seed"),
        ("resource-profile", "resource_profile"),
    ] {
        if let Ok(Some(v)) = sub.try_get_one::<String>(flag)
            && !v.trim().is_empty()
        {
            args.insert(key.to_owned(), json!(v.trim()));
        }
    }
    if let Ok(Some(mem)) = sub.try_get_one::<i64>("memory-mib") {
        args.insert("memory_mib".to_owned(), json!(mem));
    }
    if let Ok(Some(ttl_dur)) = parse_optional_duration_safe(sub, "ttl") {
        let secs = ttl_dur.as_secs();
        if !(60..=30 * 24 * 3600).contains(&secs) {
            return Err(CliError::new(
                "SW_MACHINE_TTL_INVALID",
                "--ttl must be between 1m and 720h",
            ));
        }
        let fixed = sub
            .try_get_one::<bool>("ttl-fixed")
            .ok()
            .flatten()
            .copied()
            .unwrap_or(false);
        args.insert("ttl_seconds".to_owned(), json!(secs));
        args.insert(
            "ttl_mode".to_owned(),
            json!(if fixed { "fixed" } else { "sliding" }),
        );
        args.insert("reap_action".to_owned(), json!("delete"));
    }
    if let Ok(Some(meta_vals)) = sub.try_get_many::<String>("metadata") {
        let mut meta = serde_json::Map::new();
        for entry in meta_vals {
            let Some((k, v)) = entry.split_once('=') else {
                return Err(CliError::new(
                    "SW_MACHINE_METADATA_INVALID",
                    format!("invalid --metadata {entry:?}: expected key=value"),
                ));
            };
            meta.insert(k.trim().to_owned(), json!(v));
        }
        if !meta.is_empty() {
            args.insert("metadata".to_owned(), Value::Object(meta));
        }
    }
    for (flag, key) in [
        ("dry-run", "dry_run"),
        ("offline", "offline"),
        ("resume", "resume"),
        ("refresh-db", "refresh_db"),
        ("no-credentials", "no_credentials"),
        ("no-agent-credentials", "no_agent_credentials"),
        ("repair", "repair"),
    ] {
        if sub
            .try_get_one::<bool>(flag)
            .ok()
            .flatten()
            .copied()
            .unwrap_or(false)
        {
            args.insert(key.to_owned(), json!(true));
        }
    }
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let action_verb = match capability {
        sw_names::MACHINE_CREATE_V1 => "create",
        sw_names::MACHINE_PROVISION_V1 => "provision",
        sw_names::MACHINE_REFRESH_V1 => "refresh",
        _ => capability,
    };
    let announce = format!("{action_verb} {raw_name}");
    let target_label = raw_name.to_owned();
    let op = submit_and_stream_cmd(
        ctx,
        capability,
        &Value::Object(args),
        StreamOptions {
            key,
            no_wait,
            announce_stdout: false,
            announce_label: &announce,
        },
        |io, format, _event, data| emit_lifecycle_frame(io, format, &target_label, data),
    )?;
    render_lifecycle_outcome(ctx, capability, &machine_arg, no_wait, &op)
}

fn parse_optional_duration_safe(
    sub: &ArgMatches,
    name: &str,
) -> CliResult<Option<std::time::Duration>> {
    if sub.try_get_one::<String>(name).is_err() {
        return Ok(None);
    }
    parse_optional_duration(sub, name)
}

pub(crate) fn cmd_state_action(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    sub: &ArgMatches,
) -> CliResult<()> {
    let target = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, host)?;
    let instance = m.instance();
    let op = match capability {
        sw_names::MACHINE_START_V1 => {
            let args = sw_intent_types::machines::MachineStart {
                machine: m.machine.clone(),
                instance,
                resource_generation: m.generation.and_then(|g| u64::try_from(g).ok()),
            };
            submit_typed_cmd(ctx, &args, key, no_wait, None)?
        }
        sw_names::MACHINE_STOP_V1 => {
            let args = sw_intent_types::machines::MachineStop {
                machine: m.machine.clone(),
                instance,
                resource_generation: m.generation.and_then(|g| u64::try_from(g).ok()),
            };
            submit_typed_cmd(ctx, &args, key, no_wait, None)?
        }
        _ => {
            let mut args = m.intent_args();
            if let Some(g) = m.generation {
                args.insert("resource_generation".to_owned(), Value::from(g));
            }
            submit_intent_cmd(ctx, capability, &Value::Object(args), key, no_wait, None)?
        }
    };
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("{} {} ({})", capability, m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_resize(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let memory_mib = sub.get_one::<i64>("memory-mib").copied().unwrap_or(0);
    let host = sub.get_one::<String>("host").map(String::as_str);
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, host)?;
    let mut args = m.intent_args();
    args.insert("memory_mib".to_owned(), json!(memory_mib));
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_RESIZE_V1,
        &Value::Object(args),
        key,
        no_wait,
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        let res = operation_result_value(op);
        let restarted = res
            .get("restarted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let suffix = if restarted { " and restarted it" } else { "" };
        write_line(
            &mut *ctx.io.stdout,
            format!("capped {} at {memory_mib} MiB{suffix}", m.name),
        )
    })
}

pub(crate) fn cmd_rename(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let new_name = sub
        .get_one::<String>("new-name")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    let args = json!({
        "subject": format!("machine:{}", m.machine),
        "claim_type": "title",
        "value": new_name,
    });
    let op = submit_intent_cmd(ctx, sw_names::CLAIMS_ASSERT_V1, &args, None, false, None)?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("renamed {} -> {new_name} ({})", m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_claim(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let claim_type = sub
        .get_one::<String>("type")
        .map(String::as_str)
        .unwrap_or("");
    let value = sub
        .get_one::<String>("value")
        .map(String::as_str)
        .unwrap_or("");
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    let args = json!({
        "subject": format!("machine:{}", m.machine),
        "claim_type": claim_type,
        "value": value,
    });
    let op = submit_intent_cmd(ctx, sw_names::CLAIMS_ASSERT_V1, &args, key, no_wait, None)?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("claimed {claim_type} on {} ({})", m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_release(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("target")
        .map(String::as_str)
        .unwrap_or("");
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let args = json!({ "target": target });
    let op = submit_intent_cmd(
        ctx,
        sw_names::PLACEMENT_RELEASE_V1,
        &args,
        key,
        no_wait,
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("released {target} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_pool(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    match sub.subcommand() {
        Some(("list", _)) | None => {
            let client = open_daemon(ctx)?;
            let view = read_view(&client, "pools", false, HashMap::new())?;
            if ctx.opts.format.is_structured() {
                return write_structured(ctx, &view.rows);
            }
            if view.rows.is_empty() {
                return write_line(&mut *ctx.io.stdout, "no warm pools configured");
            }
            for r in &view.rows {
                write_line(&mut *ctx.io.stdout, r.to_string())?;
            }
            Ok(())
        }
        Some(("fill", s)) => {
            let pool = s
                .get_one::<String>("pool")
                .map(String::as_str)
                .unwrap_or("");
            let op = submit_intent_cmd(
                ctx,
                sw_names::POOL_FILL_V1,
                &json!({ "pool": pool }),
                s.get_one::<String>("key").map(String::as_str),
                s.get_flag("no-wait"),
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(&mut *ctx.io.stdout, format!("pool fill {pool} ({})", op.id))
            })
        }
        Some(("borrow", s)) => {
            let pool = s
                .get_one::<String>("pool")
                .map(String::as_str)
                .unwrap_or("");
            let op = submit_intent_cmd(
                ctx,
                sw_names::POOL_BORROW_V1,
                &json!({ "pool": pool }),
                s.get_one::<String>("key").map(String::as_str),
                s.get_flag("no-wait"),
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(
                    &mut *ctx.io.stdout,
                    format!("pool borrow {pool} ({})", op.id),
                )
            })
        }
        Some(("return", s)) => {
            let borrow = s
                .get_one::<String>("borrow")
                .map(String::as_str)
                .unwrap_or("");
            let op = submit_intent_cmd(
                ctx,
                sw_names::POOL_RETURN_V1,
                &json!({ "borrow": borrow }),
                s.get_one::<String>("key").map(String::as_str),
                s.get_flag("no-wait"),
                None,
            )?;
            render_operation_outcome(ctx, &op, |ctx, op| {
                write_line(
                    &mut *ctx.io.stdout,
                    format!("pool return {borrow} ({})", op.id),
                )
            })
        }
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown pool subcommand {other:?}"),
        )),
    }
}
