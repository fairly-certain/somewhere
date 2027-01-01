//! `machine list`, `status`, `inspect`, `show`, `detail`, `facts`, `diagnose`,
//! `workspace`, `title`, `logs`, `events`, `ports`, `env`.

use std::collections::HashMap;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    ResolvedMachine, host_arg, open_daemon, or_dash, read_view, resolve_machine, submit_intent_cmd,
    unwrap_view_row, write_line, write_structured,
};
use crate::machine::{lookup_machine_username, resolve_machine_username};

pub(crate) fn list_command() -> Command {
    Command::new("list")
        .visible_alias("ls")
        .about("List development machines and cached ticket titles")
        .arg(
            Arg::new("all")
                .short('a')
                .long("all")
                .action(ArgAction::SetTrue)
                .help("Include machines on enrolled peer hosts"),
        )
        .arg(
            Arg::new("fresh")
                .long("fresh")
                .action(ArgAction::SetTrue)
                .help("Force an immediate live inventory refresh before listing"),
        )
}

pub(crate) fn status_command() -> Command {
    Command::new("status")
        .about("Show status for one machine or all machines")
        .arg(Arg::new("machine").value_name("MACHINE"))
        .arg(host_arg())
        .arg(Arg::new("fresh").long("fresh").action(ArgAction::SetTrue))
}

pub(crate) fn inspect_command() -> Command {
    Command::new("inspect")
        .about("Inspect one exact development machine through swd")
        .arg(Arg::new("name").required(true).value_name("NAME"))
        .arg(host_arg())
}

pub(crate) fn show_command() -> Command {
    Command::new("show")
        .about("Show machine claims and summary tree")
        .arg(Arg::new("machine").required(true))
        .arg(
            Arg::new("depth")
                .long("depth")
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(Arg::new("types").long("types").action(ArgAction::Append))
}

pub(crate) fn detail_command() -> Command {
    Command::new("detail")
        .about("Show detailed inspection record for one machine")
        .arg(Arg::new("machine").required(true))
        .arg(host_arg())
}

pub(crate) fn facts_command() -> Command {
    Command::new("facts")
        .about("Collect structured runtime facts from a machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("repo").long("repo"))
        .arg(Arg::new("groups").long("groups").action(ArgAction::Append))
        .arg(Arg::new("wake").long("wake").action(ArgAction::SetTrue))
}

pub(crate) fn diagnose_command() -> Command {
    Command::new("diagnose")
        .about("Run network or readiness diagnosis on a machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("profile").long("profile").default_value("network"))
}

pub(crate) fn workspace_command() -> Command {
    Command::new("workspace")
        .about("List repositories and workspace paths observed inside a machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
}

pub(crate) fn title_command() -> Command {
    Command::new("title")
        .about("Set a machine's display label claim without waking it")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("title").required(true))
}

pub(crate) fn logs_command() -> Command {
    Command::new("logs")
        .about("Read recent logs for a machine")
        .arg(Arg::new("machine").required(true))
        .arg(
            Arg::new("lines")
                .long("lines")
                .value_parser(clap::value_parser!(usize))
                .default_value("80"),
        )
        .arg(
            Arg::new("follow")
                .short('f')
                .long("follow")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn events_command() -> Command {
    Command::new("events")
        .about("Show recent operations and events for a machine")
        .arg(Arg::new("machine").value_name("MACHINE"))
        .arg(
            Arg::new("limit")
                .long("limit")
                .value_parser(clap::value_parser!(usize))
                .default_value("20"),
        )
}

pub(crate) fn ports_command() -> Command {
    Command::new("ports")
        .about("List declared or forwarded ports for a machine")
        .arg(Arg::new("machine").required(true))
        .arg(host_arg())
}

pub(crate) fn env_command() -> Command {
    Command::new("env")
        .about("Print resolved environment metadata for a machine")
        .arg(Arg::new("machine").required(true))
        .arg(host_arg())
}

fn str_arg<'a>(sub: &'a ArgMatches, name: &str) -> &'a str {
    sub.get_one::<String>(name)
        .map(String::as_str)
        .unwrap_or("")
}

fn machine_list_record(r: &ResolvedMachine, show_all: bool) -> Value {
    let arch = r
        .raw
        .get("platform")
        .and_then(Value::as_str)
        .and_then(|p| p.split_once('-'))
        .map_or("", |(_, a)| a);
    let fleet = r.raw.get("fleet");
    let title = fleet
        .and_then(|f| f.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let sw_version = fleet
        .and_then(|f| f.get("sw_version"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| r.raw.get("guestd_version").and_then(Value::as_str))
        .unwrap_or("");
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_owned(), json!(r.external_id));
    obj.insert("name".to_owned(), json!(r.name));
    obj.insert("provider".to_owned(), json!(r.provider));
    obj.insert("state".to_owned(), json!(r.observed));
    for (k, v) in [
        ("arch", arch),
        ("address", r.address.as_str()),
        ("title", title),
        ("sw_version", sw_version),
    ] {
        if !v.is_empty() {
            obj.insert(k.to_owned(), json!(v));
        }
    }
    if fleet
        .and_then(|f| f.get("stuck"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        obj.insert("stuck".to_owned(), json!(true));
    }
    if show_all {
        obj.insert("purpose".to_owned(), json!("development"));
        obj.insert("host".to_owned(), json!(r.host));
    }
    Value::Object(obj)
}

pub(crate) fn cmd_list(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let show_all = sub
        .try_get_one::<bool>("all")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    let fresh = sub
        .try_get_one::<bool>("fresh")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    let client = open_daemon(ctx)?;
    let view = read_view(&client, "machines", fresh, HashMap::new())?;
    let rows: Vec<ResolvedMachine> = view
        .rows
        .iter()
        .filter_map(|raw| {
            let m = ResolvedMachine::from_view_row(raw)?;
            let source = raw
                .get("source")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&m.provider_instance);
            if show_all || !source.contains('/') {
                Some(m)
            } else {
                None
            }
        })
        .collect();
    let unread =
        crate::fleet::check_local_coverage(&view.first_page, rows.is_empty(), ctx.io.stderr);
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        if let Some(err) = unread {
            return Err(err);
        }
        for r in &rows {
            write_line(&mut *ctx.io.stdout, &r.machine)?;
        }
        return Ok(());
    }
    if ctx.opts.format.is_structured() {
        let vals: Vec<Value> = rows
            .iter()
            .map(|r| machine_list_record(r, show_all))
            .collect();
        write_structured(ctx, &vals)?;
        return unread.map_or(Ok(()), Err);
    }
    if rows.is_empty() {
        write_line(&mut *ctx.io.stdout, "no machines found")?;
        return unread.map_or(Ok(()), Err);
    }
    let mut table = if show_all {
        HumanTable::new(
            ctx.opts.no_color,
            ["MACHINE", "STATE", "PROVIDER", "HOST", "TITLE"],
        )
    } else {
        HumanTable::new(ctx.opts.no_color, ["MACHINE", "STATE", "PROVIDER", "TITLE"])
    };
    for r in &rows {
        let title = r
            .raw
            .get("fleet")
            .and_then(|f| f.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("-");
        if show_all {
            table.add_row([
                r.machine.as_str(),
                r.observed.as_str(),
                or_dash(&r.provider),
                or_dash(&r.host),
                title,
            ]);
        } else {
            table.add_row([
                r.machine.as_str(),
                r.observed.as_str(),
                or_dash(&r.provider),
                title,
            ]);
        }
    }
    table
        .render(&mut *ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    unread.map_or(Ok(()), Err)
}

pub(crate) fn cmd_status(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    if sub.get_one::<String>("machine").is_some() {
        return cmd_inspect_by_arg(ctx, sub, "machine");
    }
    cmd_list(ctx, sub)
}

pub(crate) fn cmd_inspect(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let key = if sub.try_get_one::<String>("name").ok().flatten().is_some() {
        "name"
    } else {
        "machine"
    };
    cmd_inspect_by_arg(ctx, sub, key)
}

pub(super) fn inspect_payload(m: &ResolvedMachine, manifest_default: Option<&str>) -> Value {
    let username = resolve_machine_username(&m.provider, manifest_default);
    let title = m
        .raw
        .get("fleet")
        .and_then(|f| f.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    json!({
        "id": m.external_id,
        "name": m.name,
        "machine": m.machine,
        "provider": m.provider,
        "instance": m.provider_instance,
        "host": m.host,
        "state": m.observed,
        "username": username,
        "address": m.address,
        "title": title,
    })
}

fn cmd_inspect_by_arg(ctx: &mut CliCtx<'_>, sub: &ArgMatches, arg_name: &str) -> CliResult<()> {
    let target = sub
        .get_one::<String>(arg_name)
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, host)?;
    let username = lookup_machine_username(&client, &m);
    let item = inspect_payload(&m, Some(&username));
    let title = item.get("title").and_then(Value::as_str).unwrap_or("");
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &item);
    }
    let out = format!(
        "name: {}\nprovider: {}\ninstance: {}\nhost: {}\nstate: {}\nuser: {username}\naddress: {}\ntitle: {title}",
        m.name,
        or_dash(&m.provider),
        or_dash(&m.provider_instance),
        or_dash(&m.host),
        m.observed,
        or_dash(&m.address),
    );
    write_line(&mut *ctx.io.stdout, out)
}

pub(crate) fn cmd_show(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &m.raw);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "{} state={} provider={} host={}",
            m.machine,
            m.observed,
            or_dash(&m.provider),
            m.host
        ),
    )
}

pub(crate) fn cmd_facts(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    // `readiness.check.machine.v1` names its subject by provider instance alone.
    let args = json!({ "instance": m.provider_instance });
    let op = submit_intent_cmd(
        ctx,
        sw_names::READINESS_CHECK_MACHINE_V1,
        &args,
        None,
        false,
        None,
    )?;
    crate::helpers::render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("facts {} ({})", m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_diagnose(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = str_arg(sub, "machine");
    let profile = sub
        .get_one::<String>("profile")
        .map(String::as_str)
        .unwrap_or("network");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    let (capability, args) = match profile {
        "network" => (
            sw_names::DIAGNOSIS_NETWORK_V1,
            Value::Object(m.intent_args()),
        ),
        "readiness" => (
            sw_names::READINESS_CHECK_MACHINE_V1,
            json!({"instance": m.provider_instance}),
        ),
        _ => {
            return Err(CliError::new(
                "SW_USAGE",
                "diagnosis profile must be network or readiness",
            ));
        }
    };
    let op = submit_intent_cmd(ctx, capability, &args, None, false, None)?;
    crate::helpers::render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("diagnosis {} profile={profile} ({})", m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_workspace(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    let repos = m
        .raw
        .get("workspace")
        .or_else(|| m.raw.get("repositories"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &json!({ "machine": m.machine, "workspace": repos }));
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("workspace {}: {repos}", m.machine),
    )
}

pub(crate) fn cmd_title(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = str_arg(sub, "machine");
    let title = str_arg(sub, "title");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    let args = json!({
        "subject": format!("machine:{}", m.machine),
        "claim_type": "title",
        "value": title,
    });
    let op = submit_intent_cmd(ctx, sw_names::CLAIMS_ASSERT_V1, &args, None, false, None)?;
    crate::helpers::render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("set title of {} to {title:?} ({})", m.machine, op.id),
        )
    })
}

pub(crate) fn cmd_logs(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let lines = sub.get_one::<usize>("lines").copied().unwrap_or(80);
    let follow = sub.get_flag("follow");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    let query = sw_client_core::OutputQuery {
        components: Vec::new(),
        cursor: None,
        filter: None,
        since: None,
        follow,
        delegation: None,
    };
    let cancel = ctx.cancel.clone();
    let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let collected_cb = std::sync::Arc::clone(&collected);
    client.stream_output(
        &m.machine,
        query,
        move |kind, frame| {
            if kind == "line"
                && let Ok(mut buf) = collected_cb.lock()
            {
                buf.push(frame.to_owned());
            }
            Ok(())
        },
        &cancel,
    )?;
    let buf = collected.lock().map(|g| g.clone()).unwrap_or_default();
    let start = buf.len().saturating_sub(lines);
    for line in &buf[start..] {
        write_line(&mut *ctx.io.stdout, line)?;
    }
    Ok(())
}

pub(crate) fn cmd_events(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let machine_filter = sub.get_one::<String>("machine").map(String::as_str);
    let limit = sub.get_one::<usize>("limit").copied().unwrap_or(20);
    let client = open_daemon(ctx)?;
    let view = read_view(&client, "operations", false, HashMap::new())?;
    let rows: Vec<Value> = view
        .rows
        .iter()
        .map(unwrap_view_row)
        .filter(|r| machine_filter.is_none_or(|m| r.to_string().contains(m)))
        .take(limit)
        .cloned()
        .collect();
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &rows);
    }
    if rows.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no matching events");
    }
    for r in &rows {
        let id = r.get("id").and_then(Value::as_str).unwrap_or("-");
        let state = r.get("state").and_then(Value::as_str).unwrap_or("-");
        let cap = r.get("capability").and_then(Value::as_str).unwrap_or("-");
        write_line(&mut *ctx.io.stdout, format!("{id} {state} {cap}"))?;
    }
    Ok(())
}

pub(crate) fn cmd_ports(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, host)?;
    let ports = m
        .raw
        .get("ports")
        .or_else(|| m.raw.get("fleet").and_then(|f| f.get("ports")))
        .cloned()
        .unwrap_or_else(|| json!([]));
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &json!({ "machine": m.machine, "ports": ports }));
    }
    write_line(&mut *ctx.io.stdout, format!("ports {}: {ports}", m.machine))
}

pub(super) fn env_payload(m: &ResolvedMachine, manifest_default: Option<&str>) -> Value {
    json!({
        "machine": m.machine,
        "provider": m.provider,
        "instance": m.provider_instance,
        "host": m.host,
        "address": m.address,
        "user": resolve_machine_username(&m.provider, manifest_default),
    })
}

pub(crate) fn cmd_env(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, host)?;
    let username = lookup_machine_username(&client, &m);
    let payload = env_payload(&m, Some(&username));
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    for (k, v) in payload.as_object().into_iter().flatten() {
        let s = v.as_str().unwrap_or("");
        if !s.is_empty() {
            write_line(
                &mut *ctx.io.stdout,
                format!("SW_{}={} ", k.to_ascii_uppercase(), s).trim_end(),
            )?;
        }
    }
    Ok(())
}
