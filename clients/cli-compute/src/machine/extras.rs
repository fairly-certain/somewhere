//! `machine enroll`, `detach`, `forward`, `sync-*`, `verify-isolation`, and `doctor`.

use std::collections::{HashMap, HashSet};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    ResolvedMachine, host_arg, key_arg, no_wait_arg, open_daemon, operation_result_value,
    parse_optional_duration, read_view, render_operation_outcome, resolve_machine,
    resolve_machine_from_list, submit_intent_cmd, write_line, write_structured,
};

const ISOLATION_PREFLIGHT_SCRIPT: &str = r#"set -eu; root="$HOME/projects"; marker="$root/services/api/.isolation-test"; if [ -e "$marker" ]; then exit 42; fi; primary=$(git -C "$root/services/api" rev-parse --abbrev-ref HEAD); web=$(git -C "$root/frontends/frontend" rev-parse --abbrev-ref HEAD); printf '%s\n%s\n' "$primary" "$web""#;
const ISOLATION_WRITE_GUEST: &str =
    r#"set -C; umask 077; cat > "$HOME/projects/services/api/.isolation-test""#;
const ISOLATION_READ_GUEST: &str = r#"cat -- "$HOME/projects/services/api/.isolation-test""#;
const ISOLATION_CLEANUP_GUEST: &str = r#"rm -f -- "$HOME/projects/services/api/.isolation-test""#;

#[derive(Debug, Clone, Serialize)]
struct IsolationResult {
    machine: String,
    primary_branch: String,
    frontend_branch: String,
    expected_marker: String,
    machine_observed: String,
    mac_observed: String,
    isolated: bool,
}

pub(crate) fn enroll_command() -> Command {
    Command::new("enroll")
        .about("Enroll a local directory as a managed machine")
        .arg(Arg::new("dir").required(true))
        .arg(Arg::new("name").long("name").required(true))
        .arg(Arg::new("realm").long("realm"))
        .arg(Arg::new("route").long("route").action(ArgAction::Append))
}

pub(crate) fn detach_command() -> Command {
    Command::new("detach")
        .about("Detach an enrolled local directory machine")
        .arg(Arg::new("name").required(true))
}

pub(crate) fn forward_command() -> Command {
    Command::new("forward")
        .about("Forward a guest TCP port to localhost through swd")
        .arg(Arg::new("machine").required(true))
        .arg(
            Arg::new("guest-port")
                .required(true)
                .value_parser(clap::value_parser!(u16)),
        )
        .arg(
            Arg::new("listen-port")
                .long("listen-port")
                .value_parser(clap::value_parser!(u16)),
        )
        .arg(
            Arg::new("listen-host")
                .long("listen-host")
                .default_value("127.0.0.1"),
        )
        .arg(Arg::new("duration").long("duration"))
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn sync_cli_command() -> Command {
    Command::new("sync-cli")
        .about("Copy and verify the active Linux Somewhere companion through swd")
        .arg(Arg::new("name"))
        .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("from").long("from"))
}

pub(crate) fn sync_docs_command() -> Command {
    Command::new("sync-docs")
        .about("Refresh AGENTS.md and agent skills inside machines through swd")
        .arg(Arg::new("name"))
        .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn sync_agent_tools_command() -> Command {
    Command::new("sync-agent-tools")
        .about("Install pinned DevTools MCP and register guest agent clients through swd")
        .arg(Arg::new("name"))
        .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn sync_repo_command() -> Command {
    Command::new("sync-repo")
        .about("Sync a host repository checkout into a machine")
        .arg(Arg::new("name").required(true))
        .arg(Arg::new("repository").required(true))
        .arg(Arg::new("from").long("from").required(true))
}

pub(crate) fn verify_isolation_command() -> Command {
    Command::new("verify-isolation")
        .about("Write scoped markers to verify filesystem isolation through swd")
        .arg(Arg::new("names").required(true).num_args(2..))
}

pub(crate) fn doctor_command() -> Command {
    Command::new("doctor").about("Inspect machine inventory health and daemon reachability")
}

pub(crate) fn cmd_enroll(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let dir = sub
        .get_one::<String>("dir")
        .map(String::as_str)
        .unwrap_or("");
    let name = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let mut args = serde_json::Map::new();
    args.insert("directory".to_owned(), json!(dir));
    args.insert("name".to_owned(), json!(name));
    if let Some(realm) = sub.get_one::<String>("realm") {
        args.insert("realm".to_owned(), json!(realm));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_ENROLL_V1,
        &Value::Object(args),
        None,
        false,
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("enrolled {name} -> {dir} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_detach(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let name = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_DETACH_V1,
        &json!({ "machine": name }),
        None,
        false,
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(&mut *ctx.io.stdout, format!("detached {name} ({})", op.id))
    })
}

pub(crate) fn cmd_forward(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let guest_port = sub.get_one::<u16>("guest-port").copied().unwrap_or(0);
    let listen_port = sub
        .get_one::<u16>("listen-port")
        .copied()
        .unwrap_or(guest_port);
    let listen_host = sub
        .get_one::<String>("listen-host")
        .map(String::as_str)
        .unwrap_or("127.0.0.1");
    let duration = parse_optional_duration(sub, "duration")?;
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(
            &client,
            target,
            sub.get_one::<String>("host").map(String::as_str),
        )?
    };
    let mut args = serde_json::Map::new();
    args.insert("machine".to_owned(), json!(m.machine));
    args.insert("guest_port".to_owned(), json!(guest_port));
    args.insert("listen_port".to_owned(), json!(listen_port));
    args.insert("listen_host".to_owned(), json!(listen_host));
    if let Some(d) = duration {
        args.insert("duration_seconds".to_owned(), json!(d.as_secs()));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_FORWARD_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        duration,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "forward {listen_host}:{listen_port} -> {}:{guest_port} ({})",
                m.machine, op.id
            ),
        )
    })
}

pub(crate) fn cmd_sync(_ctx: &mut CliCtx<'_>, kind: &str, sub: &ArgMatches) -> CliResult<()> {
    let name = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let dry_run = sub
        .try_get_one::<bool>("dry-run")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    Err(CliError::new(
        "SW_MACHINE_SYNC_UNSUPPORTED",
        format!("{kind} for {name:?} (dry_run={dry_run}) is not yet wired in the Rust CLI"),
    ))
}

fn run_guest_exec(
    ctx: &mut CliCtx<'_>,
    machine: &str,
    script: &str,
    stdin: Option<&str>,
) -> CliResult<(i32, String)> {
    let mut args = serde_json::Map::new();
    args.insert("machine".to_owned(), json!(machine));
    args.insert("argv".to_owned(), json!(["sh", "-c", script]));
    if let Some(input) = stdin {
        args.insert("stdin".to_owned(), json!(input));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_EXEC_V1,
        &Value::Object(args),
        None,
        false,
        None,
    )?;
    let res = operation_result_value(&op);
    let status = res
        .get("status")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let stdout = res
        .get("stdout")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok((status, stdout))
}

fn render_isolation_results(ctx: &mut CliCtx<'_>, results: &[IsolationResult]) -> CliResult<()> {
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, results);
    }
    write_line(
        &mut *ctx.io.stdout,
        "MACHINE\tPRIMARY BRANCH\tFRONTEND BRANCH\tMACHINE MARKER\tMAC MARKER\tISOLATED",
    )?;
    for r in results {
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                r.machine,
                r.primary_branch,
                r.frontend_branch,
                r.machine_observed,
                r.mac_observed,
                r.isolated
            ),
        )?;
    }
    Ok(())
}

pub(crate) fn cmd_verify_isolation(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let names: Vec<String> = sub
        .get_many::<String>("names")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if names.len() < 2 {
        return Err(CliError::new(
            "SW_MACHINE_ISOLATION_TARGETS_REQUIRED",
            "isolation verification requires at least two machines",
        ));
    }

    let view = {
        let client = open_daemon(ctx)?;
        read_view(&client, "machines", false, HashMap::new())?
    };
    let candidates: Vec<ResolvedMachine> = view
        .rows
        .iter()
        .filter_map(ResolvedMachine::from_view_row)
        .collect();
    let mut seen = HashSet::new();
    let mut selected = Vec::with_capacity(names.len());
    for raw in &names {
        let row = resolve_machine_from_list(&candidates, raw, None).map_err(|e| {
            if e.code == "SW_RESOURCE_UNKNOWN" {
                CliError::new(
                    "SW_MACHINE_NOT_FOUND",
                    format!("machine {raw:?} does not exist"),
                )
            } else {
                e
            }
        })?;
        if !seen.insert(row.machine.clone()) {
            return Err(CliError::new(
                "SW_MACHINE_ISOLATION_DUPLICATE",
                format!("machine {:?} was provided more than once", row.name),
            ));
        }
        if row.observed != "running" {
            return Err(CliError::new(
                "SW_MACHINE_NOT_RUNNING",
                format!(
                    "machine {:?} must be running for isolation verification",
                    row.name
                ),
            ));
        }
        selected.push(row);
    }

    let mut results = Vec::with_capacity(selected.len());
    for row in &selected {
        let (status, stdout) = run_guest_exec(ctx, &row.machine, ISOLATION_PREFLIGHT_SCRIPT, None)
            .map_err(|e| {
                CliError::new(
                    "SW_MACHINE_ISOLATION_PREFLIGHT_FAILED",
                    format!("cannot inspect marker in {}", row.name),
                )
                .with_cause(e)
            })?;
        if status == 42 {
            return Err(CliError::new(
                "SW_MACHINE_ISOLATION_MARKER_EXISTS",
                format!("refusing to overwrite existing marker in {}", row.name),
            ));
        }
        if status != 0 {
            return Err(CliError::new(
                "SW_MACHINE_ISOLATION_PREFLIGHT_FAILED",
                format!("cannot inspect branches in {}", row.name),
            ));
        }
        let mut lines = stdout.trim_end_matches(['\r', '\n']).lines();
        let primary = lines.next().unwrap_or("").trim().to_owned();
        let web = lines.next().unwrap_or("").trim().to_owned();
        results.push(IsolationResult {
            machine: row.name.clone(),
            primary_branch: primary,
            frontend_branch: web,
            expected_marker: format!("written-by-{}", row.name),
            machine_observed: String::new(),
            mac_observed: "not-mounted".to_owned(),
            isolated: false,
        });
    }

    let mut written: Vec<&ResolvedMachine> = Vec::with_capacity(selected.len());
    let mut probe_err: Option<CliError> = None;

    for (idx, row) in selected.iter().enumerate() {
        let marker_input = format!("{}\n", results[idx].expected_marker);
        match run_guest_exec(
            ctx,
            &row.machine,
            ISOLATION_WRITE_GUEST,
            Some(&marker_input),
        ) {
            Ok((0, _)) => written.push(row),
            Ok(_) | Err(_) => {
                probe_err = Some(CliError::new(
                    "SW_MACHINE_ISOLATION_WRITE_FAILED",
                    format!("cannot write marker in {}", row.name),
                ));
                break;
            }
        }
    }

    if probe_err.is_none() {
        for (idx, row) in selected.iter().enumerate() {
            match run_guest_exec(ctx, &row.machine, ISOLATION_READ_GUEST, None) {
                Ok((0, stdout)) => {
                    results[idx].machine_observed = stdout.trim().to_owned();
                    results[idx].isolated =
                        results[idx].machine_observed == results[idx].expected_marker;
                    if !results[idx].isolated {
                        probe_err = Some(CliError::new(
                            "SW_MACHINE_ISOLATION_FAILED",
                            format!("marker mismatch for {}", row.name),
                        ));
                        break;
                    }
                }
                Ok(_) | Err(_) => {
                    probe_err = Some(CliError::new(
                        "SW_MACHINE_ISOLATION_READ_FAILED",
                        format!("cannot read marker in {}", row.name),
                    ));
                    break;
                }
            }
        }
    }

    for row in written {
        if !matches!(
            run_guest_exec(ctx, &row.machine, ISOLATION_CLEANUP_GUEST, None),
            Ok((0, _))
        ) && probe_err.is_none()
        {
            probe_err = Some(CliError::new(
                "SW_MACHINE_ISOLATION_CLEANUP_FAILED",
                format!("cannot remove isolation marker in {}", row.name),
            ));
        }
    }

    render_isolation_results(ctx, &results)?;
    if let Some(err) = probe_err {
        return Err(err);
    }
    Ok(())
}

pub(crate) fn cmd_doctor(ctx: &mut CliCtx<'_>, _sub: &ArgMatches) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let info = client.probe()?;
    let payload = json!({
        "daemon_id": info.id,
        "build": info.build,
        "contract": info.contract,
        "status": "ok",
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("daemon {} contract=v{} status=ok", info.id, info.contract),
    )
}
