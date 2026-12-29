//! `sw fleet` command group (hidden legacy top-level).

pub(crate) mod converge;
mod render;

use std::collections::HashMap;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::{DaemonClient, is_terminal_state, operation_failure_error};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::shorthand::parse_go_duration;
use sw_client_cli_core::table::HumanTable;
use sw_client_core::fleet_convergence::{PEERS_VIEW, PeerRow};

use self::render::{
    build_fleet_contract, local_host_name, opt_str, read_unaccounted, render_fleet_table,
    resolve_machine_for_fleet,
};
use crate::helpers::{
    host_arg, key_arg, no_wait_arg, open_daemon, operation_result_value, parse_operation_body,
    read_view, unwrap_view_row, write_line, write_structured,
};
use crate::stream::{StreamOptions, submit_and_stream_cmd, write_jsonl_frame};

/// Builds the `sw fleet` clap command tree.
pub(crate) fn command() -> Command {
    Command::new("fleet")
        .visible_aliases(["ls"])
        .about("List the machines of this host and of every enrolled Somewhere daemon")
        .arg(
            Arg::new("local")
                .long("local")
                .action(ArgAction::SetTrue)
                .help("Report only this host"),
        )
        .arg(
            Arg::new("fresh")
                .long("fresh")
                .action(ArgAction::SetTrue)
                .help("Force a live inventory refresh in swd (shorthand for --max-age 0s)"),
        )
        .arg(
            Arg::new("all-contexts")
                .long("all-contexts")
                .action(ArgAction::SetTrue)
                .help("Show machines and issues across all configured workspace contexts"),
        )
        .arg(
            Arg::new("max-age")
                .long("max-age")
                .help("Maximum acceptable cached inventory age (e.g. 0s, 30s, 5m)"),
        )
        .subcommand(Command::new("status").about("Show fleet host and machine status"))
        .subcommand(
            Command::new("list")
                .visible_alias("ls")
                .about("List fleet machines across enrolled hosts"),
        )
        .subcommand(Command::new("peers").about("List enrolled peer daemons"))
        .subcommand(action_command(
            "wake",
            "Start a sleeping machine on any fleet host",
        ))
        .subcommand(action_command(
            "sleep",
            "Stop a running machine on any fleet host",
        ))
        .subcommand(action_command(
            "adopt",
            "Take an unaccounted machine into its daemon's account",
        ))
        .subcommand(converge::converge_command())
        .subcommand(converge::quarantine_command())
        .subcommand(converge::decisions_command())
        .subcommand(converge::approve_command())
        .subcommand(converge::deny_command())
        .subcommand(converge::snooze_command())
        .subcommand(converge::upgrade_command())
        .subcommand(
            Command::new("pair")
                .about("Generate or redeem a peer pairing request")
                .arg(Arg::new("peer").value_name("PEER")),
        )
        .subcommand(
            Command::new("unpair")
                .about("Revoke an enrolled peer daemon")
                .arg(Arg::new("peer").required(true).value_name("PEER")),
        )
        .subcommand(
            Command::new("trust")
                .about("Inspect or update peer trust state")
                .arg(Arg::new("peer").value_name("PEER")),
        )
}

fn action_command(name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(about)
        .arg(Arg::new("machine").required(true).value_name("MACHINE"))
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

/// Dispatches `sw fleet` and its subcommands.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("status", _)) | Some(("list", _)) | None => cmd_fleet_overview(ctx, matches),
        Some(("peers", _)) => cmd_peers(ctx),
        Some(("wake", sub)) => cmd_fleet_action(ctx, "wake", sw_names::MACHINE_START_V1, sub),
        Some(("sleep", sub)) => cmd_fleet_action(ctx, "sleep", sw_names::MACHINE_STOP_V1, sub),
        Some(("adopt", sub)) => cmd_fleet_action(ctx, "adopt", sw_names::MACHINE_ADOPT_V1, sub),
        Some(("converge", sub)) => converge::cmd_converge(ctx, sub),
        Some(("quarantine", sub)) => converge::cmd_quarantine(ctx, sub),
        Some(("decisions", _)) => converge::cmd_decisions(ctx),
        Some(("approve", sub)) => converge::cmd_approve(ctx, sub),
        Some(("deny", sub)) => converge::cmd_deny(ctx, sub),
        Some(("snooze", sub)) => converge::cmd_snooze(ctx, sub),
        Some(("upgrade", sub)) => converge::cmd_upgrade(ctx, sub),
        Some(("pair", sub)) => cmd_pair(ctx, sub),
        Some(("unpair", sub)) => cmd_unpair(ctx, sub),
        Some(("trust", sub)) => cmd_trust(ctx, sub),
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown fleet subcommand {other:?}"),
        )),
    }
}

fn cmd_fleet_overview(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let all_contexts = matches.get_flag("all-contexts");
    if all_contexts && ctx.daemon.explicit_context.is_some() {
        return Err(CliError::new(
            "SW_CONTEXT_CONFLICT",
            "--all-contexts and --context cannot be used together",
        ));
    }
    let fresh = matches.get_flag("fresh");
    let max_age_raw = matches.get_one::<String>("max-age").map(String::as_str);
    if fresh && max_age_raw.is_some() {
        return Err(CliError::new(
            "SW_FLEET_FRESH_CONFLICT",
            "--fresh and --max-age cannot be used together",
        ));
    }
    let mut query = HashMap::new();
    if fresh {
        query.insert("max_age".to_owned(), "0".to_owned());
    } else if let Some(raw) = max_age_raw {
        let dur = parse_go_duration(raw).map_err(|_| {
            CliError::new(
                "SW_FLEET_MAX_AGE_INVALID",
                format!("invalid --max-age {raw:?}"),
            )
        })?;
        query.insert("max_age".to_owned(), dur.as_secs().to_string());
    }
    if all_contexts {
        query.insert("all_contexts".to_owned(), "true".to_owned());
    }
    let local_only = matches.get_flag("local");
    let client = open_daemon(ctx)?;
    let view = read_view(&client, "machines", false, query)?;
    let rows: Vec<Value> = view
        .rows
        .iter()
        .filter(|raw| {
            if !local_only {
                return true;
            }
            let owner = raw.get("owner").and_then(Value::as_str).unwrap_or("");
            owner.is_empty() || owner == "local"
        })
        .cloned()
        .collect();
    let peer_names = read_peer_display_names(&client);
    let local_name = local_host_name(ctx);
    if ctx.opts.format.is_structured() {
        let hosts_summaries = read_hosts_summaries(&client);
        let sw_ver = sw_client_cli_core::version::current().version;
        let payload = build_fleet_contract(
            &view.rows,
            &view.first_page,
            &hosts_summaries,
            &peer_names,
            &local_name,
            &sw_ver,
            local_only,
        );
        return write_structured(ctx, &payload);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    if rows.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no fleet machines found");
    }
    let self_daemon = client.core().probe().ok().map(|i| i.id);
    let unaccounted = read_unaccounted(&client)?;
    render_fleet_table(
        ctx,
        &rows,
        &view.first_page,
        &unaccounted,
        self_daemon.as_deref(),
        &peer_names,
        &local_name,
    )
}

fn read_hosts_summaries(client: &DaemonClient) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    let Ok(view) = read_view(client, "hosts", false, HashMap::new()) else {
        return out;
    };
    for raw in &view.rows {
        let cur = unwrap_view_row(raw);
        let key = raw
            .get("source")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| cur.get("instance").and_then(Value::as_str))
            .filter(|s| !s.is_empty());
        if let (Some(k), Some(host)) = (key, cur.get("host")) {
            out.insert(k.to_owned(), host.clone());
        }
    }
    out
}

pub(super) fn coverage_status(
    entry: Option<&&Value>,
    local: bool,
    warning: &mut String,
) -> (&'static str, String, String, String) {
    let Some(cov) = entry else {
        return (
            "empty",
            "0001-01-01T00:00:00Z".to_owned(),
            String::new(),
            "This host's first read has not finished yet.".to_owned(),
        );
    };
    let st = cov.get("status").and_then(Value::as_str).unwrap_or("");
    let obs = opt_str(cov, "observed_at")
        .unwrap_or("0001-01-01T00:00:00Z")
        .to_owned();
    if st == "checked" {
        if cov.get("freshness").and_then(Value::as_str) != Some("current") && warning.is_empty() {
            let when = if obs == "0001-01-01T00:00:00Z" {
                "an unknown time"
            } else {
                &obs
            };
            *warning =
                format!("The newest read of this host is late; these machines are as of {when}.");
        }
        return ("ok", obs, String::new(), String::new());
    }
    let err = opt_str(cov, "detail").map_or_else(
        || format!("the daemon's read of this host is {st}"),
        |d| format!("the daemon's read of this host is {st}: {d}"),
    );
    (
        if local { "provider" } else { "unreachable" },
        obs,
        err,
        String::new(),
    )
}

pub(crate) fn check_local_coverage(
    first_page: &Value,
    no_rows: bool,
    stderr: &mut dyn std::io::Write,
) -> Option<CliError> {
    let entry = first_page
        .get("coverage")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().find(|e| {
                let s = e.get("source").and_then(Value::as_str).unwrap_or("");
                !s.is_empty() && !s.contains('/') && !s.starts_with("dmn_")
            })
        });
    let Some(cov) = entry else {
        return Some(
            CliError::new(
                "SW_MACHINE_INVENTORY_PENDING",
                "swd has not finished its first read of this host",
            )
            .with_hint("Run the command again in a few seconds."),
        );
    };
    let status = cov.get("status").and_then(Value::as_str).unwrap_or("");
    let fresh = cov.get("freshness").and_then(Value::as_str).unwrap_or("");
    let obs = opt_str(cov, "observed_at").unwrap_or("an unknown time");
    let detail = opt_str(cov, "detail");
    match status {
        "" | "never_checked" | "pending" => Some(
            CliError::new(
                "SW_MACHINE_INVENTORY_PENDING",
                "swd has not finished its first read of this host",
            )
            .with_hint("Run the command again in a few seconds."),
        ),
        "checked" => {
            if fresh != "current" {
                let _ = writeln!(
                    stderr,
                    "sw: swd's newest read of this host is late; these machines are as of {obs}"
                );
            } else if cov.get("complete").and_then(Value::as_bool) == Some(false) {
                let _ = writeln!(
                    stderr,
                    "sw: swd's read of this host is partial; these machines may be incomplete"
                );
            }
            None
        }
        "partial" => {
            let _ = writeln!(
                stderr,
                "sw: swd's read of this host is partial; these machines may be incomplete"
            );
            no_rows.then(|| {
                CliError::new(
                    "SW_MACHINE_INVENTORY_UNAVAILABLE",
                    "swd's read of this host is partial and returned no machines",
                )
            })
        }
        _ => {
            let suffix = detail.map_or_else(String::new, |d| format!(": {d}"));
            Some(CliError::new(
                "SW_MACHINE_INVENTORY_UNAVAILABLE",
                format!(
                    "swd's read of this host is {status}{suffix}; these are the last-known machines"
                ),
            ))
        }
    }
}

fn read_peer_display_names(client: &DaemonClient) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(view) = read_view(client, PEERS_VIEW, false, HashMap::new()) else {
        return out;
    };
    for raw in &view.rows {
        let cur = unwrap_view_row(raw);
        if let Ok(peer) = serde_json::from_value::<PeerRow>(cur.clone())
            && peer.quarantined.is_none()
            && let Some(display) = peer.display_name.as_deref()
        {
            let first = display.split('.').next().unwrap_or("").trim();
            if !first.is_empty() {
                out.insert(peer.daemon, first.to_owned());
            }
        }
    }
    out
}

fn cmd_peers(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let view = read_view(&client, PEERS_VIEW, false, HashMap::new())?;
    let mut peers: Vec<PeerRow> = Vec::new();
    for raw in &view.rows {
        let cur = unwrap_view_row(raw);
        if let Ok(p) = serde_json::from_value::<PeerRow>(cur.clone()) {
            peers.push(p);
        }
    }
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &peers);
    }
    if peers.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no peer daemons enrolled");
    }
    let mut table = HumanTable::new(
        ctx.opts.no_color,
        ["DAEMON", "NAME", "ROLE", "BUILD", "STATE"],
    );
    for p in &peers {
        let name = p.display_name.as_deref().unwrap_or("-");
        let role = p.node_role.as_ref().map_or("-", |r| r.as_str());
        let build = p.build.as_deref().unwrap_or("-");
        let state = if p.revoked_at.is_some() {
            "revoked"
        } else if p.quarantined.is_some() {
            "quarantined"
        } else if p.is_self {
            "self"
        } else {
            "enrolled"
        };
        table.add_row([p.daemon.as_str(), name, role, build, state]);
    }
    table
        .render(&mut *ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn cmd_fleet_action(
    ctx: &mut CliCtx<'_>,
    action: &str,
    capability: &str,
    sub: &ArgMatches,
) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let local_name = local_host_name(ctx);
    let (m, host_label) = {
        let client = open_daemon(ctx)?;
        resolve_machine_for_fleet(&client, target, host, &local_name)?
    };
    let mut args = serde_json::Map::new();
    args.insert("machine".to_owned(), json!(m.machine));
    if !m.provider_instance.is_empty() {
        args.insert("instance".to_owned(), json!(m.provider_instance));
    }
    if let Some(g) = m.generation {
        args.insert("resource_generation".to_owned(), json!(g));
    }
    let announce = format!("{action} {} on {host_label}", m.machine);
    let op = submit_and_stream_cmd(
        ctx,
        capability,
        &Value::Object(args),
        StreamOptions {
            key,
            no_wait,
            announce_stdout: true,
            announce_label: &announce,
        },
        |io, format, _event, data| write_jsonl_frame(io, format, data),
    )?;
    let failed =
        !no_wait && (op.terminal || is_terminal_state(&op.state)) && op.state != "succeeded";
    if ctx.opts.format == Format::Jsonl && !no_wait {
        if failed {
            return Err(operation_failure_error(&op));
        }
        return Ok(());
    }
    if ctx.opts.format.is_structured() {
        write_structured(ctx, &parse_operation_body(&op))?;
        if failed {
            return Err(operation_failure_error(&op));
        }
        return Ok(());
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        if failed {
            return Err(operation_failure_error(&op));
        }
        return write_line(&mut *ctx.io.stdout, &op.id);
    }
    if no_wait {
        return Ok(());
    }
    if failed {
        return Err(operation_failure_error(&op));
    }
    let res = operation_result_value(&op);
    let changed = res
        .get("machine")
        .and_then(|m| m.get("changed"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let state = res
        .get("machine")
        .and_then(|m| m.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let status = if action == "adopt" {
        format!("adopted, {state}")
    } else if !changed {
        format!("already {state}")
    } else {
        "done".to_owned()
    };
    write_line(
        &mut *ctx.io.stdout,
        format!("{action} {} on {host_label}: {status}", m.name),
    )
}

fn cmd_pair(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let peer = sub
        .get_one::<String>("peer")
        .map(String::as_str)
        .unwrap_or("");
    let payload = json!({ "action": "pair", "peer": peer, "hint": "Use `sw daemon enroll --role authority --peer <name>`" });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        "Use `sw daemon enroll --role authority|catalogue --peer <tailnet-name>` to pair a peer.",
    )
}

fn cmd_unpair(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let peer = sub
        .get_one::<String>("peer")
        .map(String::as_str)
        .unwrap_or("");
    let payload =
        json!({ "action": "unpair", "peer": peer, "hint": "Use `sw daemon revoke <daemon-id>`" });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("Use `sw daemon revoke {peer}` to revoke this peer."),
    )
}

fn cmd_trust(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let peer = sub
        .get_one::<String>("peer")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let tree = client
        .core()
        .fleet_convergence_tree(None)
        .map_err(sw_client_cli_core::daemon::core_err_to_cli)?;
    let filtered: Vec<_> = tree
        .peers
        .into_iter()
        .filter(|p| peer.is_empty() || p.daemon == peer || p.display_name.as_deref() == Some(peer))
        .collect();
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &filtered);
    }
    if filtered.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no matching peers found");
    }
    for p in &filtered {
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "{} quarantined={} revoked={}",
                p.daemon, p.quarantined_identity, p.revoked
            ),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
    use sw_client_cli_core::output::Format;
    use sw_client_cli_core::process::ExecRunner;
    use sw_client_core::fake::FakeDaemon;
    use sw_client_core::fixture::{FixtureSamples, FixtureSetup};
    use sw_client_core::{HostClock, SystemClock};

    use super::*;

    fn test_paths(dir: &std::path::Path) -> DaemonPaths {
        let state_dir = dir.join("state");
        DaemonPaths {
            socket: dir.join("sw.sock"),
            store: state_dir.join("client.sqlite"),
            intents: state_dir.join("intents"),
            state_dir,
            context_name: "default".to_owned(),
            explicit_context: None,
        }
    }

    fn repo_root() -> String {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("repo root")
            .to_string_lossy()
            .into_owned()
    }

    fn start_fake(socket: &std::path::Path) -> Arc<FakeDaemon> {
        let setup = FixtureSetup {
            clock_ms: SystemClock.now_ms(),
            daemon_id: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R1".to_owned(),
            epoch: 1,
            build: "swd test-1".to_owned(),
            samples: FixtureSamples {
                daemon: "contract/samples/kernel-view-daemon.json".to_owned(),
                registry: "contract/samples/kernel-view-registry.json".to_owned(),
                machines: "contract/samples/kernel-view-machines.json".to_owned(),
                operation: "contract/samples/kernel-operation-start-accepted.json".to_owned(),
                journal: "contract/samples/kernel-journal-start-machine.json".to_owned(),
            },
            client: "sw-cli".to_owned(),
            receipt_ttl_ms: 7 * 24 * 3600 * 1000,
        };
        let clock: Arc<dyn HostClock> = Arc::new(SystemClock);
        FakeDaemon::start(
            socket.to_string_lossy().into_owned(),
            repo_root(),
            setup,
            clock,
        )
        .expect("start fake")
    }

    #[test]
    fn fleet_and_machine_list_dispatch_against_fake_daemon() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let fake = start_fake(&paths.socket);

        let mut fleet_out = Vec::new();
        let mut stderr = Vec::new();
        let opts = GlobalOptions {
            format: Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        };
        {
            let mut stdin = std::io::empty();
            let mut ctx = CliCtx {
                opts: opts.clone(),
                daemon: paths.clone(),
                runner: Arc::new(ExecRunner),
                io: CliIo::new(&mut stdin, &mut fleet_out, &mut stderr),
                cancel: Arc::new(AtomicBool::new(false)),
            };
            let fleet_matches = command().get_matches_from(["fleet", "list"]);
            dispatch(&mut ctx, &fleet_matches).expect("fleet list");
        }
        let fleet_val: Value = serde_json::from_slice(&fleet_out).expect("fleet json");
        assert_eq!(fleet_val["contract_version"], 9);
        assert!(fleet_val.get("generated_at").is_some());
        let hosts = fleet_val["hosts"].as_array().expect("hosts array");
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0]["local"], true);
        assert_eq!(hosts[0]["status"], "ok");
        assert_eq!(hosts[0]["backend"], "apple");
        assert_eq!(hosts[0]["machines"].as_array().expect("machines").len(), 2);

        let mut machine_out = Vec::new();
        {
            let mut stdin = std::io::empty();
            let mut ctx = CliCtx {
                opts,
                daemon: paths,
                runner: Arc::new(ExecRunner),
                io: CliIo::new(&mut stdin, &mut machine_out, &mut stderr),
                cancel: Arc::new(AtomicBool::new(false)),
            };
            let machine_matches = crate::machine::command().get_matches_from(["machine", "list"]);
            crate::machine::dispatch(&mut ctx, &machine_matches).expect("machine list");
        }
        let machines_val: Value = serde_json::from_slice(&machine_out).expect("machine json");
        assert!(machines_val.is_array());

        fake.stop();
    }

    #[test]
    fn fleet_overview_rejects_conflicting_flags() {
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let daemon = DaemonPaths {
            explicit_context: Some("work".to_owned()),
            ..DaemonPaths::default()
        };
        let mut ctx = CliCtx {
            opts: GlobalOptions::default(),
            daemon,
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let m1 = command().get_matches_from(["fleet", "--all-contexts"]);
        assert_eq!(
            dispatch(&mut ctx, &m1).expect_err("conflict").code,
            "SW_CONTEXT_CONFLICT"
        );
        let m2 = command().get_matches_from(["fleet", "--fresh", "--max-age", "30s"]);
        assert_eq!(
            dispatch(&mut ctx, &m2).expect_err("fresh conflict").code,
            "SW_FLEET_FRESH_CONFLICT"
        );
    }

    #[test]
    fn check_local_coverage_handles_pending_unavailable_stale_and_partial() {
        let mut err = Vec::new();
        assert_eq!(
            check_local_coverage(&json!({"coverage": []}), true, &mut err)
                .expect("pending")
                .code,
            "SW_MACHINE_INVENTORY_PENDING"
        );
        assert_eq!(
            check_local_coverage(
                &json!({"coverage": [{"source": "local", "status": "never_checked"}]}),
                true,
                &mut err
            )
            .expect("never_checked")
            .code,
            "SW_MACHINE_INVENTORY_PENDING"
        );
        assert_eq!(
            check_local_coverage(
                &json!({"coverage": [{"source": "local", "status": "unavailable", "detail": "boom"}]}),
                true,
                &mut err
            )
            .expect("unavailable")
            .code,
            "SW_MACHINE_INVENTORY_UNAVAILABLE"
        );
        err.clear();
        assert!(
            check_local_coverage(
                &json!({"coverage": [{"source": "local", "status": "checked", "freshness": "stale", "observed_at": "2026-12-01T00:00:00Z"}]}),
                false,
                &mut err
            )
            .is_none()
        );
        assert!(
            String::from_utf8(err.clone())
                .expect("utf8")
                .contains("2026-12-01T00:00:00Z")
        );
        err.clear();
        assert!(
            check_local_coverage(
                &json!({"coverage": [{"source": "local", "status": "partial"}]}),
                false,
                &mut err
            )
            .is_none()
        );
        assert!(
            String::from_utf8(err.clone())
                .expect("utf8")
                .contains("partial")
        );
        assert_eq!(
            check_local_coverage(
                &json!({"coverage": [{"source": "local", "status": "partial"}]}),
                true,
                &mut err
            )
            .expect("empty partial")
            .code,
            "SW_MACHINE_INVENTORY_UNAVAILABLE"
        );
    }

    #[test]
    fn build_fleet_contract_emits_openapi_fleet_shape() {
        let rows = vec![json!({
            "source": "local",
            "current": {
                "machine": "firecracker/int-1",
                "host": "gate",
                "observed": "paused",
                "can_wake": true,
                "can_sleep": false,
                "fleet": { "name": "int-1", "provider": "firecracker", "state": "paused", "sw_drift": true }
            }
        })];
        let first_page = json!({
            "coverage": [
                { "source": "local", "status": "checked", "freshness": "stale", "observed_at": "2026-12-01T00:00:00Z" },
                { "source": "dmn_abc/fc", "status": "unavailable", "detail": "offline" }
            ]
        });
        let doc = build_fleet_contract(
            &rows,
            &first_page,
            &HashMap::new(),
            &HashMap::new(),
            "gate",
            "1.0.0",
            false,
        );
        assert_eq!(doc["contract_version"], 9);
        let hosts = doc["hosts"].as_array().expect("hosts");
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0]["name"], "gate");
        assert_eq!(hosts[0]["local"], true);
        assert_eq!(hosts[0]["status"], "ok");
        assert_eq!(hosts[0]["backend"], "firecracker");
        assert!(
            hosts[0]["warning"]
                .as_str()
                .expect("warning")
                .contains("late")
        );
        let m = &hosts[0]["machines"][0];
        assert_eq!(m["name"], "firecracker/int-1");
        assert_eq!(m["state"], "unknown");
        assert_eq!(m["provider_state"], "paused");
        assert_eq!(m["can_wake"], true);
        assert_eq!(m["sw_drift"], true);
        assert_eq!(hosts[1]["local"], false);
        assert_eq!(hosts[1]["status"], "unreachable");
        assert!(
            hosts[1]["error"]
                .as_str()
                .expect("error")
                .contains("offline")
        );
    }
}
