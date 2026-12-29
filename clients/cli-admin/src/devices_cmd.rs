//! `sw devices` (`seats`, `share`, `stop`, `focus`, `permission`, `screen`, `status`, `presleep`).
//! Built directly on `sw_client_core::Core::devices_*`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::core_err_to_cli;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    delegation_arg, emit_json_default, flag_bool, open_daemon, opt_str, write_line,
};

/// Builds the `devices` command tree.
pub(crate) fn command() -> Command {
    Command::new("devices")
        .about("Manage and diagnose federated Plugged-In device seats")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(Command::new("seats").about("List local and federated device seats"))
        .subcommand(
            Command::new("share")
                .about("Start federated mouse and keyboard sharing with a peer")
                .arg(
                    Arg::new("peer")
                        .required(true)
                        .help("Peer daemon ID or name"),
                )
                .arg(
                    Arg::new("edge")
                        .long("edge")
                        .default_value("right")
                        .help("Screen edge (left, right, top, bottom)"),
                )
                .arg(
                    Arg::new("clipboard")
                        .long("clipboard")
                        .action(ArgAction::SetTrue)
                        .help("Enable clipboard sharing"),
                ),
        )
        .subcommand(
            Command::new("stop")
                .about("Stop an active device sharing session")
                .arg(Arg::new("peer").long("peer").help("Peer daemon ID"))
                .arg(Arg::new("session").long("session").help("Session ID")),
        )
        .subcommand(
            Command::new("focus")
                .about("Route input focus to remote or local")
                .arg(
                    Arg::new("target")
                        .required(true)
                        .value_parser(["remote", "local"])
                        .help("Focus target"),
                ),
        )
        .subcommand(
            Command::new("permission")
                .about("Request a native OS permission or reveal the agent app")
                .arg(Arg::new("kind").required(true).help("Permission kind")),
        )
        .subcommand(
            Command::new("screen")
                .about("Start or stop federated screen sharing")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("start")
                        .about("Start screen sharing with a peer")
                        .arg(Arg::new("peer").required(true).help("Peer daemon ID"))
                        .arg(
                            Arg::new("source")
                                .long("source")
                                .default_value("display")
                                .help("Capture source mode"),
                        )
                        .arg(
                            Arg::new("allow-input")
                                .long("allow-input")
                                .action(ArgAction::SetTrue)
                                .help("Allow remote input"),
                        )
                        .arg(Arg::new("viewer-node-id").long("viewer-node-id")),
                )
                .subcommand(
                    Command::new("stop")
                        .about("Stop screen sharing")
                        .arg(Arg::new("peer").long("peer"))
                        .arg(Arg::new("session").long("session")),
                ),
        )
        .subcommand(
            Command::new("status")
                .about(
                    "Show local seat and enrolled peers' readiness, drain state, route and hints",
                )
                .arg(delegation_arg()),
        )
        .subcommand(
            Command::new("presleep")
                .about("Notify enrolled peers that the host is entering sleep or waking")
                .arg(
                    Arg::new("action")
                        .required(true)
                        .value_parser(["sleep", "wake"]),
                )
                .arg(Arg::new("reason").long("reason")),
        )
}

/// Dispatches `devices <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let core = client.core()?;
    match matches.subcommand() {
        Some(("seats", _)) => {
            let raw = core.devices_seats_json().map_err(core_err_to_cli)?;
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
            emit_json_default(ctx, &val)
        }
        Some(("share", sub)) => {
            let peer = opt_str(sub, "peer").unwrap_or_default().to_owned();
            let edge = opt_str(sub, "edge").unwrap_or("right").to_owned();
            let clip = flag_bool(sub, "clipboard");
            let raw = core
                .devices_share(peer, edge, clip)
                .map_err(core_err_to_cli)?;
            emit_raw_json(ctx, &raw)
        }
        Some(("stop", sub)) => {
            let peer = opt_str(sub, "peer").map(str::to_owned);
            let sess = opt_str(sub, "session").map(str::to_owned);
            let raw = core.devices_stop(peer, sess).map_err(core_err_to_cli)?;
            emit_raw_json(ctx, &raw)
        }
        Some(("focus", sub)) => {
            let remote = opt_str(sub, "target") == Some("remote");
            let raw = core.devices_focus(remote).map_err(core_err_to_cli)?;
            emit_raw_json(ctx, &raw)
        }
        Some(("permission", sub)) => {
            let kind = opt_str(sub, "kind").unwrap_or_default().to_owned();
            let raw = core.devices_permission(kind).map_err(core_err_to_cli)?;
            emit_raw_json(ctx, &raw)
        }
        Some(("screen", sub)) => match sub.subcommand() {
            Some(("start", s)) => {
                let peer = opt_str(s, "peer").unwrap_or_default().to_owned();
                let source = opt_str(s, "source").unwrap_or("display").to_owned();
                let allow_input = flag_bool(s, "allow-input");
                let viewer = opt_str(s, "viewer-node-id").map(str::to_owned);
                let raw = core
                    .devices_screen_start(peer, source, allow_input, viewer)
                    .map_err(core_err_to_cli)?;
                emit_raw_json(ctx, &raw)
            }
            Some(("stop", s)) => {
                let peer = opt_str(s, "peer").map(str::to_owned);
                let sess = opt_str(s, "session").map(str::to_owned);
                let raw = core
                    .devices_screen_stop(peer, sess)
                    .map_err(core_err_to_cli)?;
                emit_raw_json(ctx, &raw)
            }
            _ => Err(CliError::new("SW_USAGE", "choose screen start or stop")),
        },
        Some(("status", sub)) => {
            let raw = if let Some(del) = opt_str(sub, "delegation").filter(|s| !s.trim().is_empty())
            {
                core.devices_status_json_delegated(del.trim().to_owned())
                    .map_err(core_err_to_cli)?
            } else {
                core.devices_status_json().map_err(core_err_to_cli)?
            };
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
            if ctx.opts.format.is_structured() {
                return encode(ctx.io.stdout, ctx.opts.format, &val);
            }
            if ctx.opts.format == Format::Quiet {
                return render_quiet(ctx, &val);
            }
            render_status(ctx, &val)
        }
        Some(("presleep", sub)) => {
            let action = opt_str(sub, "action").unwrap_or("sleep").to_owned();
            let reason = opt_str(sub, "reason").map(str::to_owned);
            let raw = core
                .devices_presleep(action, reason)
                .map_err(core_err_to_cli)?;
            emit_raw_json(ctx, &raw)
        }
        _ => Err(CliError::new("SW_USAGE", "choose a devices subcommand")),
    }
}

fn emit_raw_json(ctx: &mut CliCtx<'_>, raw: &str) -> CliResult<()> {
    let val: Value =
        serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({ "result": raw }));
    emit_json_default(ctx, &val)
}

fn render_quiet(ctx: &mut CliCtx<'_>, val: &Value) -> CliResult<()> {
    let peers = val.get("peers").and_then(Value::as_array);
    if let Some(arr) = peers
        && !arr.is_empty()
    {
        for p in arr {
            let daemon = p.get("daemon").and_then(Value::as_str).unwrap_or("-");
            let kind = p
                .get("network_path_kind")
                .or_else(|| p.get("network_path").and_then(|n| n.get("kind")))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let ready = p.get("readiness").and_then(Value::as_str).unwrap_or("-");
            write_line(ctx.io.stdout, &format!("{daemon}\t{kind}\t{ready}"))?;
        }
        return Ok(());
    }
    let daemon = val
        .get("local")
        .and_then(|l| l.get("daemon"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let ready = val
        .get("local")
        .and_then(|l| l.get("readiness"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    write_line(ctx.io.stdout, &format!("{daemon}\tlocal\t{ready}"))
}

fn render_status(ctx: &mut CliCtx<'_>, val: &Value) -> CliResult<()> {
    let local = val.get("local").unwrap_or(&Value::Null);
    let daemon = local.get("daemon").and_then(Value::as_str).unwrap_or("-");
    let os = local.get("os").and_then(Value::as_str).unwrap_or("-");
    let ff = local
        .get("form_factor")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let ready = local
        .get("readiness")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let agent = if local
        .get("agent_running")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        "running"
    } else {
        "stopped"
    };
    let draining = if local
        .get("draining")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        "yes"
    } else {
        "no"
    };
    let ts = local.get("tailscale").unwrap_or(&Value::Null);
    let ts_state = if ts
        .get("reachable")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        ts.get("backend_state")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    } else {
        "unreachable"
    };
    write_line(
        ctx.io.stdout,
        &format!(
            "Local: {daemon} ({os}/{ff}) readiness={ready} agent={agent} draining={draining} tailscale={ts_state}"
        ),
    )?;
    if let Some(err) = local
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        write_line(ctx.io.stdout, &format!("  Agent error: {err}"))?;
    }
    if val
        .get("delegated")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let scope = val
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("diagnostics:read");
        write_line(
            ctx.io.stdout,
            &format!("Read as a delegated run under scope {scope}."),
        )?;
    }
    if let Some(perr) = val
        .get("peers_error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        write_line(ctx.io.stdout, &format!("Peers unavailable: {perr}"))?;
    }
    let peers = val
        .get("peers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if peers.is_empty() {
        return write_line(ctx.io.stdout, "No peer is enrolled.");
    }
    write_line(ctx.io.stdout, "")?;
    let mut table = HumanTable::new(
        ctx.opts.no_color,
        ["PEER", "DAEMON", "ROUTE", "READINESS", "DRAINING", "OS"],
    );
    for p in &peers {
        let name = p.get("display_name").and_then(Value::as_str).unwrap_or("-");
        let p_daemon = p.get("daemon").and_then(Value::as_str).unwrap_or("-");
        let route_kind = p
            .get("network_path_kind")
            .or_else(|| p.get("network_path").and_then(|n| n.get("kind")))
            .and_then(Value::as_str)
            .unwrap_or("-");
        let region = p
            .get("network_path")
            .and_then(|n| n.get("region"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let route = if route_kind == "tailscale_derp" && !region.is_empty() {
            format!("{route_kind} ({region})")
        } else {
            route_kind.to_owned()
        };
        let p_ready = p.get("readiness").and_then(Value::as_str).unwrap_or("-");
        let p_drain = if p.get("draining").and_then(Value::as_bool).unwrap_or(false) {
            "yes"
        } else {
            "no"
        };
        let p_os = p.get("os").and_then(Value::as_str).unwrap_or("-");
        table.add_row([name, p_daemon, route.as_str(), p_ready, p_drain, p_os]);
    }
    table
        .render(ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}
