//! `sw daemon` (`status`, `install`, `uninstall`, `start`, `stop`, `restart`, `logs`,
//! `reconcile`, `give-way`, `socket`, `store`, `ping`, `enroll`, `peers`, `revoke`, `repair`, `compact`).

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::FollowOptions;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::process::CommandSpec;
use sw_client_cli_core::table::HumanTable;

use crate::daemon_units;
use crate::helpers::{
    emit_json_default, emit_operation, flag_bool, many_str, open_daemon, opt_str, write_line,
};

/// Builds the `daemon` command tree.
pub(crate) fn command() -> Command {
    Command::new("daemon")
        .about("Install, control, and inspect swd, the Somewhere daemon")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(Command::new("status").about("Show daemon build, socket, and running state"))
        .subcommand(
            Command::new("install")
                .about("Install swd behind its socket")
                .arg(Arg::new("build").long("build").help("Local swd build path"))
                .arg(
                    Arg::new("check-only")
                        .long("check-only")
                        .action(ArgAction::SetTrue)
                        .help("Verify the daemon binary and store compatibility without modifying units or symlinks"),
                ),
        )
        .subcommand(
            Command::new("uninstall").about("Stop swd and remove its unit or launchd agent"),
        )
        .subcommand(Command::new("start").about("Start swd via the init system"))
        .subcommand(Command::new("stop").about("Stop swd via the init system"))
        .subcommand(Command::new("restart").about("Restart swd via the init system"))
        .subcommand(
            Command::new("logs")
                .about("Show swd logs")
                .arg(Arg::new("tail").long("tail").default_value("100"))
                .arg(
                    Arg::new("follow")
                        .short('f')
                        .long("follow")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(Command::new("reconcile").about("Reconcile all persisted sent Intents by key"))
        .subcommand(
            Command::new("give-way")
                .about("Ask the running swd to give way to the next installed build"),
        )
        .subcommand(Command::new("socket").about("Print the resolved swd Unix socket path"))
        .subcommand(Command::new("store").about("Print the resolved client SQLite store path"))
        .subcommand(Command::new("ping").about("Probe swd on its Unix socket"))
        .subcommand(
            Command::new("enroll")
                .about("Enroll another Somewhere daemon peer")
                .arg(
                    Arg::new("role")
                        .long("role")
                        .action(ArgAction::Append)
                        .required(true)
                        .help("A role to approve: authority, catalogue; repeat for both"),
                )
                .arg(Arg::new("peer").long("peer"))
                .arg(Arg::new("name").long("name"))
                .arg(
                    Arg::new("new-identity")
                        .long("new-identity")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(Command::new("peers").about("List enrolled daemon peers"))
        .subcommand(
            Command::new("revoke")
                .about("Revoke an enrolled daemon peer")
                .arg(Arg::new("daemon-id").required(true)),
        )
        .subcommand(
            Command::new("repair")
                .about("Run daemon diagnostics and repair checks")
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("compact")
                .about("Compact the daemon store and prune stale artifacts")
                .arg(Arg::new("artifact-max-age-days").long("artifact-max-age-days"))
                .arg(Arg::new("artifact-max-mb").long("artifact-max-mb")),
        )
}

/// Dispatches `daemon <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("socket", _)) => {
            let s = ctx.daemon.socket.display().to_string();
            if ctx.opts.format.is_structured() {
                return encode(ctx.io.stdout, ctx.opts.format, &json!({ "socket": s }));
            }
            write_line(ctx.io.stdout, &s)
        }
        Some(("store", _)) => {
            let s = ctx.daemon.store.display().to_string();
            if ctx.opts.format.is_structured() {
                return encode(ctx.io.stdout, ctx.opts.format, &json!({ "store": s }));
            }
            write_line(ctx.io.stdout, &s)
        }
        Some(("ping", _)) | Some(("status", _)) => cmd_status(ctx),
        Some(("reconcile", _)) => {
            let client = open_daemon(ctx)?;
            let results = client.reconcile_intents()?;
            let summary: Vec<_> = results
                .iter()
                .map(|r| json!({ "key": r.intent.key, "outcome": format!("{:?}", r.outcome) }))
                .collect();
            if ctx.opts.format.is_structured() {
                return encode(ctx.io.stdout, ctx.opts.format, &summary);
            }
            write_line(
                ctx.io.stdout,
                &format!("Reconciled {} intent(s).", summary.len()),
            )
        }
        Some(("give-way", _)) => {
            let client = open_daemon(ctx)?;
            let sub = client.give_way()?;
            let val = json!({ "outcome": format!("{:?}", sub.outcome) });
            emit_json_default(ctx, &val)
        }
        Some(("start", _)) => run_service_cmd(ctx, "start"),
        Some(("stop", _)) => run_service_cmd(ctx, "stop"),
        Some(("restart", _)) => run_service_cmd(ctx, "restart"),
        Some(("install", sub)) => {
            daemon_units::cmd_install(ctx, opt_str(sub, "build"), flag_bool(sub, "check-only"))
        }
        Some(("uninstall", _)) => crate::daemon_maint::cmd_uninstall(ctx),
        Some(("logs", sub)) => cmd_logs(ctx, sub),
        Some(("peers", _)) => cmd_peers(ctx),
        Some(("enroll", sub)) => {
            let mut payload = json!({
                "roles": many_str(sub, "role")
            });
            if let Some(p) = opt_str(sub, "peer") {
                payload["peer"] = json!(p);
            }
            if let Some(n) = opt_str(sub, "name") {
                payload["display_name"] = json!(n);
            }
            if flag_bool(sub, "new-identity") {
                payload["identity"] = json!("new");
            }
            submit_peer_write(ctx, sw_names::KERNEL_DAEMON_ENROLL_V1, "enroll", &payload)
        }
        Some(("revoke", sub)) => {
            let id = opt_str(sub, "daemon-id").unwrap_or_default();
            submit_peer_write(
                ctx,
                sw_names::KERNEL_DAEMON_REVOKE_V1,
                "revoke",
                &json!({ "daemon": id }),
            )
        }
        Some(("repair", sub)) => crate::daemon_maint::cmd_repair(ctx, flag_bool(sub, "dry-run")),
        Some(("compact", sub)) => crate::daemon_maint::cmd_compact(
            ctx,
            opt_str(sub, "artifact-max-age-days"),
            opt_str(sub, "artifact-max-mb"),
        ),
        _ => Err(CliError::new("SW_USAGE", "choose a daemon subcommand")),
    }
}

fn submit_peer_write(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    verb: &str,
    payload: &Value,
) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let args_json = serde_json::to_string(payload)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?;
    let opts = FollowOptions {
        non_interactive: ctx.opts.non_interactive,
        quiet: ctx.opts.quiet || ctx.opts.format != Format::Table,
        timeout: None,
        poll_interval_ms: 50,
    };
    let cancel = std::sync::Arc::clone(&ctx.cancel);
    let op = client.submit_and_follow(
        capability,
        &args_json,
        None,
        None,
        opts,
        &mut ctx.io,
        cancel.as_ref(),
    )?;
    if ctx.opts.format.is_structured() {
        return emit_operation(ctx, &op);
    }
    if ctx.opts.format == Format::Quiet {
        return Ok(());
    }
    let body: Value = serde_json::from_str(&op.body)
        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", format!("decode operation: {e}")))?;
    let peer = body
        .pointer("/result/machine/peer")
        .or_else(|| body.pointer("/result/peer"))
        .ok_or_else(|| {
            CliError::new(
                "SW_DAEMON_PROTOCOL",
                format!("{capability} settled with no peer result"),
            )
        })?;
    let daemon_id = peer.get("daemon").and_then(Value::as_str).unwrap_or("-");
    let prefix = if verb == "revoke" {
        "Revoked"
    } else {
        "Enrolled"
    };
    write_line(
        ctx.io.stdout,
        &format!("{prefix} {daemon_id}: {}", describe_peer(peer)),
    )
}

fn cmd_peers(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let self_id = client.probe_with_err(ctx.io.stderr)?.id;
    let doc = client.view_all_pages("peers", &Default::default())?;
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &doc.first_page);
    }
    if ctx.opts.format == Format::Quiet {
        for row in &doc.rows {
            write_line(
                ctx.io.stdout,
                row.get("daemon").and_then(Value::as_str).unwrap_or("-"),
            )?;
        }
        return Ok(());
    }
    let mut self_state =
        "not enrolled: run sw daemon enroll --role authority --role catalogue once its tailnet node has joined"
            .to_owned();
    for p in &doc.rows {
        let is_self = p.get("self").and_then(Value::as_bool) == Some(true);
        let is_q = p.get("quarantined").is_some_and(Value::is_object);
        if p.get("daemon").and_then(Value::as_str) == Some(self_id.as_str()) && is_self && !is_q {
            self_state = format!("enrolled, {}", describe_peer(p));
        }
    }
    write_line(
        ctx.io.stdout,
        &format!("This daemon: {self_id}, {self_state}"),
    )?;
    if doc.rows.is_empty() {
        return write_line(ctx.io.stdout, "No daemon is enrolled here.");
    }
    let mut table = HumanTable::new(
        ctx.opts.no_color,
        ["DAEMON", "NAME", "NODE", "LOGIN", "ROLES", "STATE"],
    );
    for p in &doc.rows {
        let roles = p
            .get("roles")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".to_owned());
        table.add_row([
            p.get("daemon")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned(),
            p.get("display_name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
                .to_owned(),
            p.get("node")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned(),
            p.get("login")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
                .to_owned(),
            roles,
            peer_state(p),
        ]);
    }
    table
        .render(ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn describe_peer(p: &Value) -> String {
    if let Some(q) = p.get("quarantined").filter(|v| v.is_object()) {
        let presented = q.get("presented").and_then(Value::as_str).unwrap_or("-");
        let held_by = q.get("held_by").and_then(Value::as_str).unwrap_or("-");
        return format!("quarantined: {presented} claimed it, held by {held_by}");
    }
    let epoch = p.get("epoch").and_then(Value::as_i64).unwrap_or(0);
    let node = p.get("node").and_then(Value::as_str).unwrap_or("-");
    format!("epoch {epoch}, tailscale:{node}, {}", peer_state(p))
}

fn peer_state(p: &Value) -> String {
    if let Some(q) = p.get("quarantined").filter(|v| v.is_object()) {
        let since = q.get("since").and_then(Value::as_str).unwrap_or("-");
        return format!("quarantined since {since}");
    }
    if let Some(revoked) = p
        .get("revoked_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("revoked {revoked}");
    }
    let enrolled = p.get("enrolled_at").and_then(Value::as_str).unwrap_or("-");
    if p.get("self").and_then(Value::as_bool) == Some(true) {
        return format!("this daemon, enrolled {enrolled}");
    }
    format!("enrolled {enrolled}")
}

fn cmd_status(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let info = client.probe_with_err(ctx.io.stderr)?;
    let val = json!({
        "daemon": info.id,
        "build": info.build,
        "epoch": info.epoch,
        "contract": info.contract,
        "socket": ctx.daemon.socket.display().to_string(),
    });
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &val);
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "Daemon: {} {} at epoch {} (socket {})",
            info.id,
            info.build.as_deref().unwrap_or("-"),
            info.epoch.map_or_else(|| "-".to_owned(), |e| e.to_string()),
            ctx.daemon.socket.display()
        ),
    )
}

fn run_service_cmd(ctx: &mut CliCtx<'_>, action: &str) -> CliResult<()> {
    let spec = if cfg!(target_os = "macos") {
        let uid = daemon_units::current_uid(ctx)?;
        let service = daemon_units::launchd_service(uid);
        match action {
            "start" => CommandSpec::new("launchctl").args(["kickstart", &service]),
            "stop" => CommandSpec::new("launchctl").args(["kill", "TERM", &service]),
            "restart" => CommandSpec::new("launchctl").args(["kickstart", "-k", &service]),
            "disable" => CommandSpec::new("launchctl").args(["bootout", &service]),
            _ => {
                return Err(CliError::new(
                    "SW_DAEMON_SERVICE",
                    format!("unsupported launchd action {action}"),
                ));
            }
        }
    } else {
        CommandSpec::new("systemctl")
            .arg("--user")
            .arg(action)
            .arg(daemon_units::DAEMON_SERVICE_UNIT)
    };
    let out = ctx.runner.run(&spec)?;
    if !out.success {
        return Err(CliError::new(
            "SW_DAEMON_SERVICE",
            format!(
                "service {action} failed ({}): {}",
                out.code,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    write_line(ctx.io.stdout, &format!("swd {action} completed."))
}

fn cmd_logs(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let tail = opt_str(sub, "tail").unwrap_or("100");
    let follow = flag_bool(sub, "follow");
    if cfg!(target_os = "macos") {
        let log_path = ctx.daemon.state_dir.join("swd.log");
        let text = std::fs::read_to_string(&log_path)
            .map_err(|e| CliError::new("SW_LOGS_READ", format!("{}: {e}", log_path.display())))?;
        let n: usize = tail.parse().unwrap_or(100);
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(n);
        for line in &lines[start..] {
            write_line(ctx.io.stdout, line)?;
        }
        return Ok(());
    }
    let mut spec = CommandSpec::new("journalctl").args([
        "--user",
        "-u",
        daemon_units::DAEMON_SERVICE_UNIT,
        "-n",
        tail,
        "--no-pager",
    ]);
    if follow {
        spec = spec.arg("-f");
    }
    let code = ctx.runner.run_interactive(&spec)?;
    if code != 0 {
        return Err(CliError::new(
            "SW_LOGS_READ",
            format!("journalctl exited {code}"),
        ));
    }
    Ok(())
}
