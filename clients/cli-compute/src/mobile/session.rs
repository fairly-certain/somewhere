//! `mobile session` (`open`, `list`, `close`/`revoke`), `liveness`, `recover`, `revoke`, `route`.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;

use crate::helpers::{open_daemon, parse_optional_duration, write_line, write_structured};

use crate::mobile::probe::{
    fetch_android_liveness, is_valid_boot_id, parse_caps, probe_local_android_boot_id,
    validate_port,
};
use crate::mobile::{
    MOBILE_SESSIONS_PATH, MobileSession, load_mobile_manifest, resolve_mobile_context,
};

const MAX_SESSION_TTL_SECS: u64 = 24 * 3600;

pub(crate) fn session_command() -> Command {
    Command::new("session")
        .about("Open, list, and revoke swd-managed mobile custody sockets for cradle mcp")
        .subcommand(
            Command::new("open")
                .about("Open an exclusive swd-managed mobile session socket for cradle mcp")
                .arg(Arg::new("target").long("target").conflicts_with("local"))
                .arg(Arg::new("local").long("local").conflicts_with("target"))
                .arg(
                    Arg::new("allow-physical")
                        .long("allow-physical")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("device-id").long("device-id"))
                .arg(Arg::new("name").long("name"))
                .arg(Arg::new("ttl").long("ttl").default_value("15m"))
                .arg(Arg::new("caps").long("caps").default_value("observe"))
                .arg(
                    Arg::new("allow-package")
                        .long("allow-package")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("allow-open-prefix")
                        .long("allow-open-prefix")
                        .action(ArgAction::Append),
                ),
        )
        .subcommand(
            Command::new("list").about("List active and pending swd-managed mobile sessions"),
        )
        .subcommand(
            Command::new("revoke")
                .visible_alias("close")
                .about("Revoke a managed mobile session and release its Device lease")
                .arg(Arg::new("session-id").required(true))
                .arg(
                    Arg::new("reason")
                        .long("reason")
                        .default_value("cli revoke"),
                ),
        )
}

pub(crate) fn liveness_command() -> Command {
    Command::new("liveness")
        .about("Probe Android transport, boot, input, display and routes without taking control")
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("cached")
                .long("cached")
                .action(ArgAction::SetTrue)
                .help("Print the cached session binding instead of probing the guest"),
        )
}

pub(crate) fn recover_command() -> Command {
    Command::new("recover")
        .about("Restore missing Android reverse mappings and restart an exited bridge")
        .arg(Arg::new("target").long("target"))
}

pub(crate) fn revoke_command() -> Command {
    Command::new("revoke")
        .about("Revoke active viewers, human control sessions and owned reverse routes")
        .arg(Arg::new("target").long("target"))
}

pub(crate) fn route_command() -> Command {
    Command::new("route")
        .about("Manage owned Android ADB reverse mappings")
        .subcommand(
            Command::new("add")
                .about("Forward a device port to a sandbox port")
                .arg(Arg::new("remote-port").required(true))
                .arg(Arg::new("local-port").required(true))
                .arg(Arg::new("target").long("target")),
        )
        .subcommand(
            Command::new("remove")
                .about("Remove an owned reverse mapping")
                .arg(Arg::new("remote-port").required(true))
                .arg(Arg::new("target").long("target")),
        )
}

pub(crate) fn dispatch_session(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    match sub.subcommand() {
        Some(("open", s)) => cmd_session_open(ctx, s),
        Some(("list", _)) | None => cmd_session_list(ctx),
        Some(("revoke", s)) => cmd_session_revoke(ctx, s),
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown mobile session subcommand {other:?}"),
        )),
    }
}

fn cmd_session_open(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let local_serial = sub.get_one::<String>("local").map(String::as_str);
    let target = sub.get_one::<String>("target").map(String::as_str);
    let allow_physical = sub.get_flag("allow-physical");
    if allow_physical && local_serial.is_none() {
        return Err(CliError::new(
            "SW_USAGE",
            "--allow-physical requires --local",
        ));
    }
    let caps = parse_caps(
        sub.get_one::<String>("caps")
            .map(String::as_str)
            .unwrap_or("observe"),
    )?;
    let ttl = parse_optional_duration(sub, "ttl")?
        .unwrap_or_else(|| std::time::Duration::from_secs(15 * 60));
    let ttl_secs = ttl.as_secs();
    if !(1..=MAX_SESSION_TTL_SECS).contains(&ttl_secs) {
        return Err(CliError::new(
            "SW_USAGE",
            "--ttl must be between 1s and 24h",
        ));
    }
    let allowed_packages: Vec<String> = sub
        .get_many::<String>("allow-package")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    let allowed_open_prefixes: Vec<String> = sub
        .get_many::<String>("allow-open-prefix")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();

    let (device_id, serial, name, boot_id, guest, target_kind, target_label) =
        if let Some(local) = local_serial {
            if local.is_empty() || local.len() > 128 {
                return Err(CliError::new("SW_USAGE", "invalid local adb serial"));
            }
            let canonical = format!("local:{local}");
            if let Some(explicit) = sub.get_one::<String>("device-id")
                && explicit != &canonical
            {
                return Err(CliError::new(
                    "SW_USAGE",
                    format!("local session --device-id must equal {canonical:?}"),
                ));
            }
            let boot = probe_local_android_boot_id(ctx, local)?;
            let disp = sub
                .get_one::<String>("name")
                .cloned()
                .unwrap_or_else(|| format!("Managed Local Android ({local})"));
            (
                canonical,
                local.to_owned(),
                disp,
                boot,
                String::new(),
                "local".to_owned(),
                format!("local/{local}"),
            )
        } else {
            let (root, state_file) = resolve_mobile_context(ctx)?;
            let manifest = load_mobile_manifest(&state_file, &root)?;
            let matches: Vec<_> = manifest
                .sessions
                .into_iter()
                .filter(|s| s.platform == "android" && target.is_none_or(|t| s.target == t))
                .collect();
            if matches.len() != 1 {
                return Err(CliError::new(
                    "SW_MOBILE_UNBOUND",
                    "select a single bound Android sandbox with --target",
                ));
            }
            let selected = matches.into_iter().next().ok_or_else(|| {
                CliError::new(
                    "SW_MOBILE_UNBOUND",
                    "select a single bound Android sandbox with --target",
                )
            })?;
            let report = fetch_android_liveness(ctx, &selected)?;
            let transport_ok = report
                .get("transport_ok")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let boot_ok = report
                .get("boot_ok")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !transport_ok || !boot_ok {
                return Err(CliError::new(
                    "SW_MOBILE_NOT_READY",
                    "Android emulator liveness is not ready (transport_ok/boot_ok false)",
                ));
            }
            let serial = report
                .get("serial")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::new(
                        "SW_MOBILE_NOT_READY",
                        "Android emulator liveness omitted serial or boot_id",
                    )
                })?
                .to_owned();
            let boot = report
                .get("boot_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| is_valid_boot_id(s))
                .ok_or_else(|| {
                    CliError::new(
                        "SW_MOBILE_NOT_READY",
                        "Android emulator liveness omitted serial or boot_id",
                    )
                })?
                .to_owned();
            let dev_id = sub
                .get_one::<String>("device-id")
                .cloned()
                .unwrap_or_else(|| format!("{}:{serial}", selected.target));
            let disp = sub
                .get_one::<String>("name")
                .cloned()
                .unwrap_or_else(|| format!("Managed Android ({serial})"));
            let target_str = selected.target.clone();
            (
                dev_id,
                serial,
                disp,
                boot,
                selected.target,
                String::new(),
                target_str,
            )
        };

    let mut req = serde_json::Map::new();
    req.insert("device_id".to_owned(), json!(device_id));
    req.insert("serial".to_owned(), json!(serial));
    req.insert("name".to_owned(), json!(name));
    req.insert("platform".to_owned(), json!("android"));
    req.insert("boot_id".to_owned(), json!(boot_id));
    req.insert("capabilities".to_owned(), json!(caps));
    req.insert("allowed_packages".to_owned(), json!(allowed_packages));
    req.insert(
        "allowed_open_prefixes".to_owned(),
        json!(allowed_open_prefixes),
    );
    req.insert("ttl_seconds".to_owned(), json!(ttl_secs));
    if !target_kind.is_empty() {
        req.insert("target_kind".to_owned(), json!(target_kind));
        req.insert("allow_physical".to_owned(), json!(allow_physical));
    } else {
        req.insert("guest".to_owned(), json!(guest));
    }

    let body = serde_json::to_vec(&req)
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", e.to_string()))?;
    let client = open_daemon(ctx)?;
    let resp = client.raw_post(
        MOBILE_SESSIONS_PATH,
        &body,
        &[("Content-Type", "application/json")],
    )?;
    if resp.status >= 400 {
        return Err(CliError::new(
            "SW_DAEMON_HTTP",
            format!(
                "mobile session open failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            ),
        ));
    }
    let opened: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
    let socket_path = opened
        .get("socket_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    let quoted_sock = shlex::try_quote(socket_path)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| socket_path.to_owned());
    let cradle_cmd = format!("cradle mcp --sw-session-socket {quoted_sock}");
    let res = json!({
        "session_id": opened.get("session_id").cloned().unwrap_or(Value::Null),
        "socket_path": socket_path,
        "lease_id": opened.get("lease_id").cloned().unwrap_or(Value::Null),
        "fence": opened.get("fence").cloned().unwrap_or(json!(0)),
        "boot_id": opened.get("boot_id").cloned().unwrap_or(json!(boot_id)),
        "expires_at": opened.get("expires_at").cloned().unwrap_or(Value::Null),
        "device_id": device_id,
        "serial": serial,
        "target": target_label,
        "target_kind": if target_kind.is_empty() { Value::Null } else { json!(target_kind) },
        "capabilities": caps,
        "cradle_command": cradle_cmd,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &res);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return write_line(&mut *ctx.io.stdout, socket_path);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "session_id={} device_id={device_id} serial={serial} boot_id={boot_id}\nsocket_path={socket_path}\ncradle={cradle_cmd}",
            res["session_id"].as_str().unwrap_or(""),
        ),
    )
}

fn cmd_session_list(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let snap = client.observe_json(MOBILE_SESSIONS_PATH)?;
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &snap);
    }
    let sessions = snap
        .get("sessions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        for s in &sessions {
            if let Some(id) = s.get("session_id").and_then(Value::as_str) {
                write_line(&mut *ctx.io.stdout, id)?;
            }
        }
        return Ok(());
    }
    if sessions.is_empty() {
        return write_line(&mut *ctx.io.stdout, "No active managed mobile sessions.");
    }
    for s in &sessions {
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "{} {} {} fence={} phase={}",
                s.get("session_id").and_then(Value::as_str).unwrap_or("-"),
                s.get("device_id").and_then(Value::as_str).unwrap_or("-"),
                s.get("serial").and_then(Value::as_str).unwrap_or("-"),
                s.get("fence").and_then(Value::as_u64).unwrap_or(0),
                s.get("phase").and_then(Value::as_str).unwrap_or("-"),
            ),
        )?;
    }
    Ok(())
}

fn cmd_session_revoke(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let session_id = sub
        .get_one::<String>("session-id")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if session_id.is_empty()
        || session_id.contains('/')
        || session_id.contains('\\')
        || session_id == "."
        || session_id == ".."
    {
        return Err(CliError::new("SW_USAGE", "invalid session ID"));
    }
    let reason = sub
        .get_one::<String>("reason")
        .map(String::as_str)
        .unwrap_or("cli revoke");
    let path = format!("{MOBILE_SESSIONS_PATH}/{session_id}/revoke");
    let body = serde_json::to_vec(&json!({ "reason": reason }))
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", e.to_string()))?;
    let client = open_daemon(ctx)?;
    let resp = client.raw_post(&path, &body, &[("Content-Type", "application/json")])?;
    if resp.status >= 400 {
        return Err(CliError::new(
            "SW_DAEMON_HTTP",
            format!(
                "mobile session revoke failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            ),
        ));
    }
    let outcome: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
    if ctx.opts.format.is_structured() {
        write_structured(ctx, &outcome)?;
    } else if ctx.opts.format != Format::Quiet && !ctx.opts.quiet {
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "session_id={session_id} revoked={} cleanup_ok={}",
                outcome
                    .get("revoked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                outcome
                    .get("cleanup_ok")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        )?;
    }
    if outcome.get("cleanup_ok").and_then(Value::as_bool) == Some(false) {
        let detail = outcome
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("guest cleanup did not complete; fenced Device lease retained");
        return Err(CliError::new("SW_MOBILE_REVOKE_INCOMPLETE", detail));
    }
    Ok(())
}

pub(crate) fn dispatch_route(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    match sub.subcommand() {
        Some(("add", s)) => {
            let r = validate_port(
                s.get_one::<String>("remote-port")
                    .map(String::as_str)
                    .unwrap_or(""),
            )?;
            let l = validate_port(
                s.get_one::<String>("local-port")
                    .map(String::as_str)
                    .unwrap_or(""),
            )?;
            let target = s.get_one::<String>("target").map(String::as_str);
            let res = json!({ "action": "route-add", "remote_port": r, "local_port": l, "target": target });
            if ctx.opts.format.is_structured() {
                return write_structured(ctx, &res);
            }
            write_line(&mut *ctx.io.stdout, format!("route-add {r} -> {l}"))
        }
        Some(("remove", s)) => {
            let r = validate_port(
                s.get_one::<String>("remote-port")
                    .map(String::as_str)
                    .unwrap_or(""),
            )?;
            let target = s.get_one::<String>("target").map(String::as_str);
            let res = json!({ "action": "route-remove", "remote_port": r, "target": target });
            if ctx.opts.format.is_structured() {
                return write_structured(ctx, &res);
            }
            write_line(&mut *ctx.io.stdout, format!("route-remove {r}"))
        }
        _ => Err(CliError::new(
            "SW_USAGE",
            "expected route add or route remove",
        )),
    }
}

pub(crate) fn cmd_liveness(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    if sub.get_flag("cached") {
        return cmd_android_action(ctx, "liveness", sub);
    }
    let target = sub.get_one::<String>("target").map(String::as_str);
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let manifest = load_mobile_manifest(&state_file, &root)?;
    let selected: Vec<MobileSession> = manifest
        .sessions
        .into_iter()
        .filter(|s| s.platform == "android" && target.is_none_or(|t| s.target == t))
        .collect();
    if selected.is_empty() {
        return Err(CliError::new(
            "SW_MOBILE_UNBOUND",
            "select a bound Android sandbox with --target",
        ));
    }
    let mut reports = Vec::with_capacity(selected.len());
    for session in &selected {
        let report = fetch_android_liveness(ctx, session)?;
        let mut row = serde_json::Map::new();
        row.insert("target".to_owned(), Value::String(session.target.clone()));
        row.insert(
            "provider".to_owned(),
            Value::String(session.provider.clone()),
        );
        row.insert("report".to_owned(), report);
        reports.push(Value::Object(row));
    }
    let mut res = serde_json::Map::new();
    res.insert("action".to_owned(), Value::String("liveness".to_owned()));
    res.insert("live".to_owned(), Value::Bool(true));
    res.insert("sessions".to_owned(), Value::Array(reports));
    let res = Value::Object(res);
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &res);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        for session in &selected {
            write_line(&mut *ctx.io.stdout, &session.target)?;
        }
        return Ok(());
    }
    for session in &selected {
        let entry = res["sessions"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row["target"].as_str() == Some(session.target.as_str()))
            })
            .and_then(|row| row.get("report"));
        let state = entry
            .and_then(|r| r.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let boot_ok = entry
            .and_then(|r| r.get("boot_ok"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "action=liveness target={} state={state} boot_ok={boot_ok}",
                session.target
            ),
        )?;
    }
    Ok(())
}

pub(crate) fn cmd_android_action(
    ctx: &mut CliCtx<'_>,
    action: &str,
    sub: &ArgMatches,
) -> CliResult<()> {
    let target = sub.get_one::<String>("target").map(String::as_str);
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let manifest = load_mobile_manifest(&state_file, &root)?;
    let selected: Vec<_> = manifest
        .sessions
        .into_iter()
        .filter(|s| s.platform == "android" && target.is_none_or(|t| s.target == t))
        .collect();
    if selected.is_empty() {
        return Err(CliError::new(
            "SW_MOBILE_UNBOUND",
            "select a bound Android sandbox with --target",
        ));
    }
    let res = json!({ "action": action, "sessions": selected });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &res);
    }
    for s in &selected {
        write_line(
            &mut *ctx.io.stdout,
            format!("action={action} target={}", s.target),
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
