//! `sw seat` (`pair`, `redeem`, `sessions`, `list`, `grant`, `lockdown`, `revoke`, `status`, `arm-unattended`).
//! Built on `sw_client_core::seat_auth` and `crate::qrterm`.

use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::output::encode;
use sw_client_core::seat_auth::{
    ControllerKey, SeatLockdownRequest, SeatPairRedeemRequest, SoftwareP256Identity,
    parse_seat_pair_uri,
};
use sw_client_core::{HostClock as _, SystemClock};

use crate::helpers::{
    emit_json_default, flag_bool, open_daemon, opt_str, parse_duration_str, user_home, write_line,
};
use crate::qrterm::{Code as QrCode, Level as QrLevel};

const SEAT_CONTROLLER_KEY_FILE: &str = "seat-controller.pk8";

/// Builds the `seat` command tree.
pub(crate) fn command() -> Command {
    Command::new("seat")
        .about("Pair, inspect, grant, revoke, and lock down Seat controllers")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("pair")
                .about("Generate a single-use seat pairing URI and terminal QR code")
                .arg(Arg::new("ttl").long("ttl").default_value("5m"))
                .arg(
                    Arg::new("caps")
                        .long("caps")
                        .help("Comma-separated capabilities"),
                )
                .arg(Arg::new("no-qr").long("no-qr").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("qr-invert")
                        .long("qr-invert")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("redeem")
                .about("Redeem a sw://pair URI using this machine's P-256 controller key")
                .arg(Arg::new("pair-uri").required(true))
                .arg(
                    Arg::new("key")
                        .long("key")
                        .help("Path to PKCS#8 P-256 controller key"),
                )
                .arg(Arg::new("label").long("label").default_value("cli")),
        )
        .subcommand(Command::new("sessions").about("List active seat sessions"))
        .subcommand(
            Command::new("list")
                .alias("ls")
                .about("List paired seat grants"),
        )
        .subcommand(Command::new("status").about("Show local seat pairing and lockdown status"))
        .subcommand(
            Command::new("grant")
                .about("Grant seat capabilities to a principal")
                .arg(Arg::new("principal").long("principal").required(true))
                .arg(Arg::new("caps").long("caps").required(true))
                .arg(Arg::new("ttl").long("ttl")),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke a seat grant or principal")
                .arg(Arg::new("target").required(true)),
        )
        .subcommand(
            Command::new("lockdown")
                .about("Enable or clear seat lockdown mode")
                .arg(Arg::new("clear").long("clear").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("key")
                        .long("key")
                        .help("Path to PKCS#8 P-256 controller key"),
                ),
        )
        .subcommand(
            Command::new("arm-unattended")
                .about("Arm unattended seat access")
                .arg(Arg::new("ttl").long("ttl").default_value("1h")),
        )
}

/// Dispatches `seat <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("pair", sub)) => cmd_pair(ctx, sub),
        Some(("redeem", sub)) => cmd_redeem(ctx, sub),
        Some(("sessions", _)) => get_and_emit(ctx, "/v1/devices/seat/sessions"),
        Some(("list", _)) => get_and_emit(ctx, "/v1/devices/seat/grants"),
        Some(("status", _)) => get_and_emit(ctx, "/v1/devices/seat/status"),
        Some(("grant", sub)) => cmd_grant(ctx, sub),
        Some(("revoke", sub)) => cmd_revoke(ctx, sub),
        Some(("lockdown", sub)) => cmd_lockdown(ctx, sub),
        Some(("arm-unattended", sub)) => cmd_arm(ctx, sub),
        _ => Err(CliError::new("SW_USAGE", "choose a seat subcommand")),
    }
}

fn get_and_emit(ctx: &mut CliCtx<'_>, path: &str) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let val = client.observe_json(path)?;
    emit_json_default(ctx, &val)
}

fn cmd_pair(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let ttl = parse_duration_str(opt_str(sub, "ttl").unwrap_or("5m"))?;
    let mut body = json!({ "ttl_seconds": ttl.as_secs() });
    if let Some(caps) = opt_str(sub, "caps") {
        body["caps"] = Value::String(caps.to_owned());
    }
    let client = open_daemon(ctx)?;
    let bytes =
        serde_json::to_vec(&body).map_err(|e| CliError::new("SW_SEAT_INVALID", e.to_string()))?;
    let resp = client.raw_post("/v1/devices/seat/pair", &bytes, &[])?;
    let val: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", e.to_string()))?;
    if resp.status >= 400 {
        return Err(CliError::new(
            "SW_SEAT_INVALID",
            format!("pair failed (HTTP {}): {val}", resp.status),
        ));
    }
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &val);
    }
    let uri = val
        .get("pair_uri")
        .or_else(|| val.get("uri"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !uri.is_empty() && !flag_bool(sub, "no-qr") {
        let code = QrCode::encode(uri, QrLevel::Low)?;
        let rendered = code.half_blocks(2, flag_bool(sub, "qr-invert"));
        ctx.io
            .stdout
            .write_all(rendered.as_bytes())
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    }
    write_line(ctx.io.stdout, uri)
}

fn load_or_create_controller_key(path_opt: Option<&str>) -> CliResult<ControllerKey> {
    let path = match path_opt {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => user_home()?
            .join(".somewhere")
            .join(SEAT_CONTROLLER_KEY_FILE),
    };
    let identity = if path.exists() {
        let der = std::fs::read(&path)
            .map_err(|e| CliError::new("SW_SEAT_KEY", format!("read {}: {e}", path.display())))?;
        SoftwareP256Identity::from_pkcs8_der(&der)
            .map_err(|e| CliError::new("SW_SEAT_KEY", e.to_string()))?
    } else {
        let id = SoftwareP256Identity::generate()
            .map_err(|e| CliError::new("SW_SEAT_KEY", e.to_string()))?;
        let der = id
            .to_pkcs8_der()
            .map_err(|e| CliError::new("SW_SEAT_KEY", e.to_string()))?;
        write_atomic(&path, &der, 0o600, 0o700)?;
        id
    };
    ControllerKey::new(std::sync::Arc::new(identity))
        .map_err(|e| CliError::new("SW_SEAT_KEY", e.to_string()))
}

fn cmd_redeem(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let raw_uri = opt_str(sub, "pair-uri").unwrap_or_default();
    let parsed = parse_seat_pair_uri(raw_uri.to_owned())
        .map_err(|e| CliError::new("SW_SEAT_PAIR_URI", e.to_string()))?;
    let key = load_or_create_controller_key(opt_str(sub, "key"))?;
    let label = opt_str(sub, "label").unwrap_or("cli").to_owned();
    let now_s = SystemClock.now_ms() / 1000;
    let req = SeatPairRedeemRequest::sign(&key, &parsed.token, &label, now_s)
        .map_err(|e| CliError::new("SW_SEAT_KEY", e.to_string()))?;
    let summary = json!({
        "controller_key_id": req.controller_key_id,
        "addrs": parsed.addrs,
        "tls_pin": parsed.tls_pin,
        "timestamp_unix_s": req.timestamp_unix_s,
    });
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &summary);
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "Signed seat pairing request for controller {} ({} route(s))",
            req.controller_key_id,
            parsed.addrs.len()
        ),
    )
}

fn cmd_grant(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let principal = opt_str(sub, "principal").unwrap_or_default();
    let caps = opt_str(sub, "caps").unwrap_or_default();
    let mut body = json!({ "principal": principal, "caps": caps });
    if let Some(ttl_raw) = opt_str(sub, "ttl") {
        let ttl = parse_duration_str(ttl_raw)?;
        body["ttl_seconds"] = json!(ttl.as_secs());
    }
    post_and_emit(ctx, "/v1/devices/seat/grants", &body)
}

fn cmd_revoke(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = opt_str(sub, "target").unwrap_or_default();
    post_and_emit(ctx, "/v1/devices/seat/revoke", &json!({ "target": target }))
}

fn cmd_lockdown(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let clear = flag_bool(sub, "clear");
    let mut body = json!({ "clear": clear });
    if !clear && let Some(key_path) = opt_str(sub, "key") {
        let key = load_or_create_controller_key(Some(key_path))?;
        let now_s = SystemClock.now_ms() / 1000;
        let signed = SeatLockdownRequest::sign(&key, now_s)
            .map_err(|e| CliError::new("SW_SEAT_KEY", e.to_string()))?;
        body = serde_json::to_value(&signed)
            .map_err(|e| CliError::new("SW_SEAT_INVALID", e.to_string()))?;
    }
    post_and_emit(ctx, "/v1/devices/seat/lockdown", &body)
}

fn cmd_arm(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let ttl = parse_duration_str(opt_str(sub, "ttl").unwrap_or("1h"))?;
    post_and_emit(
        ctx,
        "/v1/devices/seat/arm-unattended",
        &json!({ "ttl_seconds": ttl.as_secs() }),
    )
}

fn post_and_emit(ctx: &mut CliCtx<'_>, path: &str, body: &Value) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let bytes =
        serde_json::to_vec(body).map_err(|e| CliError::new("SW_SEAT_INVALID", e.to_string()))?;
    let resp = client.raw_post(path, &bytes, &[])?;
    let val: Value =
        serde_json::from_slice(&resp.body).unwrap_or_else(|_| json!({ "status": resp.status }));
    if resp.status >= 400 {
        return Err(CliError::new(
            "SW_SEAT_INVALID",
            format!("seat request failed (HTTP {}): {val}", resp.status),
        ));
    }
    emit_json_default(ctx, &val)
}
