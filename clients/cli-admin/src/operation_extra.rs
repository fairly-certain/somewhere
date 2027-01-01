//! `operation resume`, `operation export`, `operation steer`, and `operation queue`.

use clap::{Arg, ArgMatches, Command};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::{FollowOptions, refusal_to_cli};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_core::{Outcome, Refusal};
use sw_digest::{Payload, digest};

use crate::helpers::{
    emit_json_default, emit_operation, flag_bool, open_daemon, opt_str, write_line,
};
use crate::operation_cmd::{emit_structured_refusal, resolve_answer_reply};

/// Builds `operation resume`.
pub(crate) fn resume_command() -> Command {
    Command::new("resume")
        .about("Print the resume View of a composite Operation, folded from its log")
        .arg(Arg::new("id").required(true))
}

/// Builds `operation export`.
pub(crate) fn export_command() -> Command {
    Command::new("export")
        .about("Export an Operation tree's journal as an ATIF trajectory or OTLP/JSON spans")
        .arg(Arg::new("id").required(true))
        .arg(
            Arg::new("format")
                .long("format")
                .default_value("atif")
                .help("atif or otlp-json"),
        )
}

/// Builds `operation steer`.
pub(crate) fn steer_command() -> Command {
    Command::new("steer")
        .about("Change a running Operation's steerable arguments at its next safe boundary")
        .arg(Arg::new("id").required(true))
        .arg(Arg::new("arguments-json").required(true))
}

/// Builds `operation queue`.
pub(crate) fn queue_command() -> Command {
    Command::new("queue")
        .about("Change a running Operation's steerable arguments once it is idle")
        .arg(Arg::new("id").required(true))
        .arg(Arg::new("arguments-json").required(true))
}

/// Dispatches `operation answer <id> --once|--always|--reject`.
pub(crate) fn dispatch_answer(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let id = opt_str(sub, "id").unwrap_or_default();
    let reply = resolve_answer_reply(
        flag_bool(sub, "once"),
        flag_bool(sub, "always"),
        flag_bool(sub, "reject"),
    )?;
    let wait = flag_bool(sub, "wait");
    let client = open_daemon(ctx)?;
    let decisions = client.view_all_pages("decisions", &Default::default())?;
    let decision_row = decisions
        .rows
        .iter()
        .find(|r| r.get("operation").and_then(Value::as_str) == Some(id));
    let attempt = match opt_str(sub, "attempt").filter(|s| !s.trim().is_empty()) {
        Some(a) => a.trim().to_owned(),
        None => decision_row
            .and_then(|r| {
                r.get("answer_key")
                    .or_else(|| r.get("attempt"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned)
            .ok_or_else(|| {
                CliError::new(
                    "SW_DECISION_NONE",
                    format!("{id} waits on no ask in the decisions queue"),
                )
            })?,
    };
    let payload = json!({ "reply": reply }).to_string();
    let res = client.answer_operation(id, &attempt, &payload)?;
    if let Some(ref refusal) = res.refusal {
        emit_structured_refusal(ctx, refusal)?;
        return Err(refusal_to_cli(refusal, Some(id)));
    }
    if res.outcome != Outcome::Accepted {
        return Err(sw_client_cli_core::daemon::submission_outcome_error(
            &attempt,
            res.outcome,
            res.reason,
            res.operation.as_ref(),
            res.refusal.as_ref(),
        ));
    }
    let op_state = res
        .operation
        .as_ref()
        .map_or("accepted", |o| o.state.as_str());
    let _ = writeln!(
        ctx.io.stderr,
        "Answer {reply} to {attempt} of {id} admitted; it is {op_state}"
    );
    if reply == "always"
        && let Some(pattern) = decision_row
            .and_then(|r| r.get("save_pattern"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        let _ = writeln!(ctx.io.stderr, "Saving the approval {pattern}");
    }
    if wait && res.operation.as_ref().is_none_or(|o| !o.terminal) {
        let cancel = std::sync::Arc::clone(&ctx.cancel);
        let opts = FollowOptions {
            non_interactive: ctx.opts.non_interactive,
            quiet: ctx.opts.quiet || ctx.opts.format != Format::Table,
            timeout: None,
            poll_interval_ms: 50,
        };
        let settled = client.follow_operation(id, opts, &mut ctx.io, cancel.as_ref())?;
        return emit_operation(ctx, &settled);
    }
    if let Some(op) = res.operation {
        return emit_operation(ctx, &op);
    }
    emit_json_default(
        ctx,
        &json!({
            "id": id,
            "attempt": attempt,
            "reply": reply,
            "outcome": format!("{:?}", res.outcome),
        }),
    )
}

/// Dispatches `operation resume <id>`.
pub(crate) fn dispatch_resume(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let id = opt_str(sub, "id").unwrap_or_default();
    let encoded_id = utf8_percent_encode(id, NON_ALPHANUMERIC);
    let path = format!("/v1/views/resume?operation={encoded_id}");
    let client = open_daemon(ctx)?;
    let resp = client.raw_get(&path, &[])?;
    if resp.status >= 300 {
        let refusal = parse_http_refusal(resp.status, &resp.body);
        emit_structured_refusal(ctx, &refusal)?;
        return Err(refusal_to_cli(&refusal, Some(id)));
    }
    let val: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        CliError::new(
            "SW_DAEMON_PROTOCOL",
            format!("swd answered GET {path} with invalid JSON: {e}"),
        )
    })?;
    let fmt = if ctx.opts.format.is_structured() {
        ctx.opts.format
    } else {
        Format::Json
    };
    encode(ctx.io.stdout, fmt, &val)
}

/// Dispatches `operation export <id> --format atif|otlp-json`.
pub(crate) fn dispatch_export(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let id = opt_str(sub, "id").unwrap_or_default();
    let format = opt_str(sub, "format").unwrap_or("atif");
    let encoded_id = utf8_percent_encode(id, NON_ALPHANUMERIC);
    let encoded_fmt = utf8_percent_encode(format, NON_ALPHANUMERIC);
    let path =
        format!("/v1/views/export?operation={encoded_id}&format={encoded_fmt}&bytes=1048576");
    let client = open_daemon(ctx)?;
    let resp = client.raw_get(&path, &[])?;
    if resp.status >= 300 {
        let refusal = parse_http_refusal(resp.status, &resp.body);
        emit_structured_refusal(ctx, &refusal)?;
        return Err(refusal_to_cli(&refusal, Some(id)));
    }
    let view: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        CliError::new(
            "SW_DAEMON_PROTOCOL",
            format!("swd answered GET {path} with invalid JSON: {e}"),
        )
    })?;
    let rows = view.get("rows").and_then(Value::as_array);
    let Some(doc) = rows
        .filter(|r| r.len() == 1)
        .and_then(|r| r[0].get("document"))
    else {
        return Err(CliError::new(
            "SW_EXPORT_EMPTY",
            format!("swd returned no export of {id}"),
        ));
    };
    let line =
        serde_json::to_string(doc).map_err(|e| CliError::new("SW_JSON_ENCODE", e.to_string()))?;
    write_line(ctx.io.stdout, &line)
}

/// Dispatches `operation steer|queue <id> <arguments-json>`.
pub(crate) fn dispatch_steer_or_queue(
    ctx: &mut CliCtx<'_>,
    sub: &ArgMatches,
    capability: &str,
    verb: &str,
) -> CliResult<()> {
    let id = opt_str(sub, "id").unwrap_or_default();
    let raw_args = opt_str(sub, "arguments-json").unwrap_or("");
    let members: Value = serde_json::from_str(raw_args).map_err(|_| {
        CliError::new(
            "SW_INTENT_ARGUMENTS",
            "the arguments are a JSON object of the members to change, such as '{\"offline\": true}'",
        )
    })?;
    if !members.as_object().is_some_and(|m| !m.is_empty()) {
        return Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            "the arguments are a JSON object of the members to change, such as '{\"offline\": true}'",
        ));
    }
    let arguments = json!({ "arguments": members });
    let args_str = serde_json::to_string(&arguments)
        .map_err(|e| CliError::new("SW_JSON_ENCODE", e.to_string()))?;
    let payload_digest = digest::<Payload>(&args_str)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?
        .to_string();
    let short_hex = payload_digest
        .strip_prefix("sha256:")
        .unwrap_or(&payload_digest);
    let short = &short_hex[..short_hex.len().min(12)];
    let key = format!("{verb}-{id}-{short}");

    let client = open_daemon(ctx)?;
    let authority = client.probe_with_err(ctx.io.stderr)?.id;
    let reg = client.view_all_pages("registry", &Default::default())?;
    let schema = reg
        .rows
        .iter()
        .find(|r| r.get("capability").and_then(Value::as_str) == Some(capability))
        .and_then(|r| r.get("schema_in").and_then(Value::as_str))
        .ok_or_else(|| {
            CliError::new(
                "SW_CAPABILITY_UNKNOWN",
                format!("unknown-capability: the daemon's registry lists no {capability}"),
            )
        })?
        .to_owned();

    let body = serde_json::to_vec(&json!({
        "contract_version": sw_contract::CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "authority": authority,
        "schema": schema,
        "arguments": arguments,
        "payload_digest": payload_digest,
    }))
    .map_err(|e| CliError::new("SW_JSON_ENCODE", e.to_string()))?;

    let path = format!(
        "/v1/operations/{}/intents",
        utf8_percent_encode(id, NON_ALPHANUMERIC)
    );
    let resp = client.raw_post(&path, &body, &[])?;
    if resp.status >= 300 {
        let refusal = parse_http_refusal(resp.status, &resp.body);
        emit_structured_refusal(ctx, &refusal)?;
        return Err(refusal_to_cli(&refusal, Some(id)));
    }
    let capitalised = match verb {
        "queue" => "Queue",
        _ => "Steer",
    };
    let _ = writeln!(ctx.io.stderr, "{capitalised} of {id} admitted as {key}");
    let val: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        CliError::new(
            "SW_DAEMON_PROTOCOL",
            format!("swd answered POST {path} with invalid JSON: {e}"),
        )
    })?;
    let op_id = val.get("id").and_then(Value::as_str).unwrap_or(id);
    let op_state = val
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("accepted");
    let op_cap = val.get("capability").and_then(Value::as_str).unwrap_or("-");
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &val);
    }
    if ctx.opts.format == Format::Quiet {
        return write_line(ctx.io.stdout, op_id);
    }
    write_line(ctx.io.stdout, &format!("{op_id}  {op_state}  {op_cap}"))
}

fn parse_http_refusal(status: u16, body: &[u8]) -> Refusal {
    let raw = String::from_utf8_lossy(body).into_owned();
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let err_obj = parsed.as_ref().and_then(|v| v.get("error"));
    Refusal {
        status,
        code: err_obj
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("failed")
            .to_owned(),
        reason: err_obj
            .and_then(|e| e.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        message: err_obj
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| raw.trim())
            .to_owned(),
        hint: err_obj
            .and_then(|e| e.get("hint"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        body: raw,
    }
}
