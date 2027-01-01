//! Shared CLI helpers for `sw-client-cli-admin`.

use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches};
use serde_json::{Map, Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::{DaemonClient, FollowOptions, ViewDocument, is_terminal_state};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::table::HumanTable;
use sw_client_core::{OperationRecord, Outcome};

/// Opens a [`DaemonClient`] for the current command context.
pub(crate) fn open_daemon(ctx: &CliCtx<'_>) -> CliResult<DaemonClient> {
    DaemonClient::open(&ctx.daemon)
}

/// Emits a JSON value in structured format or falls back to pretty JSON in table mode.
pub(crate) fn emit_json_default(ctx: &mut CliCtx<'_>, value: &Value) -> CliResult<()> {
    let fmt = if ctx.opts.format.is_structured() {
        ctx.opts.format
    } else if ctx.opts.format == Format::Quiet {
        Format::Quiet
    } else {
        Format::Json
    };
    encode(ctx.io.stdout, fmt, value)
}

/// Writes a line to stdout, converting IO errors to [`CliError`].
pub(crate) fn write_line(out: &mut dyn Write, line: &str) -> CliResult<()> {
    writeln!(out, "{line}").map_err(|e| CliError::new("SW_IO", e.to_string()))
}

/// Renders a generic table of View rows using the given headers/keys.
pub(crate) fn render_view_table(
    out: &mut dyn Write,
    no_color: bool,
    rows: &[Value],
    columns: &[(&str, &str)],
) -> CliResult<()> {
    if rows.is_empty() {
        return write_line(out, "(none)");
    }
    let cols: Vec<(&str, &str)> = if columns.is_empty() {
        let mut keys = Vec::new();
        if let Some(obj) = rows.first().and_then(Value::as_object) {
            for k in obj.keys().take(6) {
                keys.push((k.as_str(), k.as_str()));
            }
        }
        keys
    } else {
        columns.to_vec()
    };
    let headers: Vec<String> = cols.iter().map(|(h, _)| (*h).to_owned()).collect();
    let mut table = HumanTable::new(no_color, headers).with_details();
    for row in rows {
        let cells: Vec<String> = cols
            .iter()
            .map(|(_, k)| match row.get(*k) {
                None | Some(Value::Null) => "-".to_owned(),
                Some(Value::String(s)) => s.clone(),
                Some(Value::Bool(b)) => {
                    if *b {
                        "yes".to_owned()
                    } else {
                        "no".to_owned()
                    }
                }
                Some(other) => other.to_string(),
            })
            .collect();
        table.add_row(cells);
    }
    table
        .render(out)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

/// Observes a daemon View across all pages, optionally requesting a refresh.
pub(crate) fn observe_view(
    ctx: &CliCtx<'_>,
    view_name: &str,
    refresh: bool,
    extra: &[(&str, &str)],
) -> CliResult<ViewDocument> {
    let client = open_daemon(ctx)?;
    let mut args = HashMap::new();
    if refresh {
        args.insert("refresh".to_owned(), "true".to_owned());
    }
    for (k, v) in extra {
        args.insert((*k).to_owned(), (*v).to_owned());
    }
    client.view_all_pages(view_name, &args)
}

/// Emits a View document as structured JSON/YAML/JSONL or renders a human table.
pub(crate) fn emit_view(
    ctx: &mut CliCtx<'_>,
    doc: &ViewDocument,
    columns: &[(&str, &str)],
) -> CliResult<()> {
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &doc.first_page);
    }
    let no_color = ctx.opts.no_color;
    if ctx.opts.format == Format::Quiet {
        for row in &doc.rows {
            let line = row
                .get("key")
                .or_else(|| row.get("name"))
                .or_else(|| row.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            write_line(ctx.io.stdout, line)?;
        }
        return Ok(());
    }
    render_view_table(ctx.io.stdout, no_color, &doc.rows, columns)
}

/// Parses a JSON object string, rejecting non-objects.
pub(crate) fn parse_json_object(raw: &str, flag_label: &str) -> CliResult<Map<String, Value>> {
    let val: Value = serde_json::from_str(raw).map_err(|e| {
        CliError::new(
            "SW_INTENT_ARGUMENTS",
            format!("{flag_label} must be valid JSON: {e}"),
        )
    })?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            format!("{flag_label} must be a JSON object"),
        )),
    }
}

/// Submits a root Intent, optionally returning immediately on `--no-wait`, and emits the result.
pub(crate) fn submit_and_emit(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    payload: &Value,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<OperationRecord> {
    let client = open_daemon(ctx)?;
    let args_json = serde_json::to_string(payload)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?;
    let op = if no_wait {
        let sub = client.submit_intent(capability, &args_json, key, None)?;
        if sub.outcome != Outcome::Accepted {
            return Err(sw_client_cli_core::daemon::submission_outcome_error(
                key.unwrap_or(""),
                sub.outcome,
                sub.reason,
                sub.operation.as_ref(),
                sub.refusal.as_ref(),
            ));
        }
        sub.operation.ok_or_else(|| {
            CliError::new("SW_DAEMON_PROTOCOL", "accepted intent carried no operation")
        })?
    } else {
        let opts = FollowOptions {
            non_interactive: ctx.opts.non_interactive,
            quiet: ctx.opts.quiet || ctx.opts.format != Format::Table,
            timeout: None,
            poll_interval_ms: 50,
        };
        let cancel = std::sync::Arc::clone(&ctx.cancel);
        client.submit_and_follow(
            capability,
            &args_json,
            key,
            None,
            opts,
            &mut ctx.io,
            cancel.as_ref(),
        )?
    };
    emit_operation(ctx, &op)?;
    Ok(op)
}

/// Submits a statically typed root Intent and emits the resulting Operation.
pub(crate) fn submit_typed_and_emit<T: sw_intent_types::TypedIntent>(
    ctx: &mut CliCtx<'_>,
    args: &T,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<OperationRecord> {
    let payload = serde_json::to_value(args)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?;
    submit_and_emit(ctx, T::CAPABILITY, &payload, key, no_wait)
}

/// Renders an [`OperationRecord`] to stdout.
pub(crate) fn emit_operation(ctx: &mut CliCtx<'_>, op: &OperationRecord) -> CliResult<()> {
    let body: Value = serde_json::from_str(&op.body).unwrap_or_else(|_| {
        json!({
            "id": op.id,
            "state": op.state,
            "capability": op.capability,
            "terminal": op.terminal || is_terminal_state(&op.state),
        })
    });
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &body);
    }
    if ctx.opts.format == Format::Quiet {
        return write_line(ctx.io.stdout, &op.id);
    }
    let cap = op.capability.as_deref().unwrap_or("-");
    write_line(ctx.io.stdout, &format!("{}  {}  {cap}", op.id, op.state))
}

/// Reads an optional string flag value.
pub(crate) fn opt_str<'a>(m: &'a ArgMatches, id: &str) -> Option<&'a str> {
    m.get_one::<String>(id).map(String::as_str)
}

/// Reads a boolean flag value (defaults to `false`).
pub(crate) fn flag_bool(m: &ArgMatches, id: &str) -> bool {
    m.get_flag(id)
}

/// Reads a repeatable string flag value.
pub(crate) fn many_str(m: &ArgMatches, id: &str) -> Vec<String> {
    m.get_many::<String>(id)
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default()
}

/// Parses a Go-style positive duration string such as `10s`, `2m`, `1h30m`, or `500ms`.
pub(crate) fn parse_duration_str(raw: &str) -> CliResult<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CliError::new(
            "SW_DURATION_INVALID",
            "duration must not be empty",
        ));
    }
    if s.starts_with('-') {
        return Err(CliError::new(
            "SW_DURATION_INVALID",
            format!("duration {raw:?} must be positive"),
        ));
    }
    let mut total_nanos: u128 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return Err(CliError::new(
                "SW_DURATION_INVALID",
                format!("invalid duration {raw:?}"),
            ));
        }
        let num_str = &s[num_start..i];
        let num: f64 = num_str.parse().map_err(|_| {
            CliError::new("SW_DURATION_INVALID", format!("invalid duration {raw:?}"))
        })?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let scale: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            "d" => 86_400.0 * 1_000_000_000.0,
            _ => {
                return Err(CliError::new(
                    "SW_DURATION_INVALID",
                    format!("unknown duration unit {unit:?} in {raw:?}"),
                ));
            }
        };
        if !num.is_finite() || num < 0.0 {
            return Err(CliError::new(
                "SW_DURATION_INVALID",
                format!("invalid duration {raw:?}"),
            ));
        }
        let nanos = (num * scale).round() as u128;
        total_nanos = total_nanos.saturating_add(nanos);
    }
    if total_nanos == 0 {
        return Err(CliError::new(
            "SW_DURATION_INVALID",
            format!("duration {raw:?} must be positive"),
        ));
    }
    let secs = u64::try_from(total_nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let sub_nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, sub_nanos))
}

/// Standard `--key` flag.
pub(crate) fn key_arg() -> Arg {
    Arg::new("key")
        .long("key")
        .value_name("KEY")
        .help("Explicit Intent key")
}

/// Standard `--no-wait` flag.
pub(crate) fn no_wait_arg() -> Arg {
    Arg::new("no-wait")
        .long("no-wait")
        .action(ArgAction::SetTrue)
        .help("Return once swd accepts the Intent")
}

/// Standard `--refresh` flag.
pub(crate) fn refresh_arg() -> Arg {
    Arg::new("refresh")
        .long("refresh")
        .action(ArgAction::SetTrue)
        .help("Ask swd to refresh the View")
}

/// Standard `--delegation` flag.
pub(crate) fn delegation_arg() -> Arg {
    Arg::new("delegation")
        .long("delegation")
        .value_name("DECISION")
        .help("Act as the agent run this grant (granted_by) delegated to")
}

/// Returns the user's home directory or an error.
pub(crate) fn user_home() -> CliResult<std::path::PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .ok_or_else(|| {
            CliError::new(
                "SW_HOME_UNAVAILABLE",
                "HOME environment variable is not set",
            )
        })
}

/// Encodes `value` as compact single-line JSON without HTML escaping (`<`, `>`, `&`).
pub(crate) fn marshal_compact_json(value: &Value) -> CliResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| CliError::new("SW_JSON_ENCODE", e.to_string()))
}
