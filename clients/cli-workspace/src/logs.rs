//! `sw logs` command: streams machine raw output via `DaemonClient::stream_output`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::shorthand::parse_go_duration;
use sw_client_core::OutputQuery;

use crate::helpers::{
    emit_structured_or, infer_project_workspace_target, open_daemon, opt_str, writeln_err,
    writeln_out,
};

/// Builds the `sw logs` clap command.
pub fn command() -> Command {
    Command::new("logs")
        .about("Stream bounded workspace service logs or active run Operation logs through swd")
        .arg(Arg::new("target").help("Workspace, machine, service, or op_ ID"))
        .arg(
            Arg::new("components")
                .num_args(0..)
                .help("Log components to include (default: api, web)"),
        )
        .arg(
            Arg::new("filter")
                .long("filter")
                .help("Case-insensitive substring a line must contain"),
        )
        .arg(
            Arg::new("since")
                .long("since")
                .help("Leave out lines before this duration (e.g. 10m) or RFC 3339 timestamp"),
        )
        .arg(
            Arg::new("cursor")
                .long("cursor")
                .help("Continue after these cursors from a previous call"),
        )
        .arg(
            Arg::new("tail")
                .long("tail")
                .value_parser(clap::value_parser!(usize))
                .default_value("0")
                .help("Show only the last N lines"),
        )
        .arg(
            Arg::new("service")
                .long("service")
                .help("Restrict logs to a single service/component"),
        )
        .arg(
            Arg::new("delegation")
                .long("delegation")
                .help("Optional delegation ID context for relayed output"),
        )
        .arg(
            Arg::new("follow")
                .short('f')
                .long("follow")
                .action(ArgAction::SetTrue)
                .help("Keep reading until interrupted"),
        )
}

/// Executes `sw logs`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    if !matches!(
        ctx.opts.format,
        Format::Table | Format::Json | Format::Jsonl | Format::Quiet
    ) {
        return Err(CliError::new(
            "SW_LOGS_FORMAT",
            "sw logs prints lines, or JSON lines with -o json",
        ));
    }
    let target_arg = opt_str(matches, "target");
    let mut components: Vec<String> = matches
        .get_many::<String>("components")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if let Some(svc) = opt_str(matches, "service") {
        components.push(svc.to_owned());
    }
    let filter = opt_str(matches, "filter").map(str::to_owned);
    let since_raw = opt_str(matches, "since");
    let cursor = opt_str(matches, "cursor").map(str::to_owned);
    let tail = matches.get_one::<usize>("tail").copied().unwrap_or(0);
    let follow = matches.get_flag("follow");

    let client = open_daemon(ctx)?;

    if let Some(t) = target_arg
        && t.starts_with("op_")
    {
        return run_operation_logs(ctx, &client, t, tail, follow);
    }

    let machine = match target_arg {
        Some(t) => t.to_owned(),
        None => infer_project_workspace_target(None).ok_or_else(|| {
            CliError::new("SW_USAGE", "specify a workspace, service, or operation ID")
        })?,
    };
    if components.is_empty() {
        components = vec!["api".to_owned(), "web".to_owned()];
    }

    let since_rfc3339 = match since_raw {
        Some(raw) => Some(parse_since_instant(raw)?),
        None => None,
    };

    let query = OutputQuery {
        components: components.clone(),
        filter,
        since: since_rfc3339,
        cursor,
        follow,
        delegation: opt_str(matches, "delegation").map(str::to_owned),
    };

    let as_json = matches!(ctx.opts.format, Format::Json | Format::Jsonl);
    let width = components.iter().map(String::len).max().unwrap_or(0);
    let collected: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
    let last_cursors: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let buf_ref = Arc::clone(&collected);
    let cur_ref = Arc::clone(&last_cursors);

    client.stream_output(
        &machine,
        query,
        move |kind, frame| {
            let parsed: Value = serde_json::from_str(frame).unwrap_or(Value::Null);
            match kind {
                "cursor" | "behind" => {
                    if let Some(c) = parsed.get("cursors")
                        && let Ok(mut guard) = cur_ref.lock()
                    {
                        *guard = Some(c.to_string());
                    }
                }
                "line" => {
                    let comp = parsed
                        .get("component")
                        .and_then(Value::as_str)
                        .unwrap_or("log");
                    let msg = parsed
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or(frame);
                    let line = if as_json {
                        let mut obj = json!({ "component": comp, "message": msg });
                        if let Some(ts) = parsed.get("timestamp") {
                            obj["timestamp"] = ts.clone();
                        }
                        obj.to_string()
                    } else {
                        format!("{comp:<width$} | {msg}")
                    };
                    if let Ok(mut guard) = buf_ref.lock() {
                        guard.push_back(line);
                        if tail > 0 && !follow && guard.len() > tail {
                            let _ = guard.pop_front();
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        },
        &ctx.cancel,
    )?;

    let lines: Vec<String> = collected
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default();
    for line in &lines {
        writeln_out(ctx, line)?;
    }
    if !follow
        && let Ok(guard) = last_cursors.lock()
        && let Some(cur) = guard.as_deref()
    {
        if as_json {
            writeln_out(ctx, &format!("{{\"cursors\":{cur}}}"))?;
        } else {
            writeln_err(ctx, &format!("continue with --cursor '{cur}'"))?;
        }
    }
    Ok(())
}

fn run_operation_logs(
    ctx: &mut CliCtx<'_>,
    client: &sw_client_cli_core::daemon::DaemonClient,
    op_id: &str,
    tail: usize,
    follow: bool,
) -> CliResult<()> {
    let op = if follow {
        client.follow_operation(
            op_id,
            crate::helpers::follow_opts(ctx),
            &mut ctx.io,
            &ctx.cancel,
        )?
    } else {
        client.hydrated_operation(op_id)?
    };
    let doc: Value = serde_json::from_str(&op.body).unwrap_or(Value::Null);
    emit_structured_or(ctx, &doc, |ctx| {
        let mut lines = vec![format!(
            "{} | {} ({})",
            op.id,
            op.capability.as_deref().unwrap_or("-"),
            op.state
        )];
        if let Some(res) = doc.get("result") {
            lines.push(format!("{} | {res}", op.id));
        }
        let start = if tail > 0 && lines.len() > tail {
            lines.len() - tail
        } else {
            0
        };
        for l in &lines[start..] {
            writeln_out(ctx, l)?;
        }
        Ok(())
    })
}

/// Parses `--since` as a Go duration before now or an RFC 3339 timestamp.
pub fn parse_since_instant(raw: &str) -> CliResult<String> {
    if let Ok(d) = parse_go_duration(raw)
        && let Ok(sd) = jiff::SignedDuration::try_from(d)
    {
        let now_ms = sw_client_core::HostClock::now_ms(&sw_client_core::SystemClock);
        let now_ts = jiff::Timestamp::from_millisecond(now_ms)
            .map_err(|e| CliError::new("SW_LOGS_SINCE", format!("invalid clock: {e}")))?;
        let at = now_ts
            .checked_sub(sd)
            .map_err(|e| CliError::new("SW_LOGS_SINCE", format!("invalid --since: {e}")))?;
        return Ok(at.to_string());
    }
    if let Ok(ts) = raw.trim().parse::<jiff::Timestamp>() {
        return Ok(ts.to_string());
    }
    Err(CliError::new(
        "SW_LOGS_SINCE",
        "--since is a duration such as 10m, or an RFC 3339 time such as 2026-11-04T09:00:00Z",
    ))
}
