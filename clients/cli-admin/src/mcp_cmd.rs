//! `sw mcp` (`serve`, `call`, `read`, `evidence`, `tools`, `resources`).
//! Preserves exact parity with `clients/cli/pkg/cli/mcp.go` including
//! `--tool-names auto|dots|safe`, `antigravity`/`gemini` auto-detection,
//! bijective `.` <-> `__` rewriting, and compact JSON without HTML escaping.

use clap::{Arg, ArgMatches, Command};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::encode;
use sw_client_core::{HostClock as _, SystemClock};

use crate::helpers::{delegation_arg, key_arg, marshal_compact_json, opt_str, parse_duration_str};
use crate::mcp_names::{validate_mcp_profile, validate_tool_name_mode};
use crate::mcp_relay::{mcp_request_headers, relay_mcp};

const MCP_REVISION: &str = "2026-07-28";
const MCP_TASKS_EXT: &str = "io.modelcontextprotocol/tasks";

/// Builds the `mcp` command tree.
pub(crate) fn command() -> Command {
    Command::new("mcp")
        .about("Speak swd's MCP export on stdio or for one call")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("serve")
                .about("Relay MCP on stdin and stdout to swd")
                .arg(delegation_arg())
                .arg(
                    Arg::new("profile")
                        .long("profile")
                        .default_value("all")
                        .help("Tools to list: all, coding, or ops"),
                )
                .arg(
                    Arg::new("tool-names")
                        .long("tool-names")
                        .default_value("auto")
                        .help("Tool name encoding: auto, dots, or safe (replace '.' with '__')"),
                ),
        )
        .subcommand(
            Command::new("call")
                .about("Call one capability through swd's MCP export and follow its task")
                .arg(Arg::new("capability").required(true))
                .arg(Arg::new("arguments-json").default_value("{}"))
                .arg(key_arg())
                .arg(delegation_arg())
                .arg(
                    Arg::new("wait")
                        .long("wait")
                        .default_value("10m")
                        .help("How long to follow a task before giving up"),
                ),
        )
        .subcommand(
            Command::new("read")
                .about("Read one View through swd's MCP export")
                .arg(Arg::new("view").required(true))
                .arg(
                    Arg::new("arg")
                        .long("arg")
                        .action(clap::ArgAction::Append)
                        .help("View argument as name=value"),
                )
                .arg(delegation_arg()),
        )
        .subcommand(
            Command::new("evidence")
                .about("Read one evidence reference through swd's MCP export")
                .arg(Arg::new("ref").required(true))
                .arg(Arg::new("selector").long("selector"))
                .arg(Arg::new("cursor").long("cursor"))
                .arg(delegation_arg()),
        )
        .subcommand(
            Command::new("tools")
                .about("List MCP tools exposed by swd")
                .arg(Arg::new("profile").long("profile").default_value("all"))
                .arg(delegation_arg()),
        )
        .subcommand(
            Command::new("resources")
                .about("List MCP resources exposed by swd")
                .arg(delegation_arg()),
        )
}

/// Dispatches `mcp <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("serve", sub)) => {
            let profile =
                validate_mcp_profile(opt_str(sub, "profile").unwrap_or("all"))?.to_owned();
            let tool_names =
                validate_tool_name_mode(opt_str(sub, "tool-names").unwrap_or("auto"))?.to_owned();
            let delegation = opt_str(sub, "delegation").unwrap_or("").to_owned();
            let client = DaemonClient::open(&ctx.daemon)?;
            relay_mcp(
                ctx.io.stdin,
                ctx.io.stdout,
                &client,
                &delegation,
                &profile,
                &tool_names,
            )
        }
        Some(("call", sub)) => cmd_call(ctx, sub),
        Some(("read", sub)) => cmd_read(ctx, sub),
        Some(("evidence", sub)) => cmd_evidence(ctx, sub),
        Some(("tools", sub)) => {
            let profile =
                validate_mcp_profile(opt_str(sub, "profile").unwrap_or("all"))?.to_owned();
            let delegation = opt_str(sub, "delegation").unwrap_or("");
            let client = DaemonClient::open(&ctx.daemon)?;
            let res = call_mcp(&client, delegation, &profile, "tools/list", json!({}), None)?;
            encode(
                ctx.io.stdout,
                sw_client_cli_core::output::Format::Json,
                &res,
            )
        }
        Some(("resources", sub)) => {
            let delegation = opt_str(sub, "delegation").unwrap_or("");
            let client = DaemonClient::open(&ctx.daemon)?;
            let res = call_mcp(
                &client,
                delegation,
                "all",
                "resources/list",
                json!({}),
                None,
            )?;
            encode(
                ctx.io.stdout,
                sw_client_cli_core::output::Format::Json,
                &res,
            )
        }
        _ => Err(CliError::new("SW_USAGE", "choose an mcp subcommand")),
    }
}

fn cmd_call(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let cap = opt_str(sub, "capability").unwrap_or_default();
    let raw_args = opt_str(sub, "arguments-json").unwrap_or("{}");
    let args_val: Value = serde_json::from_str(raw_args).map_err(|_| {
        CliError::new(
            "SW_MCP_ARGUMENTS",
            "the arguments are a JSON object, such as '{\"machine\": \"apple/int-9313\"}'",
        )
    })?;
    if !args_val.is_object() {
        return Err(CliError::new(
            "SW_MCP_ARGUMENTS",
            "the arguments are a JSON object, such as '{\"machine\": \"apple/int-9313\"}'",
        ));
    }
    let wait = parse_duration_str(opt_str(sub, "wait").unwrap_or("10m"))?;
    let deadline_ms = SystemClock
        .now_ms()
        .saturating_add(i64::try_from(wait.as_millis()).unwrap_or(i64::MAX));
    let key = opt_str(sub, "key");
    let delegation = opt_str(sub, "delegation").unwrap_or("");
    let client = DaemonClient::open(&ctx.daemon)?;
    let mut result = call_mcp(
        &client,
        delegation,
        "all",
        "tools/call",
        json!({ "name": cap, "arguments": args_val }),
        key,
    )?;
    let mut backoff_ms = 15u64;
    while is_following(&result) {
        if let Some(msg) = result.get("statusMessage").and_then(Value::as_str)
            && !msg.is_empty()
        {
            let _ = writeln!(ctx.io.stderr, "{msg}");
        }
        if SystemClock.now_ms() >= deadline_ms {
            let tid = result.get("taskId").and_then(Value::as_str).unwrap_or("");
            let st = result.get("status").and_then(Value::as_str).unwrap_or("");
            return Err(CliError::new(
                "SW_MCP_TASK_RUNNING",
                format!("task {tid} is still {st} after {}s", wait.as_secs()),
            )
            .with_hint("Run the same command with the same --key to read it again."));
        }
        let poll_ms = result
            .get("pollIntervalMs")
            .and_then(Value::as_u64)
            .filter(|&m| m > 0)
            .unwrap_or_else(|| {
                let cur = backoff_ms;
                backoff_ms = (backoff_ms * 2).min(250);
                cur
            });
        SystemClock.sleep_ms(poll_ms);
        let task_id = result
            .get("taskId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        result = call_mcp(
            &client,
            delegation,
            "all",
            "tasks/get",
            json!({ "taskId": task_id }),
            None,
        )?;
        match result.get("status").and_then(Value::as_str) {
            Some("completed") => {
                if let Some(inner) = result.get("result").cloned() {
                    result = inner;
                }
            }
            Some("cancelled") => {
                return Err(CliError::new(
                    "SW_MCP_TASK_CANCELLED",
                    format!("task {task_id} was cancelled"),
                ));
            }
            _ => {}
        }
    }
    encode(
        ctx.io.stdout,
        sw_client_cli_core::output::Format::Json,
        &result,
    )?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return Err(CliError::new("SW_MCP_TOOL_ERROR", "the tool call failed"));
    }
    Ok(())
}

fn cmd_read(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let view = opt_str(sub, "view").unwrap_or_default();
    let delegation = opt_str(sub, "delegation").unwrap_or("");
    let mut query_parts = Vec::new();
    if let Some(args) = sub.get_many::<String>("arg") {
        for raw in args {
            let Some((k, v)) = raw.split_once('=') else {
                return Err(CliError::new(
                    "SW_MCP_ARGUMENTS",
                    format!("--arg {raw:?} is not name=value"),
                ));
            };
            if k.is_empty() {
                return Err(CliError::new(
                    "SW_MCP_ARGUMENTS",
                    format!("--arg {raw:?} is not name=value"),
                ));
            }
            query_parts.push(format!(
                "{}={}",
                utf8_percent_encode(k, NON_ALPHANUMERIC),
                utf8_percent_encode(v, NON_ALPHANUMERIC)
            ));
        }
    }
    let mut uri = format!("sw://views/{}", utf8_percent_encode(view, NON_ALPHANUMERIC));
    if !query_parts.is_empty() {
        uri.push('?');
        uri.push_str(&query_parts.join("&"));
    }
    read_resource(ctx, delegation, &uri)
}

fn cmd_evidence(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let raw_ref = opt_str(sub, "ref").unwrap_or_default();
    let r = raw_ref.strip_prefix("sw://evidence/").unwrap_or(raw_ref);
    let delegation = opt_str(sub, "delegation").unwrap_or("");
    let mut query_parts = Vec::new();
    if let Some(sel) = opt_str(sub, "selector").filter(|s| !s.is_empty()) {
        query_parts.push(format!(
            "selector={}",
            utf8_percent_encode(sel, NON_ALPHANUMERIC)
        ));
    }
    if let Some(cur) = opt_str(sub, "cursor").filter(|s| !s.is_empty()) {
        query_parts.push(format!(
            "cursor={}",
            utf8_percent_encode(cur, NON_ALPHANUMERIC)
        ));
    }
    let mut uri = format!("sw://evidence/{}", utf8_percent_encode(r, NON_ALPHANUMERIC));
    if !query_parts.is_empty() {
        uri.push('?');
        uri.push_str(&query_parts.join("&"));
    }
    read_resource(ctx, delegation, &uri)
}

fn read_resource(ctx: &mut CliCtx<'_>, delegation: &str, uri: &str) -> CliResult<()> {
    let client = DaemonClient::open(&ctx.daemon)?;
    let res = call_mcp(
        &client,
        delegation,
        "all",
        "resources/read",
        json!({ "uri": uri }),
        None,
    )?;
    let contents = res.get("contents").and_then(Value::as_array);
    let arr = match contents {
        Some(a) if a.len() == 1 => a,
        _ => {
            let count = contents.map_or(0, Vec::len);
            return Err(CliError::new(
                "SW_MCP_ERROR",
                format!("resources/read of {uri} answered {count} contents"),
            ));
        }
    };
    let text = arr[0].get("text").and_then(Value::as_str).unwrap_or("");
    let parsed: Value = serde_json::from_str(text).map_err(|e| {
        CliError::new(
            "SW_MCP_ERROR",
            format!("resources/read of {uri} carried no View: {e}"),
        )
    })?;
    encode(
        ctx.io.stdout,
        sw_client_cli_core::output::Format::Json,
        &parsed,
    )
}

fn call_mcp(
    client: &DaemonClient,
    delegation: &str,
    profile: &str,
    method: &str,
    mut params: Value,
    key: Option<&str>,
) -> CliResult<Value> {
    let mut meta = json!({
        "io.modelcontextprotocol/protocolVersion": MCP_REVISION,
        "io.modelcontextprotocol/clientInfo": { "name": "somewhere", "version": sw_client_cli_core::version::current().version },
        "io.modelcontextprotocol/clientCapabilities": { "extensions": { MCP_TASKS_EXT: {} } }
    });
    if let Some(k) = key.filter(|s| !s.is_empty()) {
        meta["dev.fairlycertain.somewhere/key"] = Value::String(k.to_owned());
    }
    if let Some(obj) = params.as_object_mut() {
        obj.insert("_meta".to_owned(), meta);
    }
    let body = marshal_compact_json(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }))?;
    let owned_headers = mcp_request_headers(&body, delegation, profile);
    let headers: Vec<(&str, &str)> = owned_headers
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    let resp = client.mcp_post(&body, &headers)?;
    let envelope: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        CliError::new(
            "SW_MCP_ERROR",
            format!("swd answered {method} with unreadable JSON: {e}"),
        )
    })?;
    if let Some(err_obj) = envelope.get("error") {
        if let Some(data) = err_obj.get("data") {
            let typed = data.get("error").unwrap_or(data);
            if let Some(reason) = typed
                .get("reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let msg = typed.get("message").and_then(Value::as_str).unwrap_or("");
                let stripped = msg.strip_prefix(&format!("{reason}: ")).unwrap_or(msg);
                let what = match params.get("uri").and_then(Value::as_str) {
                    Some(uri) if !uri.is_empty() => format!("{method} {uri}"),
                    _ => method.to_owned(),
                };
                let mut err = CliError::new(reason.to_owned(), format!("{what}: {stripped}"));
                if let Some(hint) = typed
                    .get("hint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    err = err.with_hint(hint);
                }
                return Err(err);
            }
        }
        let code = err_obj
            .get("code")
            .and_then(Value::as_i64)
            .unwrap_or(-32603);
        let msg = err_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("MCP error");
        return Err(CliError::new(
            "SW_MCP_ERROR",
            format!("{method}: {msg} ({code})"),
        ));
    }
    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}

fn is_following(result: &Value) -> bool {
    if result
        .pointer("/_meta/dev.fairlycertain.somewhere~1decision")
        .is_some()
    {
        return false;
    }
    matches!(
        result.get("resultType").and_then(Value::as_str),
        Some("task")
    ) || matches!(
        result.get("status").and_then(Value::as_str),
        Some("working" | "input_required")
    )
}
