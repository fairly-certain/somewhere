//! Shared daemon, workspace, project-manifest, and output helpers for `sw-client-cli-workspace`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::{DaemonClient, FollowOptions};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::shorthand::parse_go_duration;
use sw_client_core::OperationRecord;

/// Opens a [`DaemonClient`] using the paths configured on `ctx`.
pub(crate) fn open_daemon(ctx: &CliCtx<'_>) -> CliResult<DaemonClient> {
    DaemonClient::open(&ctx.daemon)
}

/// Builds [`FollowOptions`] matching `ctx`'s global flags.
pub(crate) fn follow_opts(ctx: &CliCtx<'_>) -> FollowOptions {
    FollowOptions {
        non_interactive: ctx.opts.non_interactive,
        quiet: ctx.opts.quiet || ctx.opts.format == Format::Quiet,
        timeout: None,
        poll_interval_ms: 50,
    }
}

/// Submits a root Intent and either returns immediately (`no_wait = true`) or follows to
/// settlement, always returning the hydrated [`OperationRecord`] and its parsed JSON body.
pub(crate) fn submit_and_follow_json(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    capability: &str,
    args: &Value,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<(OperationRecord, Value)> {
    submit_and_follow_json_timeout(ctx, client, capability, args, key, no_wait, None)
}

/// As [`submit_and_follow_json`], applying an optional follow timeout on the client side.
pub(crate) fn submit_and_follow_json_timeout(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    capability: &str,
    args: &Value,
    key: Option<&str>,
    no_wait: bool,
    timeout: Option<Duration>,
) -> CliResult<(OperationRecord, Value)> {
    let args_json = serde_json::to_string(args)
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", format!("encode arguments: {e}")))?;
    let context_opt = {
        let eff = ctx.daemon.effective_context();
        (eff != "default").then(|| eff.to_owned())
    };
    if no_wait {
        let sub = client.submit_intent(capability, &args_json, key, context_opt.as_deref())?;
        if sub.outcome != sw_client_core::Outcome::Accepted {
            return Err(sw_client_cli_core::daemon::submission_outcome_error(
                key.unwrap_or(""),
                sub.outcome,
                sub.reason,
                sub.operation.as_ref(),
                sub.refusal.as_ref(),
            ));
        }
        let op = sub.operation.ok_or_else(|| {
            CliError::new(
                "SW_DAEMON_PROTOCOL",
                format!("accepted intent for {capability} carried no operation record"),
            )
        })?;
        let doc = serde_json::from_str::<Value>(&op.body).unwrap_or(Value::Null);
        return Ok((op, doc));
    }
    let mut opts = follow_opts(ctx);
    opts.timeout = timeout;
    let op = client.submit_and_follow(
        capability,
        &args_json,
        key,
        context_opt.as_deref(),
        opts,
        &mut ctx.io,
        &ctx.cancel,
    )?;
    let doc = serde_json::from_str::<Value>(&op.body).unwrap_or(Value::Null);
    Ok((op, doc))
}

/// Submits a statically typed root Intent and follows it to settlement.
pub(crate) fn submit_typed_and_follow_json<T: sw_intent_types::TypedIntent>(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    args: &T,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<(OperationRecord, Value)> {
    submit_typed_and_follow_json_timeout(ctx, client, args, key, no_wait, None)
}

/// As [`submit_typed_and_follow_json`], applying an optional follow timeout on the client side.
pub(crate) fn submit_typed_and_follow_json_timeout<T: sw_intent_types::TypedIntent>(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    args: &T,
    key: Option<&str>,
    no_wait: bool,
    timeout: Option<Duration>,
) -> CliResult<(OperationRecord, Value)> {
    let value = serde_json::to_value(args)
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", format!("encode arguments: {e}")))?;
    submit_and_follow_json_timeout(ctx, client, T::CAPABILITY, &value, key, no_wait, timeout)
}

/// Extracts the `result` object from a parsed [`OperationRecord`] body.
pub(crate) fn extract_op_result(op: &OperationRecord) -> Value {
    let doc: Value = serde_json::from_str(&op.body).unwrap_or(Value::Null);
    doc.get("result").cloned().unwrap_or(Value::Null)
}

/// Encodes `value` when `ctx.opts.format` is structured, suppresses output in `Quiet`,
/// or runs `render_table` for `Table` output.
pub(crate) fn emit_structured_or<T, F>(
    ctx: &mut CliCtx<'_>,
    value: &T,
    render_table: F,
) -> CliResult<()>
where
    T: Serialize,
    F: FnOnce(&mut CliCtx<'_>) -> CliResult<()>,
{
    match ctx.opts.format {
        Format::Quiet => Ok(()),
        Format::Json | Format::Yaml | Format::Jsonl => {
            encode(ctx.io.stdout, ctx.opts.format, value)
        }
        Format::Table => render_table(ctx),
    }
}

/// Writes a line to `ctx.io.stdout`.
pub(crate) fn writeln_out(ctx: &mut CliCtx<'_>, line: &str) -> CliResult<()> {
    writeln!(ctx.io.stdout, "{line}")
        .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))
}

/// Writes a line to `ctx.io.stderr`.
pub(crate) fn writeln_err(ctx: &mut CliCtx<'_>, line: &str) -> CliResult<()> {
    writeln!(ctx.io.stderr, "{line}")
        .map_err(|e| CliError::new("SW_IO", format!("write stderr: {e}")))
}

/// Parses a timeout flag accepting plain integer seconds or Go durations (`500ms`, `1m30s`).
pub(crate) fn parse_timeout_arg(raw: &str) -> CliResult<Duration> {
    parse_go_duration(raw)
}

/// Reads an optional string flag value, trimming whitespace.
pub(crate) fn opt_str<'a>(matches: &'a clap::ArgMatches, id: &str) -> Option<&'a str> {
    matches
        .get_one::<String>(id)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Reads a View's rows, unwrapping `{ "current": ... }` envelopes when present.
pub(crate) fn read_view_unwrapped(
    client: &DaemonClient,
    view: &str,
    args: &HashMap<String, String>,
) -> CliResult<Vec<Value>> {
    let doc = client.view_all_pages(view, args)?;
    Ok(doc
        .rows
        .into_iter()
        .map(|row| match row.get("current") {
            Some(curr) if !curr.is_null() => curr.clone(),
            _ => row,
        })
        .collect())
}

/// Reads provider rows from the `providers` View.
pub(crate) fn read_provider_rows(client: &DaemonClient) -> CliResult<Vec<Value>> {
    let rows = read_view_unwrapped(client, "providers", &HashMap::new())?;
    Ok(rows
        .into_iter()
        .filter(|r| r.get("instance").and_then(Value::as_str).is_some())
        .collect())
}

/// Reads machine rows from the `machines` View.
pub(crate) fn read_machine_rows(client: &DaemonClient) -> CliResult<Vec<Value>> {
    read_view_unwrapped(client, "machines", &HashMap::new())
}

/// Extracts a machine's canonical identifier (`provider/name` or `name`).
pub(crate) fn machine_id(row: &Value) -> &str {
    row.get("machine")
        .and_then(Value::as_str)
        .or_else(|| {
            row.get("fleet")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
}

/// Extracts a machine's bare name without provider prefix.
pub(crate) fn machine_bare_name(row: &Value) -> &str {
    if let Some(name) = row
        .get("fleet")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return name;
    }
    let full = machine_id(row);
    full.split_once('/').map_or(full, |(_, bare)| bare)
}

/// Extracts a machine's observed state string.
pub(crate) fn machine_state(row: &Value) -> &str {
    row.get("observed")
        .and_then(Value::as_str)
        .or_else(|| row.get("state").and_then(Value::as_str))
        .unwrap_or("unknown")
}

/// Extracts a machine's provider instance label.
pub(crate) fn machine_provider(row: &Value) -> &str {
    row.get("provider_instance")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            row.get("fleet")
                .and_then(|f| f.get("provider"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
}

/// Matches a machine row against an exact target string (`name`, `provider/name`, or resource ID).
pub(crate) fn machine_matches(row: &Value, target: &str) -> bool {
    let t = target.trim();
    if t.is_empty() {
        return false;
    }
    let full = machine_id(row);
    let bare = machine_bare_name(row);
    let res_id = row
        .get("resource")
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let prov = machine_provider(row);
    let qualified = if !prov.is_empty() && !bare.is_empty() {
        format!("{prov}/{bare}")
    } else {
        String::new()
    };
    t == full
        || t == bare
        || (!res_id.is_empty() && t == res_id)
        || (!qualified.is_empty() && t == qualified)
}

/// Resolves a target workspace machine row from `machines` View (or infers from `dir`).
pub(crate) fn resolve_workspace_machine(
    client: &DaemonClient,
    target_arg: Option<&str>,
    dir: Option<&Path>,
) -> CliResult<Value> {
    let rows = read_machine_rows(client)?;
    let target = target_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| infer_project_workspace_target(dir));
    if let Some(ref t) = target {
        let matches: Vec<Value> = rows
            .iter()
            .filter(|r| machine_matches(r, t))
            .cloned()
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
        if matches.len() > 1 {
            return Err(CliError::new(
                "SW_MACHINE_AMBIGUOUS",
                format!("multiple machines match {t:?}; qualify as <instance>/<name>"),
            ));
        }
        return Err(CliError::new(
            "SW_MACHINE_NOT_FOUND",
            format!("no machine named {t:?} found"),
        ));
    }
    if rows.len() == 1 {
        return Ok(rows[0].clone());
    }
    Err(CliError::new(
        "SW_WORKSPACE_TARGET_REQUIRED",
        "specify a workspace target (or run inside a project directory with somewhere.toml)",
    ))
}

/// Returns true for forbidden project roots (`/`, `/tmp`, `/var/tmp`, `$HOME`).
pub(crate) fn is_forbidden_project_root(dir: &Path) -> bool {
    let clean = sw_client_cli_core::context::canonical_dir(dir);
    let s = clean.to_string_lossy();
    if matches!(s.as_ref(), "/" | "/tmp" | "/private/tmp" | "/var/tmp") {
        return true;
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
        && clean == sw_client_cli_core::context::canonical_dir(Path::new(home.trim()))
    {
        return true;
    }
    false
}

/// Walks upward from `start` looking for a `.git` entry while refusing forbidden roots.
pub(crate) fn find_safe_git_root(start: &Path) -> CliResult<PathBuf> {
    let clean = sw_client_cli_core::context::canonical_dir(start);
    if is_forbidden_project_root(&clean) {
        return Err(CliError::new(
            "SW_UP_GIT_REQUIRED",
            format!(
                "refusing operation in {}; run inside a Git repository or run `git init` first",
                clean.display()
            ),
        )
        .with_hint(
            "Change into a project repository (`cd <repo>`) or create one with `git init`.",
        ));
    }
    let mut cur = clean.as_path();
    loop {
        if is_forbidden_project_root(cur) {
            return Err(CliError::new(
                "SW_UP_GIT_REQUIRED",
                format!(
                    "no Git repository found above {} (refusing {})",
                    clean.display(),
                    cur.display()
                ),
            ));
        }
        if cur.join(".git").exists() {
            return Ok(cur.to_path_buf());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => {
                return Err(CliError::new(
                    "SW_UP_GIT_REQUIRED",
                    format!("{} is not inside a Git repository", clean.display()),
                )
                .with_hint("Run `git init` or `cd <repo>`."));
            }
        }
    }
}

/// Sanitizes a string into a valid lowercase machine slug (`[a-z0-9][a-z0-9-]{0,62}`).
pub(crate) fn sanitize_machine_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Infers a workspace name from `somewhere.toml` or Git repository basename.
pub(crate) fn infer_project_workspace_target(dir: Option<&Path>) -> Option<String> {
    let owned_cwd;
    let base = match dir {
        Some(p) => p,
        None => {
            owned_cwd = std::env::current_dir().ok()?;
            owned_cwd.as_path()
        }
    };
    if is_forbidden_project_root(base) {
        return None;
    }
    if let Some((root, _manifest)) = discover_somewhere_toml(base) {
        let name = root.file_name()?.to_str()?;
        return Some(sanitize_machine_name(name));
    }
    if let Ok(root) = find_safe_git_root(base) {
        let name = root.file_name()?.to_str()?;
        return Some(sanitize_machine_name(name));
    }
    None
}

/// Discovers a `somewhere.toml` manifest walking upward from `start` without crossing forbidden roots.
pub(crate) fn discover_somewhere_toml(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let clean = sw_client_cli_core::context::canonical_dir(start);
    let mut cur = clean.as_path();
    loop {
        if is_forbidden_project_root(cur) {
            return None;
        }
        let candidate = cur.join("somewhere.toml");
        if candidate.is_file() {
            return Some((cur.to_path_buf(), candidate));
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => return None,
        }
    }
}

/// Checks whether a provider kind is a zero-cost local compute provider.
pub(crate) fn is_local_provider_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "docker" | "podman" | "apple" | "firecracker" | "hostdir"
    )
}

/// Extracts a provider row's hourly rate in USD and whether the economics are known.
pub(crate) fn provider_hourly_rate_known(row: &Value) -> (f64, bool) {
    if let Some(econ) = row.get("economics") {
        let billing = econ
            .get("billing_model")
            .and_then(Value::as_str)
            .unwrap_or("");
        if billing == "local_free" {
            return (0.0, true);
        }
        if let Some(tiers) = econ.get("tiers").and_then(Value::as_array)
            && let Some(first) = tiers.first()
            && let Some(rate) = first.get("running_usd_per_hour").and_then(Value::as_f64)
        {
            return (rate, true);
        }
    }
    if let Some(cost) = row
        .get("cost")
        .and_then(|c| c.get("per_hour"))
        .and_then(Value::as_f64)
    {
        return (cost, true);
    }
    let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
    let health = row.get("health").and_then(Value::as_str).unwrap_or("");
    if is_local_provider_kind(kind) && (health.is_empty() || health == "ok") {
        return (0.0, true);
    }
    (0.0, false)
}

/// Computes the post-stop residual hourly and daily USD rate for a provider row.
pub(crate) fn provider_residual_rate(row: Option<&Value>) -> (f64, f64) {
    let Some(row) = row else {
        return (0.0, 0.0);
    };
    let Some(econ) = row.get("economics") else {
        return (0.0, 0.0);
    };
    if econ.get("billing_model").and_then(Value::as_str) == Some("local_free") {
        return (0.0, 0.0);
    }
    if let Some(tiers) = econ.get("tiers").and_then(Value::as_array)
        && let Some(first) = tiers.first()
        && let Some(day) = first.get("stopped_usd_per_day").and_then(Value::as_f64)
        && day > 0.0
    {
        return (day / 24.0, day);
    }
    (0.0, 0.0)
}

/// Matches a machine row to its provider row.
pub(crate) fn match_provider_row<'a>(
    providers: &'a [Value],
    machine_row: &Value,
) -> Option<&'a Value> {
    let inst = machine_row
        .get("provider_instance")
        .and_then(Value::as_str)
        .unwrap_or("");
    let fleet_prov = machine_row
        .get("fleet")
        .and_then(|f| f.get("provider"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !inst.is_empty()
        && let Some(found) = providers
            .iter()
            .find(|p| p.get("instance").and_then(Value::as_str) == Some(inst))
    {
        return Some(found);
    }
    if !fleet_prov.is_empty() {
        return providers.iter().find(|p| {
            p.get("instance").and_then(Value::as_str) == Some(fleet_prov)
                || p.get("kind").and_then(Value::as_str) == Some(fleet_prov)
        });
    }
    None
}

/// Returns `value` or `"-"` if empty.
pub(crate) fn or_dash(s: &str) -> &str {
    if s.trim().is_empty() { "-" } else { s }
}

/// Returns true if a view error represents `SW_VIEW_UNKNOWN`.
pub(crate) fn is_view_unknown(err: &CliError) -> bool {
    err.code == "SW_VIEW_UNKNOWN"
}

/// Validates a relative path inside a workspace archive (rejecting `..`, absolute, NUL, backslash).
pub(crate) fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') || rel.contains('\\') {
        return false;
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
    }
    true
}
