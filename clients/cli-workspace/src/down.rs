//! `sw down` command with strict fail-closed dirty-workspace guard and interactive confirmation.

use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{
    CliError, CliResult, EXIT_INTERACTION_REQUIRED, EXIT_OPERATION_CANCELLED,
};

#[cfg(test)]
pub(crate) use crate::down_guard::inspect_strict_git_observe_result;
use crate::down_guard::{
    dirty_workspace_error, resolve_expected_checkout_roots, verify_remote_workspace_clean,
};
use crate::helpers::{
    emit_structured_or, machine_provider, match_provider_row, open_daemon, opt_str,
    provider_residual_rate, read_provider_rows, resolve_workspace_machine, submit_and_follow_json,
    writeln_out,
};

/// Structured result emitted by `sw down`.
#[derive(Debug, Clone, Serialize)]
pub struct DownResult {
    pub target: String,
    pub provider: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    pub residual_usd_per_hour: f64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    pub residual_usd_per_day: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub active_offloads: Vec<String>,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

/// Builds the `sw down` clap command.
pub fn command() -> Command {
    Command::new("down")
        .about("Stop a running workspace (or destroy it with --destroy) and report post-stop residual cost")
        .arg(Arg::new("target").help("Workspace/machine target name"))
        .arg(Arg::new("destroy").long("destroy").action(ArgAction::SetTrue).help("Delete the workspace instead of stopping it"))
        .arg(Arg::new("force").long("force").action(ArgAction::SetTrue).help("Force destruction even when a remote workspace has unsynced dirty edits"))
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue).help("Skip interactive confirmation when destroying"))
        .arg(Arg::new("dir").long("dir").help("Working directory (default: current directory)"))
        .arg(Arg::new("key").long("key").help("Explicit Intent key"))
        .arg(Arg::new("no-wait").long("no-wait").action(ArgAction::SetTrue).help("Return once swd accepts the Operation"))
}

/// Executes `sw down`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let target_arg = opt_str(matches, "target");
    let destroy = matches.get_flag("destroy");
    let force = matches.get_flag("force");
    let yes = matches.get_flag("yes");
    let dir_arg = opt_str(matches, "dir").map(Path::new);
    let key = opt_str(matches, "key");
    let no_wait = matches.get_flag("no-wait");

    let client = open_daemon(ctx)?;
    let machine = resolve_workspace_machine(&client, target_arg, dir_arg)?;
    let args = Value::Object(machine.intent_args());
    let m_id = machine.machine;
    // Keep the row's original aliases for observer/claim matching; deletion uses the
    // canonical machine and instance in `args` above.
    let row = machine.raw;
    let providers = read_provider_rows(&client).unwrap_or_default();
    let prov_row = match_provider_row(&providers, &row);
    let prov_name = prov_row
        .and_then(|p| p.get("instance").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| machine_provider(&row))
        .to_owned();

    if !destroy {
        if let Some(p) = prov_row
            && !provider_supports_stop(p)
        {
            let cli = &ctx.opts.binary_name;
            return Err(CliError::new(
                "SW_DOWN_STOP_UNSUPPORTED",
                format!(
                    "provider {prov_name:?} does not support stopping workspaces; run `{cli} down {m_id} --destroy` to delete it explicitly"
                ),
            ));
        }
        let (op, _) =
            submit_and_follow_json(ctx, &client, sw_names::MACHINE_STOP_V1, &args, key, no_wait)?;
        let (residual_hr, residual_day) = provider_residual_rate(prov_row);
        return emit_down_result(
            ctx,
            &DownResult {
                target: m_id,
                provider: prov_name,
                action: "stopped".to_owned(),
                operation: Some(op.id),
                residual_usd_per_hour: residual_hr,
                residual_usd_per_day: residual_day,
                active_offloads: Vec::new(),
            },
        );
    }

    let cli = ctx.opts.binary_name.clone();
    let hint = format!("Re-run with `{cli} down {m_id} --destroy --yes` to skip confirmation.");
    let prompt = if force {
        format!(
            "Permanently destroy workspace {m_id} ({prov_name}) WITH --force (skipping dirty-workspace checks)?"
        )
    } else {
        format!("Permanently destroy workspace {m_id} ({prov_name})?")
    };

    if !yes
        && (ctx.opts.non_interactive
            || !ctx.io.interactive_stdin
            || ctx.opts.format.is_structured())
    {
        return Err(CliError::new(
            "SW_CONFIRMATION_REQUIRED",
            format!(
                "refusing to destroy workspace {m_id} without interactive confirmation or --yes"
            ),
        )
        .with_exit_code(EXIT_INTERACTION_REQUIRED)
        .with_hint(hint));
    }

    if !force {
        let expected_roots =
            resolve_expected_checkout_roots(&client, dir_arg, &row).map_err(|e| {
                dirty_workspace_error(
                    &m_id,
                    &format!("cannot read active claims View ({})", e.message),
                )
            })?;
        verify_remote_workspace_clean(ctx, &client, &row, &expected_roots)?;
    }

    if !yes {
        confirm_destructive_action(ctx, &prompt, &hint)?;
    }

    let active_offloads = list_active_offload_operations(&client);
    let mut del_args = args;
    if force {
        del_args["force"] = json!(true);
    }
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::MACHINE_DELETE_V1,
        &del_args,
        key,
        no_wait,
    )?;
    emit_down_result(
        ctx,
        &DownResult {
            target: m_id,
            provider: prov_name,
            action: "destroyed".to_owned(),
            operation: Some(op.id),
            residual_usd_per_hour: 0.0,
            residual_usd_per_day: 0.0,
            active_offloads,
        },
    )
}

/// Prompts the user on stderr and reads confirmation lines from `ctx.io.stdin` (empty = No).
pub(crate) fn confirm_destructive_action(
    ctx: &mut CliCtx<'_>,
    prompt: &str,
    hint: &str,
) -> CliResult<()> {
    if ctx.opts.non_interactive || !ctx.io.interactive_stdin || ctx.opts.format.is_structured() {
        return Err(CliError::new(
            "SW_CONFIRMATION_REQUIRED",
            "interactive confirmation required; pass --yes to proceed",
        )
        .with_exit_code(EXIT_INTERACTION_REQUIRED)
        .with_hint(hint.to_owned()));
    }
    loop {
        let _ = write!(ctx.io.stderr, "sw: {prompt} [y/N] ");
        let _ = ctx.io.stderr.flush();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        let mut hit_eof = false;
        loop {
            match ctx.io.stdin.read(&mut byte) {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) => line.push(byte[0]),
                Err(e) => {
                    return Err(CliError::new(
                        "SW_IO",
                        format!("read confirmation input: {e}"),
                    ));
                }
            }
        }
        let ans = String::from_utf8_lossy(&line).trim().to_ascii_lowercase();
        match ans.as_str() {
            "y" | "yes" => return Ok(()),
            "n" | "no" | "" => {
                return Err(
                    CliError::new("SW_OPERATION_CANCELLED", "operation cancelled")
                        .with_exit_code(EXIT_OPERATION_CANCELLED),
                );
            }
            _ if hit_eof => {
                return Err(
                    CliError::new("SW_OPERATION_CANCELLED", "operation cancelled")
                        .with_exit_code(EXIT_OPERATION_CANCELLED),
                );
            }
            _ => {
                let _ = writeln!(ctx.io.stderr, "Please answer y or n.");
            }
        }
    }
}

fn provider_supports_stop(row: &Value) -> bool {
    if row
        .get("constraints")
        .and_then(|c| c.get("persistence"))
        .and_then(Value::as_str)
        == Some("ephemeral")
    {
        return false;
    }
    let Some(caps) = row.get("capabilities").and_then(Value::as_array) else {
        return true;
    };
    caps.is_empty()
        || caps
            .iter()
            .any(|c| matches!(c.as_str(), Some(sw_names::MACHINE_STOP_V1) | Some("stop")))
}

fn list_active_offload_operations(client: &DaemonClient) -> Vec<String> {
    let Ok(val) = client.observe_json("/v1/operations") else {
        return Vec::new();
    };
    let mut active = Vec::new();
    for key in ["operations", "rows"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for op in arr {
                if op.get("capability").and_then(Value::as_str) != Some(sw_names::OFFLOAD_RUN_V1) {
                    continue;
                }
                let state = op.get("state").and_then(Value::as_str).unwrap_or("");
                if !sw_client_cli_core::daemon::is_terminal_state(state)
                    && let Some(id) = op.get("id").and_then(Value::as_str)
                {
                    active.push(format!("{id} ({state})"));
                }
            }
        }
    }
    active
}

fn emit_down_result(ctx: &mut CliCtx<'_>, res: &DownResult) -> CliResult<()> {
    emit_structured_or(ctx, res, |ctx| {
        let word = if res.action == "destroyed" {
            "Destroyed"
        } else {
            "Stopped"
        };
        if res.residual_usd_per_day > 0.0 {
            writeln_out(
                ctx,
                &format!(
                    "{word} {} ({} · post-stop residual: ${:.2}/hr (${:.2}/day))",
                    res.target, res.provider, res.residual_usd_per_hour, res.residual_usd_per_day
                ),
            )?;
        } else {
            writeln_out(
                ctx,
                &format!(
                    "{word} {} ({} · post-stop residual: ${:.2}/hr)",
                    res.target, res.provider, res.residual_usd_per_hour
                ),
            )?;
        }
        if !res.active_offloads.is_empty() {
            writeln_out(
                ctx,
                &format!(
                    "Active billing run offloads: {}",
                    res.active_offloads.join(", ")
                ),
            )?;
        }
        Ok(())
    })
}
