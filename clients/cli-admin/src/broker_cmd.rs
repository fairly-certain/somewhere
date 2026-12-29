//! `access`, `accounts`, `aws`, `auth`, and `secrets` commands.
//! Secrets live in `secrets_cmd.rs`; stdin buffers are scrubbed with `zeroize::Zeroizing`.

use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use zeroize::Zeroizing;

use crate::helpers::{
    emit_json_default, emit_view, flag_bool, key_arg, many_str, no_wait_arg, observe_view,
    open_daemon, opt_str, refresh_arg, submit_and_emit, user_home,
};
pub(crate) use crate::secrets_cmd::{
    command as secrets_command, dispatch as dispatch_secrets, read_secret_stdin,
};

const AGENT_TOKEN_REL_PATH: &str = ".config/somewhere/agent-tokens.env";
const CLAUDE_ENV_KEY: &str = "CLAUDE_CODE_OAUTH_TOKEN";

/// Builds the `access` command tree.
pub(crate) fn access_command() -> Command {
    Command::new("access")
        .about("Grant machines configured services through swd's broker")
        .subcommand(
            Command::new("list")
                .alias("ls")
                .about("List brokered access grants"),
        )
        .subcommand(
            Command::new("grant")
                .about("Let a machine reach a configured destination")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("destination").required(true))
                .arg(Arg::new("method").long("method").action(ArgAction::Append))
                .arg(Arg::new("path").long("path").action(ArgAction::Append))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
        .subcommand(
            Command::new("revoke")
                .about("End a machine's brokered access grant")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("destination").required(true))
                .arg(key_arg())
                .arg(no_wait_arg()),
        )
}

/// Dispatches `access`.
pub(crate) fn dispatch_access(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("grant", sub)) => {
            let mut payload = json!({
                "machine": opt_str(sub, "machine").unwrap_or_default(),
                "destination": opt_str(sub, "destination").unwrap_or_default(),
            });
            let methods = many_str(sub, "method");
            if !methods.is_empty() {
                payload["methods"] = json!(methods);
            }
            let paths = many_str(sub, "path");
            if !paths.is_empty() {
                payload["paths"] = json!(paths);
            }
            submit_and_emit(
                ctx,
                sw_names::ACCESS_GRANT_V1,
                &payload,
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        Some(("revoke", sub)) => {
            let payload = json!({
                "machine": opt_str(sub, "machine").unwrap_or_default(),
                "destination": opt_str(sub, "destination").unwrap_or_default(),
            });
            submit_and_emit(
                ctx,
                sw_names::ACCESS_REVOKE_V1,
                &payload,
                opt_str(sub, "key"),
                flag_bool(sub, "no-wait"),
            )?;
            Ok(())
        }
        _ => {
            let doc = observe_view(ctx, "access", false, &[])?;
            emit_view(
                ctx,
                &doc,
                &[
                    ("PRINCIPAL", "principal"),
                    ("DESTINATION", "destination"),
                    ("STATE", "state"),
                ],
            )
        }
    }
}

/// Builds the `accounts` command tree.
pub(crate) fn accounts_command() -> Command {
    Command::new("accounts")
        .about("List, check, and set up external accounts")
        .arg(refresh_arg())
        .subcommand(Command::new("list").alias("ls"))
        .subcommand(Command::new("check").arg(Arg::new("account").required(true)))
        .subcommand(
            Command::new("set")
                .arg(Arg::new("account").required(true))
                .arg(Arg::new("field").long("field").action(ArgAction::Append))
                .arg(
                    Arg::new("values-stdin")
                        .long("values-stdin")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(Command::new("login").arg(Arg::new("account").required(true)))
        .subcommand(
            Command::new("remove")
                .alias("rm")
                .arg(Arg::new("account").required(true)),
        )
}

/// Dispatches `accounts`.
pub(crate) fn dispatch_accounts(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("check", sub)) => {
            let acct = opt_str(sub, "account").unwrap_or_default();
            let doc = observe_view(ctx, "accounts", true, &[("account", acct)])?;
            emit_view(ctx, &doc, &[("ACCOUNT", "account"), ("STATE", "state")])
        }
        Some(("set", sub)) => {
            let acct = opt_str(sub, "account").unwrap_or_default().to_owned();
            let mut values = serde_json::Map::new();
            for pair in many_str(sub, "field") {
                if let Some((k, v)) = pair.split_once('=') {
                    values.insert(k.to_owned(), json!(v));
                }
            }
            if flag_bool(sub, "values-stdin") {
                let raw = read_secret_stdin(ctx)?;
                let parsed: Value = serde_json::from_str(raw.as_str()).map_err(|e| {
                    CliError::new("SW_ACCOUNT_SECRET", format!("invalid JSON on stdin: {e}"))
                })?;
                if let Some(obj) = parsed.get("values").and_then(Value::as_object) {
                    for (k, v) in obj {
                        values.insert(k.clone(), v.clone());
                    }
                }
            }
            let payload = json!({ "account": acct, "values": values });
            submit_and_emit(ctx, sw_names::ACCOUNTS_SET_V1, &payload, None, false)?;
            Ok(())
        }
        Some(("login", sub)) => {
            let acct = opt_str(sub, "account").unwrap_or_default();
            let cap = match acct {
                "aws" => sw_names::AWS_LOGIN_V1,
                "gcloud" => sw_names::GCLOUD_LOGIN_V1,
                _ => {
                    return Err(CliError::new(
                        "SW_ACCOUNT_UNKNOWN",
                        format!(
                            "account {acct:?} signs in with values via `sw accounts set {acct}`"
                        ),
                    ));
                }
            };
            submit_and_emit(ctx, cap, &json!({}), None, false)?;
            Ok(())
        }
        Some(("remove", sub)) => {
            let acct = opt_str(sub, "account").unwrap_or_default();
            submit_and_emit(
                ctx,
                sw_names::ACCOUNTS_SET_V1,
                &json!({ "account": acct, "values": {} }),
                None,
                false,
            )?;
            Ok(())
        }
        _ => {
            let doc = observe_view(ctx, "accounts", flag_bool(matches, "refresh"), &[])?;
            emit_view(ctx, &doc, &[("ACCOUNT", "account"), ("STATE", "state")])
        }
    }
}

/// Builds the `aws` command tree.
pub(crate) fn aws_command() -> Command {
    Command::new("aws")
        .about("Sign in to AWS, inspect sessions, and sync credentials to machines")
        .subcommand_required(true)
        .subcommand(
            Command::new("login")
                .arg(Arg::new("profile").long("profile"))
                .arg(Arg::new("source-profile").long("source-profile")),
        )
        .subcommand(
            Command::new("session")
                .alias("status")
                .about("Show the configured session as swd last verified it with AWS STS")
                .arg(refresh_arg()),
        )
        .subcommand(
            Command::new("sync")
                .arg(Arg::new("machine"))
                .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
}

/// Dispatches `aws <sub>`.
pub(crate) fn dispatch_aws(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("login", sub)) => {
            let payload = json!({
                "profile": opt_str(sub, "profile"),
                "source_profile": opt_str(sub, "source-profile"),
            });
            submit_and_emit(ctx, sw_names::AWS_LOGIN_V1, &payload, None, false)?;
            Ok(())
        }
        Some(("session", sub)) => {
            let doc = observe_view(ctx, "aws", flag_bool(sub, "refresh"), &[])?;
            let sessions: Vec<&Value> = doc
                .rows
                .iter()
                .map(|r| r.get("current").unwrap_or(r))
                .collect();
            if ctx.opts.format.is_structured() {
                sw_client_cli_core::output::encode(
                    ctx.io.stdout,
                    ctx.opts.format,
                    &doc.first_page,
                )?;
            } else if ctx.opts.format != sw_client_cli_core::output::Format::Quiet {
                let unwrapped: Vec<Value> = sessions.iter().map(|v| (*v).clone()).collect();
                crate::helpers::render_view_table(
                    ctx.io.stdout,
                    ctx.opts.no_color,
                    &unwrapped,
                    &[
                        ("PROFILE", "profile"),
                        ("STATE", "state"),
                        ("EXPIRES", "expires_at"),
                        ("MESSAGE", "message"),
                    ],
                )?;
            }
            for s in &sessions {
                if s.get("state").and_then(Value::as_str) != Some("valid") {
                    let msg = s
                        .get("message")
                        .and_then(Value::as_str)
                        .or_else(|| s.get("problem").and_then(Value::as_str))
                        .unwrap_or("AWS session is not valid");
                    return Err(CliError::new("SW_AWS_SESSION_INVALID", msg));
                }
            }
            if sessions.is_empty() {
                return Err(CliError::new(
                    "SW_AWS_SESSION_UNCHECKED",
                    "swd has not checked the AWS session yet",
                ));
            }
            Ok(())
        }
        Some(("sync", sub)) => {
            let all = flag_bool(sub, "all");
            let machine = opt_str(sub, "machine");
            if all == machine.is_some() {
                return Err(CliError::new(
                    "SW_AWS_TARGET_REQUIRED",
                    "name one machine or use --all",
                ));
            }
            let mut payload = json!({ "all": all, "dry_run": flag_bool(sub, "dry-run") });
            if let Some(m) = machine {
                payload["machine"] = json!(m);
            }
            submit_and_emit(ctx, sw_names::AWS_SYNC_V1, &payload, None, false)?;
            Ok(())
        }
        _ => Err(CliError::new(
            "SW_USAGE",
            "choose aws login, session, or sync",
        )),
    }
}

/// Builds the `auth` command tree.
pub(crate) fn auth_command() -> Command {
    Command::new("auth")
        .about("Configure and sync agent authentication across machines")
        .subcommand_required(true)
        .subcommand(
            Command::new("setup")
                .arg(Arg::new("agent").required(true))
                .arg(Arg::new("stdin").long("stdin").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("no-sync")
                        .long("no-sync")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("sync")
                .arg(Arg::new("machine"))
                .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("login")
                .arg(Arg::new("machine").required(true))
                .arg(Arg::new("agent").required(true)),
        )
        .subcommand(Command::new("status").arg(Arg::new("machine")))
}

fn agent_token_path() -> CliResult<PathBuf> {
    Ok(user_home()?.join(AGENT_TOKEN_REL_PATH))
}

fn read_agent_token_status(path: &Path) -> CliResult<Value> {
    if !path.exists() {
        return Ok(json!({ "path": path.display().to_string(), "exists": false, "names": [] }));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|e| CliError::new("SW_AUTH_STATUS_FAILED", e.to_string()))?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o600 {
            return Err(CliError::new(
                "SW_AUTH_TOKEN_PERMISSIONS_UNSAFE",
                format!(
                    "{} permissions must be 0600 (got {mode:04o})",
                    path.display()
                ),
            )
            .with_hint(format!("chmod 600 {}", path.display())));
        }
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| CliError::new("SW_AUTH_STATUS_FAILED", e.to_string()))?,
    );
    let mut names = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("export ")
            && let Some((k, _)) = rest.split_once('=')
        {
            names.push(k.to_owned());
        }
    }
    Ok(json!({ "path": path.display().to_string(), "exists": true, "names": names }))
}

/// Dispatches `auth <sub>`.
pub(crate) fn dispatch_auth(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("setup", sub)) => {
            let agent = opt_str(sub, "agent").unwrap_or_default();
            if agent != "claude" {
                return Err(CliError::new(
                    "SW_AUTH_AGENT_INVALID",
                    "only claude has a long-lived token; log in to other agents with sw auth login <machine> <agent>",
                ));
            }
            if !flag_bool(sub, "stdin") {
                return Err(CliError::new(
                    "SW_AUTH_TERMINAL_REQUIRED",
                    "pass --stdin with the token printed by `claude setup-token`",
                ));
            }
            let token = read_secret_stdin(ctx)?;
            let trimmed = token.trim();
            if !trimmed.starts_with("sk-ant-") || trimmed.len() < 27 {
                return Err(CliError::new(
                    "SW_AUTH_TOKEN_INVALID",
                    "this is not a Claude setup-token token (expected sk-ant-...)",
                ));
            }
            let path = agent_token_path()?;
            let body = Zeroizing::new(format!(
                "# generated by sw auth setup - do not edit.\nexport {CLAUDE_ENV_KEY}={trimmed}\n"
            ));
            write_atomic(&path, body.as_bytes(), 0o600, 0o700)?;
            let status = read_agent_token_status(&path)?;
            emit_json_default(ctx, &status)
        }
        Some(("sync", sub)) => {
            let all = flag_bool(sub, "all");
            let machine = opt_str(sub, "machine");
            if all == machine.is_some() {
                return Err(CliError::new(
                    "SW_AUTH_TARGET_REQUIRED",
                    "name one machine or use --all",
                ));
            }
            let token_status = read_agent_token_status(&agent_token_path()?)?;
            let machines = observe_view(ctx, "machines", false, &[])?;
            let targets: Vec<Value> = machines
                .rows
                .into_iter()
                .filter(|r| match machine {
                    Some(m) => r.get("name").and_then(Value::as_str) == Some(m),
                    None => r.get("observed").and_then(Value::as_str) != Some("snapshot"),
                })
                .collect();
            emit_json_default(
                ctx,
                &json!({
                    "dry_run": flag_bool(sub, "dry-run"),
                    "tokens": token_status,
                    "targets": targets,
                }),
            )
        }
        Some(("login", sub)) => {
            let agent = opt_str(sub, "agent").unwrap_or_default();
            let machine = opt_str(sub, "machine").unwrap_or_default();
            if !["codex", "opencode", "pi", "omp"].contains(&agent) {
                return Err(CliError::new(
                    "SW_AUTH_AGENT_INVALID",
                    format!("unknown interactive login agent {agent:?}"),
                ));
            }
            Err(CliError::new(
                "SW_AUTH_TERMINAL_REQUIRED",
                format!("interactive OAuth login for {agent} on {machine} requires a TTY session"),
            )
            .with_hint(format!(
                "Run `sw sh {machine}` and authenticate {agent} inside the machine."
            )))
        }
        Some(("status", _)) => {
            let token_status = read_agent_token_status(&agent_token_path()?)?;
            if let Ok(doc) = observe_view(ctx, "accounts", false, &[]) {
                return emit_json_default(
                    ctx,
                    &json!({ "tokens": token_status, "accounts": doc.rows }),
                );
            }
            let client = open_daemon(ctx)?;
            let sub = client.submit_intent(sw_names::ACCOUNTS_OBSERVE_V1, "{}", None, None)?;
            emit_json_default(
                ctx,
                &json!({ "tokens": token_status, "observe_outcome": format!("{:?}", sub.outcome) }),
            )
        }
        _ => Err(CliError::new(
            "SW_USAGE",
            "choose auth setup, sync, login, or status",
        )),
    }
}
