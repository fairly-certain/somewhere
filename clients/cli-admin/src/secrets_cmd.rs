//! `sw secrets` commands. Secret bytes are scrubbed with `zeroize::Zeroizing` and
//! NEVER embedded in root Intent payloads (only metadata matching `StoreArgs` is submitted).

use std::io::Read;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::extract_interaction_prompt;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_core::{HostClock as _, Outcome, SystemClock};
use zeroize::Zeroizing;

use crate::helpers::{
    emit_operation, emit_view, many_str, observe_view, open_daemon, opt_str, submit_and_emit,
};

pub(crate) const MAX_SECRET_STDIN_BYTES: usize = 64 * 1024;

/// Builds the `secrets` command tree.
pub(crate) fn command() -> Command {
    Command::new("secrets")
        .about("Manage secret providers, bindings, checks, and scrubbed command runs")
        .subcommand_required(true)
        .subcommand(
            Command::new("store")
                .arg(Arg::new("name").required(true))
                .arg(Arg::new("provider").long("provider"))
                .arg(Arg::new("item").long("item"))
                .arg(Arg::new("format").long("format"))
                .arg(Arg::new("policy").long("policy"))
                .arg(Arg::new("tag").long("tag").action(ArgAction::Append))
                .arg(Arg::new("stdin").long("stdin").action(ArgAction::SetTrue)),
        )
        .subcommand(Command::new("providers"))
        .subcommand(
            Command::new("add")
                .arg(Arg::new("id").required(true))
                .arg(Arg::new("kind").long("kind").required(true)),
        )
        .subcommand(Command::new("remove").arg(Arg::new("id").required(true)))
        .subcommand(Command::new("items").arg(Arg::new("provider").required(true)))
        .subcommand(Command::new("bindings"))
        .subcommand(
            Command::new("bind")
                .arg(Arg::new("name").required(true))
                .arg(Arg::new("provider").long("provider").required(true))
                .arg(Arg::new("item").long("item").required(true))
                .arg(Arg::new("field").long("field")),
        )
        .subcommand(Command::new("unbind").arg(Arg::new("name").required(true)))
        .subcommand(Command::new("test").arg(Arg::new("name").required(true)))
        .subcommand(Command::new("check"))
        .subcommand(
            Command::new("run")
                .arg(Arg::new("secret").long("secret").action(ArgAction::Append))
                .arg(Arg::new("command").num_args(1..).last(true).required(true)),
        )
}

/// Builds the metadata-only `secrets.store.v1` payload matching `StoreArgs`
/// (`deny_unknown_fields`). Secret bytes MUST NEVER be placed in Intent arguments.
pub(crate) fn build_secrets_store_payload(sub: &ArgMatches, context: Option<&str>) -> Value {
    let mut payload = json!({
        "name": opt_str(sub, "name").unwrap_or_default().trim(),
    });
    for field in ["provider", "item", "format", "policy"] {
        if let Some(v) = opt_str(sub, field).map(str::trim).filter(|s| !s.is_empty()) {
            payload[field] = json!(v);
        }
    }
    let tags = many_str(sub, "tag");
    if !tags.is_empty() {
        payload["tags"] = json!(tags);
    }
    if let Some(c) = context
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "default")
    {
        payload["context"] = json!(c);
    }
    payload
}

/// Dispatches `secrets <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("store", sub)) => cmd_secrets_store(ctx, sub),
        Some(("providers", _)) => {
            let doc = observe_view(ctx, "secrets-providers", false, &[])?;
            emit_view(
                ctx,
                &doc,
                &[("ID", "id"), ("KIND", "kind"), ("STATE", "state")],
            )
        }
        Some(("add", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::SECRETS_PROVIDER_UPSERT_V1,
                &json!({ "id": opt_str(sub, "id"), "kind": opt_str(sub, "kind") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("remove", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::SECRETS_PROVIDER_DELETE_V1,
                &json!({ "id": opt_str(sub, "id") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("items", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::SECRETS_PROVIDER_ITEMS_V1,
                &json!({ "provider": opt_str(sub, "provider") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("bindings", _)) => {
            let doc = observe_view(ctx, "secrets-bindings", false, &[])?;
            emit_view(ctx, &doc, &[("NAME", "name"), ("PROVIDER", "provider")])
        }
        Some(("bind", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::SECRETS_BIND_V1,
                &json!({
                    "name": opt_str(sub, "name"),
                    "provider": opt_str(sub, "provider"),
                    "item": opt_str(sub, "item"),
                    "field": opt_str(sub, "field"),
                }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("unbind", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::SECRETS_UNBIND_V1,
                &json!({ "name": opt_str(sub, "name") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("test", sub)) => {
            submit_and_emit(
                ctx,
                sw_names::SECRETS_TEST_V1,
                &json!({ "name": opt_str(sub, "name") }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("check", _)) => {
            submit_and_emit(ctx, sw_names::SECRETS_CHECK_V1, &json!({}), None, false)?;
            Ok(())
        }
        Some(("run", sub)) => {
            let bindings = many_str(sub, "secret");
            let argv = many_str(sub, "command");
            submit_and_emit(
                ctx,
                sw_names::SECRETS_RUN_V1,
                &json!({ "secrets": bindings, "argv": argv }),
                None,
                false,
            )?;
            Ok(())
        }
        _ => Err(CliError::new("SW_USAGE", "choose a secrets subcommand")),
    }
}

fn cmd_secrets_store(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let ctx_name =
        (!ctx.daemon.context_name.is_empty()).then_some(ctx.daemon.context_name.as_str());
    let metadata = build_secrets_store_payload(sub, ctx_name);
    let args_json = serde_json::to_string(&metadata)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?;
    let client = open_daemon(ctx)?;
    let submission = client.submit_intent(sw_names::SECRETS_STORE_V1, &args_json, None, None)?;
    if submission.outcome != Outcome::Accepted {
        return Err(sw_client_cli_core::daemon::submission_outcome_error(
            "",
            submission.outcome,
            submission.reason,
            submission.operation.as_ref(),
            submission.refusal.as_ref(),
        ));
    }
    let mut op = submission.operation.ok_or_else(|| {
        CliError::new("SW_DAEMON_PROTOCOL", "accepted intent carried no operation")
    })?;
    let mut answered_secret = false;
    while !op.terminal && !sw_client_cli_core::daemon::is_terminal_state(&op.state) {
        if let Some(prompt) = extract_interaction_prompt(&op)
            && prompt.kind == "code_entry"
            && !answered_secret
        {
            let _ = writeln!(ctx.io.stderr, "sw: {}", prompt.purpose);
            let secret = read_secret_stdin(ctx)?;
            if secret.trim().is_empty() {
                return Err(CliError::new(
                    "SW_SECRET_EMPTY",
                    "secret value must not be empty",
                ));
            }
            let answer_json = Zeroizing::new(json!({ "code": secret.as_str() }).to_string());
            client.answer_operation(&op.id, &prompt.attempt, answer_json.as_str())?;
            answered_secret = true;
        } else if op.state == "waiting" {
            return Err(CliError::new(
                "SW_ASK_PENDING",
                format!("operation {} is waiting for an interactive decision", op.id),
            ));
        }
        SystemClock.sleep_ms(50);
        op = client.hydrated_operation(&op.id)?;
    }
    if op.state != "succeeded" {
        return Err(sw_client_cli_core::daemon::operation_failure_error(&op));
    }
    emit_operation(ctx, &op)
}

pub(crate) fn read_secret_stdin(ctx: &mut CliCtx<'_>) -> CliResult<Zeroizing<String>> {
    let mut limited = ctx.io.stdin.take((MAX_SECRET_STDIN_BYTES + 1) as u64);
    let mut buf = Zeroizing::new(Vec::new());
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CliError::new("SW_SECRET_INVALID", format!("read stdin: {e}")))?;
    if buf.len() > MAX_SECRET_STDIN_BYTES {
        return Err(CliError::new(
            "SW_SECRET_INVALID",
            format!("secret input exceeds {MAX_SECRET_STDIN_BYTES} bytes"),
        ));
    }
    let s = String::from_utf8(buf.to_vec())
        .map_err(|_| CliError::new("SW_SECRET_INVALID", "secret stdin must be valid UTF-8"))?;
    Ok(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_store_payload_contains_metadata_only() {
        let cmd = command();
        let matches = cmd
            .try_get_matches_from([
                "secrets",
                "store",
                "my-api-key",
                "--provider",
                "keychain",
                "--item",
                "somewhere-api",
                "--format",
                "raw",
                "--policy",
                "ask",
                "--tag",
                "prod",
                "--stdin",
            ])
            .expect("parse args");
        let (_, sub) = matches.subcommand().expect("store sub");
        let payload = build_secrets_store_payload(sub, Some("work"));
        let obj = payload.as_object().expect("object");
        assert_eq!(obj["name"], "my-api-key");
        assert_eq!(obj["provider"], "keychain");
        assert_eq!(obj["item"], "somewhere-api");
        assert_eq!(obj["context"], "work");
        assert!(
            !obj.contains_key("value"),
            "must never contain secret value"
        );
        assert!(
            !obj.contains_key("vault"),
            "must never contain unsupported vault key"
        );
    }
}
