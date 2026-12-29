//! Operation submission and SSE journal streaming via `sw_client_core::Core::events`.
//!
//! Unlike `DaemonClient::submit_and_follow` (which short-circuits already-terminal operations
//! and suppresses raw journal frames), [`submit_and_stream_cmd`] always opens
//! `/v1/operations/{id}/events` when waiting so `-o jsonl` streams every journal entry in
//! order (including replay of settled operations and automatic reconnect across daemon
//! restarts) and `Format::Table` can render live progress lines.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use serde_json::Value;
use sw_client_cli_core::context::{CliCtx, CliIo};
use sw_client_cli_core::daemon::{
    DaemonClient, extract_interaction_prompt, is_terminal_state, is_valid_intent_key,
    new_intent_key, operation_failure_error, submission_outcome_error,
};
use sw_client_cli_core::error::{
    CliError, CliResult, EXIT_INTERACTION_REQUIRED, EXIT_OPERATION_CANCELLED,
};
use sw_client_cli_core::output::Format;
use sw_client_core::{
    Frame, HostClock as _, OperationRecord, Outcome, StreamListener, StreamState, SystemClock,
    ViewPage,
};

use crate::helpers::open_daemon;

enum StreamEvent {
    Frame(Frame),
    Operation(OperationRecord),
    State(StreamState),
}

struct ChannelListener {
    tx: mpsc::Sender<StreamEvent>,
}

impl StreamListener for ChannelListener {
    fn on_frame(&self, frame: Frame) {
        let _ = self.tx.send(StreamEvent::Frame(frame));
    }

    fn on_snapshot(&self, _page: ViewPage) {}

    fn on_operation(&self, operation: OperationRecord) {
        let _ = self.tx.send(StreamEvent::Operation(operation));
    }

    fn on_state(&self, state: StreamState) {
        let _ = self.tx.send(StreamEvent::State(state));
    }
}

/// Options controlling announcement placement and waiting behavior.
pub(crate) struct StreamOptions<'a> {
    pub(crate) key: Option<&'a str>,
    pub(crate) no_wait: bool,
    /// When `true` and `ctx.opts.format == Format::Table`, prints `Accepted`/`Following`
    /// to stdout instead of stderr (matching Go `sw fleet wake|sleep|adopt`).
    pub(crate) announce_stdout: bool,
    /// Suffix appended after `"{verb} {op.id}: "` (e.g. `"wake firecracker/int-9313 on gate"`).
    pub(crate) announce_label: &'a str,
}

/// Submits an intent and, unless `opts.no_wait`, streams every journal frame through
/// `on_frame(io, format, event, data)` until the operation settles.
///
/// Always returns the hydrated final [`OperationRecord`] when settled.
pub(crate) fn submit_and_stream_cmd<F>(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    args: &Value,
    opts: StreamOptions<'_>,
    mut on_frame: F,
) -> CliResult<OperationRecord>
where
    F: FnMut(&mut CliIo<'_>, Format, &str, &str) -> CliResult<()>,
{
    let client = open_daemon(ctx)?;
    let args_json = serde_json::to_string(args)
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", e.to_string()))?;
    let key_owned = opts.key.map(str::to_owned).unwrap_or_else(new_intent_key);
    if let Some(explicit_key) = opts.key
        && is_valid_intent_key(explicit_key)
        && let Some(existing_id) =
            lookup_existing_operation(&client, explicit_key, capability, args)?
    {
        if !ctx.opts.quiet && ctx.opts.format != Format::Quiet {
            let line = format!(
                "Following {existing_id}: {} ({capability}, key {explicit_key})",
                opts.announce_label
            );
            if opts.announce_stdout && ctx.opts.format == Format::Table {
                let _ = writeln!(ctx.io.stdout, "{line}");
            } else {
                let _ = writeln!(ctx.io.stderr, "{line}");
            }
        }
        if opts.no_wait {
            let hydrated = client.hydrated_operation(&existing_id)?;
            if hydrated.terminal && hydrated.state != "succeeded" {
                return Err(operation_failure_error(&hydrated));
            }
            return Ok(hydrated);
        }
        let cancel = ctx.cancel.clone();
        let format = ctx.opts.format;
        let non_interactive = ctx.opts.non_interactive;
        return follow_stream(
            &client,
            &existing_id,
            format,
            non_interactive,
            &mut ctx.io,
            &cancel,
            &mut on_frame,
        );
    }
    let sub = client.submit_intent(capability, &args_json, Some(&key_owned), None)?;
    if sub.outcome != Outcome::Accepted {
        return Err(submission_outcome_error(
            &key_owned,
            sub.outcome,
            sub.reason,
            sub.operation.as_ref(),
            sub.refusal.as_ref(),
        ));
    }
    let op = sub.operation.ok_or_else(|| {
        CliError::new(
            "SW_DAEMON_PROTOCOL",
            format!("accepted intent {key_owned} carried no operation record"),
        )
    })?;

    if !ctx.opts.quiet && ctx.opts.format != Format::Quiet {
        let verb = if sub.new_operation {
            "Accepted"
        } else {
            "Following"
        };
        let line = format!(
            "{verb} {}: {} ({capability}, key {key_owned})",
            op.id, opts.announce_label
        );
        let to_stdout = opts.announce_stdout && ctx.opts.format == Format::Table;
        if to_stdout {
            let _ = writeln!(ctx.io.stdout, "{line}");
        } else {
            let _ = writeln!(ctx.io.stderr, "{line}");
        }
        if let Some(op_authority) = op.authority.as_deref().filter(|s| !s.is_empty()) {
            let local_authority = client.core().probe().ok().map(|p| p.id);
            if local_authority.as_deref() != Some(op_authority) {
                let relayed = format!(
                    "{op_authority} owns it and decided it; this daemon follows it from its replica"
                );
                if to_stdout {
                    let _ = writeln!(ctx.io.stdout, "{relayed}");
                } else {
                    let _ = writeln!(ctx.io.stderr, "{relayed}");
                }
            }
        }
    }

    if opts.no_wait {
        if op.terminal {
            let hydrated = client.hydrated_operation(&op.id)?;
            if hydrated.state != "succeeded" {
                return Err(operation_failure_error(&hydrated));
            }
            return Ok(hydrated);
        }
        return Ok(op);
    }

    let cancel = ctx.cancel.clone();
    let format = ctx.opts.format;
    let non_interactive = ctx.opts.non_interactive;
    follow_stream(
        &client,
        &op.id,
        format,
        non_interactive,
        &mut ctx.io,
        &cancel,
        &mut on_frame,
    )
}

fn follow_stream<F>(
    client: &DaemonClient,
    op_id: &str,
    format: Format,
    non_interactive: bool,
    io: &mut CliIo<'_>,
    cancel: &AtomicBool,
    on_frame: &mut F,
) -> CliResult<OperationRecord>
where
    F: FnMut(&mut CliIo<'_>, Format, &str, &str) -> CliResult<()>,
{
    let (tx, rx) = mpsc::channel();
    let listener = Arc::new(ChannelListener { tx });
    let sub = client.core().events(op_id.to_owned(), None, listener);

    let clock = SystemClock;
    let poll = Duration::from_millis(50);
    let mut cancel_sent = false;
    let mut cancel_sent_ms: Option<i64> = None;
    let mut last_attempt_answered = String::new();

    let result = loop {
        if cancel.load(Ordering::Acquire) {
            if !cancel_sent {
                cancel_sent = true;
                cancel_sent_ms = Some(clock.now_ms());
                let _ = client.cancel_operation(op_id);
                if format != Format::Quiet {
                    let _ = writeln!(io.stderr, "sw: requested cancel for {op_id}");
                }
            } else if let Some(at) = cancel_sent_ms
                && clock.now_ms().saturating_sub(at) >= 3_000
            {
                break Err(CliError::new(
                    "SW_OPERATION_CANCELLED",
                    format!("cancelled waiting for {op_id}"),
                )
                .with_operation(op_id)
                .with_exit_code(EXIT_OPERATION_CANCELLED));
            }
        }

        match rx.recv_timeout(poll) {
            Ok(StreamEvent::Frame(frame)) => {
                if let Err(err) = on_frame(io, format, &frame.event, &frame.data) {
                    break Err(err);
                }
                if frame.event == "settled" {
                    break client.hydrated_operation(op_id);
                }
                if frame.event == "admitted"
                    && frame.data.contains("\"wait\"")
                    && let Ok(current) = client.hydrated_operation(op_id)
                    && !current.terminal
                    && !is_terminal_state(&current.state)
                    && let Some(prompt) = extract_interaction_prompt(&current)
                    && (prompt.attempt.is_empty() || prompt.attempt != last_attempt_answered)
                {
                    if non_interactive || !io.interactive_stdin || prompt.attempt.is_empty() {
                        break Err(interaction_error(
                            client,
                            op_id,
                            &current,
                            &prompt.attempt,
                            &prompt.kind,
                            &prompt.purpose,
                        ));
                    }
                    if let Err(err) =
                        client.handle_terminal_prompt(op_id, &current, &prompt, non_interactive, io)
                    {
                        break Err(err);
                    }
                    last_attempt_answered = prompt.attempt;
                }
            }
            Ok(StreamEvent::Operation(op)) => {
                if op.terminal || is_terminal_state(&op.state) {
                    break client.hydrated_operation(op_id);
                }
                if let Some(prompt) = extract_interaction_prompt(&op)
                    && (prompt.attempt.is_empty() || prompt.attempt != last_attempt_answered)
                {
                    if non_interactive || !io.interactive_stdin || prompt.attempt.is_empty() {
                        break Err(interaction_error(
                            client,
                            op_id,
                            &op,
                            &prompt.attempt,
                            &prompt.kind,
                            &prompt.purpose,
                        ));
                    }
                    if let Err(err) =
                        client.handle_terminal_prompt(op_id, &op, &prompt, non_interactive, io)
                    {
                        break Err(err);
                    }
                    last_attempt_answered = prompt.attempt;
                }
            }
            Ok(StreamEvent::State(StreamState::Ended { reason })) => {
                if reason == "settled" {
                    break client.hydrated_operation(op_id);
                }
                let check = client.hydrated_operation(op_id)?;
                if check.terminal || is_terminal_state(&check.state) {
                    break Ok(check);
                }
                break Err(CliError::new(
                    "SW_FOLLOW_ENDED",
                    format!("event stream for {op_id} ended: {reason}"),
                )
                .with_operation(op_id));
            }
            Ok(StreamEvent::State(_)) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break client.hydrated_operation(op_id),
        }
    };

    sub.cancel();
    result
}

/// Writes raw SSE frame JSON payload as one line to stdout when `format == Format::Jsonl`.
pub(crate) fn write_jsonl_frame(io: &mut CliIo<'_>, format: Format, data: &str) -> CliResult<()> {
    if format != Format::Jsonl {
        return Ok(());
    }
    writeln!(io.stdout, "{data}")
        .and_then(|()| io.stdout.flush())
        .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))
}

/// Streams a lifecycle journal frame as JSONL (`-o jsonl`) or live stage progress (`table`).
pub(crate) fn emit_lifecycle_frame(
    io: &mut CliIo<'_>,
    format: Format,
    target_label: &str,
    data: &str,
) -> CliResult<()> {
    if format == Format::Jsonl {
        return write_jsonl_frame(io, format, data);
    }
    if format == Format::Table
        && let Ok(entry) = serde_json::from_str::<Value>(data)
        && entry.get("intent").and_then(Value::as_str) == Some("progress")
        && let Some(stage) = entry.get("stage").and_then(Value::as_str)
        && stage != "done"
    {
        let completed = entry.get("completed").and_then(Value::as_i64).unwrap_or(0);
        let total = entry.get("total").and_then(Value::as_i64).unwrap_or(0);
        let _ = writeln!(
            io.stderr,
            "sw: {target_label} → {stage} ({}/{total})",
            completed + 1
        );
    }
    Ok(())
}

/// Renders the final outcome of a streamed `machine create|provision|refresh` operation.
pub(crate) fn render_lifecycle_outcome(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    machine_arg: &str,
    no_wait: bool,
    op: &OperationRecord,
) -> CliResult<()> {
    let failed =
        !no_wait && (op.terminal || is_terminal_state(&op.state)) && op.state != "succeeded";
    if ctx.opts.format == Format::Jsonl && !no_wait {
        if failed {
            return Err(operation_failure_error(op));
        }
        return Ok(());
    }
    if ctx.opts.format.is_structured() {
        let payload = if failed || no_wait {
            crate::helpers::parse_operation_body(op)
        } else {
            let res = crate::helpers::operation_result_value(op);
            if let Some(inner) = res
                .get("machine")
                .and_then(|m| m.get("result"))
                .filter(|v| !v.is_null())
            {
                inner.clone()
            } else if !res.is_null() {
                res
            } else {
                crate::helpers::parse_operation_body(op)
            }
        };
        crate::helpers::write_structured(ctx, &payload)?;
        if failed {
            return Err(operation_failure_error(op));
        }
        return Ok(());
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        if failed {
            return Err(operation_failure_error(op));
        }
        return crate::helpers::write_line(&mut *ctx.io.stdout, &op.id);
    }
    if no_wait {
        return Ok(());
    }
    if failed {
        return Err(operation_failure_error(op));
    }
    let res = crate::helpers::operation_result_value(op);
    if let Some(lr) = res.get("machine").and_then(|m| m.get("result"))
        && let Some(machine) = lr.get("machine").and_then(Value::as_str)
        && !machine.is_empty()
    {
        let action = lr
            .get("action")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("created");
        let branch = lr.get("branch").and_then(Value::as_str).unwrap_or("");
        let line = if branch.is_empty() {
            format!("{action} {machine}")
        } else {
            format!("{action} {machine} for branch {branch}")
        };
        return crate::helpers::write_line(&mut *ctx.io.stdout, line);
    }
    crate::helpers::write_line(
        &mut *ctx.io.stdout,
        format!("{capability} {machine_arg} ({})", op.id),
    )
}

/// Checks `GET /v1/intents/{key}` before submitting an explicit key, matching Go's
/// `submitRoot`: when the daemon already holds an Operation for that key with matching
/// capability and canonical arguments (ignoring `resource_generation` when both carry it),
/// returns its ID so the CLI follows it instead of failing with `SW_INTENT_KEY_USED`.
fn lookup_existing_operation(
    client: &DaemonClient,
    key: &str,
    capability: &str,
    incoming: &Value,
) -> CliResult<Option<String>> {
    let resp = match client.raw_get(&format!("/v1/intents/{key}"), &[]) {
        Ok(r) if r.status == 200 => r,
        _ => return Ok(None),
    };
    let Ok(op) = serde_json::from_slice::<Value>(&resp.body) else {
        return Ok(None);
    };
    let Some(op_id) = op
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let existing_cap = op.get("capability").and_then(Value::as_str).unwrap_or("");
    let existing_args = op.get("arguments");
    if existing_cap != capability || !intent_arguments_match(existing_args, incoming) {
        return Err(CliError::new(
            "SW_INTENT_KEY_USED",
            format!("the key {key} already names a {existing_cap} Intent with other arguments"),
        )
        .with_hint("Choose another --key, or leave it out for a fresh one."));
    }
    Ok(Some(op_id.to_owned()))
}

fn intent_arguments_match(existing: Option<&Value>, incoming: &Value) -> bool {
    let Some(existing_obj) = existing.and_then(Value::as_object) else {
        return false;
    };
    let Some(incoming_obj) = incoming.as_object() else {
        return false;
    };
    let mut a = existing_obj.clone();
    let mut b = incoming_obj.clone();
    if a.contains_key("resource_generation") && b.contains_key("resource_generation") {
        a.remove("resource_generation");
        b.remove("resource_generation");
    }
    a == b
}

fn interaction_error(
    client: &DaemonClient,
    op_id: &str,
    op: &OperationRecord,
    attempt: &str,
    kind: &str,
    purpose: &str,
) -> CliError {
    let cap = op.capability.as_deref().unwrap_or("this operation");
    let ctx_flag = match client.paths().effective_context() {
        "default" => String::new(),
        ctx => format!(" --context {ctx}"),
    };
    if kind.is_empty() {
        let next = if attempt.is_empty() {
            format!("sw operation follow {op_id}{ctx_flag}")
        } else {
            format!("sw operation answer {op_id}{ctx_flag} --attempt {attempt} --once")
        };
        return CliError::new(
            "SW_APPROVAL_REQUIRED",
            format!("swd requires approval before running {cap} (op_id={op_id})"),
        )
        .with_operation(op_id)
        .with_exit_code(EXIT_INTERACTION_REQUIRED)
        .with_next_command(next.clone())
        .with_hint(format!("Approve with `{next}`."));
    }
    let desc = if purpose.is_empty() { kind } else { purpose };
    let next = if attempt.is_empty() {
        format!("sw operation follow {op_id}{ctx_flag}")
    } else {
        format!("sw operation answer {op_id}{ctx_flag} --attempt {attempt}")
    };
    CliError::new(
        "SW_INTERACTION_REQUIRED",
        format!("{cap} ({op_id}) waits for {desc} (attempt {attempt})"),
    )
    .with_operation(op_id)
    .with_exit_code(EXIT_INTERACTION_REQUIRED)
    .with_next_command(next.clone())
    .with_hint(format!("Answer with `{next}`."))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
    use sw_client_cli_core::output::Format;
    use sw_client_cli_core::process::ExecRunner;
    use sw_client_core::OperationRecord;

    use super::{intent_arguments_match, render_lifecycle_outcome};

    fn sample_op(state: &str, terminal: bool, body: serde_json::Value) -> OperationRecord {
        OperationRecord {
            id: "op_test_1".to_owned(),
            capability: Some("machine.create.v1".to_owned()),
            state: state.to_owned(),
            cursor: None,
            epoch: Some(1),
            cancel_requested: false,
            terminal,
            authority: None,
            body: body.to_string(),
        }
    }

    #[test]
    fn render_lifecycle_outcome_emits_inner_result_on_success_and_fails_on_error() {
        let op_ok = sample_op(
            "succeeded",
            true,
            json!({
                "id": "op_test_1",
                "state": "succeeded",
                "result": {
                    "machine": {
                        "result": {
                            "machine": "apple/int-1",
                            "action": "created",
                            "branch": "INT-1"
                        }
                    }
                }
            }),
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdin = std::io::empty();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: DaemonPaths::default(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut out, &mut err),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        render_lifecycle_outcome(&mut ctx, "machine.create.v1", "apple/int-1", false, &op_ok)
            .expect("ok");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(val["machine"], "apple/int-1");
        assert_eq!(val["action"], "created");
        assert!(val.get("id").is_none());

        let op_fail = sample_op(
            "failed",
            true,
            json!({
                "id": "op_test_1",
                "state": "failed",
                "result": { "error": { "code": "SW_BOOM", "message": "boom" } }
            }),
        );
        for fmt in [Format::Json, Format::Yaml, Format::Quiet] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut stdin = std::io::empty();
            let mut ctx = CliCtx {
                opts: GlobalOptions {
                    format: fmt,
                    output: fmt.as_str().to_owned(),
                    quiet: fmt == Format::Quiet,
                    ..GlobalOptions::default()
                },
                daemon: DaemonPaths::default(),
                runner: Arc::new(ExecRunner),
                io: CliIo::new(&mut stdin, &mut out, &mut err),
                cancel: Arc::new(AtomicBool::new(false)),
            };
            let res = render_lifecycle_outcome(
                &mut ctx,
                "machine.create.v1",
                "apple/int-1",
                false,
                &op_fail,
            );
            assert!(res.is_err(), "expected error in {fmt:?}");
            if matches!(fmt, Format::Json | Format::Yaml) {
                let text = String::from_utf8(out).expect("utf8");
                assert!(
                    text.contains("SW_BOOM"),
                    "missing payload in {fmt:?}: {text}"
                );
            } else {
                assert!(out.is_empty(), "quiet failure should not print id");
            }
        }
    }

    #[test]
    fn intent_arguments_match_ignores_resource_generation_when_both_present() {
        let a = json!({"machine": "firecracker/int-9313", "instance": "local", "resource_generation": 1});
        let b = json!({"machine": "firecracker/int-9313", "instance": "local", "resource_generation": 2});
        assert!(intent_arguments_match(Some(&a), &b));

        let c = json!({"machine": "firecracker/int-9313", "instance": "other", "resource_generation": 2});
        assert!(!intent_arguments_match(Some(&a), &c));

        let no_gen = json!({"machine": "firecracker/int-9313", "instance": "local"});
        assert!(!intent_arguments_match(Some(&a), &no_gen));
    }
}
