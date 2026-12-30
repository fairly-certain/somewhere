//! SSE operation following, interactive prompts, two-stage cancel, and `submit_and_follow`.

use std::io::{BufRead, BufReader, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use serde_json::{Value, json};
use sw_client_core::{
    Frame, HostClock, OperationRecord, Outcome, StreamListener, StreamState, SystemClock, ViewPage,
};
use zeroize::Zeroizing;

use super::{DaemonClient, is_terminal_state, operation_failure_error, submission_outcome_error};
use crate::context::CliIo;
use crate::error::{CliError, CliResult, EXIT_INTERACTION_REQUIRED, EXIT_OPERATION_CANCELLED};

/// Maximum accepted length of a secret interaction response in bytes.
const MAX_SECRET_BYTES: usize = 4096;

/// Options controlling [`DaemonClient::follow_operation`] and [`DaemonClient::submit_and_follow`].
#[derive(Debug, Clone)]
pub struct FollowOptions {
    /// Fail fast on waiting asks/interactions instead of prompting.
    pub non_interactive: bool,
    /// Suppress progress/status lines on stderr.
    pub quiet: bool,
    /// Maximum time to follow before returning `SW_FOLLOW_TIMEOUT` (`None` = unbounded).
    pub timeout: Option<Duration>,
    /// How frequently to check `cancel` and timeout while waiting for SSE frames.
    pub poll_interval_ms: u64,
}

impl Default for FollowOptions {
    fn default() -> Self {
        Self {
            non_interactive: false,
            quiet: false,
            timeout: None,
            poll_interval_ms: 50,
        }
    }
}

/// Extracted interaction details from a waiting `OperationRecord` JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionPrompt {
    /// Attempt key to pass to `core.answer(op_id, attempt, ...)`.
    pub attempt: String,
    /// Interaction kind (`confirm`, `browser_sign_in`, `code_entry`, `mfa`, `input`, `select`, or `""` for decision ask).
    pub kind: String,
    /// Human-readable purpose message.
    pub purpose: String,
    /// True when the input should be treated as secret.
    pub secret: bool,
}

enum FollowEvent {
    Frame(Frame),
    Operation(OperationRecord),
    State(StreamState),
}

struct ChannelListener {
    tx: mpsc::Sender<FollowEvent>,
}

impl StreamListener for ChannelListener {
    fn on_frame(&self, frame: Frame) {
        let _ = self.tx.send(FollowEvent::Frame(frame));
    }

    fn on_snapshot(&self, _page: ViewPage) {}

    fn on_operation(&self, operation: OperationRecord) {
        let _ = self.tx.send(FollowEvent::Operation(operation));
    }

    fn on_state(&self, state: StreamState) {
        let _ = self.tx.send(FollowEvent::State(state));
    }
}

/// Extracts an open interaction/decision prompt from a waiting Operation record.
pub fn extract_interaction_prompt(op: &OperationRecord) -> Option<InteractionPrompt> {
    if op.state != "waiting" {
        return None;
    }
    let val: Value = serde_json::from_str(&op.body).ok()?;
    let attempt = val
        .get("waiting")
        .and_then(|w| w.get("subjects"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(|s| s.get("subject").and_then(Value::as_str))
                .find_map(|s| s.strip_prefix("attempt:").and_then(|r| r.split('/').nth(1)))
        })
        .unwrap_or("")
        .to_owned();
    let interaction = val.get("interaction").filter(|v| !v.is_null());
    if attempt.is_empty() && interaction.is_none() {
        return None;
    }
    let kind = interaction
        .and_then(|i| i.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let purpose = interaction
        .and_then(|i| i.get("purpose"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let secret = interaction
        .and_then(|i| i.get("secret_path"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty() && s != "none");
    Some(InteractionPrompt {
        attempt,
        kind,
        purpose,
        secret,
    })
}

impl DaemonClient {
    /// Submits a root Intent and follows it until settlement, returning the **hydrated**
    /// settled [`OperationRecord`] or a rich [`CliError`].
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Go runDynamicCapability/submitAndFollow parameters directly without boilerplate builder"
    )]
    pub fn submit_and_follow(
        &self,
        capability: &str,
        args_json: &str,
        key: Option<&str>,
        context: Option<&str>,
        opts: FollowOptions,
        io: &mut CliIo<'_>,
        cancel: &AtomicBool,
    ) -> CliResult<OperationRecord> {
        let key_owned = key.map(str::to_owned).unwrap_or_else(super::new_intent_key);
        let submission = self.submit_intent(capability, args_json, Some(&key_owned), context)?;
        if submission.outcome != Outcome::Accepted {
            return Err(submission_outcome_error(
                &key_owned,
                submission.outcome,
                submission.reason,
                submission.operation.as_ref(),
                submission.refusal.as_ref(),
            ));
        }
        let op = submission.operation.ok_or_else(|| {
            CliError::new(
                "SW_DAEMON_PROTOCOL",
                format!("accepted intent {key_owned} carried no operation record"),
            )
        })?;
        if !opts.quiet {
            let verb = if submission.new_operation {
                "Accepted"
            } else {
                "Following"
            };
            let _ = writeln!(
                io.stderr,
                "{verb} {}: {capability} (key {key_owned})",
                op.id
            );
        }
        if op.terminal {
            let hydrated = self.hydrated_operation(&op.id)?;
            return ensure_succeeded(hydrated);
        }
        let settled = self.follow_operation(&op.id, opts, io, cancel)?;
        ensure_succeeded(settled)
    }

    /// Submits a statically typed root Intent and follows it to settlement.
    pub fn submit_typed_and_follow<T: sw_intent_types::TypedIntent>(
        &self,
        args: &T,
        key: Option<&str>,
        context: Option<&str>,
        opts: FollowOptions,
        io: &mut CliIo<'_>,
        cancel: &AtomicBool,
    ) -> CliResult<OperationRecord> {
        let args_json = serde_json::to_string(args)
            .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", format!("encode arguments: {e}")))?;
        self.submit_and_follow(T::CAPABILITY, &args_json, key, context, opts, io, cancel)
    }

    /// Follows an Operation over SSE until it settles, handling waiting interactions and
    /// two-stage cancellation, and ALWAYS returns a hydrated settled [`OperationRecord`].
    pub fn follow_operation(
        &self,
        op_id: &str,
        opts: FollowOptions,
        io: &mut CliIo<'_>,
        cancel: &AtomicBool,
    ) -> CliResult<OperationRecord> {
        // Fast path: already terminal.
        let initial = self.hydrated_operation(op_id)?;
        if initial.terminal || is_terminal_state(&initial.state) {
            return Ok(initial);
        }
        if let Some(prompt) = extract_interaction_prompt(&initial) {
            self.handle_waiting(op_id, &initial, &prompt, &opts, io)?;
        }

        let (tx, rx) = mpsc::channel();
        let listener = Arc::new(ChannelListener { tx });
        let sub = self.core()?.events(op_id.to_owned(), None, listener);

        let clock = SystemClock;
        let started_ms = clock.now_ms();
        let poll = Duration::from_millis(opts.poll_interval_ms.max(10));
        let mut cancel_sent = false;
        let mut cancel_sent_ms: Option<i64> = None;
        let mut last_attempt_answered = String::new();

        let result = loop {
            if cancel.load(Ordering::Acquire) {
                if !cancel_sent {
                    cancel_sent = true;
                    cancel_sent_ms = Some(clock.now_ms());
                    let _ = self.cancel_operation(op_id);
                    if !opts.quiet {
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
            if let Some(limit) = opts.timeout {
                let limit_ms = i64::try_from(limit.as_millis()).unwrap_or(i64::MAX);
                if clock.now_ms().saturating_sub(started_ms) >= limit_ms {
                    break Err(CliError::new(
                        "SW_FOLLOW_TIMEOUT",
                        format!("timed out waiting for {op_id} after {}s", limit.as_secs()),
                    )
                    .with_operation(op_id)
                    .with_next_command(format!("sw operation follow {op_id}")));
                }
            }

            match rx.recv_timeout(poll) {
                Ok(FollowEvent::Frame(frame)) => {
                    if frame.event == "settled" {
                        break self.hydrated_operation(op_id);
                    }
                    if frame.event == "admitted"
                        && frame.data.contains("\"wait\"")
                        && let Ok(current) = self.hydrated_operation(op_id)
                    {
                        if current.terminal {
                            break Ok(current);
                        }
                        if let Some(prompt) = extract_interaction_prompt(&current)
                            && (prompt.attempt.is_empty()
                                || prompt.attempt != last_attempt_answered)
                        {
                            if let Err(err) =
                                self.handle_waiting(op_id, &current, &prompt, &opts, io)
                            {
                                break Err(err);
                            }
                            last_attempt_answered = prompt.attempt;
                        }
                    }
                }
                Ok(FollowEvent::Operation(op)) => {
                    if op.terminal {
                        break self.hydrated_operation(op_id);
                    }
                    if let Some(prompt) = extract_interaction_prompt(&op)
                        && (prompt.attempt.is_empty() || prompt.attempt != last_attempt_answered)
                    {
                        if let Err(err) = self.handle_waiting(op_id, &op, &prompt, &opts, io) {
                            break Err(err);
                        }
                        last_attempt_answered = prompt.attempt;
                    }
                }
                Ok(FollowEvent::State(StreamState::Ended { reason })) => {
                    if reason == "settled" {
                        break self.hydrated_operation(op_id);
                    }
                    let check = self.hydrated_operation(op_id)?;
                    if check.terminal {
                        break Ok(check);
                    }
                    break Err(CliError::new(
                        "SW_FOLLOW_ENDED",
                        format!("event stream for {op_id} ended: {reason}"),
                    )
                    .with_operation(op_id));
                }
                Ok(FollowEvent::State(_)) => {}
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    break self.hydrated_operation(op_id);
                }
            }
        };

        sub.cancel();
        result
    }

    /// Handles an interactive approval or interaction prompt on the terminal for a waiting
    /// operation, submitting the user's answer to the daemon.
    pub fn handle_terminal_prompt(
        &self,
        op_id: &str,
        op: &OperationRecord,
        prompt: &InteractionPrompt,
        non_interactive: bool,
        io: &mut CliIo<'_>,
    ) -> CliResult<()> {
        let opts = FollowOptions {
            non_interactive,
            ..FollowOptions::default()
        };
        self.handle_waiting(op_id, op, prompt, &opts, io)
    }

    fn handle_waiting(
        &self,
        op_id: &str,
        op: &OperationRecord,
        prompt: &InteractionPrompt,
        opts: &FollowOptions,
        io: &mut CliIo<'_>,
    ) -> CliResult<()> {
        let cap = op.capability.as_deref().unwrap_or("this operation");
        let ctx_flag = match self.paths.effective_context() {
            "default" => String::new(),
            ctx => format!(" --context {ctx}"),
        };
        if opts.non_interactive || !io.interactive_stdin {
            return Err(interaction_required_error(op_id, cap, prompt, &ctx_flag));
        }
        if prompt.attempt.is_empty() {
            return Err(interaction_required_error(op_id, cap, prompt, &ctx_flag));
        }

        if !prompt.purpose.is_empty() {
            let _ = writeln!(io.stderr, "sw: {}", prompt.purpose);
        }
        let payload = match prompt.kind.as_str() {
            "" | "confirm" => {
                let _ = write!(io.stderr, "sw: Confirm {cap}? [y/N] ");
                let _ = io.stderr.flush();
                let line = read_line(&mut *io.stdin)?;
                let reply = match line.trim().to_ascii_lowercase().as_str() {
                    "y" | "yes" => "once",
                    "always" => "always",
                    _ => "reject",
                };
                Zeroizing::new(json!({ "reply": reply }).to_string())
            }
            "browser_sign_in" => {
                let _ = write!(
                    io.stderr,
                    "sw: Press Enter after completing browser sign-in... "
                );
                let _ = io.stderr.flush();
                let _ = read_line(&mut *io.stdin)?;
                Zeroizing::new(json!({}).to_string())
            }
            "code_entry" | "local_admin_password" | "mfa" => {
                let _ = write!(io.stderr, "sw: Enter code: ");
                let _ = io.stderr.flush();
                let code = read_secret_line(&mut *io.stdin, &mut *io.stderr)?;
                encode_secret_payload("code", &code)?
            }
            "input" | "select" => {
                let _ = write!(io.stderr, "sw: Enter value: ");
                let _ = io.stderr.flush();
                if is_secret_prompt(prompt) {
                    let val = read_secret_line(&mut *io.stdin, &mut *io.stderr)?;
                    encode_secret_payload("value", &val)?
                } else {
                    let val = read_line(&mut *io.stdin)?;
                    Zeroizing::new(json!({ "value": val.trim() }).to_string())
                }
            }
            _ => return Err(interaction_required_error(op_id, cap, prompt, &ctx_flag)),
        };

        let sub = self.answer_operation(op_id, &prompt.attempt, payload.as_str())?;
        if sub.outcome != Outcome::Accepted {
            return Err(submission_outcome_error(
                &prompt.attempt,
                sub.outcome,
                sub.reason,
                sub.operation.as_ref(),
                sub.refusal.as_ref(),
            ));
        }
        Ok(())
    }
}

fn ensure_succeeded(op: OperationRecord) -> CliResult<OperationRecord> {
    if op.state == "succeeded" {
        Ok(op)
    } else {
        Err(operation_failure_error(&op))
    }
}

fn interaction_required_error(
    op_id: &str,
    cap: &str,
    prompt: &InteractionPrompt,
    ctx_flag: &str,
) -> CliError {
    if prompt.kind.is_empty() {
        let (msg, next) = if prompt.attempt.is_empty() {
            (
                format!("swd requires approval before running {cap} (op_id={op_id})"),
                format!("sw operation follow {op_id}{ctx_flag}"),
            )
        } else {
            (
                format!(
                    "swd requires approval before running {cap} (op_id={op_id}, attempt={})",
                    prompt.attempt
                ),
                format!(
                    "sw operation answer {op_id}{ctx_flag} --attempt {} --once",
                    prompt.attempt
                ),
            )
        };
        return CliError::new("SW_APPROVAL_REQUIRED", msg)
            .with_operation(op_id)
            .with_exit_code(EXIT_INTERACTION_REQUIRED)
            .with_next_command(next.clone())
            .with_hint(format!("Approve with `{next}`."));
    }
    let desc = if prompt.purpose.is_empty() {
        prompt.kind.as_str()
    } else {
        prompt.purpose.as_str()
    };
    let next = if prompt.attempt.is_empty() {
        format!("sw operation follow {op_id}{ctx_flag}")
    } else {
        format!(
            "sw operation answer {op_id}{ctx_flag} --attempt {}",
            prompt.attempt
        )
    };
    CliError::new(
        "SW_INTERACTION_REQUIRED",
        format!(
            "{cap} ({op_id}) waits for {desc} (attempt {})",
            prompt.attempt
        ),
    )
    .with_operation(op_id)
    .with_exit_code(EXIT_INTERACTION_REQUIRED)
    .with_next_command(next.clone())
    .with_hint(format!("Answer with `{next}`."))
}

/// Returns true when a prompt should be read without terminal echo and scrubbed after use.
pub(crate) fn is_secret_prompt(prompt: &InteractionPrompt) -> bool {
    prompt.secret
        || matches!(
            prompt.kind.as_str(),
            "secret" | "password" | "local_admin_password" | "otp" | "code" | "code_entry" | "mfa"
        )
}

fn encode_secret_payload(field: &str, secret: &Zeroizing<String>) -> CliResult<Zeroizing<String>> {
    let encoded = Zeroizing::new(
        serde_json::to_string(secret.trim())
            .map_err(|e| CliError::new("SW_IO", format!("encode secret: {e}")))?,
    );
    Ok(Zeroizing::new(format!(
        r#"{{"{field}":{}}}"#,
        encoded.as_str()
    )))
}

fn read_line(reader: &mut dyn Read) -> CliResult<String> {
    let mut buf = String::new();
    let mut br = BufReader::new(reader);
    br.read_line(&mut buf)
        .map_err(|e| CliError::new("SW_IO", format!("read stdin: {e}")))?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_owned())
}

fn read_secret_bounded(reader: &mut dyn Read, max_bytes: usize) -> CliResult<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::new());
    let limit = u64::try_from(max_bytes.saturating_add(2)).unwrap_or(u64::MAX);
    let mut br = BufReader::new(reader.take(limit));
    br.read_until(b'\n', &mut raw)
        .map_err(|e| CliError::new("SW_IO", format!("read secret: {e}")))?;
    while matches!(raw.last(), Some(b'\r' | b'\n')) {
        raw.pop();
    }
    if raw.len() > max_bytes {
        return Err(CliError::new(
            "SW_INPUT_TOO_LARGE",
            format!("secret input exceeds {max_bytes} bytes"),
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|e| CliError::new("SW_IO", format!("secret input is not valid UTF-8: {e}")))?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(unix)]
struct EchoGuard {
    original: rustix::termios::Termios,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable_if_tty() -> CliResult<Option<Self>> {
        use rustix::termios::{LocalModes, OptionalActions, isatty, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        if !isatty(&stdin) {
            return Ok(None);
        }
        let original = tcgetattr(&stdin)
            .map_err(|e| CliError::new("SW_IO", format!("read terminal attributes: {e}")))?;
        if !original.local_modes.contains(LocalModes::ECHO) {
            return Ok(None);
        }
        let mut hidden = original.clone();
        hidden.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&stdin, OptionalActions::Drain, &hidden)
            .map_err(|e| CliError::new("SW_IO", format!("disable terminal echo: {e}")))?;
        Ok(Some(Self { original }))
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        let stdin = std::io::stdin();
        let _ = rustix::termios::tcsetattr(
            &stdin,
            rustix::termios::OptionalActions::Now,
            &self.original,
        );
    }
}

fn read_secret_line(
    reader: &mut dyn Read,
    stderr: &mut dyn std::io::Write,
) -> CliResult<Zeroizing<String>> {
    #[cfg(unix)]
    let guard = EchoGuard::disable_if_tty()?;
    let res = read_secret_bounded(reader, MAX_SECRET_BYTES);
    #[cfg(unix)]
    if guard.is_some() {
        let _ = writeln!(stderr);
        let _ = stderr.flush();
    }
    #[cfg(not(unix))]
    let _ = stderr;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_interaction_prompt_ignores_composite_child_waits() {
        let child_wait = OperationRecord {
            id: "op_1".to_owned(),
            capability: Some("machine.create.v1".to_owned()),
            state: "waiting".to_owned(),
            cursor: None,
            epoch: Some(1),
            cancel_requested: false,
            terminal: false,
            authority: None,
            body: r#"{"waiting":{"subjects":[{"subject":"operation:op_child_1"}]}}"#.to_owned(),
        };
        assert!(extract_interaction_prompt(&child_wait).is_none());

        let ask_wait = OperationRecord {
            id: "op_2".to_owned(),
            capability: Some("machine.create.v1".to_owned()),
            state: "waiting".to_owned(),
            cursor: None,
            epoch: Some(1),
            cancel_requested: false,
            terminal: false,
            authority: None,
            body: r#"{"waiting":{"subjects":[{"subject":"attempt:op_2/attempt-1"}]}}"#.to_owned(),
        };
        let prompt = extract_interaction_prompt(&ask_wait).expect("ask prompt");
        assert_eq!(prompt.attempt, "attempt-1");
        assert!(prompt.kind.is_empty());
    }

    #[test]
    fn is_secret_prompt_detects_flag_and_sensitive_kinds() {
        let base = InteractionPrompt {
            attempt: "att-1".to_owned(),
            kind: "input".to_owned(),
            purpose: String::new(),
            secret: false,
        };
        assert!(!is_secret_prompt(&base));
        assert!(is_secret_prompt(&InteractionPrompt {
            secret: true,
            ..base.clone()
        }));
        for kind in [
            "secret",
            "password",
            "local_admin_password",
            "otp",
            "code",
            "code_entry",
            "mfa",
        ] {
            assert!(
                is_secret_prompt(&InteractionPrompt {
                    kind: kind.to_owned(),
                    ..base.clone()
                }),
                "expected secret for kind {kind}"
            );
        }
    }

    #[test]
    fn read_secret_bounded_trims_newlines_and_enforces_limit() {
        let mut ok_input = std::io::Cursor::new(b"s3cr3t\r\n".as_slice());
        let val = read_secret_bounded(&mut ok_input, MAX_SECRET_BYTES).expect("read");
        assert_eq!(val.as_str(), "s3cr3t");

        let mut exact = vec![b'x'; MAX_SECRET_BYTES];
        exact.extend_from_slice(b"\r\n");
        let mut exact_cur = std::io::Cursor::new(exact.as_slice());
        let exact_val = read_secret_bounded(&mut exact_cur, MAX_SECRET_BYTES).expect("exact");
        assert_eq!(exact_val.len(), MAX_SECRET_BYTES);

        let mut too_big = vec![b'x'; MAX_SECRET_BYTES + 1];
        too_big.push(b'\n');
        let mut big_cur = std::io::Cursor::new(too_big.as_slice());
        let err = read_secret_bounded(&mut big_cur, MAX_SECRET_BYTES).expect_err("too large");
        assert_eq!(err.code, "SW_INPUT_TOO_LARGE");

        let encoded = encode_secret_payload("code", &val).expect("encode");
        assert_eq!(encoded.as_str(), r#"{"code":"s3cr3t"}"#);
    }
}
