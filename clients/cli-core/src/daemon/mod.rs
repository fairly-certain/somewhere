//! Daemon client wrapper built directly on `sw-client-core` (zero async runtime).

mod client;
mod follow;
mod intents;
pub mod machines;
#[cfg(test)]
mod tests;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt as _;
use serde_json::Value;
use sw_client_core::session::Session;
use sw_client_core::{
    Core, CoreError, HostClock as _, OperationRecord, Outcome, ReconcileReason, Refusal,
    SystemClock,
};
use ulid::Ulid;

use crate::context::DaemonPaths;
use crate::error::{CliError, EXIT_OPERATION_CANCELLED};

pub use self::client::{DEFAULT_REQUEST_TIMEOUT, McpStreamResponse, ViewDocument};
pub use self::follow::{FollowOptions, extract_interaction_prompt};
pub use self::intents::{exec_output_of, exec_result, is_valid_intent_key};

/// Client wrapper over a pooled [`sw_client_core::session::Session`] and a lazily opened
/// [`sw_client_core::Core`] (so read-only probes and Views never touch SQLite).
#[derive(Clone)]
pub struct DaemonClient {
    session: Arc<Session>,
    core: Arc<Mutex<Option<Arc<Core>>>>,
    paths: DaemonPaths,
    timeout: Duration,
    skew_warned: Arc<AtomicBool>,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("socket", &self.paths.socket)
            .field("context", &self.paths.effective_context())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Generates a fresh root Intent key (`cli-<ULID>`).
pub fn new_intent_key() -> String {
    let millis = u64::try_from(SystemClock.now_ms().max(0)).unwrap_or(0);
    let random: u128 = rand::make_rng::<rand::rngs::StdRng>().random();
    format!("cli-{}", Ulid::from_parts(millis, random))
}

/// Returns true for terminal Operation states.
pub fn is_terminal_state(state: &str) -> bool {
    matches!(
        state,
        "succeeded" | "failed" | "cancelled" | "faulted" | "outcome_unknown"
    )
}

/// Converts a [`sw_client_core::CoreError`] into a structured [`CliError`].
pub fn core_err_to_cli(err: CoreError) -> CliError {
    match err {
        CoreError::Unreachable { socket, detail } => {
            if !std::path::Path::new(&socket).exists() {
                CliError::new(
                    "SW_DAEMON_NOT_INSTALLED",
                    format!("swd is not installed: nothing listens on {socket}"),
                )
                .with_hint(
                    "Run `sw daemon install`; the init system then starts swd on the first connection.",
                )
            } else {
                CliError::new(
                    "SW_DAEMON_UNAVAILABLE",
                    format!("swd is not answering on {socket}: {detail}"),
                )
                .with_retryable(true)
                .with_hint(
                    "Run the command again (with the same --key for writes): the next connection starts swd automatically.",
                )
            }
        }
        CoreError::ContractUnsupported { offered, supported } => CliError::new(
            "SW_CONTRACT_UNSUPPORTED",
            format!("the daemon speaks contract {offered}; this client speaks v{supported}"),
        )
        .with_hint("Install matching sw and swd builds with `sw admin update`."),
        CoreError::Refused {
            status,
            code,
            reason,
            message,
            hint,
            body,
        } => refusal_to_cli(
            &Refusal {
                status,
                code,
                reason,
                message,
                hint,
                body,
            },
            None,
        ),
        CoreError::UnknownCapability { capability } => CliError::new(
            "SW_CAPABILITY_UNKNOWN",
            format!("unknown-capability: the daemon's registry lists no {capability}"),
        )
        .with_hint("Install a swd that serves it with `sw daemon install`."),
        CoreError::SchemaMismatch { capability, detail } => CliError::new(
            "SW_SCHEMA_MISMATCH",
            format!("{capability}: {detail}"),
        )
        .with_hint(
            "This sw and the running swd disagree about the capability; install matching builds with `sw daemon install`.",
        ),
        CoreError::KeyReused { key, capability } => CliError::new(
            "SW_INTENT_KEY_USED",
            format!("the key {key} already names a {capability} Intent with other arguments"),
        )
        .with_hint("Choose another --key, or leave it out for a fresh one."),
        CoreError::UnknownIntent { key } => {
            CliError::new("SW_INTENT_UNKNOWN", format!("no Intent {key} is persisted"))
        }
        CoreError::Invalid { detail } => CliError::new("SW_ARGUMENTS_INVALID", detail),
        CoreError::Protocol { detail } => CliError::new("SW_DAEMON_PROTOCOL", detail),
        CoreError::Store { detail } => CliError::new("SW_STORE_ERROR", detail),
    }
}

/// Converts a daemon [`Refusal`] into a [`CliError`], preserving reason code, hint,
/// operation ID, retryability, and structured JSON details.
pub fn refusal_to_cli(refusal: &Refusal, operation_override: Option<&str>) -> CliError {
    let parsed_body: Option<Value> = serde_json::from_str(&refusal.body).ok();
    let error_obj = parsed_body.as_ref().and_then(|v| v.get("error"));

    let code = refusal
        .reason
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if refusal.code.is_empty() {
                "SW_OPERATION_FAILED".to_owned()
            } else {
                format!(
                    "SW_DAEMON_{}",
                    refusal.code.replace('-', "_").to_ascii_uppercase()
                )
            }
        });

    let retryable = error_obj
        .and_then(|e| e.get("retryable"))
        .and_then(Value::as_bool)
        .unwrap_or(refusal.status == 429 || refusal.status == 503);

    let message = crate::error::strip_code_prefix(&code, &refusal.message);
    let mut err = CliError::new(code.clone(), message).with_retryable(retryable);
    if let Some(op_id) = operation_override.or_else(|| extract_operation_id(error_obj)) {
        err = err.with_operation(op_id);
    }
    if let Some(hint) = refusal.hint.as_deref().filter(|s| !s.is_empty()) {
        err = err.with_hint(hint);
    }
    if code == "SW_OUTCOME_UNKNOWN" {
        let op_id = err.operation.clone();
        if let Some(id) = &op_id {
            err = err.with_next_command(format!("sw operation follow {id}"));
            if err.hint.is_none() {
                err = err.with_hint(format!(
                    "Do not retry under a new key. Inspect with 'sw operation follow {id}' and check 'sw ownership'."
                ));
            }
        }
    }
    if let Some(details) = error_obj {
        err = err.with_details(details.clone());
    }
    err
}

/// Converts a failed submission [`Outcome`] into a rich [`CliError`].
pub fn submission_outcome_error(
    key: &str,
    outcome: Outcome,
    reason: Option<ReconcileReason>,
    op: Option<&OperationRecord>,
    refusal: Option<&Refusal>,
) -> CliError {
    if let Some(r) = refusal {
        return refusal_to_cli(r, op.map(|o| o.id.as_str()));
    }
    let op_id = op.map(|o| o.id.as_str());
    match outcome {
        Outcome::Refused => CliError::new(
            "SW_INTENT_REFUSED",
            format!("intent {key} was refused by swd"),
        ),
        Outcome::NotSubmitted => CliError::new(
            "SW_DAEMON_UNAVAILABLE",
            format!("intent {key} was not sent because swd could not be reached"),
        )
        .with_retryable(true)
        .with_hint("Retry the command with the same --key once swd is reachable."),
        Outcome::UnknownAcceptance => {
            let mut err = CliError::new(
                "SW_OUTCOME_UNKNOWN",
                format!("intent {key} may have been accepted by swd, but no answer arrived"),
            )
            .with_hint("Do not retry under a new key. Re-run with the same --key or inspect `sw ownership`.");
            if let Some(id) = op_id {
                err = err
                    .with_operation(id)
                    .with_next_command(format!("sw operation follow {id}"));
            }
            err
        }
        Outcome::ReconciliationRequired => {
            let why = match reason {
                Some(ReconcileReason::OtherAuthority) => "another daemon answers on the socket",
                Some(ReconcileReason::EpochChanged) => "the daemon epoch changed",
                Some(ReconcileReason::ReceiptExpired) => "the receipt expired",
                None => "reconciliation is required",
            };
            let mut err = CliError::new(
                "SW_RECONCILIATION_REQUIRED",
                format!("reconciliation_required for intent {key}: {why}"),
            )
            .with_hint(
                "A retry never goes to another daemon. Reconcile from the daemon that accepted it.",
            );
            if let Some(id) = op_id {
                err = err.with_operation(id);
            }
            err
        }
        Outcome::Accepted => CliError::new("SW_ERROR", format!("intent {key} already accepted")),
    }
}

/// Converts a non-`succeeded` terminal [`OperationRecord`] into a rich [`CliError`].
pub fn operation_failure_error(op: &OperationRecord) -> CliError {
    let parsed: Option<Value> = serde_json::from_str(&op.body).ok();
    if let Some(err_val) = parsed
        .as_ref()
        .and_then(|v| v.get("result"))
        .and_then(|r| r.get("error"))
        && let Some(msg) = err_val.get("message").and_then(Value::as_str)
    {
        let code = err_val
            .get("reason")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                err_val
                    .get("code")
                    .and_then(Value::as_str)
                    .map(|c| format!("SW_DAEMON_{}", c.replace('-', "_").to_ascii_uppercase()))
                    .unwrap_or_else(|| format!("SW_OPERATION_{}", op.state.to_ascii_uppercase()))
            });
        let hint = err_val.get("hint").and_then(Value::as_str);
        let retryable = err_val
            .get("retryable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let message = crate::error::strip_code_prefix(&code, msg);
        let mut err = CliError::new(code, message)
            .with_operation(&op.id)
            .with_retryable(retryable)
            .with_details(err_val.clone());
        if let Some(h) = hint.filter(|s| !s.is_empty()) {
            err = err.with_hint(h);
        }
        if op.state == "cancelled" {
            err = err.with_exit_code(EXIT_OPERATION_CANCELLED);
        }
        return err;
    }

    let code = format!("SW_OPERATION_{}", op.state.to_ascii_uppercase());
    let mut err =
        CliError::new(code, format!("{} ended {}", op.id, op.state)).with_operation(&op.id);
    if op.state == "cancelled" {
        err = err.with_exit_code(EXIT_OPERATION_CANCELLED);
    }
    err
}

fn extract_operation_id(error_obj: Option<&Value>) -> Option<&str> {
    let err = error_obj?;
    if let Some(op) = err
        .get("undo")
        .and_then(|u| u.get("operation"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(op);
    }
    if let Some(op) = err
        .get("when_busy")
        .and_then(|u| u.get("operation"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(op);
    }
    if let Some(op) = err
        .get("intent")
        .and_then(|u| u.get("existing_operation"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(op);
    }
    if let Some(actions) = err.get("actions").and_then(Value::as_array) {
        for action in actions {
            if let Some(op) = action
                .get("operation")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Some(op);
            }
        }
    }
    None
}
