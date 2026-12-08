//! Daemon-owned lifecycle and grant Intent submission helpers for [`crate::modules::Modules`].

use std::time::Duration;

use serde_json::Value;
use sw_core::Daemon;
use sw_kernel::{CapabilityName, ContextId, Intent, IntentKey, Principal, Reason, reason};

/// Typed settlement result for daemon-owned single-owner wake starts.
#[derive(Debug)]
pub(crate) enum SettledOutcome {
    Succeeded,
    GivingWay,
    Failed { reason: Reason, message: String },
    TimedOut(String),
}

/// Submits `capability` in `context` and awaits settlement up to `wait_for`, returning a
/// structured [`SettledOutcome`] with the exact refusal or terminal failure reason.
pub(crate) async fn submit_settled_outcome_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    wait_for: Duration,
    context: ContextId,
) -> SettledOutcome {
    let start_failed = || Reason::new("SW_MODULE_START_FAILED");
    let intent = match (
        IntentKey::new(key.to_owned()),
        CapabilityName::new(capability),
    ) {
        (Ok(key), Ok(capability)) => Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key,
            capability,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context,
        },
        (Err(e), _) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: e.to_string(),
            };
        }
        (_, Err(e)) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: e.to_string(),
            };
        }
    };
    let mut changes = daemon.feed().changes();
    let operation = match daemon.submit(intent).await {
        Ok(
            sw_kernel::Submitted::Accepted { operation, .. }
            | sw_kernel::Submitted::Existing { operation }
            | sw_kernel::Submitted::Asked { operation, .. },
        ) => operation,
        Ok(other) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: format!("was not accepted: {other:?}"),
            };
        }
        Err(sw_core::CoreError::Refused(r)) if r.reason == reason::SW_DAEMON_GIVING_WAY => {
            return SettledOutcome::GivingWay;
        }
        Err(sw_core::CoreError::Refused(r)) => {
            return SettledOutcome::Failed {
                reason: r.reason,
                message: r.message,
            };
        }
        Err(e) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: e.to_string(),
            };
        }
    };
    let read_settled = async || -> Option<SettledOutcome> {
        let read = daemon.operation(operation).await.ok()??;
        if !read.record.settled() {
            return None;
        }
        if read.record.state.as_str() == "succeeded" {
            return Some(SettledOutcome::Succeeded);
        }
        let (reason, message) = match read.record.result.as_ref().and_then(|r| r.error.as_ref()) {
            Some(error) => (error.reason.clone(), error.message.clone()),
            None => (
                start_failed(),
                format!("start ended {}", read.record.state.as_str()),
            ),
        };
        Some(SettledOutcome::Failed { reason, message })
    };
    let wait = async {
        loop {
            changes.borrow_and_update();
            if let Some(outcome) = read_settled().await {
                return outcome;
            }
            if daemon.feed().is_closed() || changes.changed().await.is_err() {
                if let Some(outcome) = read_settled().await {
                    return outcome;
                }
                return SettledOutcome::GivingWay;
            }
        }
    };
    match tokio::time::timeout(wait_for, wait).await {
        Ok(outcome) => outcome,
        Err(_) => {
            SettledOutcome::TimedOut(format!("{operation} did not settle within {wait_for:?}"))
        }
    }
}

/// How long a start waits for each of its grants to settle.
pub(crate) const GRANT_WAIT: Duration = Duration::from_secs(60);

/// Submits `capability` as the daemon's own in `context` and waits for it to settle.
pub(crate) async fn submit_settled_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Result<String, String> {
    submit_settled_within_context(daemon, key, capability, arguments, GRANT_WAIT, context).await
}

/// Submits `capability` as the daemon's own in `context` and waits up to `wait_for` for it to
/// settle.
pub(crate) async fn submit_settled_within_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    wait_for: Duration,
    context: ContextId,
) -> Result<String, String> {
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).map_err(|e| e.to_string())?,
        capability: CapabilityName::new(capability).map_err(|e| e.to_string())?,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    let mut changes = daemon.feed().changes();
    let operation = match daemon.submit(intent).await.map_err(|e| e.to_string())? {
        sw_kernel::Submitted::Accepted { operation, .. }
        | sw_kernel::Submitted::Existing { operation } => operation,
        other => return Err(format!("was not accepted: {other:?}")),
    };
    let read_settled = async || -> Result<Option<String>, String> {
        let Some(read) = daemon
            .operation(operation)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        if !read.record.settled() {
            return Ok(None);
        }
        let state = read.record.state.as_str().to_owned();
        Ok(Some(
            match read.record.result.as_ref().and_then(|r| r.error.as_ref()) {
                Some(error) if state != "succeeded" => {
                    format!("{state}: {} {}", error.reason, error.message)
                }
                _ => state,
            },
        ))
    };
    let wait = async {
        loop {
            changes.borrow_and_update();
            if let Some(outcome) = read_settled().await? {
                return Ok(outcome);
            }
            if daemon.feed().is_closed() || changes.changed().await.is_err() {
                if let Some(outcome) = read_settled().await? {
                    return Ok(outcome);
                }
                return Err(format!("{operation} did not settle before daemon stopped"));
            }
        }
    };
    match tokio::time::timeout(wait_for, wait).await {
        Ok(result) => result,
        Err(_) => Err(format!("{operation} did not settle within {wait_for:?}")),
    }
}

/// Submits a lifecycle Intent as the daemon's own in `context`.
pub(crate) async fn submit_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Result<(), String> {
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).map_err(|e| e.to_string())?,
        capability: CapabilityName::new(capability).map_err(|e| e.to_string())?,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    daemon
        .submit(intent)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}
