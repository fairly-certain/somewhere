//! Daemon-owned lifecycle and grant Intent submission helpers for [`crate::modules::Modules`].

use std::time::Duration;

use serde_json::Value;
use sw_core::Daemon;
use sw_kernel::{CapabilityName, ContextId, Intent, IntentKey, Principal};

/// How long a start waits for each of its grants to settle.
pub(crate) const GRANT_WAIT: Duration = Duration::from_secs(60);

/// Submits `capability` as the daemon's own and waits for it to settle.
pub(crate) async fn submit_settled(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
) -> Result<String, String> {
    submit_settled_within(daemon, key, capability, arguments, GRANT_WAIT).await
}

pub(crate) async fn submit_settled_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Result<String, String> {
    submit_settled_within_context(daemon, key, capability, arguments, GRANT_WAIT, context).await
}

/// Submits `capability` as the daemon's own and waits up to `wait_for` for it to settle.
pub(crate) async fn submit_settled_within(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    wait_for: Duration,
) -> Result<String, String> {
    submit_settled_within_context(
        daemon,
        key,
        capability,
        arguments,
        wait_for,
        ContextId::default(),
    )
    .await
}

async fn submit_settled_within_context(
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
    submit_typed(daemon, key, capability, arguments, context)
        .await
        .map_err(|e| e.to_string())
}

/// Submits `capability` as the daemon's own and answers whether the daemon refused it
/// because it gives way, or any other failure as text.
pub(crate) async fn submit_unless_giving_way(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
) -> Result<(), Refused> {
    submit_typed(daemon, key, capability, arguments, ContextId::default())
        .await
        .map_err(|e| match e {
            Typed::Core(sw_core::CoreError::Refused(r))
                if r.reason == sw_kernel::reason::SW_DAEMON_GIVING_WAY =>
            {
                Refused::GivingWay
            }
            other => Refused::Other(other.to_string()),
        })
}

/// Why a module host submission was refused.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The daemon gives way and admits nothing new.
    GivingWay,
    Other(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::GivingWay => f.write_str("the daemon is giving way and admits nothing new"),
            Refused::Other(text) => f.write_str(text),
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum Typed {
    #[error("{0}")]
    Intent(String),
    #[error(transparent)]
    Core(#[from] sw_core::CoreError),
}

/// Submits `capability` as the daemon's own, keeping the driver's typed refusal.
async fn submit_typed(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Result<(), Typed> {
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).map_err(|e| Typed::Intent(e.to_string()))?,
        capability: CapabilityName::new(capability).map_err(|e| Typed::Intent(e.to_string()))?,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    daemon.submit(intent).await.map(|_| ())?;
    Ok(())
}
