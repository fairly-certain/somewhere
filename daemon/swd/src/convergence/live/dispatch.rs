//! [`DaemonDispatch`]: the daemon-backed [`FleetDispatch`]. Targets resolve through this
//! daemon's identity and its `peers` View; Intents are submitted here, or carried to the
//! owning peer through the federation proxy (`Daemon::carry`), and followed until they settle.

use std::fmt;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_core::{CoreError, DaemonSlot, OperationRead, Remote};
use sw_kernel::{
    Body, Budget, CapabilityName, Code, Intent, IntentKey, OperationId, OperationState, Principal,
    Refusal, Submitted, Terminal, ViewRequest,
};

use super::{Dispatched, FleetDispatch, Route};
use crate::convergence::reason;

/// How long a dispatched step may take before the executor gives up on it.
pub const DEFAULT_SETTLE_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);
const POLL: SignedDuration = SignedDuration::from_millis(250);

/// The daemon-backed [`FleetDispatch`].
pub struct DaemonDispatch {
    daemon: DaemonSlot,
    clock: Arc<dyn Clock>,
    settle_timeout: SignedDuration,
}

impl fmt::Debug for DaemonDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonDispatch")
            .field("settle_timeout", &self.settle_timeout)
            .finish_non_exhaustive()
    }
}

impl DaemonDispatch {
    pub fn new(daemon: DaemonSlot, clock: Arc<dyn Clock>) -> Self {
        Self {
            daemon,
            clock,
            settle_timeout: DEFAULT_SETTLE_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_settle_timeout(mut self, timeout: SignedDuration) -> Self {
        self.settle_timeout = timeout;
        self
    }

    async fn peers(&self) -> Vec<Value> {
        let Some(daemon) = self.daemon.get() else {
            return Vec::new();
        };
        let page = daemon
            .view(ViewRequest {
                view: "peers".into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await;
        page.map(|p| p.rows).unwrap_or_default()
    }

    async fn settle_local(&self, operation: OperationId, deadline: Timestamp) -> Dispatched {
        let Some(daemon) = self.daemon.get() else {
            return stopped();
        };
        let mut changes = daemon.feed().changes();
        loop {
            changes.borrow_and_update();
            match daemon.operation(operation).await {
                Ok(Some(read)) => {
                    if let Some(done) = settled(&read) {
                        return done;
                    }
                }
                Ok(None) => {}
                Err(e) => return from_core(e),
            }
            if self.clock.now() >= deadline {
                return timed_out(operation);
            }
            tokio::select! {
                _ = changes.changed() => {}
                () = self.clock.sleep(POLL) => {}
            }
        }
    }

    async fn settle_remote(&self, operation: OperationId, deadline: Timestamp) -> Dispatched {
        let Some(daemon) = self.daemon.get() else {
            return stopped();
        };
        loop {
            match daemon.remote(operation).await {
                Some(Remote::Replicated { read, .. }) => {
                    if let Some(done) = settled(&read) {
                        return done;
                    }
                }
                Some(Remote::Answered {
                    operation: wire, ..
                }) => {
                    if let Some(done) = settled_wire(&wire) {
                        return done;
                    }
                }
                None => {}
            }
            if self.clock.now() >= deadline {
                return timed_out(operation);
            }
            self.clock.sleep(POLL).await;
        }
    }
}

impl FleetDispatch for DaemonDispatch {
    fn resolve<'a>(&'a self, target: &'a str) -> sw_kernel::EffectFuture<'a, Option<Route>> {
        Box::pin(async move {
            let daemon = self.daemon.get()?;
            let target = target.trim();
            if target.eq_ignore_ascii_case(&daemon.info().id.to_string()) {
                return Some(Route::Local);
            }
            resolve_in(&self.peers().await, target)
        })
    }

    fn has_capability(&self, capability: &str) -> bool {
        let (Some(daemon), Ok(name)) = (self.daemon.get(), CapabilityName::new(capability)) else {
            return false;
        };
        daemon.registry().get(&name).is_some()
    }

    fn dispatch<'a>(
        &'a self,
        route: &'a Route,
        capability: &'a str,
        arguments: Value,
        key: String,
    ) -> sw_kernel::EffectFuture<'a, Dispatched> {
        Box::pin(async move {
            let Some(daemon) = self.daemon.get() else {
                return stopped();
            };
            let (capability, key) = match (CapabilityName::new(capability), IntentKey::new(key)) {
                (Ok(c), Ok(k)) => (c, k),
                (Err(e), _) => return failed(reason::SW_CONVERGE_ARGUMENTS.as_str(), e),
                (_, Err(e)) => return failed(reason::SW_CONVERGE_ARGUMENTS.as_str(), e),
            };
            let intent = Intent {
                principal: Principal::Daemon(daemon.info().id),
                delegation: None,
                parent: None,
                key,
                capability,
                arguments,
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            };
            let deadline = self.clock.now() + self.settle_timeout;
            let owner = match route {
                Route::Peer { daemon: peer } => Some(peer.clone()),
                // A machine another daemon owns goes to that daemon, by the catalogue.
                Route::Local => daemon.owner_of(&intent).await,
            };
            if let Some(owner) = owner {
                let carried = match daemon.carry(&owner, intent).await {
                    Ok(c) => c,
                    Err(e) => return from_core(e),
                };
                if let Some(done) = settled_wire(&carried.operation) {
                    return done;
                }
                let Some(id) = carried
                    .operation
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| id.parse::<OperationId>().ok())
                else {
                    return Dispatched::Failed {
                        reason: reason::SW_CONVERGE_HALTED.as_str().to_owned(),
                        message: format!("{owner} answered an Operation with no ID"),
                    };
                };
                return self.settle_remote(id, deadline).await;
            }
            match daemon.submit(intent).await {
                Ok(Submitted::Asked { operation, .. }) => Dispatched::AwaitingDecision {
                    operation: operation.to_string(),
                },
                Ok(submitted) => self.settle_local(submitted.operation(), deadline).await,
                Err(e) => from_core(e),
            }
        })
    }
}

/// The route `target` names among `peers` rows: an enrolled, active peer by its daemon ID,
/// display name or tailnet host; this daemon's own row is [`Route::Local`].
pub(crate) fn resolve_in(rows: &[Value], target: &str) -> Option<Route> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    for row in rows {
        let peer = row.get("current").unwrap_or(row);
        let text = |k: &str| peer.get(k).and_then(Value::as_str).unwrap_or_default();
        let host = text("address")
            .split([':', '.'])
            .next()
            .unwrap_or_default()
            .to_owned();
        let matches = [text("daemon"), text("display_name"), host.as_str()]
            .iter()
            .any(|n| !n.is_empty() && n.eq_ignore_ascii_case(target));
        if !matches {
            continue;
        }
        if peer.get("self").and_then(Value::as_bool) == Some(true) {
            return Some(Route::Local);
        }
        let revoked = peer.get("revoked_at").is_some_and(|v| !v.is_null());
        let quarantined = peer.get("quarantined").is_some_and(|v| !v.is_null());
        if revoked || quarantined || text("daemon").is_empty() {
            continue;
        }
        return Some(Route::Peer {
            daemon: text("daemon").to_owned(),
        });
    }
    None
}

fn settled(read: &OperationRead) -> Option<Dispatched> {
    let OperationState::Settled(terminal) = &read.record.state else {
        return None;
    };
    let result = read.journal.iter().rev().find_map(|e| match &e.body {
        Body::Result(r) => Some(r),
        _ => None,
    });
    let message = || {
        result
            .and_then(|r| r.error.as_ref().map(|e| e.message.clone()))
            .or_else(|| result.map(|r| r.summary.clone()))
            .unwrap_or_default()
    };
    Some(match terminal {
        Terminal::Succeeded => Dispatched::Succeeded {
            output: result.map_or(Value::Null, |r| Value::Object(r.output.clone())),
        },
        Terminal::Failed(r) | Terminal::Faulted(r) => Dispatched::Failed {
            reason: r.as_str().to_owned(),
            message: message(),
        },
        Terminal::Cancelled => Dispatched::Failed {
            reason: reason::SW_CONVERGE_HALTED.as_str().to_owned(),
            message: format!("cancelled: {}", message()),
        },
        Terminal::OutcomeUnknown => Dispatched::Transient {
            reason: reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str().to_owned(),
            message: format!("its outcome is unknown: {}", message()),
        },
    })
}

/// A wire Operation (the contract's `Operation`) that has settled, as its authority answered it.
pub(crate) fn settled_wire(op: &Value) -> Option<Dispatched> {
    let state = op.get("state").and_then(Value::as_str)?;
    let error = op
        .get("error")
        .or_else(|| op.pointer("/result/error"))
        .filter(|e| !e.is_null());
    let reason_of = |fallback: &str| {
        error
            .and_then(|e| e.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or(fallback)
            .to_owned()
    };
    let message = || {
        error
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or(state)
            .to_owned()
    };
    match state {
        "succeeded" => Some(Dispatched::Succeeded {
            output: op
                .pointer("/result/output")
                .or_else(|| op.get("output"))
                .cloned()
                .unwrap_or(Value::Null),
        }),
        "failed" | "faulted" | "cancelled" => Some(Dispatched::Failed {
            reason: reason_of(reason::SW_CONVERGE_HALTED.as_str()),
            message: message(),
        }),
        "outcome_unknown" => Some(Dispatched::Transient {
            reason: reason_of(reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str()),
            message: message(),
        }),
        "waiting" if op.get("ask").is_some_and(|a| !a.is_null()) => {
            Some(Dispatched::AwaitingDecision {
                operation: op
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            })
        }
        _ => None,
    }
}

/// A refusal from this daemon or the proxy: an owner it cannot reach is unreachable, a
/// retryable refusal transient, anything else a failure.
pub(crate) fn from_refusal(r: &Refusal) -> Dispatched {
    if r.code == Code::AuthorityUnavailable {
        return Dispatched::Unreachable {
            message: r.message.clone(),
        };
    }
    if r.retryable {
        return Dispatched::Transient {
            reason: r.reason.as_str().to_owned(),
            message: r.message.clone(),
        };
    }
    Dispatched::Failed {
        reason: r.reason.as_str().to_owned(),
        message: r.message.clone(),
    }
}

fn from_core(e: CoreError) -> Dispatched {
    match e {
        CoreError::Refused(r) => from_refusal(&r),
        CoreError::Failed { reason, message } => Dispatched::Transient { reason, message },
    }
}

fn failed(reason: &str, e: impl fmt::Display) -> Dispatched {
    Dispatched::Failed {
        reason: reason.to_owned(),
        message: e.to_string(),
    }
}

fn stopped() -> Dispatched {
    Dispatched::Transient {
        reason: reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str().to_owned(),
        message: "the daemon is not running".into(),
    }
}

/// A step that did not settle in time fails rather than retries: a retry would start a
/// second Operation beside one that may still be changing the target.
fn timed_out(operation: OperationId) -> Dispatched {
    Dispatched::Failed {
        reason: reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str().to_owned(),
        message: json!({"operation": operation.to_string(), "detail": "did not settle in time"})
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_kernel::{Code, Reason, Refusal};

    use super::*;

    #[test]
    fn peers_rows_resolve_by_daemon_display_name_or_tailnet_host() {
        let rows = vec![
            json!({"key": "dmn_me", "current": {"daemon": "dmn_me", "display_name": "ws-1", "self": true}}),
            json!({"key": "dmn_a", "current": {"daemon": "dmn_a", "display_name": "Studio", "address": "studio.tail1234.ts.net:7443"}}),
            json!({"key": "dmn_r", "current": {"daemon": "dmn_r", "display_name": "old", "revoked_at": "2026-12-01T00:00:00Z"}}),
            json!({"key": "quarantine:n:dmn_a", "current": {"daemon": "dmn_q", "display_name": "evil", "quarantined": {"presented": "x"}}}),
        ];
        assert_eq!(resolve_in(&rows, "ws-1"), Some(Route::Local));
        let peer = Some(Route::Peer {
            daemon: "dmn_a".into(),
        });
        assert_eq!(resolve_in(&rows, "dmn_a"), peer);
        assert_eq!(resolve_in(&rows, "studio"), peer);
        assert_eq!(resolve_in(&rows, "STUDIO"), peer);
        assert_eq!(
            resolve_in(&rows, "old"),
            None,
            "revoked peers are not routed"
        );
        assert_eq!(
            resolve_in(&rows, "evil"),
            None,
            "quarantined claims are not routed"
        );
        assert_eq!(resolve_in(&rows, ""), None);
    }

    #[test]
    fn wire_operations_and_refusals_map_to_dispatch_outcomes() {
        assert_eq!(
            settled_wire(
                &json!({"id": "op_1", "state": "succeeded", "result": {"output": {"upgraded": true}}})
            ),
            Some(Dispatched::Succeeded {
                output: json!({"upgraded": true})
            })
        );
        assert_eq!(
            settled_wire(
                &json!({"id": "op_1", "state": "failed", "error": {"reason": "SW_UPDATE_SIGNER_REVOKED", "message": "revoked"}})
            ),
            Some(Dispatched::Failed {
                reason: "SW_UPDATE_SIGNER_REVOKED".into(),
                message: "revoked".into()
            })
        );
        assert_eq!(
            settled_wire(&json!({"id": "op_1", "state": "running"})),
            None
        );
        assert!(matches!(
            settled_wire(&json!({"id": "op_1", "state": "waiting", "ask": {"prompt": "?"}})),
            Some(Dispatched::AwaitingDecision { .. })
        ));

        let mut offline = Refusal::new(
            Code::AuthorityUnavailable,
            Reason::new("SW_RELAY_OWNER_UNAVAILABLE"),
            "host.upgrade.v1 for dmn_a was not delivered",
        );
        offline.retryable = true;
        assert!(matches!(
            from_refusal(&offline),
            Dispatched::Unreachable { .. }
        ));
        let busy =
            Refusal::new(Code::BudgetExceeded, Reason::new("SW_DAEMON_BUSY"), "busy").retryable();
        assert!(matches!(from_refusal(&busy), Dispatched::Transient { .. }));
        let denied = Refusal::new(Code::Failed, Reason::new("SW_POLICY_DENIED"), "no");
        assert!(matches!(from_refusal(&denied), Dispatched::Failed { .. }));
    }
}
