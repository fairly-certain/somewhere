//! How the daemon's answers map to a step's settlement: a `peers` row to a [`Route`], a
//! settled Operation (here, or as its remote owner answered it) to a [`Dispatched`], and a
//! refusal to an unreachable owner, a transient failure or a failure that holds.

use std::fmt;

use serde_json::{Value, json};
use sw_core::{CoreError, OperationRead};
use sw_kernel::{Body, Code, OperationId, OperationState, Refusal, Terminal};

use super::{Dispatched, Route};
use crate::convergence::reason;

/// The route `target` names among `peers` rows: an enrolled, active peer by its daemon ID,
/// display name or tailnet host; this daemon's own row is [`Route::Local`].
pub(crate) fn resolve_in(rows: &[Value], target: &str) -> Option<Route> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    for row in rows {
        // The kernel's row keeps the peer under `current.peer`; `view_rows` unwraps
        // `current` leaving `{key, peer}`; a flat row is read as it is.
        let peer = row
            .pointer("/current/peer")
            .or_else(|| row.get("peer"))
            .or_else(|| row.get("current"))
            .unwrap_or(row);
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

/// The release digest and daemon epoch the `peers` row of `daemon` advertises.
pub(crate) fn peer_health(rows: &[Value], daemon: &str) -> Option<super::ports::PeerHealth> {
    let peer = rows
        .iter()
        .map(|row| {
            row.pointer("/current/peer")
                .or_else(|| row.get("peer"))
                .or_else(|| row.get("current"))
                .unwrap_or(row)
        })
        .find(|peer| peer.get("daemon").and_then(Value::as_str) == Some(daemon))?;
    let digest = peer
        .pointer("/release/manifest_digest")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let epoch = peer.get("epoch").and_then(Value::as_i64);
    Some(super::ports::PeerHealth { digest, epoch })
}

/// The manifest digest of the release the `peers` row of `daemon` advertises as running,
/// when it advertises one.
#[cfg(test)]
pub(crate) fn peer_release_digest(rows: &[Value], daemon: &str) -> Option<String> {
    peer_health(rows, daemon).and_then(|h| h.digest)
}

pub(crate) fn settled(read: &OperationRead) -> Option<Dispatched> {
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

/// The members of a wire `result` that are its envelope, not the capability's output: the
/// transport writes the output's own members flat beside them (`daemon/transport` mapping).
const RESULT_ENVELOPE: &[&str] = &[
    "state",
    "summary",
    "artifacts",
    "error",
    "last_entry",
    "sealed",
    "output_artifact",
    "diagnostic_artifact",
];

/// The output a wire Operation's `result` carries: its `output` member when it has one, else
/// the members the transport wrote flat beside the envelope; none when it carries nothing.
pub(crate) fn wire_output(op: &Value) -> Option<Value> {
    let result = op.get("result").filter(|r| !r.is_null());
    if let Some(output) = result
        .and_then(|r| r.get("output"))
        .or_else(|| op.get("output"))
        .filter(|o| !o.is_null())
    {
        return Some(output.clone());
    }
    let members: serde_json::Map<String, Value> = result
        .and_then(Value::as_object)?
        .iter()
        .filter(|(k, _)| !RESULT_ENVELOPE.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    (!members.is_empty()).then_some(Value::Object(members))
}

/// A wire Operation (the contract's `Operation`) that has settled, as its authority answered it.
/// A success carries the output its `result` holds ([`wire_output`]); an Operation waiting on a
/// person names its `interaction` (the transport's member), or an older `ask`.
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
    let waits_on_a_person = ["interaction", "ask"]
        .iter()
        .any(|k| op.get(*k).is_some_and(|a| !a.is_null()));
    match state {
        "succeeded" => Some(Dispatched::Succeeded {
            output: wire_output(op).unwrap_or(Value::Null),
        }),
        "failed" | "faulted" | "cancelled" => Some(Dispatched::Failed {
            reason: reason_of(reason::SW_CONVERGE_HALTED.as_str()),
            message: message(),
        }),
        "outcome_unknown" => Some(Dispatched::Transient {
            reason: reason_of(reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str()),
            message: message(),
        }),
        "waiting" if waits_on_a_person => Some(Dispatched::AwaitingDecision {
            operation: op
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        }),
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

pub(crate) fn from_core(e: CoreError) -> Dispatched {
    match e {
        CoreError::Refused(r) => from_refusal(&r),
        CoreError::Failed { reason, message } => Dispatched::Transient { reason, message },
    }
}

pub(crate) fn failed(reason: &str, e: impl fmt::Display) -> Dispatched {
    Dispatched::Failed {
        reason: reason.to_owned(),
        message: e.to_string(),
    }
}

pub(crate) fn stopped() -> Dispatched {
    Dispatched::Transient {
        reason: reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str().to_owned(),
        message: "the daemon is not running".into(),
    }
}

/// A step that did not settle in time fails rather than retries: a retry would start a
/// second Operation beside one that may still be changing the target. The dispatcher has
/// asked for it to be cancelled; `cancelled` says whether that was delivered.
pub(crate) fn timed_out(operation: OperationId, cancelled: bool) -> Dispatched {
    Dispatched::Failed {
        reason: reason::SW_CONVERGE_DISPATCH_TIMEOUT.as_str().to_owned(),
        message: json!({
            "operation": operation.to_string(),
            "detail": "did not settle in time",
            "cancel_requested": cancelled,
        })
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
            json!({"key": "dmn_k", "current": {"peer": {"daemon": "dmn_k", "display_name": "forge-k.fake.ts.net", "address": "forge-k.fake.ts.net"}}}),
        ];
        assert_eq!(
            resolve_in(&rows, "dmn_k"),
            Some(Route::Peer {
                daemon: "dmn_k".into()
            }),
            "a kernel row nests the peer under current.peer"
        );
        assert_eq!(
            resolve_in(&rows, "forge-k"),
            Some(Route::Peer {
                daemon: "dmn_k".into()
            })
        );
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

    /// The transport writes a success's output flat under `result` beside its envelope, and a
    /// wait on a person under `interaction` (daemon/transport/src/mapping.rs).
    #[test]
    fn the_transports_result_and_interaction_members_decode() {
        let flat = json!({
            "id": "op_1",
            "state": "succeeded",
            "result": {
                "summary": "Host upgraded.",
                "artifacts": [],
                "executor": "live",
                "manifest_digest": "sha256:11",
                "activation": "scheduled_detached"
            }
        });
        assert_eq!(
            settled_wire(&flat),
            Some(Dispatched::Succeeded {
                output: json!({"executor": "live", "manifest_digest": "sha256:11", "activation": "scheduled_detached"})
            })
        );
        assert_eq!(
            settled_wire(&json!({"id": "op_1", "state": "succeeded", "result": {"summary": "s"}})),
            Some(Dispatched::Succeeded {
                output: Value::Null
            }),
            "an envelope alone carries no output"
        );
        assert_eq!(
            settled_wire(&json!({
                "id": "op_2",
                "state": "waiting",
                "waiting": {"on": "interaction"},
                "interaction": {"kind": "approval", "prompt": "upgrade?"}
            })),
            Some(Dispatched::AwaitingDecision {
                operation: "op_2".into()
            })
        );
        assert_eq!(
            settled_wire(&json!({"id": "op_3", "state": "waiting", "waiting": {"on": "time"}})),
            None,
            "a wait on time is not a person's decision"
        );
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

    #[test]
    fn peer_release_digest_reads_unwrapped_peer_rows_from_view_rows() {
        let rows = vec![json!({
            "key": "dmn_b",
            "peer": {
                "daemon": "dmn_b",
                "display_name": "studio",
                "release": {"version": "v0.47.0", "manifest_digest": "sha256:abc"}
            }
        })];
        assert_eq!(
            resolve_in(&rows, "studio"),
            Some(Route::Peer {
                daemon: "dmn_b".into()
            })
        );
        assert_eq!(
            peer_release_digest(&rows, "dmn_b").as_deref(),
            Some("sha256:abc")
        );
    }
}
