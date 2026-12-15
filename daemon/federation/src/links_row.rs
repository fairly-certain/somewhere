//! `daemon` View row projection for peer links.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_kernel::Health;

use crate::link_state::{Link, SyncState};
use crate::peers::Peer;

#[cfg(test)]
pub(crate) fn row(
    peer: &Peer,
    link: &Link,
    replicated: Option<Timestamp>,
    now: Timestamp,
    draining: bool,
) -> Value {
    row_with_sync(peer, link, &SyncState::Current, replicated, now, draining)
}

/// One peer's `daemon` View row: its own row as its last exchange reported it, the owner's
/// freshness from its newest heartbeat, whether it answered the last exchange, `draining`
/// while it said a pre-sleep goodbye, active `sync_state`, and any structured failure reason.
pub(crate) fn row_with_sync(
    peer: &Peer,
    link: &Link,
    sync: &SyncState,
    replicated: Option<Timestamp>,
    now: Timestamp,
    draining: bool,
) -> Value {
    let last = link.last();
    let heartbeat = last.and_then(|a| a.heartbeat_at).max(replicated);
    let health = Health::of(heartbeat, now);
    let current = last.map(|a| {
        let mut current = json!({
            "daemon": peer.daemon,
            "epoch": a.epoch,
            "build": a.build,
            "protocol": {},
        });
        if let (Some((min, max)), Some(members)) = (a.api, current.as_object_mut()) {
            members.insert("api".into(), json!({"min": min, "max": max}));
        }
        current
    });
    let mut row = json!({
        "key": peer.daemon,
        "source": peer.daemon,
        "current": current,
        "previous": null,
        "changes": 0,
        "runs": u64::from(last.is_some()),
        "freshness": match health {
            Health::Current => "current",
            Health::Unknown => "unknown",
            Health::Stale | Health::Unavailable => "stale",
        },
        "owner": peer.daemon,
        "origin": peer.daemon,
        "owner_freshness": health.freshness(),
        "reachable": link.is_reachable(now),
        "revoked": matches!(link, Link::Revoked { .. }),
        "daemon_health": health.daemon_health(),
    });
    if let Some(members) = row.as_object_mut() {
        if let Some(answer) = last {
            members.insert("observed_at".into(), json!(answer.at));
            members.insert("received_at".into(), json!(answer.at));
        }
        if let Some(seen) = heartbeat {
            members.insert("last_seen".into(), json!(seen));
        }
        if draining {
            members.insert("draining".into(), json!(true));
        }
        if sync.is_active() {
            members.insert("sync_state".into(), json!(sync.label()));
        }
        if let Some((reason, error)) = link.failure() {
            members.insert("last_error".into(), json!(error));
            if let Some(reason) = reason {
                members.insert("last_error_reason".into(), json!(reason));
            }
        }
    }
    row
}
