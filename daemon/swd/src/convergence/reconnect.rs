//! Wake-on-reconnect: the daemon's lifetime runs [`run`], which follows the `daemon` View and
//! replays the targets `defer_offline` set aside ([`ConvergenceState::wake_reconnected`]) when
//! an enrolled peer that was not answering answers again. The deferred targets are on disk,
//! so a target deferred before a restart is replayed after it; every replay rechecks the
//! quarantine first.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::Clock;
use sw_core::Daemon;
use sw_kernel::{Budget, ViewRequest};

use super::peer_release::PeerReleasePublisher;
use super::{ConvergenceState, Woke};
use crate::updates::ConvergenceHooks;

/// Each peer's `reachable` in the `daemon` View, by daemon ID; this daemon's own row too.
pub(crate) fn reachability(rows: &[Value]) -> BTreeMap<String, bool> {
    rows.iter()
        .filter_map(|row| {
            let current = row.get("current").unwrap_or(row);
            let key = row
                .get("key")
                .or_else(|| current.get("daemon"))
                .and_then(Value::as_str)?;
            // The catalogue labels each owner's row beside `current`.
            let reachable = row
                .get("reachable")
                .or_else(|| current.get("reachable"))
                .and_then(Value::as_bool)?;
            Some((key.to_owned(), reachable))
        })
        .collect()
}

/// The daemons that answer in `now` and did not in `before`: an unknown one counts, so a peer
/// already answering when the watcher starts wakes what a previous start deferred.
pub(crate) fn reconnected(
    before: &BTreeMap<String, bool>,
    now: &BTreeMap<String, bool>,
) -> Vec<String> {
    now.iter()
        .filter(|(id, up)| **up && before.get(*id) != Some(&true))
        .map(|(id, _)| id.clone())
        .collect()
}

async fn daemon_rows(daemon: &Daemon) -> Vec<Value> {
    daemon
        .catalogue_view(ViewRequest {
            view: "daemon".into(),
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
        .await
        .map(|p| p.rows)
        .unwrap_or_default()
}

/// Replays every waiting target once: the executor resolves each to its owner and defers
/// again any that still does not answer.
pub(crate) async fn wake_waiting(hooks: &ConvergenceHooks, state: &ConvergenceState) {
    for target in state.waiting_targets() {
        let woke = state
            .wake_reconnected(hooks.executor.as_ref(), &hooks.quarantines, &target)
            .await;
        for (key, how) in woke {
            match how {
                Woke::Converged => {
                    tracing::info!(%key, "fleet.converge: a deferred target converged on reconnect");
                }
                Woke::StillDeferred(why) => {
                    tracing::info!(%key, %why, "fleet.converge: a deferred target stays deferred");
                }
                Woke::Quarantined(why) => {
                    tracing::warn!(%key, %why, "fleet.converge: a deferred target's release is quarantined; not replayed");
                }
            }
        }
    }
}

/// Poll cadence while a local detached activation or `update-state.json` apply is in flight.
const ACTIVATION_POLL_INTERVAL: SignedDuration = SignedDuration::from_secs(2);

async fn wait_until(target: Option<jiff::Timestamp>, clock: &Arc<dyn Clock>) {
    match target {
        Some(deadline) => {
            let remaining = deadline.duration_since(clock.now());
            if remaining > SignedDuration::ZERO {
                clock.sleep(remaining).await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Follows `daemon` until it stops, replaying deferred targets when a peer reconnects and
/// reconciling in-flight local activations so `PeerClaim` v2 advertises verified digests.
pub async fn run(hooks: ConvergenceHooks, daemon: Daemon, clock: Arc<dyn Clock>) {
    // Children a run left behind when the driver aborted it or the daemon stopped are
    // cancelled before anything else converges.
    let recovered = hooks.executor.recover().await;
    if !recovered.is_null() {
        tracing::info!(%recovered, "fleet.converge: recovered at start");
    }
    let peer_release = hooks.state.peer_release();
    if let Some(publisher) = &peer_release {
        publisher.publish();
    }
    let state = hooks.state.clone();
    let mut changes = daemon.feed().changes();
    let mut seen: BTreeMap<String, bool> = BTreeMap::new();
    // Persisted across feed wakeups so heavy feed traffic cannot starve activation settlement.
    let mut next_poll_at: Option<jiff::Timestamp> = None;
    loop {
        if !state.waiting_targets().is_empty() {
            let now = reachability(&daemon_rows(&daemon).await);
            let back = reconnected(&seen, &now);
            seen = now;
            if !back.is_empty() {
                tracing::info!(peers = ?back, "fleet.converge: peers reconnected; replaying deferred targets");
                wake_waiting(&hooks, &state).await;
            }
        }
        let poll_armed = hooks.executor.has_in_flight_activations()
            || peer_release
                .as_ref()
                .is_some_and(PeerReleasePublisher::has_in_progress_update_state);
        if poll_armed {
            next_poll_at.get_or_insert_with(|| {
                let now = clock.now();
                now.checked_add(ACTIVATION_POLL_INTERVAL).unwrap_or(now)
            });
        } else if next_poll_at.take().is_some() {
            // An in-progress apply/activation settled before the timer fired (e.g. a feed
            // wakeup arrived first): reconcile and publish the final verified state now so
            // `/hello` never stays stale until restart.
            let settled = hooks.executor.reconcile_activations_now();
            if settled.as_array().is_some_and(|rows| !rows.is_empty()) {
                tracing::info!(%settled, "fleet.converge: reconciled detached activation");
            }
            if let Some(publisher) = &peer_release {
                publisher.publish();
            }
        }
        // A run stopped before it returned (the driver aborted or cancelled it) queued its
        // halt: it is run here, under this daemon-owned task.
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() || daemon.feed().is_closed() {
                    break;
                }
            }
            () = state.halt_requested() => {
                state.run_pending_halts(hooks.executor.as_ref()).await;
            }
            () = wait_until(next_poll_at, &clock) => {
                next_poll_at = None;
                let settled = hooks.executor.reconcile_activations_now();
                if settled.as_array().is_some_and(|rows| !rows.is_empty()) {
                    tracing::info!(%settled, "fleet.converge: reconciled detached activation");
                }
                if let Some(publisher) = &peer_release {
                    publisher.publish();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_peer_that_answers_again_or_first_is_reconnected() {
        let before = reachability(&[
            json!({"key": "dmn_a", "current": {"reachable": false}}),
            json!({"key": "dmn_b", "current": {"reachable": true}}),
        ]);
        let now = reachability(&[
            json!({"key": "dmn_a", "current": {}, "reachable": true}),
            json!({"key": "dmn_b", "current": {"reachable": true}}),
            json!({"key": "dmn_c", "current": {"reachable": true}}),
            json!({"key": "dmn_d", "current": {"reachable": false}}),
            json!({"key": "dmn_e", "current": {}}),
        ]);
        assert_eq!(reconnected(&before, &now), vec!["dmn_a", "dmn_c"]);
        assert!(reconnected(&now, &now).is_empty());
    }
}
