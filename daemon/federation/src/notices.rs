//! Change notices (rust-r2.md, commit 19; `POST /v1/peers/changed`). An authority tells the
//! daemons that carried Operations here under their proxies that those Operations' journals
//! grew, so each reads this daemon at once instead of at its next exchange: an ask raised
//! here reaches the person's queue there within seconds, and a settlement wakes a waiting
//! composite there at once. The notice carries nothing; the carrying daemon replicates the
//! entries the usual way.
//!
//! The notices are bounded and coalesced, one explicit state per carrying daemon,
//! [`Notice`]: `Idle`, `Sending` one notice, or `SendingAgain`, when entries were appended
//! while one was in flight, which reduces to one more notice after it. At most
//! [`CONCURRENT`] notices are in flight at once, and each waits [`TIMEOUT`] at most. A
//! notice that fails is not retried: the next change sends another, and the carrying
//! daemon's own exchange reads the entries anyway.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sw_core::{Daemon, Follow};
use sw_kernel::{Body, CapabilityName, OperationId, Seq};
use tokio::sync::{Semaphore, watch};

use crate::Federation;
use crate::authority::Permit;

/// How long one notice may take.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// How many notices are in flight at once.
pub const CONCURRENT: usize = 4;
/// How many committed entries one read of the feed takes.
const BATCH: usize = 256;

/// Where the notices to one carrying daemon stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    Idle,
    Sending,
    SendingAgain,
}

impl Notice {
    /// A change to tell: send now when idle, else once more after the notice in flight.
    fn changed(self) -> (Notice, bool) {
        match self {
            Notice::Idle => (Notice::Sending, true),
            Notice::Sending | Notice::SendingAgain => (Notice::SendingAgain, false),
        }
    }

    /// A notice ended: send once more when a change came while it was in flight.
    fn sent(self) -> (Notice, bool) {
        match self {
            Notice::SendingAgain => (Notice::Sending, true),
            Notice::Idle | Notice::Sending => (Notice::Idle, false),
        }
    }
}

/// The Operations other daemons carried here that are still open, by the daemon that carried
/// each, and the notices to each of those daemons.
#[derive(Debug)]
pub struct Notices {
    watched: Mutex<BTreeMap<OperationId, String>>,
    state: Mutex<BTreeMap<String, Notice>>,
    slots: Arc<Semaphore>,
    sent: std::sync::atomic::AtomicUsize,
}

impl Default for Notices {
    fn default() -> Self {
        Self {
            watched: Mutex::default(),
            state: Mutex::default(),
            slots: Arc::new(Semaphore::new(CONCURRENT)),
            sent: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl Notices {
    /// `via` carried `operation` here: tell it when its journal grows.
    pub fn watch(&self, operation: OperationId, via: &str) {
        if let Ok(mut watched) = self.watched.lock() {
            watched.insert(operation, via.to_owned());
        }
    }

    /// How many notices were sent.
    pub fn sent(&self) -> usize {
        self.sent.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The daemon to tell about an entry of `operation`, forgetting the Operation once the
    /// entry settles it.
    fn whom(&self, operation: OperationId, settles: bool) -> Option<String> {
        let mut watched = self.watched.lock().ok()?;
        let via = watched.get(&operation).cloned()?;
        if settles {
            watched.remove(&operation);
        }
        Some(via)
    }

    /// Moves `daemon`'s notices by `step`, answering whether to send one now.
    fn step(&self, daemon: &str, step: fn(Notice) -> (Notice, bool)) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let now = state.get(daemon).copied().unwrap_or(Notice::Idle);
        let (next, send) = step(now);
        if next == Notice::Idle {
            state.remove(daemon);
        } else {
            state.insert(daemon.to_owned(), next);
        }
        send
    }
}

/// Sends `daemon` its notices until no change is left untold.
async fn send(federation: Arc<Federation>, daemon: String) {
    loop {
        let permit = federation.notices.slots.clone().acquire_owned().await;
        if let (Ok(node), Ok(me)) = (federation.node(), federation.daemon())
            && let Some(peer) = federation.links.peer(&daemon)
            && let Ok(address) = crate::sync::address_of(&peer)
        {
            let claim = me.info().id.to_string();
            if let Err(error) = node.client.changed(&address, &claim, TIMEOUT).await {
                tracing::debug!(%daemon, %error, "federation.notice was not delivered");
            }
            federation
                .notices
                .sent
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        drop(permit);
        if !federation.notices.step(&daemon, Notice::sent) {
            return;
        }
    }
}

/// Maximum tracked open non-heartbeat operations in `follow` before old entries clear.
const MAX_TRACKED_OPS: usize = 4096;

/// Decides whether `entry` is a non-heartbeat replicated View change that enrolled catalogues
/// should be notified about immediately (F37).
pub(crate) fn is_replicated_change(
    entry: &sw_kernel::Entry,
    replicated_caps: &BTreeSet<CapabilityName>,
    dynamic_pointers: &[String],
    tracked: &mut BTreeMap<OperationId, bool>,
) -> bool {
    match &entry.body {
        Body::Accepted(accepted) => {
            let matches = accepted.capability.as_str() != sw_kernel::HEARTBEAT
                && replicated_caps.contains(&accepted.capability);
            if tracked.len() >= MAX_TRACKED_OPS {
                tracked.clear();
            }
            tracked.insert(entry.operation, matches);
            false
        }
        Body::Result(result) => {
            if tracked.get(&entry.operation).copied().unwrap_or(false) {
                return true;
            }
            if !dynamic_pointers.is_empty() {
                let root = serde_json::Value::Object(result.output.clone());
                if dynamic_pointers.iter().any(|p| root.pointer(p).is_some()) {
                    if tracked.len() >= MAX_TRACKED_OPS {
                        tracked.clear();
                    }
                    tracked.insert(entry.operation, true);
                    return true;
                }
            }
            false
        }
        Body::Settled(_) => tracked.remove(&entry.operation).unwrap_or(false),
        _ => false,
    }
}

/// Follows this daemon's committed entries until `stop` turns true, and tells each daemon
/// that carried an Operation here when that Operation's journal grows, as well as enrolled
/// catalogues when a replicated catalogue View changes.
pub(crate) async fn follow(
    federation: Arc<Federation>,
    daemon: Daemon,
    mut stop: watch::Receiver<bool>,
) {
    if let Ok(carried) = daemon.carried_here().await {
        for (operation, via) in carried {
            federation.notices.watch(operation, &via.to_string());
        }
    }
    let permit = Permit::of(&daemon);
    let replicated_caps: BTreeSet<CapabilityName> = permit
        .capabilities
        .into_iter()
        .filter(|c| c.as_str() != sw_kernel::HEARTBEAT)
        .collect();
    let dynamic_pointers = permit.dynamic_pointers;
    let mut tracked_ops: BTreeMap<OperationId, bool> = BTreeMap::new();
    let feed = daemon.feed();
    let mut changes = feed.changes();
    let mut position = feed.newest().map_or(Seq::ZERO, |c| c.seq);
    let mut sends = tokio::task::JoinSet::new();
    loop {
        while sends.try_join_next().is_some() {}
        changes.borrow_and_update();
        match feed.after(position, BATCH, |_| true) {
            Follow::Entries { entries, .. } if !entries.is_empty() => {
                let mut notify_catalogues = false;
                for committed in entries {
                    position = committed.cursor.seq;
                    let settles = matches!(committed.entry.body, Body::Settled(_));
                    if let Some(via) = federation.notices.whom(committed.entry.operation, settles)
                        && federation.notices.step(&via, Notice::changed)
                    {
                        sends.spawn(send(federation.clone(), via));
                    }
                    if is_replicated_change(
                        &committed.entry,
                        &replicated_caps,
                        &dynamic_pointers,
                        &mut tracked_ops,
                    ) {
                        notify_catalogues = true;
                    }
                }
                if notify_catalogues {
                    for catalogue in federation.links.active_catalogues() {
                        if federation.notices.step(&catalogue, Notice::changed) {
                            sends.spawn(send(federation.clone(), catalogue));
                        }
                    }
                }
                continue;
            }
            Follow::Behind => {
                position = feed.newest().map_or(position, |c| c.seq);
                continue;
            }
            Follow::Entries { .. } => {}
        }
        if feed.is_closed() {
            return;
        }
        tokio::select! {
            Some(_) = sends.join_next(), if !sends.is_empty() => {}
            changed = changes.changed() => if changed.is_err() { return; },
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_while_a_notice_is_in_flight_reduce_to_one_more() {
        let notices = Notices::default();
        assert!(notices.step("b", Notice::changed));
        assert!(!notices.step("b", Notice::changed));
        assert!(!notices.step("b", Notice::changed));
        assert!(notices.step("b", Notice::sent));
        assert!(!notices.step("b", Notice::sent));
        assert!(notices.state.lock().unwrap().is_empty());
        let op: OperationId = "op_01M6P17C88ZSDZED5SGBPVX9AV".parse().unwrap();
        notices.watch(op, "dmn_b");
        assert_eq!(notices.whom(op, false).as_deref(), Some("dmn_b"));
        assert_eq!(notices.whom(op, true).as_deref(), Some("dmn_b"));
        assert_eq!(notices.whom(op, false), None);
    }
}
