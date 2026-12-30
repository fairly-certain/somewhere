//! Peer-epoch-scoped pre-sleep goodbyes (W3-07 Track B.2).
//!
//! A daemon about to suspend says goodbye: it records a `draining` lifecycle entry for itself
//! in the federation's [`crate::DeltaCrdt`] under the reserved key
//! `(`[`PEER_LIFECYCLE_SCOPE`]`, `[`PEER_SLEEP_KIND`]`, <daemon_id>)` and pushes it to every
//! enrolled peer, each within [`PRESLEEP_PUSH_TIMEOUT`] so suspend never waits on a silent
//! peer. On wake it records an `active` entry the same way.
//!
//! The entry's `provider_generation` is the daemon's epoch, so a restart at `epoch + 1`
//! outranks any goodbye from an older epoch whatever the clocks say, and both states keep
//! `tombstoned == false`, so within one epoch the newer HLC wins and sleep, wake and sleep
//! again converge under [`crate::DeltaCrdt::merge`]'s total order.
//!
//! A peer that hears a goodbye marks the sender draining in its [`Links`] (bumping
//! [`Links::status_version`]): the sender leaves HRW election and its providers leave
//! placement offers at once. The mark clears on the sender's `active` entry, or on a live
//! answer that is provably newer than the goodbye: a higher epoch, a newer HLC or a heartbeat
//! after it. An answer already in flight when the goodbye was said never clears it. A peer
//! that stops without a goodbye still drops out once its heartbeat is older than 45 s.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::Federation;
use crate::crdt::{RemoteResourceDelta, RemoteResourceKey, RemoteResourceState};
use crate::hlc::Hlc;
use crate::links::{Answer, Links};
use crate::wire::CrdtSyncRequest;

/// The reserved CRDT `account_scope` of peer lifecycle entries.
pub const PEER_LIFECYCLE_SCOPE: &str = "_sw_peer_lifecycle";
/// The reserved CRDT `provider_kind` of a peer's sleep and wake entry.
pub const PEER_SLEEP_KIND: &str = "peer_sleep";
/// A lifecycle entry's state once its daemon said a pre-sleep goodbye.
pub const STATE_DRAINING: &str = "draining";
/// A lifecycle entry's state once its daemon woke.
pub const STATE_ACTIVE: &str = "active";
/// How long a goodbye or wake push waits on any one peer.
pub const PRESLEEP_PUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// The View whose rows a draining owner withholds from placement offers.
pub(crate) const PROVIDERS_VIEW: &str = "providers";

/// Why a peer counts as draining: the epoch and HLC of its goodbye, since when, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDrainMark {
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    pub since: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What a pre-sleep goodbye did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresleepReport {
    pub daemon: String,
    pub epoch: u64,
    pub draining: bool,
    pub hlc: Option<Hlc>,
    pub peers_notified: usize,
    pub peers_failed: usize,
}

/// What a wake notice did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeReport {
    pub daemon: String,
    pub epoch: u64,
    pub draining: bool,
    pub hlc: Option<Hlc>,
    pub peers_notified: usize,
    pub peers_failed: usize,
}

/// The reserved CRDT key of `daemon`'s lifecycle entry.
pub fn lifecycle_key(daemon: &str) -> RemoteResourceKey {
    RemoteResourceKey::new(PEER_LIFECYCLE_SCOPE, PEER_SLEEP_KIND, daemon)
}

/// Whether `key` is a peer lifecycle entry's.
pub fn is_lifecycle_key(key: &RemoteResourceKey) -> bool {
    key.account_scope == PEER_LIFECYCLE_SCOPE && key.provider_kind == PEER_SLEEP_KIND
}

/// `daemon`'s lifecycle entry at `epoch` and `hlc`: `draining` with an optional `reason`,
/// or `active`, said at `at`.
pub fn lifecycle_delta(
    daemon: &str,
    epoch: u64,
    hlc: Hlc,
    draining: bool,
    reason: Option<&str>,
    at: Timestamp,
) -> RemoteResourceDelta {
    let mut metadata = BTreeMap::new();
    metadata.insert("draining".to_owned(), draining.to_string());
    metadata.insert("epoch".to_owned(), epoch.to_string());
    metadata.insert("at".to_owned(), at.to_string());
    if let Some(reason) = reason.filter(|_| draining) {
        metadata.insert("reason".to_owned(), reason.to_owned());
    }
    let state = if draining {
        STATE_DRAINING
    } else {
        STATE_ACTIVE
    };
    RemoteResourceDelta {
        key: lifecycle_key(daemon),
        state: RemoteResourceState {
            state: state.to_owned(),
            tombstoned: false,
            provider_generation: epoch,
            hlc,
            owner_daemon: Some(daemon.to_owned()),
            lease_until: None,
            reap_action: None,
            metadata,
        },
    }
}

/// Whether a draining owner's rows in `view` are labelled unreachable, so placement planning
/// treats its providers as unavailable before it suspends.
pub(crate) fn withholds_offers(draining: bool, view: &str) -> bool {
    draining && view == PROVIDERS_VIEW
}

/// An `(epoch, hlc)` order: `None` when the epochs match and either HLC is unknown.
fn cmp_stamp(a: (u64, Option<&Hlc>), b: (u64, Option<&Hlc>)) -> Option<Ordering> {
    match a.0.cmp(&b.0) {
        Ordering::Equal => match (a.1, b.1) {
            (Some(x), Some(y)) => Some(x.cmp(y)),
            _ => None,
        },
        other => Some(other),
    }
}

/// The newer of two `(epoch, hlc)` stamps.
fn max_stamp(a: (u64, Option<Hlc>), b: (u64, Option<Hlc>)) -> (u64, Option<Hlc>) {
    match a.0.cmp(&b.0) {
        Ordering::Greater => a,
        Ordering::Less => b,
        Ordering::Equal => (a.0, a.1.max(b.1)),
    }
}

/// One peer's drain: its current mark, the newest stamp a wake or live answer cleared, and
/// the highest ordered `(epoch, sequence)` announcement accepted under the same lock.
#[derive(Debug, Clone, Default)]
struct Drain {
    mark: Option<PeerDrainMark>,
    cleared: Option<(u64, Option<Hlc>)>,
    ordered: Option<(u64, u64)>,
}

impl Drain {
    fn max_epoch_floor(&self) -> Option<u64> {
        let mut floor = self.mark.as_ref().map(|m| m.epoch);
        if let Some((e, _)) = self.cleared {
            floor = Some(floor.map_or(e, |cur| cur.max(e)));
        }
        if let Some((e, _)) = self.ordered {
            floor = Some(floor.map_or(e, |cur| cur.max(e)));
        }
        floor
    }

    fn set(&mut self, mark: PeerDrainMark) -> bool {
        if self.ordered.is_some_and(|(ord_e, _)| mark.epoch <= ord_e) {
            return false;
        }
        let stamp = (mark.epoch, mark.hlc.as_ref());
        if let Some((epoch, hlc)) = &self.cleared
            && matches!(
                cmp_stamp(stamp, (*epoch, hlc.as_ref())),
                Some(Ordering::Less | Ordering::Equal)
            )
        {
            return false;
        }
        if let Some(current) = &self.mark
            && cmp_stamp(stamp, (current.epoch, current.hlc.as_ref())) != Some(Ordering::Greater)
        {
            return false;
        }
        self.mark = Some(mark);
        true
    }

    fn clear(&mut self, epoch: u64, hlc: Option<&Hlc>, force: bool) -> bool {
        if self.ordered.is_some_and(|(ord_e, _)| epoch <= ord_e) {
            return false;
        }
        let mut stamp = (epoch, hlc.cloned());
        let removed = match &self.mark {
            Some(m) => {
                let older = cmp_stamp((epoch, hlc), (m.epoch, m.hlc.as_ref()));
                if force || older != Some(Ordering::Less) {
                    stamp = max_stamp(stamp, (m.epoch, m.hlc.clone()));
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if removed {
            self.mark = None;
        }
        self.cleared = Some(match self.cleared.take() {
            Some(cleared) => max_stamp(cleared, stamp),
            None => stamp,
        });
        removed
    }

    /// Atomically checks both the unified epoch floor and the strict `(epoch, sequence)`
    /// watermark, then updates the drain mark and watermark in one lock acquisition.
    fn apply_ordered(
        &mut self,
        ann: &crate::lifecycle::PeerLifecycleAnnouncement,
    ) -> (bool, bool) {
        if self.max_epoch_floor().is_some_and(|floor| ann.epoch < floor) {
            return (false, false);
        }
        if self
            .ordered
            .is_some_and(|prev| (ann.epoch, ann.sequence) <= prev)
        {
            return (false, false);
        }
        self.ordered = Some((ann.epoch, ann.sequence));
        match ann.status {
            crate::lifecycle::PeerLifecycleStatus::Draining => {
                let mark = PeerDrainMark {
                    epoch: ann.epoch,
                    hlc: None,
                    since: ann.at,
                    reason: ann.reason.clone(),
                };
                let changed = self.mark.as_ref() != Some(&mark);
                self.mark = Some(mark);
                (true, changed)
            }
            crate::lifecycle::PeerLifecycleStatus::Active => {
                let removed = self.mark.take().is_some();
                self.cleared = Some(match self.cleared.take() {
                    Some(cleared) => max_stamp(cleared, (ann.epoch, None)),
                    None => (ann.epoch, None),
                });
                (true, removed)
            }
        }
    }

    /// Folds a live answer in: a draining answer marks; a newer non-draining one clears. An
    /// answer in flight when the goodbye was said (same epoch, no newer HLC, its heartbeat
    /// not after the goodbye) leaves the mark.
    fn observe(&mut self, answer: &Answer) -> bool {
        if self
            .ordered
            .is_some_and(|(ord_e, _)| answer.epoch <= ord_e)
        {
            return false;
        }
        if answer.meta.draining {
            return self.set(PeerDrainMark {
                epoch: answer.epoch,
                hlc: answer.meta.hlc.clone(),
                since: answer.at,
                reason: None,
            });
        }
        let Some(mark) = &self.mark else {
            return false;
        };
        let hlc_newer = matches!((&answer.meta.hlc, &mark.hlc), (Some(a), Some(m)) if a > m);
        let beat_newer = answer.heartbeat_at.is_some_and(|hb| hb > mark.since);
        let unstamped =
            answer.meta.hlc.is_none() && answer.heartbeat_at.is_none() && answer.at > mark.since;
        let newer = answer.epoch > mark.epoch
            || (answer.epoch == mark.epoch && (hlc_newer || beat_newer || unstamped));
        newer && self.clear(answer.epoch, answer.meta.hlc.as_ref(), true)
    }
}

/// Every peer's drain, kept beside [`Links`]'s link map under its own lock (taken after
/// the link map's, never before it).
#[derive(Debug, Default)]
pub(crate) struct DrainMarks(Mutex<BTreeMap<String, Drain>>);

impl DrainMarks {
    fn update(&self, daemon: &str, f: impl FnOnce(&mut Drain) -> bool) -> bool {
        self.0
            .lock()
            .map(|mut drains| f(drains.entry(daemon.to_owned()).or_default()))
            .unwrap_or(false)
    }

    fn apply_ordered(
        &self,
        daemon: &str,
        ann: &crate::lifecycle::PeerLifecycleAnnouncement,
    ) -> (bool, bool) {
        self.0
            .lock()
            .map(|mut drains| drains.entry(daemon.to_owned()).or_default().apply_ordered(ann))
            .unwrap_or((false, false))
    }

    fn mark(&self, daemon: &str) -> Option<PeerDrainMark> {
        self.0.lock().ok()?.get(daemon)?.mark.clone()
    }

    #[cfg(test)]
    pub(crate) fn highest_ordered(&self, daemon: &str) -> Option<(u64, u64)> {
        self.0.lock().ok()?.get(daemon)?.ordered
    }
}

/// This daemon's lifecycle settings: the epoch a standalone daemon (one without an open
/// kernel handle) claims, plus the monotonic outbound announcement sequence counter.
#[derive(Debug)]
pub(crate) struct Lifecycle {
    standalone_epoch: AtomicU64,
    next_sequence: AtomicU64,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            standalone_epoch: AtomicU64::new(1),
            next_sequence: AtomicU64::new(0),
        }
    }
}

impl Lifecycle {
    pub(crate) fn epoch(&self) -> u64 {
        self.standalone_epoch.load(AtomicOrdering::Acquire)
    }

    pub(crate) fn next_sequence(&self) -> u64 {
        self.next_sequence
            .fetch_add(1, AtomicOrdering::AcqRel)
            .saturating_add(1)
    }
}

impl Links {
    /// Marks `daemon` draining at `(epoch, hlc)` since `since`, unless a mark at least as new
    /// stands, a wake at least as new cleared it, or its link answered at a later epoch.
    pub fn set_peer_draining(
        &self,
        daemon: &str,
        epoch: u64,
        hlc: Option<Hlc>,
        since: Timestamp,
        reason: Option<String>,
    ) {
        let answered = self
            .link(daemon)
            .and_then(|link| link.last().map(|a| a.epoch));
        if answered.is_some_and(|answered| answered > epoch) {
            return;
        }
        let mark = PeerDrainMark {
            epoch,
            hlc,
            since,
            reason,
        };
        if self.drains.update(daemon, |d| d.set(mark)) {
            self.bump_status();
        }
    }

    /// Atomically checks epoch/sequence monotonicity and updates `daemon`'s drain mark under
    /// the single [`DrainMarks`] mutex. Returns `true` if the announcement was accepted.
    pub(crate) fn apply_lifecycle_announcement(
        &self,
        ann: &crate::lifecycle::PeerLifecycleAnnouncement,
    ) -> bool {
        let answered = self
            .link(&ann.daemon_id)
            .and_then(|link| link.last().map(|a| a.epoch));
        if answered.is_some_and(|answered| answered > ann.epoch) {
            return false;
        }
        let (accepted, status_changed) = self.drains.apply_ordered(&ann.daemon_id, ann);
        if status_changed {
            self.bump_status();
        }
        if accepted && ann.status == crate::lifecycle::PeerLifecycleStatus::Active {
            self.trigger(&ann.daemon_id);
        }
        accepted
    }

    /// Clears `daemon`'s drain when `(epoch, hlc)` is at least as new as its mark: a higher
    /// epoch, or the same epoch with an HLC no older than the goodbye's.
    pub fn clear_peer_draining(&self, daemon: &str, epoch: u64, hlc: Option<&Hlc>) {
        if self.drains.update(daemon, |d| d.clear(epoch, hlc, false)) {
            self.bump_status();
        }
    }

    /// Whether `daemon` said a pre-sleep goodbye that still stands.
    pub fn is_draining(&self, daemon: &str) -> bool {
        self.drains.mark(daemon).is_some()
    }

    /// `daemon`'s standing drain mark.
    pub fn drain_mark(&self, daemon: &str) -> Option<PeerDrainMark> {
        self.drains.mark(daemon)
    }

    /// Every peer whose pre-sleep goodbye still stands, with its mark.
    pub fn draining_peers(&self) -> BTreeMap<String, PeerDrainMark> {
        self.drains
            .0
            .lock()
            .map(|drains| {
                drains
                    .iter()
                    .filter_map(|(d, drain)| Some((d.clone(), drain.mark.clone()?)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Folds a live answer from `daemon` into its drain ([`Links::record`] calls it).
    pub(crate) fn observe_live_answer(&self, daemon: &str, answer: &Answer) {
        if self.drains.update(daemon, |d| d.observe(answer)) {
            self.bump_status();
        }
    }
}

/// Pushes to every target at once, each bounded by `limit`: how many answered and failed.
async fn fan_out<F, Fut>(targets: Vec<String>, limit: Duration, mut send: F) -> (usize, usize)
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let mut pushes = tokio::task::JoinSet::new();
    for target in targets {
        let push = send(target);
        pushes.spawn(async move { tokio::time::timeout(limit, push).await.unwrap_or(false) });
    }
    let (mut notified, mut failed) = (0, 0);
    while let Some(joined) = pushes.join_next().await {
        if joined.unwrap_or(false) {
            notified += 1;
        } else {
            failed += 1;
        }
    }
    (notified, failed)
}

impl Federation {
    /// This daemon's epoch: its open kernel handle's, or the standalone one.
    pub fn own_epoch(&self) -> u64 {
        self.daemon
            .get()
            .map_or_else(|| self.lifecycle.epoch(), |d| d.info().epoch.get())
    }

    /// Sets the epoch a standalone daemon claims, as a restart would advance it.
    pub fn set_standalone_epoch(&self, epoch: u64) {
        self.lifecycle
            .standalone_epoch
            .store(epoch, AtomicOrdering::Release);
    }

    /// Whether this daemon said a pre-sleep goodbye in its current epoch and has not woken.
    pub fn is_draining(&self) -> bool {
        let Some(own) = self.own_daemon_id() else {
            return false;
        };
        let epoch = self.own_epoch();
        self.crdt_state(&lifecycle_key(&own.to_string()))
            .is_some_and(|s| s.state == STATE_DRAINING && s.provider_generation == epoch)
    }

    /// Whether the peer `daemon` said a pre-sleep goodbye that still stands here.
    pub fn is_peer_draining(&self, daemon: &str) -> bool {
        self.links.is_draining(daemon)
    }

    /// Records this daemon's pre-sleep goodbye in its own CRDT and returns the delta.
    pub fn mark_draining(&self, reason: Option<&str>) -> Option<RemoteResourceDelta> {
        self.lifecycle_change(true, reason)
    }

    /// Records this daemon's wake in its own CRDT and returns the delta.
    pub fn mark_awake(&self) -> Option<RemoteResourceDelta> {
        self.lifecycle_change(false, None)
    }

    fn lifecycle_change(
        &self,
        draining: bool,
        reason: Option<&str>,
    ) -> Option<RemoteResourceDelta> {
        let own = self.own_daemon_id()?.to_string();
        let hlc = self.tick_hlc()?;
        let delta = lifecycle_delta(&own, self.own_epoch(), hlc, draining, reason, self.now());
        self.crdt_merge(&delta);
        Some(delta)
    }

    /// Says goodbye before the host sleeps: marks this daemon draining and pushes the entry
    /// to every enrolled peer over the tailnet, each within [`PRESLEEP_PUSH_TIMEOUT`].
    pub async fn broadcast_presleep_goodbye(&self, reason: Option<&str>) -> PresleepReport {
        let delta = self.mark_draining(reason);
        let pushed = self.push_lifecycle(delta.as_ref()).await;
        self.presleep_report(delta, pushed)
    }

    /// [`Self::broadcast_presleep_goodbye`] through `send`, which pushes the request to one
    /// target and says whether it answered: for transports other than the tailnet's.
    pub async fn broadcast_presleep_goodbye_with<F, Fut>(
        &self,
        reason: Option<&str>,
        targets: Vec<String>,
        mut send: F,
    ) -> PresleepReport
    where
        F: FnMut(String, CrdtSyncRequest) -> Fut,
        Fut: std::future::Future<Output = bool> + Send + 'static,
    {
        let delta = self.mark_draining(reason);
        let pushed = match &delta {
            Some(d) => {
                let request = self.lifecycle_request(d);
                fan_out(targets, PRESLEEP_PUSH_TIMEOUT, |t| send(t, request.clone())).await
            }
            None => (0, 0),
        };
        self.presleep_report(delta, pushed)
    }

    /// Says this daemon woke: marks it active, triggers peer exchanges immediately, and pushes
    /// the entry to every enrolled peer within [`PRESLEEP_PUSH_TIMEOUT`] each.
    pub async fn notify_wake(&self) -> WakeReport {
        let delta = self.mark_awake();
        self.trigger_all_presleep_targets();
        let pushed = self.push_lifecycle(delta.as_ref()).await;
        self.trigger_all_presleep_targets();
        let report = self.presleep_report(delta, pushed);
        WakeReport {
            daemon: report.daemon,
            epoch: report.epoch,
            draining: report.draining,
            hlc: report.hlc,
            peers_notified: report.peers_notified,
            peers_failed: report.peers_failed,
        }
    }

    fn presleep_report(
        &self,
        delta: Option<RemoteResourceDelta>,
        (peers_notified, peers_failed): (usize, usize),
    ) -> PresleepReport {
        PresleepReport {
            daemon: self
                .own_daemon_id()
                .map(|id| id.to_string())
                .unwrap_or_default(),
            epoch: self.own_epoch(),
            draining: self.is_draining(),
            hlc: delta.map(|d| d.state.hlc),
            peers_notified,
            peers_failed,
        }
    }

    fn lifecycle_request(&self, delta: &RemoteResourceDelta) -> CrdtSyncRequest {
        CrdtSyncRequest {
            digest: self.crdt_digest(),
            hlc: Some(delta.state.hlc.clone()),
            deltas: vec![delta.clone()],
            reconcile_scopes: Vec::new(),
        }
    }

    /// Triggers peer exchanges on wake and pushes `active` announcements over registered
    /// transports (or Tailscale fallback).
    pub(crate) fn trigger_all_presleep_targets(&self) {
        for (daemon, _) in self.presleep_targets() {
            self.links.trigger(&daemon);
        }
    }

    /// Folds every peer lifecycle entry among `deltas`, as now converged here, into the
    /// links. Only a daemon speaks for its own lifecycle: an entry whose HLC another daemon
    /// stamped is ignored, and so is this daemon's own.
    pub(crate) fn observe_lifecycle(&self, deltas: &[RemoteResourceDelta]) {
        let own = self.own_daemon_id().map(|id| id.to_string());
        for delta in deltas.iter().filter(|d| is_lifecycle_key(&d.key)) {
            let daemon = delta.key.external_id.as_str();
            if own.as_deref() == Some(daemon) {
                continue;
            }
            let Some(state) = self.crdt_state(&delta.key) else {
                continue;
            };
            if state.hlc.daemon_id != daemon {
                continue;
            }
            let epoch = state.provider_generation;
            if state.state == STATE_DRAINING {
                let since = state
                    .metadata
                    .get("at")
                    .and_then(|at| at.parse::<Timestamp>().ok())
                    .or_else(|| state.hlc.wall_timestamp())
                    .unwrap_or(Timestamp::UNIX_EPOCH);
                let reason = state.metadata.get("reason").cloned();
                let hlc = Some(state.hlc.clone());
                self.links
                    .set_peer_draining(daemon, epoch, hlc, since, reason);
            } else {
                self.links
                    .clear_peer_draining(daemon, epoch, Some(&state.hlc));
                self.links.trigger(daemon);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use jiff::SignedDuration;
    use serde_json::{Value, json};
    use sw_core::DaemonSlot;
    use sw_kernel::replica::ReplicaFold;
    use sw_kernel::{CapabilityName, DaemonId, Entry, FoldSpec, RegistryBuilder, ViewDecl};

    use super::*;
    use crate::crdt::{DeltaCrdt, exchange_crdt_in_memory, local_sync_router};
    use crate::hrw::{
        DEFAULT_LIVENESS_THRESHOLD, NodeRole, PeerCandidate, candidates_from_links,
        is_peer_eligible_for_placement, score_candidate,
    };
    use crate::links::Link;
    use crate::peers::{Peer, Role};
    use crate::replica::Replica;
    use crate::wire::{self, PeerHelloMeta};
    use crate::{Listener, Node};

    const SCOPE: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1";
    const READ: &str = "inventory.observe.v1";

    fn at(s: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + s).unwrap()
    }

    fn id(n: u128) -> DaemonId {
        DaemonId::from_parts(at(0), n)
    }

    fn decl(view: &str) -> ViewDecl {
        ViewDecl::new(
            FoldSpec {
                view: view.into(),
                key: "/name".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(READ).unwrap(),
            format!("/{view}"),
        )
    }

    fn decls() -> Vec<ViewDecl> {
        vec![decl(PROVIDERS_VIEW), decl("machines")]
    }

    fn node(n: u128, role: NodeRole, scopes: &[&str], now: Timestamp) -> Arc<Federation> {
        let fed = Arc::new(Federation::new(
            DaemonSlot::default(),
            None::<Node>,
            Listener::off(),
            None,
            decls(),
        ));
        fed.set_standalone_identity(id(n), now);
        fed.set_node_role(role);
        fed.set_account_scopes(scopes.iter().map(|s| (*s).to_owned()));
        fed
    }

    fn peer(daemon: &DaemonId) -> Peer {
        Peer {
            daemon: daemon.to_string(),
            epoch: 1,
            node: format!("n-{daemon}"),
            login: None,
            tags: Vec::new(),
            roles: vec![Role::Authority, Role::Catalogue],
            display_name: None,
            address: Some(format!("{daemon}.example.ts.net")),
            endpoints: Vec::new(),
            build: Some("dev".into()),
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: NodeRole::Laptop,
            account_scopes: vec![SCOPE.into()],
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        }
    }

    fn answer(
        epoch: u64,
        received: Timestamp,
        heartbeat: Option<Timestamp>,
        hlc: Option<Hlc>,
        draining: bool,
    ) -> Answer {
        Answer {
            at: received,
            epoch,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: heartbeat,
            meta: PeerHelloMeta {
                node_role: NodeRole::Laptop,
                account_scopes: vec![SCOPE.into()],
                hlc,
                draining,
            },
        }
    }

    fn op_id(n: usize) -> String {
        const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let mut suffix = *b"01M6G4SN3EDVQ0Q013B49P0000";
        let mut rest = n;
        for pos in (22..26).rev() {
            suffix[pos] = ALPHABET[rest % 32];
            rest /= 32;
        }
        format!("op_{}", std::str::from_utf8(&suffix).unwrap())
    }

    fn entry(seq: u64, op: &str, kind: &str, ts: Timestamp, members: Value) -> Entry {
        let mut value = json!({"seq": seq, "operation": op, "kind": kind, "at": ts.to_string()});
        if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
            out.extend(add.clone());
        }
        Entry::from_json(value).unwrap()
    }

    fn frame(origin: &str, capability: &str, entry: Entry) -> sw_contract::ReplicationFrame {
        wire::frame_from_entry(
            origin,
            1,
            &CapabilityName::new(capability).unwrap(),
            None,
            None,
            &entry,
        )
        .unwrap()
    }

    /// Gives `desktop` a replica of `origin` holding two providers and a machine, with
    /// `origin`'s newest heartbeat at `beat`.
    fn replicate_laptop(desktop: &Federation, origin: &str, beat: Timestamp) {
        let me = desktop.own_daemon_id().unwrap().to_string();
        let empty = ReplicaFold::new(decls());
        let registry = RegistryBuilder::new(1).build().unwrap();
        let op = op_id(1);
        let digest = format!("sha256:{}", "0".repeat(64));
        let result = json!({
            "state": "succeeded",
            "artifacts": [],
            "providers": [
                {"name": "laptop/docker", "kind": "docker", "health": "current"},
                {"name": "laptop/apple", "kind": "apple", "health": "current"},
            ],
            "machines": [{"name": "laptop/dev", "observed": "running"}],
        });
        let frames = vec![
            frame(
                origin,
                READ,
                entry(
                    1,
                    &op,
                    "accepted",
                    beat,
                    json!({
                        "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                        "principal": origin,
                        "key": "inventory-1",
                        "capability": READ,
                        "payload_digest": digest,
                    }),
                ),
            ),
            frame(
                origin,
                READ,
                entry(
                    2,
                    &op,
                    "intent",
                    beat,
                    json!({
                        "effect": "repeatable_read", "arguments": {}, "parent": null,
                    }),
                ),
            ),
            frame(
                origin,
                READ,
                entry(
                    3,
                    &op,
                    "effect_begun",
                    beat,
                    json!({
                        "provider": "fake", "worker": "w1", "restart": 0,
                    }),
                ),
            ),
            frame(origin, READ, entry(4, &op, "result", beat, result)),
        ];
        let blank = |seq: u64, views: Vec<sw_contract::ReplicaViewState>, frames| {
            sw_contract::ReplicationSnapshot {
                origin: wire::parse_contract_id(origin, "origin").unwrap(),
                epoch: wire::nonzero_u64(1, "epoch").unwrap(),
                build: "dev".into(),
                seq: wire::i64_of(seq),
                offset: 0,
                next: 0,
                total: 0,
                generations: Vec::new(),
                views,
                frames,
                artifacts: Vec::new(),
            }
        };
        let mut tmp = Replica::new(origin, empty.clone());
        tmp.snapshot(blank(0, Vec::new(), Vec::new()), &empty, &me, HEARTBEAT)
            .unwrap();
        let page = sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(origin, "origin").unwrap(),
            epoch: wire::nonzero_u64(1, "epoch").unwrap(),
            build: "dev".into(),
            after: 0,
            through: 4,
            last: 4,
            frames,
            artifacts: Vec::new(),
        };
        tmp.receive(&page, &registry, &me, HEARTBEAT).unwrap();
        let ok = json!({"state": "succeeded", "artifacts": []});
        let beat_frame = frame(origin, HEARTBEAT, entry(5, &op_id(9), "result", beat, ok));
        let wire_views = tmp
            .fold()
            .states()
            .iter()
            .map(|s| wire::view_state_to_wire(s).unwrap())
            .collect();
        let mut snap = blank(5, wire_views, vec![beat_frame]);
        snap.total = 2;
        desktop
            .replicas
            .apply_snapshot_for_test(origin, snap, &empty, &me, HEARTBEAT);
        assert_eq!(desktop.replicas.heartbeat_at(origin), Some(beat));
    }

    /// The labels of `origin`'s rows in `view` as `desktop`'s catalogue cache serves them.
    fn rows(desktop: &Federation, view: &str, now: Timestamp) -> Vec<Value> {
        let merged = desktop
            .view_cache
            .merged(&desktop.replicas, &desktop.links, view, now);
        merged.iter_rows().map(|r| r.value.clone()).collect()
    }

    struct Pair {
        laptop: Arc<Federation>,
        desktop: Arc<Federation>,
        l: String,
    }

    /// A laptop advertising `SCOPE` and a desktop advertising none, the desktop enrolled
    /// with the laptop, which answered at `now` and whose providers it replicates.
    fn pair(now: Timestamp) -> Pair {
        let laptop = node(1, NodeRole::Laptop, &[SCOPE], now);
        let desktop = node(2, NodeRole::Workstation, &[], now);
        let l = id(1).to_string();
        desktop.links.know(&peer(&id(1)), now);
        let hello = answer(1, now, Some(now), laptop.hlc_now(), false);
        desktop.links.record(&l, now, Ok(hello));
        replicate_laptop(&desktop, &l, now);
        Pair { laptop, desktop, l }
    }

    fn candidate(fed: &Federation, daemon: &str, now: Timestamp) -> PeerCandidate {
        fed.live_candidates(now, DEFAULT_LIVENESS_THRESHOLD)
            .into_iter()
            .find(|c| c.daemon_id.to_string() == daemon)
            .unwrap()
    }

    fn sleep_goodbye(p: &Pair, at_: Timestamp) -> RemoteResourceDelta {
        p.laptop.set_standalone_now(at_);
        p.desktop.set_standalone_now(at_);
        let goodbye = p.laptop.mark_draining(Some("lid closed")).unwrap();
        assert!(exchange_crdt_in_memory(&p.laptop, &p.desktop).converged);
        goodbye
    }

    #[tokio::test]
    async fn goodbye_marks_host_draining_and_withholds_placement_before_suspend() {
        let p = pair(at(100));
        let pre_goodbye_hlc = p.laptop.hlc_now();
        assert_eq!(p.desktop.elect_scope_primary(SCOPE, at(100)), Some(id(1)));
        let before = rows(&p.desktop, PROVIDERS_VIEW, at(100));
        assert_eq!(before.len(), 2);
        assert!(
            before
                .iter()
                .all(|r| r["reachable"] == true && r.get("draining").is_none())
        );
        assert!(!p.laptop.claim().await.unwrap().draining);
        let version = p.desktop.links.status_version();

        let goodbye = sleep_goodbye(&p, at(101));
        let state = &goodbye.state;
        assert_eq!(goodbye.key, lifecycle_key(&p.l));
        assert_eq!(
            (
                state.state.as_str(),
                state.tombstoned,
                state.provider_generation
            ),
            (STATE_DRAINING, false, 1)
        );
        assert_eq!(state.owner_daemon.as_deref(), Some(p.l.as_str()));
        assert_eq!(state.metadata["draining"], "true");
        assert_eq!(state.metadata["epoch"], "1");
        assert_eq!(state.metadata["reason"], "lid closed");
        assert_eq!(state.metadata["at"], at(101).to_string());

        // The laptop itself: draining, out of its own election, and its claim says so.
        assert!(p.laptop.is_draining());
        assert!(candidate(&p.laptop, &p.l, at(101)).draining);
        assert_eq!(p.laptop.elect_scope_primary(SCOPE, at(101)), None);
        assert!(p.laptop.claim().await.unwrap().draining);

        // The desktop: draining at once, out of HRW, out of placement and offers.
        assert!(p.desktop.is_peer_draining(&p.l));
        assert!(p.desktop.links.status_version() > version);
        let mark = p.desktop.links.drain_mark(&p.l).unwrap();
        assert_eq!((mark.epoch, mark.since), (1, at(101)));
        assert_eq!(mark.hlc.as_ref(), Some(&state.hlc));
        assert_eq!(mark.reason.as_deref(), Some("lid closed"));
        let seen = candidate(&p.desktop, &p.l, at(101));
        assert!(seen.healthy && seen.draining);
        assert_eq!(score_candidate(SCOPE, &seen), None);
        let linked = candidates_from_links(&p.desktop.links, at(101), DEFAULT_LIVENESS_THRESHOLD);
        assert!(linked.iter().all(|c| c.draining));
        assert_eq!(p.desktop.elect_scope_primary(SCOPE, at(101)), None);
        assert!(p.desktop.should_poll_scope(SCOPE, at(101), false));
        let draining = p.desktop.is_peer_draining(&p.l);
        let threshold = DEFAULT_LIVENESS_THRESHOLD;
        assert!(!is_peer_eligible_for_placement(
            Some(at(100)),
            true,
            draining,
            at(101),
            threshold
        ));
        let providers = rows(&p.desktop, PROVIDERS_VIEW, at(101));
        assert_eq!(providers.len(), 2);
        for row in &providers {
            assert_eq!(
                (&row["draining"], &row["reachable"]),
                (&json!(true), &json!(false))
            );
            assert_eq!(row["owner_freshness"], "current");
        }
        // Other Views keep the owner reachable, labelled draining.
        let machines = rows(&p.desktop, "machines", at(101));
        assert_eq!(
            (&machines[0]["draining"], &machines[0]["reachable"]),
            (&json!(true), &json!(true))
        );
        let daemon_rows = p.desktop.links.rows(at(101), |_| None);
        assert_eq!(daemon_rows[0]["draining"], true);

        // An answer already in flight when the goodbye was said leaves the mark.
        for beat in [at(99), at(101)] {
            let stale = answer(1, at(102), Some(beat), pre_goodbye_hlc.clone(), false);
            p.desktop.links.record(&p.l, at(102), Ok(stale));
            assert!(
                p.desktop.is_peer_draining(&p.l),
                "heartbeat {beat} cleared it"
            );
        }
        // Replaying the goodbye changes nothing.
        assert!(!p.desktop.crdt_merge(&goodbye));
        assert!(p.desktop.is_peer_draining(&p.l));
    }

    async fn post_sync(client: reqwest::Client, url: String, req: CrdtSyncRequest) -> bool {
        let Ok(body) = serde_json::to_vec(&req) else {
            return false;
        };
        let sent = client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await;
        sent.is_ok_and(|r| r.status().is_success())
    }

    #[tokio::test]
    async fn goodbye_reaches_a_peer_over_the_http_sync_route_and_counts_failures() {
        let p = pair(at(100));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = tokio::task::JoinSet::new();
        let app = local_sync_router(p.desktop.clone());
        server.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();
        let targets = vec![
            format!("http://{addr}/v1/peers/crdt/sync"),
            "http://127.0.0.1:9/v1/peers/crdt/sync".to_owned(),
        ];
        p.laptop.set_standalone_now(at(101));
        let report = p
            .laptop
            .broadcast_presleep_goodbye_with(Some("suspend"), targets.clone(), |url, req| {
                post_sync(client.clone(), url, req)
            })
            .await;
        assert_eq!((report.peers_notified, report.peers_failed), (1, 1));
        assert!(report.draining);
        assert_eq!((report.daemon.as_str(), report.epoch), (p.l.as_str(), 1));
        assert!(p.desktop.is_peer_draining(&p.l));
        assert_eq!(p.desktop.elect_scope_primary(SCOPE, at(101)), None);
        let providers = rows(&p.desktop, PROVIDERS_VIEW, at(101));
        assert!(
            providers
                .iter()
                .all(|r| r["draining"] == true && r["reachable"] == false)
        );

        // A wake over the same route restores the laptop.
        p.laptop.set_standalone_now(at(105));
        let woke = p.laptop.mark_awake().unwrap();
        let request = p.laptop.lifecycle_request(&woke);
        assert!(post_sync(client.clone(), targets[0].clone(), request).await);
        assert!(!p.desktop.is_peer_draining(&p.l));
        // Without a tailnet node the plain broadcast pushes to nobody and blocks on nothing.
        let wake = p.laptop.notify_wake().await;
        assert_eq!(
            (wake.peers_notified, wake.peers_failed, wake.draining),
            (0, 0, false)
        );
        server.abort_all();
    }

    #[tokio::test]
    async fn a_silent_peer_never_holds_the_goodbye_past_its_limit() {
        let limit = Duration::from_millis(50);
        let pushed = fan_out(vec!["up".into(), "silent".into()], limit, |t| async move {
            if t == "up" {
                return true;
            }
            std::future::pending::<bool>().await
        })
        .await;
        assert_eq!(pushed, (1, 1));
        assert_eq!(fan_out(Vec::new(), limit, |_| async { true }).await, (0, 0));
    }

    #[test]
    fn same_epoch_wake_clears_draining_and_restores_offers() {
        let p = pair(at(100));
        let goodbye = sleep_goodbye(&p, at(101));
        assert!(p.desktop.is_peer_draining(&p.l));
        let version = p.desktop.links.status_version();

        p.laptop.set_standalone_now(at(110));
        p.desktop.set_standalone_now(at(110));
        let wake = p.laptop.mark_awake().unwrap();
        assert!(wake.state.hlc > goodbye.state.hlc);
        assert_eq!(
            (
                wake.state.state.as_str(),
                wake.state.tombstoned,
                wake.state.provider_generation
            ),
            (STATE_ACTIVE, false, 1)
        );
        assert_eq!(wake.state.metadata["draining"], "false");
        assert!(!wake.state.metadata.contains_key("reason"));
        assert!(!p.laptop.is_draining());
        assert!(exchange_crdt_in_memory(&p.laptop, &p.desktop).converged);

        assert!(!p.desktop.is_peer_draining(&p.l));
        assert!(p.desktop.links.draining_peers().is_empty());
        assert!(p.desktop.links.status_version() > version);
        let seen = candidate(&p.desktop, &p.l, at(110));
        assert!(seen.healthy && !seen.draining);
        assert_eq!(p.desktop.elect_scope_primary(SCOPE, at(110)), Some(id(1)));
        let providers = rows(&p.desktop, PROVIDERS_VIEW, at(110));
        assert!(
            providers
                .iter()
                .all(|r| r["reachable"] == true && r.get("draining").is_none())
        );

        // Neither the stale goodbye nor a draining answer from before the wake marks it again.
        assert!(!p.desktop.crdt_merge(&goodbye));
        let late = answer(
            1,
            at(111),
            Some(at(101)),
            Some(goodbye.state.hlc.clone()),
            true,
        );
        p.desktop.links.record(&p.l, at(111), Ok(late));
        assert!(!p.desktop.is_peer_draining(&p.l));
        // A later goodbye in the same epoch does.
        p.laptop.set_standalone_now(at(120));
        p.laptop.mark_draining(None).unwrap();
        assert!(exchange_crdt_in_memory(&p.laptop, &p.desktop).converged);
        assert!(p.desktop.is_peer_draining(&p.l));
    }

    #[test]
    fn a_live_answer_newer_than_the_goodbye_clears_it_without_a_wake_delta() {
        let links = Links::default();
        let l = id(1).to_string();
        links.know(&peer(&id(1)), at(0));
        links.record(&l, at(10), Ok(answer(1, at(10), Some(at(10)), None, false)));
        let h = |ms: i64| Some(Hlc::from_timestamp(at(ms), l.clone()));
        let v0 = links.status_version();

        // Same epoch: a heartbeat after the goodbye clears it; one at or before does not.
        links.set_peer_draining(&l, 1, h(20), at(20), Some("sleep".into()));
        assert!(links.is_draining(&l) && links.status_version() > v0);
        for beat in [at(19), at(20)] {
            links.record(&l, at(25), Ok(answer(1, at(25), Some(beat), h(15), false)));
            assert!(links.is_draining(&l));
        }
        let v1 = links.status_version();
        links.record(
            &l,
            at(26),
            Ok(answer(1, at(26), Some(at(21)), h(15), false)),
        );
        assert!(!links.is_draining(&l) && links.status_version() > v1);

        // Same epoch: a newer HLC clears it even with an old heartbeat.
        links.set_peer_draining(&l, 1, h(30), at(30), None);
        assert!(links.is_draining(&l));
        links.record(&l, at(32), Ok(answer(1, at(32), Some(at(5)), h(31), false)));
        assert!(!links.is_draining(&l));

        // A higher epoch clears it, whatever its heartbeat and HLC say.
        links.set_peer_draining(&l, 1, h(40), at(40), None);
        assert!(links.is_draining(&l));
        links.record(&l, at(41), Ok(answer(2, at(41), Some(at(1)), h(1), false)));
        assert!(!links.is_draining(&l));
        // A goodbye from the older epoch no longer marks it.
        links.set_peer_draining(&l, 1, h(50), at(50), None);
        assert!(!links.is_draining(&l));

        // A draining answer marks it, and the daemon View row says so.
        links.record(&l, at(60), Ok(answer(2, at(60), Some(at(60)), h(60), true)));
        let mark = links.drain_mark(&l).unwrap();
        assert_eq!((mark.epoch, mark.since, mark.hlc), (2, at(60), h(60)));
        assert_eq!(links.rows(at(60), |_| None)[0]["draining"], true);

        // An explicit clear honours the goodbye's HLC.
        links.clear_peer_draining(&l, 2, h(59).as_ref());
        assert!(links.is_draining(&l));
        links.clear_peer_draining(&l, 2, h(60).as_ref());
        assert!(!links.is_draining(&l));
        assert!(links.rows(at(61), |_| None)[0].get("draining").is_none());
        assert!(matches!(links.link(&l), Some(Link::Answered(_))));
    }

    #[test]
    fn a_restart_at_the_next_epoch_outranks_an_older_goodbye_under_clock_skew() {
        let p = pair(at(100));
        let goodbye = sleep_goodbye(&p, at(101));
        assert!(p.desktop.is_peer_draining(&p.l));

        // The laptop restarts at epoch 2 with its clock five minutes behind.
        let skewed = at(101) - SignedDuration::from_secs(300);
        let restarted = node(1, NodeRole::Laptop, &[SCOPE], skewed);
        restarted.set_standalone_epoch(2);
        let wake = restarted.mark_awake().unwrap();
        assert!(wake.state.hlc < goodbye.state.hlc);
        assert_eq!(wake.state.provider_generation, 2);
        assert_eq!(wake.state.metadata["epoch"], "2");
        assert!(exchange_crdt_in_memory(&restarted, &p.desktop).converged);

        assert!(!p.desktop.is_peer_draining(&p.l));
        let state = p.desktop.crdt_state(&lifecycle_key(&p.l)).unwrap();
        assert_eq!(
            (state.state.as_str(), state.provider_generation),
            (STATE_ACTIVE, 2)
        );
        // The old goodbye came back to the restarted laptop, which is not draining.
        assert!(!restarted.is_draining());
        assert!(!restarted.crdt_merge(&goodbye));

        // Either order converges to the restart's wake.
        for order in [[&goodbye, &wake], [&wake, &goodbye]] {
            let mut crdt = DeltaCrdt::new();
            for d in order {
                crdt.merge(d);
            }
            assert_eq!(crdt.get(&lifecycle_key(&p.l)), Some(&wake.state));
        }
    }

    #[test]
    fn sleep_wake_sleep_in_one_epoch_converges_in_any_order() {
        let laptop = node(1, NodeRole::Laptop, &[SCOPE], at(100));
        let sleep = laptop.mark_draining(Some("first")).unwrap();
        laptop.set_standalone_now(at(110));
        let wake = laptop.mark_awake().unwrap();
        laptop.set_standalone_now(at(120));
        let again = laptop.mark_draining(Some("second")).unwrap();
        assert!(sleep.state.hlc < wake.state.hlc && wake.state.hlc < again.state.hlc);

        let key = lifecycle_key(&id(1).to_string());
        let all = [&sleep, &wake, &again];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut crdt = DeltaCrdt::new();
            for i in order {
                crdt.merge(all[i]);
                crdt.merge(all[i]);
            }
            assert_eq!(crdt.get(&key), Some(&again.state), "order {order:?}");
        }

        let desktop = node(2, NodeRole::Workstation, &[], at(120));
        let l = id(1).to_string();
        for d in [&again, &wake, &sleep] {
            desktop.crdt_merge(d);
        }
        let mark = desktop.links.drain_mark(&l).unwrap();
        assert_eq!(mark.hlc.as_ref(), Some(&again.state.hlc));
        assert_eq!(mark.reason.as_deref(), Some("second"));
    }

    #[test]
    fn only_a_daemon_speaks_for_its_own_lifecycle() {
        let desktop = node(2, NodeRole::Workstation, &[], at(100));
        let l = id(1).to_string();
        let forged = lifecycle_delta(
            &l,
            1,
            Hlc::from_timestamp(at(100), id(3).to_string()),
            true,
            None,
            at(100),
        );
        assert!(desktop.crdt_merge(&forged));
        assert!(!desktop.is_peer_draining(&l));
        // Its own entry, echoed back by a peer, never marks a peer either.
        let own = desktop.mark_draining(None).unwrap();
        assert!(desktop.links.draining_peers().is_empty());
        assert!(!desktop.crdt_merge(&own) && desktop.is_draining());
    }

    #[test]
    fn an_abrupt_stop_without_a_goodbye_still_converges_within_45_s() {
        let p = pair(at(100));
        let eligible = |age: i64| {
            is_peer_eligible_for_placement(
                Some(at(100)),
                true,
                p.desktop.is_peer_draining(&p.l),
                at(100 + age),
                DEFAULT_LIVENESS_THRESHOLD,
            )
        };
        let healthy = |age: i64| {
            candidates_from_links(&p.desktop.links, at(100 + age), DEFAULT_LIVENESS_THRESHOLD)
                .into_iter()
                .all(|c| c.healthy && !c.draining)
        };
        let freshness = |age: i64| {
            let rows = rows(&p.desktop, PROVIDERS_VIEW, at(100 + age));
            assert!(
                rows.iter()
                    .all(|r| r.get("draining").is_none() && r["reachable"] == true)
            );
            rows[0]["owner_freshness"].clone()
        };

        assert_eq!(DEFAULT_LIVENESS_THRESHOLD, sw_kernel::Health::STALE);
        assert!(eligible(45) && healthy(45));
        assert_eq!(p.desktop.elect_scope_primary(SCOPE, at(145)), Some(id(1)));
        assert!(!eligible(46) && !healthy(46));
        assert_eq!(p.desktop.elect_scope_primary(SCOPE, at(146)), None);
        // The providers View's owner freshness turns stale at the same 45 s mark.
        assert_eq!(freshness(44), "current");
        assert_eq!(freshness(45), "stale");
        assert_eq!(freshness(46), "stale");
        assert!(!p.desktop.is_peer_draining(&p.l));
    }

    #[test]
    fn hello_and_claim_carry_draining_only_when_set() {
        let mut claim = crate::peers::Claim {
            daemon: id(1).to_string(),
            epoch: 1,
            build: "dev".into(),
            display_name: None,
            endpoints: Vec::new(),
            heartbeat_at: None,
            node_role: NodeRole::default(),
            account_scopes: Vec::new(),
            hlc: None,
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
            draining: false,
        };
        let hello = |c: &crate::peers::Claim| {
            crate::peer_claim::build_hello_response(c, "peers", "rev", 7).unwrap()
        };
        let (quiet, additive) = hello(&claim);
        assert!(quiet.get("draining").is_none() && !additive);
        assert!(
            serde_json::to_value(&claim)
                .unwrap()
                .get("draining")
                .is_none()
        );
        claim.draining = true;
        let (loud, additive) = hello(&claim);
        assert!(loud["draining"] == true && additive);
        let meta: PeerHelloMeta = serde_json::from_value(loud).unwrap();
        assert!(meta.draining);
        let legacy: PeerHelloMeta = serde_json::from_value(json!({"node_role": "laptop"})).unwrap();
        assert!(!legacy.draining);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("draining")
                .is_none()
        );
    }
}
