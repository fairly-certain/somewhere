//! Peer-epoch-scoped pre-sleep goodbyes (ordered authenticated announcements over
//! `POST /v1/peers/lifecycle`).
//!
//! A daemon about to suspend says goodbye: it records itself draining for its current epoch
//! and pushes an ordered `(daemon_id, epoch, sequence, draining, reason)` announcement to
//! every enrolled peer, each within [`PRESLEEP_PUSH_TIMEOUT`] so suspend never waits on a
//! silent peer. On wake it records itself active and pushes an ordered `active` announcement
//! the same way.
//!
//! A peer that hears a goodbye marks the sender draining in its [`Links`] (bumping
//! [`Links::status_version`]): its providers leave placement offers at once. The mark clears
//! on the sender's ordered `active` announcement, or (when no ordered announcement at that
//! epoch exists) on a live answer provably newer than the goodbye (a higher epoch or a
//! heartbeat after it). A peer that stops without a goodbye still drops out once its
//! heartbeat is older than 45 s.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::Federation;
use crate::lifecycle::{PeerLifecycleAnnouncement, PeerLifecycleStatus};
use crate::links::{Answer, Links};

/// How long a goodbye or wake push waits on any one peer.
pub const PRESLEEP_PUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// The View whose rows a draining owner withholds from placement offers.
pub(crate) const PROVIDERS_VIEW: &str = "providers";

/// Why a peer counts as draining: the epoch of its goodbye, since when, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDrainMark {
    pub epoch: u64,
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
    pub peers_notified: usize,
    pub peers_failed: usize,
}

/// What a wake notice did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeReport {
    pub daemon: String,
    pub epoch: u64,
    pub draining: bool,
    pub peers_notified: usize,
    pub peers_failed: usize,
}

/// Whether a draining owner's rows in `view` are labelled unreachable, so placement planning
/// treats its providers as unavailable before it suspends.
pub(crate) fn withholds_offers(draining: bool, view: &str) -> bool {
    draining && view == PROVIDERS_VIEW
}

/// One peer's drain: its current mark, the newest `(epoch, at)` stamp a wake or live answer
/// cleared, and the highest ordered `(epoch, sequence)` announcement accepted under the same
/// lock.
#[derive(Debug, Clone, Default)]
struct Drain {
    mark: Option<PeerDrainMark>,
    cleared: Option<(u64, Timestamp)>,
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
        let stamp = (mark.epoch, mark.since);
        if self.cleared.is_some_and(|cleared| stamp <= cleared) {
            return false;
        }
        if self
            .mark
            .as_ref()
            .is_some_and(|current| stamp <= (current.epoch, current.since))
        {
            return false;
        }
        self.mark = Some(mark);
        true
    }

    fn clear(&mut self, epoch: u64, at: Timestamp, force: bool) -> bool {
        if self.ordered.is_some_and(|(ord_e, _)| epoch <= ord_e) {
            return false;
        }
        let mut stamp = (epoch, at);
        let removed = match &self.mark {
            Some(m) => {
                let older = stamp.cmp(&(m.epoch, m.since));
                if force || older != Ordering::Less {
                    stamp = stamp.max((m.epoch, m.since));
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
        self.cleared = Some(self.cleared.map_or(stamp, |cleared| cleared.max(stamp)));
        removed
    }

    /// Atomically checks both the unified epoch floor and the strict `(epoch, sequence)`
    /// watermark, then updates the drain mark and watermark in one lock acquisition.
    fn apply_ordered(&mut self, ann: &PeerLifecycleAnnouncement) -> (bool, bool) {
        if self
            .max_epoch_floor()
            .is_some_and(|floor| ann.epoch < floor)
        {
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
            PeerLifecycleStatus::Draining => {
                let mark = PeerDrainMark {
                    epoch: ann.epoch,
                    since: ann.at,
                    reason: ann.reason.clone(),
                };
                let changed = self.mark.as_ref() != Some(&mark);
                self.mark = Some(mark);
                (true, changed)
            }
            PeerLifecycleStatus::Active => {
                let removed = self.mark.take().is_some();
                let stamp = (ann.epoch, ann.at);
                self.cleared = Some(self.cleared.map_or(stamp, |cleared| cleared.max(stamp)));
                (true, removed)
            }
        }
    }

    /// Folds a live answer in: a draining answer marks; a newer non-draining one clears.
    ///
    /// When an ordered announcement stands at `answer.epoch`:
    /// - A strictly newer `lifecycle_seq` advances the atomic ordered watermark and applies
    ///   `answer.meta.draining` (reconciling a lost wake `Active` announcement).
    /// - A stale or duplicate `lifecycle_seq <= ord_seq` is ignored and never clears a drain.
    /// - An N-1 answer without `lifecycle_seq` clears a standing drain only when
    ///   `!answer.meta.draining && answer.at > mark.since`, and never overrides ordered state
    ///   with `draining == true`.
    fn observe(&mut self, answer: &Answer) -> bool {
        if let Some((ord_e, ord_seq)) = self.ordered {
            if answer.epoch < ord_e {
                return false;
            }
            if answer.epoch == ord_e {
                if let Some(seq) = answer.meta.lifecycle_seq {
                    if seq <= ord_seq {
                        return false;
                    }
                    self.ordered = Some((answer.epoch, seq));
                    if answer.meta.draining {
                        let mark = PeerDrainMark {
                            epoch: answer.epoch,
                            since: answer.at,
                            reason: None,
                        };
                        let changed = self.mark.as_ref() != Some(&mark);
                        self.mark = Some(mark);
                        return changed;
                    }
                    let removed = self.mark.take().is_some();
                    let stamp = (answer.epoch, answer.heartbeat_at.unwrap_or(answer.at));
                    self.cleared = Some(self.cleared.map_or(stamp, |cleared| cleared.max(stamp)));
                    return removed;
                }
                if answer.meta.draining {
                    return false;
                }
                let Some(mark) = &self.mark else {
                    return false;
                };
                if answer.at > mark.since {
                    self.mark = None;
                    let stamp = (answer.epoch, answer.at);
                    self.cleared = Some(self.cleared.map_or(stamp, |cleared| cleared.max(stamp)));
                    return true;
                }
                return false;
            }
        }
        if let Some(seq) = answer.meta.lifecycle_seq
            && seq > 0
            && self
                .max_epoch_floor()
                .is_none_or(|floor| answer.epoch >= floor)
            && self.ordered.is_none_or(|(ord_e, _)| answer.epoch > ord_e)
        {
            self.ordered = Some((answer.epoch, seq));
            if answer.meta.draining {
                let mark = PeerDrainMark {
                    epoch: answer.epoch,
                    since: answer.at,
                    reason: None,
                };
                let changed = self.mark.as_ref() != Some(&mark);
                self.mark = Some(mark);
                return changed;
            }
            let removed = self.mark.take().is_some();
            let stamp = (answer.epoch, answer.heartbeat_at.unwrap_or(answer.at));
            self.cleared = Some(self.cleared.map_or(stamp, |cleared| cleared.max(stamp)));
            return removed;
        }
        if answer.meta.draining {
            return self.set(PeerDrainMark {
                epoch: answer.epoch,
                since: answer.at,
                reason: None,
            });
        }
        let Some(mark) = &self.mark else {
            return false;
        };
        let beat_newer = answer.heartbeat_at.is_some_and(|hb| hb > mark.since);
        let unstamped = answer.heartbeat_at.is_none() && answer.at > mark.since;
        let newer =
            answer.epoch > mark.epoch || (answer.epoch == mark.epoch && (beat_newer || unstamped));
        newer && self.clear(answer.epoch, answer.heartbeat_at.unwrap_or(answer.at), true)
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

    fn apply_ordered(&self, daemon: &str, ann: &PeerLifecycleAnnouncement) -> (bool, bool) {
        self.0
            .lock()
            .map(|mut drains| {
                drains
                    .entry(daemon.to_owned())
                    .or_default()
                    .apply_ordered(ann)
            })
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

#[derive(Debug, Clone, Default)]
struct LocalDrainState {
    epoch: u64,
    draining: bool,
}

/// This daemon's lifecycle settings: the epoch a standalone daemon (one without an open
/// kernel handle) claims, its local draining flag scoped to an epoch, and the monotonic
/// outbound announcement sequence counter.
#[derive(Debug)]
pub(crate) struct Lifecycle {
    standalone_epoch: AtomicU64,
    next_sequence: AtomicU64,
    local: Mutex<LocalDrainState>,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            standalone_epoch: AtomicU64::new(1),
            next_sequence: AtomicU64::new(0),
            local: Mutex::default(),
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

    pub(crate) fn current_sequence(&self) -> Option<u64> {
        let seq = self.next_sequence.load(AtomicOrdering::Acquire);
        (seq > 0).then_some(seq)
    }

    fn set_local(&self, epoch: u64, draining: bool) {
        if let Ok(mut local) = self.local.lock() {
            local.epoch = epoch;
            local.draining = draining;
        }
    }

    fn is_draining(&self, epoch: u64) -> bool {
        self.local
            .lock()
            .is_ok_and(|local| local.draining && local.epoch == epoch)
    }
}

impl Links {
    /// Marks `daemon` draining at `epoch` since `since`, unless a mark at least as new stands,
    /// an ordered announcement at `epoch` or higher supersedes it, a wake at least as new
    /// cleared it, or its link answered at a later epoch.
    pub fn set_peer_draining(
        &self,
        daemon: &str,
        epoch: u64,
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
            since,
            reason,
        };
        if self.drains.update(daemon, |d| d.set(mark)) {
            self.bump_status();
        }
    }

    /// Atomically checks epoch/sequence monotonicity and updates `daemon`'s drain mark under
    /// the single [`DrainMarks`] mutex. Returns `true` if the announcement was accepted.
    pub(crate) fn apply_lifecycle_announcement(&self, ann: &PeerLifecycleAnnouncement) -> bool {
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
        if accepted && ann.status == PeerLifecycleStatus::Active {
            self.trigger(&ann.daemon_id);
        }
        accepted
    }

    /// Clears `daemon`'s drain when `(epoch, at)` is at least as new as its mark and no
    /// ordered announcement at `epoch` or higher supersedes it.
    pub fn clear_peer_draining(&self, daemon: &str, epoch: u64, at: Timestamp) {
        if self.drains.update(daemon, |d| d.clear(epoch, at, false)) {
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
        self.own_daemon_id().is_some() && self.lifecycle.is_draining(self.own_epoch())
    }

    /// Current ordered lifecycle announcement sequence for this daemon, if any transition
    /// has been emitted yet.
    pub fn lifecycle_seq(&self) -> Option<u64> {
        self.lifecycle.current_sequence()
    }

    /// Whether the peer `daemon` said a pre-sleep goodbye that still stands here.
    pub fn is_peer_draining(&self, daemon: &str) -> bool {
        self.links.is_draining(daemon)
    }

    /// Records this daemon's pre-sleep goodbye for its current epoch and builds the next
    /// ordered announcement.
    pub fn mark_draining(&self, reason: Option<&str>) -> Option<PeerLifecycleAnnouncement> {
        self.lifecycle_change(PeerLifecycleStatus::Draining, reason)
    }

    /// Records this daemon's wake for its current epoch and builds the next ordered
    /// announcement.
    pub fn mark_awake(&self) -> Option<PeerLifecycleAnnouncement> {
        self.lifecycle_change(PeerLifecycleStatus::Active, None)
    }

    fn lifecycle_change(
        &self,
        status: PeerLifecycleStatus,
        reason: Option<&str>,
    ) -> Option<PeerLifecycleAnnouncement> {
        let ann = self.next_lifecycle_announcement(status, reason)?;
        self.lifecycle
            .set_local(ann.epoch, status == PeerLifecycleStatus::Draining);
        Some(ann)
    }

    /// Says goodbye before the host sleeps: marks this daemon draining and pushes the ordered
    /// announcement to every enrolled peer over `POST /v1/peers/lifecycle`, each within
    /// [`PRESLEEP_PUSH_TIMEOUT`].
    pub async fn broadcast_presleep_goodbye(&self, reason: Option<&str>) -> PresleepReport {
        let ann = self.mark_draining(reason);
        let (peers_notified, peers_failed) = self.push_lifecycle(ann.as_ref()).await;
        PresleepReport {
            daemon: self
                .own_daemon_id()
                .map(|id| id.to_string())
                .unwrap_or_default(),
            epoch: self.own_epoch(),
            draining: self.is_draining(),
            peers_notified,
            peers_failed,
        }
    }

    /// Says this daemon woke: marks it active, triggers peer exchanges immediately, and pushes
    /// the ordered announcement to every enrolled peer over `POST /v1/peers/lifecycle` within
    /// [`PRESLEEP_PUSH_TIMEOUT`] each.
    pub async fn notify_wake(&self) -> WakeReport {
        let ann = self.mark_awake();
        self.trigger_all_presleep_targets();
        let (peers_notified, peers_failed) = self.push_lifecycle(ann.as_ref()).await;
        self.trigger_all_presleep_targets();
        WakeReport {
            daemon: self
                .own_daemon_id()
                .map(|id| id.to_string())
                .unwrap_or_default(),
            epoch: self.own_epoch(),
            draining: self.is_draining(),
            peers_notified,
            peers_failed,
        }
    }

    /// Triggers peer exchanges on wake so links recover promptly.
    pub(crate) fn trigger_all_presleep_targets(&self) {
        for (daemon, _) in self.presleep_targets() {
            self.links.trigger(&daemon);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use sw_core::DaemonSlot;
    use sw_kernel::replica::ReplicaFold;
    use sw_kernel::{CapabilityName, DaemonId, Entry, FoldSpec, RegistryBuilder, ViewDecl};

    use super::*;
    use crate::links::{DEFAULT_LIVENESS_THRESHOLD, Link, is_peer_live};
    use crate::peer_claim::NodeRole;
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
                draining,
                lifecycle_seq: None,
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
                    json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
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
                    json!({"provider": "fake", "worker": "w1", "restart": 0}),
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

    fn pair(now: Timestamp) -> Pair {
        let laptop = node(1, NodeRole::Laptop, &[SCOPE], now);
        let desktop = node(2, NodeRole::Workstation, &[], now);
        let l = id(1).to_string();
        desktop.links.know(&peer(&id(1)), now);
        let hello = answer(1, now, Some(now), false);
        desktop.links.record(&l, now, Ok(hello));
        replicate_laptop(&desktop, &l, now);
        Pair { laptop, desktop, l }
    }

    #[tokio::test]
    async fn goodbye_marks_host_draining_and_withholds_placement_before_suspend() {
        let p = pair(at(100));
        let before = rows(&p.desktop, PROVIDERS_VIEW, at(100));
        assert_eq!(before.len(), 2);
        assert!(
            before
                .iter()
                .all(|r| r["reachable"] == true && r.get("draining").is_none())
        );
        assert!(!p.laptop.claim().await.unwrap().draining);
        let version = p.desktop.links.status_version();

        p.laptop.set_standalone_now(at(101));
        let ann = p.laptop.mark_draining(Some("lid closed")).unwrap();
        assert_eq!(ann.status, PeerLifecycleStatus::Draining);
        assert_eq!(ann.epoch, 1);
        assert_eq!(ann.sequence, 1);
        assert_eq!(ann.reason.as_deref(), Some("lid closed"));
        assert!(p.laptop.is_draining());
        assert!(p.laptop.claim().await.unwrap().draining);

        assert!(p.desktop.apply_lifecycle_announcement(&p.l, &ann).unwrap());
        assert!(p.desktop.is_peer_draining(&p.l));
        assert!(p.desktop.links.status_version() > version);
        let mark = p.desktop.links.drain_mark(&p.l).unwrap();
        assert_eq!((mark.epoch, mark.since), (1, at(101)));
        assert_eq!(mark.reason.as_deref(), Some("lid closed"));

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

        // An answer in flight when the ordered goodbye stood leaves the mark.
        let mut stale = answer(1, at(102), Some(at(102)), false);
        stale.meta.lifecycle_seq = Some(ann.sequence);
        p.desktop.links.record(&p.l, at(102), Ok(stale));
        assert!(p.desktop.is_peer_draining(&p.l));
        // An N-1 answer without lifecycle_seq that arrived no later than mark.since also leaves it.
        let stale_legacy = answer(1, at(101), Some(at(101)), false);
        p.desktop.links.record(&p.l, at(101), Ok(stale_legacy));
        assert!(p.desktop.is_peer_draining(&p.l));
        // Replaying the goodbye changes nothing.
        assert!(!p.desktop.apply_lifecycle_announcement(&p.l, &ann).unwrap());
        assert!(p.desktop.is_peer_draining(&p.l));
    }

    #[test]
    fn same_epoch_wake_clears_draining_and_restores_offers() {
        let p = pair(at(100));
        p.laptop.set_standalone_now(at(101));
        let goodbye = p.laptop.mark_draining(Some("sleep")).unwrap();
        assert!(
            p.desktop
                .apply_lifecycle_announcement(&p.l, &goodbye)
                .unwrap()
        );
        assert!(p.desktop.is_peer_draining(&p.l));
        let version = p.desktop.links.status_version();

        p.laptop.set_standalone_now(at(110));
        let wake = p.laptop.mark_awake().unwrap();
        assert_eq!(wake.status, PeerLifecycleStatus::Active);
        assert_eq!(wake.sequence, goodbye.sequence + 1);
        assert!(!p.laptop.is_draining());
        assert!(p.desktop.apply_lifecycle_announcement(&p.l, &wake).unwrap());

        assert!(!p.desktop.is_peer_draining(&p.l));
        assert!(p.desktop.links.draining_peers().is_empty());
        assert!(p.desktop.links.status_version() > version);
        let providers = rows(&p.desktop, PROVIDERS_VIEW, at(110));
        assert!(
            providers
                .iter()
                .all(|r| r["reachable"] == true && r.get("draining").is_none())
        );

        // Neither the stale goodbye nor a draining answer at the same epoch marks it again.
        assert!(
            !p.desktop
                .apply_lifecycle_announcement(&p.l, &goodbye)
                .unwrap()
        );
        let late = answer(1, at(111), Some(at(101)), true);
        p.desktop.links.record(&p.l, at(111), Ok(late));
        assert!(!p.desktop.is_peer_draining(&p.l));

        // A later goodbye in the same epoch does.
        p.laptop.set_standalone_now(at(120));
        let again = p.laptop.mark_draining(None).unwrap();
        assert!(
            p.desktop
                .apply_lifecycle_announcement(&p.l, &again)
                .unwrap()
        );
        assert!(p.desktop.is_peer_draining(&p.l));
    }

    #[test]
    fn a_live_answer_newer_than_an_unordered_goodbye_clears_it() {
        let links = Links::default();
        let l = id(1).to_string();
        links.know(&peer(&id(1)), at(0));
        links.record(&l, at(10), Ok(answer(1, at(10), Some(at(10)), false)));
        let v0 = links.status_version();

        // Same epoch: a heartbeat after the goodbye clears it; one at or before does not.
        links.set_peer_draining(&l, 1, at(20), Some("sleep".into()));
        assert!(links.is_draining(&l) && links.status_version() > v0);
        for beat in [at(19), at(20)] {
            links.record(&l, at(25), Ok(answer(1, at(25), Some(beat), false)));
            assert!(links.is_draining(&l));
        }
        let v1 = links.status_version();
        links.record(&l, at(26), Ok(answer(1, at(26), Some(at(21)), false)));
        assert!(!links.is_draining(&l) && links.status_version() > v1);

        // A higher epoch clears it, whatever its heartbeat says.
        links.set_peer_draining(&l, 1, at(40), None);
        assert!(links.is_draining(&l));
        links.record(&l, at(41), Ok(answer(2, at(41), Some(at(1)), false)));
        assert!(!links.is_draining(&l));
        // A goodbye from the older epoch no longer marks it.
        links.set_peer_draining(&l, 1, at(50), None);
        assert!(!links.is_draining(&l));

        // A draining answer marks it, and the daemon View row says so.
        links.record(&l, at(60), Ok(answer(2, at(60), Some(at(60)), true)));
        let mark = links.drain_mark(&l).unwrap();
        assert_eq!((mark.epoch, mark.since), (2, at(60)));
        assert_eq!(links.rows(at(60), |_| None)[0]["draining"], true);

        // An explicit clear honours the goodbye's timestamp.
        links.clear_peer_draining(&l, 2, at(59));
        assert!(links.is_draining(&l));
        links.clear_peer_draining(&l, 2, at(60));
        assert!(!links.is_draining(&l));
        assert!(links.rows(at(61), |_| None)[0].get("draining").is_none());
        assert!(matches!(links.link(&l), Some(Link::Answered(_))));
    }

    #[test]
    fn an_abrupt_stop_without_a_goodbye_still_converges_within_45_s() {
        let p = pair(at(100));
        let freshness = |age: i64| {
            let rows = rows(&p.desktop, PROVIDERS_VIEW, at(100 + age));
            assert!(
                rows.iter()
                    .all(|r| r.get("draining").is_none() && r["reachable"] == true)
            );
            rows[0]["owner_freshness"].clone()
        };

        assert_eq!(DEFAULT_LIVENESS_THRESHOLD, sw_kernel::Health::STALE);
        assert!(is_peer_live(
            Some(at(100)),
            true,
            at(145),
            DEFAULT_LIVENESS_THRESHOLD
        ));
        assert!(!is_peer_live(
            Some(at(100)),
            true,
            at(146),
            DEFAULT_LIVENESS_THRESHOLD
        ));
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
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
            draining: false,
            lifecycle_seq: None,
        };
        let hello = |c: &crate::peers::Claim| {
            crate::peer_claim::build_hello_response(c, "peers", "rev", 7).unwrap()
        };
        let (quiet, additive) = hello(&claim);
        assert!(
            quiet.get("draining").is_none() && quiet.get("lifecycle_seq").is_none() && !additive
        );
        assert!(
            serde_json::to_value(&claim)
                .unwrap()
                .get("draining")
                .is_none()
        );
        claim.draining = true;
        claim.lifecycle_seq = Some(3);
        let (loud, additive) = hello(&claim);
        assert!(loud["draining"] == true && loud["lifecycle_seq"] == 3 && additive);
        let meta: PeerHelloMeta = serde_json::from_value(loud).unwrap();
        assert!(meta.draining);
        assert_eq!(meta.lifecycle_seq, Some(3));
        let legacy: PeerHelloMeta = serde_json::from_value(json!({"node_role": "laptop"})).unwrap();
        assert!(!legacy.draining);
        assert_eq!(legacy.lifecycle_seq, None);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("draining")
                .is_none()
        );
    }
}
