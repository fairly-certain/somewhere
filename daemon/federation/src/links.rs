//! Exchanges with peers on the heartbeat's schedule (core-and-federation.md, "Replication":
//! "Heartbeats are recurring Operations ... stale after 45, unavailable after 120"). Each
//! daemon runs its own heartbeat, `kernel.daemon.heartbeat.v1`. Every 15 s with up to 5 s of
//! jitter, each enrolled peer has one exchange, which [`Exchange`] names: an authority is
//! replicated ([`crate::sync`]), and its heartbeat travels in replication like any other
//! entry; a peer that is not an authority has no log this daemon replicates, so its `hello`
//! is read with this daemon's claim and the answer carries its newest heartbeat.
//!
//! A peer's link is explicit, [`Link`]:
//!
//! - `Unheard` once the peer is enrolled here, until its first exchange settles;
//! - `Answered` when the last exchange answered, from the enrolled node, as the enrolled
//!   daemon, with its epoch, build and newest heartbeat;
//! - `Failing` when exchanges fail, counting them, keeping the last answer, and trying
//!   again after a capped exponential backoff, 1 s doubling to 120 s;
//! - `Revoked` once a person revoked it here: it is not reached.
//!
//! Whether the peer answers (`reachable`) and how old its newest heartbeat is
//! ([`Health`], the owner's freshness) are separate fields of its `daemon` View row, as the
//! design asks. At most four exchanges run at once.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use rand::RngExt as _;
use rand::rngs::StdRng;
use serde_json::{Value, json};
use sw_kernel::Health;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

use crate::Federation;
use crate::client::{GREETING_TIMEOUT, PeerError};
use crate::peers::Peer;

#[cfg(test)]
use crate::link_state::BACKOFF_CAP;
pub use crate::link_state::{Answer, Link, SyncState};
use crate::link_state::{CATCHUP_PAUSE, IDLE_JITTER_MS, INTERVAL};

/// Jitter on the greeting schedule.
const JITTER_MS: u64 = 5_000;
/// How many greetings run at once.
const CONCURRENT: usize = 4;

type StatusTag = (
    bool,
    bool,
    bool,
    Option<(Option<String>, String)>,
    SyncState,
);

fn status_tag(link: &Link, sync: &SyncState) -> StatusTag {
    let failure = link
        .failure()
        .map(|(reason, err)| (reason.map(str::to_owned), err.to_owned()));
    (
        matches!(link, Link::Answered(_)),
        matches!(
            link,
            Link::Failing {
                failures: 1,
                last: Some(_),
                ..
            }
        ),
        matches!(link, Link::Revoked { .. }),
        failure,
        sync.clone(),
    )
}

/// One enrolled peer as the greeter keeps it.
#[derive(Debug, Clone)]
struct Known {
    peer: Peer,
    link: Link,
    sync: SyncState,
    /// When the next exchange falls due; `None` means due now.
    due: Option<Timestamp>,
    /// When an enrolment or a revocation here last decided the link: the `peers` View may
    /// not show the decision for a moment, so a read of it within [`DECIDED`] leaves it.
    decided: Option<Timestamp>,
    /// Whether an exchange with the peer is in flight.
    turn: Turn,
}

/// Whether an exchange with a peer is in flight, and whether a trigger came while it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// No exchange is in flight: a trigger makes the next one due now.
    Idle,
    /// An exchange is in flight.
    Exchanging,
    /// A trigger came while one was in flight: one more follows it at once.
    ExchangingAgain,
}

/// How long a handler's decision outranks a read of the `peers` View that may predate it.
const DECIDED: SignedDuration = SignedDuration::from_secs(30);

impl Known {
    fn fresh(peer: &Peer, link: Link) -> Known {
        Known {
            peer: peer.clone(),
            link,
            sync: SyncState::Current,
            due: None,
            decided: None,
            turn: Turn::Idle,
        }
    }

    /// Whether a handler decided the link too recently for a View read to override it.
    fn pinned(&self, now: Timestamp) -> bool {
        self.decided
            .is_some_and(|d| now.duration_since(d) < DECIDED)
    }
}

/// Every enrolled peer's link.
#[derive(Debug)]
pub struct Links {
    known: Mutex<BTreeMap<String, Known>>,
    nudge: Notify,
    jitter: Mutex<StdRng>,
    /// Monotonic version bumped whenever peer membership or any peer's `(reachable, revoked)`
    /// status changes, so View caches validate link state in O(1).
    status_version: AtomicU64,
    /// Peers that said a pre-sleep goodbye, apart from their links ([`crate::presleep`]).
    pub(crate) drains: crate::presleep::DrainMarks,
}

impl Default for Links {
    fn default() -> Self {
        Self {
            known: Mutex::default(),
            nudge: Notify::new(),
            jitter: Mutex::new(rand::make_rng::<StdRng>()),
            status_version: AtomicU64::new(1),
            drains: crate::presleep::DrainMarks::default(),
        }
    }
}

impl Links {
    /// Monotonic version of peer `(reachable, revoked)` states.
    pub fn status_version(&self) -> u64 {
        self.status_version.load(Ordering::Acquire)
    }

    /// Number of peer exchanges currently in flight across all enrolled links.
    pub fn active_exchanges(&self) -> usize {
        self.known
            .lock()
            .map_or(0, |k| k.values().filter(|v| v.turn != Turn::Idle).count())
    }

    pub(crate) fn bump_status(&self) {
        self.status_version.fetch_add(1, Ordering::AcqRel);
    }

    /// An enrolment settled at `at`: greet the peer now, keeping what its link knew.
    pub fn know(&self, peer: &Peer, at: Timestamp) {
        if !peer.active_peer() {
            return;
        }
        if let Ok(mut known) = self.known.lock() {
            let link = match known.remove(&peer.daemon) {
                Some(Known {
                    link: Link::Revoked { last, .. },
                    ..
                }) => last.map_or(Link::Unheard, Link::Answered),
                Some(k) => k.link,
                None => Link::Unheard,
            };
            known.insert(
                peer.daemon.clone(),
                Known {
                    decided: Some(at),
                    ..Known::fresh(peer, link)
                },
            );
            self.bump_status();
        }
        self.nudge.notify_one();
    }

    /// Reaches `daemon` now rather than at its next exchange: an answer it gave to an
    /// Intent this daemon carried there, or its notice that such an Operation changed. An
    /// exchange already in flight is followed by one more.
    pub fn trigger(&self, daemon: &str) {
        if let Ok(mut known) = self.known.lock()
            && let Some(k) = known.get_mut(daemon)
            && !matches!(k.link, Link::Revoked { .. })
        {
            match k.turn {
                Turn::Idle => k.due = None,
                Turn::Exchanging | Turn::ExchangingAgain => k.turn = Turn::ExchangingAgain,
            }
        }
        self.nudge.notify_one();
    }

    /// Wakes every active enrolled peer out of backoff (e.g. after Tailscale reconnects or the
    /// host wakes from sleep) without dropping revocation or failure diagnostics.
    pub fn trigger_all(&self) {
        if let Ok(mut known) = self.known.lock() {
            for k in known.values_mut() {
                if matches!(k.link, Link::Revoked { .. }) {
                    continue;
                }
                match k.turn {
                    Turn::Idle => k.due = None,
                    Turn::Exchanging | Turn::ExchangingAgain => k.turn = Turn::ExchangingAgain,
                }
            }
        }
        self.nudge.notify_one();
    }

    /// Releases a peer's in-flight turn if its spawned exchange task aborted or panicked.
    fn release_turn(&self, daemon: &str) {
        if let Ok(mut known) = self.known.lock()
            && let Some(k) = known.get_mut(daemon)
        {
            k.turn = Turn::Idle;
            k.due = None;
        }
        self.nudge.notify_one();
    }

    /// Records an authenticated inbound exchange from `daemon` at `now`. For a catalogue-only
    /// peer (`Exchange::Greet`) that has already completed its initial hello, this satisfies
    /// liveness and reschedules the next outbound greeting so the two daemons do not exchange
    /// both a replication page and a separate hello every interval (F37).
    pub fn heard_from(&self, daemon: &str, now: Timestamp) {
        let Ok(mut known) = self.known.lock() else {
            return;
        };
        let Some(k) = known.get_mut(daemon) else {
            return;
        };
        if Exchange::of(&k.peer) != Exchange::Greet || k.turn != Turn::Idle {
            return;
        }
        // A draining peer is greeted at once instead: only its own answer clears the drain.
        if self.is_draining(daemon) {
            k.due = None;
            self.nudge.notify_one();
            return;
        }
        let Link::Answered(mut answer) = k.link.clone() else {
            return;
        };
        answer.at = now;
        answer.heartbeat_at = answer.heartbeat_at.max(Some(now));
        k.link = Link::Answered(answer);
        let jitter = self
            .jitter
            .lock()
            .map(|mut rng| rng.random_range(0..=IDLE_JITTER_MS))
            .unwrap_or_default();
        if let Some(pause) = k.link.pause_at(now, Duration::from_millis(jitter)) {
            let span = SignedDuration::try_from(pause).unwrap_or_default();
            k.due = now.checked_add(span).ok();
        }
    }

    /// Active enrolled peers with the `catalogue` role, for change-driven notices.
    pub fn active_catalogues(&self) -> Vec<String> {
        self.known
            .lock()
            .map(|known| {
                known
                    .values()
                    .filter(|k| {
                        k.peer.active_peer()
                            && !matches!(k.link, Link::Revoked { .. })
                            && k.peer.roles.contains(&crate::peers::Role::Catalogue)
                    })
                    .map(|k| k.peer.daemon.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A person revoked `daemon` here at `at`: it is not greeted again.
    pub fn forget(&self, daemon: &str, at: Timestamp) {
        if let Ok(mut known) = self.known.lock()
            && let Some(k) = known.get_mut(daemon)
            && !matches!(k.link, Link::Revoked { .. })
        {
            k.link = k.link.clone().revoked(at);
            k.decided = Some(at);
            self.bump_status();
        }
    }

    /// Takes the `peers` View's rows as the truth: every active peer is known, a revoked
    /// one is revoked, and a peer the View no longer holds is dropped, except a link an
    /// enrolment or a revocation decided so recently that the read may predate it.
    fn reconcile(&self, peers: &[Peer], now: Timestamp) {
        let Ok(mut known) = self.known.lock() else {
            return;
        };
        let mut status_changed = false;
        let before_len = known.len();
        known.retain(|daemon, k| {
            k.pinned(now)
                || peers
                    .iter()
                    .any(|p| p.daemon == *daemon && !p.this && p.quarantined.is_none())
        });
        if known.len() != before_len {
            status_changed = true;
        }
        for peer in peers.iter().filter(|p| !p.this && p.quarantined.is_none()) {
            if known.get(&peer.daemon).is_some_and(|k| k.pinned(now)) {
                continue;
            }
            match (peer.revoked_at, known.get_mut(&peer.daemon)) {
                (Some(at), Some(k)) => {
                    if !matches!(k.link, Link::Revoked { .. }) {
                        k.link = k.link.clone().revoked(at);
                        status_changed = true;
                    }
                    k.peer = peer.clone();
                }
                (Some(at), None) => {
                    known.insert(
                        peer.daemon.clone(),
                        Known::fresh(peer, Link::Unheard.revoked(at)),
                    );
                    status_changed = true;
                }
                (None, Some(k)) => {
                    if let Link::Revoked { last, .. } = &k.link {
                        k.link = last.clone().map_or(Link::Unheard, Link::Answered);
                        k.due = None;
                        status_changed = true;
                    }
                    k.peer = peer.clone();
                }
                (None, None) => {
                    known.insert(peer.daemon.clone(), Known::fresh(peer, Link::Unheard));
                    status_changed = true;
                }
            }
        }
        if status_changed {
            self.bump_status();
        }
    }

    /// Up to `limit` peers due a greeting at `now`, each then marked in flight.
    fn due_limited(&self, now: Timestamp, limit: usize) -> Vec<Peer> {
        if limit == 0 {
            return Vec::new();
        }
        let Ok(mut known) = self.known.lock() else {
            return Vec::new();
        };
        let mut due = Vec::new();
        for k in known.values_mut().filter(|k| {
            !matches!(k.link, Link::Revoked { .. })
                && k.turn == Turn::Idle
                && k.due.is_none_or(|d| d <= now)
        }) {
            k.turn = Turn::Exchanging;
            due.push(k.peer.clone());
            if due.len() >= limit {
                break;
            }
        }
        due
    }

    #[cfg(test)]
    fn due(&self, now: Timestamp) -> Vec<Peer> {
        self.due_limited(now, usize::MAX)
    }

    /// How long until the soonest idle exchange falls due at `now`, none while no peer is
    /// waiting for a timer.
    fn next_pause(&self, now: Timestamp) -> Option<Duration> {
        let known = self.known.lock().ok()?;
        let mut soonest: Option<Duration> = None;
        for k in known
            .values()
            .filter(|k| !matches!(k.link, Link::Revoked { .. }) && k.turn == Turn::Idle)
        {
            let wait = match k.due {
                None => Duration::ZERO,
                Some(due) => Duration::try_from(due.duration_since(now)).unwrap_or(Duration::ZERO),
            };
            soonest = Some(soonest.map_or(wait, |s| s.min(wait)));
        }
        soonest
    }

    /// Records an exchange with `daemon` at `now`.
    pub fn record(&self, daemon: &str, now: Timestamp, outcome: Result<Answer, String>) {
        self.record_outcome(
            daemon,
            now,
            outcome
                .map(|a| (a, SyncState::Current))
                .map_err(|e| (None, e)),
        );
    }

    /// Records an exchange with `daemon` at `now`, preserving structured failure reasons and
    /// active catch-up/snapshot progress.
    pub(crate) fn record_outcome(
        &self,
        daemon: &str,
        now: Timestamp,
        outcome: Result<(Answer, SyncState), (Option<String>, String)>,
    ) {
        let Ok(mut known) = self.known.lock() else {
            return;
        };
        let Some(k) = known.get_mut(daemon) else {
            return;
        };
        let before_status = status_tag(&k.link, &k.sync);
        if let Ok((answer, _)) = &outcome {
            self.observe_live_answer(daemon, answer);
        }
        match outcome {
            Ok((answer, sync)) => {
                k.link = k.link.clone().answered(answer);
                k.sync = sync;
            }
            Err((reason, error)) => {
                let prev_same = matches!(
                    &k.link,
                    Link::Failing {
                        reason: prev_reason,
                        error: prev_error,
                        ..
                    } if prev_reason == &reason && prev_error == &error
                );
                if prev_same {
                    tracing::debug!(%daemon, reason = ?reason, %error, "federation.exchange failed");
                } else {
                    tracing::warn!(%daemon, reason = ?reason, %error, "federation.exchange failed");
                }
                k.link = k.link.clone().failed_with_reason(now, reason, error);
                k.sync = SyncState::Current;
            }
        }
        if status_tag(&k.link, &k.sync) != before_status {
            self.bump_status();
        }
        if k.sync.is_active() && matches!(k.link, Link::Answered(_)) {
            let span = SignedDuration::try_from(CATCHUP_PAUSE).unwrap_or_default();
            k.due = now.checked_add(span).ok();
        } else {
            let jitter = self
                .jitter
                .lock()
                .map(|mut rng| rng.random_range(0..=JITTER_MS))
                .unwrap_or_default();
            let jitter = Duration::from_millis(jitter);
            if let Some(pause) = k.link.pause_at(now, jitter) {
                let span = SignedDuration::try_from(pause).unwrap_or_default();
                k.due = now.checked_add(span).ok();
            }
        }
        if std::mem::replace(&mut k.turn, Turn::Idle) == Turn::ExchangingAgain {
            k.due = None;
            self.nudge.notify_one();
        }
    }

    /// Every enrolled peer's replication sync state, by daemon ID.
    pub fn sync_states(&self) -> BTreeMap<String, SyncState> {
        self.known
            .lock()
            .map(|known| {
                known
                    .iter()
                    .map(|(d, k)| (d.clone(), k.sync.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The link of `daemon`, for tests and readiness.
    pub fn link(&self, daemon: &str) -> Option<Link> {
        self.known.lock().ok()?.get(daemon).map(|k| k.link.clone())
    }

    /// Every enrolled peer's link, by daemon ID.
    pub fn all(&self) -> BTreeMap<String, Link> {
        self.known
            .lock()
            .map(|known| {
                known
                    .iter()
                    .map(|(d, k)| (d.clone(), k.link.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The enrolled peer `daemon`, as the link knows it.
    pub fn peer(&self, daemon: &str) -> Option<Peer> {
        self.known.lock().ok()?.get(daemon).map(|k| k.peer.clone())
    }

    /// The `daemon` View's rows of every enrolled peer, as the contract's `CatalogueRow`,
    /// at `now`; `replicated` is the newest heartbeat a peer's replica holds, which stands
    /// until the first exchange after a restart answers.
    pub fn rows(
        &self,
        now: Timestamp,
        replicated: impl Fn(&str) -> Option<Timestamp>,
    ) -> Vec<Value> {
        let drains = self.draining_peers();
        let Ok(known) = self.known.lock() else {
            return Vec::new();
        };
        known
            .values()
            .map(|k| {
                let draining = drains.contains_key(&k.peer.daemon);
                row_with_sync(
                    &k.peer,
                    &k.link,
                    &k.sync,
                    replicated(&k.peer.daemon),
                    now,
                    draining,
                )
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn due_count_for_test(&self, now: Timestamp) -> usize {
        self.known
            .lock()
            .map(|known| {
                known
                    .values()
                    .filter(|k| {
                        !matches!(k.link, Link::Revoked { .. })
                            && k.turn == Turn::Idle
                            && k.due.is_none_or(|d| d <= now)
                    })
                    .count()
            })
            .unwrap_or(0)
    }
}

/// One exchange with a peer: what it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// An authority's log is replicated, its heartbeat among its entries.
    Replicate,
    /// A peer that is not an authority is greeted: its hello carries its heartbeat.
    Greet,
}

impl Exchange {
    pub fn of(peer: &Peer) -> Exchange {
        if peer.roles.contains(&crate::peers::Role::Authority) {
            Exchange::Replicate
        } else {
            Exchange::Greet
        }
    }
}

/// One peer's `daemon` View row: its own row as its last exchange reported it, the owner's
/// freshness from its newest heartbeat, whether it answered the last exchange, and
/// `draining` while it said a pre-sleep goodbye.
#[cfg(test)]
fn row(
    peer: &Peer,
    link: &Link,
    replicated: Option<Timestamp>,
    now: Timestamp,
    draining: bool,
) -> Value {
    row_with_sync(peer, link, &SyncState::Current, replicated, now, draining)
}

fn row_with_sync(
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

/// Reaches every enrolled peer on the schedule until `stop` turns true. Before each pass the
/// replicas of origins that are no longer enrolled authorities, or were revoked, are dropped.
/// Uses a persistent [`JoinSet`] so one slow or stalled peer never blocks healthy peers or
/// wake notifications.
pub(crate) async fn greet(federation: Arc<Federation>, mut stop: watch::Receiver<bool>) {
    let Ok(node) = federation.node().cloned() else {
        return;
    };
    federation.replicas.load();
    let mut last_peers_gen: Option<u64> = None;
    let mut last_evict = federation.now();
    let mut greetings: JoinSet<String> = JoinSet::new();
    let mut in_flight: BTreeMap<tokio::task::Id, String> = BTreeMap::new();
    loop {
        if let Ok((peers_gen, peers)) = crate::capabilities::peers_now_cached(&federation).await
            && last_peers_gen != Some(peers_gen)
        {
            last_peers_gen = Some(peers_gen);
            federation.links.reconcile(&peers, federation.now());
            let authorities = peers
                .iter()
                .filter(|p| p.active_peer() && Exchange::of(p) == Exchange::Replicate)
                .map(|p| p.daemon.clone())
                .collect();
            federation.replicas.prune(&authorities).await;
        }
        let now = federation.now();
        if now.duration_since(last_evict) >= SignedDuration::from_secs(60) {
            federation.view_cache.evict_idle(now);
            last_evict = now;
        }
        let slots = CONCURRENT.saturating_sub(greetings.len());
        let due = federation.links.due_limited(now, slots);
        for peer in due {
            let federation = federation.clone();
            let node = node.clone();
            let daemon_id = peer.daemon.clone();
            let handle = greetings.spawn(async move {
                let outcome = match Exchange::of(&peer) {
                    Exchange::Replicate => crate::sync::replicate(&federation, &node, &peer).await,
                    Exchange::Greet => greeting(&federation, &node, &peer)
                        .await
                        .map(|a| (a, SyncState::Current))
                        .map_err(|e| {
                            (
                                Some(
                                    crate::peers::reason::SW_PEER_UNREACHABLE
                                        .as_str()
                                        .to_owned(),
                                ),
                                e,
                            )
                        }),
                };
                let now = federation.now();
                federation.links.record_outcome(&peer.daemon, now, outcome);
                peer.daemon
            });
            in_flight.insert(handle.id(), daemon_id);
        }
        let pause = federation
            .links
            .next_pause(federation.now())
            .unwrap_or(INTERVAL);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the greeting loop waits for the next exchange on tokio's timer"
        )]
        let sleep = tokio::time::sleep(pause.max(Duration::from_millis(50)));
        tokio::select! {
            Some(joined) = greetings.join_next_with_id(), if !greetings.is_empty() => {
                match joined {
                    Ok((id, _)) => {
                        in_flight.remove(&id);
                    }
                    Err(err) => {
                        let id = err.id();
                        if let Some(daemon) = in_flight.remove(&id) {
                            tracing::warn!(%daemon, %err, "federation.exchange task ended abnormally");
                            federation.links.release_turn(&daemon);
                        }
                    }
                }
            }
            _ = sleep => {}
            _ = federation.links.nudge.notified() => {}
            _ = stop.wait_for(|s| *s) => {
                greetings.abort_all();
                return;
            }
        }
    }
}

/// One greeting of `peer`: its hello at its advertised endpoint, or its enrolled name,
/// answered by its enrolled node as the enrolled daemon.
async fn greeting(
    federation: &Federation,
    node: &crate::Node,
    peer: &Peer,
) -> Result<Answer, String> {
    let address = crate::sync::address_of(peer).map_err(|e| e.message)?;
    let own = federation
        .daemon()
        .map_err(|e| e.message)?
        .info()
        .id
        .to_string();
    let hello = node
        .client
        .hello(&address, Some(&own), GREETING_TIMEOUT)
        .await
        .map_err(|e: PeerError| e.to_string())?;
    if hello.identity.node != peer.node {
        return Err(format!(
            "{address} was answered by tailscale:{}, not the enrolled tailscale:{}",
            hello.identity.node, peer.node
        ));
    }
    if hello.claim.daemon.to_string() != peer.daemon {
        return Err(format!(
            "{address} answered as {}, not the enrolled {}",
            *hello.claim.daemon, peer.daemon
        ));
    }
    let meta = hello.meta();
    let _ = meta.hlc.as_ref().map(|h| federation.receive_hlc(h));
    Ok(Answer {
        at: federation.now(),
        epoch: hello.claim.epoch.get(),
        build: hello.claim.build,
        api: Some((hello.claim.api.min, hello.claim.api.max)),
        heartbeat_at: hello.claim.heartbeat_at,
        meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + s).unwrap()
    }

    fn answer(s: i64) -> Answer {
        Answer {
            at: at(s),
            epoch: 2,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: Some(at(s - 3)),
            meta: Default::default(),
        }
    }

    #[test]
    fn a_link_moves_by_its_greetings_and_backs_off_while_failing() {
        let link = Link::Unheard;
        assert_eq!(link.pause(Duration::ZERO), Some(Duration::ZERO));
        let link = link.answered(answer(10));
        assert_eq!(
            link.pause(Duration::from_secs(2)),
            Some(Duration::from_secs(17))
        );
        let link = link.failed(at(30), "timeout".into());
        assert!(matches!(
            &link,
            Link::Failing {
                failures: 1,
                last: Some(_),
                ..
            }
        ));
        assert_eq!(link.pause(Duration::ZERO), Some(Duration::from_secs(1)));
        let mut failing = link;
        for _ in 0..10 {
            failing = failing.failed(at(31), "timeout".into());
        }
        assert_eq!(failing.pause(Duration::ZERO), Some(BACKOFF_CAP));
        assert_eq!(failing.last(), Some(&answer(10)));
        let revoked = failing.revoked(at(40));
        assert_eq!(revoked.pause(Duration::ZERO), None);
        assert!(matches!(
            revoked.clone().failed(at(41), "x".into()),
            Link::Revoked { .. }
        ));
        assert!(matches!(revoked.answered(answer(50)), Link::Revoked { .. }));
    }

    #[test]
    fn reachability_and_heartbeat_age_are_separate_fields() {
        let peer = Peer {
            daemon: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".into(),
            epoch: 2,
            node: "nB".into(),
            login: None,
            tags: Vec::new(),
            roles: vec![crate::peers::Role::Authority],
            display_name: None,
            address: Some("b.example.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: crate::hrw::NodeRole::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };
        let unheard = row(&peer, &Link::Unheard, None, at(1), false);
        assert_eq!(unheard["current"], Value::Null);
        assert_eq!(unheard["owner_freshness"], "unknown");
        assert_eq!(unheard["reachable"], false);
        let answered = row(&peer, &Link::Answered(answer(10)), None, at(12), false);
        assert_eq!(answered["reachable"], true);
        assert_eq!(answered["daemon_health"], "ok");
        assert_eq!(answered["current"]["epoch"], 2);
        // It stopped answering a while ago: unreachable, its last heartbeat stale.
        let failing = Link::Answered(answer(10)).failed(at(20), "timeout".into());
        let stale = row(&peer, &failing, None, at(70), false);
        assert_eq!(
            (stale["reachable"].clone(), stale["owner_freshness"].clone()),
            (json!(false), json!("stale"))
        );
        assert_eq!(
            row(&peer, &failing, None, at(200), false)["daemon_health"],
            "unavailable"
        );
        let revoked = row(&peer, &failing.revoked(at(201)), None, at(202), false);
        assert_eq!(revoked["revoked"], true);
    }

    #[test]
    fn the_view_is_the_truth_for_who_is_greeted() {
        let links = Links::default();
        let mut peer = Peer {
            daemon: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".into(),
            epoch: 2,
            node: "nB".into(),
            login: None,
            tags: Vec::new(),
            roles: vec![crate::peers::Role::Authority],
            display_name: None,
            address: Some("b.example.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: crate::hrw::NodeRole::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };
        links.reconcile(std::slice::from_ref(&peer), at(1));
        assert_eq!(links.link(&peer.daemon), Some(Link::Unheard));
        assert_eq!(links.due(at(1)).len(), 1);
        peer.revoked_at = Some(at(5));
        links.reconcile(std::slice::from_ref(&peer), at(6));
        assert!(matches!(
            links.link(&peer.daemon),
            Some(Link::Revoked { .. })
        ));
        assert!(links.due(at(6)).is_empty());
        peer.revoked_at = None;
        links.reconcile(std::slice::from_ref(&peer), at(7));
        assert_eq!(links.link(&peer.daemon), Some(Link::Unheard));
        links.reconcile(&[], at(8));
        assert_eq!(links.link(&peer.daemon), None);
    }

    /// An enrolment's link survives a read of the View that predates the enrolment, and a
    /// revocation's survives one that still shows the peer enrolled.
    #[test]
    fn a_handlers_decision_outranks_an_older_read_of_the_view() {
        let links = Links::default();
        let peer = Peer {
            daemon: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".into(),
            epoch: 2,
            node: "nB".into(),
            login: None,
            tags: Vec::new(),
            roles: vec![crate::peers::Role::Authority],
            display_name: None,
            address: Some("b.example.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: crate::hrw::NodeRole::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };
        links.know(&peer, at(1));
        links.reconcile(&[], at(2));
        assert_eq!(links.link(&peer.daemon), Some(Link::Unheard));
        links.forget(&peer.daemon, at(5));
        links.reconcile(std::slice::from_ref(&peer), at(10));
        assert!(matches!(
            links.link(&peer.daemon),
            Some(Link::Revoked { .. })
        ));
        // Once DECIDED passes, the View's truth wins again.
        links.reconcile(std::slice::from_ref(&peer), at(40));
        assert_eq!(links.link(&peer.daemon), Some(Link::Unheard));
    }

    #[test]
    fn coyote_time_keeps_reachable_across_single_transient_failure_until_second_or_grace_elapses() {
        let peer = Peer {
            daemon: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".into(),
            epoch: 2,
            node: "nB".into(),
            login: None,
            tags: Vec::new(),
            roles: vec![crate::peers::Role::Authority],
            display_name: None,
            address: Some("b.example.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: crate::hrw::NodeRole::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };

        // Never-answered peer failing once is still unreachable (no coyote-time without prior Answer).
        let unheard_fail = Link::Unheard.failed(at(10), "refused".into());
        assert!(!unheard_fail.is_reachable(at(10)));
        assert_eq!(
            row(&peer, &unheard_fail, None, at(10), false)["reachable"],
            false
        );

        // Previously answered peer failing once stays reachable within the 10 s grace window.
        let one_fail = Link::Answered(answer(10)).failed(at(20), "blip".into());
        assert!(one_fail.is_reachable(at(20)));
        assert!(one_fail.is_reachable(at(29)));
        assert_eq!(
            row(&peer, &one_fail, None, at(25), false)["reachable"],
            true
        );

        // Once the 10 s grace window elapses, reachability flips false even with only 1 failure.
        assert!(!one_fail.is_reachable(at(30)));
        assert_eq!(
            row(&peer, &one_fail, None, at(30), false)["reachable"],
            false
        );

        // A second consecutive failure flips reachability false immediately, even within 10 s.
        let two_fails = one_fail.clone().failed(at(21), "still down".into());
        assert!(!two_fails.is_reachable(at(21)));
        assert_eq!(
            row(&peer, &two_fails, None, at(21), false)["reachable"],
            false
        );

        // A successful greeting clears the transient failure cleanly.
        let recovered = one_fail.answered(answer(22));
        assert!(recovered.is_reachable(at(40)));
    }

    #[test]
    fn a_draining_greet_peer_heard_from_is_greeted_again_not_refreshed() {
        let links = Links::default();
        let peer = Peer {
            daemon: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".into(),
            epoch: 2,
            node: "nB".into(),
            login: None,
            tags: Vec::new(),
            roles: vec![crate::peers::Role::Catalogue],
            display_name: None,
            address: Some("b.example.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: crate::hrw::NodeRole::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };
        links.know(&peer, at(0));
        let _ = links.due(at(0));
        links.record(&peer.daemon, at(10), Ok(answer(10)));
        assert_eq!(links.due_count_for_test(at(11)), 0);
        links.set_peer_draining(&peer.daemon, 2, None, at(10), None);

        // An inbound exchange neither refreshes the heartbeat nor clears the drain: it makes
        // the next greeting due at once, whose answer decides.
        links.heard_from(&peer.daemon, at(12));
        assert!(links.is_draining(&peer.daemon));
        assert_eq!(links.due_count_for_test(at(12)), 1);
        let last = links.link(&peer.daemon).unwrap().last().cloned().unwrap();
        assert_eq!(last.at, at(10));
    }

    #[test]
    fn failure_reason_change_and_sync_state_bump_status_and_surface_in_rows() {
        let links = Links::default();
        let peer = Peer {
            daemon: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".into(),
            epoch: 2,
            node: "nB".into(),
            login: None,
            tags: Vec::new(),
            roles: vec![crate::peers::Role::Authority],
            display_name: None,
            address: Some("b.example.ts.net".into()),
            endpoints: Vec::new(),
            build: None,
            this: false,
            enrolled_at: at(0),
            revoked_at: None,
            quarantined: None,
            node_role: crate::hrw::NodeRole::default(),
            account_scopes: Vec::new(),
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
        };
        links.know(&peer, at(0));

        // First failure sets status_version and surfaces last_error + last_error_reason.
        let v0 = links.status_version();
        let _ = links.due(at(0));
        links.record_outcome(
            &peer.daemon,
            at(1),
            Err((
                Some("SW_PEER_UNREACHABLE".into()),
                "connection refused".into(),
            )),
        );
        let v1 = links.status_version();
        assert!(v1 > v0);

        // Changing failure reason while still Failing MUST bump status_version so View cache updates.
        let _ = links.due(at(5));
        links.record_outcome(
            &peer.daemon,
            at(6),
            Err((
                Some("SW_REPLICA_GENERATION".into()),
                "entry below received epoch".into(),
            )),
        );
        let v2 = links.status_version();
        assert!(v2 > v1);

        let rows = links.rows(at(6), |_| None);
        assert_eq!(rows[0]["last_error_reason"], "SW_REPLICA_GENERATION");
        assert_eq!(rows[0]["last_error"], "entry below received epoch");

        // trigger_all wakes backed-off peers immediately.
        assert_eq!(links.due_count_for_test(at(6)), 0);
        links.trigger_all();
        assert_eq!(links.due_count_for_test(at(6)), 1);

        // CatchingUp state bumps status_version and schedules promptly (100ms, not 15s).
        let _ = links.due(at(6));
        links.record_outcome(
            &peer.daemon,
            at(7),
            Ok((
                answer(7),
                SyncState::CatchingUp {
                    through: 100,
                    last: 500,
                },
            )),
        );
        let v3 = links.status_version();
        assert!(v3 > v2);
        let pause = links.next_pause(at(7)).unwrap();
        assert!(
            pause <= Duration::from_secs(1),
            "expected prompt catchup pause, got {pause:?}"
        );
        let rows = links.rows(at(7), |_| None);
        assert_eq!(rows[0]["sync_state"], "catching_up");
    }
}
