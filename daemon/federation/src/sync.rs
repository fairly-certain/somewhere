//! Replication on the catalogue's side (core-and-federation.md, "Replication" and "Heartbeats
//! and partitions"): every authority this daemon enrolled is replicated on the heartbeat's
//! schedule, which [`crate::links`] keeps, and an exchange reads its pages until it has
//! caught up. The replicas live in memory, where the catalogue Views read them, and in the
//! replicas' store, which a page's changes are written to once the exchange ends.
//!
//! An exchange that fails is a partition until one succeeds: the replica keeps every row
//! with its age, and nothing is deleted or taken for it. An authority that is revoked or no
//! longer enrolled as an authority is dropped at the next pass, and its rows leave the
//! catalogue Views then; until that pass they are labelled revoked.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jiff::{SignedDuration, Timestamp};
use sw_kernel::ViewDecl;
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{Code, EffectError};

use crate::catalogue;
use crate::client::PeerError;
use crate::link_state::SyncState;
use crate::links::Answer;
use crate::peers::{Peer, failed};
use crate::replica::{Ask, Position, Replica, reason};
use crate::store;
pub(crate) use crate::sync_endpoints::address_of;
use crate::sync_endpoints::{
    PeerEndpoints, addresses_of, check_peer_identity, fetch_page_with_fallback,
    fetch_snapshot_with_fallback, peer_error_to_effect, unreachable,
};
use crate::{Federation, Node};

/// A page's byte budget as a catalogue asks for it.
pub const BYTES: usize = 256 << 10;
/// The most requests one exchange makes, so one authority with a long log cannot hold its
/// probe; the next pass reads on.
const REQUESTS: usize = 64;
/// Backlog threshold (in log sequence positions) above which a catching-up replica switches
/// once per exchange to a bounded snapshot instead of replaying tens of thousands of pages.
pub(crate) const LARGE_LAG_RESNAPSHOT_THRESHOLD: u64 = 65_536;
/// Maximum elapsed clock time spent in one exchange turn before yielding and rescheduling.
const EXCHANGE_TURN_BUDGET: SignedDuration = SignedDuration::from_secs(20);

/// Every authority this daemon replicates, and the store that keeps them.
#[derive(Debug, Default)]
pub struct Replicas {
    held: Mutex<BTreeMap<String, Replica>>,
    store: Option<Arc<Mutex<store::Replicas>>>,
    /// The catalogue Views' declarations, as the composition root hands them over.
    views: Vec<ViewDecl>,
    /// The catalogue Views' empty folds, made, and the store's replicas loaded into `held`,
    /// the first time either is needed.
    empty: OnceLock<ReplicaFold>,
    /// Monotonic revision bumped whenever any replica's state or the set of replicas changes.
    revision: AtomicU64,
    /// Serialises `take_save_delta` through SQLite commit (and `drop_origin`) so concurrent
    /// saves (e.g. an older prune racing a newer exchange) cannot commit out of order or
    /// regress persisted cursor/epoch/views. Never hold `self.held` across `.await`.
    persist_lock: tokio::sync::Mutex<()>,
    pub(crate) journal_changes: tokio::sync::watch::Sender<()>,
    /// How many SQLite store writes ran across all replicas (diagnostic/test counter).
    store_writes: AtomicU64,
    #[cfg(test)]
    before_store_write_notify: tokio::sync::Notify,
    /// How many View-affecting folds or snapshot resets ran across all replicas.
    view_folds: AtomicU64,
}

impl Replicas {
    /// Replicas kept in `store`, none when the daemon keeps them in memory only, folding
    /// those of `views` that are catalogue Views.
    pub fn new(store: Option<store::Replicas>, views: Vec<ViewDecl>) -> Self {
        Self {
            held: Mutex::default(),
            store: store.map(|s| Arc::new(Mutex::new(s))),
            views: views
                .into_iter()
                .filter(|d| catalogue::VIEWS.contains(&d.fold.view.as_str()))
                .collect(),
            empty: OnceLock::new(),
            revision: AtomicU64::new(1),
            persist_lock: tokio::sync::Mutex::new(()),
            journal_changes: Default::default(),
            store_writes: AtomicU64::new(0),
            #[cfg(test)]
            before_store_write_notify: tokio::sync::Notify::new(),
            view_folds: AtomicU64::new(0),
        }
    }

    /// Monotonic revision of the replicated state, bumped on every View, heartbeat, or
    /// replica-set mutation.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// Number of SQLite writes persisted to the replicas' store.
    pub fn store_writes(&self) -> u64 {
        self.store_writes.load(Ordering::Relaxed)
    }

    /// Number of View-affecting folds or snapshot resets applied across all replicas.
    pub fn view_folds(&self) -> u64 {
        self.view_folds.load(Ordering::Relaxed)
    }

    pub(crate) fn bump_revision(&self) {
        self.revision.fetch_add(1, Ordering::AcqRel);
    }

    /// The catalogue Views' empty folds, loading the store's replicas the first time.
    fn empty(&self) -> &ReplicaFold {
        self.empty.get_or_init(|| {
            let empty = ReplicaFold::new(self.views.iter().cloned());
            if let Some(store) = &self.store
                && let Ok(mut store) = store.lock()
            {
                match store.load(&empty) {
                    Ok(loaded) => {
                        let any = !loaded.is_empty();
                        if let Ok(mut held) = self.held.lock() {
                            for replica in loaded {
                                held.insert(replica.origin.clone(), replica);
                            }
                        }
                        if any {
                            self.bump_revision();
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "federation.replicas: the store's replicas were not loaded")
                    }
                }
            }
            empty
        })
    }

    /// The fold of the catalogue View `view`.
    pub fn fold_spec(&self, view: &str) -> Option<sw_kernel::FoldSpec> {
        self.views
            .iter()
            .find(|d| d.fold.view == view)
            .map(|d| d.fold.clone())
    }

    /// Loads the store's replicas, at the daemon's start, so the catalogue Views show every
    /// authority's last-known rows before any exchange.
    pub fn load(&self) {
        let _ = self.empty();
    }

    /// Prunes expired observer claims and old ended claims across every loaded replica,
    /// persisting only the Views that actually changed.
    pub(crate) async fn prune_expired(&self, now: jiff::Timestamp) {
        let changed: Vec<String> = match self.held.lock() {
            Ok(mut held) => held
                .iter_mut()
                .filter_map(|(origin, replica)| replica.prune_expired(now).then(|| origin.clone()))
                .collect(),
            Err(_) => return,
        };
        if !changed.is_empty() {
            self.bump_revision();
            for origin in changed {
                self.save(&origin).await;
            }
        }
    }

    /// Whether any replicated peer authority is currently held in memory.
    pub fn has_any(&self) -> bool {
        self.load();
        self.held.lock().map_or(true, |held| !held.is_empty())
    }

    /// Runs `f` over `origin`'s replica, made unplaced when there is none.
    fn with<T>(&self, origin: &str, f: impl FnOnce(&mut Replica) -> T) -> Option<T> {
        let empty = self.empty().clone();
        let mut held = self.held.lock().ok()?;
        let replica = held
            .entry(origin.to_owned())
            .or_insert_with(|| Replica::new(origin, empty));
        Some(f(replica))
    }

    /// Runs `f` over every replica held.
    pub fn each<T>(&self, mut f: impl FnMut(&Replica) -> T) -> Vec<T> {
        self.held
            .lock()
            .map(|held| held.values().map(&mut f).collect())
            .unwrap_or_default()
    }

    /// The Operation `id` this daemon carried to an authority, as replicated: the
    /// authority, its epoch and the Operation's journal.
    pub fn proxied(
        &self,
        id: sw_kernel::OperationId,
    ) -> Option<(String, u64, Vec<sw_kernel::Entry>)> {
        self.load();
        let held = self.held.lock().ok()?;
        held.values().find_map(|r| {
            r.proxied()
                .journal(id)
                .map(|j| (r.origin.clone(), r.epoch(), j.to_vec()))
        })
    }

    fn proxied_lookup(
        &self,
        origin: &str,
        context: Option<&sw_kernel::ContextId>,
        parent: Option<sw_kernel::OperationId>,
        key: &str,
    ) -> Option<(sw_kernel::OperationId, sw_core::OperationRead)> {
        self.load();
        let held = self.held.lock().ok()?;
        let proxied = held.get(origin)?.proxied();
        let id = match context {
            Some(ctx) => proxied.by_key_in_context(ctx, parent, "", key)?,
            None => proxied.by_key(parent, "", key)?,
        };
        let journal = proxied.journal(id)?.to_vec();
        let record = sw_kernel::fold(&journal).ok()?;
        let decisions = record.decisions.clone();
        Some((
            id,
            sw_core::OperationRead {
                record,
                journal,
                decisions,
            },
        ))
    }

    pub fn proxied_by_key_in_context(
        &self,
        origin: &str,
        context: &sw_kernel::ContextId,
        parent: Option<sw_kernel::OperationId>,
        key: &str,
    ) -> Option<(sw_kernel::OperationId, sw_core::OperationRead)> {
        self.proxied_lookup(origin, Some(context), parent, key)
    }

    pub fn proxied_by_key(
        &self,
        origin: &str,
        parent: Option<sw_kernel::OperationId>,
        key: &str,
    ) -> Option<(sw_kernel::OperationId, sw_core::OperationRead)> {
        self.proxied_lookup(origin, None, parent, key)
    }

    /// Every Operation this daemon carried to an authority, as replicated: the authority
    /// and the Operation's journal.
    pub fn all_proxied(&self) -> Vec<(String, Vec<sw_kernel::Entry>)> {
        self.load();
        self.held
            .lock()
            .map(|held| {
                held.values()
                    .flat_map(|r| {
                        r.proxied()
                            .all()
                            .map(|(_, j)| (r.origin.clone(), j.to_vec()))
                            .collect::<Vec<_>>()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The newest heartbeat replicated from `origin`.
    pub fn heartbeat_at(&self, origin: &str) -> Option<Timestamp> {
        self.held.lock().ok()?.get(origin)?.heartbeat_at()
    }

    /// Writes what changed of `origin`'s replica to the store. Idle heartbeat/cursor-only
    /// advances are kept in memory without cloning the fold or opening a SQLite transaction.
    pub(crate) async fn save(&self, origin: &str) {
        let Some(store) = self.store.clone() else {
            if let Ok(mut held) = self.held.lock()
                && let Some(r) = held.get_mut(origin)
            {
                r.saved();
            }
            return;
        };
        let _persist = self.persist_lock.lock().await;
        let delta = match self.held.lock() {
            Ok(mut held) => match held.get_mut(origin).and_then(Replica::take_save_delta) {
                Some(delta) => delta,
                None => return,
            },
            Err(_) => return,
        };
        self.store_writes.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.before_store_write_notify.notify_waiters();
        let mut work = tokio::task::JoinSet::new();
        work.spawn_blocking(move || {
            store
                .lock()
                .map_err(|e| e.to_string())
                .and_then(|mut s| s.save_delta(&delta).map_err(|e| e.to_string()))
        });
        if let Some(Ok(Err(error)) | Err(error)) =
            work.join_next().await.map(|r| r.map_err(|e| e.to_string()))
        {
            tracing::warn!(%origin, %error, "federation.replicas: a replica was not written");
            if let Ok(mut held) = self.held.lock()
                && let Some(r) = held.get_mut(origin)
            {
                r.mark_save_failed();
            }
        }
    }

    /// Drops every replica whose origin is not in `keep`, from memory and the store.
    pub async fn prune(&self, keep: &BTreeSet<String>) {
        let dropped: Vec<String> = match self.held.lock() {
            Ok(mut held) => {
                let gone: Vec<String> = held
                    .keys()
                    .filter(|o| !keep.contains(*o))
                    .cloned()
                    .collect();
                for origin in &gone {
                    held.remove(origin);
                }
                gone
            }
            Err(_) => return,
        };
        if !dropped.is_empty() {
            self.bump_revision();
        }
        for origin in dropped {
            self.forget_stored(&origin).await;
            tracing::info!(%origin, "federation.replica: dropped");
        }
    }

    /// Forgets `origin`'s replica, as a rebuild does before it snapshots it again.
    pub async fn forget(&self, origin: &str) {
        if let Ok(mut held) = self.held.lock()
            && held.remove(origin).is_some()
        {
            self.bump_revision();
        }
        self.forget_stored(origin).await;
    }

    async fn forget_stored(&self, origin: &str) {
        if let Some(store) = self.store.clone() {
            let _persist = self.persist_lock.lock().await;
            let origin_owned = origin.to_owned();
            let mut work = tokio::task::JoinSet::new();
            work.spawn_blocking(move || {
                store
                    .lock()
                    .map_err(|e| e.to_string())
                    .and_then(|mut s| s.drop_origin(&origin_owned).map_err(|e| e.to_string()))
            });
            if let Some(Ok(Err(error)) | Err(error)) =
                work.join_next().await.map(|r| r.map_err(|e| e.to_string()))
            {
                tracing::warn!(%origin, %error, "federation.replicas: a replica was not forgotten");
            }
        }
    }

    /// Where `origin`'s replica stands: its cursor, none while unplaced or snapshotting.
    pub fn cursor(&self, origin: &str) -> Option<u64> {
        let held = self.held.lock().ok()?;
        match held.get(origin)?.ask() {
            Ask::Page { after } => Some(after),
            Ask::Snapshot { .. } => None,
        }
    }

    #[doc(hidden)]
    pub fn apply_snapshot_for_test(
        &self,
        origin: &str,
        page: crate::wire::SnapshotPage,
        empty: &ReplicaFold,
        me: &str,
        heartbeat: &str,
    ) {
        let whole = self
            .with(origin, |r| r.snapshot(page, empty, me, heartbeat))
            .and_then(Result::ok)
            .unwrap_or(false);
        if whole {
            self.view_folds.fetch_add(1, Ordering::Relaxed);
            self.bump_revision();
        }
    }

    #[doc(hidden)]
    pub fn apply_page_for_test(
        &self,
        origin: &str,
        page: &crate::wire::Page,
        registry: &sw_kernel::Registry,
        me: &str,
        heartbeat: &str,
    ) {
        let (fold_changed, hb_changed) = self
            .with(origin, |r| {
                let before_rev = r.fold_revision();
                let before_hb = r.heartbeat_at();
                let _ = r.receive(page, registry, me, heartbeat);
                (
                    r.fold_revision() != before_rev,
                    r.heartbeat_at() != before_hb,
                )
            })
            .unwrap_or((false, false));
        if fold_changed {
            self.view_folds.fetch_add(1, Ordering::Relaxed);
        }
        if fold_changed || hb_changed {
            self.bump_revision();
        }
    }
}

/// What one exchange with an authority found.
#[derive(Debug, Clone)]
pub struct Exchanged {
    /// The last page's `through` and `last`: the replica caught up when they meet.
    pub through: u64,
    pub last: u64,
    pub snapshots: usize,
    pub pages: usize,
    pub sync_state: SyncState,
}

/// Replicates `peer` until it has caught up or the exchange made its most requests: pages
/// after the cursor, a bounded snapshot when there is none or the authority says the
/// cursor is outside what it holds. Each answer must come from the peer's enrolled node.
pub(crate) async fn exchange(
    federation: &Federation,
    node: &Node,
    peer: &Peer,
) -> Result<Exchanged, EffectError> {
    let daemon = federation.daemon()?;
    let me = daemon.info().id.to_string();
    let registry = daemon.registry();
    let heartbeat = sw_kernel::HEARTBEAT;
    let mut endpoints = PeerEndpoints::new(addresses_of(peer)?);
    let replicas = &federation.replicas;
    let empty = replicas.empty().clone();
    replicas.with(&peer.daemon, |r| r.observe_enrolled_epoch(peer.epoch));
    let started = federation.now();
    let mut out = Exchanged {
        through: 0,
        last: 0,
        snapshots: 0,
        pages: 0,
        sync_state: SyncState::Current,
    };
    let mut result = Ok(());
    let mut discretionary_resnapshot = false;
    let mut caught_up = false;
    let mut snapshot_expired_count = 0u32;
    for step in 0..REQUESTS {
        if step > 0 && federation.now().duration_since(started) >= EXCHANGE_TURN_BUDGET {
            break;
        }
        let Some(ask) = replicas.with(&peer.daemon, |r| r.ask()) else {
            break;
        };
        match ask {
            Ask::Page { after } => {
                match fetch_page_with_fallback(node, peer, &me, after, &mut endpoints).await {
                    Ok(answer) => {
                        let address = endpoints.active();
                        if let Err(e) = check_peer_identity(address, peer, &answer.identity) {
                            result = Err(e);
                            break;
                        }
                        out.pages += 1;
                        out.through = answer.body.through;
                        out.last = answer.body.last;
                        let receipt = replicas
                            .with(&peer.daemon, |r| {
                                let before_rev = r.fold_revision();
                                let before_hb = r.heartbeat_at();
                                let res = r.receive(&answer.body, registry, &me, heartbeat);
                                let fold_changed = r.fold_revision() != before_rev;
                                let hb_changed = r.heartbeat_at() != before_hb;
                                (res, fold_changed, hb_changed)
                            })
                            .unwrap_or_else(|| {
                                (
                                    Err(failed(
                                        Code::Failed,
                                        reason::SW_REPLICA_ENTRY,
                                        "the replicas are poisoned",
                                    )),
                                    false,
                                    false,
                                )
                            });
                        if receipt.1 {
                            replicas.view_folds.fetch_add(1, Ordering::Relaxed);
                        }
                        if receipt.1 || receipt.2 {
                            replicas.bump_revision();
                        }
                        if receipt.0.as_ref().is_ok_and(|receipt| receipt.added != 0) {
                            replicas.journal_changes.send_replace(());
                        }
                        match receipt.0 {
                            Ok(receipt) if receipt.caught_up => {
                                caught_up = true;
                                break;
                            }
                            Ok(_) => {
                                let lag = answer.body.last.saturating_sub(answer.body.through);
                                if lag > LARGE_LAG_RESNAPSHOT_THRESHOLD && !discretionary_resnapshot
                                {
                                    discretionary_resnapshot = true;
                                    tracing::info!(
                                        origin = %peer.daemon,
                                        through = answer.body.through,
                                        last = answer.body.last,
                                        lag,
                                        "federation.replica: large backlog detected; switching to bounded snapshot"
                                    );
                                    replicas.with(&peer.daemon, Replica::resnapshot);
                                }
                            }
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    }
                    Err(PeerError::Expired { message, .. }) => {
                        tracing::info!(origin = %peer.daemon, %message, "federation.replica: resnapshot");
                        replicas.with(&peer.daemon, Replica::resnapshot);
                    }
                    Err(e) => {
                        result = Err(peer_error_to_effect(peer, e));
                        break;
                    }
                }
            }
            Ask::Snapshot { seq, offset } => {
                match fetch_snapshot_with_fallback(node, peer, &me, seq, offset, &mut endpoints)
                    .await
                {
                    Ok(answer) => {
                        let address = endpoints.active();
                        if let Err(e) = check_peer_identity(address, peer, &answer.identity) {
                            result = Err(e);
                            break;
                        }
                        let snap_seq = answer.body.seq;
                        let whole = replicas
                            .with(&peer.daemon, |r| {
                                r.snapshot(answer.body, &empty, &me, heartbeat)
                            })
                            .unwrap_or(Ok(false));
                        match whole {
                            Ok(true) => {
                                replicas.journal_changes.send_replace(());
                                out.snapshots += 1;
                                out.through = snap_seq;
                                out.last = out.last.max(snap_seq);
                                replicas.view_folds.fetch_add(1, Ordering::Relaxed);
                                replicas.bump_revision();
                            }
                            Ok(false) => {}
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    }
                    Err(PeerError::Expired { message, .. }) => {
                        snapshot_expired_count += 1;
                        tracing::info!(origin = %peer.daemon, %message, "federation.replica: snapshot restarted");
                        replicas.with(&peer.daemon, Replica::resnapshot);
                        if snapshot_expired_count >= 3 {
                            result = Err(failed(
                                Code::Failed,
                                reason::SW_REPLICA_SNAPSHOT,
                                format!(
                                    "{} expired its snapshot repeatedly during one exchange: {message}",
                                    peer.daemon
                                ),
                            ));
                            break;
                        }
                    }
                    Err(e) => {
                        result = Err(peer_error_to_effect(peer, e));
                        break;
                    }
                }
            }
        }
    }
    if result.is_ok() {
        let now = federation.now();
        out.sync_state = replicas
            .with(&peer.daemon, |r| {
                r.contact = Some(now);
                match r.position() {
                    Position::Snapshotting(staged) => SyncState::Snapshotting {
                        offset: staged.next,
                        total: staged.total,
                    },
                    Position::Unplaced => SyncState::Snapshotting {
                        offset: 0,
                        total: 0,
                    },
                    Position::Following { .. } if !caught_up && out.through < out.last => {
                        SyncState::CatchingUp {
                            through: out.through,
                            last: out.last,
                        }
                    }
                    Position::Following { .. } => SyncState::Current,
                }
            })
            .unwrap_or(SyncState::Current);
    }
    replicas.save(&peer.daemon).await;
    result.map(|()| out)
}

/// One exchange as the link records it: the authority's epoch, build, newest replicated
/// heartbeat, and whether replication is still catching up.
pub(crate) async fn replicate(
    federation: &Federation,
    node: &Node,
    peer: &Peer,
) -> Result<(Answer, SyncState), (Option<String>, String)> {
    let exchanged = exchange(federation, node, peer)
        .await
        .map_err(|e| (Some(e.reason.as_str().to_owned()), e.message))?;
    let (epoch, build, heartbeat_at) = federation
        .replicas
        .with(&peer.daemon, |r| {
            (
                r.epoch(),
                r.build().unwrap_or_default().to_owned(),
                r.heartbeat_at(),
            )
        })
        .unwrap_or_default();
    Ok((
        Answer {
            at: federation.now(),
            epoch,
            build,
            api: None,
            heartbeat_at,
            meta: crate::wire::PeerHelloMeta {
                node_role: peer.node_role,
                account_scopes: peer.account_scopes.clone(),
                hlc: None,
                draining: false,
            },
        },
        exchanged.sync_state,
    ))
}

pub use crate::crdt::{
    exchange_crdt_over_http, fetch_heartbeat_over_http, handle_crdt_digest, handle_crdt_sync,
    handle_heartbeat, local_sync_router,
};

/// Runs a complete two-way compact digest + delta-only CRDT sync over `PeerClient` (tailnet).
pub async fn sync_crdt_with_peer(
    federation: &Federation,
    node: &Node,
    peer: &Peer,
) -> Result<crate::wire::CrdtExchangeStats, EffectError> {
    let address = address_of(peer)?;
    let me = federation.daemon()?.info().id.to_string();
    crate::crdt::exchange_crdt_with(federation, |req| {
        let address = address.clone();
        let me = me.clone();
        async move {
            let answer = node
                .client
                .crdt_sync(&address, &me, &req, crate::client::REPLICATION_TIMEOUT)
                .await
                .map_err(|e| unreachable(peer, e))?;
            check_peer_identity(&address, peer, &answer.identity)?;
            Ok(answer.body)
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use serde_json::{Value, json};
    use sw_kernel::replica::ReplicaFold;
    use sw_kernel::{CapabilityName, Entry, FoldSpec, RegistryBuilder, ViewDecl};

    use super::*;
    use crate::wire::{Frame, Page, SnapshotPage};

    const ME: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
    const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1";
    const READ: &str = "inventory.observe.v1";

    fn at(s: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + s).unwrap()
    }

    fn machines_decl() -> ViewDecl {
        ViewDecl::new(
            FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(READ).unwrap(),
            "/machines",
        )
    }

    fn make_entry(seq: u64, op: &str, kind: &str, ts: Timestamp, members: Value) -> Entry {
        let mut value = json!({"seq": seq, "operation": op, "kind": kind, "at": ts.to_string()});
        if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
            out.extend(add.clone());
        }
        Entry::from_json(value).unwrap()
    }

    fn inventory_frames(
        origin: &str,
        op: &str,
        seq: u64,
        names: &[&str],
        ts: Timestamp,
    ) -> Vec<Frame> {
        let machines: Vec<Value> = names
            .iter()
            .map(|n| json!({"name": n, "status": "running"}))
            .collect();
        let make_frame = |entry: Entry| Frame {
            origin: origin.to_owned(),
            epoch: 2,
            seq: entry.seq.get(),
            operation: entry.operation,
            capability: CapabilityName::new(READ).unwrap(),
            resource: None,
            tombstone: None,
            entry,
        };
        vec![
            make_frame(make_entry(
                seq,
                op,
                "accepted",
                ts,
                json!({
                    "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                    "principal": origin,
                    "key": op,
                    "capability": READ,
                    "payload_digest": format!("sha256:{}", "0".repeat(64))
                }),
            )),
            make_frame(make_entry(
                seq + 1,
                op,
                "intent",
                ts,
                json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
            )),
            make_frame(make_entry(
                seq + 2,
                op,
                "effect_begun",
                ts,
                json!({"provider": "fake", "worker": "w1", "restart": 0}),
            )),
            make_frame(make_entry(
                seq + 3,
                op,
                "result",
                ts,
                json!({"state": "succeeded", "artifacts": [], "machines": machines}),
            )),
        ]
    }

    /// Verifies that `persist_lock` serialises delta extraction through SQLite commit so a
    /// concurrent older save blocked on the store cannot race a newer exchange save and
    /// regress persisted cursor or View rows.
    #[tokio::test]
    async fn concurrent_saves_serialize_extraction_through_sqlite_commit() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("swd.replicas.db");
        let store = store::Replicas::open(&db_path).unwrap();
        let replicas = Arc::new(Replicas::new(Some(store), vec![machines_decl()]));
        let empty = ReplicaFold::new([machines_decl()]);
        let registry = RegistryBuilder::new(1).build().unwrap();
        let origin = "dmn_01M6G4SN3EDVQ0Q013B4DM0001".to_owned();

        // Baseline snapshot committed at cursor 4.
        let init = SnapshotPage {
            origin: origin.clone(),
            epoch: 2,
            build: "dev".into(),
            seq: 0,
            offset: 0,
            next: 0,
            total: 0,
            generations: Vec::new(),
            views: Vec::new(),
            frames: Vec::new(),
            artifacts: Vec::new(),
        };
        replicas.apply_snapshot_for_test(&origin, init, &empty, ME, HEARTBEAT);
        let base_page = Page {
            origin: origin.clone(),
            epoch: 2,
            build: "dev".into(),
            after: 0,
            through: 4,
            last: 4,
            frames: inventory_frames(
                &origin,
                "op_01M6G4SN3EDVQ0Q013B49P0001",
                1,
                &["base"],
                at(10),
            ),
            artifacts: Vec::new(),
        };
        replicas.apply_page_for_test(&origin, &base_page, &registry, ME, HEARTBEAT);
        replicas.save(&origin).await;
        assert_eq!(replicas.store_writes(), 1);

        // Apply older update (cursor 10, machine "old").
        let old_page = Page {
            origin: origin.clone(),
            epoch: 2,
            build: "dev".into(),
            after: 4,
            through: 10,
            last: 10,
            frames: inventory_frames(
                &origin,
                "op_01M6G4SN3EDVQ0Q013B49P0002",
                7,
                &["old"],
                at(20),
            ),
            artifacts: Vec::new(),
        };
        replicas.apply_page_for_test(&origin, &old_page, &registry, ME, HEARTBEAT);

        // Hold the underlying SQLite store mutex on a dedicated OS thread so save A acquires
        // `persist_lock`, extracts its delta, and blocks inside `spawn_blocking` before committing.
        let store_handle = replicas.store.clone().unwrap();
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let blocker = std::thread::spawn(move || {
            let guard = store_handle.lock().unwrap();
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
            drop(guard);
        });
        locked_rx.await.unwrap();

        let task_a = {
            let entered_write = replicas.before_store_write_notify.notified();
            tokio::pin!(entered_write);
            entered_write.as_mut().enable();

            let replicas_a = Arc::clone(&replicas);
            let origin_a = origin.clone();
            let task_a = tokio::spawn(async move {
                replicas_a.save(&origin_a).await;
            });

            // Wait deterministically via explicit notification until task A has acquired
            // `persist_lock`, extracted delta A, and started its blocked `spawn_blocking` write.
            while replicas.store_writes.load(Ordering::Relaxed) < 2 {
                entered_write.as_mut().await;
                entered_write.set(replicas.before_store_write_notify.notified());
                entered_write.as_mut().enable();
            }
            task_a
        };
        assert!(
            replicas.persist_lock.try_lock().is_err(),
            "task A must hold persist_lock until delta A commits"
        );

        // While task A is blocked before committing delta A, apply newer update (cursor 20,
        // machine "new") and poll task B directly to `Pending` on `persist_lock`.
        let new_page = Page {
            origin: origin.clone(),
            epoch: 2,
            build: "dev".into(),
            after: 10,
            through: 20,
            last: 20,
            frames: inventory_frames(
                &origin,
                "op_01M6G4SN3EDVQ0Q013B49P0003",
                17,
                &["new"],
                at(30),
            ),
            artifacts: Vec::new(),
        };
        replicas.apply_page_for_test(&origin, &new_page, &registry, ME, HEARTBEAT);

        {
            let mut fut_b = std::pin::pin!(replicas.save(&origin));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(
                std::future::Future::poll(fut_b.as_mut(), &mut cx).is_pending(),
                "task B must park on persist_lock while task A is committing delta A"
            );
            assert_eq!(
                replicas.store_writes.load(Ordering::Relaxed),
                2,
                "task B must wait on persist_lock until task A commits"
            );
            assert!(
                replicas
                    .held
                    .lock()
                    .unwrap()
                    .get(&origin)
                    .unwrap()
                    .needs_store_write(),
                "task B must not extract delta B before task A finishes committing delta A"
            );

            // Release store lock and let both saves complete in strict order.
            release_tx.send(()).unwrap();
            blocker.join().unwrap();
            task_a.await.unwrap();
            fut_b.await;
        }
        assert_eq!(replicas.store_writes(), 3);
        drop(replicas);

        // Reopen from disk and confirm cursor 20 and "new" persisted (no regression).
        let mut reopened_store = store::Replicas::open(&db_path).unwrap();
        let loaded = reopened_store.load(&empty).unwrap();
        assert_eq!(loaded.len(), 1);
        let r = &loaded[0];
        assert_eq!(r.ask(), Ask::Page { after: 20 });
        let (_, latest) = r.fold().view("machines").unwrap();
        let names: Vec<&str> = latest.values().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, vec!["new"]);
    }
}
