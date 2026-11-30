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

use jiff::Timestamp;
use sw_kernel::ViewDecl;
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{Code, EffectError};

use crate::catalogue;
use crate::client::PeerError;
use crate::links::Answer;
use crate::peers::{Peer, failed};
use crate::replica::{Ask, Replica, reason};
use crate::store;
use crate::{Federation, Node};

/// A page's byte budget as a catalogue asks for it.
pub const BYTES: usize = 256 << 10;
/// The most requests one exchange makes, so one authority with a long log cannot hold its
/// probe; the next pass reads on.
const REQUESTS: usize = 64;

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
    pub(crate) journal_changes: tokio::sync::watch::Sender<()>,
    /// How many SQLite store writes ran across all replicas (diagnostic/test counter).
    store_writes: AtomicU64,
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
            journal_changes: Default::default(),
            store_writes: AtomicU64::new(0),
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
        let delta = match self.held.lock() {
            Ok(mut held) => match held.get_mut(origin).and_then(Replica::take_save_delta) {
                Some(delta) => delta,
                None => return,
            },
            Err(_) => return,
        };
        self.store_writes.fetch_add(1, Ordering::Relaxed);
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
}

fn unreachable(peer: &Peer, error: PeerError) -> EffectError {
    failed(
        Code::AuthorityUnavailable,
        crate::peers::reason::SW_PEER_UNREACHABLE,
        format!("{} did not answer: {error}", peer.daemon),
    )
}

fn check_peer_identity(
    address: &str,
    peer: &Peer,
    answered: &crate::peers::PeerIdentity,
) -> Result<(), EffectError> {
    if answered.node != peer.node {
        return Err(failed(
            Code::DecisionDenied,
            crate::peers::reason::SW_PEER_IDENTITY,
            format!(
                "{address} was answered by tailscale:{}, not the enrolled tailscale:{}",
                answered.node, peer.node
            ),
        ));
    }
    Ok(())
}

/// The address an enrolled peer is reached at: its advertised endpoint, else its enrolled
/// name.
pub(crate) fn address_of(peer: &Peer) -> Result<String, EffectError> {
    peer.endpoints
        .iter()
        .find_map(|e| e.strip_prefix("https://"))
        .map(|e| e.trim_end_matches('/').to_owned())
        .or_else(|| peer.address.clone())
        .ok_or_else(|| {
            failed(
                Code::Failed,
                crate::peers::reason::SW_PEER_ADDRESS,
                format!("{} has no tailnet address or endpoint", peer.daemon),
            )
        })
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
    let address = address_of(peer)?;
    let replicas = &federation.replicas;
    let empty = replicas.empty().clone();
    let mut out = Exchanged {
        through: 0,
        last: 0,
        snapshots: 0,
        pages: 0,
    };
    let mut result = Ok(());
    for _ in 0..REQUESTS {
        let Some(ask) = replicas.with(&peer.daemon, |r| r.ask()) else {
            break;
        };
        match ask {
            Ask::Page { after } => match node.client.page(&address, &me, after, BYTES).await {
                Ok(answer) => {
                    if let Err(e) = check_peer_identity(&address, peer, &answer.identity) {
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
                        Ok(receipt) if receipt.caught_up => break,
                        Ok(_) => {}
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
                    result = Err(unreachable(peer, e));
                    break;
                }
            },
            Ask::Snapshot { seq, offset } => {
                match node
                    .client
                    .snapshot(&address, &me, seq, offset, BYTES)
                    .await
                {
                    Ok(answer) => {
                        if let Err(e) = check_peer_identity(&address, peer, &answer.identity) {
                            result = Err(e);
                            break;
                        }
                        let whole = replicas
                            .with(&peer.daemon, |r| {
                                r.snapshot(answer.body, &empty, &me, heartbeat)
                            })
                            .unwrap_or(Ok(false));
                        match whole {
                            Ok(true) => {
                                replicas.journal_changes.send_replace(());
                                out.snapshots += 1;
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
                        tracing::info!(origin = %peer.daemon, %message, "federation.replica: snapshot restarted");
                        replicas.with(&peer.daemon, Replica::resnapshot);
                    }
                    Err(e) => {
                        result = Err(unreachable(peer, e));
                        break;
                    }
                }
            }
        }
    }
    if result.is_ok() {
        let now = federation.now();
        replicas.with(&peer.daemon, |r| r.contact = Some(now));
    }
    replicas.save(&peer.daemon).await;
    result.map(|()| out)
}

/// One exchange as the link records it: the authority's epoch, build and newest
/// replicated heartbeat.
pub(crate) async fn replicate(
    federation: &Federation,
    node: &Node,
    peer: &Peer,
) -> Result<Answer, String> {
    exchange(federation, node, peer)
        .await
        .map_err(|e| e.message)?;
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
    Ok(Answer {
        at: federation.now(),
        epoch,
        build,
        api: None,
        heartbeat_at,
        meta: crate::wire::PeerHelloMeta {
            node_role: peer.node_role,
            account_scopes: peer.account_scopes.clone(),
            hlc: None,
        },
    })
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
    let probe = crate::wire::CrdtSyncRequest {
        digest: federation.crdt_digest(),
        hlc: federation.hlc_now(),
        deltas: Vec::new(),
        reconcile_scopes: Vec::new(),
    };
    let digest_wire_bytes = probe.digest.serialized_bytes();
    let answer = node
        .client
        .crdt_sync(&address, &me, &probe, crate::client::REPLICATION_TIMEOUT)
        .await
        .map_err(|e| unreachable(peer, e))?;
    check_peer_identity(&address, peer, &answer.identity)?;
    let resp = answer.body;
    let mut stats = crate::wire::CrdtExchangeStats {
        digest_wire_bytes,
        deltas_sent: 0,
        deltas_received: resp.deltas.len(),
        payload_wire_bytes: if resp.deltas.is_empty() {
            0
        } else {
            serde_json::to_vec(&resp.deltas).map_or(0, |v| v.len())
        },
        converged: resp.matched,
    };
    if let Some(hlc) = &resp.hlc {
        let _ = federation.receive_hlc(hlc);
    }
    if resp.matched {
        return Ok(stats);
    }
    federation.crdt_merge_all(&resp.deltas);
    let after_pull = federation.crdt_digest();
    if after_pull.matches(&resp.digest) {
        stats.converged = true;
        return Ok(stats);
    }
    let push_deltas = federation.crdt_deltas_for(&resp.digest, &[]);
    let reconcile_scopes = if push_deltas.is_empty() && resp.deltas.is_empty() {
        after_pull.differing_scopes(&resp.digest)
    } else {
        Vec::new()
    };
    stats.deltas_sent = push_deltas.len();
    if !push_deltas.is_empty() {
        stats.payload_wire_bytes += serde_json::to_vec(&push_deltas).map_or(0, |v| v.len());
    }
    let push = crate::wire::CrdtSyncRequest {
        digest: after_pull,
        hlc: federation.hlc_now(),
        deltas: push_deltas,
        reconcile_scopes,
    };
    let second = node
        .client
        .crdt_sync(&address, &me, &push, crate::client::REPLICATION_TIMEOUT)
        .await
        .map_err(|e| unreachable(peer, e))?;
    if let Some(hlc) = &second.body.hlc {
        let _ = federation.receive_hlc(hlc);
    }
    if !second.body.deltas.is_empty() {
        stats.deltas_received += second.body.deltas.len();
        stats.payload_wire_bytes += serde_json::to_vec(&second.body.deltas).map_or(0, |v| v.len());
        federation.crdt_merge_all(&second.body.deltas);
    }
    stats.converged = federation.crdt_digest().matches(&second.body.digest);
    Ok(stats)
}
