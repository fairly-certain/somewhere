//! The catalogue seam (core-and-federation.md, "Knowing the fleet over Tailscale"): the
//! catalogue Views a client reads are this daemon's own folds with every replicated
//! authority's rows beside them, each row labelled with the authority that owns it. The
//! federation registers the one [`Catalogue`] through [`crate::Composer::catalogue`].
//!
//! A client's read goes through [`Daemon::catalogue_view`](crate::Daemon::catalogue_view):
//! this daemon's rows labelled as its own, then the replicated rows, cut to the budget
//! together, with one coverage entry per replicated source and one per authority. The
//! daemon's own decisions read [`Daemon::view`](crate::Daemon::view), its own fold only, so a
//! replica's rows are never the authority for anything this daemon does: an idle sweep, a
//! placement or a Lease never acts on another daemon's machine.
//!
//! A machine another daemon owns resolves to that owner, and its raw output is the
//! catalogue's relay of the owner's.
//!
//! The proxy (commit 19) goes the same way: a root Intent whose machine another daemon owns
//! is carried there by the catalogue under a proxy, and the client is answered with the
//! Operation the owner admitted, which this daemon then serves from its replica as a
//! [`Remote`] Operation, and to which it carries the person's later Operation Intents.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value};
use sw_kernel::{
    Budget, Coverage, IndexedRows, Intent, Omissions, OperationId, Refusal, SizedRow, ViewPage,
    row_is_unknown,
};

use crate::Daemon;
use crate::output::OutputReader;

/// What the catalogue adds to one View: the labels of this daemon's own rows, the rows it
/// replicated from other authorities, already labelled, and their coverage.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Part {
    pub own: Map<String, Value>,
    pub rows: Vec<Value>,
    pub coverage: Vec<Coverage>,
    /// The View's fold as the catalogue folds it, which answers for a daemon that folds no
    /// such View of its own.
    pub fold: Option<sw_kernel::FoldSpec>,
}

/// A part in flight.
pub type PartFuture<'a> = Pin<Box<dyn Future<Output = Option<Part>> + Send + 'a>>;

/// Like [`Part`], with each replicated row already measured as a [`SizedRow`] so
/// [`Daemon::catalogue_view`](crate::Daemon::catalogue_view) never double-serializes
/// federated rows when slicing paged Views.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SizedPart {
    pub own: Map<String, Value>,
    pub rows: Vec<SizedRow>,
    pub coverage: Vec<Coverage>,
    /// The View's fold as the catalogue folds it, which answers for a daemon that folds no
    /// such View of its own.
    pub fold: Option<sw_kernel::FoldSpec>,
}

impl From<Part> for SizedPart {
    fn from(part: Part) -> Self {
        Self {
            own: part.own,
            rows: part.rows.into_iter().map(SizedRow::from_value).collect(),
            coverage: part.coverage,
            fold: part.fold,
        }
    }
}

/// A pre-sized part in flight.
pub type SizedPartFuture<'a> = Pin<Box<dyn Future<Output = Option<SizedPart>> + Send + 'a>>;

/// What the owner answered an Intent this daemon carried to it: its Operation as the
/// contract writes it, with the owner as its authority, and whether the key already named it.
#[derive(Debug, Clone, PartialEq)]
pub struct Carried {
    pub operation: Value,
    pub existing: bool,
}

/// A carry in flight.
pub type CarryFuture<'a> = Pin<Box<dyn Future<Output = Result<Carried, Refusal>> + Send + 'a>>;

/// An Operation another daemon owns that this daemon carried there under a proxy.
#[derive(Debug, Clone, PartialEq)]
pub enum Remote {
    /// Its record and journal as this daemon replicated them from its authority.
    Replicated {
        authority: sw_kernel::DaemonId,
        epoch: sw_kernel::Epoch,
        read: Box<crate::OperationRead>,
    },
    /// Not replicated yet: the Operation as its authority answered it, as the contract
    /// writes it.
    Answered {
        authority: sw_kernel::DaemonId,
        context: sw_kernel::ContextId,
        operation: Value,
    },
}

impl Remote {
    pub fn authority(&self) -> sw_kernel::DaemonId {
        match self {
            Remote::Replicated { authority, .. } | Remote::Answered { authority, .. } => *authority,
        }
    }
}

/// A remote read in flight.
pub type RemoteFuture<'a> = Pin<Box<dyn Future<Output = Option<Remote>> + Send + 'a>>;

/// A lookup by key in flight: the Operation, as the contract writes it, that the owner
/// admitted for the key; none when the owner answered that the key names none; a refusal
/// when the owner could not be asked.
pub type KeyedFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<Value>, Refusal>> + Send + 'a>>;

/// The other authorities this daemon replicates: their rows in the catalogue Views, and the
/// raw output of the machines they own.
pub trait Catalogue: Send + Sync + fmt::Debug {
    /// What the catalogue adds to `view` at `now`, none for a View it does not serve.
    fn part<'a>(&'a self, daemon: &'a Daemon, view: &'a str, now: Timestamp) -> PartFuture<'a>;

    /// Like [`Catalogue::part`], carrying pre-sized rows when the catalogue already measured
    /// them so [`PagedCache`] never re-measures federated rows. Defaults to sizing `part`.
    fn sized_part<'a>(
        &'a self,
        daemon: &'a Daemon,
        view: &'a str,
        now: Timestamp,
    ) -> SizedPartFuture<'a> {
        Box::pin(async move { self.part(daemon, view, now).await.map(SizedPart::from) })
    }

    /// Fast O(1) hint of whether any other authority currently has replicated rows for `view`.
    /// When `false`, callers such as [`Daemon::owner_of_call`] can skip building the full merged
    /// View because every known row belongs to this daemon.
    fn has_remote_rows(&self, _view: &str) -> bool {
        true
    }

    /// Resources currently confirmed-owned by enrolled federated peers (`resource -> owner_daemon_id`).
    fn peer_owned_resources(&self) -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::new()
    }

    /// The reader of the raw output of the machines `owner` runs, relayed from it.
    fn relay(&self, owner: &str) -> Result<Arc<dyn OutputReader>, Refusal>;

    /// Carries `intent` to `owner`, the daemon that owns what it acts on, under a proxy, and
    /// answers what the owner admitted. An Intent with a parent is an Operation Intent for
    /// that Operation of the owner's.
    /// A catalogue that carries nothing refuses it, naming the owner.
    fn carry<'a>(&'a self, daemon: &'a Daemon, owner: &'a str, intent: Intent) -> CarryFuture<'a> {
        let _ = daemon;
        let refused = Refusal::new(
            sw_kernel::Code::AuthorityUnavailable,
            crate::error::reason::SW_TARGET_REMOTE,
            format!(
                "{owner} owns what {} acts on, and this daemon carries nothing to another daemon",
                intent.capability
            ),
        );
        Box::pin(async move { Err(refused) })
    }

    /// Wakes remote Operation readers when the replica journals advance.
    fn remote_changes(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        None
    }

    /// The Operation `id`, when another daemon owns it and this daemon carried it there. A
    /// catalogue that carries nothing knows none.
    fn remote<'a>(&'a self, daemon: &'a Daemon, id: OperationId) -> RemoteFuture<'a> {
        let _ = (daemon, id);
        Box::pin(async { None })
    }

    /// Like [`Catalogue::remote`], forwarding an optional `hydrate_max_bytes` ceiling to the
    /// owner when reading a remote Operation. Defaults to [`Catalogue::remote`].
    fn remote_with_hydrate<'a>(
        &'a self,
        daemon: &'a Daemon,
        id: OperationId,
        _hydrate_max_bytes: Option<usize>,
    ) -> RemoteFuture<'a> {
        self.remote(daemon, id)
    }

    /// The Operation `owner` admitted for `intent`'s key, parent, principal and Context, as
    /// [`Catalogue::carry`] would have carried it there, found without carrying anything:
    /// what a caller that lost the owner's answer cancels. A catalogue that carries nothing
    /// knows none.
    fn carried_at_owner<'a>(
        &'a self,
        daemon: &'a Daemon,
        owner: &'a str,
        intent: &'a Intent,
    ) -> KeyedFuture<'a> {
        let _ = (daemon, owner, intent);
        Box::pin(async { Ok(None) })
    }
}

/// How long a merged catalogue View snapshot is kept for continuation pages (`offset > 0`).
const CONTINUATION_TTL: SignedDuration = SignedDuration::from_secs(10);
/// Maximum concurrent paged views held in [`PagedCache`].
const MAX_CACHED_VIEWS: usize = 2;

/// Key of one paged catalogue View snapshot.
type PagedKey = (String, BTreeMap<String, String>);

/// Pre-merged, pre-sized catalogue View snapshot held across continuation pages (F36).
#[derive(Debug)]
struct CachedMerged {
    template: ViewPage,
    indexed: IndexedRows,
    cached_at: Timestamp,
}

impl CachedMerged {
    fn from_merged(mut page: ViewPage, part: SizedPart, now: Timestamp) -> Self {
        let own_rows = std::mem::take(&mut page.rows).into_iter().map(|mut row| {
            if let Some(members) = row.as_object_mut() {
                for (name, value) in &part.own {
                    members.entry(name.clone()).or_insert_with(|| value.clone());
                }
            }
            SizedRow::from_value(row)
        });
        page.coverage.extend(part.coverage);
        let indexed = IndexedRows::from_sized(own_rows.chain(part.rows));
        Self {
            template: page,
            indexed,
            cached_at: now,
        }
    }

    /// Slices one page starting at `offset` under `budget` in O(page_size) with O(1)
    /// omission accounting, matching [`sw_kernel::cut`].
    fn slice(&self, budget: Budget, offset: usize) -> ViewPage {
        let mut out = self.template.clone();
        let (rows, omissions) = self.indexed.slice(budget, out.cursor, offset);
        out.budget = budget;
        out.rows = rows;
        out.omissions = omissions;
        out
    }
}

/// Short-lived cache of merged catalogue Views so continuation pages (`offset > 0`) slice
/// directly from page 1's merged and pre-sized snapshot without re-merging every replica.
#[derive(Debug, Default)]
pub(crate) struct PagedCache {
    entries: BTreeMap<PagedKey, CachedMerged>,
}

impl PagedCache {
    /// Serves a continuation page (`offset > 0`) when a fresh snapshot exists for `key`.
    /// Drops the cached entry once the final page (`continuation.is_none()`) is served.
    pub(crate) fn slice_continuation(
        &mut self,
        key: &PagedKey,
        budget: Budget,
        offset: usize,
        now: Timestamp,
    ) -> Option<ViewPage> {
        self.evict_expired(now);
        let page = self.entries.get(key)?.slice(budget, offset);
        if page.omissions.continuation.is_none() {
            self.entries.remove(key);
        }
        Some(page)
    }

    /// Merges `whole` with `part`, cuts the requested page, and retains the pre-sized
    /// snapshot only when a continuation page follows.
    pub(crate) fn merge_and_cache(
        &mut self,
        key: PagedKey,
        whole: ViewPage,
        part: SizedPart,
        budget: Budget,
        offset: usize,
        now: Timestamp,
    ) -> ViewPage {
        if budget.rows.is_none() && budget.bytes.is_none() {
            return merge_unbounded(whole, part, budget, offset);
        }
        self.evict_expired(now);
        let cached = CachedMerged::from_merged(whole, part, now);
        let page = cached.slice(budget, offset);
        if page.omissions.continuation.is_some() {
            while self.entries.len() >= MAX_CACHED_VIEWS {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.cached_at)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        self.entries.remove(&k);
                    }
                    None => break,
                }
            }
            self.entries.insert(key, cached);
        } else {
            self.entries.remove(&key);
        }
        page
    }

    fn evict_expired(&mut self, now: Timestamp) {
        self.entries.retain(|_, v| {
            now >= v.cached_at && now.duration_since(v.cached_at) < CONTINUATION_TTL
        });
    }

    /// Drops all cached merged catalogue snapshots (used under Tier 0 soft-RSS shedding).
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

fn merge_unbounded(mut page: ViewPage, part: SizedPart, budget: Budget, offset: usize) -> ViewPage {
    let mut own_rows = std::mem::take(&mut page.rows);
    for row in &mut own_rows {
        if let Some(members) = row.as_object_mut() {
            for (name, value) in &part.own {
                members.entry(name.clone()).or_insert_with(|| value.clone());
            }
        }
    }
    page.coverage.extend(part.coverage);
    let mut pinned = Vec::new();
    let mut unpinned = Vec::new();
    for row in own_rows {
        if row_is_unknown(&row) {
            pinned.push(row);
        } else {
            unpinned.push(row);
        }
    }
    for row in part.rows {
        if row.is_pinned() {
            pinned.push(row.value);
        } else {
            unpinned.push(row.value);
        }
    }
    pinned.extend(unpinned);
    page.rows = pinned.into_iter().skip(offset).collect();
    page.omissions = Omissions::default();
    page.budget = budget;
    page
}

/// `page`, read whole, with `part` merged in and cut to `budget` from `offset`.
#[cfg(test)]
pub(crate) fn merge(page: ViewPage, part: Part, budget: Budget, offset: usize) -> ViewPage {
    let sized = SizedPart::from(part);
    if budget.rows.is_none() && budget.bytes.is_none() {
        return merge_unbounded(page, sized, budget, offset);
    }
    CachedMerged::from_merged(page, sized, Timestamp::UNIX_EPOCH).slice(budget, offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sw_kernel::{Budget, CoverageStatus, Cursor, Epoch, FoldSpec, Freshness, Omissions, Seq};

    fn page(rows: Vec<Value>) -> ViewPage {
        let me: sw_kernel::DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        ViewPage {
            view: "machines".into(),
            fold: FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .unwrap(),
            cursor: Cursor {
                authority: me,
                epoch: Epoch::new(1),
                seq: Seq::new(9),
            },
            budget: Budget::default(),
            rows,
            coverage: Vec::new(),
            omissions: Omissions::default(),
            skipped: Vec::new(),
            scope: None,
            current: None,
            contradictions: Vec::new(),
            evidence: Vec::new(),
            arguments: None,
        }
    }

    #[test]
    fn own_rows_take_the_labels_and_replicated_rows_follow_under_one_budget() {
        let own = page(vec![
            json!({"key": "a", "source": "local", "current": {"machine": "fake/a"}, "freshness": "current"}),
        ]);
        let part = Part {
            own: [("owner".to_owned(), json!("dmn_me"))].into_iter().collect(),
            rows: (0..4)
                .map(|i| json!({"key": format!("b{i}"), "source": "dmn_b/local", "owner": "dmn_b", "current": {"machine": format!("fake/b{i}")}, "freshness": "current"}))
                .collect(),
            coverage: vec![Coverage {
                source: "dmn_b".into(),
                status: CoverageStatus::Checked,
                freshness: Freshness::Current,
                complete: true,
                observed_at: None,
                received_at: None,
                detail: None,
            }],
            fold: None,
        };
        let whole = merge(own.clone(), part.clone(), Budget::default(), 0);
        assert_eq!(whole.rows.len(), 5);
        assert_eq!(whole.rows[0]["owner"], "dmn_me");
        assert_eq!(whole.rows[1]["owner"], "dmn_b");
        assert_eq!(whole.coverage.len(), 1);
        let budget = Budget {
            rows: Some(2),
            bytes: None,
        };
        let first = merge(own.clone(), part.clone(), budget, 0);
        assert_eq!(first.rows.len(), 2);
        assert_eq!(first.omissions.rows, 3);
        let next = merge(own, part, budget, 2);
        assert_eq!(next.rows[0]["key"], "b1");
    }

    #[test]
    fn paged_cache_slices_continuations_and_drops_entry_on_last_page() {
        let now = Timestamp::from_second(1_794_000_000).unwrap();
        let own = page(Vec::new());
        let part = Part {
            own: Map::new(),
            rows: (0..250)
                .map(|i| {
                    json!({
                        "key": format!("m-{i:04}"),
                        "source": "dmn_b/local",
                        "owner": "dmn_b",
                        "current": {"machine": format!("fake/m-{i:04}")},
                        "freshness": "current"
                    })
                })
                .collect(),
            coverage: Vec::new(),
            fold: None,
        };
        let budget = Budget {
            rows: None,
            bytes: Some(8 << 10),
        };
        let mut cache = PagedCache::default();
        let key = ("machines".to_owned(), BTreeMap::new());
        let p1 = cache.merge_and_cache(
            key.clone(),
            own.clone(),
            SizedPart::from(part.clone()),
            budget,
            0,
            now,
        );
        assert!(p1.omissions.continuation.is_some());
        assert_eq!(cache.entries.len(), 1);

        let mut seen: Vec<String> = p1
            .rows
            .iter()
            .map(|r| r["key"].as_str().unwrap().to_owned())
            .collect();
        let mut next = p1.omissions.continuation;
        while let Some(cont) = next {
            let p = cache
                .slice_continuation(&key, budget, cont.offset, now)
                .expect("cached continuation page");
            seen.extend(p.rows.iter().map(|r| r["key"].as_str().unwrap().to_owned()));
            next = p.omissions.continuation;
        }
        assert_eq!(seen.len(), 250);
        assert!(
            cache.entries.is_empty(),
            "entry is dropped once the last page is served"
        );
    }

    #[test]
    fn sized_part_preserves_precomputed_row_bytes_without_reserializing() {
        let now = Timestamp::from_second(1_794_000_000).unwrap();
        let own = page(Vec::new());
        let part = SizedPart {
            own: Map::new(),
            rows: vec![
                SizedRow::new(
                    json!({"key": "a", "current": {}}),
                    100,
                    sw_kernel::RowPin::Regular,
                ),
                SizedRow::new(
                    json!({"key": "b", "current": {}}),
                    777,
                    sw_kernel::RowPin::Regular,
                ),
            ],
            coverage: Vec::new(),
            fold: None,
        };
        let mut cache = PagedCache::default();
        let budget = Budget {
            rows: Some(1),
            bytes: None,
        };
        let p1 = cache.merge_and_cache(
            ("machines".to_owned(), BTreeMap::new()),
            own,
            part,
            budget,
            0,
            now,
        );
        assert_eq!(p1.rows.len(), 1);
        assert_eq!(p1.omissions.rows, 1);
        assert_eq!(
            p1.omissions.bytes, 777,
            "omission bytes must use precomputed SizedRow.bytes instead of re-serializing"
        );
    }
}
