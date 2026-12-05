//! Singleflight snapshot coalescing for concurrent View / `Follow::Behind` resnapshots at
//! the same `(view, context, seq)` (F36 / F37).

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sw_kernel::{OperationId, Seq, ViewPage, ViewRequest};
use tokio::sync::watch;

use crate::error::CoreError;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SnapshotKey {
    seq: u64,
    view: String,
    context: String,
    operation: Option<OperationId>,
    principal: Option<String>,
    budget_rows: Option<usize>,
    budget_bytes: Option<usize>,
    offset: usize,
    arguments: Vec<(String, String)>,
}

impl SnapshotKey {
    /// Builds a coalescing key for `request` at log sequence `seq`, or `None` when the read
    /// must bypass coalescing (such as `evidence` reads that record `information.transfer`
    /// Decisions or delegated reads).
    pub(crate) fn of(request: &ViewRequest, seq: Seq) -> Option<Self> {
        if request.view == sw_kernel::evidence::VIEW || request.delegation.is_some() {
            return None;
        }
        Some(Self {
            seq: seq.get(),
            view: request.view.clone(),
            context: request.context.as_str().to_owned(),
            operation: request.operation,
            principal: request.principal.as_ref().map(ToString::to_string),
            budget_rows: request.budget.rows,
            budget_bytes: request.budget.bytes,
            offset: request.offset,
            arguments: request
                .arguments
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        })
    }
}

type Slot = watch::Receiver<Option<Result<ViewPage, ()>>>;

/// Coalesces concurrent identical View reads at the same log sequence so thundering-herd
/// `Follow::Behind` resnapshots fold once and fan out the resulting [`ViewPage`].
#[derive(Debug, Default)]
pub(crate) struct Singleflight {
    in_flight: Mutex<HashMap<SnapshotKey, Slot>>,
    coalesced_hits: AtomicUsize,
}

struct LeaderGuard<'a> {
    sf: &'a Singleflight,
    key: Option<SnapshotKey>,
    tx: Option<watch::Sender<Option<Result<ViewPage, ()>>>>,
}

impl LeaderGuard<'_> {
    fn detach(&mut self) {
        if let Some(key) = self.key.take() {
            self.sf
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        }
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        self.detach();
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(Err(())));
        }
    }
}

impl Singleflight {
    /// Executes `run` at most once per concurrent `key`, coalescing followers onto the
    /// leader's [`ViewPage`]. If the leader fails or is cancelled, followers fall back to
    /// executing `run` directly so errors and cancellations never leak across callers.
    pub(crate) async fn execute<F, Fut>(
        self: &Arc<Self>,
        key: SnapshotKey,
        run: F,
    ) -> Result<ViewPage, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ViewPage, CoreError>>,
    {
        let slot = {
            let mut map = self
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(rx) = map.get(&key) {
                Ok(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(key.clone(), rx);
                Err(tx)
            }
        };
        match slot {
            Ok(mut rx) => {
                if rx.wait_for(Option::is_some).await.is_ok()
                    && let Some(Ok(page)) = rx.borrow().clone()
                {
                    self.coalesced_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(page);
                }
                // Leader returned an error or was cancelled: execute directly.
                run().await
            }
            Err(tx) => {
                let mut guard = LeaderGuard {
                    sf: self,
                    key: Some(key),
                    tx: Some(tx),
                };
                let result = run().await;
                guard.detach();
                if let Some(tx) = guard.tx.take() {
                    match &result {
                        Ok(page) => {
                            let _ = tx.send(Some(Ok(page.clone())));
                        }
                        Err(_) => {
                            let _ = tx.send(Some(Err(())));
                        }
                    }
                }
                result
            }
        }
    }

    pub(crate) fn coalesced_hits(&self) -> usize {
        self.coalesced_hits.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use jiff::Timestamp;
    use sw_kernel::{Budget, ContextId, Cursor, DaemonId, Epoch, FoldSpec, KeyedLatest, Seq};

    use super::*;

    fn sample_page() -> ViewPage {
        let spec = FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        };
        let fold = KeyedLatest::<String, serde_json::Value>::new(spec.spec());
        let daemon: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let at = Cursor {
            authority: daemon,
            epoch: Epoch::FIRST,
            seq: Seq::new(7),
        };
        fold.view(&spec, at, Budget::default(), 0, Timestamp::UNIX_EPOCH)
            .unwrap()
    }

    #[tokio::test]
    async fn sixteen_concurrent_view_reads_at_same_seq_coalesce_to_one_fold() {
        let sf = Arc::new(Singleflight::default());
        let folds = Arc::new(AtomicUsize::new(0));
        let leader_entered = Arc::new(tokio::sync::Notify::new());
        let release_leader = Arc::new(tokio::sync::Notify::new());
        let page = sample_page();
        let req = ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: ContextId::default(),
        };
        let key = SnapshotKey::of(&req, Seq::new(7)).unwrap();

        // Start leader and wait until it owns the singleflight slot.
        let leader = {
            let sf = sf.clone();
            let folds = folds.clone();
            let key = key.clone();
            let page = page.clone();
            let entered = leader_entered.clone();
            let release = release_leader.clone();
            tokio::spawn(async move {
                sf.execute(key, || async move {
                    folds.fetch_add(1, Ordering::SeqCst);
                    entered.notify_one();
                    release.notified().await;
                    Ok(page)
                })
                .await
            })
        };
        leader_entered.notified().await;

        // Launch 15 concurrent followers at the same seq; all must attach to the leader's slot.
        let mut followers = Vec::new();
        for _ in 0..15 {
            let sf = sf.clone();
            let folds = folds.clone();
            let key = key.clone();
            let page = page.clone();
            followers.push(tokio::spawn(async move {
                sf.execute(key, || async move {
                    folds.fetch_add(1, Ordering::SeqCst);
                    Ok(page)
                })
                .await
            }));
        }
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        release_leader.notify_one();

        assert_eq!(leader.await.unwrap().unwrap().view, "machines");
        for h in followers {
            let got = h.await.unwrap().unwrap();
            assert_eq!(got.view, "machines");
        }
        assert_eq!(
            folds.load(Ordering::SeqCst),
            1,
            "16 concurrent snapshot reads at the same seq should coalesce to 1 fold"
        );
        assert_eq!(sf.coalesced_hits(), 15);
    }

    #[test]
    fn evidence_view_bypasses_singleflight() {
        let req = ViewRequest {
            view: sw_kernel::evidence::VIEW.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: ContextId::default(),
        };
        assert!(SnapshotKey::of(&req, Seq::new(1)).is_none());
    }
}
