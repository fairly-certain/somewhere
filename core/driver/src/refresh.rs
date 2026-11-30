//! On-demand View freshness triggers for `max_age` and `freshness=current` reads.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::SignedDuration;
use sw_kernel::{
    Admitted, Body, IntentKey, OperationId, OperationIntent, Principal, ReadCause, Seq,
};

use crate::Daemon;
use crate::error::CoreError;
use crate::feed::Follow;

static REFRESH_SEQ: AtomicU64 = AtomicU64::new(1);

impl Daemon {
    /// Triggers recurring reads feeding `view` when `max_age_secs == 0` or the View's
    /// coverage is older than `max_age_secs` (or unchecked), then waits up to `wait_secs`
    /// for those reads to conclude (including zero-churn unchanged reads).
    ///
    /// Returns `Ok(true)` if at least one recurring read was triggered, `Ok(false)` if the
    /// View was already fresh enough or not fed by a recurring read. A timeout is not an error.
    pub async fn refresh_view_if_stale(
        &self,
        view: &str,
        max_age_secs: u64,
        wait_secs: u64,
        by: Principal,
    ) -> Result<bool, CoreError> {
        let view_name = view.to_owned();
        let max_age = SignedDuration::from_secs(i64::try_from(max_age_secs).unwrap_or(i64::MAX));
        let targets = self
            .call(move |kernel, now| kernel.view_refresh_targets(&view_name, max_age, now))
            .await?;
        if targets.is_empty() {
            return Ok(false);
        }
        let mut cursor = self.feed().newest().map_or(Seq::ZERO, |c| c.seq);
        let mut changes = self.feed().changes();
        let mut pending: BTreeSet<OperationId> = BTreeSet::new();
        for op in targets {
            let n = REFRESH_SEQ.fetch_add(1, Ordering::Relaxed);
            let Ok(key) = IntentKey::new(format!("view-refresh-{n}")) else {
                continue;
            };
            if self
                .deliver(op, OperationIntent::Trigger { key }, by.clone())
                .await
                .is_ok()
            {
                pending.insert(op);
            }
        }
        if pending.is_empty() || wait_secs == 0 {
            return Ok(!pending.is_empty());
        }
        let budget = SignedDuration::from_secs(i64::try_from(wait_secs.min(30)).unwrap_or(30));
        let sleep = self.shared.clock.sleep(budget);
        tokio::pin!(sleep);
        loop {
            match self.feed().after(cursor, 256, |committed| {
                pending.contains(&committed.entry.operation)
            }) {
                Follow::Entries { entries, .. } => {
                    for committed in entries {
                        cursor = cursor.max(committed.cursor.seq);
                        let done = match &committed.entry.body {
                            Body::Result(_) => true,
                            Body::Admitted(Admitted::NextRead { cause, .. }) => {
                                *cause != ReadCause::BudgetEmpty
                            }
                            Body::Accepted(_)
                            | Body::Intent(_)
                            | Body::Admitted(_)
                            | Body::EffectBegun(_)
                            | Body::Receipt(_)
                            | Body::Published(_)
                            | Body::Settled(_)
                            | Body::Note(_)
                            | Body::Resnapshot(_) => false,
                        };
                        if done {
                            pending.remove(&committed.entry.operation);
                        }
                    }
                }
                Follow::Behind => return Ok(true),
            }
            if pending.is_empty() || self.feed().is_closed() {
                return Ok(true);
            }
            tokio::select! {
                changed = changes.changed() => {
                    if changed.is_err() {
                        return Ok(true);
                    }
                }
                () = &mut sleep => return Ok(true),
            }
        }
    }
}
