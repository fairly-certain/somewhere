//! Group-commit batch submission and per-item savepoint rollback on [`Kernel`] and [`Core`].

use std::path::Path;

use jiff::Timestamp;
use sw_store::{Full, Txn};

use super::{Abort, Core, Kernel, Submitted};
use crate::bucket::Buckets;
use crate::error::{Code, KernelError, Refusal};
use crate::intent::{Intent, Scope};
use crate::lease::LeaseTable;
use crate::reason;

/// Saved lengths of in-memory transaction buffers for savepoint rollback inside an open
/// `Txn<Full>`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CoreTxMark {
    pending: usize,
    pending_verified: usize,
    pending_decisions: usize,
    pending_ephemeral_results: usize,
    pending_ephemeral_arguments: usize,
}

impl Core {
    /// Captures the current lengths of in-memory staged buffers before opening a savepoint.
    pub(crate) fn snapshot_tx(&self) -> CoreTxMark {
        CoreTxMark {
            pending: self.pending.len(),
            pending_verified: self.pending_verified.len(),
            pending_decisions: self.pending_decisions.len(),
            pending_ephemeral_results: self.pending_ephemeral_results.len(),
            pending_ephemeral_arguments: self.pending_ephemeral_arguments.len(),
        }
    }

    /// Reverts staged in-memory buffers to `mark` and reloads SQLite-backed tables after a
    /// savepoint rollback inside `tx`.
    pub(crate) fn restore_tx(&mut self, tx: &Txn<'_, Full>, mark: CoreTxMark) -> Result<(), Abort> {
        self.pending.truncate(mark.pending);
        self.pending_verified.truncate(mark.pending_verified);
        self.pending_ephemeral_results
            .truncate(mark.pending_ephemeral_results);
        for (_, decision_id) in self.pending_decisions.drain(mark.pending_decisions..) {
            self.decision_policy.remove(&decision_id);
        }
        for op_id in self
            .pending_ephemeral_arguments
            .drain(mark.pending_ephemeral_arguments..)
        {
            self.ephemeral_arguments.remove(&op_id);
        }
        self.leases = LeaseTable::load(tx)?;
        self.buckets = Buckets::load(tx)?;
        Ok(())
    }
}

impl Kernel {
    /// Admits a batch of Intents in a single `Txn<Full>` group-commit transaction.
    ///
    /// Each intent executes inside its own SQLite `SAVEPOINT`, so a per-intent refusal rolls back
    /// only that intent's SQLite and in-memory mutations without affecting earlier or later items.
    /// In-memory folds (`records`, `journals`, `keys`, `wake`, `tail`, `views`) absorb committed
    /// entries only after the outer SQLite transaction commits durably. If the outer transaction
    /// fails (for example on a full disk at `COMMIT`), every in-memory mutation from the batch is
    /// rolled back and `Err(KernelError)` is returned so no caller observes an uncommitted write.
    pub fn submit_batch(
        &mut self,
        batch: Vec<(Intent, Option<crate::CausalLineage>)>,
        now: Timestamp,
    ) -> Result<Vec<Result<Submitted, Refusal>>, KernelError> {
        let mut batch = batch;
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        if batch.len() == 1 {
            let Some((intent, cause)) = batch.pop() else {
                return Ok(Vec::new());
            };
            return match self.submit_inner(intent, cause, now) {
                Ok(submitted) => Ok(vec![Ok(submitted)]),
                Err(KernelError::Refused(refusal)) => Ok(vec![Err(refusal)]),
                Err(other) => Err(other),
            };
        }
        // Recheck volume headroom per fresh item inside the transaction so a drop mid-batch
        // refuses later fresh items while retries of already-admitted keys (including earlier
        // items in the same batch) bypass it.
        let store_path = self.store.path().to_path_buf();
        self.transact(|core, tx| {
            let mut results = Vec::with_capacity(batch.len());
            for (idx, (mut intent, cause)) in batch.into_iter().enumerate() {
                if let Err(refusal) = check_submit_preflight(core, tx, &intent, &store_path)? {
                    results.push(Err(refusal));
                    continue;
                }
                let mark = core.snapshot_tx();
                let sp = format!("sp_submit_{idx}");
                tx.execute_batch(&format!("SAVEPOINT \"{sp}\""))
                    .map_err(sw_store::StoreError::from)?;
                let item = (|| -> Result<Submitted, Abort> {
                    // A proxy's delegation names no grant of this log: the daemon that carried it
                    // checked the run's grant in its own (crate::proxy).
                    crate::delegation::admit_intent_delegation(core, tx, &mut intent, now)?;
                    crate::observability::submit_with_cause(core, tx, intent, false, cause, now)
                })();
                match item {
                    Ok(submitted) => {
                        tx.execute_batch(&format!("RELEASE SAVEPOINT \"{sp}\""))
                            .map_err(sw_store::StoreError::from)?;
                        results.push(Ok(submitted));
                    }
                    Err(Abort::Refused(refusal)) => {
                        tx.execute_batch(&format!(
                            "ROLLBACK TO SAVEPOINT \"{sp}\"; RELEASE SAVEPOINT \"{sp}\""
                        ))
                        .map_err(sw_store::StoreError::from)?;
                        core.restore_tx(tx, mark)?;
                        results.push(Err(*refusal));
                    }
                    Err(abort @ Abort::Store(_)) => return Err(abort),
                }
            }
            Ok(results)
        })
    }
}

/// Checks per-intent pre-admission rules inside an active batch transaction so retries of keys
/// already admitted before or earlier in the same batch bypass authority/headroom refusals,
/// while each fresh item reads the volume headroom gauge freshly.
fn check_submit_preflight(
    core: &Core,
    tx: &Txn<'_, Full>,
    intent: &Intent,
    store_path: &Path,
) -> Result<Result<(), Refusal>, Abort> {
    if intent.capability.as_str() == crate::approval::APPROVAL_SAVE {
        return Ok(Err(Refusal::new(
            Code::Failed,
            reason::SW_CAPABILITY_KERNEL,
            format!(
                "{} is submitted by the kernel when a person replies always to an ask; reply always to the ask instead",
                intent.capability
            ),
        )));
    }
    let authority_refusal = core.authority.refusal(intent.capability.as_str());
    let has_headroom_gauge = core.config.headroom.is_some();
    if authority_refusal.is_none() && !has_headroom_gauge {
        return Ok(Ok(()));
    }
    let key_known = core.has_key_in_tx(tx, &Scope::of(intent), &intent.key)?;
    if key_known {
        return Ok(Ok(()));
    }
    if let Some(refused) = authority_refusal {
        return Ok(Err(refused));
    }
    if let sw_store::Headroom::Low { free, floor } =
        sw_store::Headroom::read(core.config.headroom.as_ref(), store_path)
    {
        let low = sw_store::StoreError::Headroom {
            path: store_path.to_path_buf(),
            free,
            floor,
        }
        .to_string();
        // A transient refusal, as giving way is: the daemon takes nothing new for now,
        // and the same call succeeds once space is freed (F51).
        return Ok(Err(Refusal::new(
            Code::AuthorityUnavailable,
            reason::SW_STORE_HEADROOM,
            low,
        )
        .retryable()));
    }
    Ok(Ok(()))
}

/// Stages 1 to 5 for one Intent, and a composite's children in the same transaction.
pub(crate) fn submit(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    intent: Intent,
    background: bool,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    crate::observability::submit_with_cause(core, tx, intent, background, None, now)
}
