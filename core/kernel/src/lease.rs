//! SQLite-backed Lease table wrapping [`sw_kernel_types::LeaseState`].

use jiff::{SignedDuration, Timestamp};
use sw_store::{Full, StoreError, Txn};

use sw_kernel_types::{Fence, LeaseId, LeaseState, LeaseStore, OperationId};
pub(crate) use sw_kernel_types::{
    Fenced, Held, Lease, LeaseAt, LeaseBinding, LeaseError, LeaseRequest, Mode, Presented,
    ResourceKind, ResourceRef,
};

fn corrupt(e: impl std::error::Error + Send + Sync + 'static) -> StoreError {
    StoreError::Statement(rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(e),
    ))
}

struct TxnLeaseStore<'a, 'b>(&'a mut Txn<'b, Full>);

impl LeaseStore for TxnLeaseStore<'_, '_> {
    type Error = StoreError;

    fn write_lease(&mut self, id: LeaseId, body: &str) -> Result<(), StoreError> {
        self.0.execute(
            "INSERT INTO leases (id, body) VALUES (?1, ?2)
             ON CONFLICT (id) DO UPDATE SET body = excluded.body",
            (id.to_string(), body),
        )?;
        Ok(())
    }

    fn write_fence(&mut self, kind: &str, id: &str, fence: u64) -> Result<(), StoreError> {
        self.0.execute(
            "INSERT INTO fences (kind, id, fence) VALUES (?1, ?2, ?3)
             ON CONFLICT (kind, id) DO UPDATE SET fence = excluded.fence",
            (kind, id, crate::log::int(fence)),
        )?;
        Ok(())
    }

    fn delete_lease(&mut self, id: LeaseId) -> Result<(), StoreError> {
        self.0
            .execute("DELETE FROM leases WHERE id = ?1", [id.to_string()])?;
        Ok(())
    }

    fn encode_error(&self, error: serde_json::Error) -> StoreError {
        StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }
}

/// One authority's Lease table, rebuilt from its rows on open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseTable {
    state: LeaseState,
}

impl LeaseTable {
    /// The table a store holds.
    pub fn load(connection: &rusqlite::Connection) -> Result<LeaseTable, StoreError> {
        let mut state = LeaseState::default();
        let mut statement = connection.prepare("SELECT kind, id, fence FROM fences")?;
        for row in statement.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let (kind, id, fence) = row?;
            let kind: ResourceKind =
                serde_json::from_value(serde_json::Value::String(kind)).map_err(corrupt)?;
            state.load_fence(kind, id, u64::try_from(fence).unwrap_or(0));
        }
        let mut statement = connection.prepare("SELECT body FROM leases")?;
        for body in statement.query_map([], |r| r.get::<_, String>(0))? {
            state.load_lease_json(&body?).map_err(corrupt)?;
        }
        Ok(LeaseTable { state })
    }

    /// Gives `request.holder` the resource until `now + ttl`, with the next fence.
    pub fn acquire(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        request: LeaseRequest,
        now: Timestamp,
    ) -> Result<Result<Held, LeaseError>, StoreError> {
        self.state.acquire(&mut TxnLeaseStore(tx), id, request, now)
    }

    /// The effect worker's gate, run before `effect_begun`.
    pub fn check(&self, presented: &[Presented]) -> Result<(), LeaseError> {
        self.state.check(presented)
    }

    /// The fences an effect of `holder` presents: each Lease it holds.
    pub fn presented_by(&self, holder: OperationId) -> Vec<Presented> {
        self.state.presented_by(holder)
    }

    /// The fences an effect of `holder` presents: each Lease it holds plus every borrowed
    /// ancestor Lease in `borrowed`.
    pub fn presented_for(
        &self,
        holder: OperationId,
        borrowed: &[LeaseId],
    ) -> Result<Vec<Presented>, LeaseError> {
        self.state.presented_for(holder, borrowed)
    }

    /// Marks the holder as unable to act: from now on its fence is refused.
    pub fn fence(&mut self, tx: &mut Txn<'_, Full>, id: LeaseId) -> Result<(), StoreError> {
        self.state.fence(&mut TxnLeaseStore(tx), id)
    }

    /// Records that `waiter` waits for the Lease's release.
    pub fn wait(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        waiter: OperationId,
    ) -> Result<(), StoreError> {
        self.state.wait(&mut TxnLeaseStore(tx), id, waiter)
    }

    /// Binds the holder's Lease to the Generation its own write moved the resource to.
    pub fn advance(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        generation: u64,
    ) -> Result<(), StoreError> {
        self.state.advance(&mut TxnLeaseStore(tx), id, generation)
    }

    /// Moves an unfenced Lease's expiry to `now + ttl`.
    pub fn renew(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        now: Timestamp,
        ttl: SignedDuration,
    ) -> Result<(), StoreError> {
        self.state.renew(&mut TxnLeaseStore(tx), id, now, ttl)
    }

    /// Frees the resource. The holder releases its own Lease, as a clean exit does; anyone
    /// else may release it only once it is fenced.
    pub fn release(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        by: OperationId,
    ) -> Result<Result<Lease, LeaseError>, StoreError> {
        self.state.release(&mut TxnLeaseStore(tx), id, by)
    }

    /// The expiry sweep at `now`: an expired Lease that another Operation waits for is
    /// fenced.
    pub fn sweep(
        &mut self,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<Vec<Fenced>, StoreError> {
        self.state.sweep(&mut TxnLeaseStore(tx), now)
    }

    /// The Leases the expiry sweep fences at `now`, holders and sub-Leases alike.
    #[cfg(any(test, feature = "faults"))]
    pub(crate) fn due_fences(&self, now: Timestamp) -> impl Iterator<Item = &Lease> + '_ {
        self.state.due_fences(now)
    }

    /// The earliest expiry instant of any unfenced, waited-on Lease eligible for expiry fencing.
    pub(crate) fn next_fence_wake(&self) -> Option<Timestamp> {
        self.all()
            .filter(|l| {
                !l.fenced && !l.waiting.is_empty() && !matches!(l.mode, Mode::Owner | Mode::Busy)
            })
            .map(|l| l.expires)
            .min()
    }

    /// Where the resource's Lease stands at `now`.
    pub fn standing(&self, kind: ResourceKind, id: &str, now: Timestamp) -> LeaseAt<'_> {
        self.state.standing(kind, id, now)
    }

    /// Where the sub-Lease under the owner of a resource stands at `now`.
    pub fn sub_standing(&self, kind: ResourceKind, id: &str, now: Timestamp) -> LeaseAt<'_> {
        self.state.sub_standing(kind, id, now)
    }

    /// Takes `waiter` off every Lease it waited for, as it settles.
    pub fn forget(
        &mut self,
        tx: &mut Txn<'_, Full>,
        waiter: OperationId,
    ) -> Result<(), StoreError> {
        self.state.forget(&mut TxnLeaseStore(tx), waiter)
    }

    /// Renews each unfenced Lease `holder` holds for its own length from `now`.
    pub fn renew_held(
        &mut self,
        tx: &mut Txn<'_, Full>,
        holder: OperationId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.state.renew_held(&mut TxnLeaseStore(tx), holder, now)
    }

    /// How each of `held`, the Leases an Operation records in its declarations' order,
    /// stands.
    pub fn bindings(
        &self,
        held: &[LeaseId],
        generation_of: impl Fn(&ResourceRef) -> Option<u64>,
    ) -> Vec<LeaseBinding> {
        self.state.bindings(held, generation_of)
    }

    /// The holder of a resource, if any (not a compatible reader).
    pub fn holder(&self, kind: ResourceKind, id: &str) -> Option<&Lease> {
        self.state.holder(kind, id)
    }

    /// One Lease by ID.
    pub fn find(&self, id: LeaseId) -> Option<&Lease> {
        self.state.find(id)
    }

    /// Every Lease: holders, sub-Leases, then readers.
    pub fn all(&self) -> impl Iterator<Item = &Lease> {
        self.state.all()
    }

    /// Gives every Lease the next fence of its resource, as a restore does before its
    /// new incarnation acts.
    pub fn reissue(&mut self, tx: &mut Txn<'_, Full>) -> Result<usize, StoreError> {
        self.state.reissue(&mut TxnLeaseStore(tx))
    }

    /// The last fence a resource took.
    pub fn last_fence(&self, kind: ResourceKind, id: &str) -> Option<Fence> {
        self.state.last_fence(kind, id)
    }
}

#[cfg(test)]
mod tests;
