//! SQLite-backed Lease table wrapping [`sw_kernel_types::LeaseState`].

mod upgrade;
pub(crate) use upgrade::workspaces::WorkspaceNames;

use jiff::{SignedDuration, Timestamp};
use std::sync::Arc;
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

// A prior build may have advanced either spelling of a machine key. Use
// the same durable high-water mark on boot, after rollback and on a cache miss.
fn stored_fence(
    connection: &rusqlite::Connection,
    kind: &str,
    id: &str,
    other: Option<&str>,
) -> Result<Option<u64>, StoreError> {
    use rusqlite::OptionalExtension;
    let fence: Option<i64> = if let Some(other) = other {
        connection
            .prepare_cached("SELECT MAX(fence) FROM fences WHERE kind=?1 AND id IN (?2,?3)")?
            .query_row((kind, id, other), |r| r.get(0))?
    } else {
        connection
            .prepare_cached("SELECT fence FROM fences WHERE kind = ?1 AND id = ?2")?
            .query_row((kind, id), |r| r.get(0))
            .optional()?
    };
    Ok(fence.map(|f| u64::try_from(f).unwrap_or(0)))
}

struct TxnLeaseStore<'a, 'b>(&'a mut Txn<'b, Full>, &'a upgrade::Instances);

impl LeaseStore for TxnLeaseStore<'_, '_> {
    type Error = StoreError;

    fn read_fence(&self, kind: &str, id: &str) -> Result<Option<u64>, StoreError> {
        let former = upgrade::previous(self.1, kind, id)
            .or_else(|| upgrade::exact_alias(self.1, kind, id));
        stored_fence(self.0, kind, id, former.as_deref())
    }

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
    aliases: upgrade::Aliases,
    pub(crate) workspace_names: Arc<WorkspaceNames>,
    instances: Arc<upgrade::Instances>,
}

impl LeaseTable {
    /// The table a store holds. Only fences for currently active Leases are loaded into
    /// memory; historical fences remain in SQLite and are queried by primary key on demand.
    pub fn load(connection: &rusqlite::Connection) -> Result<LeaseTable, StoreError> {
        Self::load_bound(connection, None, &mut Vec::new())
    }

    fn load_bound(
        connection: &rusqlite::Connection,
        instances: Option<&Arc<upgrade::Instances>>,
        pins: &mut Vec<(LeaseId, String, String)>,
    ) -> Result<Self, StoreError> {
        let mut table = Self::default();
        let mut statement = connection.prepare("SELECT body FROM leases")?;
        for body in statement.query_map([], |r| r.get::<_, String>(0))? {
            table.state.load_lease_json(&body?).map_err(corrupt)?;
        }
        if let Some(instances) = instances.filter(|ids| !ids.is_empty()) {
            table.bind(connection, instances, pins)?;
        }
        let active: std::collections::BTreeSet<_> = table.state.active_keys().collect();
        for (kind, id) in active {
            let kind_str = serde_json::to_value(kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let former = upgrade::previous(&table.instances, &kind_str, &id)
                .or_else(|| upgrade::exact_alias(&table.instances, &kind_str, &id));
            let other = former.as_deref().or_else(|| table.active_alias(kind, &id));
            if let Some(fence) = stored_fence(connection, &kind_str, &id, other)? {
                table.state.load_fence(kind, id, fence);
            }
        }
        Ok(table)
    }

    /// Gives `request.holder` the resource until `now + ttl`, with the next fence.
    pub fn acquire(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        request: LeaseRequest,
        now: Timestamp,
    ) -> Result<Result<Held, LeaseError>, StoreError> {
        if let Some(error) = self.aliases.conflict(&request.resource) {
            return Ok(Err(error));
        }
        let mut request = request;
        request.resource.id = self.held_key_owned(request.resource.kind, request.resource.id);
        let stamp = if request.under.is_none() && request.mode != Mode::CompatibleRead {
            upgrade::identity(&self.instances, &request.resource)
        } else {
            None
        };
        let result =
            self.state
                .acquire(&mut TxnLeaseStore(tx, &self.instances), id, request, now)?;
        if result.is_ok()
            && let Some((instance, provider)) = stamp
        {
            upgrade::remember(tx, id, instance, provider)?;
        }
        Ok(result)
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
        self.state
            .fence(&mut TxnLeaseStore(tx, &self.instances), id)
    }

    /// Records that `waiter` waits for the Lease's release.
    pub fn wait(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        waiter: OperationId,
    ) -> Result<(), StoreError> {
        self.state
            .wait(&mut TxnLeaseStore(tx, &self.instances), id, waiter)
    }

    /// Binds the holder's Lease to the Generation its own write moved the resource to.
    pub fn advance(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        generation: u64,
    ) -> Result<(), StoreError> {
        self.state
            .advance(&mut TxnLeaseStore(tx, &self.instances), id, generation)
    }

    /// Moves an unfenced Lease's expiry to `now + ttl`.
    pub fn renew(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        now: Timestamp,
        ttl: SignedDuration,
    ) -> Result<(), StoreError> {
        self.state
            .renew(&mut TxnLeaseStore(tx, &self.instances), id, now, ttl)
    }

    /// Frees the resource. The holder releases its own Lease, as a clean exit does; anyone
    /// else may release it only once it is fenced.
    pub fn release(
        &mut self,
        tx: &mut Txn<'_, Full>,
        id: LeaseId,
        by: OperationId,
    ) -> Result<Result<Lease, LeaseError>, StoreError> {
        let result = self
            .state
            .release(&mut TxnLeaseStore(tx, &self.instances), id, by)?;
        if let Ok(held) = &result {
            self.aliases.released(held);
        }
        Ok(result)
    }

    /// The expiry sweep at `now`: an expired Lease that another Operation waits for is
    /// fenced.
    pub fn sweep(
        &mut self,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<Vec<Fenced>, StoreError> {
        self.state
            .sweep(&mut TxnLeaseStore(tx, &self.instances), now)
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
        self.state.standing(kind, self.held_key(kind, id), now)
    }

    /// Where the sub-Lease under the owner of a resource stands at `now`.
    pub fn sub_standing(&self, kind: ResourceKind, id: &str, now: Timestamp) -> LeaseAt<'_> {
        self.state.sub_standing(kind, self.held_key(kind, id), now)
    }

    /// Takes `waiter` off every Lease it waited for, as it settles.
    pub fn forget(
        &mut self,
        tx: &mut Txn<'_, Full>,
        waiter: OperationId,
    ) -> Result<(), StoreError> {
        self.state
            .forget(&mut TxnLeaseStore(tx, &self.instances), waiter)
    }

    /// Renews each unfenced Lease `holder` holds for its own length from `now`.
    pub fn renew_held(
        &mut self,
        tx: &mut Txn<'_, Full>,
        holder: OperationId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.state
            .renew_held(&mut TxnLeaseStore(tx, &self.instances), holder, now)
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
        self.state.holder(kind, self.held_key(kind, id))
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
        self.state.reissue(&mut TxnLeaseStore(tx, &self.instances))
    }

    /// The last fence a resource took (when currently cached for an active Lease).
    pub fn last_fence(&self, kind: ResourceKind, id: &str) -> Option<Fence> {
        self.state.last_fence(kind, self.held_key(kind, id))
    }

    /// Number of fence entries currently held in memory.
    #[cfg(test)]
    pub(crate) fn fences_len(&self) -> usize {
        self.state.fences_len()
    }
}

#[cfg(test)]
mod tests;
