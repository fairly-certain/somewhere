//! The pure in-memory Lease and fence state machine, decoupled from SQLite through
//! [`LeaseStore`].

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use super::{
    Binding, Fenced, Held, Lease, LeaseAt, LeaseBinding, LeaseError, LeaseRequest, Mode, Presented,
    ResourceKind, ResourceRef, Under,
};
use crate::attempt::Fence;
use crate::id::{LeaseId, OperationId};

type Key = (ResourceKind, String);

/// The persistence sink a [`LeaseState`] writes its changes through. `forge-kernel`
/// implements this over a SQLite transaction.
pub trait LeaseStore {
    type Error;

    /// Looks up the highest persisted fence for `(kind, id)` when it is not cached in
    /// memory (for example after release or restart).
    fn read_fence(&self, kind: &str, id: &str) -> Result<Option<u64>, Self::Error>;
    fn write_lease(&mut self, id: LeaseId, body: &str) -> Result<(), Self::Error>;
    fn write_fence(&mut self, kind: &str, id: &str, fence: u64) -> Result<(), Self::Error>;
    fn delete_lease(&mut self, id: LeaseId) -> Result<(), Self::Error>;
    fn encode_error(&self, error: serde_json::Error) -> Self::Error;
}

/// One authority's in-memory Lease table, rebuilt from its rows on open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseState {
    held: BTreeMap<Key, Lease>,
    /// The one exclusive sub-Lease under each owned resource's owner Lease (ownership
    /// design, decision 1): owned work takes it in turn, and the owner keeps the resource.
    subs: BTreeMap<Key, Lease>,
    readers: BTreeMap<Key, BTreeMap<LeaseId, Lease>>,
    fences: BTreeMap<Key, Fence>,
}

/// A Lease row as stored: the Lease with its fences as plain numbers, since a `Fence`
/// does not deserialise outside this table.
#[derive(Debug, Serialize, Deserialize)]
struct Row {
    id: LeaseId,
    resource: ResourceRef,
    holder: OperationId,
    mode: Mode,
    acquired_at: Timestamp,
    expires: Timestamp,
    fence: u64,
    fenced: bool,
    under: Option<(LeaseId, u64)>,
    waiting: Vec<OperationId>,
    /// The Lease's length in seconds; a row an earlier build wrote reads its length from
    /// its first expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<i64>,
}

impl From<&Lease> for Row {
    fn from(l: &Lease) -> Row {
        Row {
            id: l.id,
            resource: l.resource.clone(),
            holder: l.holder,
            mode: l.mode,
            acquired_at: l.acquired_at,
            expires: l.expires,
            fence: l.fence.get(),
            fenced: l.fenced,
            under: l.under.map(|u| (u.lease, u.fence.get())),
            waiting: l.waiting.clone(),
            ttl_seconds: Some(l.ttl.as_secs()),
        }
    }
}

impl From<Row> for Lease {
    fn from(r: Row) -> Lease {
        Lease {
            id: r.id,
            resource: r.resource,
            holder: r.holder,
            mode: r.mode,
            acquired_at: r.acquired_at,
            expires: r.expires,
            fence: Fence::stored(r.fence),
            fenced: r.fenced,
            under: r.under.map(|(lease, fence)| Under {
                lease,
                fence: Fence::stored(fence),
            }),
            waiting: r.waiting,
            ttl: r.ttl_seconds.map_or_else(
                || r.expires.duration_since(r.acquired_at),
                SignedDuration::from_secs,
            ),
        }
    }
}

impl LeaseState {
    /// Records one persisted fence counter while rebuilding the table from storage.
    pub fn load_fence(&mut self, kind: ResourceKind, id: String, fence: u64) {
        self.fences.insert((kind, id), Fence::stored(fence));
    }

    /// Parses and inserts one persisted Lease row JSON while rebuilding the table from
    /// storage.
    pub fn load_lease_json(&mut self, body: &str) -> Result<(), serde_json::Error> {
        let row: Row = serde_json::from_str(body)?;
        self.put(Lease::from(row));
        Ok(())
    }

    fn has_active_lease(&self, key: &Key) -> bool {
        self.held.contains_key(key) || self.subs.contains_key(key) || self.readers.contains_key(key)
    }

    /// Resource keys that currently hold at least one active Lease (holder, sub-Lease, or
    /// reader). Used on boot to load only active fences into memory.
    pub fn active_keys(&self) -> impl Iterator<Item = (ResourceKind, String)> + '_ {
        self.held
            .keys()
            .chain(self.subs.keys())
            .chain(self.readers.keys())
            .cloned()
    }

    /// Number of fence counters currently cached in memory (bounded to active Leases).
    pub fn fences_len(&self) -> usize {
        self.fences.len()
    }

    fn next_fence<S: LeaseStore>(&self, store: &S, key: &Key) -> Result<Fence, S::Error> {
        let prior = match self.fences.get(key).copied() {
            Some(fence) => Some(fence),
            None => store
                .read_fence(&kind_text(key.0), key.1.as_str())?
                .map(Fence::stored),
        };
        Ok(prior.map_or(Fence::FIRST, |f| f.following()))
    }

    fn put(&mut self, lease: Lease) {
        let key = lease.resource.key();
        if lease.mode == Mode::CompatibleRead {
            self.readers.entry(key).or_default().insert(lease.id, lease);
        } else if lease.under.is_some() {
            self.subs.insert(key, lease);
        } else {
            self.held.insert(key, lease);
        }
    }

    fn write<S: LeaseStore>(store: &mut S, lease: &Lease) -> Result<(), S::Error> {
        let body = serde_json::to_string(&Row::from(lease)).map_err(|e| store.encode_error(e))?;
        store.write_lease(lease.id, &body)
    }

    /// Gives `request.holder` the resource until `now + ttl`, with the next fence. A
    /// compatible read is always given beside any holder. Any other mode on a resource
    /// with a holder is refused, even when that Lease has expired: expiry does not release
    /// it.
    pub fn acquire<S: LeaseStore>(
        &mut self,
        store: &mut S,
        id: LeaseId,
        request: LeaseRequest,
        now: Timestamp,
    ) -> Result<Result<Held, LeaseError>, S::Error> {
        let key = request.resource.key();
        let slot = if request.under.is_some() {
            &self.subs
        } else {
            &self.held
        };
        if request.mode != Mode::CompatibleRead
            && let Some(current) = slot.get(&key)
        {
            return Ok(Err(LeaseError::Held {
                resource: request.resource,
                holder: current.holder,
                lease: current.id,
            }));
        }
        let under = match request.under {
            None => None,
            Some(owner) => match self.find(owner).filter(|o| o.resource.key() == key) {
                Some(o) => Some(Under {
                    lease: o.id,
                    fence: o.fence,
                }),
                None => return Ok(Err(LeaseError::Unknown(owner))),
            },
        };
        let fence = self.next_fence(store, &key)?;
        let lease = Lease {
            id,
            resource: request.resource,
            holder: request.holder,
            mode: request.mode,
            acquired_at: now,
            expires: now.checked_add(request.ttl).unwrap_or(now),
            fence,
            fenced: false,
            under,
            waiting: Vec::new(),
            ttl: request.ttl,
        };
        Self::write(store, &lease)?;
        store.write_fence(&kind_text(key.0), key.1.as_str(), fence.get())?;
        self.fences.insert(key, fence);
        self.put(lease);
        Ok(Ok(Held { lease: id, fence }))
    }

    /// The effect worker's gate, run before `effect_begun`: every presented fence must be
    /// its Lease's current, unfenced fence at the Generation the Lease was bound to, and a
    /// sub-Lease's owner must still hold its fence unfenced.
    pub fn check(&self, presented: &[Presented]) -> Result<(), LeaseError> {
        for p in presented {
            let stale = || LeaseError::Stale {
                resource: p.resource.clone(),
                fence: p.fence,
            };
            let lease = self.find(p.lease).ok_or_else(stale)?;
            if lease.fenced
                || lease.fence != p.fence
                || self.fences.get(&lease.resource.key()) < Some(&p.fence)
            {
                return Err(stale());
            }
            if let Some(under) = lease.under {
                let owner = self.find(under.lease).ok_or_else(stale)?;
                if owner.fenced || owner.fence != under.fence {
                    return Err(stale());
                }
            }
            if lease.resource.generation != p.resource.generation {
                return Err(LeaseError::Generation {
                    resource: p.resource.clone(),
                    bound: lease.resource.generation,
                });
            }
        }
        Ok(())
    }

    /// The fences an effect of `holder` presents: each Lease it holds.
    pub fn presented_by(&self, holder: OperationId) -> Vec<Presented> {
        self.all()
            .filter(|l| l.holder == holder)
            .map(|l| Presented {
                lease: l.id,
                resource: l.resource.clone(),
                fence: l.fence,
            })
            .collect()
    }

    /// The fences an effect of `holder` presents: every Lease it owns plus every borrowed
    /// ancestor Lease in `borrowed`. Any borrowed Lease no longer standing in the table is
    /// refused with [`LeaseError::Unknown`] so the child is fenced immediately.
    pub fn presented_for(
        &self,
        holder: OperationId,
        borrowed: &[LeaseId],
    ) -> Result<Vec<Presented>, LeaseError> {
        let mut out = self.presented_by(holder);
        for &id in borrowed {
            let lease = self.find(id).ok_or(LeaseError::Unknown(id))?;
            if !out.iter().any(|p| p.lease == id) {
                out.push(Presented {
                    lease: lease.id,
                    resource: lease.resource.clone(),
                    fence: lease.fence,
                });
            }
        }
        Ok(out)
    }

    /// Marks the holder as unable to act: from now on its fence is refused.
    pub fn fence<S: LeaseStore>(&mut self, store: &mut S, id: LeaseId) -> Result<(), S::Error> {
        self.change(store, id, |l| l.fenced = true)
    }

    /// Records that `waiter` waits for the Lease's release.
    pub fn wait<S: LeaseStore>(
        &mut self,
        store: &mut S,
        id: LeaseId,
        waiter: OperationId,
    ) -> Result<(), S::Error> {
        self.change(store, id, |l| {
            if !l.waiting.contains(&waiter) {
                l.waiting.push(waiter);
            }
        })
    }

    /// Binds the holder's Lease to the Generation its own write moved the resource to.
    pub fn advance<S: LeaseStore>(
        &mut self,
        store: &mut S,
        id: LeaseId,
        generation: u64,
    ) -> Result<(), S::Error> {
        self.change(store, id, |l| l.resource.generation = generation)
    }

    /// Moves an unfenced Lease's expiry to `now + ttl`.
    pub fn renew<S: LeaseStore>(
        &mut self,
        store: &mut S,
        id: LeaseId,
        now: Timestamp,
        ttl: SignedDuration,
    ) -> Result<(), S::Error> {
        let expires = now.checked_add(ttl).unwrap_or(now);
        self.change(store, id, |l| {
            if !l.fenced {
                l.expires = expires;
            }
        })
    }

    fn change<S: LeaseStore>(
        &mut self,
        store: &mut S,
        id: LeaseId,
        f: impl FnOnce(&mut Lease),
    ) -> Result<(), S::Error> {
        let Some(lease) = self.find_mut(id) else {
            return Ok(());
        };
        f(lease);
        let lease = lease.clone();
        Self::write(store, &lease)
    }

    /// Frees the resource. The holder releases its own Lease, as a clean exit does; anyone
    /// else may release it only once it is fenced.
    pub fn release<S: LeaseStore>(
        &mut self,
        store: &mut S,
        id: LeaseId,
        by: OperationId,
    ) -> Result<Result<Lease, LeaseError>, S::Error> {
        let Some(lease) = self.find(id).cloned() else {
            return Ok(Err(LeaseError::Unknown(id)));
        };
        if by != lease.holder && !lease.fenced {
            return Ok(Err(LeaseError::NotFenced {
                resource: lease.resource,
                holder: lease.holder,
            }));
        }
        store.delete_lease(id)?;
        let key = lease.resource.key();
        if lease.mode == Mode::CompatibleRead {
            if let Some(readers) = self.readers.get_mut(&key) {
                readers.remove(&id);
                if readers.is_empty() {
                    self.readers.remove(&key);
                }
            }
        } else if lease.under.is_some() {
            self.subs.remove(&key);
        } else {
            self.held.remove(&key);
        }
        if !self.has_active_lease(&key) {
            self.fences.remove(&key);
        }
        Ok(Ok(lease))
    }

    /// The expiry sweep at `now`: an expired Lease that another Operation waits for is
    /// fenced, so its holder's next effect is refused and its release can follow. An
    /// owner Lease and a busy claim are never fenced by expiry, and an expired Lease no
    /// one waits for is left as it is: expiry alone never frees a resource.
    pub fn sweep<S: LeaseStore>(
        &mut self,
        store: &mut S,
        now: Timestamp,
    ) -> Result<Vec<Fenced>, S::Error> {
        let due: Vec<(LeaseId, OperationId)> =
            self.due_fences(now).map(|l| (l.id, l.holder)).collect();
        let mut fenced = Vec::with_capacity(due.len());
        for (lease, holder) in due {
            self.fence(store, lease)?;
            fenced.push(Fenced { lease, holder });
        }
        Ok(fenced)
    }

    /// The Leases the expiry sweep fences at `now`, holders and sub-Leases alike: the one
    /// choice [`LeaseState::sweep`] acts on and `Kernel::owed` reads.
    pub fn due_fences(&self, now: Timestamp) -> impl Iterator<Item = &Lease> + '_ {
        let leases = self.held.values().chain(self.subs.values());
        leases.filter(move |l| Self::standing_of(l, now).due_for_fence(now))
    }

    /// Where the resource's Lease stands at `now`.
    pub fn standing(&self, kind: ResourceKind, id: &str, now: Timestamp) -> LeaseAt<'_> {
        match self.holder(kind, id) {
            None => LeaseAt::Free,
            Some(lease) => Self::standing_of(lease, now),
        }
    }

    /// Where the sub-Lease under the owner of a resource stands at `now`: the slot owned
    /// work takes in turn.
    pub fn sub_standing(&self, kind: ResourceKind, id: &str, now: Timestamp) -> LeaseAt<'_> {
        match self.subs.get(&(kind, id.to_owned())) {
            None => LeaseAt::Free,
            Some(lease) => Self::standing_of(lease, now),
        }
    }

    fn standing_of(lease: &Lease, now: Timestamp) -> LeaseAt<'_> {
        if lease.fenced {
            LeaseAt::Fenced(lease)
        } else if !lease.waiting.is_empty() {
            LeaseAt::WaitedOn(lease)
        } else if lease.expires <= now {
            LeaseAt::Expired(lease)
        } else {
            LeaseAt::Held(lease)
        }
    }

    /// Takes `waiter` off every Lease it waited for, as it settles: an Operation that no
    /// longer waits never makes an expired holder fenced.
    pub fn forget<S: LeaseStore>(
        &mut self,
        store: &mut S,
        waiter: OperationId,
    ) -> Result<(), S::Error> {
        let waited: Vec<LeaseId> = self
            .held
            .values()
            .chain(self.subs.values())
            .filter(|l| l.waiting.contains(&waiter))
            .map(|l| l.id)
            .collect();
        for id in waited {
            self.change(store, id, |l| l.waiting.retain(|w| *w != waiter))?;
        }
        Ok(())
    }

    /// Renews each unfenced Lease `holder` holds for its own length from `now`, as each
    /// run of its effect presents them. A busy claim and an owner Lease keep their own
    /// expiry.
    pub fn renew_held<S: LeaseStore>(
        &mut self,
        store: &mut S,
        holder: OperationId,
        now: Timestamp,
    ) -> Result<(), S::Error> {
        let renewed: Vec<(LeaseId, SignedDuration)> = self
            .all()
            .filter(|l| {
                l.holder == holder && !l.fenced && !matches!(l.mode, Mode::Owner | Mode::Busy)
            })
            .map(|l| (l.id, l.ttl))
            .collect();
        for (id, ttl) in renewed {
            self.renew(store, id, now, ttl)?;
        }
        Ok(())
    }

    /// How each of `held`, the Leases an Operation records in its declarations' order,
    /// stands: a workspace Lease is invalidated once `generation_of` its workspace moved
    /// past the Generation it was bound to, which a reader's result reports and a writer's
    /// own step never causes. A Lease no longer in the table is left out.
    pub fn bindings(
        &self,
        held: &[LeaseId],
        generation_of: impl Fn(&ResourceRef) -> Option<u64>,
    ) -> Vec<LeaseBinding> {
        held.iter()
            .filter_map(|id| self.find(*id))
            .map(|l| {
                let binding = match generation_of(&l.resource) {
                    _ if l.fenced => Binding::Fenced,
                    Some(current) if current != l.resource.generation => Binding::Invalidated {
                        current_generation: current,
                    },
                    _ => Binding::Held,
                };
                LeaseBinding {
                    id: l.id,
                    resource: l.resource.clone(),
                    mode: l.mode,
                    fence: l.fence.get(),
                    binding,
                }
            })
            .collect()
    }

    /// The holder of a resource, if any (not a compatible reader).
    pub fn holder(&self, kind: ResourceKind, id: &str) -> Option<&Lease> {
        self.held.get(&(kind, id.to_owned()))
    }

    /// One Lease by ID.
    pub fn find(&self, id: LeaseId) -> Option<&Lease> {
        self.all().find(|l| l.id == id)
    }

    fn find_mut(&mut self, id: LeaseId) -> Option<&mut Lease> {
        if let Some(l) = self.held.values_mut().find(|l| l.id == id) {
            return Some(l);
        }
        if let Some(l) = self.subs.values_mut().find(|l| l.id == id) {
            return Some(l);
        }
        self.readers
            .values_mut()
            .flat_map(|r| r.values_mut())
            .find(|l| l.id == id)
    }

    /// Every Lease: holders, sub-Leases, then readers.
    pub fn all(&self) -> impl Iterator<Item = &Lease> {
        self.held
            .values()
            .chain(self.subs.values())
            .chain(self.readers.values().flat_map(|r| r.values()))
    }

    /// Gives every Lease the next fence of its resource, as a restore does before its
    /// new incarnation acts.
    pub fn reissue<S: LeaseStore>(&mut self, store: &mut S) -> Result<usize, S::Error> {
        let order: Vec<LeaseId> = self
            .held
            .values()
            .chain(self.subs.values())
            .chain(self.readers.values().flat_map(|r| r.values()))
            .map(|l| l.id)
            .collect();
        for id in &order {
            let Some(key) = self.find(*id).map(|l| l.resource.key()) else {
                continue;
            };
            let fence = self.next_fence(store, &key)?;
            store.write_fence(&kind_text(key.0), key.1.as_str(), fence.get())?;
            self.fences.insert(key, fence);
            let owner = self
                .find(*id)
                .and_then(|l| l.under)
                .and_then(|u| self.find(u.lease))
                .map(|o| o.fence);
            self.change(store, *id, |l| {
                l.fence = fence;
                if let (Some(under), Some(owner)) = (l.under.as_mut(), owner) {
                    under.fence = owner;
                }
            })?;
        }
        Ok(order.len())
    }

    /// The last fence a resource took.
    pub fn last_fence(&self, kind: ResourceKind, id: &str) -> Option<Fence> {
        self.fences.get(&(kind, id.to_owned())).copied()
    }
}

fn kind_text(kind: ResourceKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}
