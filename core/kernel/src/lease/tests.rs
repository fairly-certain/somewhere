//! The Lease rules on a real store, and property tests over random sequences of
//! acquisitions, releases, fences and expiry sweeps.

use std::collections::BTreeMap;

use proptest::prelude::*;
use sw_store::Store;

use super::*;
use crate::id::{IdSource, RngIds};
use crate::{Binding, Code, Refusal, Under};

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn t0() -> Timestamp {
    at("2026-11-03T15:00:00Z")
}

struct World {
    _dir: tempfile::TempDir,
    store: Store,
    table: LeaseTable,
    ids: RngIds,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
        Self {
            _dir: dir,
            store,
            table: LeaseTable::default(),
            ids: RngIds::seeded(1),
        }
    }

    fn op(&mut self) -> OperationId {
        OperationId::from_parts(t0(), self.ids.random())
    }

    fn acquire(&mut self, request: LeaseRequest) -> Result<Held, LeaseError> {
        let id = LeaseId::from_parts(t0(), self.ids.random());
        let table = &mut self.table;
        self.store
            .full(|tx| table.acquire(tx, id, request, t0()))
            .unwrap()
    }

    fn with<T>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, Full>, &mut LeaseTable) -> Result<T, StoreError>,
    ) -> T {
        let table = &mut self.table;
        self.store.full(|tx| f(tx, table)).unwrap()
    }

    fn reloaded(&self) -> LeaseTable {
        LeaseTable::load(&self.store.reader().unwrap()).unwrap()
    }
}

fn workspace(generation: u64) -> ResourceRef {
    ResourceRef {
        kind: ResourceKind::Workspace,
        id: "ws:int-9313#core".into(),
        generation,
    }
}

fn request(resource: ResourceRef, holder: OperationId, mode: Mode) -> LeaseRequest {
    LeaseRequest {
        resource,
        holder,
        mode,
        ttl: SignedDuration::from_mins(10),
        under: None,
    }
}

#[test]
fn one_writer_beside_any_readers_and_the_fence_moves_on() {
    let mut w = World::new();
    let (a, b, reader) = (w.op(), w.op(), w.op());
    let first = w
        .acquire(request(workspace(3), a, Mode::ExclusiveWrite))
        .unwrap();
    assert_eq!(first.fence.get(), 1);
    assert!(matches!(
        w.acquire(request(workspace(3), b, Mode::ExclusiveWrite)),
        Err(LeaseError::Held { holder, .. }) if holder == a
    ));
    let read = w
        .acquire(request(workspace(3), reader, Mode::CompatibleRead))
        .unwrap();
    assert!(
        read.fence > first.fence,
        "a reader takes the next fence too"
    );

    w.with(|tx, t| t.release(tx, first.lease, a)).unwrap();
    let second = w
        .acquire(request(workspace(3), b, Mode::ExclusiveWrite))
        .unwrap();
    assert!(second.fence > read.fence);
    let old = Presented {
        lease: first.lease,
        resource: workspace(3),
        fence: first.fence,
    };
    assert!(w.table.check(&[old]).is_err(), "the old holder is refused");
    assert_eq!(w.reloaded(), w.table, "the rows are the table");
}

#[test]
fn a_lease_is_bound_to_the_resource_generation() {
    let mut w = World::new();
    let a = w.op();
    let held = w
        .acquire(request(workspace(3), a, Mode::ExclusiveWrite))
        .unwrap();
    let recreated = Presented {
        lease: held.lease,
        resource: workspace(4),
        fence: held.fence,
    };
    let refusal: Refusal = w.table.check(&[recreated]).unwrap_err().into();
    assert_eq!(refusal.code, Code::StaleGeneration);
    w.with(|tx, t| t.advance(tx, held.lease, 4));
    let current = w.table.presented_by(a);
    assert_eq!(current[0].resource.generation, 4);
    assert!(w.table.check(&current).is_ok());
}

#[test]
fn expiry_fences_only_what_something_waits_for_and_never_an_owner_or_a_busy_claim() {
    let mut w = World::new();
    let (writer, waiter, owner, busy) = (w.op(), w.op(), w.op(), w.op());
    let lonely = w
        .acquire(request(workspace(1), writer, Mode::ExclusiveWrite))
        .unwrap();
    let machine = ResourceRef {
        kind: ResourceKind::Resource,
        id: "machine:int-9313".into(),
        generation: 1,
    };
    let owned = w.acquire(request(machine, owner, Mode::Owner)).unwrap();
    let claim = w
        .acquire(request(ResourceRef::busy(busy), busy, Mode::Busy))
        .unwrap();
    for lease in [owned.lease, claim.lease] {
        w.with(|tx, t| t.wait(tx, lease, waiter));
    }
    let later = t0() + SignedDuration::from_hours(1);
    assert!(w.with(|tx, t| t.sweep(tx, later)).is_empty());
    assert!(w.table.check(&w.table.presented_by(writer)).is_ok());

    w.with(|tx, t| t.wait(tx, lonely.lease, waiter));
    let soon = t0() + SignedDuration::from_mins(5);
    assert!(
        w.with(|tx, t| t.sweep(tx, soon)).is_empty(),
        "not yet expired"
    );
    let fenced = w.with(|tx, t| t.sweep(tx, later));
    assert_eq!(
        fenced,
        [Fenced {
            lease: lonely.lease,
            holder: writer
        }]
    );
    assert!(w.table.check(&w.table.presented_by(writer)).is_err());
    assert!(w.table.check(&w.table.presented_by(owner)).is_ok());
    // Fenced first, then released by someone else, then a new holder.
    w.with(|tx, t| t.release(tx, lonely.lease, waiter)).unwrap();
    assert!(
        w.acquire(request(workspace(1), waiter, Mode::ExclusiveWrite))
            .is_ok()
    );
}

#[test]
fn a_lease_stands_free_held_waited_on_expired_or_fenced_and_a_settled_waiter_is_forgotten() {
    let mut w = World::new();
    let (holder, waiter) = (w.op(), w.op());
    let id = "ws:int-9313#core";
    assert_eq!(
        w.table.standing(ResourceKind::Workspace, id, t0()),
        LeaseAt::Free
    );
    let held = w
        .acquire(request(workspace(0), holder, Mode::ExclusiveWrite))
        .unwrap();
    assert!(matches!(
        w.table.standing(ResourceKind::Workspace, id, t0()),
        LeaseAt::Held(l) if l.id == held.lease
    ));
    let later = t0() + SignedDuration::from_hours(1);
    assert!(
        matches!(
            w.table.standing(ResourceKind::Workspace, id, later),
            LeaseAt::Expired(_)
        ),
        "expired with nobody waiting, and still held"
    );
    // Each run of the holder's effect renews it.
    w.with(|tx, t| t.renew_held(tx, holder, later));
    assert!(matches!(
        w.table.standing(ResourceKind::Workspace, id, later),
        LeaseAt::Held(_)
    ));
    w.with(|tx, t| t.wait(tx, held.lease, waiter));
    assert!(matches!(
        w.table.standing(ResourceKind::Workspace, id, later),
        LeaseAt::WaitedOn(_)
    ));
    // The waiter settles: nobody waits, so expiry never fences the holder.
    w.with(|tx, t| t.forget(tx, waiter));
    let much_later = later + SignedDuration::from_hours(1);
    assert!(w.with(|tx, t| t.sweep(tx, much_later)).is_empty());
    w.with(|tx, t| t.wait(tx, held.lease, waiter));
    assert_eq!(w.with(|tx, t| t.sweep(tx, much_later)).len(), 1);
    assert!(matches!(
        w.table.standing(ResourceKind::Workspace, id, much_later),
        LeaseAt::Fenced(_)
    ));
    let bindings = w.table.bindings(&[held.lease], |_| Some(0));
    assert_eq!(bindings[0].binding, Binding::Fenced);
    w.with(|tx, t| t.release(tx, held.lease, waiter)).unwrap();
    assert_eq!(
        w.table.standing(ResourceKind::Workspace, id, much_later),
        LeaseAt::Free
    );
    assert_eq!(w.reloaded(), w.table, "the rows are the table");
}

#[test]
fn a_reader_bound_to_an_earlier_generation_is_invalidated_and_a_writer_is_not() {
    let mut w = World::new();
    let (writer, reader) = (w.op(), w.op());
    let write = w
        .acquire(request(workspace(0), writer, Mode::ExclusiveWrite))
        .unwrap();
    let read = w
        .acquire(request(workspace(0), reader, Mode::CompatibleRead))
        .unwrap();
    w.with(|tx, t| t.advance(tx, write.lease, 1));
    let now = |_: &ResourceRef| Some(1);
    assert_eq!(
        w.table.bindings(&[write.lease], now)[0].binding,
        Binding::Held
    );
    assert_eq!(
        w.table.bindings(&[read.lease], now)[0].binding,
        Binding::Invalidated {
            current_generation: 1
        }
    );
}

#[test]
fn only_the_holder_releases_an_unfenced_lease() {
    let mut w = World::new();
    let (a, b) = (w.op(), w.op());
    let held = w
        .acquire(request(workspace(1), a, Mode::ExclusiveWrite))
        .unwrap();
    assert!(matches!(
        w.with(|tx, t| t.release(tx, held.lease, b)),
        Err(LeaseError::NotFenced { .. })
    ));
    w.with(|tx, t| t.fence(tx, held.lease));
    assert!(w.with(|tx, t| t.release(tx, held.lease, b)).is_ok());
}

#[test]
fn an_effect_under_a_fenced_owner_is_refused() {
    let mut w = World::new();
    let (owner, step) = (w.op(), w.op());
    let machine = ResourceRef {
        kind: ResourceKind::Resource,
        id: "machine:int-9313".into(),
        generation: 1,
    };
    let owned = w
        .acquire(request(machine.clone(), owner, Mode::Owner))
        .unwrap();
    let mut sub = request(machine.clone(), step, Mode::ExclusiveWrite);
    sub.under = Some(owned.lease);
    let held = w.acquire(sub).unwrap();
    assert_eq!(
        w.table.find(held.lease).unwrap().under,
        Some(Under {
            lease: owned.lease,
            fence: owned.fence
        })
    );
    assert!(w.table.check(&w.table.presented_by(step)).is_ok());
    w.with(|tx, t| t.fence(tx, owned.lease));
    assert!(w.table.check(&w.table.presented_by(step)).is_err());
    assert_eq!(w.reloaded(), w.table);
}

#[test]
fn owned_work_takes_the_one_sub_lease_in_turn_and_the_owner_keeps_the_resource() {
    let mut w = World::new();
    let (owner, start, stop) = (w.op(), w.op(), w.op());
    let machine = ResourceRef {
        kind: ResourceKind::Resource,
        id: "apple/int-9313".into(),
        generation: 1,
    };
    let owned = w
        .acquire(request(machine.clone(), owner, Mode::Owner))
        .unwrap();
    let under = |holder| {
        let mut sub = request(machine.clone(), holder, Mode::ExclusiveWrite);
        sub.under = Some(owned.lease);
        sub
    };
    let first = w.acquire(under(start)).unwrap();
    assert!(
        matches!(w.acquire(under(stop)), Err(LeaseError::Held { holder, .. }) if holder == start),
        "a stop waits for an unfinished start's sub-Lease"
    );
    // A Lease outside the owner is refused while the owner holds the resource.
    assert!(matches!(
        w.acquire(request(machine.clone(), stop, Mode::ExclusiveWrite)),
        Err(LeaseError::Held { holder, .. }) if holder == owner
    ));
    // A sub-Lease under another resource's owner is no Lease at all.
    let mut astray = request(
        ResourceRef {
            id: "apple/int-0001".into(),
            ..machine.clone()
        },
        stop,
        Mode::ExclusiveWrite,
    );
    astray.under = Some(owned.lease);
    assert!(matches!(w.acquire(astray), Err(LeaseError::Unknown(_))));
    assert_eq!(w.reloaded(), w.table);
    assert!(w.with(|tx, t| t.release(tx, first.lease, start)).is_ok());
    assert_eq!(
        w.table
            .holder(ResourceKind::Resource, "apple/int-9313")
            .map(|l| l.holder),
        Some(owner),
        "releasing the sub-Lease leaves the owner's"
    );
    let second = w.acquire(under(stop)).unwrap();
    assert!(second.fence > first.fence, "fences only increase");
    assert!(w.table.check(&w.table.presented_by(stop)).is_ok());
    assert_eq!(w.reloaded(), w.table);
}

/// One step of a random Lease history.
#[derive(Debug, Clone)]
enum Step {
    Acquire {
        resource: u8,
        holder: u8,
        mode: Mode,
    },
    Release {
        lease: u8,
        by: u8,
    },
    Fence {
        lease: u8,
    },
    Wait {
        lease: u8,
        waiter: u8,
    },
    Sweep {
        minutes: u8,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let mode = prop::sample::select(
        &[
            Mode::ExclusiveWrite,
            Mode::CompatibleRead,
            Mode::Owner,
            Mode::Busy,
        ][..],
    );
    prop_oneof![
        (0..3u8, 0..4u8, mode).prop_map(|(resource, holder, mode)| Step::Acquire {
            resource,
            holder,
            mode
        }),
        (0..8u8, 0..4u8).prop_map(|(lease, by)| Step::Release { lease, by }),
        (0..8u8).prop_map(|lease| Step::Fence { lease }),
        (0..8u8, 0..4u8).prop_map(|(lease, waiter)| Step::Wait { lease, waiter }),
        (0..30u8).prop_map(|minutes| Step::Sweep { minutes }),
    ]
}

// ast-grep-ignore: proptest-names-an-invariant -- debt(invariant): the Lease table rules over any history; to run check_all over a kernel instead of its own checks
proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    /// Over any history: one holder per resource, fences that only increase per resource,
    /// a refused presentation for every fenced or replaced Lease, no owner or busy claim
    /// fenced by expiry, nothing fenced that no one waits for, and rows equal to the table.
    #[test]
    fn the_lease_rules_hold_over_any_history(steps in prop::collection::vec(step(), 1..40)) {
        let mut w = World::new();
        let ops: Vec<OperationId> = (0..4).map(|_| w.op()).collect();
        let mut leases: Vec<(LeaseId, Fence, OperationId)> = Vec::new();
        let mut last: BTreeMap<String, Fence> = BTreeMap::new();
        let mut now = t0();
        for step in steps {
            match step {
                Step::Acquire { resource, holder, mode } => {
                    let r = if mode == Mode::Busy {
                        ResourceRef::busy(ops[usize::from(holder)])
                    } else {
                        ResourceRef { kind: ResourceKind::Resource, id: format!("r{resource}"), generation: 1 }
                    };
                    let had_holder = w.table.holder(r.kind, &r.id).is_some();
                    let id = LeaseId::from_parts(now, w.ids.random());
                    let table = &mut w.table;
                    let got = w.store.full(|tx| table.acquire(tx, id, request(r.clone(), ops[usize::from(holder)], mode), now)).unwrap();
                    match got {
                        Ok(held) => {
                            prop_assert!(mode == Mode::CompatibleRead || !had_holder);
                            if let Some(previous) = last.get(&r.id) {
                                prop_assert!(held.fence > *previous, "fences only increase");
                            }
                            last.insert(r.id.clone(), held.fence);
                            leases.push((held.lease, held.fence, ops[usize::from(holder)]));
                        }
                        Err(LeaseError::Held { .. }) => prop_assert!(had_holder && mode != Mode::CompatibleRead),
                        Err(other) => prop_assert!(false, "{other}"),
                    }
                }
                Step::Release { lease, by } => {
                    if let Some(&(id, _, holder)) = leases.get(usize::from(lease)) {
                        let fenced = w.table.find(id).is_some_and(|l| l.fenced);
                        let by = ops[usize::from(by)];
                        let result = w.with(|tx, t| t.release(tx, id, by));
                        if w.table.find(id).is_some() {
                            prop_assert!(result.is_err());
                            prop_assert!(by != holder && !fenced);
                        }
                    }
                }
                Step::Fence { lease } => {
                    if let Some(&(id, _, _)) = leases.get(usize::from(lease)) {
                        w.with(|tx, t| t.fence(tx, id));
                    }
                }
                Step::Wait { lease, waiter } => {
                    if let Some(&(id, _, _)) = leases.get(usize::from(lease)) {
                        let waiter = ops[usize::from(waiter)];
                        w.with(|tx, t| t.wait(tx, id, waiter));
                    }
                }
                Step::Sweep { minutes } => {
                    now += SignedDuration::from_mins(i64::from(minutes));
                    let before = w.table.clone();
                    let fenced = w.with(|tx, t| t.sweep(tx, now));
                    for f in fenced {
                        let lease = before.find(f.lease).unwrap();
                        prop_assert!(!matches!(lease.mode, Mode::Owner | Mode::Busy));
                        prop_assert!(!lease.waiting.is_empty() && lease.expires <= now);
                    }
                }
            }
            for &(id, fence, _) in &leases {
                if let Some(lease) = w.table.find(id) {
                    let presented = Presented { lease: id, resource: lease.resource.clone(), fence };
                    prop_assert_eq!(w.table.check(&[presented]).is_ok(), !lease.fenced);
                } else {
                    let presented = Presented { lease: id, resource: ResourceRef::busy(ops[0]), fence };
                    prop_assert!(w.table.check(&[presented]).is_err(), "a released Lease is refused");
                }
            }
        }
        prop_assert_eq!(w.reloaded(), w.table);
    }
}

#[test]
fn fences_stay_bounded_in_memory_and_monotonic_across_release_and_reopen() {
    let mut w = World::new();
    let holder = w.op();
    let reader = w.op();
    let resources: Vec<ResourceRef> = (0..500)
        .map(|i| ResourceRef {
            kind: ResourceKind::Resource,
            id: format!("res-{i:04}"),
            generation: 1,
        })
        .collect();

    for res in &resources {
        let held = w
            .acquire(request(res.clone(), holder, Mode::ExclusiveWrite))
            .unwrap();
        assert_eq!(held.fence.get(), 1);
        assert_eq!(w.table.fences_len(), 1);
        w.with(|tx, t| t.release(tx, held.lease, holder)).unwrap();
        assert_eq!(w.table.fences_len(), 0);
    }

    // All 500 historical fences remain durably in SQLite while RAM holds zero.
    let db_count: i64 = w
        .store
        .with_reader(|conn| {
            conn.query_row("SELECT COUNT(*) FROM fences", [], |r| r.get(0))
                .map_err(sw_store::StoreError::from)
        })
        .unwrap();
    assert_eq!(db_count, 500);
    assert_eq!(w.table.fences_len(), 0);

    // Reload from SQLite: still zero in-memory fences.
    let mut reloaded = w.reloaded();
    assert_eq!(reloaded.fences_len(), 0);

    // Re-acquire a released resource live and after reload: fence advances monotonically to 2.
    let target = resources[42].clone();
    let held_again = w
        .acquire(request(target.clone(), holder, Mode::ExclusiveWrite))
        .unwrap();
    assert_eq!(held_again.fence.get(), 2);
    assert_eq!(w.table.fences_len(), 1);
    let read_lease = w
        .acquire(request(target.clone(), reader, Mode::CompatibleRead))
        .unwrap();
    assert_eq!(read_lease.fence.get(), 3);
    assert_eq!(w.table.fences_len(), 1);
    // Releasing the writer while the reader remains keeps the fence cached.
    w.with(|tx, t| t.release(tx, held_again.lease, holder))
        .unwrap();
    assert_eq!(w.table.fences_len(), 1);
    assert_eq!(
        w.table.last_fence(target.kind, &target.id).map(|f| f.get()),
        Some(3)
    );
    w.with(|tx, t| t.release(tx, read_lease.lease, reader))
        .unwrap();
    assert_eq!(w.table.fences_len(), 0);

    // Reloaded table also advances monotonically via on-demand PK lookup.
    let id = LeaseId::from_parts(t0(), w.ids.random());
    let req = request(resources[7].clone(), holder, Mode::ExclusiveWrite);
    let held_reloaded = w
        .store
        .full(|tx| reloaded.acquire(tx, id, req, t0()))
        .unwrap()
        .unwrap();
    assert_eq!(held_reloaded.fence.get(), 2);
    assert_eq!(reloaded.fences_len(), 1);
}
