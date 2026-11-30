//! Replication's two halves: the authority's bounded snapshot and a replica's fold of the
//! entries after it, which must hold what the authority's own fold holds.

use std::collections::BTreeSet;

use serde_json::json;
use sw_kernel::replica::{ReplicaFold, Restored};
use sw_kernel::{CapabilityName, FoldSpec, KernelConfig, ViewDecl};

use super::support::*;

fn machines() -> ViewDecl {
    ViewDecl {
        fold: FoldSpec {
            view: "machines".into(),
            key: "/state".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: name("machine.start.v1"),
        rows: "/machine".into(),
        completeness: None,
        source: None,
        updates: Vec::new(),
        resources: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    }
}

fn with_view() -> KernelConfig {
    KernelConfig {
        views: vec![machines()],
        ..Default::default()
    }
}

/// The entries after `after` of the Operations `permit` names, folded into `replica`.
fn follow(
    w: &mut World,
    replica: &mut ReplicaFold,
    after: sw_kernel::Seq,
    permit: &BTreeSet<CapabilityName>,
) -> sw_kernel::Seq {
    let registry = w.fakes.registry();
    let logged = w
        .kernel()
        .reader()
        .expect("a reader")
        .after(after, 10_000)
        .expect("the log");
    let mut through = after;
    for l in logged {
        through = l.cursor.seq;
        let entry = l.entry.expect("an entry this build reads");
        let capability = w
            .kernel()
            .operation(entry.operation)
            .map(|o| o.capability.clone());
        if capability.is_some_and(|c| permit.contains(&c)) {
            let shown = format!("{entry:?}");
            replica
                .apply(&registry, entry, &|_| None)
                .unwrap_or_else(|e| panic!("{e:?} at {shown}"));
        }
    }
    through
}

#[test]
fn a_replica_restored_from_a_snapshot_folds_the_entries_after_it_as_the_authority_does() {
    let mut w = World::with_config(with_view);
    let permit: BTreeSet<CapabilityName> = [name("machine.start.v1")].into();
    let views = vec!["machines".to_owned()];
    w.submit(person(
        "machine.start.v1",
        "a",
        json!({"machine": "apple/a"}),
    ))
    .unwrap();
    w.drive();
    let snapshot = w.kernel().replication_snapshot(&views, &permit, None);
    assert_eq!(snapshot.views.len(), 1);
    assert!(
        snapshot.journals.is_empty(),
        "a settled start is closed at the snapshot: {:?}",
        snapshot.journals
    );
    let mut replica = ReplicaFold::new([machines()]);
    for state in snapshot.views.clone() {
        assert_eq!(replica.restore(state), Restored::Restored);
    }
    // One start still open at the next position: its journal travels in that snapshot.
    w.hold.push("machine.start.v1".into());
    w.submit(person(
        "machine.start.v1",
        "b",
        json!({"machine": "apple/b"}),
    ))
    .unwrap();
    w.drive();
    let open = w.kernel().replication_snapshot(&views, &permit, None);
    assert!(!open.journals.is_empty(), "the held start is open");
    let mut late = ReplicaFold::new([machines()]);
    for state in open.views.clone() {
        late.restore(state);
    }
    for entry in open.journals.clone() {
        late.hold(entry);
    }
    w.hold.clear();
    w.release(0).unwrap();
    w.drive();
    w.submit(person(
        "machine.start.v1",
        "c",
        json!({"machine": "apple/c"}),
    ))
    .unwrap();
    w.drive();
    follow(&mut w, &mut replica, snapshot.cursor.seq, &permit);
    follow(&mut w, &mut late, open.cursor.seq, &permit);
    let now = w.kernel().replication_snapshot(&views, &permit, None);
    assert_eq!(replica.states()[0].state, now.views[0].state);
    assert_eq!(late.states()[0].state, now.views[0].state);
    assert_eq!(
        late.journals().count(),
        0,
        "each start settled, so no journal is held"
    );
}

#[test]
fn a_state_of_another_fold_is_not_restored_and_a_tombstone_leaves_the_views() {
    let mut w = World::with_config(with_view);
    let permit: BTreeSet<CapabilityName> = [name("machine.start.v1")].into();
    let views = vec!["machines".to_owned()];
    w.hold.push("machine.start.v1".into());
    w.submit(person(
        "machine.start.v1",
        "a",
        json!({"machine": "apple/a"}),
    ))
    .unwrap();
    w.drive();
    let snapshot = w.kernel().replication_snapshot(&views, &permit, None);
    let mut other = machines();
    other.fold.key = "/name".into();
    let mut replica = ReplicaFold::new([other]);
    assert_eq!(
        replica.restore(snapshot.views[0].clone()),
        Restored::Unfolded
    );
    assert_eq!(replica.unfolded().collect::<Vec<_>>(), ["machines"]);
    let mut unknown = ReplicaFold::new([]);
    assert_eq!(
        unknown.restore(snapshot.views[0].clone()),
        Restored::Unknown
    );
    for entry in snapshot.journals.clone() {
        replica.hold(entry);
    }
    let operation = snapshot.journals[0].operation;
    let first = snapshot.journals[0].seq;
    let held = replica.journal(operation).len();
    replica.tombstone(operation, |seq| seq > first);
    assert_eq!(replica.journal(operation).len(), 1, "of {held}");
    replica.tombstone(operation, |_| true);
    assert_eq!(replica.journals().count(), 0);
}
