//! Open an actual pre-instance owner and fence as the upgraded daemon.
use super::support::*;
use serde_json::json;
use sw_kernel::{KernelError, Mode, OperationId, ResourceKind};

fn owned(w: &mut World, verb: &str, key: &str, machine: &str) -> OperationId {
    let submission = w
        .submit(person(verb, key, json!({"machine":machine})))
        .expect("admitted");
    let operation = operation_of(&submission);
    w.drive();
    assert_eq!(w.state(operation), "succeeded");
    w.operation(operation).owner.expect("owner")
}

#[test]
fn upgrade_preserves_the_owner_and_fence_until_release() {
    let mut w = World::new();
    let owner = owned(&mut w, "machine.wake.v1", "before", "apple/box");
    let old = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, "apple/box")
        .unwrap()
        .clone();
    assert_eq!(old.mode, Mode::Owner);
    w.crash();
    w.advance(25 * 3600);
    let build = NextBuild::MachineInstances(&["host"]);
    w.open_as(&build).expect("upgrade");
    let same = owned(&mut w, "machine.sleep.v1", "after", "host/box");
    assert_eq!(
        same, owner,
        "a pre-upgrade owner survives even after its TTL"
    );
    let held = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, "host/box")
        .unwrap();
    assert_eq!((held.id, held.fence), (old.id, old.fence));
    assert_eq!(
        w.kernel()
            .leases()
            .all()
            .filter(|l| l.mode == Mode::Owner)
            .count(),
        1
    );
    w.crash();
    w.open_as(&build).expect("reopen");
    assert_eq!(
        owned(&mut w, "machine.remove.v1", "remove", "host/box"),
        owner
    );
    assert_eq!(w.state(owner), "succeeded", "the original wait wakes");
    assert_ne!(
        owned(&mut w, "machine.wake.v1", "recreated", "host/box"),
        owner
    );
    let new = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, "host/box")
        .unwrap();
    assert!(
        new.fence > old.fence,
        "reincarnation cannot reuse an old fence"
    );
}

#[test]
fn upgrade_does_not_assign_a_shared_legacy_owner_to_either_sibling() {
    let mut w = World::new();
    let owner = owned(&mut w, "machine.wake.v1", "before", "apple/box");
    w.crash();
    let build = NextBuild::MachineInstances(&["apple", "emu"]);
    w.open_as(&build).expect("upgrade");
    for id in ["apple", "emu"] {
        let err = w
            .submit(person(
                "machine.sleep.v1",
                id,
                json!({"machine":format!("{id}/box")}),
            ))
            .expect_err("ambiguous old owner must block both aliases");
        assert!(
            matches!(err,KernelError::Refused(ref r) if r.reason.as_str()=="SW_LEASE_HELD" && r.message.contains(&owner.to_string())),
            "{err:?}"
        );
    }
    let a = owned(&mut w, "machine.wake.v1", "new-a", "apple/new");
    w.crash();
    w.open_as(&build).expect("reopen");
    let b = owned(&mut w, "machine.wake.v1", "new-b", "emu/new");
    assert_ne!(a, b, "a modern exact owner never blocks its sibling");
    assert_eq!(w.state(owner), "waiting");
}

#[test]
fn upgrade_waits_for_the_original_writer_and_carries_its_fence_forward() {
    let mut w = World::new();
    let owner = owned(&mut w, "machine.wake.v1", "wake", "apple/box");
    w.hold = vec!["machine.sleep.v1".into()];
    let writer = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "before",
            json!({"machine":"apple/box"}),
        ))
        .unwrap(),
    );
    w.drive();
    let original: Vec<_> = w
        .kernel()
        .leases()
        .presented_by(writer)
        .into_iter()
        .filter(|p| p.resource.kind == ResourceKind::Resource)
        .collect();
    assert_eq!(original.len(), 1);
    w.crash();
    let build = NextBuild::MachineInstances(&["host"]);
    w.open_as(&build).unwrap();
    let now = w.now;
    let leases = w.kernel().leases();
    assert_eq!(
        leases
            .standing(ResourceKind::Resource, "host/box", now)
            .holder()
            .unwrap()
            .holder,
        owner
    );
    assert_eq!(
        leases
            .sub_standing(ResourceKind::Resource, "host/box", now)
            .holder()
            .unwrap()
            .holder,
        writer
    );
    assert_eq!(
        leases.last_fence(ResourceKind::Resource, "host/box"),
        Some(original[0].fence)
    );
    let next = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "after",
            json!({"machine":"host/box"}),
        ))
        .unwrap(),
    );
    assert_eq!(w.state(next), "waiting", "the old sub-lease still holds");
    assert!(w.kernel().leases().check(&original).is_ok());
}

#[test]
fn a_new_exact_instance_cannot_take_a_still_held_legacy_key() {
    let mut w = World::new();
    let owner = owned(&mut w, "machine.wake.v1", "before", "apple/box");
    w.crash();
    w.open_as(&NextBuild::MachineInstances(&["host"])).unwrap();
    assert_eq!(
        owned(&mut w, "machine.sleep.v1", "after", "host/box"),
        owner
    );
    w.crash();
    w.open_as(&NextBuild::MachineInstances(&["host", "apple"]))
        .unwrap();
    let err = w
        .submit(person(
            "machine.sleep.v1",
            "new-exact",
            json!({"machine":"apple/box"}),
        ))
        .expect_err("old key is still in use");
    assert!(
        matches!(err,KernelError::Refused(r) if r.reason.as_str()=="SW_LEASE_HELD" && r.message.contains(&owner.to_string()))
    );
}

#[test]
fn upgrade_keeps_released_fences_and_late_provider_configuration() {
    let mut w = World::new();
    let _ = owned(&mut w, "machine.wake.v1", "wake", "apple/free");
    let _ = owned(&mut w, "machine.remove.v1", "remove", "apple/free");
    let owner = owned(&mut w, "machine.wake.v1", "live", "apple/live");
    w.crash();
    w.open_as(&NextBuild::UnrelatedInstance).unwrap();
    w.crash();
    w.open_as(&NextBuild::MachineInstances(&["host"])).unwrap();
    let _ = owned(&mut w, "machine.wake.v1", "recreate", "host/free");
    let held = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, "host/free")
        .unwrap();
    assert!(
        held.fence.get() > 3,
        "new owner, wake and remove all took fences"
    );
    assert_eq!(
        owned(&mut w, "machine.sleep.v1", "upgrade", "host/live"),
        owner
    );
}

#[test]
fn upgrade_refuses_mixed_owners_instead_of_hiding_either_lease() {
    // A rollback can write the old kind key while the new instance key is held.
    let mut w = World::new();
    let build = NextBuild::MachineInstances(&["host"]);
    w.crash();
    w.open_as(&build).unwrap();
    let exact = owned(&mut w, "machine.wake.v1", "modern", "host/box");
    w.crash();
    w.open_as(&NextBuild::This).unwrap();
    let legacy = owned(&mut w, "machine.wake.v1", "rolled-back", "apple/box");
    assert_ne!(exact, legacy);
    w.crash();
    w.open_as(&build).unwrap();
    for (instance, owner) in [("host", exact), ("apple", legacy)] {
        let name = format!("{instance}/box");
        let held = w
            .kernel()
            .leases()
            .holder(ResourceKind::Resource, &name)
            .unwrap();
        assert_eq!(held.holder, owner, "each original lease stays visible");
        let err = w
            .submit(person(
                "machine.sleep.v1",
                instance,
                json!({"machine":name}),
            ))
            .expect_err("mixed owners require intervention");
        assert!(
            matches!(err, KernelError::Refused(ref r) if r.reason.as_str()=="SW_LEASE_HELD"),
            "{err:?}"
        );
    }
    assert_eq!(w.state(exact), "waiting");
    assert_eq!(w.state(legacy), "waiting");
}

#[test]
fn a_reopened_active_owner_advances_past_the_other_spellings_released_fences() {
    // Restore after a rollback. One spelling has a live owner, the other only
    // a history of higher fences. Rebinding may not reuse one of those fences.
    let histories = [false, true].map(|keep_exact| {
        let mut w = World::new();
        let upgraded = NextBuild::MachineInstances(&["host"]);
        w.crash();
        w.open_as(&upgraded).unwrap();
        let exact = owned(&mut w, "machine.wake.v1", "exact", "host/box");
        let retired = |w: &mut World, name: &str| {
            let _ = owned(w, "machine.sleep.v1", "first", name);
            let _ = owned(w, "machine.wake.v1", "second", name);
            let fence = w
                .kernel()
                .leases()
                .last_fence(ResourceKind::Resource, name)
                .unwrap();
            let _ = owned(w, "machine.remove.v1", "released", name);
            fence.get() + 1
        };
        let (owner, previous) = if keep_exact {
            w.crash();
            w.open_as(&NextBuild::This).unwrap();
            let _ = owned(&mut w, "machine.wake.v1", "legacy", "apple/box");
            (exact, retired(&mut w, "apple/box"))
        } else {
            let previous = retired(&mut w, "host/box");
            w.crash();
            w.open_as(&NextBuild::This).unwrap();
            let old = owned(&mut w, "machine.wake.v1", "legacy", "apple/box");
            (old, previous)
        };
        w.crash();
        w.open_as(&upgraded).unwrap();
        assert_eq!(
            owned(&mut w, "machine.sleep.v1", "resumed", "host/box"),
            owner
        );
        let next = w
            .kernel()
            .leases()
            .last_fence(ResourceKind::Resource, "host/box")
            .unwrap();
        (previous, next.get())
    });
    assert!(
        histories.iter().all(|(prior, next)| next > prior),
        "a new writer must advance past both histories (previous, next): {histories:?}"
    );
}
