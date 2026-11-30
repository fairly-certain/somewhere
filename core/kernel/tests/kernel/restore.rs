//! Restore as a controlled ownership transfer (durability/checkpoint.md): a copy of a store
//! opens as a new incarnation, a new daemon identity at the next epoch, with every fence
//! re-issued, and writes nothing until a person establishes its exclusive ownership. Then
//! every open write the copy holds is looked up before it runs again.

use std::path::{Path, PathBuf};

use serde_json::json;
use sw_kernel::{
    Disposition, Kernel, KernelConfig, KernelError, Mode, Opened, OperationIntent, ResourceKind,
    RngIds, reason,
};

use super::support::*;

const MACHINE: &str = "apple/int-9";

fn submit(w: &mut World, capability: &str, k: &str) -> sw_kernel::OperationId {
    let op = operation_of(
        &w.submit(person(capability, k, json!({"machine": MACHINE})))
            .expect("admitted"),
    );
    w.drive();
    op
}

/// Copies the store's files, without its identity, into a new directory, as a checkpoint's
/// copy arrives on a replacement host.
fn copy(from: &Path, to: &Path) -> PathBuf {
    let store = to.join("swd.db");
    for suffix in ["", "-wal", "-shm"] {
        let source = PathBuf::from(format!("{}{suffix}", from.display()));
        if source.exists() {
            std::fs::copy(&source, format!("{}{suffix}", store.display())).expect("copy");
        }
    }
    store
}

/// Restores the copy at `store` into the world, replacing its daemon.
fn restore(w: &mut World, store: &Path) -> Result<sw_kernel::Recovery, KernelError> {
    w.seed += 1;
    let (kernel, recovery) = Kernel::restore(
        store,
        w.fakes.registry(),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(w.seed)),
        w.now,
    )?;
    w.path = store.to_path_buf();
    w.kernel = Some(kernel);
    Ok(recovery)
}

fn me() -> sw_kernel::Principal {
    "example@mac".parse().expect("principal")
}

fn refused_with(result: Result<sw_kernel::Submitted, KernelError>) -> sw_kernel::Refusal {
    match result {
        Err(KernelError::Refused(refusal)) => refusal,
        other => panic!("refused, not {other:?}"),
    }
}

/// The gate's second half: a restored daemon cannot write until exclusive ownership is
/// established, and then acts on fences the copy never held.
#[test]
fn a_restored_daemon_writes_nothing_until_a_person_establishes_its_ownership() {
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1");
    submit(&mut w, "machine.sleep.v1", "sleep-1");
    let checkpoint = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    let (original, epoch) = w.kernel().daemon();
    let owner = w.operation(wake).owner.expect("an owner");
    let owner_fence = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, MACHINE)
        .map(|l| l.fence.get())
        .expect("the owner's Lease");
    // The last fence the machine took in the original: the checkpoint's sub-Lease.
    let presented = w
        .kernel()
        .leases()
        .last_fence(ResourceKind::Resource, MACHINE)
        .map(|f| f.get())
        .expect("a fence");
    let runs = w.fakes.apple.runs().len();
    assert_eq!(
        w.fakes.apple.presented().last(),
        Some(&sw_kernel::DaemonIdentity::alone(original)),
        "the original presents its own identity and no earlier one (F58)"
    );
    w.crash();

    let replacement = tempfile::tempdir().expect("a directory");
    let store = copy(&w.path.clone(), replacement.path());
    w.advance(3600);
    let recovery = restore(&mut w, &store).expect("restored");
    let (daemon, restored_epoch) = w.kernel().daemon();
    assert_eq!(recovery.opened, Opened::Restored { from: original });
    assert_ne!(daemon, original, "a new daemon identity");
    assert_eq!(restored_epoch.get(), epoch.get() + 1, "the next epoch");
    let transfer = recovery.transfer.expect("the transfer waits");
    assert_eq!(
        w.operation(transfer).state.as_str(),
        "waiting",
        "the transfer waits on its establishment"
    );
    assert_eq!(
        std::fs::read_to_string(replacement.path().join("swd.id"))
            .expect("an identity")
            .trim(),
        daemon.to_string()
    );

    // Identities are kept: the owner still holds the machine, on a fence the copy never held.
    let held = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, MACHINE)
        .cloned()
        .expect("the owner's Lease");
    assert_eq!((held.holder, held.mode), (owner, Mode::Owner));
    assert!(held.fence.get() > owner_fence, "every fence is re-issued");
    assert!(
        held.fence.get() > presented,
        "no fence the copy held is current: {} after {presented}",
        held.fence.get()
    );
    let sealed = w.kernel().checkpoint(MACHINE).cloned().expect("sealed");
    assert_eq!(sealed.checkpoint, checkpoint);
    assert_eq!(
        sealed.boundary.authority, original,
        "the seal names the authority that sealed it"
    );

    // Read-only: nothing new is admitted, nothing is delivered but the establishment, and
    // nothing steps.
    let refused = refused_with(w.submit(person(
        "machine.wake.v1",
        "wake-2",
        json!({"machine": MACHINE}),
    )));
    assert_eq!(refused.reason, reason::SW_RESTORE_UNESTABLISHED);
    assert!(refused.message.contains(&transfer.to_string()));
    let now = w.now;
    let cancel = w.kernel().deliver(
        checkpoint,
        OperationIntent::Cancel {
            key: key("cancel-1"),
        },
        &me(),
        now,
    );
    assert_eq!(
        refused_with(cancel).reason,
        reason::SW_RESTORE_UNESTABLISHED
    );
    w.drive();
    assert_eq!(
        w.fakes.apple.runs().len(),
        runs,
        "no effect while transferring"
    );
    assert!(
        w.kernel()
            .by_key(&sw_kernel::Scope::root(me()), &key("wake-2"))
            .is_none(),
        "nothing recorded"
    );
    let unproven = w.kernel().deliver(
        transfer,
        OperationIntent::Establish {
            key: key("establish-1"),
            evidence: " ".into(),
        },
        &me(),
        now,
    );
    assert_eq!(refused_with(unproven).reason, reason::SW_INTENT_ARGUMENTS);

    // A crash before the establishment leaves it read-only.
    w.crash();
    let reopened = w.open();
    assert_eq!(reopened.opened, Opened::Existing);
    assert_eq!(reopened.transfer, Some(transfer));
    assert_eq!(w.kernel().daemon().0, daemon, "the restored identity stays");
    let refused = refused_with(w.submit(person(
        "machine.wake.v1",
        "wake-2",
        json!({"machine": MACHINE}),
    )));
    assert_eq!(refused.reason, reason::SW_RESTORE_UNESTABLISHED);

    // The person establishes ownership with their evidence.
    let now = w.now;
    w.kernel()
        .deliver(
            transfer,
            OperationIntent::Establish {
                key: key("establish-1"),
                evidence: "The original host is powered off and its tailnet node removed.".into(),
            },
            &me(),
            now,
        )
        .expect("established");
    w.drive();
    assert_eq!(w.operation(transfer).state.as_str(), "succeeded");
    let woke = submit(&mut w, "machine.wake.v1", "wake-2");
    assert_eq!(w.state(woke), "succeeded");
    assert_eq!(w.operation(woke).owner, Some(owner), "under the same owner");
    // The provider is shown the new identity, and the original's as the earlier one whose
    // ownership the establishment made this daemon's (F58).
    assert_eq!(
        w.fakes.apple.presented().last(),
        Some(&sw_kernel::DaemonIdentity {
            id: daemon,
            earlier: vec![original],
        })
    );
    let fence = w
        .kernel()
        .leases()
        .last_fence(ResourceKind::Resource, MACHINE)
        .map(|f| f.get())
        .expect("a fence");
    assert!(
        fence > held.fence.get(),
        "the restored wake's sub-Lease took a fence past the re-issued owner's: {fence}"
    );
}

/// A restored daemon awaiting its establishment owes no wake, though its copy holds one the
/// original owed when it stopped: it wakes nothing until a person establishes it. A world
/// frozen so is no world a law may observe, so it is not at rest, and says why.
#[cfg(feature = "faults")]
#[test]
fn a_restored_daemon_awaiting_its_establishment_owes_nothing_and_is_not_at_rest() {
    let mut w = World::new();
    w.hold = vec!["machine.wake.v1".into()];
    operation_of(
        &w.submit(person(
            "machine.wake.v1",
            "wake-1",
            json!({"machine": MACHINE}),
        ))
        .expect("admitted"),
    );
    w.drive();
    submit(&mut w, "machine.sleep.v1", "sleep-1");
    w.hold.clear();
    w.release(0).expect("the wake's answer");
    let now = w.now;
    assert!(
        !w.kernel().owed(now).is_empty(),
        "the original owes the sleep the release of the wake's sub-Lease"
    );
    w.crash();
    let replacement = tempfile::tempdir().expect("a directory");
    let store = copy(&w.path.clone(), replacement.path());
    restore(&mut w, &store).expect("restored");
    assert!(
        !w.kernel().wake_index().pending().is_empty(),
        "the copy holds the wake the original owed"
    );
    assert!(w.kernel().owed(now).is_empty());
    assert_eq!(
        w.kernel().restless(now),
        [sw_kernel::Restless::AwaitingEstablishment]
    );
}

#[test]
fn an_open_write_in_the_copy_is_looked_up_before_it_runs_again() {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    // The original dispatched a sleep whose answer the copy never saw.
    w.hold = vec!["machine.sleep.v1".into()];
    let sleep = submit(&mut w, "machine.sleep.v1", "sleep-1");
    assert_eq!(w.held.len(), 1);
    w.crash();
    let replacement = tempfile::tempdir().expect("a directory");
    let store = copy(&w.path.clone(), replacement.path());
    w.hold.clear();
    let runs = w.fakes.apple.runs().len();
    let recovery = restore(&mut w, &store).expect("restored");
    let transfer = recovery.transfer.expect("the transfer");
    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({"container": "int-9", "status": "stopped"}),
            output: Default::default(),
            summary: "int-9 is stopped.".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    w.drive();
    assert!(
        w.fakes.apple.reconciles().is_empty(),
        "no lookup before the establishment"
    );
    let now = w.now;
    w.kernel()
        .deliver(
            transfer,
            OperationIntent::Establish {
                key: key("establish-1"),
                evidence: "The original laptop was wiped.".into(),
            },
            &me(),
            now,
        )
        .expect("established");
    w.drive();
    assert_eq!(w.fakes.apple.reconciles().len(), 1, "asked first");
    assert_eq!(w.fakes.apple.runs().len(), runs, "never run again");
    assert_eq!(w.state(sleep), "succeeded");
}

/// F59: the reconciliation the establishment owes is journalled with it. A write the copy
/// holds accepted and never begun, which the original may have run after the backup, is
/// looked up after a crash that falls between the establishment and its lookup, and its
/// lookup's answer folds although no effect began in this journal.
#[test]
fn an_open_write_that_never_began_in_the_copy_is_looked_up_after_a_crash_that_follows_the_establishment()
 {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    // The copy is taken once the original accepted the sleep, before it began.
    let sleep = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "sleep-1",
            json!({"machine": MACHINE}),
        ))
        .expect("admitted"),
    );
    w.crash();
    let replacement = tempfile::tempdir().expect("a directory");
    let store = copy(&w.path.clone(), replacement.path());
    let runs = w.fakes.apple.runs().len();
    let recovery = restore(&mut w, &store).expect("restored");
    let transfer = recovery.transfer.expect("the transfer");
    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({"container": "int-9", "status": "stopped"}),
            output: Default::default(),
            summary: "int-9 is stopped.".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    let now = w.now;
    w.kernel()
        .deliver(
            transfer,
            OperationIntent::Establish {
                key: key("establish-1"),
                evidence: "The original laptop was wiped.".into(),
            },
            &me(),
            now,
        )
        .expect("established");
    // One step settles the transfer and journals the resume it owes the sleep. The daemon
    // dies before the next step looks the sleep up.
    let stepped = w.kernel().step(now).expect("the step");
    assert!(
        stepped.effects.is_empty(),
        "nothing runs in the establishing step"
    );
    assert_eq!(w.state(transfer), "succeeded");
    assert!(
        w.kernel().journal(sleep).iter().any(|e| matches!(
            e.body,
            sw_kernel::Body::Admitted(sw_kernel::Admitted::Resume { .. })
        )),
        "the establishment journals the recovery it owes"
    );
    w.crash();
    let reopened = w.open();
    assert!(
        reopened.interrupted.iter().any(|(op, _)| *op == sleep),
        "the reopened daemon recovers the sleep as interrupted: {:?}",
        reopened.interrupted
    );
    w.drive();
    assert_eq!(w.fakes.apple.reconciles().len(), 1, "asked first");
    assert_eq!(w.fakes.apple.runs().len(), runs, "never run again");
    assert_eq!(w.state(sleep), "succeeded");
}

#[test]
fn a_restore_refuses_a_copy_it_cannot_read_and_changes_nothing() {
    let mut w = World::new();
    let empty = tempfile::tempdir().expect("a directory");
    let refused = restore(&mut w, &empty.path().join("swd.db")).expect_err("no store");
    assert!(
        matches!(&refused, KernelError::Refused(r) if r.reason == reason::SW_RESTORE_UNREADABLE),
        "{refused:?}"
    );
    assert!(!empty.path().join("swd.db").exists(), "nothing created");

    let foreign = empty.path().join("other.db");
    std::fs::write(&foreign, b"not a store").expect("write");
    let refused = restore(&mut w, &foreign).expect_err("not ours");
    assert!(
        matches!(&refused, KernelError::Refused(r) if r.reason == reason::SW_RESTORE_UNREADABLE),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read(&foreign).expect("read"),
        b"not a store",
        "never renamed aside or rewritten"
    );
}

/// Leaves a hot rollback journal beside a copy of `store` in `into`, as a power loss inside
/// the first open of a placed export's snapshot does (F163): the snapshot is turned to
/// rollback mode, a write spills its pages into the database after its journal is synced, and
/// the files are taken while it is open, so only the journal says what the database held.
fn hot_journal(store: &Path, into: &Path) -> PathBuf {
    let connection = rusqlite::Connection::open(store).expect("open");
    connection
        .pragma_update(None, "journal_mode", "DELETE")
        .expect("rollback mode");
    connection
        .pragma_update(None, "cache_size", 1)
        .expect("a small cache");
    connection
        .execute_batch("BEGIN IMMEDIATE; CREATE TABLE spill (data BLOB);")
        .expect("begin");
    for _ in 0..64 {
        connection
            .execute("INSERT INTO spill (data) VALUES (randomblob(4096))", [])
            .expect("spill");
    }
    let copied = into.join("swd.db");
    for suffix in ["", "-journal"] {
        std::fs::copy(
            format!("{}{suffix}", store.display()),
            format!("{}{suffix}", copied.display()),
        )
        .expect("copy");
    }
    connection.execute_batch("ROLLBACK").expect("rollback");
    assert!(
        std::fs::metadata(format!("{}-journal", copied.display())).is_ok_and(|m| m.len() > 0),
        "a hot journal beside the copy"
    );
    copied
}

/// F163: a copy whose rollback journal is hot after a power loss is rolled back and restored,
/// not refused as unreadable, and the install check does not call it a store it will set
/// aside.
#[test]
fn a_restore_rolls_a_hot_journal_back_and_the_install_check_does_not_call_it_replaced() {
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1");
    let (original, _) = w.kernel().daemon();
    w.crash();
    let replacement = tempfile::tempdir().expect("a directory");
    let store = copy(&w.path.clone(), replacement.path());
    // Two cuts of the same copy: the install check rolls its journal back, so the restore
    // reads a journal of its own.
    let (checked_cut, restored_cut) = (
        tempfile::tempdir().expect("a directory"),
        tempfile::tempdir().expect("a directory"),
    );
    let checked_store = hot_journal(&store, checked_cut.path());
    let hot = hot_journal(&store, restored_cut.path());

    let checked = sw_kernel::inspect::check_install(&checked_store, &w.fakes.registry())
        .expect("the install check reads the store");
    assert!(
        matches!(checked, sw_kernel::inspect::InstallCheck::Existing(_)),
        "a hot journal is not a store to set aside: {checked:?}"
    );

    let recovery = restore(&mut w, &hot).expect("restored, not refused");
    assert_eq!(recovery.opened, Opened::Restored { from: original });
    assert_eq!(w.state(wake), "succeeded", "the copy's work is whole");
}
