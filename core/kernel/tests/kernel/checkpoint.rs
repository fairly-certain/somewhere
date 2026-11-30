//! The checkpoint boundary (durability/checkpoint.md): a checkpoint pauses its resource's
//! owned writes through its sub-Lease, is refused before its capture when other work of the
//! owner is in flight or unknown, and seals the journal cursor its capture began at in the
//! transaction that records its success. An interrupted, failed or unknown checkpoint never
//! replaces the last sealed one.

use serde_json::{Value, json};
use sw_kernel::checkpoint::Phase;
use sw_kernel::{
    Body, CapabilityDecl, Disposition, Effect, EntryKind, LeaseDecl, Mode, OperationId,
    RegistryBuilder, RegistryError, ResourceKind, SchemaDoc, reason,
};

use super::support::*;

const MACHINE: &str = "apple/int-9";

fn submit(w: &mut World, capability: &str, k: &str) -> OperationId {
    let op = operation_of(
        &w.submit(person(capability, k, json!({"machine": MACHINE})))
            .expect("admitted"),
    );
    w.drive();
    op
}

/// The position of `op`'s last `effect_begun`.
fn began(w: &mut World, op: OperationId) -> sw_kernel::Seq {
    w.kernel()
        .journal(op)
        .iter()
        .rev()
        .find(|e| e.kind() == EntryKind::EffectBegun)
        .map(|e| e.seq)
        .expect("the capture began")
}

fn phase(w: &mut World, op: OperationId) -> Phase {
    let record = w.operation(op);
    Phase::of(&record, w.kernel().journal(op))
}

#[test]
fn registration_refuses_a_checkpoint_without_an_owned_reconcilable_write() {
    let schema = || SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let fakes = Fakes::new();
    let lease = || {
        LeaseDecl::member(
            ResourceKind::Resource,
            Mode::ExclusiveWrite,
            "/machine",
            jiff::SignedDuration::from_mins(10),
        )
    };
    let decl = |effect: Effect, leases: Vec<LeaseDecl>, releases: bool| {
        let mut decl = CapabilityDecl::new(
            name("machine.checkpoint.v1"),
            schema(),
            schema(),
            effect,
            "apple",
        );
        decl.leases = leases;
        decl.checkpoint = true;
        decl.releases = releases;
        decl
    };
    let reconcilable = || Effect::ReconcilableWrite(fakes.apple.clone());
    for refused in [
        // No pause: nothing holds the sub-Lease under the owner.
        interrupted(decl(reconcilable(), vec![lease()], false)),
        // An idempotent capture would run again blind after a kill.
        decl(
            Effect::IdempotentWrite(fakes.apple.clone()),
            vec![lease().owned()],
            false,
        ),
        // A capture that ends its resource.
        interrupted(decl(reconcilable(), vec![lease().owned()], true)),
    ] {
        assert!(matches!(
            RegistryBuilder::new(1).register(refused),
            Err(RegistryError::Ownership { .. })
        ));
    }
    assert!(
        RegistryBuilder::new(1)
            .register(interrupted(decl(
                reconcilable(),
                vec![lease().owned()],
                false
            )))
            .is_ok()
    );
}

#[test]
fn a_checkpoint_seals_the_cursor_its_capture_began_at_and_a_newer_one_supersedes_it() {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    submit(&mut w, "machine.sleep.v1", "sleep-1");
    assert!(
        w.kernel().checkpoint(MACHINE).is_none(),
        "nothing sealed yet"
    );

    let first = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    assert_eq!(w.state(first), "succeeded");
    let boundary = began(&mut w, first);
    let (daemon, epoch) = w.kernel().daemon();
    let record = w.operation(first);
    let sealed = w.kernel().checkpoint(MACHINE).cloned().expect("sealed");
    assert_eq!(sealed.checkpoint, first, "its identity is the Operation's");
    assert_eq!(sealed.key.as_str(), "checkpoint-1");
    assert_eq!(
        (
            sealed.boundary.authority,
            sealed.boundary.epoch,
            sealed.boundary.seq
        ),
        (daemon, epoch, boundary),
        "the cursor its capture began at"
    );
    let result = record.result.clone().expect("a result");
    assert_eq!(
        Some(sealed.at),
        w.kernel()
            .journal(first)
            .iter()
            .find(|e| e.kind() == EntryKind::Result)
            .map(|e| e.at),
        "sealed when its result was recorded"
    );
    assert_eq!(
        sealed.capture,
        json!({"container": "int-9", "status": "running"}),
        "the provider's identity of the capture"
    );
    let seal = result
        .sealed
        .clone()
        .expect("the seal is in the result entry");
    assert_eq!(seal.resource, MACHINE);
    assert_eq!(phase(&mut w, first), Phase::Sealed(seal));
    assert!(
        w.operation(first).owner.is_some(),
        "it acted under the machine's owner"
    );

    // The owner keeps the machine: a checkpoint neither releases nor adopts it.
    assert!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, MACHINE)
            .is_some_and(|l| l.mode == Mode::Owner)
    );

    let second = submit(&mut w, "machine.checkpoint.v1", "checkpoint-2");
    let sealed = w.kernel().checkpoint(MACHINE).cloned().expect("sealed");
    assert_eq!(
        sealed.checkpoint, second,
        "a newer seal supersedes the last"
    );
    assert!(sealed.boundary.seq > boundary);
    assert_eq!(
        w.kernel().checkpoints().count(),
        1,
        "one last seal per resource"
    );

    // The fold is the log's: a restart reads the same last seal.
    w.crash();
    w.open();
    assert_eq!(
        w.kernel().checkpoint(MACHINE).map(|s| s.checkpoint),
        Some(second)
    );
}

#[test]
fn a_failed_checkpoint_leaves_the_last_sealed_one() {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    let first = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    w.fakes.apple.fail();
    let second = submit(&mut w, "machine.checkpoint.v1", "checkpoint-2");
    assert_eq!(w.state(second), "failed");
    assert!(w.operation(second).result.and_then(|r| r.sealed).is_none());
    assert_eq!(
        phase(&mut w, second),
        Phase::Unsealed(sw_kernel::TerminalKind::Failed)
    );
    assert_eq!(
        w.kernel().checkpoint(MACHINE).map(|s| s.checkpoint),
        Some(first)
    );
}

#[test]
fn the_boundary_refuses_a_checkpoint_while_its_owner_holds_an_unknown_write() {
    let mut w = World::new();
    let first = {
        submit(&mut w, "machine.wake.v1", "wake-1");
        submit(&mut w, "machine.checkpoint.v1", "checkpoint-1")
    };
    // A sleep whose answer is lost and whose lookup cannot say ends unknown: the owner
    // keeps the machine, and the sleep's sub-Lease goes.
    w.fakes.apple.lose_answers();
    let sleep = submit(&mut w, "machine.sleep.v1", "sleep-1");
    assert_eq!(w.state(sleep), "outcome_unknown");
    let runs = w.fakes.apple.runs().len();

    let refused = submit(&mut w, "machine.checkpoint.v1", "checkpoint-2");
    let record = w.operation(refused);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.expect("a result").error.expect("an error");
    assert_eq!(error.reason, reason::SW_CHECKPOINT_BOUNDARY);
    assert!(
        error.message.contains(&sleep.to_string()),
        "{}",
        error.message
    );
    assert_eq!(w.fakes.apple.runs().len(), runs, "nothing was captured");
    assert!(
        !w.kernel()
            .journal(refused)
            .iter()
            .any(|e| e.kind() == EntryKind::EffectBegun),
        "refused before its capture began"
    );
    assert_eq!(
        phase(&mut w, refused),
        Phase::Unsealed(sw_kernel::TerminalKind::Failed)
    );
    assert_eq!(
        w.kernel().checkpoint(MACHINE).map(|s| s.checkpoint),
        Some(first),
        "the last sealed checkpoint stands"
    );
}

/// Track D's pin (D1 commit 3): a retire is refused `SW_CHECKPOINT_PINNED` before any
/// effect while a revert that names the checkpoint has not settled, and runs once it has. The
/// machine's last seal stays pinned while the machine exists.
#[test]
fn a_retire_is_refused_while_a_revert_names_the_seal_or_it_is_the_last() {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    let first = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    let second = submit(&mut w, "machine.checkpoint.v1", "checkpoint-2");
    assert_eq!(
        w.kernel().checkpoint(MACHINE).map(|s| s.checkpoint),
        Some(second)
    );
    let named = |w: &mut World, capability: &str, k: &str, checkpoint: OperationId| {
        let op = operation_of(
            &w.submit(person(
                capability,
                k,
                json!({"machine": MACHINE, "checkpoint": checkpoint.to_string()}),
            ))
            .expect("admitted"),
        );
        w.drive();
        op
    };
    let refusal = |w: &mut World, op: OperationId| {
        w.operation(op)
            .result
            .and_then(|r| r.error)
            .map(|e| (e.reason, e.message))
    };
    let began = |w: &mut World, op: OperationId| {
        w.kernel()
            .journal(op)
            .iter()
            .any(|e| e.kind() == EntryKind::EffectBegun)
    };

    w.hold = vec!["machine.revert.v1".into()];
    let revert = named(&mut w, "machine.revert.v1", "revert-1", first);
    let refused = named(&mut w, "machine.checkpoint.retire.v1", "retire-1", first);
    let (why, message) = refusal(&mut w, refused).expect("refused");
    assert_eq!(why, reason::SW_CHECKPOINT_PINNED);
    assert!(message.contains(&revert.to_string()), "{message}");
    assert!(!began(&mut w, refused), "nothing was removed");

    w.hold.clear();
    w.release(0).expect("the revert's answer");
    w.drive();
    assert_eq!(w.state(revert), "succeeded");
    let retired = named(&mut w, "machine.checkpoint.retire.v1", "retire-2", first);
    assert_eq!(
        w.state(retired),
        "succeeded",
        "{:?}",
        refusal(&mut w, retired)
    );

    let last = named(&mut w, "machine.checkpoint.retire.v1", "retire-3", second);
    let (why, message) = refusal(&mut w, last).expect("the last seal is pinned");
    assert_eq!(why, reason::SW_CHECKPOINT_PINNED);
    assert!(message.contains("last seal"), "{message}");
}

#[test]
fn a_checkpoint_pauses_owned_writes_until_it_settles() {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    w.hold = vec!["machine.checkpoint.v1".into()];
    let checkpoint = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    let boundary = began(&mut w, checkpoint);
    assert_eq!(phase(&mut w, checkpoint), Phase::Capturing { boundary });
    // A sleep under the same owner waits for the checkpoint's sub-Lease.
    let sleep = submit(&mut w, "machine.sleep.v1", "sleep-1");
    assert!(
        !w.kernel()
            .journal(sleep)
            .iter()
            .any(|e| e.kind() == EntryKind::EffectBegun),
        "no owned write begins inside the boundary"
    );
    w.hold.clear();
    w.release(0).expect("the capture's answer");
    w.drive();
    assert_eq!(w.state(checkpoint), "succeeded");
    assert_eq!(w.state(sleep), "succeeded");
    let sealed = w.kernel().checkpoint(MACHINE).cloned().expect("sealed");
    let slept = began(&mut w, sleep);
    assert!(
        sealed.boundary.seq < slept,
        "the sleep began after the boundary it does not belong to"
    );
}

/// The gate's first half: a checkpoint interrupted at any journal boundary leaves the last
/// verified one valid. The world kills the daemon after each committed transaction of a
/// second checkpoint in turn, every kill point it has, and checks the last seal after the
/// restart and once recovery settles it.
#[test]
fn a_checkpoint_interrupted_at_every_kill_point_leaves_the_last_sealed_one_valid() {
    for kill in 1.. {
        let mut w = World::new();
        submit(&mut w, "machine.wake.v1", "wake-1");
        let first = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
        // A lookup of the interrupted capture proves it absent, so recovery runs it again.
        w.fakes
            .apple
            .answer(Disposition::absent(w.fakes.apple.observation(), "ledger@7"));

        let mut calls = 0;
        let mut killed = false;
        let submitted = w
            .submit(person(
                "machine.checkpoint.v1",
                "checkpoint-2",
                json!({"machine": MACHINE}),
            ))
            .expect("admitted");
        let second = operation_of(&submitted);
        calls += 1;
        if calls == kill {
            killed = true;
        }
        while !killed {
            let now = w.now;
            let step = w.kernel().step(now).expect("step");
            calls += 1;
            if calls == kill {
                killed = true;
                break;
            }
            let idle = step.effects.is_empty() && step.published.is_empty();
            for request in step.effects {
                let done = block_on(request.run());
                w.kernel().effect_done(done, now).expect("effect done");
                calls += 1;
                if calls == kill {
                    killed = true;
                    break;
                }
            }
            if idle {
                break;
            }
        }
        if !killed {
            // Every kill point of the checkpoint has been tried.
            assert!(kill > 3, "too few kill points: {}", kill - 1);
            eprintln!(
                "checkpoint: the second checkpoint killed at each of its {} kill points",
                kill - 1
            );
            return;
        }
        w.crash();
        w.open();
        let sealed_second = w
            .operation(second)
            .result
            .is_some_and(|r| r.sealed.is_some());
        let last = w.kernel().checkpoint(MACHINE).map(|s| s.checkpoint);
        assert_eq!(
            last,
            Some(if sealed_second { second } else { first }),
            "kill {kill}: the last verified checkpoint after the restart"
        );
        w.drive();
        assert_eq!(w.state(second), "succeeded", "kill {kill}");
        let sealed = w.kernel().checkpoint(MACHINE).cloned().expect("sealed");
        assert_eq!(sealed.checkpoint, second, "kill {kill}");
        assert_eq!(sealed.boundary.seq, began(&mut w, second), "kill {kill}");
        let captures = w
            .fakes
            .apple
            .runs()
            .iter()
            .filter(|a| a.operation == second)
            .count();
        let absences = w
            .operation(second)
            .receipts
            .iter()
            .filter(|r| r.proves_absence())
            .count();
        assert!(
            captures <= 1 + absences,
            "kill {kill}: {captures} captures on {absences} proven absences"
        );
        let journal = w.kernel().journal(second).to_vec();
        let results = journal
            .iter()
            .filter(|e| matches!(&e.body, Body::Result(_)))
            .count();
        assert_eq!(results, 1, "kill {kill}: one result, with its seal");
    }
}

#[test]
fn the_seal_reads_back_from_the_result_entry() {
    let mut w = World::new();
    submit(&mut w, "machine.wake.v1", "wake-1");
    let op = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    let result = w
        .kernel()
        .journal(op)
        .iter()
        .find(|e| e.kind() == EntryKind::Result)
        .cloned()
        .expect("a result entry");
    let members = result.to_json().expect("members");
    let sealed: &Value = members.get("sealed").expect("sealed member");
    assert_eq!(sealed["resource"], MACHINE);
    assert!(
        sealed["boundary"]
            .as_str()
            .is_some_and(|c| c.split(':').count() == 3)
    );
}

/// F60: a live composite that names the machine holds no sub-Lease between its stages, so the
/// boundary refuses a checkpoint there with `SW_CHECKPOINT_COMPOSITE`, naming the
/// composite, and nothing is captured. Once the composite settles a checkpoint seals.
#[test]
fn a_checkpoint_between_a_composites_stages_is_refused_naming_it() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let provision = submit(&mut w, "machine.provision.v1", "provision-1");
    assert_eq!(w.held.len(), 1, "the provision waits on its build");
    let captures = w.fakes.apple.runs().len();
    let refused = submit(&mut w, "machine.checkpoint.v1", "checkpoint-1");
    assert_eq!(w.state(refused), "failed");
    let error = w
        .operation(refused)
        .result
        .and_then(|r| r.error)
        .expect("an error");
    assert_eq!(error.reason, reason::SW_CHECKPOINT_COMPOSITE);
    assert!(
        error.message.contains(&provision.to_string()),
        "the refusal names the composite: {}",
        error.message
    );
    assert_eq!(w.fakes.apple.runs().len(), captures, "nothing was captured");
    assert!(w.kernel().checkpoint(MACHINE).is_none(), "nothing sealed");
    w.hold.clear();
    w.release(0).expect("the build");
    w.drive();
    assert_eq!(w.state(provision), "succeeded");
    let sealed = submit(&mut w, "machine.checkpoint.v1", "checkpoint-2");
    assert_eq!(w.state(sealed), "succeeded");
    assert_eq!(
        w.kernel().checkpoint(MACHINE).map(|s| s.checkpoint),
        Some(sealed)
    );
}
