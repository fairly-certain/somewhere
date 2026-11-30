//! Owners (ownership design, decision 1): the owner Operation created with the first owned
//! Operation, sub-Leases taken in turn under it, an unknown that leaves the owner holding
//! the resource, the release a releasing capability wakes, a person's resolution, and the
//! owner's re-pin at every epoch.

use serde_json::{Value, json};
use sw_kernel::{
    Admitted, Body, Disposition, Mode, OWN, Operation, OperationId, OperationIntent, Principal,
    Resolution, ResourceKind, WaitSubject,
};

use super::support::*;

#[test]
fn registration_refuses_an_owner_lease_and_a_release_without_an_owned_lease() {
    use sw_kernel::{CapabilityDecl, Effect, LeaseDecl, RegistryBuilder, RegistryError, SchemaDoc};
    let schema = || SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let fakes = Fakes::new();
    let decl = |leases: Vec<LeaseDecl>, releases: bool| {
        let mut decl = CapabilityDecl::new(
            name("machine.remove.v1"),
            schema(),
            schema(),
            Effect::ReconcilableWrite(fakes.apple.clone()),
            "apple",
        );
        decl.leases = leases;
        decl.releases = releases;
        interrupted(decl)
    };
    let lease = |mode| {
        LeaseDecl::member(
            ResourceKind::Resource,
            mode,
            "/machine",
            jiff::SignedDuration::from_mins(10),
        )
    };
    for refused in [
        decl(vec![lease(Mode::Owner)], false),
        decl(vec![lease(Mode::ExclusiveWrite)], true),
        decl(vec![lease(Mode::CompatibleRead).owned()], false),
        decl(
            vec![
                lease(Mode::ExclusiveWrite).owned(),
                lease(Mode::ExclusiveWrite).owned(),
            ],
            false,
        ),
    ] {
        assert!(matches!(
            RegistryBuilder::new(1).register(refused),
            Err(RegistryError::Ownership { .. })
        ));
    }
    assert!(
        RegistryBuilder::new(1)
            .register(decl(vec![lease(Mode::ExclusiveWrite).owned()], true))
            .is_ok()
    );
}

fn machine(name: &str) -> Value {
    json!({"machine": name})
}

fn owners(w: &mut World, resource: &str) -> Vec<Operation> {
    w.kernel()
        .operations()
        .filter(|r| {
            r.capability.as_str() == OWN
                && r.arguments.get("id").and_then(Value::as_str) == Some(resource)
        })
        .cloned()
        .collect()
}

fn me() -> Principal {
    "example@mac".parse().expect("principal")
}

fn submit(w: &mut World, capability: &str, k: &str, name: &str) -> OperationId {
    let op = operation_of(
        &w.submit(person(capability, k, machine(name)))
            .expect("admitted"),
    );
    w.drive();
    op
}

#[test]
fn the_first_owned_operation_creates_its_owner_and_acts_under_a_sub_lease() {
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    assert_eq!(w.state(wake), "succeeded");
    let owners = owners(&mut w, "apple/int-9");
    assert_eq!(owners.len(), 1, "one owner per resource");
    let owner = &owners[0];
    assert_eq!(owner.key.as_str(), "owner/resource/apple/int-9");
    assert!(
        matches!(owner.principal, Principal::Daemon(_)),
        "the daemon's own"
    );
    assert_eq!(owner.state.as_str(), "waiting");
    let waiting = owner.waiting.as_ref().expect("the owner waits");
    assert_eq!(
        waiting.subjects[0].subject,
        WaitSubject::ResourceReleased("apple/int-9".into())
    );
    assert_eq!(w.operation(wake).owner, Some(owner.id));
    let held = w
        .kernel()
        .leases()
        .holder(ResourceKind::Resource, "apple/int-9")
        .cloned()
        .expect("the owner holds the machine");
    assert_eq!((held.holder, held.mode), (owner.id, Mode::Owner));
    assert!(
        w.kernel().leases().all().all(|l| l.holder != wake),
        "the wake's sub-Lease went with its settlement"
    );

    // The next owned Operation finds the owner and acts under it.
    let sleep = submit(&mut w, "machine.sleep.v1", "sleep-1", "apple/int-9");
    assert_eq!(w.state(sleep), "succeeded");
    assert_eq!(w.operation(sleep).owner, Some(owner.id));
    assert_eq!(owners_count(&mut w, "apple/int-9"), 1);
}

fn owners_count(w: &mut World, resource: &str) -> usize {
    owners(w, resource).len()
}

#[test]
fn a_second_owned_write_waits_for_the_sub_lease_and_then_takes_it() {
    let mut w = World::new();
    w.hold = vec!["machine.wake.v1".into()];
    let wake = operation_of(
        &w.submit(person("machine.wake.v1", "wake-1", machine("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    let sleep = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "sleep-1",
            machine("apple/int-9"),
        ))
        .expect("accepted, waiting"),
    );
    w.drive();
    assert_eq!(w.state(sleep), "waiting", "the wake holds the sub-Lease");
    assert_eq!(owners_count(&mut w, "apple/int-9"), 1);
    w.hold.clear();
    w.release(0).expect("the wake's answer");
    w.drive();
    assert_eq!(w.state(wake), "succeeded");
    assert_eq!(w.state(sleep), "succeeded");
    assert_eq!(w.operation(wake).owner, w.operation(sleep).owner);
}

#[test]
fn an_unknown_outcome_leaves_the_owner_holding_the_resource_until_a_person_resolves_it() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    w.fakes.apple.answer(Disposition::Unknown {
        observation: w.fakes.apple.observation(),
    });
    let remove = submit(&mut w, "machine.remove.v1", "remove-1", "apple/int-9");
    assert_eq!(w.state(remove), "outcome_unknown");
    let owner = owners(&mut w, "apple/int-9").remove(0);
    assert_eq!(owner.state.as_str(), "waiting", "an unknown wakes nothing");
    assert!(
        w.kernel().leases().all().all(|l| l.holder != remove),
        "the sub-Lease goes; the owner keeps the resource"
    );
    assert_eq!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, "apple/int-9")
            .map(|l| l.holder),
        Some(owner.id)
    );

    // Nobody may force success, and a resolution needs evidence.
    let now = w.now;
    let empty = w.kernel().deliver(
        owner.id,
        OperationIntent::Resolve {
            key: key("resolve-1"),
            resolution: Resolution::ReleaseWithAbsence,
            evidence: " ".into(),
            operation: None,
        },
        &me(),
        now,
    );
    assert!(empty.is_err(), "a resolution names its evidence");
    w.kernel()
        .deliver(
            owner.id,
            OperationIntent::Resolve {
                key: key("resolve-1"),
                resolution: Resolution::ReleaseWithAbsence,
                evidence: "The runtime lists no int-9 and never saw a create after the delete."
                    .into(),
                operation: None,
            },
            &me(),
            now,
        )
        .expect("the person resolves it");
    w.drive();
    let owner = w.operation(owner.id);
    assert_eq!(owner.state.as_str(), "succeeded");
    assert!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, "apple/int-9")
            .is_none(),
        "the owner's Lease went with its release"
    );
    let resolved = w.kernel().journal(owner.id).iter().any(|e| {
        matches!(&e.body, Body::Admitted(Admitted::Resolve { evidence, author, .. })
            if evidence.contains("never saw a create") && *author == me())
    });
    assert!(resolved, "the evidence and its author are on the owner");
}

#[test]
fn a_releasing_write_that_succeeds_ends_its_owner_and_a_new_owner_follows() {
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    let first = w.operation(wake).owner.expect("an owner");
    let remove = submit(&mut w, "machine.remove.v1", "remove-1", "apple/int-9");
    assert_eq!(w.state(remove), "succeeded");
    w.drive();
    assert_eq!(w.operation(first).state.as_str(), "succeeded");
    assert!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, "apple/int-9")
            .is_none()
    );
    // A machine recreated under the same name gets an owner of its own.
    let again = submit(&mut w, "machine.wake.v1", "wake-2", "apple/int-9");
    let second = w.operation(again).owner.expect("a new owner");
    assert_ne!(first, second);
    assert_eq!(
        w.operation(second).key.as_str(),
        "owner/resource/apple/int-9/2"
    );
    // Delivering a resolution to an owner none of whose work ended unknown is refused.
    let now = w.now;
    assert!(
        w.kernel()
            .deliver(
                second,
                OperationIntent::Resolve {
                    key: key("resolve-1"),
                    resolution: Resolution::ReleaseWithAbsence,
                    evidence: "gone".into(),
                    operation: None,
                },
                &me(),
                now,
            )
            .is_err()
    );
}

#[test]
fn an_owner_whose_only_work_failed_lets_the_resource_go() {
    let mut w = World::new();
    w.fakes.apple.fail();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    assert_eq!(w.state(wake), "failed");
    w.drive();
    let owner = w.operation(wake).owner.expect("the wake had an owner");
    assert_eq!(w.operation(owner).state.as_str(), "succeeded");
    assert!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, "apple/int-9")
            .is_none(),
        "no owner is left holding a machine no work touched"
    );

    // An owner whose work once succeeded keeps the machine through a later failure.
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    let owner = w.operation(wake).owner.expect("an owner");
    w.fakes.apple.fail();
    let sleep = submit(&mut w, "machine.sleep.v1", "sleep-1", "apple/int-9");
    assert_eq!(w.state(sleep), "failed");
    w.drive();
    assert_eq!(w.operation(owner).state.as_str(), "waiting");
}

#[test]
fn an_owner_re_pins_at_every_epoch_and_still_holds_its_resource() {
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    let owner = w.operation(wake).owner.expect("an owner");
    for _ in 0..3 {
        w.crash();
        w.open();
        w.drive();
    }
    let repins = w
        .kernel()
        .journal(owner)
        .iter()
        .filter(|e| matches!(e.body, Body::Admitted(Admitted::Repin { .. })))
        .count();
    assert_eq!(repins, 3, "one re-pin entry per epoch");
    assert_eq!(w.operation(owner).state.as_str(), "waiting");
    assert_eq!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, "apple/int-9")
            .map(|l| l.holder),
        Some(owner)
    );
}

fn resolve(w: &mut World, owner: OperationId, k: &str, resolution: Resolution) {
    let now = w.now;
    w.kernel()
        .deliver(
            owner,
            OperationIntent::Resolve {
                key: key(k),
                resolution,
                evidence: "The runtime's journal is reachable again.".into(),
                operation: None,
            },
            &me(),
            now,
        )
        .expect("the person resolves it");
    w.drive();
}

/// F43: observe again reopens the unknown Operation, which asks its provider about its own
/// attempt with a fresh budget; a completed answer settles it and a releasing write then
/// ends its owner. Nothing runs twice.
#[test]
fn observe_again_asks_the_provider_about_the_original_attempt_and_settles_on_its_answer() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let remove = submit(&mut w, "machine.remove.v1", "remove-1", "apple/int-9");
    assert_eq!(w.state(remove), "outcome_unknown");
    let owner = w.operation(remove).owner.expect("an owner");
    let first = w.fakes.apple.reconciles();
    assert_eq!(w.fakes.apple.runs().len(), 1);

    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({"deleted": true}),
            output: Default::default(),
            summary: "int-9 is gone.".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    resolve(&mut w, owner, "observe-1", Resolution::ObserveAgain);
    assert_eq!(
        w.state(remove),
        "succeeded",
        "the provider answered completed"
    );
    assert_eq!(w.fakes.apple.runs().len(), 1, "an observation runs nothing");
    let asked = w.fakes.apple.reconciles();
    assert_eq!(asked.len(), first.len() + 1, "asked once more");
    let last = asked.last().expect("the lookup");
    assert_eq!(
        (last.operation, last.restart),
        (remove, sw_kernel::RestartCount::ZERO),
        "about the original attempt"
    );
    let reopened = w.kernel().journal(remove).iter().any(|e| {
        matches!(
            e.body,
            Body::Admitted(Admitted::Reopen {
                resolution: Resolution::ObserveAgain,
                ..
            })
        )
    });
    assert!(reopened, "the journal says why it ran again");
    w.drive();
    assert_eq!(
        w.operation(owner).state.as_str(),
        "succeeded",
        "the delete released the machine"
    );
}

/// An observation that still cannot say leaves the Operation unknown and the owner
/// holding.
#[test]
fn observe_again_that_still_cannot_say_ends_unknown_with_the_resource_kept() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let remove = submit(&mut w, "machine.remove.v1", "remove-1", "apple/int-9");
    let owner = w.operation(remove).owner.expect("an owner");
    resolve(&mut w, owner, "observe-1", Resolution::ObserveAgain);
    assert_eq!(w.state(remove), "outcome_unknown");
    assert_eq!(w.operation(owner).state.as_str(), "waiting");
    assert_eq!(
        w.kernel()
            .leases()
            .holder(ResourceKind::Resource, "apple/int-9")
            .map(|l| l.holder),
        Some(owner)
    );
}

/// F43: retry under the original attempt reopens the Operation and runs its effect again
/// under its own attempt identity, so a provider that keys by attempt sees the same one.
#[test]
fn retry_runs_the_effect_again_under_the_original_attempt() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    assert_eq!(w.state(wake), "outcome_unknown");
    let owner = w.operation(wake).owner.expect("an owner");
    *w.fakes.apple.behaviour.lock().expect("behaviour") = Behaviour::Succeed;
    resolve(
        &mut w,
        owner,
        "retry-1",
        Resolution::RetryUnderOriginalAttempt,
    );
    assert_eq!(w.state(wake), "succeeded");
    let runs = w.fakes.apple.runs();
    assert_eq!(runs.len(), 2, "the original run and the retry");
    assert_eq!(runs[0].operation, runs[1].operation, "one attempt identity");
    assert_eq!(runs[1].restart, sw_kernel::RestartCount::ZERO);
    assert_eq!(w.operation(wake).owner, Some(owner));
    assert_eq!(
        w.operation(owner).state.as_str(),
        "waiting",
        "the owner keeps it"
    );
}

/// A reopened Operation takes turns with other owned work: it waits for the sub-Lease.
#[test]
fn a_reopened_operation_waits_for_the_sub_lease_another_owned_write_holds() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    let owner = w.operation(wake).owner.expect("an owner");
    *w.fakes.apple.behaviour.lock().expect("behaviour") = Behaviour::Succeed;
    w.hold = vec!["machine.sleep.v1".into()];
    let sleep = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "sleep-1",
            machine("apple/int-9"),
        ))
        .expect("admitted"),
    );
    w.drive();
    resolve(
        &mut w,
        owner,
        "retry-1",
        Resolution::RetryUnderOriginalAttempt,
    );
    assert_eq!(w.state(wake), "waiting", "the sleep holds the sub-Lease");
    w.hold.clear();
    w.release(0).expect("the sleep's answer");
    w.drive();
    assert_eq!(w.state(sleep), "succeeded");
    assert_eq!(w.state(wake), "succeeded");
}

/// A resolution names an Operation that stands unknown, and only a reconcilable write's
/// provider can be asked again.
#[test]
fn a_reopening_resolution_names_an_unknown_its_provider_can_be_asked_about() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let remove = submit(&mut w, "machine.remove.v1", "remove-1", "apple/int-9");
    let owner = w.operation(remove).owner.expect("an owner");
    let now = w.now;
    let named = w.kernel().deliver(
        owner,
        OperationIntent::Resolve {
            key: key("observe-1"),
            resolution: Resolution::ObserveAgain,
            evidence: "asked again".into(),
            operation: Some(owner),
        },
        &me(),
        now,
    );
    assert!(named.is_err(), "the owner itself is not an unknown it owns");
    assert_eq!(
        Resolution::supported(sw_kernel::EffectClass::NonReplayable),
        [Resolution::ReleaseWithAbsence]
    );
}

fn ledger(w: &mut World) -> Vec<Value> {
    let now = w.now;
    w.kernel()
        .view(
            sw_kernel::ViewRequest {
                view: sw_kernel::ledger::VIEW.into(),
                operation: None,
                budget: sw_kernel::Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .expect("the ownership View")
        .rows
}

/// The ownership ledger: one row per owned resource that names its owner, what the
/// provider last confirmed, each unknown with its age and next action, and the last sealed
/// checkpoint, none until the checkpoint package seals one.
#[test]
fn the_ledger_names_the_owner_each_unknown_with_its_age_and_the_next_action() {
    let mut w = World::new();
    let wake = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    let owner = w.operation(wake).owner.expect("an owner");
    let rows = ledger(&mut w);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["resource"], "apple/int-9");
    assert_eq!(row["standing"], "confirmed");
    assert_eq!(row["owner"]["operation"], json!(owner));
    assert_eq!(row["owner"]["key"], "owner/resource/apple/int-9");
    assert_eq!(row["confirmed"]["operation"], json!(wake));
    assert_eq!(row["confirmed"]["capability"], "machine.wake.v1");
    assert_eq!(row["checkpoint"], json!({"state": "none"}));
    assert_eq!(row["next_action"], Value::Null);

    w.fakes.apple.lose_answers();
    let sleep = submit(&mut w, "machine.sleep.v1", "sleep-1", "apple/int-9");
    assert_eq!(w.state(sleep), "outcome_unknown");
    w.now += jiff::SignedDuration::from_mins(5);
    let rows = ledger(&mut w);
    let row = &rows[0];
    assert_eq!(row["standing"], "unknown");
    let unknown = &row["unknowns"][0];
    assert_eq!(unknown["operation"], json!(sleep));
    assert_eq!(unknown["age_seconds"], 300);
    assert_eq!(unknown["reason"], "SW_OUTCOME_UNKNOWN");
    assert_eq!(
        unknown["resolutions"],
        json!([
            "observe_again",
            "retry_under_original_attempt",
            "release_with_absence"
        ])
    );
    let next = &row["next_action"];
    assert_eq!(next["capability"], "kernel.resource.resolve.v1");
    assert_eq!(next["operation"], json!(owner));
    assert_eq!(next["arguments"]["resolution"], "observe_again");
    assert_eq!(next["arguments"]["unknown"], json!(sleep));
    assert_eq!(
        row["confirmed"]["operation"],
        json!(wake),
        "the last confirmed state stands"
    );

    // A reopened Operation is work in flight until it answers.
    *w.fakes.apple.behaviour.lock().expect("behaviour") = Behaviour::Succeed;
    w.hold = vec!["machine.sleep.v1".into()];
    resolve(
        &mut w,
        owner,
        "retry-1",
        Resolution::RetryUnderOriginalAttempt,
    );
    let rows = ledger(&mut w);
    assert_eq!(rows[0]["standing"], "in_flight");
    assert_eq!(rows[0]["in_flight"][0]["operation"], json!(sleep));
    w.hold.clear();
    w.release(0).expect("the retry's answer");
    w.drive();
    let rows = ledger(&mut w);
    assert_eq!(rows[0]["standing"], "confirmed");
    assert_eq!(rows[0]["confirmed"]["operation"], json!(sleep));
}

/// A person resolves one of two unknowns under one owner by retrying it and the other by
/// releasing the resource, before the reopened one steps. The owner releases and settles,
/// so the reopened Operation, `Lapsed`, takes its Leases again under a new owner: an honest
/// step in which the owner it names changes (`owner_changes_only_at_a_reacquire`).
#[test]
fn a_reopened_operation_whose_owner_released_takes_a_new_owner() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let first = submit(&mut w, "machine.wake.v1", "wake-1", "apple/int-9");
    let second = submit(&mut w, "machine.wake.v1", "wake-2", "apple/int-9");
    assert_eq!(w.state(first), "outcome_unknown");
    assert_eq!(w.state(second), "outcome_unknown");
    let owner = w.operation(first).owner.expect("an owner");
    assert_eq!(w.operation(second).owner, Some(owner), "one owner for both");
    *w.fakes.apple.behaviour.lock().expect("behaviour") = Behaviour::Succeed;
    let now = w.now;
    let deliver = |w: &mut World, k: &str, resolution, operation| {
        w.kernel()
            .deliver(
                owner,
                OperationIntent::Resolve {
                    key: key(k),
                    resolution,
                    evidence: "The runtime's journal is reachable again.".into(),
                    operation: Some(operation),
                },
                &me(),
                now,
            )
            .expect("the person resolves it");
    };
    deliver(
        &mut w,
        "retry-1",
        Resolution::RetryUnderOriginalAttempt,
        first,
    );
    deliver(&mut w, "release-2", Resolution::ReleaseWithAbsence, second);
    w.drive();
    assert_eq!(
        w.operation(owner).state.as_str(),
        "succeeded",
        "the owner released"
    );
    let renamed = w.operation(first).owner.expect("an owner");
    assert_ne!(renamed, owner, "a new owner");
    assert_eq!(w.state(first), "succeeded");
}

/// Paged reads of the ownership View yield every row in standing-then-resource order, with
/// exact canonical omission byte counts and full standing totals in `scope`.
#[test]
fn paged_ownership_reads_match_the_whole_ledger_and_report_exact_omissions() {
    let mut w = World::new();
    for i in 0..5 {
        let name = format!("apple/int-{i:02}");
        let op = submit(&mut w, "machine.wake.v1", &format!("wake-{i}"), &name);
        assert_eq!(w.state(op), "succeeded");
    }
    let now = w.now;
    let whole = w
        .kernel()
        .view(
            sw_kernel::ViewRequest {
                view: sw_kernel::ledger::VIEW.into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .expect("whole ownership View");
    assert_eq!(whole.rows.len(), 5);
    assert_eq!(whole.omissions.rows, 0);
    assert_eq!(whole.omissions.bytes, 0);

    // Read in 2-row pages under a byte budget and verify every page's rows, omissions and scope.
    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut pages = 0usize;
    loop {
        let page = w
            .kernel()
            .view(
                sw_kernel::ViewRequest {
                    view: sw_kernel::ledger::VIEW.into(),
                    operation: None,
                    budget: sw_kernel::Budget {
                        rows: Some(2),
                        bytes: Some(1 << 20),
                    },
                    offset,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: Default::default(),
                },
                now,
            )
            .expect("paged ownership View");
        assert_eq!(page.scope, whole.scope);
        let expected_omitted_bytes: usize = whole.rows[offset + page.rows.len()..]
            .iter()
            .map(|r| sw_digest::canonical_len(&r.to_string()).expect("canonical_len"))
            .sum();
        assert_eq!(
            page.omissions.rows,
            whole.rows.len() - (offset + page.rows.len())
        );
        assert_eq!(page.omissions.bytes, expected_omitted_bytes);
        collected.extend(page.rows);
        pages += 1;
        match page.omissions.continuation {
            Some(cont) => offset = cont.offset,
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(collected, whole.rows);
}

#[test]
fn deleting_an_observed_live_resource_via_whole_view_update_clears_unaccounted() {
    use std::sync::{Arc, Mutex};

    use sw_kernel::{
        CapabilityDecl, Effect, EffectCall, EffectError, EffectFuture, Execute, FoldSpec, Kernel,
        KernelConfig, KernelError, LeaseDecl, Observation, ProviderClass, Receipt, Reconcilable,
        RegistryBuilder, RngIds, SchemaDoc, Submitted, ViewDecl, ViewUpdate,
    };

    #[derive(Debug)]
    struct MachinesHandler {
        provider: &'static str,
        rows: Mutex<Vec<Value>>,
    }

    impl Execute for MachinesHandler {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let rows = self.rows.lock().expect("rows").clone();
            let mut output = serde_json::Map::new();
            output.insert("machines".into(), Value::Array(rows));
            let receipt = Receipt {
                provider: self.provider.into(),
                native: json!({}),
                output,
                summary: "ok".into(),
                resource_generation: None,
            };
            Box::pin(async move { Ok(receipt) })
        }
    }

    impl Reconcilable for MachinesHandler {
        fn reconcile<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
            let obs = Observation {
                provider: self.provider.into(),
                native: json!({}),
            };
            Box::pin(async move { Ok(Disposition::Unknown { observation: obs }) })
        }

        fn class(&self, _arguments: &Value) -> ProviderClass {
            ProviderClass::EvidenceOnly
        }
    }

    let apple = Arc::new(MachinesHandler {
        provider: "apple",
        rows: Mutex::new(Vec::new()),
    });
    let other = Arc::new(MachinesHandler {
        provider: "other",
        rows: Mutex::new(vec![json!({
            "machine": "other/int-1",
            "resource": {"generation": 1},
            "observed": "running",
        })]),
    });

    let empty_schema = || SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let machine_schema = || {
        SchemaDoc::parse(
            r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#,
        )
        .expect("schema")
    };
    let owned_machine_lease = || {
        LeaseDecl::member(
            ResourceKind::Resource,
            Mode::ExclusiveWrite,
            "/machine",
            jiff::SignedDuration::from_mins(10),
        )
        .owned()
    };

    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            name("inventory.observe.v1"),
            empty_schema(),
            empty_schema(),
            Effect::RepeatableRead(other.clone()),
            "other",
        ))
        .expect("observe");
    builder
        .register(CapabilityDecl::new(
            name("inventory.poll.v1"),
            empty_schema(),
            empty_schema(),
            Effect::RepeatableRead(apple.clone()),
            "apple",
        ))
        .expect("poll");

    let mut create = CapabilityDecl::new(
        name("machine.create.v1"),
        machine_schema(),
        empty_schema(),
        Effect::IdempotentWrite(apple.clone()),
        "apple",
    );
    create.leases = vec![owned_machine_lease()];
    create.resource = Some("/machine".into());
    builder.register(create).expect("create");

    let mut delete = CapabilityDecl::new(
        name("machine.delete.v1"),
        machine_schema(),
        empty_schema(),
        Effect::ReconcilableWrite(apple.clone()),
        "apple",
    );
    delete.leases = vec![owned_machine_lease()];
    delete.resource = Some("/machine".into());
    builder.register(interrupted(delete)).expect("delete");

    let machines_view = ViewDecl {
        fold: FoldSpec {
            view: "machines".into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: name("inventory.observe.v1"),
        rows: "/machines".into(),
        updates: vec![
            ViewUpdate::whole(name("inventory.poll.v1"), "/machines"),
            ViewUpdate::whole(name("machine.delete.v1"), "/machines"),
        ],
        completeness: None,
        source: None,
        resources: Some(sw_kernel::ResourceRows {
            name: "/machine".into(),
            generation: "/resource/generation".into(),
            state: "/observed".into(),
            at_rest: vec!["stopped".into()],
        }),
        dynamic: None,
        index: None,
        partition: Default::default(),
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let now: jiff::Timestamp = "2026-11-27T15:00:00Z".parse().expect("time");
    let config = KernelConfig {
        views: vec![machines_view],
        ..KernelConfig::default()
    };
    let (mut kernel, _) = Kernel::open(
        &dir.path().join("swd.db"),
        builder.build().expect("registry"),
        policy(),
        config,
        Box::new(RngIds::seeded(1)),
        now,
    )
    .expect("open");

    let drive = |kernel: &mut Kernel| {
        for _ in 0..32 {
            let step = checked_step(kernel, now);
            let idle = step.effects.is_empty() && step.published.is_empty();
            for req in step.effects {
                let done = block_on(req.run());
                kernel.effect_done(done, now).expect("effect_done");
            }
            if idle || step.exit {
                return;
            }
        }
        panic!("kernel did not settle");
    };

    // 1. Observe another provider's live machine so we verify multi-source preservation.
    let observe_op = operation_of(
        &kernel
            .submit(person("inventory.observe.v1", "obs-1", json!({})), now)
            .expect("observe"),
    );
    drive(&mut kernel);
    assert_eq!(
        kernel.operation(observe_op).expect("obs").state.as_str(),
        "succeeded"
    );

    // 2. Create apple/int-9402 (establishes its owner; receipt has resource_generation = None),
    // then inventory.poll.v1 observes it as live -> live=true, written=false.
    let create_op = operation_of(
        &kernel
            .submit(
                person("machine.create.v1", "create-1", machine("apple/int-9402")),
                now,
            )
            .expect("create"),
    );
    drive(&mut kernel);
    assert_eq!(
        kernel.operation(create_op).expect("create").state.as_str(),
        "succeeded"
    );

    *apple.rows.lock().expect("rows") = vec![json!({
        "machine": "apple/int-9402",
        "resource": {"generation": 1},
        "observed": "running",
    })];
    kernel
        .submit(person("inventory.poll.v1", "poll-1", json!({})), now)
        .expect("poll");
    drive(&mut kernel);

    let res_before = kernel
        .resources()
        .find(|(n, _)| *n == "apple/int-9402")
        .map(|(_, r)| *r)
        .expect("observed resource");
    assert!(res_before.live);
    assert!(!res_before.written);
    assert!(res_before.unaccounted());

    // 3. First delete removes apple/int-9402 via ViewUpdate::whole and releases its owner.
    *apple.rows.lock().expect("rows") = Vec::new();
    let delete_1 = operation_of(
        &kernel
            .submit(
                person("machine.delete.v1", "delete-1", machine("apple/int-9402")),
                now,
            )
            .expect("first delete admitted under owner"),
    );
    drive(&mut kernel);
    assert_eq!(
        kernel.operation(delete_1).expect("del1").state.as_str(),
        "succeeded"
    );

    let res_after = kernel
        .resources()
        .find(|(n, _)| *n == "apple/int-9402")
        .map(|(_, r)| *r)
        .expect("reconciled resource");
    assert!(!res_after.live, "ViewUpdate::whole must clear live");
    assert!(!res_after.unaccounted());

    let other_after = kernel
        .resources()
        .find(|(n, _)| *n == "other/int-1")
        .map(|(_, r)| *r)
        .expect("other provider resource");
    assert!(
        other_after.live,
        "other provider's live machine must stay live"
    );

    // 4. Second delete is now admitted rather than failing SW_RESOURCE_UNACCOUNTED.
    let delete_2 = kernel
        .submit(
            person("machine.delete.v1", "delete-2", machine("apple/int-9402")),
            now,
        )
        .expect("second delete must be admitted once ViewUpdate::whole removed the row");
    assert!(matches!(delete_2, Submitted::Accepted { .. }));
    drive(&mut kernel);

    // 5. Also verify an unowned observed-live machine is refused while live, and admitted once
    // a whole update removes it.
    *apple.rows.lock().expect("rows") = vec![json!({
        "machine": "apple/int-9999",
        "resource": {"generation": 1},
        "observed": "running",
    })];
    kernel
        .submit(person("inventory.poll.v1", "poll-2", json!({})), now)
        .expect("poll-2");
    drive(&mut kernel);

    let refused = kernel
        .submit(
            person(
                "machine.delete.v1",
                "delete-unowned-live",
                machine("apple/int-9999"),
            ),
            now,
        )
        .expect_err("unowned live machine must be refused");
    assert!(matches!(
        refused,
        KernelError::Refused(ref r) if r.reason.as_str() == "SW_RESOURCE_UNACCOUNTED"
    ));

    *apple.rows.lock().expect("rows") = Vec::new();
    kernel
        .submit(person("inventory.poll.v1", "poll-3", json!({})), now)
        .expect("poll-3");
    drive(&mut kernel);

    assert!(matches!(
        kernel.submit(
            person(
                "machine.delete.v1",
                "delete-unowned-gone",
                machine("apple/int-9999")
            ),
            now,
        ),
        Ok(Submitted::Accepted { .. })
    ));
}
