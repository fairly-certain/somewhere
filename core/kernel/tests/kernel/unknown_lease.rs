//! F192: an unknown keeps what it holds. A write whose outcome is unknown keeps the
//! resource it held until a person resolves it (durability design, "Unknown work remains
//! owned"; checkpoint.md, "A non-replayable write ends unknown and keeps its resources"):
//! owned work keeps its owner, and work no owner holds keeps its own Lease, which
//! `kernel.resource.resolve.v1` delivered to the unknown Operation itself releases. A parent
//! whose child's outcome is unknown takes that unknown. An idempotent write's lost answer
//! still releases, since it is safe to run again.

use serde_json::{Value, json};
use sw_kernel::{
    Admitted, Body, Code, KernelError, Mode, OWN, OperationId, OperationIntent, Principal,
    Resolution, ResourceKind, Submitted, reason,
};

use super::support::*;

const MACHINE: &str = "apple/int-9";

fn machine() -> Value {
    json!({"machine": MACHINE})
}

fn me() -> Principal {
    "example@mac".parse().expect("principal")
}

/// Submits `capability`, lets the provider perform its effect, and kills the process
/// before the answer is recorded; then opens again and steps.
fn interrupted_and_recovered(w: &mut World, capability: &str) -> OperationId {
    interrupted_under(w, capability, capability)
}

/// Submits `capability`, lets the provider perform the effect of `held`, itself or a child of
/// it, and kills the process before the answer is recorded; then opens again and steps.
fn interrupted_under(w: &mut World, capability: &str, held: &str) -> OperationId {
    w.hold = vec![held.into()];
    let op = operation_of(
        &w.submit(person(capability, "k0", machine()))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.held.len(), 1, "the effect is in flight");
    let _performed = block_on(w.held[0].run());
    w.crash();
    w.hold.clear();
    w.open();
    w.drive();
    op
}

/// The holder of `id`'s Lease of `kind`, and its mode.
fn holder(w: &mut World, kind: ResourceKind, id: &str) -> Option<(OperationId, Mode)> {
    w.kernel()
        .leases()
        .holder(kind, id)
        .map(|l| (l.holder, l.mode))
}

fn machine_holder(w: &mut World) -> Option<(OperationId, Mode)> {
    holder(w, ResourceKind::Resource, MACHINE)
}

fn assert_interrupted(w: &mut World, op: OperationId) {
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.expect("a result").error.expect("an error");
    assert_eq!(error.code, Code::OutcomeUnknown);
    assert_eq!(error.reason, reason::SW_EFFECT_INTERRUPTED);
    assert_eq!(w.fakes.notify.runs().len(), 1, "never run again");
}

/// A person's resolution delivered to `to`.
fn resolve(
    w: &mut World,
    to: OperationId,
    k: &str,
    resolution: Resolution,
    evidence: &str,
) -> Result<Submitted, KernelError> {
    let now = w.now;
    w.kernel().deliver(
        to,
        OperationIntent::Resolve {
            key: key(k),
            resolution,
            evidence: evidence.into(),
            operation: None,
        },
        &me(),
        now,
    )
}

/// The refusal's reason, for a refused delivery.
fn refused(answer: Result<Submitted, KernelError>) -> reason::Reason {
    match answer {
        Err(KernelError::Refused(refusal)) => refusal.reason,
        other => panic!("refused, not {other:?}"),
    }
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

/// The ownership View's rows of `resource` that name no owner.
fn unowned_rows(w: &mut World, resource: &str) -> Vec<Value> {
    ledger(w)
        .into_iter()
        .filter(|r| r["resource"] == resource && r["owner"].is_null())
        .collect()
}

#[test]
fn an_interrupted_non_replayable_write_keeps_the_lease_it_holds_itself() {
    let mut w = World::new();
    let op = interrupted_and_recovered(&mut w, "notify.leased.v1");
    assert_interrupted(&mut w, op);
    assert_eq!(
        machine_holder(&mut w),
        Some((op, Mode::ExclusiveWrite)),
        "the outcome is unknown, so the Lease stays with the Operation"
    );
    let second = operation_of(
        &w.submit(person("notify.leased.v1", "k1", machine()))
            .expect("accepted, waiting"),
    );
    w.drive();
    assert_eq!(w.state(second), "waiting", "the second writer waits");
    assert_eq!(w.fakes.notify.runs().len(), 1, "no second effect");
}

/// Rule 1, and rule 4 for `machine.stage.base.v1`: owned work that ends unknown keeps its
/// owner holding the machine, and a person's explicit release on the owner lets it go.
#[test]
fn an_interrupted_owned_non_replayable_write_leaves_the_owner_holding_until_resolved() {
    let mut w = World::new();
    let op = interrupted_and_recovered(&mut w, "machine.mark.v1");
    assert_interrupted(&mut w, op);
    let owner = w.operation(op).owner.expect("owned");
    assert_eq!(w.operation(owner).capability.as_str(), OWN);
    assert_eq!(
        machine_holder(&mut w),
        Some((owner, Mode::Owner)),
        "the owner keeps the machine; the write's sub-Lease went"
    );
    let rows = ledger(&mut w);
    let row = rows
        .iter()
        .find(|r| r["resource"] == MACHINE)
        .expect("the owner's row");
    assert_eq!(row["standing"], "unknown");
    assert_eq!(row["unknowns"][0]["operation"], json!(op));
    resolve(
        &mut w,
        owner,
        "resolve-1",
        Resolution::ReleaseWithAbsence,
        "The mailer's log shows nothing was sent for k0.",
    )
    .expect("the person resolves it on the owner");
    w.drive();
    assert_eq!(w.operation(owner).state.as_str(), "succeeded");
    assert_eq!(
        machine_holder(&mut w),
        None,
        "the owner's Lease went with its release"
    );
    let result = w.operation(op).result.expect("a result");
    assert_eq!(
        result.error.expect("an error").reason,
        reason::SW_EFFECT_INTERRUPTED,
        "the unknown Operation's own record is not rewritten"
    );
}

/// Rule 5: a non-replayable write whose answer is lost in the process ends unknown and keeps
/// its Lease; an idempotent write whose answer is lost releases it, since it may run again.
#[test]
fn a_lost_answer_keeps_a_non_replayable_writes_lease_and_releases_an_idempotent_ones() {
    let mut w = World::new();
    w.fakes.notify.lose_answers();
    let op = operation_of(
        &w.submit(person("notify.leased.v1", "k0", machine()))
            .expect("admitted"),
    );
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "failed");
    assert_eq!(
        record
            .result
            .expect("a result")
            .error
            .expect("an error")
            .code,
        Code::OutcomeUnknown
    );
    assert_eq!(machine_holder(&mut w), Some((op, Mode::ExclusiveWrite)));

    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let tag = operation_of(
        &w.submit(person("machine.tag.v1", "k0", machine()))
            .expect("admitted"),
    );
    w.drive();
    let record = w.operation(tag);
    assert_eq!(record.state.as_str(), "failed");
    assert_eq!(
        record
            .result
            .expect("a result")
            .error
            .expect("an error")
            .code,
        Code::OutcomeUnknown
    );
    assert_eq!(
        machine_holder(&mut w),
        None,
        "an idempotent write runs again"
    );
    assert!(unowned_rows(&mut w, MACHINE).is_empty());
}

/// Rule 3: a parent whose child's outcome is unknown takes that unknown, and keeps the Lease
/// it holds. The child here holds nothing, as `qa.deploy.submit.v1` does under
/// `qa.deploy.v1`'s namespace Lease.
#[test]
fn a_parent_whose_child_ended_unknown_takes_the_unknown_and_keeps_its_lease() {
    let mut w = World::new();
    let parent = interrupted_under(&mut w, "deploy.v1", "deploy.submit.v1");
    let child = w
        .kernel()
        .operations()
        .find(|r| r.parent == Some(parent))
        .map(|r| r.id)
        .expect("the submit child");
    assert_interrupted(&mut w, child);
    let record = w.operation(parent);
    assert_eq!(record.capability.as_str(), "deploy.v1");
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.expect("a result").error.expect("an error");
    assert_eq!(
        error.code,
        Code::OutcomeUnknown,
        "the parent takes its child's unknown"
    );
    assert_eq!(error.reason, reason::SW_CHILD_FAILED);
    assert_eq!(
        holder(&mut w, ResourceKind::Workflow, MACHINE),
        Some((parent, Mode::Owner)),
        "the parent keeps its namespace"
    );
    let second = w.submit(person("deploy.v1", "k1", machine()));
    assert!(
        matches!(&second, Err(KernelError::Refused(r)) if r.code == Code::LeaseHeld),
        "a second deploy on the namespace is refused: {second:?}"
    );
    let rows = unowned_rows(&mut w, MACHINE);
    assert_eq!(rows.len(), 1, "the kept namespace is listed");
    assert_eq!(rows[0]["unknowns"][0]["operation"], json!(parent));
    resolve(
        &mut w,
        parent,
        "resolve-1",
        Resolution::ReleaseWithAbsence,
        "Jenkins shows no build of the submission.",
    )
    .expect("the person releases the namespace");
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Workflow, MACHINE), None);
}

/// Rule 2: an unknown no owner holds keeps its own Lease, and only a person's resolve
/// delivered to it releases it. The resolve is refused at a wrong address, with no evidence,
/// or for a resolution that would act again; once it releases, the waiting writer runs.
#[test]
fn a_person_releases_an_unowned_unknowns_lease_and_the_second_writer_then_runs() {
    let mut w = World::new();
    let build = operation_of(
        &w.submit(person("build.run.v1", "b0", machine()))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(build), "succeeded");
    let op = interrupted_and_recovered(&mut w, "notify.leased.v1");
    assert_interrupted(&mut w, op);
    let second = operation_of(
        &w.submit(person("notify.leased.v1", "k1", machine()))
            .expect("accepted, waiting"),
    );
    w.drive();
    assert_eq!(w.state(second), "waiting");

    let evidence = "The mailer's log shows the k0 message sent once.";
    assert_eq!(
        refused(resolve(
            &mut w,
            second,
            "r-live",
            Resolution::ReleaseWithAbsence,
            evidence
        )),
        reason::SW_OPERATION_STATE,
        "a live Operation stands no unknown"
    );
    assert_eq!(
        refused(resolve(
            &mut w,
            build,
            "r-done",
            Resolution::ReleaseWithAbsence,
            evidence
        )),
        reason::SW_OPERATION_STATE,
        "a settled Operation whose outcome is known holds nothing to resolve"
    );
    assert_eq!(
        refused(resolve(
            &mut w,
            op,
            "r-observe",
            Resolution::ObserveAgain,
            evidence
        )),
        reason::SW_INTENT_ARGUMENTS,
        "a non-replayable write is never asked about or run again"
    );
    assert_eq!(
        refused(resolve(
            &mut w,
            op,
            "r-empty",
            Resolution::ReleaseWithAbsence,
            " "
        )),
        reason::SW_INTENT_ARGUMENTS,
        "a resolution names its evidence"
    );
    assert_eq!(machine_holder(&mut w), Some((op, Mode::ExclusiveWrite)));

    let answer = resolve(&mut w, op, "r-1", Resolution::ReleaseWithAbsence, evidence)
        .expect("the person releases it");
    assert!(matches!(answer, Submitted::Delivered { operation } if operation == op));
    let resolved = w.kernel().journal(op).iter().any(|e| {
        matches!(&e.body, Body::Admitted(Admitted::Resolve { evidence: said, author, operation, .. })
            if said == evidence && *author == me() && *operation == Some(op))
    });
    assert!(resolved, "the evidence and its author are on the Operation");
    let again = resolve(&mut w, op, "r-1", Resolution::ReleaseWithAbsence, evidence)
        .expect("the same key again");
    assert!(matches!(again, Submitted::Existing { .. }));
    w.drive();
    assert_ne!(
        machine_holder(&mut w).map(|(h, _)| h),
        Some(op),
        "the Lease went"
    );
    assert_eq!(w.state(second), "succeeded", "the second writer ran");
    assert_eq!(w.fakes.notify.runs().len(), 2);
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "failed", "its result stands");
    assert_eq!(
        refused(resolve(
            &mut w,
            op,
            "r-2",
            Resolution::ReleaseWithAbsence,
            evidence
        )),
        reason::SW_OPERATION_STATE,
        "nothing is left to resolve"
    );
}

/// Rule 2's View: the ownership View lists the Lease an unowned unknown keeps, with no owner,
/// its age, and a release delivered to the unknown Operation itself as its next action.
#[test]
fn the_ownership_view_lists_an_unowned_unknowns_lease_until_it_is_released() {
    let mut w = World::new();
    let op = interrupted_and_recovered(&mut w, "notify.leased.v1");
    w.advance(300);
    let rows = unowned_rows(&mut w, MACHINE);
    assert_eq!(rows.len(), 1, "{:#?}", ledger(&mut w));
    let row = &rows[0];
    assert_eq!(row["standing"], "unknown");
    assert_eq!(row["owner"], Value::Null);
    assert_eq!(row["in_flight"], json!([]));
    let unknown = &row["unknowns"][0];
    assert_eq!(unknown["operation"], json!(op));
    assert_eq!(unknown["capability"], "notify.leased.v1");
    assert_eq!(unknown["age_seconds"], 300);
    assert_eq!(unknown["reason"], "SW_EFFECT_INTERRUPTED");
    assert_eq!(unknown["resolutions"], json!(["release_with_absence"]));
    let next = &row["next_action"];
    assert_eq!(next["capability"], "kernel.resource.resolve.v1");
    assert_eq!(next["operation"], json!(op));
    assert_eq!(next["arguments"]["resolution"], "release_with_absence");
    assert_eq!(next["arguments"]["unknown"], json!(op));
    resolve(
        &mut w,
        op,
        "r-1",
        Resolution::ReleaseWithAbsence,
        "The mailer's log shows the message sent once.",
    )
    .expect("released");
    w.drive();
    assert!(unowned_rows(&mut w, MACHINE).is_empty());
}

/// The two reconcilable writes that hold a Lease no owner holds, as `vpn.rule.change.v1` and
/// `machine.stage.retire.v1` do, already keep it when they end unknown; now the ownership View
/// lists it and a person's resolve releases it.
#[test]
fn an_unowned_reconcilable_writes_kept_lease_is_listed_and_released_by_a_resolve() {
    for (capability, resource) in [
        ("rules.change.v1", "vpn-rules"),
        ("stage.retire.v1", MACHINE),
    ] {
        let mut w = World::new();
        w.fakes.apple.lose_answers();
        w.fakes.apple.answer(sw_kernel::Disposition::Unknown {
            observation: w.fakes.apple.observation(),
        });
        let op = operation_of(
            &w.submit(person(capability, "k0", machine()))
                .expect("admitted"),
        );
        w.drive();
        assert_eq!(w.state(op), "outcome_unknown", "{capability}");
        let kept = holder(&mut w, ResourceKind::Workflow, resource);
        assert_eq!(
            kept.map(|(h, _)| h),
            Some(op),
            "{capability} keeps its Lease"
        );
        let rows = unowned_rows(&mut w, resource);
        assert_eq!(rows.len(), 1, "{capability}: {:#?}", ledger(&mut w));
        assert_eq!(rows[0]["unknowns"][0]["operation"], json!(op));
        assert_eq!(
            rows[0]["unknowns"][0]["resolutions"],
            json!(["release_with_absence"]),
            "{capability}: no owner to reopen it under"
        );
        resolve(
            &mut w,
            op,
            "r-1",
            Resolution::ReleaseWithAbsence,
            "The gateway's rules read after the change show it absent.",
        )
        .unwrap_or_else(|e| panic!("{capability}: {e}"));
        w.drive();
        assert_eq!(holder(&mut w, ResourceKind::Workflow, resource), None);
        *w.fakes.apple.behaviour.lock().expect("behaviour") = Behaviour::Succeed;
        let next = operation_of(
            &w.submit(person(capability, "k1", machine()))
                .expect("admitted"),
        );
        w.drive();
        assert_eq!(w.state(next), "succeeded", "{capability}");
    }
}

/// Nothing but a person's resolve releases the kept Lease: not its expiry while a writer
/// waits on it, and not an abandon.
#[test]
fn neither_expiry_nor_abandon_releases_an_unknowns_lease() {
    let mut w = World::new();
    let op = interrupted_and_recovered(&mut w, "notify.leased.v1");
    let second = operation_of(
        &w.submit(person("notify.leased.v1", "k1", machine()))
            .expect("accepted, waiting"),
    );
    w.drive();
    w.advance(3600);
    w.drive();
    assert_eq!(
        machine_holder(&mut w).map(|(h, _)| h),
        Some(op),
        "expiry fences at most; it never releases"
    );
    assert_eq!(w.state(second), "waiting");
    let now = w.now;
    let abandon = w.kernel().deliver(
        op,
        OperationIntent::Abandon {
            key: key("abandon-1"),
            consequence: "The message may have gone.".into(),
        },
        &me(),
        now,
    );
    assert!(abandon.is_err(), "a settled Operation is not abandoned");
    w.drive();
    assert_eq!(machine_holder(&mut w).map(|(h, _)| h), Some(op));
}

/// Rule 3 for a composite that lets every child finish: one child failed and another ended
/// unknown, so the composite takes the unknown, whatever order they settled in, and keeps its
/// Lease though it is an idempotent write itself.
#[test]
fn a_composite_that_waits_for_every_child_takes_the_unknown_over_a_failure() {
    let mut w = World::new();
    w.fakes.build.fail();
    w.fakes.notify.lose_answers();
    let fan = operation_of(
        &w.submit(person("fan.v1", "k0", machine()))
            .expect("admitted"),
    );
    w.drive();
    let record = w.operation(fan);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.expect("a result").error.expect("an error");
    assert_eq!(error.code, Code::OutcomeUnknown, "{}", error.message);
    assert!(error.message.contains("send"), "{}", error.message);
    assert_eq!(
        holder(&mut w, ResourceKind::Workflow, MACHINE).map(|(h, _)| h),
        Some(fan)
    );

    // Two plain failures: the composite fails as before, naming the first, and releases.
    let mut w = World::new();
    w.fakes.build.fail();
    w.fakes.notify.fail();
    let fan = operation_of(
        &w.submit(person("fan.v1", "k0", machine()))
            .expect("admitted"),
    );
    w.drive();
    let error = w
        .operation(fan)
        .result
        .expect("a result")
        .error
        .expect("an error");
    assert_eq!(error.code, Code::Failed);
    assert!(
        error.message.contains("its read child"),
        "{}",
        error.message
    );
    assert_eq!(holder(&mut w, ResourceKind::Workflow, MACHINE), None);
}

/// Rule 1: an owner none of whose other work succeeded still keeps the machine when one of
/// them ended unknown and a later one fails.
#[test]
fn an_owners_unknown_work_keeps_the_machine_through_a_later_failure() {
    let mut w = World::new();
    let op = interrupted_and_recovered(&mut w, "machine.mark.v1");
    let owner = w.operation(op).owner.expect("owned");
    w.fakes.apple.fail();
    let wake = operation_of(
        &w.submit(person("machine.wake.v1", "k1", machine()))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(wake), "failed");
    assert_eq!(
        machine_holder(&mut w),
        Some((owner, Mode::Owner)),
        "the unknown keeps its owner holding"
    );
}

/// A resolve delivered to an unknown no owner holds names that Operation or none.
#[test]
fn a_resolve_on_an_unowned_unknown_that_names_another_operation_is_refused() {
    let mut w = World::new();
    let op = interrupted_and_recovered(&mut w, "notify.leased.v1");
    let other = operation_of(
        &w.submit(person("build.run.v1", "b0", machine()))
            .expect("admitted"),
    );
    let deliver = |w: &mut World, k: &str, named: OperationId| {
        let now = w.now;
        w.kernel().deliver(
            op,
            OperationIntent::Resolve {
                key: key(k),
                resolution: Resolution::ReleaseWithAbsence,
                evidence: "The mailer's log shows the message sent once.".into(),
                operation: Some(named),
            },
            &me(),
            now,
        )
    };
    assert_eq!(
        refused(deliver(&mut w, "r-other", other)),
        reason::SW_OPERATION_STATE
    );
    assert_eq!(machine_holder(&mut w).map(|(h, _)| h), Some(op));
    deliver(&mut w, "r-own", op).expect("its own name");
    w.drive();
    assert_ne!(machine_holder(&mut w).map(|(h, _)| h), Some(op));
}

/// Every invariant holds at rest over unknowns that keep their Leases side by side: a
/// deploy's namespace kept with no owner, an owned write's machine of the same name kept by
/// its owner, and another machine's owner keeping it for an unknown of its own. The View's row with no owner
/// is never taken for the owner's row of the same resource.
#[test]
fn every_invariant_holds_over_owned_and_unowned_unknowns_of_one_name() {
    let mut w = World::new();
    let deploy = interrupted_under(&mut w, "deploy.v1", "deploy.submit.v1");
    w.hold = vec!["machine.mark.v1".into()];
    let mark = operation_of(
        &w.submit(person("machine.mark.v1", "k1", machine()))
            .expect("admitted"),
    );
    w.drive();
    let _performed = block_on(w.held[0].run());
    w.crash();
    w.hold.clear();
    w.open();
    w.drive();
    // Another machine's owned write whose lookup cannot say: its row lists before int-9's.
    w.fakes.apple.lose_answers();
    w.fakes.apple.answer(sw_kernel::Disposition::Unknown {
        observation: w.fakes.apple.observation(),
    });
    let wake = operation_of(
        &w.submit(person(
            "machine.wake.v1",
            "k2",
            json!({"machine": "apple/int-8"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(wake), "outcome_unknown");
    assert!(w.operation(mark).outcome_unknown() && w.operation(deploy).outcome_unknown());
    let rows = ledger(&mut w);
    let named: Vec<(&Value, &Value)> = rows
        .iter()
        .map(|r| (&r["resource"], &r["standing"]))
        .collect();
    assert_eq!(
        rows.iter().filter(|r| r["resource"] == MACHINE).count(),
        2,
        "{named:?}"
    );
    let now = w.now;
    let read =
        sw_kernel::invariant::Read::at_rest(w.kernel(), now, Vec::new()).expect("the log reads");
    let breaches: Vec<String> = sw_kernel::invariant::check_all(&read)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(breaches.is_empty(), "{breaches:#?}");
}

/// A cancel of a composite one of whose children succeeded and another of whose children is
/// in flight, a read, ends it `cancelled`: only a child whose outcome is unknown gives the
/// composite its unknown.
#[test]
fn a_cancelled_composite_whose_children_are_known_ends_cancelled() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let suite = operation_of(
        &w.submit(person("suite.run.v1", "k0", machine()))
            .expect("admitted"),
    );
    w.drive();
    w.release(0).expect("the compile ran");
    w.drive();
    assert_eq!(w.held.len(), 1, "the test step is in flight");
    let now = w.now;
    w.kernel()
        .deliver(suite, OperationIntent::Cancel { key: key("c") }, &me(), now)
        .expect("cancelled");
    w.hold.clear();
    w.release(0).expect("the test step's answer");
    w.drive();
    assert_eq!(w.state(suite), "cancelled");
}
