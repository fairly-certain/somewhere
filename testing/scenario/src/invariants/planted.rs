//! One planted violation for each invariant of scope `World` (development-loop-plan.md,
//! phase 6 item B), so each of the three checkers here is shown able to fail. The kernel's
//! ten are planted in `core/kernel/tests/kernel/planted.rs`.
//!
//! [`planted`] matches every invariant: a fourteenth does not compile until it has a case
//! here or, for a kernel scope, in the kernel's table.

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use sw_compute::{Executor, OperationContext, RunReply, RunRequest};
use sw_kernel::invariant::Scope;
use sw_kernel::{Attempt, OperationId};

use super::{Check, Invariant, Problem};
use crate::load::Scenario;
use crate::world::World;

/// The planted case of each invariant whose predicate the scenario holds. The match names
/// every invariant; the kernel's ten are planted in its own table.
/// Each case comes with the part of the predicate it covers; the rows after them cover the
/// other parts.
fn planted(invariant: Invariant) -> Option<(&'static str, fn())> {
    match invariant {
        Invariant::ProviderEffectsEqualReceipts => Some((
            "an effect for an Operation no journal holds",
            provider_effects_equal_receipts,
        )),
        Invariant::EffectsInFlightHoldBusyClaims => Some((
            "a lost worker still presents the current busy claim",
            effects_in_flight_hold_busy_claims,
        )),
        Invariant::NoSecondEffectWithoutAbsence => Some((
            "a second effect with no proven absence",
            no_second_effect_without_absence,
        )),
        Invariant::OneOperationPer
        | Invariant::IntentEntryBeforeEffectBegun
        | Invariant::ResultEntryBeforePublished
        | Invariant::NoEffectBegunAfter
        | Invariant::ExclusiveLeaseSingleHolder
        | Invariant::EveryWaitSubjectIndexed
        | Invariant::ViewCoverageNeverFolds
        | Invariant::CompactionPreservesRecords
        | Invariant::AcceptedWorkHasOneOwner
        | Invariant::UnknownRetainsOwnership => None,
        // The kernel's action properties, each broken by one step in its own tests.
        Invariant::IdentityNeverChanges
        | Invariant::SettledIsFinal
        | Invariant::RestartsNeverFall
        | Invariant::PinnedGenerationsNeverFall
        | Invariant::CancelIsNeverWithdrawn
        | Invariant::LeasesLeaveOnlyAtSettle
        | Invariant::ReceiptsOnlyGrow
        | Invariant::EntriesFoldInOrder
        | Invariant::ResultChangesOnlyByResultOrReopen
        | Invariant::OwnerChangesOnlyAtAReacquire
        | Invariant::AnEndedAttemptNeverReopens => None,
    }
}

fn load(file: &str) -> Scenario {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/proposals/forge/core-platform/fixtures");
    Scenario::load(&fixtures.join(file)).expect("the file loads")
}

/// The problems `world` names under one of the thirteen invariants.
fn invariants(world: &mut World) -> Vec<Problem> {
    world
        .invariants()
        .into_iter()
        .filter(|p| matches!(p.check, Check::Invariant(_)))
        .collect()
}

/// Holds `problems` to `want`: the invariants named are exactly `want`'s, and each wanted
/// detail is in a problem of its invariant.
fn assert_names(problems: &[Problem], want: &[(Invariant, &str)]) {
    let name = |p: &Problem| match p.check {
        Check::Invariant(i) => i.name(),
        Check::Rule(_) => "a statechart rule",
    };
    let mut named: Vec<&str> = problems.iter().map(name).collect();
    named.sort_unstable();
    named.dedup();
    let mut wanted: Vec<&str> = want.iter().map(|(i, _)| i.name()).collect();
    wanted.sort_unstable();
    wanted.dedup();
    assert_eq!(named, wanted, "{problems:?}");
    for (invariant, detail) in want {
        assert!(
            problems
                .iter()
                .any(|p| p.check == Check::Invariant(*invariant) && p.detail.contains(detail)),
            "no {} problem holds {detail:?}: {problems:?}",
            invariant.name()
        );
    }
}

/// S1 run to its end, clean: one daemon whose start settled with one effect and its receipt.
fn s1() -> (World, tempfile::TempDir) {
    let s1 = load("scenario-s1.yaml");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world = World::new(&s1, dir.path()).expect("the world");
    for step in &s1.steps {
        world.step(step).expect("the step runs");
    }
    assert_eq!(world.invariants(), [], "S1 ends clean");
    (world, dir)
}

/// The fake performs a workload run on the machine S1 started, under `attempt`: a real effect
/// in the truth ledger that no kernel asked for.
fn perform(world: &World, attempt: Attempt) {
    let fake = world.nodes[0].fake.clone();
    let start = fake.ledger().effects()[0].clone();
    let daemon = world.nodes[0]
        .kernel
        .as_ref()
        .expect("the node is up")
        .daemon()
        .0;
    let op = OperationContext::new(
        attempt,
        sw_kernel::DaemonIdentity::alone(daemon),
        start.capability,
        None,
    );
    let request = RunRequest::home(
        start.resource.clone(),
        ["workload"],
        jiff::SignedDuration::from_mins(10),
    );
    let mut open = pin!(Executor::run(&fake, &op, request));
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(RunReply::Ran(mut session))) = open.as_mut().poll(&mut context) else {
        panic!("the fake opens the session at once");
    };
    loop {
        let mut next = pin!(session.stream.next());
        match next.as_mut().poll(&mut context) {
            Poll::Ready(Some(Ok(_))) => {}
            Poll::Ready(None) => break,
            Poll::Ready(Some(Err(e))) => panic!("{e}"),
            Poll::Pending => fake.tick(),
        }
    }
}

/// `provider_effects_equal_receipts`: the provider performs an effect for an Operation no
/// journal holds. No other invariant reads an Operation the journals do not hold.
fn provider_effects_equal_receipts() {
    let (mut world, _dir) = s1();
    let start = world.nodes[0].fake.ledger().effects()[0].clone();
    let stranger = OperationId::from_parts(world.now, 0xD0C7);
    perform(
        &world,
        Attempt {
            operation: stranger,
            ..start.attempt
        },
    );
    assert_names(
        &invariants(&mut world),
        &[(
            Invariant::ProviderEffectsEqualReceipts,
            &format!("the provider performed write for {stranger}, which no journal holds"),
        )],
    );
}

/// `no_second_effect_without_absence`: the provider performs a second effect under S1's
/// settled start, with no absence recorded. A second effect is also one with no receipt, so
/// `provider_effects_equal_receipts` names the start too.
fn no_second_effect_without_absence() {
    let (mut world, _dir) = s1();
    let start = world.nodes[0].fake.ledger().effects()[0].clone();
    perform(&world, start.attempt);
    let op = start.attempt.operation;
    assert_names(
        &invariants(&mut world),
        &[
            (
                Invariant::NoSecondEffectWithoutAbsence,
                &format!(
                    "{op} (machine.start.v1): the provider performed 2 effects after 0 proven absences"
                ),
            ),
            (
                Invariant::ProviderEffectsEqualReceipts,
                &format!("{op} (machine.start.v1) settled with 2 provider effects and 1 receipts"),
            ),
        ],
    );
}

/// `effects_in_flight_hold_busy_claims`, its busy rule alone: a kernel with the lost worker
/// left unfenced planted loses a worker of S2's first step, and the check runs before any
/// step could resume the run, so the world's own check at a resume names nothing.
fn effects_in_flight_hold_busy_claims() {
    let s2 = load("scenario-s2.yaml");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world = World::with_planted(
        &s2,
        dir.path(),
        sw_kernel::faults::Planted {
            lost_worker_unfenced: true,
            ..sw_kernel::faults::Planted::default()
        },
    )
    .expect("the world");
    world.step(&s2.steps[0]).expect("the first step runs");
    assert_eq!(invariants(&mut world), [], "S2's first step holds");
    let node = world
        .nodes
        .iter_mut()
        .find(|n| !n.workers.is_empty())
        .expect("a worker runs after S2's first step");
    let request = node.workers.remove(0).request;
    node.kernel
        .as_mut()
        .expect("the node is up")
        .effect_lost(request.attempt)
        .expect("the kernel loses the worker");
    let (op, fence) = (request.attempt.operation, request.attempt.fence);
    node.lost.push(request);
    assert_names(
        &invariants(&mut world),
        &[(
            Invariant::EffectsInFlightHoldBusyClaims,
            &format!(
                "a worker the kernel lost for {op} still presents the current busy claim at fence {fence}"
            ),
        )],
    );
}

/// `effects_in_flight_hold_busy_claims`, its in-flight part: an effect of S2's first step
/// still runs while its Operation's busy claim is deleted from the store and the running
/// kernel reads its Lease table again through the faults seam `reload_leases`.
fn effect_in_flight_without_its_claim() {
    let s2 = load("scenario-s2.yaml");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world = World::new(&s2, dir.path()).expect("the world");
    world.step(&s2.steps[0]).expect("the first step runs");
    assert_eq!(invariants(&mut world), [], "S2's first step holds");
    let node = world
        .nodes
        .iter_mut()
        .find(|n| !n.workers.is_empty())
        .expect("a worker runs after S2's first step");
    let op = node.workers[0].request.attempt.operation;
    let store = rusqlite::Connection::open(&node.path).expect("the running store");
    let deleted = store
        .execute(
            "DELETE FROM leases WHERE json_extract(body, '$.holder') = ?1
             AND json_extract(body, '$.mode') = 'busy'",
            [op.to_string()],
        )
        .expect("the busy claim goes");
    assert_eq!(deleted, 1, "the run held one busy claim");
    sw_kernel::faults::reload_leases(node.kernel.as_mut().expect("the node is up"), &store)
        .expect("the kernel reads its Lease table again");
    assert_names(
        &invariants(&mut world),
        &[(
            Invariant::EffectsInFlightHoldBusyClaims,
            &format!("{op} runs without its busy claim"),
        )],
    );
}

/// `effects_in_flight_hold_busy_claims`, the world's check at a resume: a kernel with the
/// lost worker left unfenced planted runs S2 to its end, and when it resumes the run whose
/// worker S2 kills, it hands out the busy claim the lost worker still presents. The busy rule
/// names nothing here, since the resumed run holds that claim by the time it reads.
fn effect_resumed_beside_its_lost_worker() {
    let s2 = load("scenario-s2.yaml");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world = World::with_planted(
        &s2,
        dir.path(),
        sw_kernel::faults::Planted {
            lost_worker_unfenced: true,
            ..sw_kernel::faults::Planted::default()
        },
    )
    .expect("the world");
    let mut problems = Vec::new();
    for step in &s2.steps {
        world.step(step).expect("the step runs");
        problems.extend(invariants(&mut world));
    }
    assert_names(
        &problems,
        &[(
            Invariant::EffectsInFlightHoldBusyClaims,
            "while a lost worker still presents it",
        )],
    );
}

/// Every invariant of scope `World` has a planted case, and no other.
#[test]
fn every_world_invariant_has_a_planted_case() {
    for invariant in Invariant::ALL.iter().copied() {
        assert_eq!(
            planted(invariant).is_some(),
            invariant.scope() == Scope::World,
            "{}",
            invariant.name()
        );
    }
}

/// Plants `invariant`'s violation through its case in [`planted`].
fn run(invariant: Invariant) {
    let (_, case) =
        planted(invariant).unwrap_or_else(|| panic!("{} has no case here", invariant.name()));
    case();
}

#[test]
fn provider_effects_equal_receipts_fails() {
    run(Invariant::ProviderEffectsEqualReceipts);
}

#[test]
fn effects_in_flight_hold_busy_claims_fails() {
    run(Invariant::EffectsInFlightHoldBusyClaims);
}

#[test]
fn no_second_effect_without_absence_fails() {
    run(Invariant::NoSecondEffectWithoutAbsence);
}

/// `effects_in_flight_hold_busy_claims`, its in-flight part: an effect in flight without its
/// Operation's busy claim.
#[test]
fn effects_in_flight_hold_busy_claims_in_flight_fails() {
    effect_in_flight_without_its_claim();
}

/// `effects_in_flight_hold_busy_claims`, the world's check at a resume: a run resumed at the
/// fence a lost worker still presents.
#[test]
fn effects_in_flight_hold_busy_claims_at_a_resume_fails() {
    effect_resumed_beside_its_lost_worker();
}
