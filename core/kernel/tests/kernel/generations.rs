//! The code an Operation in flight pins (kernel.md, Generation; S14): the generations View
//! scoped to who may act, and a build that cannot run what a person's Operation pins
//! refused when it opens the store, while the daemon's own are abandoned.

use serde_json::json;
use sw_kernel::{
    Budget, Code, Intent, Kernel, KernelError, OperationIntent, Principal, RegistryBuilder, RngIds,
    ViewRequest,
};

use super::support::*;

fn generations(w: &mut World, principal: Option<&str>) -> sw_kernel::ViewPage {
    let now = w.now;
    w.kernel()
        .view(
            ViewRequest {
                view: "generations".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: principal.map(|p| Principal::Person(p.into())),
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .expect("the generations View")
}

#[test]
fn the_view_lists_work_in_flight_for_who_may_act_on_it_and_needs_nothing_of_current_work() {
    let mut w = World::new();
    w.hold = vec!["machine.start.v1".into()];
    let op = operation_of(
        &w.submit(person(
            "machine.start.v1",
            "g",
            json!({"machine": "apple/g", "resource_generation": 14}),
        ))
        .unwrap(),
    );
    w.drive();
    let mine = generations(&mut w, Some("example@mac"));
    assert_eq!(mine.rows.len(), 1, "{:?}", mine.rows);
    let row = &mine.rows[0];
    assert_eq!(row["capability"], "machine.start.v1");
    assert_eq!(row["operations"][0]["id"], op.to_string());
    assert!(
        row["migration"].is_null(),
        "current work needs no migration"
    );
    assert_eq!(row["handler_retained"], true);
    let current = mine.current.expect("the current tuple");
    assert!(current["registry"].as_u64().is_some_and(|r| r > 0));
    assert!(current["capabilities"]["machine.start.v1"]["schema_in"].is_string());
    assert!(
        generations(&mut w, Some("someone@else")).rows.is_empty(),
        "another person sees none of it"
    );
    assert_eq!(
        generations(&mut w, None).rows.len(),
        1,
        "the daemon sees every one"
    );
}

#[test]
fn a_build_that_cannot_run_what_a_person_pins_is_refused_before_its_epoch_begins() {
    let mut w = World::new();
    w.hold = vec!["machine.start.v1".into()];
    let op = operation_of(
        &w.submit(person(
            "machine.start.v1",
            "p",
            json!({"machine": "apple/p", "resource_generation": 14}),
        ))
        .unwrap(),
    );
    w.drive();
    w.crash();
    let empty = RegistryBuilder::new(2).build().expect("an empty registry");
    let refused = Kernel::open(
        &w.path,
        empty,
        policy(),
        sw_kernel::KernelConfig::default(),
        Box::new(RngIds::seeded(99)),
        w.now,
    );
    let Err(KernelError::Refused(refusal)) = refused else {
        panic!("a build without machine.start.v1 opened the store");
    };
    assert_eq!(refusal.code, Code::StaleGeneration);
    assert_eq!(refusal.reason, sw_kernel::reason::SW_GENERATION_PINNED);
    assert!(
        refusal.message.contains(&format!(
            "{op} pins machine.start.v1, which this build does not register"
        )),
        "{}",
        refusal.message
    );
    let recovery = w.open();
    assert_eq!(
        recovery.epoch.get(),
        2,
        "the refused build began no epoch, so the build that runs it opens the next"
    );
    assert!(recovery.abandoned.is_empty());
}

#[test]
fn the_daemons_own_work_a_build_cannot_run_is_abandoned_when_it_opens() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let daemon = w.kernel().daemon().0;
    let intent = Intent {
        principal: Principal::Daemon(daemon),
        ..person(
            "build.run.v1",
            "own-build",
            json!({"machine": "apple/o", "resource_generation": 14}),
        )
    };
    let op = operation_of(&w.submit(intent).expect("the daemon's own read"));
    w.drive();
    w.crash();
    let empty = RegistryBuilder::new(2).build().expect("an empty registry");
    let (mut kernel, recovery) = Kernel::open(
        &w.path,
        empty,
        policy(),
        sw_kernel::KernelConfig::default(),
        Box::new(RngIds::seeded(98)),
        w.now,
    )
    .expect("the daemon's own work refuses no build");
    assert_eq!(recovery.abandoned, [op]);
    let record = kernel.operation(op).cloned().expect("the record");
    assert_eq!(record.state.as_str(), "failed");
    let error = record
        .result
        .and_then(|r| r.error)
        .expect("its consequence");
    assert_eq!(error.reason, sw_kernel::reason::SW_OPERATION_ABANDONED);
    assert!(
        error
            .message
            .contains("capability build.run.v1 removed in build"),
        "{}",
        error.message
    );
    let now = w.now;
    assert!(
        kernel
            .deliver(
                op,
                OperationIntent::Abandon {
                    key: key("again"),
                    consequence: "again".into()
                },
                &Principal::Daemon(daemon),
                now
            )
            .is_err(),
        "an abandoned Operation is finished"
    );
}

/// Starts a machine, lets its effect run and crashes before the receipt: an `effect_begun`
/// with no receipt, pinned under this build's recovery revision, which it returns.
fn interrupted_start(
    w: &mut World,
    key: &str,
) -> (
    sw_kernel::OperationId,
    sw_digest::Digest<sw_digest::Recovery>,
) {
    w.hold = vec!["machine.start.v1".into()];
    let op = operation_of(
        &w.submit(person(
            "machine.start.v1",
            key,
            json!({"machine": "apple/int-0001", "resource_generation": 14}),
        ))
        .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.held.len(), 1, "the start's effect ran");
    let _lost = block_on(w.held[0].run());
    let pinned = w
        .operation(op)
        .pinned
        .recovery
        .expect("the start pinned its recovery revision");
    w.crash();
    w.hold.clear();
    (op, pinned)
}

/// The refusal a build met, as `stale-generation` with `SW_GENERATION_PINNED` on the
/// recovery revision.
fn pinned_refusal<T>(refused: Result<T, KernelError>) -> sw_kernel::Refusal {
    let Err(KernelError::Refused(refusal)) = refused else {
        panic!("the build resumed work it does not prove");
    };
    assert_eq!(refusal.code, Code::StaleGeneration);
    assert_eq!(refusal.reason, sw_kernel::reason::SW_GENERATION_PINNED);
    let mismatch = refusal.generation.as_ref().expect("the mismatch");
    assert_eq!(mismatch.subject, sw_kernel::Subject::Recovery);
    refusal
}

/// The completion gate's first two lines (durability delivery, "Upgrade"): a change of
/// meaning under identical shapes blocks the next build, at the install check and when it
/// opens the store, and the same build with an interrupted history of the pinned revision
/// resumes the interrupted start by asking its provider.
#[test]
fn a_semantic_change_under_identical_shapes_blocks_the_build_until_a_history_proves_it() {
    let mut w = World::new();
    let (op, pinned) = interrupted_start(&mut w, "bumped");
    let bumped = NextBuild::Bumped { resumes: None };
    let this = w.fakes.registry();
    let next = w.fakes.registry_as(&bumped);
    let start = name("machine.start.v1");
    assert_eq!(
        this.get(&start).map(|d| d.input.digest()),
        next.get(&start).map(|d| d.input.digest()),
        "the shapes are identical"
    );

    let check = sw_kernel::inspect::check_store(&w.path, &next);
    let Err(KernelError::Refused(install)) = check else {
        panic!("the install check passed a build that changes the start's meaning");
    };
    assert!(
        install.message.contains(&format!(
            "{op} pins machine.start.v1 recovery revision {pinned}"
        )),
        "{}",
        install.message
    );
    let refusal = pinned_refusal(w.open_as(&bumped));
    assert_eq!(
        refusal.generation.as_ref().map(|g| g.expected.to_string()),
        Some(pinned.to_string())
    );
    assert!(
        refusal
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("Finish them")),
        "{:?}",
        refusal.hint
    );

    let resuming = NextBuild::Bumped {
        resumes: Some(pinned),
    };
    sw_kernel::inspect::check_store(&w.path, &w.fakes.registry_as(&resuming))
        .expect("a history of the pinned revision passes the install check");
    w.fakes.apple.answer(sw_kernel::Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({"container": "int-0001", "status": "running"}),
            output: Default::default(),
            summary: "int-0001 is running.".into(),
            resource_generation: Some(15),
        },
        observation: w.fakes.apple.observation(),
    });
    w.open_as(&resuming)
        .expect("the build that proves the revision opens");
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    assert_eq!(w.fakes.apple.runs().len(), 1, "never run twice");
    assert_eq!(
        w.fakes.apple.reconciles().len(),
        1,
        "the interrupted start was looked up"
    );
    assert_eq!(
        w.operation(op).pinned.recovery,
        Some(pinned),
        "it keeps the revision it pinned"
    );
}

/// The completion gate's third line: a build that does not know the revision a newer build
/// pinned refuses the store, at the install check and when it opens it, rather than
/// misreading the work.
#[test]
fn a_downgrade_that_does_not_know_the_pinned_revision_refuses() {
    let mut w = World::new();
    w.crash();
    let bumped = NextBuild::Bumped { resumes: None };
    w.open_as(&bumped)
        .expect("the newer build opens an idle store");
    let (op, pinned) = interrupted_start(&mut w, "newer");
    let older = w.fakes.registry();
    let Err(KernelError::Refused(install)) = sw_kernel::inspect::check_store(&w.path, &older)
    else {
        panic!("the install check passed a downgrade");
    };
    assert!(
        install.message.contains(&op.to_string()),
        "{}",
        install.message
    );
    let refusal = pinned_refusal(w.open_as(&NextBuild::This));
    assert!(
        refusal.message.contains(&pinned.to_string()),
        "{}",
        refusal.message
    );
    w.open_as(&bumped)
        .expect("the newer build still opens what it wrote");
}

/// The completion gate's fourth line: a new reconcilable write without an interrupted
/// history of its own revision is refused at registration, so no composition that holds it
/// builds, and the refusal says what to ship. A bump that leaves the earlier history in
/// place is refused too, naming the revision to call it by.
#[test]
fn registration_refuses_a_reconcilable_write_without_its_interrupted_history() {
    use sw_kernel::{CapabilityDecl, Effect, RegistryError, SchemaDoc};
    let fakes = Fakes::new();
    let decl = || {
        CapabilityDecl::new(
            name("machine.resize.v1"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            Effect::ReconcilableWrite(fakes.apple.clone()),
            "apple",
        )
    };
    let Err(RegistryError::Recovery {
        capability,
        problem,
    }) = RegistryBuilder::new(1).register(decl()).map(|_| ())
    else {
        panic!("a reconcilable write registered without a history");
    };
    assert_eq!(capability.as_str(), "machine.resize.v1");
    assert!(
        problem.contains("interrupted history of its own revision"),
        "{problem}"
    );
    // With nothing done alone it is half proven (F47): the state where its effect ran
    // needs a history, or a statement of why its test provider cannot perform the work.
    let mut half = decl();
    half.recovery
        .histories
        .push(sw_kernel::InterruptedHistory::own(
            0,
            serde_json::json!({}),
            sw_kernel::DispositionKind::Unknown,
        ));
    let Err(RegistryError::Recovery { problem, .. }) =
        RegistryBuilder::new(1).register(half).map(|_| ())
    else {
        panic!("a reconcilable write registered without its effect-ran history");
    };
    assert!(problem.contains("whose effect ran"), "{problem}");
    assert!(problem.contains("recovery.cannot_perform"), "{problem}");
    RegistryBuilder::new(1)
        .register(interrupted(decl()))
        .expect("with its history and its statement it registers");
    let mut bumped = interrupted(decl());
    bumped.recovery.semantic = 1;
    let Err(RegistryError::Recovery { problem, .. }) =
        RegistryBuilder::new(1).register(bumped).map(|_| ())
    else {
        panic!("a bump registered beside the history of the revision before it");
    };
    assert!(
        problem.contains("name it as the earlier revision sha256:"),
        "{problem}"
    );
}

/// The daemon's own recurring read re-pins at every epoch (kernel.md, Generation): a build
/// whose read moved its recovery revision neither refuses the store nor abandons the read,
/// which reads on under the tuple its capability pins now. A read's interrupted work is to
/// read again, so nothing pinned needs resuming.
#[test]
fn the_daemons_own_recurring_read_re_pins_under_a_build_that_changed_it() {
    let mut w = World::new();
    w.fakes.pipelines.set(Vec::new());
    let daemon = w.kernel().daemon().0;
    let intent = Intent {
        principal: Principal::Daemon(daemon),
        ..person(
            "gitlab.pipelines.observe.v1",
            "schedule-pipelines",
            json!({"account": "gitlab/gitlab.test"}),
        )
    };
    let op = operation_of(&w.submit(intent).expect("the daemon's own read"));
    w.drive();
    let before = w.operation(op).pinned.recovery;
    assert!(before.is_some(), "the read pinned its revision");
    w.crash();
    let recovery = w
        .open_as(&NextBuild::ReadChanged)
        .expect("a changed read refuses no build");
    assert!(recovery.abandoned.is_empty(), "{:?}", recovery.abandoned);
    assert!(recovery.repinned.contains(&op), "{:?}", recovery.repinned);
    let after = w.operation(op);
    assert_eq!(after.state.as_str(), "waiting", "it reads on");
    assert!(after.pinned.recovery.is_some());
    assert_ne!(
        after.pinned.recovery, before,
        "it pins the changed read's revision"
    );
}

/// The daemon's own Operations under a configuration and a contract, as forged reads them.
fn own_under(configuration: u64, contract: u32) -> sw_kernel::KernelConfig {
    sw_kernel::KernelConfig {
        configuration: Some(configuration),
        contract: Some(contract),
        own: sw_kernel::OwnSchedules::ALL,
        ..sw_kernel::KernelConfig::default()
    }
}

/// A restart re-pins the daemon's own Operations to what this start reads, which may be
/// lower than before: forged's configuration file reads 0 when it is missing, as after a
/// restore onto another host. A debug kernel's step check does not refuse it.
#[test]
fn a_restart_whose_configuration_went_back_to_zero_re_pins_without_a_breach() {
    let mut w = World::with_config(|| own_under(5, 7));
    w.drive();
    let pinned = |w: &mut World| {
        w.kernel()
            .operations()
            .filter(|r| r.capability.as_str().starts_with("kernel.daemon.heartbeat"))
            .map(|r| r.pinned.configuration)
            .collect::<Vec<_>>()
    };
    assert_eq!(pinned(&mut w), [Some(5)]);
    w.crash();
    w.config = || own_under(0, 7);
    w.advance(60);
    w.open();
    assert_eq!(pinned(&mut w), [Some(0)], "re-pinned to the lower one");
}

/// An older build, with an older contract, may reopen the store (S14): its re-pin to the
/// lower contract is no breach either.
#[test]
fn an_older_build_re_pins_to_its_older_contract_without_a_breach() {
    let mut w = World::with_config(|| own_under(5, 7));
    w.drive();
    w.crash();
    w.config = || own_under(5, 6);
    w.advance(60);
    w.open();
    let contracts: Vec<Option<u32>> = w
        .kernel()
        .operations()
        .filter(|r| r.capability.as_str().starts_with("kernel.") && !r.settled())
        .map(|r| r.pinned.contract)
        .collect();
    assert!(!contracts.is_empty());
    assert!(contracts.iter().all(|c| *c == Some(6)), "{contracts:?}");
}
