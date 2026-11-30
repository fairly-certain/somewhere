//! Delegated runs end to end: a grant's lifecycle from granted to active, exhausted,
//! expired and revoked; a run's own capability in its own registry Generation; the reads a
//! run makes recorded on its grant; notes against a revision; the resume View; and the
//! export View of a tree.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_kernel::delegation::{Acting, GrantAt, Read, RunHost, RunManifest};
use sw_kernel::{
    Admitted, Body, Code, ComputeAllowance, EffectCall, EffectError, EffectFuture, Execute, Intent,
    KernelConfig, OperationIntent, Principal, Receipt, Reply, Submitted, ViewRequest,
};

use crate::support::{World, agent, key, operation_of, person};

const PIPELINES: &str = "gitlab.pipelines.observe.v1";

fn start(machine: &str) -> Value {
    json!({"machine": machine})
}

fn hours(w: &World, n: i64) -> Timestamp {
    w.now + SignedDuration::from_hours(n)
}

fn me() -> Principal {
    "example@mac".parse().expect("person")
}

fn run() -> Principal {
    "agent:claude/run-1".parse().expect("run")
}

/// Answers an Operation's first ask once, as the person.
fn answer_once(w: &mut World, operation: sw_kernel::OperationId) {
    let now = w.now;
    w.kernel()
        .deliver(
            operation,
            OperationIntent::Answer {
                key: key("attempt-1"),
                reply: Some(Reply::Once),
                code: None,
            },
            &me(),
            now,
        )
        .expect("the answer");
    w.drive();
}

#[test]
fn a_grant_holds_until_its_expiry_and_then_ends_what_still_waits_under_its_run() {
    let mut w = World::new();
    // Shorter than the delete's ask, so the grant ends first.
    let expires = w.now + SignedDuration::from_mins(10);
    let delegation = w.delegate("machines", expires);
    let now = w.now;
    let grant = w
        .kernel()
        .grant_by_decision(delegation.granted_by, now)
        .expect("the grant");
    assert_eq!(grant.at, GrantAt::Active { expires });
    assert_eq!(grant.run, run());
    assert_eq!(grant.delegation.for_person, me());

    // A run's delete asks the person, and waits under the grant.
    let waiting = operation_of(
        &w.submit(agent(
            "machine.delete.v1",
            "del",
            start("apple/int-9299"),
            expires,
        ))
        .expect("accepted"),
    );
    assert_eq!(w.state(waiting), "waiting");

    w.advance(10 * 60 + 1);
    w.drive();
    let now = w.now;
    let ended = w.kernel().grant(grant.operation, now).expect("the grant");
    assert_eq!(ended.at, GrantAt::Expired { at: expires });
    assert_eq!(w.state(grant.operation), "succeeded");
    let record = w.operation(waiting);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.and_then(|r| r.error).expect("an error");
    assert_eq!(error.reason, sw_kernel::reason::SW_OPERATION_ABANDONED);
    assert!(error.message.contains("expired"), "{}", error.message);

    // The run's next Intent is refused: its delegation expired.
    let refused = w
        .kernel()
        .check_delegation(&run(), &delegation, Acting::Sending, now)
        .expect_err("expired");
    assert_eq!(refused.code, Code::DelegationExpired);
}

/// A recurring read a run starts ends with the run's grant: once the grant expires the read
/// is cancelled with the reason in its result and reads no more, while a recurring read the
/// person started keeps reading as the person's.
#[test]
fn a_runs_recurring_read_ends_with_its_grant_and_a_persons_keeps_reading() {
    let mut w = World::new();
    let expires = w.now + SignedDuration::from_mins(10);
    w.delegate("reads", expires);
    let account = json!({"account": "gitlab/gitlab.test"});
    let mut watch = agent(PIPELINES, "watch", account.clone(), expires);
    if let Some(delegation) = watch.delegation.as_mut() {
        delegation.ceiling = "reads".into();
    }
    let submitted = w.submit(watch).expect("the run's read");
    let runs = operation_of(&submitted);
    let persons = operation_of(&w.submit(person(PIPELINES, "mine", account)).expect("mine"));
    w.drive();
    let first = w.operation(runs);
    assert_eq!(
        first.state.as_str(),
        "waiting",
        "it read once and waits to read again"
    );
    assert!(first.result.is_some() && first.schedule.is_some());

    w.advance(10 * 60 + 1);
    w.drive();
    let ended = w.operation(runs);
    assert_eq!(ended.state.as_str(), "cancelled");
    let error = ended.result.and_then(|r| r.error).expect("an error");
    assert_eq!(error.reason, sw_kernel::reason::SW_CANCELLED);
    // The journal says why: the cancel admitted is keyed by the grant that ended.
    let why: Vec<String> = w
        .kernel()
        .journal(runs)
        .iter()
        .filter_map(|e| match &e.body {
            Body::Admitted(Admitted::Cancel { key }) => Some(key.as_str().to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(why.len(), 1, "{why:?}");
    assert!(why[0].contains("delegation-ended"), "{why:?}");
    let reads = w.fakes.pipelines.reads();
    w.advance(10 * 60);
    w.drive();
    assert_eq!(w.state(runs), "cancelled");
    assert_eq!(
        w.state(persons),
        "waiting",
        "the person's read keeps its schedule"
    );
    assert!(
        w.fakes.pipelines.reads() > reads,
        "the person's read reads on; the run's does not"
    );
}

/// A revoked grant ends the run's recurring read at once when no read is in flight, and the
/// read's result says why.
#[test]
fn a_revoked_grant_cancels_its_runs_idle_recurring_read_saying_why() {
    let mut w = World::new();
    let expires = w.now + SignedDuration::from_mins(10);
    let delegation = w.delegate("reads", expires);
    let mut watch = agent(
        PIPELINES,
        "watch",
        json!({"account": "gitlab/gitlab.test"}),
        expires,
    );
    if let Some(d) = watch.delegation.as_mut() {
        d.ceiling = "reads".into();
    }
    let runs = operation_of(&w.submit(watch).expect("the run's read"));
    w.drive();
    assert_eq!(w.state(runs), "waiting");
    let now = w.now;
    let grant = w
        .kernel()
        .grant_by_decision(delegation.granted_by, now)
        .expect("the grant");
    w.kernel()
        .deliver(
            grant.operation,
            OperationIntent::Cancel { key: key("revoke") },
            &me(),
            now,
        )
        .expect("revoke");
    w.drive();
    let ended = w.operation(runs);
    assert_eq!(ended.state.as_str(), "cancelled");
    let error = ended.result.and_then(|r| r.error).expect("an error");
    assert!(
        error.message.contains("delegation ended"),
        "{}",
        error.message
    );
    assert!(error.message.contains("revoked"), "{}", error.message);
}

#[test]
fn a_run_whose_bucket_is_empty_is_exhausted_until_it_refills_and_may_still_read() {
    let mut w = World::new();
    let expires = hours(&w, 2);
    let delegation = w.delegate("machines", expires);
    for n in 0..sw_kernel::delegation::RUN_CAPACITY {
        w.submit(agent(
            "machine.start.v1",
            &format!("start-{n}"),
            start(&format!("apple/int-{n}")),
            expires,
        ))
        .expect("within the run's bucket");
    }
    let over = w
        .submit(agent(
            "machine.start.v1",
            "one-more",
            start("apple/int-99"),
            expires,
        ))
        .expect_err("the bucket is empty");
    let KernelError::Refused(refusal) = over else {
        panic!("{over:?}");
    };
    assert_eq!(refusal.code, Code::BudgetExceeded);
    assert_eq!(refusal.reason, sw_kernel::reason::SW_DELEGATION_EXHAUSTED);
    let now = w.now;
    let grant = w
        .kernel()
        .grant_by_decision(delegation.granted_by, now)
        .expect("the grant");
    let GrantAt::Exhausted { refills, .. } = grant.at else {
        panic!("{:?}", grant.at);
    };
    assert!(refills > now);
    assert!(
        w.kernel()
            .check_delegation(&run(), &delegation, Acting::Reading, now)
            .is_ok(),
        "an exhausted run may still read"
    );
    // A retry of an admitted key is not a new Intent and charges nothing.
    assert!(
        w.submit(agent(
            "machine.start.v1",
            "start-0",
            start("apple/int-0"),
            expires
        ))
        .is_ok()
    );
    w.advance(13);
    assert!(
        w.submit(agent(
            "machine.start.v1",
            "one-more",
            start("apple/int-99"),
            expires
        ))
        .is_ok(),
        "one Intent is admitted once the bucket refilled one token"
    );
}

use sw_kernel::KernelError;

#[test]
fn a_cancelled_grant_is_revoked_and_ends_what_waits_under_its_run() {
    let mut w = World::new();
    let expires = hours(&w, 2);
    let delegation = w.delegate("machines", expires);
    let waiting = operation_of(
        &w.submit(agent(
            "machine.delete.v1",
            "del",
            start("apple/int-9299"),
            expires,
        ))
        .expect("accepted"),
    );
    let now = w.now;
    let grant = w
        .kernel()
        .grant_by_decision(delegation.granted_by, now)
        .expect("the grant");
    w.kernel()
        .deliver(
            grant.operation,
            OperationIntent::Cancel { key: key("revoke") },
            &me(),
            now,
        )
        .expect("the cancel");
    w.drive();
    let now = w.now;
    let revoked = w.kernel().grant(grant.operation, now).expect("the grant");
    assert!(
        matches!(revoked.at, GrantAt::Revoked { .. }),
        "{:?}",
        revoked.at
    );
    assert_eq!(w.state(waiting), "failed");
    let refused = w
        .kernel()
        .check_delegation(&run(), &delegation, Acting::Reading, now)
        .expect_err("revoked");
    assert_eq!(refused.reason, sw_kernel::reason::SW_DELEGATION_REVOKED);
    // A delegation that names no grant of this log is unknown.
    let mut forged = delegation.clone();
    forged.granted_by = crate::support::UNGRANTED.parse().expect("decision");
    let unknown = w
        .kernel()
        .check_delegation(&run(), &forged, Acting::Reading, now)
        .expect_err("unknown");
    assert_eq!(unknown.reason, sw_kernel::reason::SW_DELEGATION_UNKNOWN);
}

#[test]
fn a_grant_is_refused_for_an_unknown_ceiling_and_for_a_run_that_holds_one() {
    let mut w = World::new();
    let expires = hours(&w, 1);
    let unknown = w
        .submit(person(
            sw_kernel::delegation::GRANT,
            "g-unknown",
            json!({"run": "agent:claude/run-1", "ceiling": "nothing", "expires": expires}),
        ))
        .expect_err("no such ceiling");
    assert_eq!(
        unknown.reason(),
        sw_kernel::reason::SW_CEILING_UNKNOWN.as_str()
    );
    w.delegate("machines", expires);
    let held = w
        .submit(person(
            sw_kernel::delegation::GRANT,
            "g-second",
            json!({"run": "agent:claude/run-1", "ceiling": "machines", "expires": expires}),
        ))
        .expect_err("one run has one ceiling");
    assert_eq!(
        held.reason(),
        sw_kernel::reason::SW_DELEGATION_HELD.as_str()
    );
}

/// A run's own capability: it reads what its manifest names and answers how many.
#[derive(Debug)]
struct Script;

impl Execute for Script {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("read".into(), json!(call.capability.as_str()));
            Ok(Receipt {
                provider: call.provider.to_owned(),
                native: json!({"ran": true}),
                output,
                summary: "Read the logs.".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct Host;

impl RunHost for Host {
    fn handler(&self, _run: &Principal, _manifest: &RunManifest) -> Arc<dyn Execute> {
        Arc::new(Script)
    }
}

fn with_runs() -> KernelConfig {
    KernelConfig {
        run_host: Some(Arc::new(Host)),
        ..KernelConfig::default()
    }
}

/// Every name the registry View shows `principal` reading under `delegation`.
fn discover(
    w: &mut World,
    principal: &Principal,
    delegation: Option<sw_kernel::Delegation>,
) -> (Vec<Value>, String) {
    let now = w.now;
    let mut rows = Vec::new();
    let mut text = String::new();
    let mut offset = 0;
    loop {
        let page = w
            .kernel()
            .read(
                ViewRequest {
                    view: "registry".into(),
                    operation: None,
                    budget: sw_kernel::Budget::PACKET,
                    offset,
                    principal: Some(principal.clone()),
                    delegation: delegation.clone(),
                    arguments: Default::default(),
                    context: Default::default(),
                },
                now,
            )
            .expect("the registry View");
        text.push_str(&serde_json::to_string(&page).expect("json"));
        rows.extend(page.rows);
        match page.omissions.continuation {
            Some(next) => offset = next.offset,
            None => return (rows, text),
        }
    }
}

#[test]
fn a_runs_own_capability_is_its_alone_and_goes_with_its_grant() {
    let mut w = World::with_config(with_runs);
    let expires = hours(&w, 1);
    let delegation = w.delegate("runs", expires);
    let manifest = RunManifest {
        capability: sw_kernel::CapabilityName::new("run.claude-run-1.query-logs.v1").expect("name"),
        summary: "Query the ticket's logs.".into(),
        resources: vec!["log:int-9313/mis".into()],
        input: None,
    };
    let now = w.now;
    assert_eq!(
        w.kernel()
            .register_run(&run(), manifest.clone(), now)
            .expect("registered"),
        1
    );
    let (rows, _) = discover(&mut w, &run(), Some(delegation.clone()));
    let row = rows
        .iter()
        .find(|r| r["capability"] == "run.claude-run-1.query-logs.v1")
        .expect("the run sees its own capability");
    assert_eq!(row["visibility"], "run");
    assert_eq!(row["effect"], "non_replayable");
    assert_eq!(row["unknown_effects"], true);
    assert_eq!(row["expires_with"], "agent:claude/run-1");
    let (_, others) = discover(&mut w, &me(), None);
    assert!(
        !others.contains("run.claude-run-1"),
        "the person sees neither its name nor its run's registry"
    );

    // Outside the run's namespace, a registration is refused.
    let outside = RunManifest {
        capability: sw_kernel::CapabilityName::new("machine.other.v1").expect("name"),
        ..manifest.clone()
    };
    assert!(w.kernel().register_run(&run(), outside, now).is_err());

    let invoked = w
        .submit(sw_kernel::Intent {
            delegation: Some(delegation.clone()),
            ..agent(
                "run.claude-run-1.query-logs.v1",
                "query-1",
                json!({}),
                expires,
            )
        })
        .expect("accepted");
    let operation = operation_of(&invoked);
    if let Submitted::Asked { .. } = invoked {
        answer_once(&mut w, operation);
    }
    w.drive();
    let record = w.operation(operation);
    assert_eq!(record.state.as_str(), "succeeded");
    assert_eq!(record.pinned.run_registry, Some(1));
    assert_eq!(record.effect.as_str(), "non_replayable");

    w.advance(3601);
    w.drive();
    let gone = w
        .submit(sw_kernel::Intent {
            delegation: Some(delegation),
            ..agent(
                "run.claude-run-1.query-logs.v1",
                "query-2",
                json!({}),
                expires,
            )
        })
        .expect_err("the run ended");
    let KernelError::Refused(gone) = gone else {
        panic!("{gone:?}");
    };
    assert_eq!(gone.code, Code::UnknownCapability);
}

#[test]
fn a_runs_read_is_recorded_on_its_grant_and_its_export_counts_it() {
    let mut w = World::new();
    let expires = hours(&w, 1);
    let delegation = w.delegate("machines", expires);
    let now = w.now;
    let grant = w
        .kernel()
        .grant_by_decision(delegation.granted_by, now)
        .expect("the grant");
    let cursor = w.kernel().reader().expect("a reader");
    drop(cursor);
    let at = sw_kernel::Cursor {
        authority: w.kernel().daemon().0,
        epoch: w.kernel().daemon().1,
        seq: sw_kernel::Seq::new(3),
    };
    let read = Read {
        run: run(),
        delegation: delegation.clone(),
        acting: Acting::Reading,
        view: "machines".into(),
        arguments_digest: sw_digest::digest("{\"view\":\"machines\"}").expect("digest"),
        bytes: 812,
        cursor: at,
    };
    w.kernel().record_read(&read, now).expect("recorded");
    let tree = w.kernel().export(grant.operation).expect("the export");
    let reads: Vec<u64> = tree
        .entries
        .iter()
        .filter_map(|e| match &e.body {
            Body::Admitted(Admitted::Read { bytes, view, .. }) if view == "machines" => {
                Some(*bytes)
            }
            _ => None,
        })
        .collect();
    assert_eq!(reads, [812]);
    assert_eq!(tree.root().map(|r| r.id), Some(grant.operation));
    // A read under a delegation no grant holds is refused, and nothing is recorded.
    let mut forged = read;
    forged.delegation.ceiling = "other".into();
    assert!(w.kernel().record_read(&forged, now).is_err());
}

#[test]
fn a_note_is_written_against_the_notes_it_read() {
    let mut w = World::new();
    let op = operation_of(
        &w.submit(person("machine.start.v1", "s", start("apple/int-1")))
            .expect("accepted"),
    );
    w.drive();
    let now = w.now;
    let note = |k: &str, revision: u32| OperationIntent::Note {
        key: key(k),
        text: format!("note {k}"),
        revision,
    };
    w.kernel()
        .deliver(op, note("n1", 0), &me(), now)
        .expect("the first note");
    let stale = w
        .kernel()
        .deliver(op, note("n2", 0), &me(), now)
        .expect_err("written against no notes, and there is one");
    assert_eq!(stale.reason(), sw_kernel::reason::SW_NOTE_REVISION.as_str());
    w.kernel()
        .deliver(op, note("n2", 1), &me(), now)
        .expect("the second note");
    assert!(matches!(
        w.kernel().deliver(op, note("n1", 0), &me(), now),
        Ok(Submitted::Existing { .. })
    ));
    let page = w
        .kernel()
        .read(
            ViewRequest {
                view: "resume".into(),
                operation: Some(op),
                budget: sw_kernel::Budget::PACKET,
                ..ViewRequest::default()
            },
            now,
        )
        .expect("the resume View");
    let notes = page.rows[0]["notes"].as_array().expect("notes").clone();
    assert_eq!(notes.len(), 2);
    assert_eq!(notes[1]["revision"], 2);
    assert_eq!(notes[0]["authoritative"], false);
}

#[test]
fn the_resume_view_shows_a_composites_completed_and_active_children() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let op = operation_of(
        &w.submit(person("machine.provision.v1", "prov", start("apple/int-5")))
            .expect("accepted"),
    );
    w.drive();
    let now = w.now;
    let page = w
        .kernel()
        .read(
            ViewRequest {
                view: "resume".into(),
                operation: Some(op),
                budget: sw_kernel::Budget::PACKET,
                ..ViewRequest::default()
            },
            now,
        )
        .expect("the resume View");
    let row = &page.rows[0];
    assert_eq!(row["operation"], op.to_string());
    assert_eq!(row["objective"]["intent_key"], "prov");
    assert_eq!(row["objective"]["capability"], "machine.provision.v1");
    let completed: Vec<&str> = row["completed"]
        .as_array()
        .expect("completed")
        .iter()
        .filter_map(|s| s["capability"].as_str())
        .collect();
    let active: Vec<&str> = row["active"]
        .as_array()
        .expect("active")
        .iter()
        .filter_map(|s| s["capability"].as_str())
        .collect();
    assert_eq!(completed, ["machine.start.v1"]);
    assert_eq!(active, ["build.run.v1"]);
    assert!(row["active"][0]["last_cursor"].is_string());
    assert!(page.omissions.detail.is_none());
}

#[test]
fn the_export_view_is_the_tree_in_sequence_order() {
    let mut w = World::new();
    let op = operation_of(
        &w.submit(person("machine.provision.v1", "prov", start("apple/int-6")))
            .expect("accepted"),
    );
    w.drive();
    let tree = w.kernel().export(op).expect("the export");
    assert_eq!(tree.root().map(|r| r.id), Some(op));
    assert_eq!(tree.operations.len(), 3, "the root and its two children");
    assert!(tree.entries.windows(2).all(|p| p[0].seq < p[1].seq));
    assert!(
        tree.entries
            .iter()
            .all(|e| tree.operations.iter().any(|o| o.id == e.operation))
    );
}

mod running_on_expiry {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use jiff::{SignedDuration, Timestamp};
    use serde_json::{Map, Value, json};
    use sw_kernel::policy::{Layer, Policy, Saved};
    use sw_kernel::{
        Admitted, Await, Body, CapabilityDecl, Checked, ChildSpec, Composite, Delegation, Effect,
        EffectCall, EffectError, EffectFuture, EffectRequest, Execute, Intent, Interacted,
        InteractionKind, InteractionReply, InteractionRequest, Kernel, KernelConfig, LeaseDecl,
        Mode, OperationId, OperationIntent, Place, Principal, Receipt, RegistryBuilder, Reply,
        ResourceKind, RngIds, SchemaDoc, SecretPath, Submitted, TerminalKind, WaitPolicy,
        WaitSubject,
    };

    use crate::support::{block_on, checked_step, key, name, operation_of, person};

    const ANY: &str = r#"{"type":"object"}"#;

    fn me() -> Principal {
        "example@mac".parse().expect("person")
    }

    fn run() -> Principal {
        "agent:claude/run-1".parse().expect("run")
    }

    /// What a test handler answers when its effect executes.
    #[derive(Debug, Clone)]
    enum ModeOutcome {
        /// Waits until the instant named in `arguments["until"]`, then succeeds on a second run.
        AwaitThenSucceed,
        /// Always raises a person interaction.
        Ask,
        /// Answers with a receipt immediately.
        Succeed,
    }

    #[derive(Debug)]
    struct StepHandler {
        mode: ModeOutcome,
        runs: AtomicU32,
    }

    impl StepHandler {
        fn new(mode: ModeOutcome) -> Arc<Self> {
            Arc::new(Self {
                mode,
                runs: AtomicU32::new(0),
            })
        }

        fn runs(&self) -> u32 {
            self.runs.load(Ordering::SeqCst)
        }
    }

    impl Execute for StepHandler {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            let provider = call.provider.to_owned();
            Box::pin(async move {
                Ok(Receipt {
                    provider,
                    native: json!({"ran": true}),
                    output: Map::new(),
                    summary: "Ran.".into(),
                    resource_generation: None,
                })
            })
        }

        fn interact<'a>(
            &'a self,
            call: EffectCall<'a>,
            _latest: Option<&'a InteractionReply>,
        ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
            let n = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
            let mode = self.mode.clone();
            let provider = call.provider.to_owned();
            let until: Option<Timestamp> = call
                .arguments
                .get("until")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok());
            Box::pin(async move {
                match mode {
                    ModeOutcome::AwaitThenSucceed => {
                        if n == 1 {
                            let at = until.expect("until");
                            Ok(Interacted::Await(Await {
                                on: WaitSubject::Time(at),
                                until: at,
                                purpose: Some("poll".into()),
                            }))
                        } else {
                            Ok(Interacted::Checked(Checked {
                                output: Map::new(),
                                summary: "Finished after wake.".into(),
                            }))
                        }
                    }
                    ModeOutcome::Ask => Ok(Interacted::Ask(InteractionRequest {
                        kind: InteractionKind::Confirm,
                        subject: "work:confirm".into(),
                        account: None,
                        purpose: "Continue?".into(),
                        place: Place::App,
                        consumer: None,
                        secret_path: SecretPath::None,
                        request: None,
                        expiry: SignedDuration::from_mins(5),
                        check: None,
                    })),
                    ModeOutcome::Succeed => Ok(Interacted::Done(Receipt {
                        provider,
                        native: json!({"ran": true}),
                        output: Map::new(),
                        summary: "Done.".into(),
                        resource_generation: None,
                    })),
                }
            })
        }
    }

    struct Harness {
        _dir: tempfile::TempDir,
        kernel: Kernel,
        now: Timestamp,
        poll: Arc<StepHandler>,
        ask: Arc<StepHandler>,
        follow: Arc<StepHandler>,
        stage_step: Arc<StepHandler>,
        hold: Vec<String>,
        held: Vec<EffectRequest>,
        interrupts: Mutex<Vec<sw_kernel::Attempt>>,
    }

    impl Harness {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let now: Timestamp = "2026-11-14T09:00:00Z".parse().expect("instant");
            let poll = StepHandler::new(ModeOutcome::AwaitThenSucceed);
            let ask = StepHandler::new(ModeOutcome::Ask);
            let follow = StepHandler::new(ModeOutcome::Succeed);
            let stage_step = StepHandler::new(ModeOutcome::Succeed);
            let mut builder = RegistryBuilder::new(1);

            let lease = || {
                LeaseDecl::fixed(
                    ResourceKind::Workflow,
                    Mode::ExclusiveWrite,
                    "work-slot",
                    SignedDuration::from_mins(30),
                )
            };

            let mut poll_decl = CapabilityDecl::new(
                name("work.poll.v1"),
                SchemaDoc::parse(ANY).expect("schema"),
                SchemaDoc::parse(ANY).expect("schema"),
                Effect::IdempotentWrite(poll.clone()),
                "work",
            );
            poll_decl.leases = vec![lease()];
            builder.register(poll_decl).expect("poll");

            let mut ask_decl = CapabilityDecl::new(
                name("work.ask.v1"),
                SchemaDoc::parse(ANY).expect("schema"),
                SchemaDoc::parse(ANY).expect("schema"),
                Effect::IdempotentWrite(ask.clone()),
                "work",
            );
            ask_decl.leases = vec![lease()];
            builder.register(ask_decl).expect("ask");

            let mut follow_decl = CapabilityDecl::new(
                name("work.follow.v1"),
                SchemaDoc::parse(ANY).expect("schema"),
                SchemaDoc::parse(ANY).expect("schema"),
                Effect::RepeatableRead(follow.clone()),
                "work",
            );
            follow_decl.leases = vec![lease()];
            follow_decl.interruptible = true;
            builder.register(follow_decl).expect("follow");

            let step_decl = CapabilityDecl::new(
                name("work.step.v1"),
                SchemaDoc::parse(ANY).expect("schema"),
                SchemaDoc::parse(ANY).expect("schema"),
                Effect::RepeatableRead(stage_step.clone()),
                "work",
            );
            builder.register(step_decl).expect("step");

            let mut staged_decl = CapabilityDecl::new(
                name("work.staged.v1"),
                SchemaDoc::parse(ANY).expect("schema"),
                SchemaDoc::parse(ANY).expect("schema"),
                Effect::IdempotentWrite(stage_step.clone()),
                "work",
            );
            staged_decl.composite = Some(Composite {
                plan: Arc::new(|_args: &Value, dispatched: &[sw_kernel::Dispatched]| {
                    let first_done = dispatched.iter().any(|d| {
                        d.key.as_str() == "phase-1" && d.settled == Some(TerminalKind::Succeeded)
                    });
                    let mut children = vec![ChildSpec {
                        key: Some(key("phase-1")),
                        capability: name("work.step.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }];
                    if first_done {
                        children.push(ChildSpec {
                            key: Some(key("phase-2")),
                            capability: name("work.step.v1"),
                            arguments: json!({}),
                            background: false,
                            after: Vec::new(),
                            authority: None,
                        });
                    }
                    children.into()
                }),
                policy: WaitPolicy::FailFast,
                cleanup: None,
            });
            builder.register(staged_decl).expect("staged");

            let policy = Policy {
                layers: vec![
                    Layer::parse(
                        "user",
                        "layer: user\nversion: 1\nstatements:\n  - {id: allow-work, when: {action: 'work.*'}, effect: allow}\n  - {id: allow-grant, when: {action: 'kernel.delegation.grant.v1'}, effect: allow}\n  - {id: allow-cancel, when: {action: 'kernel.operation.cancel.v1'}, effect: allow}\n",
                    )
                    .expect("user"),
                ],
                ceilings: BTreeMap::from([(
                    "work".to_owned(),
                    Layer::parse(
                        "work",
                        "layer: ceiling\nversion: 1\nstatements:\n  - {id: work, when: {action: 'work.*'}, effect: allow}\n",
                    )
                    .expect("ceiling"),
                )]),
                saved: Saved::new("approvals", Vec::new()).expect("saved"),
                evaluator: sw_digest::digest("{}").expect("fold"),
            };

            let (kernel, _) = Kernel::open(
                &dir.path().join("swd.db"),
                builder.build().expect("registry"),
                policy,
                KernelConfig::default(),
                Box::new(RngIds::seeded(42)),
                now,
            )
            .expect("open");

            Self {
                _dir: dir,
                kernel,
                now,
                poll,
                ask,
                follow,
                stage_step,
                hold: Vec::new(),
                held: Vec::new(),
                interrupts: Mutex::new(Vec::new()),
            }
        }

        fn grant(&mut self, expires: Timestamp) -> (OperationId, Delegation) {
            let now = self.now;
            let submitted = self
                .kernel
                .submit(
                    person(
                        sw_kernel::delegation::GRANT,
                        "grant-work",
                        json!({"run": run().to_string(), "ceiling": "work", "expires": expires}),
                    ),
                    now,
                )
                .expect("grant submitted");
            let op = operation_of(&submitted);
            if let Submitted::Asked { .. } = submitted {
                self.kernel
                    .deliver(
                        op,
                        OperationIntent::Answer {
                            key: key("attempt-1"),
                            reply: Some(Reply::Once),
                            code: None,
                        },
                        &me(),
                        now,
                    )
                    .expect("answered");
            }
            self.drive();
            let grant = self.kernel.grant(op, now).expect("grant");
            assert!(grant.at.holds(), "{:?}", grant.at);
            (op, grant.delegation)
        }

        fn submit_run(
            &mut self,
            capability: &str,
            k: &str,
            arguments: Value,
            delegation: &Delegation,
        ) -> OperationId {
            let now = self.now;
            let submitted = self
                .kernel
                .submit(
                    Intent {
                        principal: run(),
                        delegation: Some(delegation.clone()),
                        parent: None,
                        key: key(k),
                        capability: name(capability),
                        arguments,
                        expires: None,
                        preconditions: Vec::new(),
                        context: Default::default(),
                    },
                    now,
                )
                .expect("submitted");
            operation_of(&submitted)
        }

        fn drive(&mut self) {
            for _ in 0..64 {
                let now = self.now;
                let step = checked_step(&mut self.kernel, now);
                if !step.interrupts.is_empty() {
                    self.interrupts
                        .lock()
                        .expect("interrupts")
                        .extend(step.interrupts.iter().copied());
                }
                let idle = step.effects.is_empty()
                    && step.published.is_empty()
                    && step.interrupts.is_empty();
                for request in step.effects {
                    if self.hold.contains(&request.capability.to_string()) {
                        self.held.push(request);
                        continue;
                    }
                    let done = block_on(request.run());
                    self.kernel.effect_done(done, now).expect("effect done");
                }
                if idle || step.exit {
                    return;
                }
            }
            panic!("the kernel never went idle");
        }

        fn advance(&mut self, seconds: i64) {
            self.now += SignedDuration::from_secs(seconds);
        }

        fn state(&self, op: OperationId) -> &'static str {
            self.kernel.operation(op).expect("record").state.as_str()
        }

        fn cancel_keys(&self, op: OperationId) -> Vec<String> {
            self.kernel
                .journal(op)
                .iter()
                .filter_map(|e| match &e.body {
                    Body::Admitted(Admitted::Cancel { key }) => Some(key.as_str().to_owned()),
                    _ => None,
                })
                .collect()
        }
    }

    /// F182: an awaiting Operation whose timer wakes in the same step as its delegation's
    /// expiry transitions to `running` on the wake step; the expiring grant must still end it
    /// instead of letting it run again and survive past expiry.
    #[test]
    fn an_awaiting_operation_waking_with_delegation_expiry_is_abandoned_and_never_reruns() {
        let mut h = Harness::new();
        let expires = h.now + SignedDuration::from_mins(10);
        let (grant, delegation) = h.grant(expires);

        let poll = h.submit_run(
            "work.poll.v1",
            "poll-1",
            json!({"until": expires}),
            &delegation,
        );
        h.drive();
        assert_eq!(h.state(poll), "waiting");
        assert_eq!(h.poll.runs(), 1);
        assert!(h.kernel.leases().all().next().is_some(), "holds its Lease");

        // Both the grant and the poll wake at `expires` in the same step.
        h.advance(10 * 60 + 1);
        h.drive();

        assert_eq!(h.state(grant), "succeeded");
        let record = h.kernel.operation(poll).expect("record");
        assert_eq!(record.state.as_str(), "failed");
        let error = record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .expect("error");
        assert_eq!(error.reason, sw_kernel::reason::SW_OPERATION_ABANDONED);
        assert!(error.message.contains("expired"), "{}", error.message);
        assert_eq!(
            h.poll.runs(),
            1,
            "the woken Operation never runs a second time past expiry"
        );
        assert!(
            h.kernel.leases().all().next().is_none(),
            "its Lease is released"
        );
    }

    /// F182: an Operation whose non-interruptible effect is in flight when its delegation
    /// expires is marked cancel-requested; if that effect returns `Awaited` (or `Asked`),
    /// `effect_done` ends it cancelled instead of letting it wait past expiry.
    #[test]
    fn an_in_flight_operation_returning_await_or_ask_after_delegation_expiry_ends_cancelled() {
        for (capability, handler_kind) in [("work.poll.v1", "await"), ("work.ask.v1", "ask")] {
            let mut h = Harness::new();
            let expires = h.now + SignedDuration::from_mins(10);
            let (grant, delegation) = h.grant(expires);

            h.hold = vec![capability.into()];
            let op = h.submit_run(
                capability,
                "in-flight-1",
                json!({"until": expires + SignedDuration::from_mins(5)}),
                &delegation,
            );
            h.drive();
            assert_eq!(h.state(op), "running");
            assert_eq!(h.held.len(), 1, "{handler_kind}: effect is in flight");

            // Grant expires while the effect is still running in its worker.
            h.advance(10 * 60 + 1);
            h.drive();
            assert_eq!(h.state(grant), "succeeded");
            assert!(
                h.kernel.operation(op).expect("record").cancel_requested,
                "{handler_kind}: marked cancel-requested when grant expired"
            );
            let keys = h.cancel_keys(op);
            assert_eq!(keys.len(), 1, "{keys:?}");
            assert!(keys[0].contains("delegation-ended"), "{keys:?}");

            // The in-flight effect now finishes with Awaited / Asked.
            let request = h.held.remove(0);
            let done = block_on(request.run());
            let now = h.now;
            h.kernel.effect_done(done, now).expect("effect done");
            h.drive();

            let record = h.kernel.operation(op).expect("record");
            assert_eq!(
                record.state.as_str(),
                "cancelled",
                "{handler_kind}: must settle cancelled instead of waiting past expiry"
            );
            let error = record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .expect("error");
            assert_eq!(error.reason, sw_kernel::reason::SW_CANCELLED);
            assert!(
                h.kernel.leases().all().next().is_none(),
                "{handler_kind}: its Lease is released"
            );
            let runs = if capability == "work.poll.v1" {
                h.poll.runs()
            } else {
                h.ask.runs()
            };
            assert_eq!(runs, 1, "{handler_kind}: handler never runs again");
        }
    }

    /// F182: an interruptible effect running when its delegation expires (or is revoked) is
    /// interrupted on the step and ends cancelled once the driver reports it lost.
    #[test]
    fn an_interruptible_running_operation_is_interrupted_when_its_delegation_ends() {
        for revoke in [false, true] {
            let mut h = Harness::new();
            let expires = h.now + SignedDuration::from_mins(10);
            let (grant, delegation) = h.grant(expires);

            h.hold = vec!["work.follow.v1".into()];
            let follow = h.submit_run("work.follow.v1", "follow-1", json!({}), &delegation);
            h.drive();
            assert_eq!(h.state(follow), "running");
            assert_eq!(h.held.len(), 1);
            let attempt = h.held[0].attempt;

            if revoke {
                let now = h.now;
                h.kernel
                    .deliver(
                        grant,
                        OperationIntent::Cancel { key: key("revoke") },
                        &me(),
                        now,
                    )
                    .expect("revoked");
            } else {
                h.advance(10 * 60 + 1);
            }
            h.drive();

            assert_eq!(
                *h.interrupts.lock().expect("interrupts"),
                vec![attempt],
                "revoke={revoke}: the running attempt is interrupted"
            );
            h.held.clear();
            h.kernel.effect_lost(attempt).expect("effect lost");
            h.drive();

            assert_eq!(h.state(follow), "cancelled");
            assert_eq!(
                h.follow.runs(),
                0,
                "interrupted effect never ran to completion"
            );
            assert!(
                h.kernel.leases().all().next().is_none(),
                "revoke={revoke}: its Lease is released"
            );
        }
    }

    /// F182: a delegated Operation accepted before expiry does not start after expiry, and a
    /// staged composite whose first stage is in flight when its delegation expires does not
    /// dispatch its second stage.
    #[test]
    fn accepted_operations_and_staged_composites_do_not_continue_past_delegation_expiry() {
        // Part 1: Accepted before expiry, stepped only after expiry.
        let mut h = Harness::new();
        let expires = h.now + SignedDuration::from_mins(10);
        let (grant, delegation) = h.grant(expires);
        let accepted = h.submit_run("work.step.v1", "step-1", json!({}), &delegation);
        assert_eq!(h.state(accepted), "accepted");
        h.advance(10 * 60 + 1);
        h.drive();
        assert_eq!(h.state(grant), "succeeded");
        assert_eq!(h.state(accepted), "failed");
        assert_eq!(
            h.stage_step.runs(),
            0,
            "an Operation accepted before expiry never begins after expiry"
        );

        // Part 2: Staged composite whose stage-1 child is running when the grant expires.
        let mut h = Harness::new();
        let expires = h.now + SignedDuration::from_mins(10);
        let (grant, delegation) = h.grant(expires);
        h.hold = vec!["work.step.v1".into()];
        let staged = h.submit_run("work.staged.v1", "staged-1", json!({}), &delegation);
        h.drive();
        assert_eq!(h.held.len(), 1, "phase-1 is in flight");
        let phase1 = h.held[0].attempt.operation;

        h.advance(10 * 60 + 1);
        h.drive();
        assert_eq!(h.state(grant), "succeeded");
        assert!(
            h.kernel
                .operation(phase1)
                .expect("phase-1")
                .cancel_requested,
            "the running child is marked cancel-requested"
        );
        assert_eq!(
            h.state(staged),
            "completing",
            "the composite published its abandoned result and waits for phase-1 to settle"
        );

        let request = h.held.remove(0);
        let done = block_on(request.run());
        let now = h.now;
        h.kernel.effect_done(done, now).expect("phase-1 done");
        h.drive();

        let record = h.kernel.operation(staged).expect("staged");
        assert_eq!(record.state.as_str(), "failed");
        let error = record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .expect("error");
        assert_eq!(error.reason, sw_kernel::reason::SW_OPERATION_ABANDONED);
        assert_eq!(
            h.stage_step.runs(),
            1,
            "phase-2 was never dispatched past expiry"
        );
        assert_eq!(record.children.len(), 1, "only phase-1 was ever dispatched");
    }
}

#[test]
fn compute_allowance_is_carried_on_effect_call_and_narrows_on_child_grants() {
    let mut w = World::new();
    let expires = hours(&w, 2);
    let submitted = w
        .submit(person(
            sw_kernel::delegation::GRANT,
            "grant-ca",
            json!({
                "run": "agent:claude/run-1",
                "ceiling": "delegating",
                "expires": expires,
                "compute_allowance": {
                    "allow_billing_models": ["local_free", "included_pool"],
                    "payg_max_usd_per_run": 0.0,
                    "max_concurrent_sandboxes": 4,
                    "default_lease_minutes": 15,
                    "require_residency": "eu"
                }
            }),
        ))
        .expect("grant submitted");
    let grant_op = operation_of(&submitted);
    if matches!(submitted, Submitted::Asked { .. }) {
        answer_once(&mut w, grant_op);
    } else {
        w.drive();
    }
    let now = w.now;
    let grant = w.kernel().grant(grant_op, now).expect("grant active");
    let ca = grant
        .delegation
        .compute_allowance
        .clone()
        .expect("compute_allowance");
    assert_eq!(ca.allow_billing_models, vec!["local_free", "included_pool"]);
    assert_eq!(ca.default_lease_minutes, Some(15));
    assert_eq!(ca.require_residency.as_deref(), Some("eu"));

    // Even if the caller omits compute_allowance when presenting the delegation,
    // Kernel::submit backfills the grant's compute_allowance so EffectCall sees it.
    let mut call_intent = agent(
        "machine.start.v1",
        "start-ca",
        start("apple/int-1"),
        expires,
    );
    if let Some(d) = call_intent.delegation.as_mut() {
        d.ceiling = "delegating".into();
        d.granted_by = grant.delegation.granted_by;
        d.compute_allowance = None;
    }
    let call_submitted = w.submit(call_intent).expect("admitted");
    let op_id = operation_of(&call_submitted);
    if matches!(call_submitted, Submitted::Asked { .. }) {
        answer_once(&mut w, op_id);
    } else {
        w.drive();
    }
    let op_rec = w.operation(op_id);
    assert_eq!(
        op_rec
            .delegation
            .as_ref()
            .and_then(|d| d.compute_allowance.as_ref()),
        Some(&ca)
    );
    assert_eq!(
        w.fakes
            .apple
            .delegations()
            .last()
            .and_then(|d| d.as_ref())
            .and_then(|d| d.compute_allowance.as_ref()),
        Some(&ca)
    );

    // A run presenting a mismatched/widened compute_allowance is refused.
    let mut spoofed = agent(
        "machine.start.v1",
        "start-spoof",
        start("apple/int-2"),
        expires,
    );
    if let Some(d) = spoofed.delegation.as_mut() {
        d.ceiling = "delegating".into();
        d.granted_by = grant.delegation.granted_by;
        d.compute_allowance = Some(ComputeAllowance {
            allow_billing_models: vec!["payg".into()],
            ..Default::default()
        });
    }
    let err = w
        .submit(spoofed)
        .expect_err("widened compute_allowance refused");
    let KernelError::Refused(refusal) = err else {
        panic!("{err:?}");
    };
    assert_eq!(refusal.reason, sw_kernel::reason::SW_DELEGATION_MISMATCH);

    // Child delegation widening parent's compute_allowance is refused at admission.
    let child_wide = Intent {
        principal: run(),
        delegation: Some(grant.delegation.clone()),
        ..person(
            sw_kernel::delegation::GRANT,
            "grant-child-wide",
            json!({
                "run": "agent:claude/run-2",
                "ceiling": "delegating",
                "expires": expires,
                "compute_allowance": {
                    "allow_billing_models": ["local_free", "payg"],
                    "max_concurrent_sandboxes": 8
                }
            }),
        )
    };
    assert!(w.submit(child_wide).is_err());

    // Child delegation that narrows compute_allowance is admitted and inherits parent constraints.
    let child_ok = Intent {
        principal: run(),
        delegation: Some(grant.delegation.clone()),
        ..person(
            sw_kernel::delegation::GRANT,
            "grant-child-ok",
            json!({
                "run": "agent:claude/run-2",
                "ceiling": "delegating",
                "expires": expires,
                "compute_allowance": {
                    "allow_billing_models": ["local_free"],
                    "max_concurrent_sandboxes": 2
                }
            }),
        )
    };
    let child_sub = w.submit(child_ok).expect("narrowed child admitted");
    let child_op = operation_of(&child_sub);
    if matches!(child_sub, Submitted::Asked { .. }) {
        answer_once(&mut w, child_op);
    } else {
        w.drive();
    }
    let now = w.now;
    let child_grant = w.kernel().grant(child_op, now).expect("child grant");
    let child_ca = child_grant
        .delegation
        .compute_allowance
        .expect("inherited + narrowed");
    assert_eq!(child_ca.allow_billing_models, vec!["local_free"]);
    assert_eq!(child_ca.max_concurrent_sandboxes, Some(2));
    assert_eq!(child_ca.default_lease_minutes, Some(15));
    assert_eq!(child_ca.require_residency.as_deref(), Some("eu"));
}
