//! Every failure the workspace family raises, as its handlers raise it today: for each site
//! the code, the reason, the message, the chain and the retry flag (development-loop-plan.md,
//! "Phase 5"), with the receipt and workspace step of each success on the way, so an output's
//! value and a snapshot's document are held too. The handlers are the registry's own, driven
//! directly with an effect call that carries the Leases and committed steps the kernel would
//! hand them, over a checkout in memory. The Lease each capability derives from its
//! arguments is held too. The table is tests/failures.json; `SOMEWHERE_SCHEMA_BLESS=1` rewrites
//! it, and a conversion never does.
use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Fault, Memory};
use jiff::Timestamp;
use serde_json::{Value, json};
use sw_core::Composition;
use sw_kernel::workspace::{CommittedStep, StepRecord};
use sw_kernel::{
    Binding, CapabilityName, Effect, EffectCall, EffectError, IntentKey, Interacted, LeaseBinding,
    LeaseOn, MachineNames, Mode, OperationId, ResourceKind, ResourceRef,
};
use sw_verb::snapshot::DirectCall;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";
const EDIT: &str = "workspace.edit.v1";
const REVERT: &str = "workspace.revert.v1";
const COMBINE: &str = "workspace.combine.v1";
const WS: &str = "ws:local/int-9313#app";

fn snapshot_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

fn op(n: u64) -> OperationId {
    OperationId::from_parts(Timestamp::UNIX_EPOCH, n.into())
}

/// The workspace Lease the kernel hands a writer, bound to `generation`.
fn writer(generation: u64) -> LeaseBinding {
    lease(ResourceKind::Workspace, Mode::ExclusiveWrite, generation)
}

fn lease(kind: ResourceKind, mode: Mode, generation: u64) -> LeaseBinding {
    LeaseBinding {
        id: "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse().expect("a Lease ID"),
        resource: ResourceRef {
            kind,
            id: WS.into(),
            generation,
        },
        mode,
        fence: 1,
        binding: Binding::Held,
    }
}

/// One direct call of a registry handler.
struct Call<'a> {
    capability: &'a str,
    operation: OperationId,
    arguments: Value,
    leases: Vec<LeaseBinding>,
    steps: Vec<CommittedStep>,
    /// The handler's `execute`, which only a caller outside the kernel's driver runs.
    fallback: bool,
}

impl<'a> Call<'a> {
    fn new(capability: &'a str, arguments: Value) -> Self {
        Self {
            capability,
            operation: op(100),
            arguments,
            leases: vec![writer(0)],
            steps: Vec::new(),
            fallback: false,
        }
    }
}

async fn answer(composition: &Composition, c: &Call<'_>) -> Result<Interacted, EffectError> {
    let decl = composition
        .registry
        .get(&CapabilityName::new(c.capability).expect("a name"))
        .expect("registered")
        .clone();
    let handler = match &decl.effect {
        Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h) => {
            h.clone()
        }
        Effect::ReconcilableWrite(_) => panic!("the family has no reconcilable write"),
    };
    // The call the kernel's driver makes: its provider is the declaration's instance for the
    // arguments, so each receipt's provider is the code's answer. The family's steps read
    // the Leases and committed steps the kernel hands them, and name a step by its Intent
    // key, so the call carries those too.
    let direct = DirectCall::new(&decl, c.operation, c.arguments.clone()).expect("a call");
    assert_eq!(
        direct.provider(),
        "local",
        "the host's instance runs every step"
    );
    let key = IntentKey::new("agent-a").expect("a key");
    let call = EffectCall {
        key: &key,
        leases: &c.leases,
        steps: &c.steps,
        ..direct.call()
    };
    let answered = async {
        if c.fallback {
            handler.execute(call).await.map(Interacted::Done)
        } else {
            handler.interact(call, None).await
        }
    };
    // A handler that awaited something no direct call provides would hang the table.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the handler's answer to a direct call
    tokio::time::timeout(Duration::from_secs(30), answered)
        .await
        .expect("the handler answers")
}

/// What each case answered, over a checkout that starts as `Tree::default` for each case.
#[derive(Default)]
struct Seen(Vec<Value>);

impl Seen {
    /// Runs `c` against `memory` and records its answer: an error whole, or a receipt with
    /// the workspace step it made. Answers the step as the kernel would commit it.
    async fn run(&mut self, case: &str, memory: &Arc<Memory>, c: Call<'_>) -> Option<Value> {
        let composition = common::composition(memory.clone());
        match answer(&composition, &c).await {
            Err(error) => {
                self.0.push(json!({"case": case, "error": error}));
                None
            }
            Ok(Interacted::Done(r)) => {
                self.0.push(json!({"case": case, "receipt": {
                    "provider": r.provider, "output": r.output, "native": r.native, "summary": r.summary,
                    "resource_generation": r.resource_generation,
                }}));
                None
            }
            Ok(Interacted::Stepped(stepped)) => {
                let (r, step) = *stepped;
                let step = json!({
                    "workspace": step.workspace, "key": step.key, "touched": step.touched,
                    "generation": step.generation, "snapshot": step.snapshot,
                });
                self.0.push(json!({"case": case, "receipt": {
                    "provider": r.provider, "output": r.output, "native": r.native, "summary": r.summary,
                    "resource_generation": r.resource_generation,
                }, "step": step}));
                Some(step)
            }
            Ok(other) => panic!("{case}: neither a failure nor a step, {other:?}"),
        }
    }

    async fn fail(&mut self, case: &str, c: Call<'_>) {
        self.fail_on(case, &Arc::default(), c).await;
    }

    async fn fail_on(&mut self, case: &str, memory: &Arc<Memory>, c: Call<'_>) {
        assert!(self.run(case, memory, c).await.is_none(), "{case}: stepped");
        assert!(
            self.0.last().is_some_and(|v| v.get("error").is_some()),
            "{case}: no failure"
        );
    }

    async fn step(&mut self, case: &str, memory: &Arc<Memory>, c: Call<'_>) -> Value {
        self.run(case, memory, c)
            .await
            .unwrap_or_else(|| panic!("{case}: no step"))
    }
}

fn edit(path: &str, content: &str) -> Value {
    json!({"machine": "local/int-9313", "repository": "app", "command": ["write", path, content]})
}

fn edit_running(command: &[&str]) -> Value {
    json!({"machine": "local/int-9313", "repository": "app", "command": command})
}

fn revert(operation: OperationId) -> Value {
    json!({"machine": "local/int-9313", "repository": "app", "operation": operation.to_string()})
}

/// The step `operation` committed, as the kernel hands it to a revert, with `snapshot`.
fn committed(operation: OperationId, step: &Value, snapshot: Option<Value>) -> CommittedStep {
    CommittedStep {
        workspace: step["workspace"].as_str().expect("a workspace").to_owned(),
        step: StepRecord {
            operation,
            key: step["key"].as_str().expect("a key").to_owned(),
            generation: step["generation"].as_u64().expect("a Generation"),
            touched: serde_json::from_value(step["touched"].clone()).expect("touched"),
            touched_count: 1,
            snapshot: None,
        },
        snapshot,
    }
}

/// The edit `op(1)` of `src/a.txt` to a2, as committed, on a fresh checkout.
async fn first_edit(seen: &mut Seen, case: &str) -> (Arc<Memory>, CommittedStep) {
    let memory = Arc::new(Memory::default());
    let mut call = Call::new(EDIT, edit("src/a.txt", "a2"));
    call.operation = op(1);
    let step = seen.step(case, &memory, call).await;
    let snapshot = Some(step["snapshot"].clone());
    (memory, committed(op(1), &step, snapshot))
}

async fn arguments(seen: &mut Seen) {
    for capability in [EDIT, REVERT, COMBINE] {
        seen.fail(
            &format!("{capability}: arguments that are a sequence"),
            Call::new(capability, json!(["local/int-9313", "app"])),
        )
        .await;
        seen.fail(
            &format!("{capability}: arguments that are a string"),
            Call::new(capability, json!("local/int-9313")),
        )
        .await;
        seen.fail(
            &format!("{capability}: an unknown member"),
            Call::new(
                capability,
                json!({"machine": "local/int-9313", "repository": "app", "colour": "red"}),
            ),
        )
        .await;
        seen.fail(
            &format!("{capability}: no repository"),
            Call::new(capability, json!({"machine": "local/int-9313"})),
        )
        .await;
        seen.fail(
            &format!("{capability}: no machine"),
            Call::new(capability, json!({"repository": "app"})),
        )
        .await;
        seen.fail(
            &format!("{capability}: a machine that is a number"),
            Call::new(capability, json!({"machine": 7, "repository": "app"})),
        )
        .await;
        seen.fail(
            &format!("{capability}: a blank machine"),
            Call::new(capability, json!({"machine": "  ", "repository": "app"})),
        )
        .await;
        seen.fail(
            &format!("{capability}: a repository outside the stack"),
            Call::new(
                capability,
                json!({"machine": "local/int-9313", "repository": "../etc"}),
            ),
        )
        .await;
        seen.fail(
            &format!("{capability}: a further repository that is absolute"),
            Call::new(
                capability,
                json!({"machine": "local/int-9313", "repository": "app", "repositories": ["/etc"]}),
            ),
        )
        .await;
        seen.fail(
            &format!("{capability}: repositories that are a string"),
            Call::new(
                capability,
                json!({"machine": "local/int-9313", "repository": "app", "repositories": "web"}),
            ),
        )
        .await;
        let mut outside = Call::new(capability, edit("src/a.txt", "a2"));
        outside.fallback = true;
        seen.fail(&format!("{capability}: run outside the driver"), outside)
            .await;
    }
}

async fn edits(seen: &mut Seen) {
    seen.fail(
        "edit: no command",
        Call::new(
            EDIT,
            json!({"machine": "local/int-9313", "repository": "app"}),
        ),
    )
    .await;
    seen.fail("edit: an empty command", Call::new(EDIT, edit_running(&[])))
        .await;
    seen.fail(
        "edit: a blank program",
        Call::new(EDIT, edit_running(&[" ", "x"])),
    )
    .await;
    let mut unleased = Call::new(EDIT, edit("src/a.txt", "a2"));
    unleased.leases = Vec::new();
    seen.fail("edit: no writer Lease", unleased).await;
    let mut shared = Call::new(EDIT, edit("src/a.txt", "a2"));
    shared.leases = vec![lease(ResourceKind::Workspace, Mode::CompatibleRead, 0)];
    seen.fail("edit: a compatible read Lease only", shared)
        .await;
    let mut machine = Call::new(EDIT, edit("src/a.txt", "a2"));
    machine.leases = vec![lease(ResourceKind::Resource, Mode::ExclusiveWrite, 0)];
    seen.fail("edit: a resource Lease only", machine).await;
    seen.fail(
        "edit: an instance no checkout",
        Call::new(
            EDIT,
            json!({"machine": "nowhere/int-9313", "repository": "app", "command": ["true"]}),
        ),
    )
    .await;
    seen.fail(
        "edit: an instance argument that names none",
        Call::new(
            EDIT,
            json!({"machine": "int-9313", "instance": "nowhere", "repository": "app", "command": ["true"]}),
        ),
    )
    .await;
    for (case, fault) in [
        ("edit: the machine at rest", Fault::AtRest),
        ("edit: the state does not read", Fault::State),
        ("edit: the command does not run", Fault::Run),
    ] {
        let memory = Arc::new(Memory::default());
        memory.lock().fault = fault;
        seen.fail_on(case, &memory, Call::new(EDIT, edit("src/a.txt", "a2")))
            .await;
    }

    let memory = Arc::new(Memory::default());
    seen.step(
        "edit: a step",
        &memory,
        Call::new(EDIT, edit("src/a.txt", "a2")),
    )
    .await;
    let memory = Arc::new(Memory::default());
    let mut later = Call::new(
        EDIT,
        json!({"machine": "int-9313", "instance": "local", "repository": "app",
            "repositories": ["web", "api"], "command": ["write", "src/new.txt", "n"], "step": "named"}),
    );
    later.leases = vec![writer(4)];
    seen.step(
        "edit: a named step by the instance argument, in a workspace of three",
        &memory,
        later,
    )
    .await;
    seen.step(
        "edit: a bare machine on the host's instance",
        &Arc::default(),
        Call::new(
            EDIT,
            json!({"machine": "int-9313", "repository": "app", "command": ["remove", "src/b.txt"]}),
        ),
    )
    .await;
    seen.step(
        "edit: the machine qualified by its kind",
        &Arc::default(),
        Call::new(
            EDIT,
            json!({"machine": "test/int-9313", "repository": "app", "command": ["write", "src/b.txt", "b2"]}),
        ),
    )
    .await;
    seen.step(
        "edit: a command that exits 3",
        &Arc::default(),
        Call::new(EDIT, edit_running(&["exit", "3"])),
    )
    .await;
    let memory = Arc::new(Memory::default());
    memory
        .lock()
        .files
        .insert("src/a.txt".into(), b"dirty".to_vec());
    seen.step(
        "edit: a path already changed",
        &memory,
        Call::new(EDIT, edit("src/a.txt", "a3")),
    )
    .await;
    let memory = Arc::new(Memory::default());
    memory.lock().incomplete = true;
    seen.step(
        "edit: a snapshot over the limit",
        &memory,
        Call::new(EDIT, edit("src/a.txt", "a2")),
    )
    .await;
    seen.step(
        "edit: a commit that moves the revision",
        &Arc::default(),
        Call::new(EDIT, edit_running(&["commit"])),
    )
    .await;
}

async fn reverts(seen: &mut Seen) {
    let mut unleased = Call::new(REVERT, revert(op(1)));
    unleased.leases = Vec::new();
    seen.fail("revert: no writer Lease", unleased).await;
    seen.fail(
        "revert: an instance no checkout",
        Call::new(
            REVERT,
            json!({"machine": "nowhere/int-9313", "repository": "app", "operation": op(1).to_string()}),
        ),
    )
    .await;
    let memory = Arc::new(Memory::default());
    memory.lock().fault = Fault::AtRest;
    seen.fail_on(
        "revert: the machine at rest",
        &memory,
        Call::new(REVERT, revert(op(1))),
    )
    .await;
    seen.fail(
        "revert: no step committed",
        Call::new(REVERT, revert(op(1))),
    )
    .await;
    seen.fail(
        "revert: no operation named",
        Call::new(
            REVERT,
            json!({"machine": "local/int-9313", "repository": "app"}),
        ),
    )
    .await;

    let (memory, first) = first_edit(seen, "revert: the edit it reverts").await;
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![CommittedStep {
        snapshot: None,
        ..first.clone()
    }];
    seen.fail_on("revert: a step handed no snapshot", &memory, call)
        .await;
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![CommittedStep {
        snapshot: Some(json!({"workspace": WS})),
        ..first.clone()
    }];
    seen.fail_on("revert: a snapshot that does not read", &memory, call)
        .await;
    let mut call = Call::new(
        REVERT,
        json!({"machine": "local/int-9313", "repository": "web", "operation": op(1).to_string()}),
    );
    call.steps = vec![first.clone()];
    seen.fail_on("revert: another repository", &memory, call)
        .await;
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![CommittedStep {
        workspace: "ws:local/other#app".into(),
        ..first.clone()
    }];
    seen.fail_on("revert: a step of another workspace", &memory, call)
        .await;
    let mut broken = first.clone();
    if let Some(snapshot) = broken.snapshot.as_mut() {
        snapshot["files"][0]["content"] = json!("not base64!");
    }
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![broken];
    seen.fail_on("revert: content that does not decode", &memory, call)
        .await;

    // A later step over the same path, and one with no snapshot.
    let mut second = Call::new(EDIT, edit("src/a.txt", "a3"));
    second.operation = op(2);
    second.leases = vec![writer(1)];
    let later = seen
        .step("revert: a later edit of the same path", &memory, second)
        .await;
    let later = committed(op(2), &later, Some(later["snapshot"].clone()));
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![first.clone(), later.clone()];
    call.leases = vec![writer(2)];
    seen.fail_on("revert: overwritten by a later step", &memory, call)
        .await;
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![
        first.clone(),
        CommittedStep {
            snapshot: None,
            ..later
        },
    ];
    call.leases = vec![writer(2)];
    seen.fail_on("revert: a later step with no snapshot", &memory, call)
        .await;

    // The path changed outside Forge since the step.
    let (memory, first) = first_edit(seen, "revert: an edit then changed outside").await;
    memory
        .lock()
        .files
        .insert("src/a.txt".into(), b"edited in an IDE".to_vec());
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![first];
    call.leases = vec![writer(1)];
    seen.fail_on("revert: changed outside Forge", &memory, call)
        .await;

    // Incomplete snapshots.
    for (case, setup) in [
        ("revert: a snapshot over the limit", 0),
        ("revert: a step that moved the revision", 1),
    ] {
        let memory = Arc::new(Memory::default());
        let mut call = if setup == 0 {
            memory.lock().incomplete = true;
            Call::new(EDIT, edit("src/a.txt", "a2"))
        } else {
            Call::new(EDIT, edit_running(&["commit"]))
        };
        call.operation = op(1);
        let step = seen.step(&format!("{case}: its edit"), &memory, call).await;
        let first = committed(op(1), &step, Some(step["snapshot"].clone()));
        let mut call = Call::new(REVERT, revert(op(1)));
        call.steps = vec![first];
        call.leases = vec![writer(1)];
        seen.fail_on(case, &memory, call).await;
    }

    // A revert that restores, and one whose write fails.
    let (memory, first) = first_edit(seen, "revert: an edit to restore").await;
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![first.clone()];
    call.leases = vec![writer(1)];
    seen.step("revert: restored", &memory, call).await;
    let (memory, first) = first_edit(seen, "revert: an edit whose restore fails").await;
    memory.lock().fault = Fault::Write;
    let mut call = Call::new(REVERT, revert(op(1)));
    call.steps = vec![first];
    call.leases = vec![writer(1)];
    seen.fail_on("revert: the write fails", &memory, call).await;
}

async fn combines(seen: &mut Seen) {
    seen.fail(
        "combine: refused",
        Call::new(
            COMBINE,
            json!({"machine": "local/int-9313", "repository": "app", "from": ["web", "api"]}),
        ),
    )
    .await;
    let mut unleased = Call::new(
        COMBINE,
        json!({"machine": "local/int-9313", "repository": "app"}),
    );
    unleased.leases = Vec::new();
    seen.fail("combine: refused with no Lease", unleased).await;
}

/// Rows added after the conversion, each passed against the code before it too: a read of
/// content that fails, and a machine that stops between the state read and the command or
/// the write.
async fn added(seen: &mut Seen) {
    for (case, fault) in [
        ("edit: a content read fails", Fault::Read),
        (
            "edit: the machine stops before the command",
            Fault::AtRestRun,
        ),
    ] {
        let memory = Arc::new(Memory::default());
        memory.lock().fault = fault;
        seen.fail_on(case, &memory, Call::new(EDIT, edit("src/a.txt", "a2")))
            .await;
    }
    for (case, fault) in [
        ("revert: a content read fails", Fault::Read),
        (
            "revert: the machine stops before the write",
            Fault::AtRestWrite,
        ),
    ] {
        let (memory, first) = first_edit(seen, &format!("{case}: its edit")).await;
        memory.lock().fault = fault;
        let mut call = Call::new(REVERT, revert(op(1)));
        call.steps = vec![first];
        call.leases = vec![writer(1)];
        seen.fail_on(case, &memory, call).await;
    }
}

/// A caller outside the driver whose arguments do not read is refused before they are
/// read, as before the conversion. Added after it, and passed against the code before it.
async fn undriven(seen: &mut Seen) {
    for capability in [EDIT, REVERT, COMBINE] {
        let mut outside = Call::new(capability, json!(["local/int-9313", "app"]));
        outside.fallback = true;
        seen.fail(
            &format!("{capability}: run outside the driver with arguments that do not read"),
            outside,
        )
        .await;
    }
}

/// Names `int-9313` as the machines View does, qualified by its instance.
struct Names;

impl MachineNames for Names {
    fn machine(&self, name: &str) -> String {
        if name.contains('/') {
            name.to_owned()
        } else {
            format!("local/{name}")
        }
    }
}

/// The workspace each capability's Lease is derived on, from a few arguments.
fn derived() -> Value {
    let composition = common::composition(Arc::default());
    let arguments = [
        json!({"machine": "int-9313", "repository": "app", "command": ["true"]}),
        json!({"machine": "int-9313", "instance": "local", "repository": "app", "repositories": ["web", "app", "api"]}),
        json!({"machine": "apple/int-9313", "instance": "local", "repository": "b/c"}),
        json!({"machine": " ", "repository": "app"}),
        json!({"machine": "int-9313", "repository": "../x"}),
        json!({"machine": "int-9313"}),
    ];
    let mut rows = Vec::new();
    for capability in [COMBINE, EDIT, REVERT] {
        let decl = composition
            .registry
            .get(&CapabilityName::new(capability).expect("a name"))
            .expect("registered");
        for l in &decl.leases {
            let LeaseOn::Derived(derive) = &l.on else {
                panic!("{capability}: a Lease not derived");
            };
            let on: Vec<Option<String>> = arguments.iter().map(|a| (derive.0)(a, &Names)).collect();
            rows.push(json!({"capability": capability, "names": l.names, "on": on}));
        }
    }
    Value::Array(rows)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_is_the_table_committed() {
    let mut seen = Seen::default();
    arguments(&mut seen).await;
    edits(&mut seen).await;
    reverts(&mut seen).await;
    combines(&mut seen).await;
    added(&mut seen).await;
    undriven(&mut seen).await;
    let table = json!({"cases": seen.0, "leases": derived()});
    let mut text = serde_json::to_string_pretty(&table).expect("the table");
    text.push('\n');
    let path = snapshot_path();
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the table is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the workspace family's failures differ from tests/failures.json: a refusal's code, \
         reason, message, chain and retry flag are what a client reads. Keep them as they were; \
         a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-workspace --test failures` rewrites the table.\nnow:\n{text}"
    );
}
