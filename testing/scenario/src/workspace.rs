//! S4's vocabulary (rust-r2.md, commit 21; scenario-s4.yaml): workspaces the fake provider
//! holds, the fake `workspace.edit.v1`, `workspace.test.v1`, `workspace.revert.v1` and
//! `workspace.combine.v1`, the `change_outside` fault, and the Lease and workspace
//! expectations.
//!
//! A workspace is files by path, the commit they were checked out at and the paths changed
//! outside Forge, kept beside the daemon so a kill does not touch it. An edit is a writer
//! step under the workspace's `exclusive_write` Lease, which waits for a held one: it works
//! the minutes its arguments name from its acceptance, then writes its files once through
//! the fake's executor, which the truth ledger counts as a `write`, and answers the step it
//! made, which the kernel commits with the snapshot of the files before and after. A test
//! is a read under a `compatible_read` Lease beside any writer and explicit, waiting
//! `exclusive_write` Leases on the shared database and build cache its arguments name; it
//! binds the commit, dirty inputs, environment and report it tested and says whether its
//! inputs stayed stable. A revert restores, from the snapshot the kernel hands it, only the
//! files one step touched; a combine copies the files the source workspace's steps touched
//! into the target as one step of its own.
//!
//! The readings, where the Go runner reads them otherwise:
//!
//! - Work that takes minutes waits on the kernel's clock from the Operation's acceptance,
//!   as Go's `working` does, through an awaited subject the effect runs again on; a holder
//!   fenced while it waited meets its fence when it runs again, before anything is written.
//! - A test's report is in its result, not a retained artifact of its own: a handler
//!   retains nothing.
//! - The step key is the edit's Intent key, which a revert's `step` names; the kernel hands
//!   the revert the step and its snapshot, where Go's handler read them from the daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{ExecChunk, Executor, OperationContext, ProviderError, RunReply, RunRequest};
use sw_kernel::workspace::WorkspaceStep;
use sw_kernel::{
    Await, Binding, Body, CapabilityDecl, CapabilityName, Code, DeriveLease, Effect, EffectCall,
    EffectError, EffectFuture, Execute, Interacted, InteractionReply, LeaseDecl, LeaseOn, Mode,
    OperationId, Receipt, ResourceKind, SchemaDoc, WaitSubject, reason,
};
use sw_provider_fake::Fake;

use crate::capabilities::CapabilityError;
use crate::world::{World, WorldError, action};

/// The fake workspace capabilities.
pub const EDIT: &str = sw_names::WORKSPACE_EDIT_V1;
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const TEST: &str = "workspace.test.v1";
pub const REVERT: &str = sw_names::WORKSPACE_REVERT_V1;
pub const COMBINE: &str = sw_names::WORKSPACE_COMBINE_V1;

/// How long a workspace Lease lasts without its holder acting again.
const LEASE: SignedDuration = SignedDuration::from_mins(30);

/// The file whose content is a test's environment, as a dependency manifest is.
const ENVIRONMENT_FILE: &str = "pom.xml";

/// A workspace the provider holds at the start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    pub id: String,
    pub commit: String,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

/// `change_outside`: a file changed without Forge, as a person's editor does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideChange {
    pub workspace: String,
    pub path: String,
    pub content: String,
}

/// `workspace`: a workspace's Generation and some of its files, null for an absent one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceExpect {
    pub id: String,
    pub generation: u64,
    #[serde(default)]
    pub files: BTreeMap<String, Option<String>>,
}

/// `descriptor`: the Leases a capability's registry row declares, in order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorExpect {
    pub capability: String,
    pub leases: Vec<LeaseRowExpect>,
}

/// One declared Lease as `descriptor` names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRowExpect {
    pub kind: ResourceKind,
    pub mode: Mode,
    pub names: String,
    #[serde(default)]
    pub waits: bool,
}

/// One workspace's files now, at its commit, and the paths changed outside Forge in order.
#[derive(Debug, Clone, Default)]
struct Checkout {
    commit: String,
    files: BTreeMap<String, String>,
    base: BTreeMap<String, String>,
    outside: Vec<String>,
}

/// What a test saw when it first ran: its inputs, which an isolated run keeps as its copy,
/// and how many outside changes there had been.
#[derive(Debug, Clone)]
struct TestRun {
    files: BTreeMap<String, String>,
    outside: usize,
}

/// A write's content before and after, by path; null where the path is absent.
#[derive(Debug, Clone, PartialEq)]
struct Written {
    before: BTreeMap<String, Option<String>>,
    after: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Default)]
struct State {
    workspaces: BTreeMap<String, Checkout>,
    tests: BTreeMap<OperationId, TestRun>,
    /// Each Operation's write, made once: a run again after a kill finds it.
    written: BTreeMap<OperationId, Written>,
}

/// The workspaces beside one daemon, outliving its restarts as the provider's world does.
#[derive(Debug, Clone, Default)]
pub struct Workspaces(Arc<Mutex<State>>);

impl Workspaces {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a workspace as the setup lists it.
    pub fn add(&self, spec: &WorkspaceSpec) {
        self.lock().workspaces.insert(
            spec.id.clone(),
            Checkout {
                commit: spec.commit.clone(),
                files: spec.files.clone(),
                base: spec.files.clone(),
                outside: Vec::new(),
            },
        );
    }

    /// A workspace's files now.
    pub fn files(&self, id: &str) -> Option<BTreeMap<String, String>> {
        self.lock().workspaces.get(id).map(|w| w.files.clone())
    }

    /// Changes a file without Forge: no Operation and no step records it.
    pub fn change_outside(&self, change: &OutsideChange) -> Result<(), String> {
        let mut state = self.lock();
        let w = state
            .workspaces
            .get_mut(&change.workspace)
            .ok_or_else(|| format!("no workspace {}", change.workspace))?;
        w.files.insert(change.path.clone(), change.content.clone());
        w.outside.push(change.path.clone());
        Ok(())
    }

    /// Applies `operation`'s write once and answers its content before and after; a run
    /// again finds the write it made.
    fn write(
        &self,
        operation: OperationId,
        workspace: &str,
        files: &BTreeMap<String, Option<String>>,
    ) -> Result<Written, String> {
        let mut state = self.lock();
        if let Some(done) = state.written.get(&operation) {
            return Ok(done.clone());
        }
        let w = state
            .workspaces
            .get_mut(workspace)
            .ok_or_else(|| format!("no workspace {workspace}"))?;
        let mut written = Written {
            before: BTreeMap::new(),
            after: BTreeMap::new(),
        };
        for (path, content) in files {
            written
                .before
                .insert(path.clone(), w.files.get(path).cloned());
            match content {
                Some(text) => {
                    w.files.insert(path.clone(), text.clone());
                }
                None => {
                    w.files.remove(path);
                }
            }
            written.after.insert(path.clone(), content.clone());
        }
        state.written.insert(operation, written.clone());
        Ok(written)
    }
}

/// The members the workspace capabilities read.
#[derive(Debug, Clone, Default, Deserialize)]
struct Arguments {
    workspace: String,
    #[serde(default)]
    minutes: i64,
    #[serde(default)]
    writes: BTreeMap<String, String>,
    #[serde(default)]
    isolated: bool,
    #[serde(default)]
    database: Option<String>,
    #[serde(default)]
    environment: String,
    #[serde(default)]
    step: Option<String>,
    #[serde(default)]
    from: Option<String>,
}

fn failed(message: impl Into<String>) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: reason::SW_EFFECT_FAILED,
        message: message.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

fn arguments(call: &EffectCall<'_>) -> Result<Arguments, EffectError> {
    serde_json::from_value(call.arguments.clone())
        .map_err(|e| failed(format!("the arguments: {e}")))
}

/// Whether the minutes of work the arguments name since acceptance have passed, or the
/// wait until they have.
fn worked(call: &EffectCall<'_>, now: jiff::Timestamp, minutes: i64) -> Option<Await> {
    let due = call
        .accepted
        .checked_add(SignedDuration::from_mins(minutes))
        .unwrap_or(call.accepted);
    if now >= due {
        return None;
    }
    let on = format!("work:{}:done", call.attempt.operation).parse::<WaitSubject>();
    on.ok().map(|on| Await {
        on,
        until: due,
        purpose: None,
    })
}

/// The Generation the writer's own Lease on `workspace` is bound to.
fn writer_bound(call: &EffectCall<'_>, workspace: &str) -> Result<u64, EffectError> {
    call.leases
        .iter()
        .find(|l| {
            l.resource.kind == ResourceKind::Workspace
                && l.mode == Mode::ExclusiveWrite
                && l.resource.id == workspace
        })
        .map(|l| l.resource.generation)
        .ok_or_else(|| failed(format!("no writer Lease on {workspace}")))
}

/// A writer's step through the fake's executor: one `write` the truth ledger counts, the
/// files written once, and the step the kernel commits.
async fn step(
    fake: &Fake,
    workspaces: &Workspaces,
    call: EffectCall<'_>,
    workspace: &str,
    files: BTreeMap<String, Option<String>>,
    summary: String,
) -> Result<Interacted, EffectError> {
    let generation = writer_bound(&call, workspace)? + 1;
    let op = OperationContext::of(&call, None);
    let request = RunRequest::home(workspace, ["workload"], jiff::SignedDuration::from_mins(10));
    let mut session = match fake.run(&op, request).await.map_err(provider)? {
        RunReply::Ran(session) => session,
        RunReply::NotRunning { state } => {
            return Err(failed(format!(
                "{workspace} is {state}; the write ran nothing"
            )));
        }
    };
    let mut stdout = Vec::new();
    while let Some(chunk) = session.stream.next().await {
        match chunk.map_err(provider)? {
            ExecChunk::Stdout(bytes) => stdout.extend(bytes),
            ExecChunk::Stderr(_) | ExecChunk::Truncated => {}
            ExecChunk::Exit(0) => break,
            ExecChunk::Exit(status) => return Err(failed(format!("the write exited {status}"))),
        }
    }
    let native: Value = serde_json::from_slice(&stdout).unwrap_or(Value::Null);
    let written = workspaces
        .write(call.attempt.operation, workspace, &files)
        .map_err(failed)?;
    let touched: Vec<String> = files.keys().cloned().collect();
    let mut output = Map::new();
    output.insert("generation".into(), json!(generation));
    output.insert("touched".into(), json!(touched));
    let receipt = Receipt {
        provider: fake.name(),
        native,
        output,
        summary,
        resource_generation: None,
    };
    let step = WorkspaceStep {
        workspace: workspace.to_owned(),
        key: call.key.to_string(),
        touched,
        generation,
        snapshot: json!({"workspace": workspace, "before": written.before, "after": written.after}),
    };
    Ok(Interacted::Stepped(Box::new((receipt, step))))
}

fn provider(error: ProviderError) -> EffectError {
    failed(error.to_string())
}

/// The four capabilities' handler: which one it is, over the daemon's provider and
/// workspaces.
#[derive(Debug, Clone)]
struct Handler {
    which: &'static str,
    fake: Fake,
    workspaces: Workspaces,
    clock: Arc<dyn sw_compute::Clock>,
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async { Err(failed("a workspace capability runs through interact")) })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let now = self.clock.now();
        Box::pin(async move {
            let a = arguments(&call)?;
            if self.which == TEST {
                self.workspaces
                    .first_run(call.attempt.operation, &a.workspace);
            }
            if let Some(wait) = worked(&call, now, a.minutes) {
                return Ok(Interacted::Await(wait));
            }
            match self.which {
                EDIT => {
                    let files = a
                        .writes
                        .iter()
                        .map(|(p, c)| (p.clone(), Some(c.clone())))
                        .collect();
                    let summary = format!(
                        "Edited {}.",
                        a.writes.keys().cloned().collect::<Vec<_>>().join(", ")
                    );
                    step(
                        &self.fake,
                        &self.workspaces,
                        call,
                        &a.workspace,
                        files,
                        summary,
                    )
                    .await
                }
                REVERT => {
                    let key = a.step.clone().unwrap_or_default();
                    let restore = revert_of(&call, &a.workspace, &key)?;
                    let summary = format!(
                        "Reverted {key}: {}.",
                        restore.keys().cloned().collect::<Vec<_>>().join(", ")
                    );
                    step(
                        &self.fake,
                        &self.workspaces,
                        call,
                        &a.workspace,
                        restore,
                        summary,
                    )
                    .await
                }
                COMBINE => {
                    let from = a.from.clone().unwrap_or_default();
                    let source = self
                        .workspaces
                        .files(&from)
                        .ok_or_else(|| failed(format!("no workspace {from}")))?;
                    let files: BTreeMap<String, Option<String>> = call
                        .steps
                        .iter()
                        .filter(|s| s.workspace == from)
                        .flat_map(|s| s.step.touched.iter())
                        .map(|p| (p.clone(), source.get(p).cloned()))
                        .collect();
                    let summary = format!("Combined {from} into {}.", a.workspace);
                    step(
                        &self.fake,
                        &self.workspaces,
                        call,
                        &a.workspace,
                        files,
                        summary,
                    )
                    .await
                }
                _ => {
                    self.fake.read(&a.workspace);
                    tested(&self.fake.name(), &self.workspaces, &call, &a).map(Interacted::Done)
                }
            }
        })
    }
}

impl Workspaces {
    /// Keeps what a test of `workspace` sees as it first runs: its files, and how many
    /// outside changes there had been. A later run keeps the first.
    fn first_run(&self, operation: OperationId, workspace: &str) {
        let mut state = self.lock();
        if state.tests.contains_key(&operation) {
            return;
        }
        let seen = state.workspaces.get(workspace).map_or_else(
            || TestRun {
                files: BTreeMap::new(),
                outside: 0,
            },
            |w| TestRun {
                files: w.files.clone(),
                outside: w.outside.len(),
            },
        );
        state.tests.insert(operation, seen);
    }
}

/// The files a revert of the step keyed `key` restores: each path the step touched, to its
/// content before the step, from the snapshot the kernel handed the effect.
fn revert_of(
    call: &EffectCall<'_>,
    workspace: &str,
    key: &str,
) -> Result<BTreeMap<String, Option<String>>, EffectError> {
    let step = call
        .steps
        .iter()
        .find(|s| s.workspace == workspace && s.step.key == key)
        .ok_or_else(|| failed(format!("{workspace} has no step {key}")))?;
    let snapshot = step
        .snapshot
        .as_ref()
        .ok_or_else(|| failed(format!("step {key} has no snapshot to revert")))?;
    let before: BTreeMap<String, Option<String>> = snapshot
        .get("before")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| failed(format!("step {key}'s snapshot: {e}")))?
        .unwrap_or_default();
    Ok(step
        .step
        .touched
        .iter()
        .map(|p| (p.clone(), before.get(p).cloned().flatten()))
        .collect())
}

fn digest(value: &Value) -> String {
    sw_digest::digest::<sw_digest::Payload>(&value.to_string())
        .map(|d| d.to_string())
        .unwrap_or_default()
}

/// A finished test's result: what it tested and whether its inputs stayed stable.
fn tested(
    provider: &str,
    workspaces: &Workspaces,
    call: &EffectCall<'_>,
    a: &Arguments,
) -> Result<Receipt, EffectError> {
    let state = workspaces.lock();
    let w = state
        .workspaces
        .get(&a.workspace)
        .ok_or_else(|| failed(format!("no workspace {}", a.workspace)))?;
    let run = state
        .tests
        .get(&call.attempt.operation)
        .cloned()
        .unwrap_or(TestRun {
            files: w.files.clone(),
            outside: w.outside.len(),
        });
    let inputs = if a.isolated { &run.files } else { &w.files };
    let mut generation = 0;
    let mut reasons = Vec::new();
    for lease in call
        .leases
        .iter()
        .filter(|l| l.resource.kind == ResourceKind::Workspace)
    {
        generation = lease.resource.generation;
        if !a.isolated && lease.binding != Binding::Held {
            reasons.push(format!(
                "a writer moved {} on from Generation {} while the test ran",
                lease.resource.id, lease.resource.generation
            ));
        }
    }
    let changed: BTreeSet<&String> = w.outside.iter().skip(run.outside).collect();
    if !a.isolated && !changed.is_empty() {
        reasons.push(format!(
            "changed outside Forge: {}",
            changed
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let stability = if reasons.is_empty() {
        "verified"
    } else {
        "unverified"
    };
    let mut dirty: BTreeSet<&String> = inputs
        .iter()
        .filter(|(p, c)| w.base.get(*p) != Some(*c))
        .map(|(p, _)| p)
        .collect();
    dirty.extend(w.base.keys().filter(|p| !inputs.contains_key(*p)));
    let inputs_digest = digest(&json!(inputs));
    let environment = digest(&json!({
        "name": a.environment,
        ENVIRONMENT_FILE: inputs.get(ENVIRONMENT_FILE),
    }));
    let mut output = Map::new();
    output.insert(
        "inputs".into(),
        json!({
            "workspace": a.workspace, "commit": w.commit, "generation": generation,
            "dirty": dirty, "digest": inputs_digest, "isolated": a.isolated,
            "stability": stability, "reasons": reasons,
        }),
    );
    output.insert(
        "environment".into(),
        json!({"name": a.environment, "digest": environment}),
    );
    output.insert("database".into(), json!(a.database));
    output.insert(
        "report".into(),
        json!(format!(
            "tests passed on {} at {}+{inputs_digest} in {environment}",
            a.workspace, w.commit
        )),
    );
    output.insert("leases".into(), json!(call.leases));
    Ok(Receipt {
        provider: provider.to_owned(),
        native: json!({"read": "test", "of": a.workspace}),
        output,
        summary: format!("Tests passed; inputs {stability}."),
        resource_generation: None,
    })
}

/// A shared resource's Lease from an argument, `<kind>:<name>`, or none when the argument
/// names nothing, so an isolated run that names no database takes no Lease on it.
fn shared(member: &'static str) -> LeaseOn {
    LeaseOn::Derived(DeriveLease(Arc::new(move |arguments: &Value, _| {
        arguments
            .get(member)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|name| format!("{member}:{name}"))
    })))
}

/// The workspace capability `name` over the daemon's provider and workspaces, or none for
/// any other name.
pub(crate) fn capability(
    name: &str,
    fake: &Fake,
    workspaces: &Workspaces,
    clock: Arc<dyn sw_compute::Clock>,
) -> Result<Option<CapabilityDecl>, CapabilityError> {
    let which = match name {
        EDIT => EDIT,
        TEST => TEST,
        REVERT => REVERT,
        COMBINE => COMBINE,
        _ => return Ok(None),
    };
    let handler = Arc::new(Handler {
        which,
        fake: fake.clone(),
        workspaces: workspaces.clone(),
        clock,
    });
    let schema = SchemaDoc::parse(
        r#"{"type":"object","required":["workspace"],"properties":{"workspace":{"type":"string"}}}"#,
    )?;
    let effect = if which == TEST {
        Effect::RepeatableRead(handler)
    } else {
        Effect::IdempotentWrite(handler)
    };
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(which)?,
        schema.clone(),
        schema,
        effect,
        fake.name(),
    );
    let workspace = |mode| {
        LeaseDecl::on(
            ResourceKind::Workspace,
            mode,
            LeaseOn::Member("/workspace".into()),
            LEASE,
        )
        .naming("the workspace")
    };
    decl.resource = Some("/workspace".into());
    decl.leases = if which == TEST {
        vec![
            workspace(Mode::CompatibleRead),
            LeaseDecl::on(
                ResourceKind::Resource,
                Mode::ExclusiveWrite,
                shared("database"),
                LEASE,
            )
            .naming("the shared test database")
            .waiting(),
            LeaseDecl::on(
                ResourceKind::Resource,
                Mode::ExclusiveWrite,
                shared("cache"),
                LEASE,
            )
            .naming("the shared build cache")
            .waiting(),
        ]
    } else {
        let mut leases = vec![workspace(Mode::ExclusiveWrite).waiting()];
        if which == COMBINE {
            leases.push(
                LeaseDecl::on(
                    ResourceKind::Workspace,
                    Mode::CompatibleRead,
                    LeaseOn::Member("/from".into()),
                    LEASE,
                )
                .naming("the workspace combined from"),
            );
        }
        leases
    };
    decl.reads_snapshots = which == REVERT;
    Ok(Some(decl))
}

impl World {
    /// The workspaces of the only daemon.
    fn workspaces(&self) -> Result<(usize, &Workspaces), WorldError> {
        match self.nodes.as_slice() {
            [node] => Ok((0, &node.outside.workspaces)),
            _ => Err(action("the workspace vocabulary reads the only daemon")),
        }
    }

    /// `change_outside`.
    pub(crate) fn change_outside(&mut self, change: &OutsideChange) -> Result<(), WorldError> {
        let (_, workspaces) = self.workspaces()?;
        workspaces.change_outside(change).map_err(action)
    }

    /// `workspace.generation(<id>)`.
    pub(crate) fn workspace_generation(&self, id: &str) -> Result<u64, String> {
        let (index, _) = self.workspaces().map_err(|e| e.to_string())?;
        self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.workspace_generation(id))
            .ok_or_else(|| "the daemon is down".to_owned())
    }

    /// `holds`: each key's Operation holds an unfenced Lease of the mode.
    pub(crate) fn expect_holds(&self, holds: &BTreeMap<String, Mode>) -> Result<(), String> {
        let mut problems = Vec::new();
        for (key, mode) in holds {
            let (index, record) = self.one(key).map_err(|e| e.to_string())?;
            let held = self.nodes[index].kernel.as_ref().is_some_and(|k| {
                k.leases()
                    .all()
                    .any(|l| l.holder == record.id && l.mode == *mode && !l.fenced)
            });
            if !held {
                problems.push(format!("{key} holds no unfenced {mode:?} Lease"));
            }
        }
        joined(problems)
    }

    /// `waits_on_lease`: each waiter holds no Lease and waits on the release of a Lease
    /// the holder holds.
    pub(crate) fn expect_waits(&self, waits: &BTreeMap<String, String>) -> Result<(), String> {
        let mut problems = Vec::new();
        for (waiter, holder) in waits {
            let (index, waiting) = self.one(waiter).map_err(|e| e.to_string())?;
            let (_, holding) = self.one(holder).map_err(|e| e.to_string())?;
            let Some(kernel) = self.nodes[index].kernel.as_ref() else {
                problems.push(format!("{waiter}'s daemon is down"));
                continue;
            };
            let holds_none = !kernel
                .leases()
                .all()
                .any(|l| l.holder == waiting.id && l.mode != Mode::Busy);
            let on = match waiting.acquisition {
                sw_kernel::Acquisition::Waiting(lease) => kernel.leases().find(lease),
                _ => None,
            };
            match on {
                Some(lease) if holds_none && lease.holder == holding.id => {}
                _ => problems.push(format!(
                    "{waiter} does not wait on a Lease {holder} holds (it stands {:?})",
                    waiting.acquisition
                )),
            }
        }
        joined(problems)
    }

    /// `fenced`: each key's Operation holds a fenced Lease.
    pub(crate) fn expect_fenced(&self, keys: &[String]) -> Result<(), String> {
        let mut problems = Vec::new();
        for key in keys {
            let (index, record) = self.one(key).map_err(|e| e.to_string())?;
            let fenced = self.nodes[index]
                .kernel
                .as_ref()
                .is_some_and(|k| k.leases().all().any(|l| l.holder == record.id && l.fenced));
            if !fenced {
                problems.push(format!("{key} holds no fenced Lease"));
            }
        }
        joined(problems)
    }

    /// `admitted_after_release`: each waiter's acquire entry follows the holder's settled
    /// entry that released the Lease.
    pub(crate) fn expect_admitted_after(
        &self,
        pairs: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let mut problems = Vec::new();
        for (waiter, holder) in pairs {
            let (index, waiting) = self.one(waiter).map_err(|e| e.to_string())?;
            let (_, holding) = self.one(holder).map_err(|e| e.to_string())?;
            let Some(kernel) = self.nodes[index].kernel.as_ref() else {
                problems.push(format!("{waiter}'s daemon is down"));
                continue;
            };
            let released = kernel
                .journal(holding.id)
                .iter()
                .find_map(|e| match &e.body {
                    Body::Settled(s) if !s.leases_released.is_empty() => Some(e.seq),
                    _ => None,
                });
            let acquired = kernel
                .journal(waiting.id)
                .iter()
                .find_map(|e| match &e.body {
                    Body::Admitted(sw_kernel::Admitted::Acquire { .. }) => Some(e.seq),
                    _ => None,
                });
            match (released, acquired) {
                (Some(r), Some(a)) if a > r => {}
                (r, a) => problems.push(format!(
                    "{waiter} acquired at {a:?}, {holder} released at {r:?}"
                )),
            }
        }
        joined(problems)
    }

    /// `workspace`: its Generation and files.
    pub(crate) fn expect_workspace(&self, want: &WorkspaceExpect) -> Result<(), String> {
        let generation = self.workspace_generation(&want.id)?;
        let (_, workspaces) = self.workspaces().map_err(|e| e.to_string())?;
        let files = workspaces
            .files(&want.id)
            .ok_or_else(|| format!("no workspace {}", want.id))?;
        let mut problems = Vec::new();
        if generation != want.generation {
            problems.push(format!(
                "{} is at Generation {generation}, want {}",
                want.id, want.generation
            ));
        }
        for (path, content) in &want.files {
            if files.get(path) != content.as_ref() {
                problems.push(format!(
                    "{}:{path} is {:?}, want {content:?}",
                    want.id,
                    files.get(path)
                ));
            }
        }
        joined(problems)
    }

    /// `descriptor`: the capability's registry row declares these Leases, in order.
    pub(crate) fn expect_descriptor(&self, want: &DescriptorExpect) -> Result<(), String> {
        let (index, _) = self.workspaces().map_err(|e| e.to_string())?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or_else(|| "the daemon is down".to_owned())?;
        let name = CapabilityName::new(&want.capability).map_err(|e| e.to_string())?;
        let decl = kernel
            .registry()
            .get(&name)
            .ok_or_else(|| format!("no capability {}", want.capability))?;
        let got: Vec<LeaseRowExpect> = decl
            .leases
            .iter()
            .map(|l| LeaseRowExpect {
                kind: l.kind,
                mode: l.mode,
                names: l.names.clone(),
                waits: l.waits,
            })
            .collect();
        if got == want.leases {
            Ok(())
        } else {
            Err(format!("{} declares {got:?}", want.capability))
        }
    }
}

fn joined(problems: Vec<String>) -> Result<(), String> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}
