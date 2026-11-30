//! S12's vocabulary (rust-r2.md, commit 9; scenario-s12.yaml): steer and queue Intents
//! delivered to a running Operation, the Operation's steer and queue entries in journal
//! order, the arguments its record folds from them, how many times one applied, and the
//! fake composite they steer.
//!
//! `suite.run.v1` is a composite test run that declares `when_busy: steer` over its
//! `selection`. Its plan runs a compile step, then a test step: each a `suite.step.v1`
//! child keyed by its name, whose arguments are the selection the parent holds when it
//! dispatches the child, so a steer applied while compile runs reaches test and not
//! compile. Its own effect runs once both settled: a fake write the provider's truth ledger
//! records, as every write's receipt must have. `suite.step.v1` declares `when_busy: reject` and takes one minute of the world's
//! clock from when its effect begins, then answers the arguments it ran with.
//!
//! Readings where the Rust kernel differs from the Go runner's:
//!
//! - `after_resume` reads the composite's `resume` entry. A composite runs no effect while
//!   it waits on its children, so its loss is counted by that entry, not by an
//!   `effect_begun` with a restart above zero as Go's parent worker writes it.
//! - A step's minute is counted from when its effect begins, not from its acceptance: a
//!   step whose worker was lost runs its minute again.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::{
    Admitted, Applied, Body, CapabilityDecl, CapabilityName, ChildSpec, Composite, Dispatched,
    Effect, EffectCall, EffectError, EffectFuture, Execute, IntentKey, InvalidKey, Operation,
    OperationIntent, Principal, Receipt, RegistryError, SchemaDoc, Submitted, TerminalKind,
    WaitPolicy, WaitSubject, WhenBusy,
};

use crate::load::IntentOutcome;
use crate::world::{World, WorldError, action};

/// The fake composite and its step.
pub const SUITE_RUN: &str = "suite.run.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const SUITE_STEP: &str = "suite.step.v1";

/// How long one suite step takes.
const STEP_TAKES: SignedDuration = SignedDuration::from_mins(1);

/// The instants at which a scenario handler's work becomes ready, on the world's clock.
/// The world moves its clock through them as through the kernels' wakes.
#[derive(Debug, Clone)]
pub struct Timers {
    clock: Arc<dyn Clock>,
    due: Arc<Mutex<BTreeSet<Timestamp>>>,
}

impl Timers {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            due: Arc::default(),
        }
    }

    /// The clock the handlers read.
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// The earliest instant after `now` at which a handler's work becomes ready.
    pub fn next_after(&self, now: Timestamp) -> Option<Timestamp> {
        self.due
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .range((std::ops::Bound::Excluded(now), std::ops::Bound::Unbounded))
            .next()
            .copied()
    }

    fn insert(&self, at: Timestamp) {
        self.due
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(at);
    }
}

/// Where one run of a suite step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepRun {
    /// Not polled yet: the first poll starts its minute.
    NotBegun,
    /// Its minute ends at this instant.
    Until(Timestamp),
}

/// One run of a suite step: a minute of the clock, then the arguments it ran with.
struct MinuteThenEcho {
    timers: Timers,
    provider: String,
    arguments: Value,
    run: StepRun,
}

impl Future for MinuteThenEcho {
    type Output = Result<Receipt, EffectError>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let now = this.timers.clock.now();
        let until = match this.run {
            StepRun::NotBegun => {
                let until = now.checked_add(STEP_TAKES).unwrap_or(now);
                this.timers.insert(until);
                this.run = StepRun::Until(until);
                until
            }
            StepRun::Until(until) => until,
        };
        if now < until {
            return Poll::Pending;
        }
        let output = this.arguments.as_object().cloned().unwrap_or_default();
        Poll::Ready(Ok(Receipt {
            provider: this.provider.clone(),
            native: this.arguments.clone(),
            output,
            summary: "The step ran.".into(),
            resource_generation: None,
        }))
    }
}

struct SuiteStep {
    timers: Timers,
    provider: String,
}

impl Execute for SuiteStep {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(MinuteThenEcho {
            timers: self.timers.clone(),
            provider: self.provider.clone(),
            arguments: call.arguments.clone(),
            run: StepRun::NotBegun,
        })
    }
}

/// Why a suite capability could not be declared.
#[derive(Debug, thiserror::Error)]
pub enum SuiteError {
    #[error(transparent)]
    Name(#[from] sw_kernel::InvalidCapability),
    #[error(transparent)]
    Key(#[from] InvalidKey),
    #[error(transparent)]
    Schema(#[from] RegistryError),
}

/// The suite capability `name` over the daemon's provider and timers, or none for any
/// other name. `own` is the suite's own effect, a fake write recorded in the provider's
/// truth ledger.
pub(crate) fn capability(
    name: &str,
    provider: &str,
    timers: &Timers,
    own: Arc<dyn Execute>,
) -> Result<Option<CapabilityDecl>, SuiteError> {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#)?;
    match name {
        SUITE_STEP => Ok(Some(CapabilityDecl::new(
            CapabilityName::new(SUITE_STEP)?,
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(SuiteStep {
                timers: timers.clone(),
                provider: provider.to_owned(),
            })),
            provider,
        ))),
        SUITE_RUN => {
            let mut run = CapabilityDecl::new(
                CapabilityName::new(SUITE_RUN)?,
                schema.clone(),
                schema,
                Effect::IdempotentWrite(own),
                provider,
            );
            run.when_busy = WhenBusy::Steer;
            run.steerable = vec!["selection".into()];
            let step = CapabilityName::new(SUITE_STEP)?;
            let (compile, test) = (IntentKey::new("compile")?, IntentKey::new("test")?);
            run.composite = Some(Composite {
                plan: Arc::new(move |arguments: &Value, dispatched: &[Dispatched]| {
                    let selection = arguments.get("selection").cloned().unwrap_or(Value::Null);
                    let child = |key: &IntentKey| ChildSpec {
                        key: Some(key.clone()),
                        capability: step.clone(),
                        arguments: json!({"selection": selection, "step": key.as_str()}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    };
                    let compiled = dispatched
                        .iter()
                        .any(|d| d.key == compile && d.settled == Some(TerminalKind::Succeeded));
                    let mut plan = vec![child(&compile)];
                    if compiled {
                        plan.push(child(&test));
                    }
                    plan.into()
                }),
                policy: WaitPolicy::FailFast,
                cleanup: None,
            });
            Ok(Some(run))
        }
        _ => Ok(None),
    }
}

/// `steer` or `queue`: the Operation at a path, the key, the argument members it replaces,
/// and its principal when not the Operation's own.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerSpec {
    pub operation: String,
    pub key: String,
    pub principal: Option<String>,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// Which Operation Intent a [`SteerSpec`] delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteerKind {
    Steer,
    Queue,
}

impl SteerKind {
    fn of(admitted: &Admitted) -> Option<(SteerKind, &IntentKey, Option<Applied>)> {
        match admitted {
            Admitted::Steer { key, applied, .. } => Some((SteerKind::Steer, key, *applied)),
            Admitted::Queue { key, applied, .. } => Some((SteerKind::Queue, key, *applied)),
            _ => None,
        }
    }
}

/// The `steers` expectation: every steer and queue entry of the Operation at a path, in
/// journal order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteersExpect {
    pub operation: String,
    pub entries: Vec<SteerEntry>,
}

/// One steer or queue entry: admitted, or applied where it applied, after the settlement
/// of a child, before the dispatch of another, or after the composite resumed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerEntry {
    pub intent: SteerKind,
    pub key: String,
    pub applied: Option<Applied>,
    pub after_settled: Option<String>,
    pub before_child: Option<String>,
    #[serde(default)]
    pub after_resume: bool,
}

/// The `arguments` expectation: the arguments the record at a path holds.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentsExpect {
    pub operation: String,
    pub are: Map<String, Value>,
}

impl World {
    /// The Operation at `path`: a root key, then child keys, each under the one before,
    /// such as `suite-1/compile`.
    pub fn find(&self, path: &str) -> Result<(usize, Operation), WorldError> {
        let mut keys = path.split('/');
        let root = keys
            .next()
            .ok_or_else(|| action(format!("{path:?} names no Operation")))?;
        let (index, mut record) = self.one(root)?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or_else(|| action(format!("{root}'s daemon is down")))?;
        for key in keys {
            let id = record
                .children
                .iter()
                .find(|c| c.key.as_str() == key)
                .and_then(|c| c.id)
                .ok_or_else(|| action(format!("{path}: no dispatched child {key}")))?;
            record = kernel
                .operation(id)
                .cloned()
                .ok_or_else(|| action(format!("{path}: {id} cannot be read")))?;
        }
        Ok((index, record))
    }

    /// `steer` or `queue`: delivered by the Operation's principal unless the step names
    /// one, then the daemons run. A refusal is the step's; an admitted one's outcome is what
    /// `accepted` reads.
    pub(crate) fn steer(&mut self, spec: &SteerSpec, kind: SteerKind) -> Result<(), WorldError> {
        let (index, record) = self.find(&spec.operation)?;
        let by: Principal = match &spec.principal {
            Some(p) => p
                .parse()
                .map_err(|e| action(format!("principal {p}: {e}")))?,
            None => record.principal.clone(),
        };
        let key = IntentKey::new(&spec.key).map_err(|e| action(e.to_string()))?;
        let arguments = Value::Object(spec.arguments.clone());
        let intent = match kind {
            SteerKind::Steer => OperationIntent::Steer { key, arguments },
            SteerKind::Queue => OperationIntent::Queue { key, arguments },
        };
        match self.deliver(index, record.id, intent, &by)? {
            Some(Ok(submitted)) => {
                self.answered = Some(match submitted {
                    Submitted::Existing { .. } => IntentOutcome::Existing,
                    _ => IntentOutcome::New,
                });
            }
            Some(Err(refusal)) => self.refusals.push(refusal),
            None => {}
        }
        self.run()
    }

    /// The Operation's steer and queue entries against the file's list, and where each
    /// applied one fell.
    pub(crate) fn expect_steers(&self, want: &SteersExpect) -> Result<(), String> {
        let (index, record) = self.find(&want.operation).map_err(|e| e.to_string())?;
        let journal = self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.journal(record.id).to_vec())
            .unwrap_or_default();
        let found: Vec<(sw_kernel::Seq, SteerKind, String, Option<Applied>)> = journal
            .iter()
            .filter_map(|e| match &e.body {
                Body::Admitted(admitted) => SteerKind::of(admitted)
                    .map(|(kind, key, applied)| (e.seq, kind, key.as_str().to_owned(), applied)),
                _ => None,
            })
            .collect();
        let describe = || {
            found
                .iter()
                .map(|(_, kind, key, applied)| format!("[{kind:?} {key} {applied:?}]"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        if found.len() != want.entries.len() {
            return Err(format!(
                "{} has {} steer and queue entries, want {}: {}",
                want.operation,
                found.len(),
                want.entries.len(),
                describe()
            ));
        }
        let mut problems = Vec::new();
        for (i, (entry, (seq, kind, key, applied))) in want.entries.iter().zip(&found).enumerate() {
            if entry.intent != *kind || entry.key != *key || entry.applied != *applied {
                problems.push(format!(
                    "{} entry {} is {kind:?} {key} applied {applied:?}, want {:?} {} applied {:?}",
                    want.operation,
                    i + 1,
                    entry.intent,
                    entry.key,
                    entry.applied
                ));
                continue;
            }
            problems.extend(self.steer_order(&want.operation, &record, &journal, *seq, entry));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// Where an applied entry at `seq` fell: after a child's settlement woke the
    /// Operation, before its next child was dispatched, after its resume.
    fn steer_order(
        &self,
        path: &str,
        record: &Operation,
        journal: &[sw_kernel::Entry],
        seq: sw_kernel::Seq,
        want: &SteerEntry,
    ) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(child) = &want.after_settled {
            let id = record
                .children
                .iter()
                .find(|c| c.key.as_str() == child)
                .and_then(|c| c.id);
            let woke = id.and_then(|id| {
                journal.iter().find_map(|e| match &e.body {
                    Body::Admitted(Admitted::Event {
                        subject: WaitSubject::OperationSettled(settled),
                        ..
                    }) if *settled == id => Some(e.seq),
                    _ => None,
                })
            });
            if woke.is_none_or(|woke| seq < woke) {
                problems.push(format!(
                    "{path} {} applied at {seq}, before {child}'s settlement woke it at {woke:?}",
                    want.key
                ));
            }
        }
        if let Some(child) = &want.before_child {
            let dispatched = journal.iter().find_map(|e| match &e.body {
                Body::Admitted(Admitted::Child { child: c }) if c.key.as_str() == child => {
                    Some(e.seq)
                }
                _ => None,
            });
            if dispatched.is_none_or(|dispatched| seq > dispatched) {
                problems.push(format!(
                    "{path} {} applied at {seq}, after {child} was dispatched at {dispatched:?}",
                    want.key
                ));
            }
        }
        if want.after_resume {
            let resumed = journal.iter().find_map(|e| match &e.body {
                Body::Admitted(Admitted::Resume { .. }) => Some(e.seq),
                _ => None,
            });
            if resumed.is_none_or(|resumed| seq < resumed) {
                problems.push(format!(
                    "{path} {} applied at {seq}, before the resume at {resumed:?}",
                    want.key
                ));
            }
        }
        problems
    }

    pub(crate) fn expect_arguments(&self, want: &ArgumentsExpect) -> Result<(), String> {
        let (_, record) = self.find(&want.operation).map_err(|e| e.to_string())?;
        let are = Value::Object(want.are.clone());
        if record.arguments == are {
            Ok(())
        } else {
            Err(format!(
                "{} holds the arguments {}, want {are}",
                want.operation, record.arguments
            ))
        }
    }

    /// How many applied steer or queue entries of `key` the Operation at `path` holds.
    pub(crate) fn applied(&self, path: &str, key: &str) -> Result<u64, String> {
        let (index, record) = self.find(path).map_err(|e| e.to_string())?;
        let journal = self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.journal(record.id).to_vec())
            .unwrap_or_default();
        Ok(journal
            .iter()
            .filter(|e| match &e.body {
                Body::Admitted(admitted) => SteerKind::of(admitted)
                    .is_some_and(|(_, k, applied)| k.as_str() == key && applied.is_some()),
                _ => false,
            })
            .count() as u64)
    }
}
