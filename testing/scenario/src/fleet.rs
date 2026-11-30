//! S8's vocabulary (rust-r2.md, commit 20; fixtures README, "The fleet under partial
//! failure"): a daemon's provider instances, each a fake of its own with machines named
//! `<instance>/m-000` on; the fake `fleet.list.v1`, `fleet.machine.start.v1` and
//! `fleet.logs.v1`; the `fleet` View; the `hang_listing` and `expire_credentials` faults;
//! `burst`; and the `effect_begun`, `step_p99_ms` and `largest_entry_bytes` expectations.
//! S8's `results` is `crate::results`, which S4 brought.
//!
//! - `fleet.list.v1` is a recurring listing of the instance its arguments name, every 60 s
//!   with no jitter, charged to that instance's own source budget (10 tokens refilled at
//!   600 an hour, as the Go fake has it), keeping `latest_only` and folded into `fleet` by
//!   machine. Its arguments name its instance, so it runs on that instance's bulkhead
//!   (fixtures decision 44).
//! - `fleet.machine.start.v1` is an idempotent write whose arguments name its instance, so
//!   the kernel runs writes on one instance one at a time and never makes another instance's
//!   wait: the kernel's per-instance writer, not a Lease.
//! - `fleet.logs.v1` reads a machine's log of `lines` lines, one noisy producer's output in
//!   the Go fake's words, and carries its `log` member as bulk text: the kernel retains it
//!   whole and the result keeps its head and tail within 2,048 bytes (decision 25).
//! - `fleet` keeps one row per machine, stale after 150 s, and a source not read for 300 s
//!   unavailable with its rows kept, as the kernel's fold states it.
//! - `hang_listing` makes the world's executor hold every later effect on the instance and
//!   never return it, as a provider call blocked on a dead connection would; the kernel's
//!   step loop goes on. `expire_credentials` makes the instance's fake refuse every call.
//! - `burst` times each submission and each daemon step after it on the world's thread, the
//!   kernel's own work with no runtime; `step_p99_ms` compares the p99 of the last burst's
//!   timings, a coarse guard that records nothing (the scorecard's `kernel.step.p99` is
//!   measured through the real driver in `forge-core`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, Clock, Fault, FaultKind, Faults, Inventory, InventoryQuery, Lifecycle, LifecycleAction,
    MachineState, OperationContext, TransitionRequest,
};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, EntryKind,
    Execute, FoldSpec, Rate, Receipt, Recurrence, SchemaDoc, SourceBudget, SourceRefused, ViewDecl,
};
use sw_provider_fake::{Fake, Profile, Seed, TruthLedger};

use crate::capabilities::CapabilityError;
use crate::load::Count;
use crate::world::{World, WorldError, action};

/// The fake capabilities and the View.
pub const LIST: &str = "fleet.list.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const START: &str = "fleet.machine.start.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const LOGS: &str = "fleet.logs.v1";
pub const VIEW: &str = "fleet";

/// How often an instance is listed.
const INTERVAL: SignedDuration = SignedDuration::from_secs(60);
/// When a row is stale and an unread source unavailable.
const STALE_SECONDS: u64 = 150;
const UNAVAILABLE_SECONDS: u64 = 300;

/// One provider instance in the setup: its name, how many machines it holds and how many of
/// the first are stopped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceSpec {
    pub name: String,
    pub machines: usize,
    #[serde(default)]
    pub stopped: usize,
}

/// `expire_credentials`: every call to the instance fails with the error.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpireSpec {
    pub instance: String,
    pub error: String,
}

/// `burst`: `count` Intents keyed `<key>-<n>`, `n` from `first` in three digits, with every
/// `{n}` in a string argument replaced by it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurstSpec {
    pub principal: String,
    pub capability: String,
    pub key: String,
    pub first: u64,
    pub count: u64,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// `effect_begun`: whether each key's Operation has begun its effect.
pub type EffectBegunExpect = BTreeMap<String, bool>;

/// Where the world's executor stands with an instance's effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executor {
    /// Every effect on the instance runs at once.
    Answering,
    /// Every effect on the instance is held and never returns.
    Hung,
}

/// A daemon's provider instances, each its own fake, outliving the daemon's restarts.
#[derive(Debug, Clone, Default)]
pub struct Fleet {
    instances: BTreeMap<String, Fake>,
    hung: Arc<Mutex<BTreeSet<String>>>,
}

impl Fleet {
    /// The instances `specs` set up, reading `clock`.
    pub fn new(specs: &[InstanceSpec], clock: &Arc<dyn Clock>) -> Fleet {
        let instances = specs
            .iter()
            .map(|spec| {
                let seeds: Vec<Seed> = (0..spec.machines)
                    .map(|i| Seed {
                        name: format!("{}/m-{i:03}", spec.name),
                        state: if i < spec.stopped {
                            MachineState::Stopped
                        } else {
                            MachineState::Running
                        },
                        generation: 1,
                    })
                    .collect();
                let fake = Fake::new(&spec.name, Profile::Instant, clock.clone(), &seeds);
                (spec.name.clone(), fake)
            })
            .collect();
        Fleet {
            instances,
            hung: Arc::default(),
        }
    }

    fn instance(&self, name: &str) -> Result<&Fake, EffectError> {
        self.instances
            .get(name)
            .ok_or_else(|| failed(format!("no provider instance {name}")))
    }

    /// Every instance's fake.
    pub fn fakes(&self) -> impl Iterator<Item = &Fake> {
        self.instances.values()
    }

    /// Every instance's truth ledger as one.
    pub fn ledger(&self) -> TruthLedger {
        let ledgers: Vec<TruthLedger> = self.fakes().map(Fake::ledger).collect();
        TruthLedger::merged(&ledgers)
    }

    /// How the world's executor treats effects on `instance`.
    pub fn executor(&self, instance: &str) -> Executor {
        if self
            .hung
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(instance)
        {
            Executor::Hung
        } else {
            Executor::Answering
        }
    }

    /// `hang_listing`: every later effect on the instance is held, and its fake's listing
    /// never answers.
    fn hang(&self, instance: &str) -> Result<(), WorldError> {
        let fake = self
            .instances
            .get(instance)
            .ok_or_else(|| action(format!("no provider instance {instance}")))?;
        fake.inject(Fault::once(FaultKind::HangListing, Action::INVENTORY));
        self.hung
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(instance.to_owned());
        Ok(())
    }

    /// `expire_credentials`: the instance's fake refuses every call with the error.
    fn expire(&self, spec: &ExpireSpec) -> Result<(), WorldError> {
        let fake = self
            .instances
            .get(&spec.instance)
            .ok_or_else(|| action(format!("no provider instance {}", spec.instance)))?;
        fake.inject(Fault::once(
            FaultKind::ExpireCredentials {
                error: spec.error.clone(),
            },
            Action::INVENTORY,
        ));
        Ok(())
    }
}

fn failed(message: impl Into<String>) -> EffectError {
    EffectError {
        code: sw_kernel::Code::Failed,
        reason: sw_kernel::reason::SW_EFFECT_FAILED,
        message: message.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

fn member<'a>(call: &EffectCall<'a>, name: &str) -> Result<&'a str, EffectError> {
    call.arguments
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| failed(format!("the arguments name no {name}")))
}

/// `fleet.list.v1`.
#[derive(Debug)]
struct List {
    fleet: Fleet,
}

impl Execute for List {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let name = member(&call, "instance")?;
            let fake = self.fleet.instance(name)?;
            let page = fake
                .observe(InventoryQuery::default())
                .await
                .map_err(EffectError::from)?;
            let mut states: BTreeMap<String, u64> = BTreeMap::new();
            let machines: Vec<Value> = page
                .resources
                .iter()
                .map(|r| {
                    *states.entry(r.state.word().to_owned()).or_default() += 1;
                    json!({"machine": r.name, "state": r.state.word(), "instance": name})
                })
                .collect();
            let mut output = Map::new();
            output.insert("instance".into(), json!(name));
            output.insert("states".into(), json!(states));
            output.insert("machines".into(), Value::Array(machines));
            Ok(Receipt {
                provider: name.to_owned(),
                native: json!({"machines": page.resources.len()}),
                output,
                summary: format!("{name} lists {} machines.", page.resources.len()),
                resource_generation: None,
            })
        })
    }
}

/// `fleet.machine.start.v1`.
#[derive(Debug)]
struct Start {
    fleet: Fleet,
}

impl Execute for Start {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        Box::pin(async move {
            let name = member(&call, "instance")?;
            let machine = member(&call, "machine")?;
            let fake = self.fleet.instance(name)?;
            let request = TransitionRequest {
                resource: machine.to_owned(),
                action: LifecycleAction::Start,
                generation: None,
            };
            let done = fake
                .transition(&op, request)
                .await
                .map_err(EffectError::from)?;
            let mut output = Map::new();
            output.insert(
                "machine".into(),
                json!({"name": machine, "state": done.resource.state.word(), "changed": done.changed}),
            );
            Ok(Receipt {
                provider: name.to_owned(),
                native: done.native.clone(),
                output,
                summary: format!("Started {machine}."),
                resource_generation: Some(done.resource.generation.0),
            })
        })
    }
}

/// `fleet.logs.v1`.
#[derive(Debug)]
struct Logs {
    provider: String,
}

impl Execute for Logs {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let machine = member(&call, "machine")?;
            let lines = call
                .arguments
                .get("lines")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mut log = String::new();
            for i in 0..lines {
                log.push_str(&format!(
                    "{machine} worker[{i:05}] retrying the message queue connection, attempt {}\n",
                    i % 7
                ));
            }
            let mut output = Map::new();
            output.insert("machine".into(), json!(machine));
            output.insert("lines".into(), json!(lines));
            output.insert("log".into(), Value::String(log));
            Ok(Receipt {
                provider: self.provider.clone(),
                native: json!({"lines": lines}),
                output,
                summary: format!("Read {lines} lines of {machine}'s log."),
                resource_generation: None,
            })
        })
    }
}

/// The capability `name` when it is one of this vocabulary's, over `fleet`; `provider` runs
/// the log read, which names no instance.
pub(crate) fn capability(
    name: &str,
    provider: &str,
    fleet: &Fleet,
) -> Result<Option<CapabilityDecl>, CapabilityError> {
    let schema = |text: &str| SchemaDoc::parse(text);
    let decl = match name {
        LIST => {
            let mut decl = CapabilityDecl::new(
                CapabilityName::new(LIST)?,
                schema(
                    r#"{"type":"object","required":["instance"],"additionalProperties":false,"properties":{"instance":{"type":"string"}}}"#,
                )?,
                schema(r#"{"type":"object","properties":{"machines":{"type":"array"}}}"#)?,
                Effect::RepeatableRead(Arc::new(List {
                    fleet: fleet.clone(),
                })),
                provider,
            )
            .recurring(Recurrence {
                interval: INTERVAL,
                jitter: SignedDuration::ZERO,
                while_failing: None,
                source: Arc::new(|arguments: &Value| {
                    arguments
                        .get("instance")
                        .and_then(Value::as_str)
                        .map(|i| format!("instance:{i}"))
                        .ok_or_else(|| SourceRefused::arguments("a fleet listing names its instance"))
                }),
                budget: SourceBudget {
                    capacity: 10,
                    refill: Rate {
                        tokens_per_hour: 600.0,
                    },
                },
            });
            decl.instance = Some("/instance".into());
            decl.publishes = vec![VIEW.into(), "operation".into()];
            decl
        }
        START => {
            let mut decl = CapabilityDecl::new(
                CapabilityName::new(START)?,
                schema(
                    r#"{"type":"object","required":["instance","machine"],"additionalProperties":false,"properties":{"instance":{"type":"string"},"machine":{"type":"string"}}}"#,
                )?,
                schema(r#"{"type":"object","properties":{"machine":{"type":"object"}}}"#)?,
                Effect::IdempotentWrite(Arc::new(Start {
                    fleet: fleet.clone(),
                })),
                provider,
            );
            decl.instance = Some("/instance".into());
            decl
        }
        LOGS => {
            let mut decl = CapabilityDecl::new(
                CapabilityName::new(LOGS)?,
                schema(
                    r#"{"type":"object","required":["machine"],"additionalProperties":false,"properties":{"machine":{"type":"string"},"lines":{"type":"integer"}}}"#,
                )?,
                schema(r#"{"type":"object","properties":{"log":{"type":"object"}}}"#)?,
                Effect::RepeatableRead(Arc::new(Logs {
                    provider: provider.to_owned(),
                })),
                provider,
            );
            decl.bulk = vec!["log".into()];
            decl
        }
        _ => return Ok(None),
    };
    Ok(Some(decl))
}

/// The `fleet` View's fold.
pub(crate) fn view() -> Result<ViewDecl, CapabilityError> {
    let mut decl = ViewDecl::new(
        FoldSpec {
            view: VIEW.into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: Some(STALE_SECONDS),
            unavailable_seconds: Some(UNAVAILABLE_SECONDS),
        },
        CapabilityName::new(LIST)?,
        "/machines",
    );
    decl.source = Some("/instance".into());
    Ok(decl)
}

/// `n` in three digits.
fn numbered(n: u64) -> String {
    format!("{n:03}")
}

/// Every `{n}` in a string argument replaced by `n`.
fn substituted(value: &Value, n: &str) -> Value {
    match value {
        Value::String(text) => Value::String(text.replace("{n}", n)),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(k, v)| (k.clone(), substituted(v, n)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| substituted(v, n)).collect()),
        other => other.clone(),
    }
}

/// The p99 of `timings`, in milliseconds.
fn p99(timings: &[f64]) -> f64 {
    let mut sorted = timings.to_vec();
    sorted.sort_by(f64::total_cmp);
    let at = (sorted.len() * 99).div_ceil(100).saturating_sub(1);
    sorted.get(at).copied().unwrap_or(0.0)
}

impl World {
    /// `hang_listing`.
    pub(crate) fn hang_listing(&mut self, instance: &str) -> Result<(), WorldError> {
        for node in &self.nodes {
            node.outside.fleet.hang(instance)?;
        }
        Ok(())
    }

    /// `expire_credentials`.
    pub(crate) fn expire_credentials(&mut self, spec: &ExpireSpec) -> Result<(), WorldError> {
        for node in &self.nodes {
            node.outside.fleet.expire(spec)?;
        }
        Ok(())
    }

    /// `burst`: each Intent submitted as the step's client, with each submission and each
    /// daemon step after it timed.
    pub(crate) fn burst(&mut self, client: &str, spec: &BurstSpec) -> Result<(), WorldError> {
        self.timings = Some(Vec::new());
        let arguments = Value::Object(spec.arguments.clone());
        let mut answer = Ok(());
        for n in spec.first..spec.first + spec.count {
            let n = numbered(n);
            let Value::Object(arguments) = substituted(&arguments, &n) else {
                continue;
            };
            let key = format!("{}-{n}", spec.key);
            answer = self.submit(
                client,
                &spec.principal,
                &key,
                &spec.capability,
                &arguments,
                false,
            );
            if answer.is_err() {
                break;
            }
        }
        self.burst_timings = self.timings.take().unwrap_or_default();
        answer
    }

    /// Times one call of the kernel's while a burst runs.
    pub(crate) fn timed<T>(&mut self, f: impl FnOnce(&mut World) -> T) -> T {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the scenario fleet times each step on the host's monotonic clock"
        )]
        let began = Instant::now();
        let out = f(self);
        let took = began.elapsed().as_secs_f64() * 1000.0;
        if let Some(timings) = self.timings.as_mut() {
            timings.push(took);
        }
        out
    }

    /// `effect_begun`.
    pub(crate) fn expect_effect_begun(&self, want: &EffectBegunExpect) -> Result<(), String> {
        let mut problems = Vec::new();
        for (key, begun) in want {
            let found = self.by_key(key);
            let got = found.iter().any(|(index, id)| {
                self.nodes[*index].kernel.as_ref().is_some_and(|k| {
                    k.journal(*id)
                        .iter()
                        .any(|e| e.kind() == EntryKind::EffectBegun)
                })
            });
            if found.is_empty() && *begun {
                problems.push(format!("no Operation has key {key}"));
            } else if got != *begun {
                problems.push(format!("{key}'s effect begun {got}, want {begun}"));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// `step_p99_ms`: the p99 of what the last burst timed.
    pub(crate) fn expect_step_p99(&self, want: &Count) -> Result<(), String> {
        if self.burst_timings.is_empty() {
            return Err("no burst was timed".into());
        }
        let got = p99(&self.burst_timings);
        // The comparison is over whole milliseconds, rounded up, so a guard of `< 100`
        // holds only for a p99 below 99 ms and some.
        let whole = got.ceil() as u64;
        if want.comparison.holds(whole, want.value) {
            Ok(())
        } else {
            Err(format!(
                "the burst's p99 is {got:.3} ms over {} timings, want {:?} {}",
                self.burst_timings.len(),
                want.comparison,
                want.value
            ))
        }
    }

    /// `largest_entry_bytes`: the largest entry payload in any daemon's log, as JSON.
    pub(crate) fn expect_largest_entry(&self, want: &Count) -> Result<(), String> {
        let mut largest = 0usize;
        for index in 0..self.nodes.len() {
            for entry in self.entries(index) {
                // The payload is the entry's members but its position, Operation, kind and
                // time, which the log keeps in columns of their own.
                let mut members = match entry.to_json().map_err(|e| e.to_string())? {
                    Value::Object(members) => members,
                    _ => Map::new(),
                };
                for column in ["seq", "operation", "kind", "at"] {
                    members.remove(column);
                }
                let bytes = Value::Object(members).to_string().len();
                largest = largest.max(bytes);
            }
        }
        if want.comparison.holds(largest as u64, want.value) {
            Ok(())
        } else {
            Err(format!(
                "the largest entry is {largest} bytes, want {:?} {}",
                want.comparison, want.value
            ))
        }
    }
}
