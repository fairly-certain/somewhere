//! The system under test: a real kernel on a real store file, a manual clock that never
//! moves, seeded ids, and one honest provider whose ledger is the world's truth. A kill drops
//! the kernel with nothing written, as a crash leaves it, and opens the same file again.

use std::collections::BTreeMap;
use std::num::NonZeroU8;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_kernel::invariant::{Read, check_all};
use sw_kernel::{
    AbsenceBasis, Body, CapabilityDecl, Code, Disposition, Effect, EffectCall, EffectError,
    EffectFuture, EffectRequest, Execute, Kernel, KernelError, LeaseDecl, Mode, Observation,
    OperationId, OperationIntent, ProviderClass, ProviderRevision, Receipt, Reconcilable, Registry,
    RegistryBuilder, RequestKind, Resolution, ResourceKind, RestartLimit, RngIds, SchemaDoc, Scope,
    Submitted, reason,
};

use super::super::support::{DeliverAsOwner, block_on, interrupted, key, name, person, policy};
use super::reference::RESTART_LIMIT;
use super::{Cap, Ended, Outcome, Seen, Snapshot, Submit};

const INPUT: &str =
    r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#;
const OUTPUT: &str = r#"{"type":"object","properties":{"machine":{"type":"object"}}}"#;

/// The provider: what it was told to answer next, and every effect it performed.
#[derive(Debug, Default)]
pub(super) struct Provider {
    next: Mutex<Option<Outcome>>,
    performed: Mutex<Vec<OperationId>>,
}

impl Provider {
    fn answer(&self) -> Outcome {
        self.next
            .lock()
            .expect("next")
            .take()
            .expect("a step sets the provider's answer before it runs an effect")
    }

    fn perform(&self, operation: OperationId) {
        self.performed.lock().expect("ledger").push(operation);
    }

    /// How many times the effect of `operation` happened.
    pub(super) fn performed(&self, operation: OperationId) -> u32 {
        let ledger = self.performed.lock().expect("ledger");
        let times = ledger.iter().filter(|o| **o == operation).count();
        u32::try_from(times).expect("a small count")
    }

    fn receipt(call: &EffectCall<'_>) -> Receipt {
        let mut output = serde_json::Map::new();
        output.insert("machine".into(), json!({"changed": true}));
        Receipt {
            provider: "truth".into(),
            native: json!({"machine": call.arguments.get("machine")}),
            output,
            summary: "done".into(),
            resource_generation: None,
        }
    }

    fn observation() -> Observation {
        Observation {
            provider: "truth".into(),
            native: json!({"seen": true}),
        }
    }
}

impl Execute for Provider {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let answer = match self.answer() {
            Outcome::Succeed => {
                self.perform(call.attempt.operation);
                Ok(Provider::receipt(&call))
            }
            Outcome::Fail => Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "the provider refused".into(),
                chain: Vec::new(),
                retryable: false,
            }),
            Outcome::Lose => {
                self.perform(call.attempt.operation);
                Err(EffectError {
                    code: Code::OutcomeUnknown,
                    reason: reason::SW_OUTCOME_UNKNOWN,
                    message: "the answer was lost".into(),
                    chain: Vec::new(),
                    retryable: false,
                })
            }
        };
        Box::pin(async move { answer })
    }
}

impl Reconcilable for Provider {
    /// A lookup: told to succeed, the provider answers the truth from its ledger, with a
    /// proof of absence when the effect never happened; told anything else, it cannot say.
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let answer = match self.answer() {
            Outcome::Succeed if self.performed(call.attempt.operation) > 0 => {
                Disposition::Completed {
                    outcome: Provider::receipt(&call),
                    observation: Provider::observation(),
                }
            }
            Outcome::Succeed => Disposition::Absent {
                observation: Provider::observation(),
                proof: ProviderRevision::new(format!(
                    "ledger@{}",
                    self.performed.lock().expect("ledger").len()
                ))
                .expect("a revision"),
                basis: AbsenceBasis::AttemptRecord,
            },
            Outcome::Fail | Outcome::Lose => Disposition::Unknown {
                observation: Provider::observation(),
            },
        };
        Box::pin(async move { Ok(answer) })
    }

    fn class(&self, _arguments: &Value) -> ProviderClass {
        ProviderClass::EvidenceOnly
    }
}

/// The four capabilities, one of each effect class; the two writes take the machine's
/// exclusive Lease.
fn registry(provider: &Arc<Provider>) -> Registry {
    let mut builder = RegistryBuilder::new(1);
    for cap in Cap::ALL {
        let input = SchemaDoc::parse(INPUT).expect("schema");
        let output = SchemaDoc::parse(OUTPUT).expect("schema");
        let effect = match cap {
            Cap::Read => Effect::RepeatableRead(provider.clone()),
            Cap::Create => Effect::IdempotentWrite(provider.clone()),
            Cap::Start => Effect::ReconcilableWrite(provider.clone()),
            Cap::Notify => Effect::NonReplayable(provider.clone()),
        };
        let mut decl = CapabilityDecl::new(name(cap.capability()), input, output, effect, "truth");
        decl.resource = Some("/machine".into());
        decl.restart_limit = RestartLimit::lowered(NonZeroU8::new(RESTART_LIMIT).expect("a limit"));
        if cap.leased() {
            decl.leases = vec![LeaseDecl::member(
                ResourceKind::Resource,
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(10),
            )];
        }
        let decl = if matches!(cap, Cap::Start) {
            interrupted(decl)
        } else {
            decl
        };
        builder.register(decl).expect("the capability registers");
    }
    builder.build().expect("registry")
}

/// The kernel on its store, the provider, and the effects the driver holds in flight.
pub(super) struct System {
    _dir: tempfile::TempDir,
    path: PathBuf,
    kernel: Option<Kernel>,
    now: Timestamp,
    seed: u64,
    pub(super) provider: Arc<Provider>,
    in_flight: BTreeMap<u8, EffectRequest>,
    cancels: u32,
    resolves: u32,
}

/// The machine a key's payload names.
pub(super) fn machine(m: u8) -> String {
    format!("apple/m{m}")
}

fn intent_key(k: u8) -> String {
    format!("k{k}")
}

impl System {
    pub(super) fn new() -> System {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("swd.db");
        let mut system = System {
            _dir: dir,
            path,
            kernel: None,
            now: "2026-11-03T15:00:00Z".parse().expect("time"),
            seed: 0,
            provider: Arc::new(Provider::default()),
            in_flight: BTreeMap::new(),
            cancels: 0,
            resolves: 0,
        };
        system.open();
        system
    }

    fn open(&mut self) {
        self.seed += 1;
        let (kernel, _recovery) = Kernel::open(
            &self.path,
            registry(&self.provider),
            policy(),
            sw_kernel::KernelConfig::default(),
            Box::new(RngIds::seeded(self.seed)),
            self.now,
        )
        .expect("the store opens");
        self.kernel = Some(kernel);
    }

    fn kernel(&mut self) -> &mut Kernel {
        self.kernel.as_mut().expect("an open kernel")
    }

    fn operation_of(&self, k: u8) -> Option<OperationId> {
        let scope = Scope::root("example@mac".parse().expect("principal"));
        self.kernel
            .as_ref()
            .expect("an open kernel")
            .by_key(&scope, &key(&intent_key(k)))
    }

    fn key_of(&self, operation: OperationId) -> Option<u8> {
        (0..super::KEYS).find(|k| self.operation_of(*k) == Some(operation))
    }

    pub(super) fn submit(&mut self, cap: Cap, k: u8, m: u8) -> Submit {
        let intent = person(
            cap.capability(),
            &intent_key(k),
            json!({"machine": machine(m)}),
        );
        let now = self.now;
        match self.kernel().submit(intent, now) {
            Ok(Submitted::Accepted { .. }) => Submit::Accepted,
            Ok(Submitted::Existing { operation }) => Submit::Existing(self.key_of(operation)),
            Ok(other) => Submit::Other(format!("{other:?}")),
            Err(KernelError::Refused(refusal)) => Submit::Refused(refusal.code),
            Err(other) => Submit::Other(other.to_string()),
        }
    }

    /// The daemon's loop until it is idle: every effect it begins goes to the driver's
    /// workers, held in flight until a step answers it.
    pub(super) fn step(&mut self) {
        for _ in 0..16 {
            let now = self.now;
            let step = crate::support::checked_step(self.kernel(), now);
            let idle = step.effects.is_empty() && step.published.is_empty();
            for request in step.effects {
                let k = self
                    .key_of(request.attempt.operation)
                    .expect("an effect of a keyed Operation");
                let replaced = self.in_flight.insert(k, request);
                assert!(replaced.is_none(), "k{k} has two effects in flight");
            }
            if idle {
                return;
            }
        }
        panic!("the daemon's loop never went idle");
    }

    /// The worker of `k`'s effect returns, the provider answering `outcome`. Whether an
    /// effect was in flight, and of which kind.
    pub(super) fn answer(&mut self, k: u8, outcome: Outcome) -> Option<RequestKind> {
        let request = self.in_flight.remove(&k)?;
        *self.provider.next.lock().expect("next") = Some(outcome);
        let done = block_on(request.run());
        let now = self.now;
        self.kernel()
            .effect_done(done, now)
            .expect("the kernel takes the answer");
        Some(request.kind)
    }

    /// The person cancels `k`'s Operation: whether the kernel took the cancel, or `None`
    /// when no Operation has the key.
    pub(super) fn cancel(&mut self, k: u8) -> Option<Result<(), Code>> {
        let operation = self.operation_of(k)?;
        self.cancels += 1;
        let cancel = OperationIntent::Cancel {
            key: key(&format!("cancel-{}", self.cancels)),
        };
        let now = self.now;
        match self.kernel().deliver_as_owner(operation, cancel, now) {
            Ok(_) => Some(Ok(())),
            Err(KernelError::Refused(refusal)) => Some(Err(refusal.code)),
            Err(other) => panic!("the cancel of k{k} errs: {other}"),
        }
    }

    /// The person releases the Lease `k`'s Operation kept with its unknown outcome, resolving
    /// it with evidence of absence: whether the kernel took it, or `None` when no Operation
    /// has the key.
    pub(super) fn resolve(&mut self, k: u8) -> Option<Result<(), Code>> {
        let operation = self.operation_of(k)?;
        self.resolves += 1;
        let resolve = OperationIntent::Resolve {
            key: key(&format!("resolve-{}", self.resolves)),
            resolution: Resolution::ReleaseWithAbsence,
            evidence: "The provider's ledger shows what happened.".into(),
            operation: None,
        };
        let now = self.now;
        let person = "example@mac".parse().expect("principal");
        match self.kernel().deliver(operation, resolve, &person, now) {
            Ok(_) => Some(Ok(())),
            Err(KernelError::Refused(refusal)) => Some(Err(refusal.code)),
            Err(other) => panic!("the resolve of k{k} errs: {other}"),
        }
    }

    /// The daemon dies with nothing written and starts again on the same store. With `ran`,
    /// every run in flight happened at the provider before the kill; its answer is lost.
    pub(super) fn kill(&mut self, ran: bool) {
        for request in std::mem::take(&mut self.in_flight).into_values() {
            if ran && request.kind == RequestKind::Run {
                self.provider.perform(request.attempt.operation);
            }
        }
        self.kernel = None;
        self.open();
    }

    /// What a client can see: each key's Operation, the holder of each machine's Lease, and
    /// the effects the driver holds.
    pub(super) fn snapshot(&self) -> Snapshot {
        let kernel = self.kernel.as_ref().expect("an open kernel");
        let mut operations = BTreeMap::new();
        for k in 0..super::KEYS {
            let Some(id) = self.operation_of(k) else {
                continue;
            };
            let record = kernel
                .operation(id)
                .expect("a keyed Operation has a record");
            let result = record.result.as_ref().map(|r| Ended {
                state: r.state.as_str(),
                code: r.error.as_ref().map(|e| e.code),
            });
            operations.insert(
                k,
                Seen {
                    state: record.state.as_str(),
                    result,
                    performed: self.provider.performed(id),
                },
            );
        }
        let mut leases = BTreeMap::new();
        for lease in kernel.leases().all() {
            if lease.resource.kind != ResourceKind::Resource {
                continue;
            }
            let holder = self
                .key_of(lease.holder)
                .map_or_else(|| format!("{}", lease.holder), intent_key);
            leases.insert(lease.resource.id.clone(), holder);
        }
        let in_flight = self
            .in_flight
            .iter()
            .map(|(k, r)| (*k, r.kind == RequestKind::Reconcile))
            .collect();
        Snapshot {
            operations,
            leases,
            in_flight,
        }
    }

    /// `k`'s journal, a line an entry: a result with its state, code and reason, a
    /// settlement with the Leases it released, any other entry by its kind.
    pub(super) fn journal(&self, k: u8) -> Vec<String> {
        let kernel = self.kernel.as_ref().expect("an open kernel");
        let Some(id) = self.operation_of(k) else {
            return Vec::new();
        };
        kernel
            .journal(id)
            .iter()
            .map(|entry| match &entry.body {
                Body::Result(result) => format!(
                    "result {} {}",
                    result.state.as_str(),
                    result
                        .error
                        .as_ref()
                        .map_or_else(String::new, |e| format!("{} {}", e.code, e.reason))
                ),
                Body::Settled(settled) => {
                    format!("settled, {} Lease released", settled.leases_released.len())
                }
                other => format!("{:?}", other.kind()),
            })
            .collect()
    }

    /// Every invariant of the kernel's at rest, over the whole store.
    pub(super) fn invariants(&self) -> Vec<String> {
        let kernel = self.kernel.as_ref().expect("an open kernel");
        match Read::at_rest(kernel, self.now, Vec::new()) {
            Ok(read) => check_all(&read).iter().map(ToString::to_string).collect(),
            Err(breach) => vec![breach.to_string()],
        }
    }
}

/// The key a lease's holder is shown by in the model.
pub(super) fn holder(k: u8) -> String {
    intent_key(k)
}
