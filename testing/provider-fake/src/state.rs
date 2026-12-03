//! The fake provider's world: its resources, the work it was asked for keyed by Operation,
//! its truth ledger and its fault points. Every call is work keyed by its Operation and
//! family; a remote call keeps running whatever happens to the daemon that asked, and the
//! provider performs it when its ready time comes on the clock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationReceipt, AllocationRequest, CaptureId, CaptureReceipt, CaptureRequest, Clock,
    Fault, FaultKind, LifecycleAction, MachineState, ProcessRunner, ProviderError, ProviderRefusal,
    Resource, ResourceGeneration, ResourceId, RestoreInto, Standing, TransitionReceipt,
    TransitionRequest, Verb, reason,
};
use sw_kernel_types::{Attempt, CapabilityName, OperationId};

/// The provider's profile: every call answers at once, or remote work takes time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Instant,
    Remote,
}

/// How far a remote provider's work is from its ask: an allocation ten minutes, a build's
/// result thirty, a workload write thirty.
pub const REMOTE_ALLOCATION: SignedDuration = SignedDuration::from_mins(10);
pub const REMOTE_BUILD: SignedDuration = SignedDuration::from_mins(30);
pub const REMOTE_WRITE: SignedDuration = SignedDuration::from_mins(30);

/// A resource the provider holds before anything runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub name: String,
    pub state: MachineState,
    pub generation: u64,
}

pub(crate) use crate::actions;

/// One real effect the provider performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrueEffect {
    pub attempt: Attempt,
    pub capability: CapabilityName,
    /// What the provider did: `start`, `stop`, `allocate`, `create`, `delete`, `write` or
    /// `preview`.
    pub action: String,
    pub resource: String,
    pub at: Timestamp,
}

/// Which effects a count takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectFilter {
    pub operation: Option<OperationId>,
    pub action: Option<String>,
}

/// The provider's own record of what it did, apart from any daemon's receipts. It lives in
/// the provider, outside every kernel and store, so a daemon kill does not touch it and a
/// restarted daemon cannot read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TruthLedger {
    pub(crate) effects: Vec<TrueEffect>,
}

impl TruthLedger {
    pub fn count(&self, filter: &EffectFilter) -> usize {
        self.effects
            .iter()
            .filter(|e| filter.operation.is_none_or(|op| e.attempt.operation == op))
            .filter(|e| filter.action.as_deref().is_none_or(|a| e.action == a))
            .count()
    }

    pub fn effects(&self) -> &[TrueEffect] {
        &self.effects
    }

    /// One ledger of every effect `ledgers` hold, as a world of several instances' fakes
    /// counts them together (S8).
    pub fn merged<'a>(ledgers: impl IntoIterator<Item = &'a TruthLedger>) -> TruthLedger {
        TruthLedger {
            effects: ledgers
                .into_iter()
                .flat_map(|l| l.effects.iter().cloned())
                .collect(),
        }
    }
}

/// Whether the provider keys its writes by attempt: the promise a reconcilable write's
/// provider makes, which a sweep withdraws to prove that the kernel's lookup, and nothing
/// else, keeps a rerun to one effect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Attempts {
    /// A transition or an allocation asked again under the same attempt is the same work.
    #[default]
    Keyed,
    /// A transition or an allocation asked again is new work, performed again, as a
    /// provider that keeps no attempt identity would. The work asked before is still
    /// performed at its ready time. Commands and a capture's bytes stay keyed: an idempotent
    /// write's provider keeps that promise.
    Forgotten,
}

/// A worker fault: kill the worker of a matching effect before its next entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerFault {
    pub capability: Option<String>,
    pub key: Option<String>,
    /// Every matching run, or only the next.
    pub every: bool,
}

/// The families of work one Operation may ask for, each at most once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Family {
    Transition,
    Allocation,
    /// A capture or a restore (`Captures::apply`).
    Capture,
    Exec,
    /// A capture's bytes written out (`Captures::export`).
    Export,
    /// A capture's bytes loaded back (`Captures::import`).
    Import,
}

/// What a piece of work asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    Transition(TransitionRequest),
    Allocation(AllocationRequest),
    Capture(CaptureRequest),
    /// A command: `build` reads a result, `workload` writes, `preview` publishes.
    Exec {
        verb: String,
        resource: String,
    },
    /// A capture's bytes, by the capture's identity, written out.
    Export {
        capture: String,
    },
    /// A capture's bytes loaded back: the capture they name and the machine it was of.
    Import {
        capture: String,
        machine: String,
    },
}

impl Request {
    fn family(&self) -> Family {
        match self {
            Request::Transition(_) => Family::Transition,
            Request::Allocation(_) => Family::Allocation,
            Request::Capture(_) => Family::Capture,
            Request::Exec { .. } => Family::Exec,
            Request::Export { .. } => Family::Export,
            Request::Import { .. } => Family::Import,
        }
    }

    fn reads(&self) -> bool {
        matches!(self, Request::Exec { verb, .. } if verb == "build")
    }

    /// The action the ledger and the faults name.
    pub(crate) fn action(&self) -> Action {
        match self {
            Request::Transition(t) => t.action.action(),
            Request::Allocation(a) => a.action(),
            Request::Capture(c) => c.action(),
            Request::Exec { .. } => Action::EXEC,
            Request::Export { .. } => crate::captures::EXPORT,
            Request::Import { .. } => crate::captures::IMPORT,
        }
    }

    /// The resource the faults and the ledger name.
    pub(crate) fn resource(&self) -> String {
        match self {
            Request::Transition(t) => t.resource.clone(),
            Request::Allocation(AllocationRequest::Create { name, purpose, .. }) => {
                name.clone().or_else(|| purpose.clone()).unwrap_or_default()
            }
            Request::Allocation(AllocationRequest::Delete { id, .. }) => id.0.clone(),
            Request::Capture(CaptureRequest::Capture { resource, .. })
            | Request::Capture(CaptureRequest::Retire { resource, .. })
            | Request::Capture(CaptureRequest::Restore {
                into: RestoreInto::InPlace { resource, .. },
                ..
            }) => resource.clone(),
            Request::Capture(CaptureRequest::Restore {
                into: RestoreInto::New { name, .. },
                ..
            }) => name.clone(),
            Request::Exec { resource, .. } => resource.clone(),
            Request::Export { capture } => capture.clone(),
            Request::Import { machine, .. } => machine.clone(),
        }
    }

    fn latency(&self, profile: Profile) -> SignedDuration {
        if profile == Profile::Instant {
            return SignedDuration::ZERO;
        }
        match self {
            Request::Allocation(AllocationRequest::Create { name: None, .. }) => REMOTE_ALLOCATION,
            Request::Exec { verb, .. } if verb == "build" => REMOTE_BUILD,
            Request::Exec { verb, .. } if verb == "workload" => REMOTE_WRITE,
            _ => SignedDuration::ZERO,
        }
    }
}

/// What performed work answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Performed {
    Transition(TransitionReceipt),
    Allocation(AllocationReceipt),
    Capture(CaptureReceipt),
    /// A command's output.
    Exec(Value),
    /// A capture's bytes.
    Export(Vec<u8>),
    /// What a create's `from` names for a loaded capture.
    Import(String),
}

/// Work the provider was asked for.
#[derive(Debug, Clone)]
pub(crate) struct Work {
    pub(crate) attempt: Attempt,
    pub(crate) capability: CapabilityName,
    pub(crate) request: Request,
    pub(crate) ready: Timestamp,
    pub(crate) answer: Option<Result<Performed, ProviderError>>,
}

/// Which machines the provider's allocator deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Deletes {
    /// A stopped or broken machine, as the K1 contract asks of a kind: a running, paused or
    /// moving one is refused before any effect, naming its state (`Verb::Delete`).
    #[default]
    StoppedOrBroken,
    /// Any machine it holds, running or not, as a runtime that deletes a running VM does. The
    /// scenario world's providers model such runtimes: S16 deletes a machine whose start
    /// committed late.
    Any,
}

/// How the provider answers a lookup of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lookups {
    /// From its record of the attempts it took: completed, pending, or absent with the
    /// ledger's position as the proof.
    #[default]
    ByAttempt,
    /// From an eventually consistent listing of what it holds: completed once the work
    /// shows, and otherwise an absence that names no revision, which the kernel reads as
    /// unknown (S16's evidence-only provider).
    ByListing,
}

/// How a call that found or made its work goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Asked {
    /// The work is the provider's to perform; `repeated` when it was asked before.
    Work { repeated: bool },
    /// A fault holds the call before its effect.
    HangBefore,
    /// A fault holds the answer after the effect.
    HangAfter,
    /// A fault loses the answer after the effect.
    LoseAnswer,
}

#[derive(Debug)]
pub(crate) struct State {
    pub(crate) name: String,
    pub(crate) profile: Profile,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) now: Timestamp,
    pub(crate) resources: BTreeMap<String, Resource>,
    /// The highest Generation the provider ever gave, so a recreated resource reads a newer
    /// one.
    pub(crate) last_generation: u64,
    pub(crate) last_id: u64,
    pub(crate) ledger: TruthLedger,
    pub(crate) work: BTreeMap<(OperationId, Family), Work>,
    /// Whether writes are keyed by attempt.
    pub(crate) attempts: Attempts,
    /// Work a provider that forgets attempts was asked for again: still performed at its
    /// ready time, and never answered, since the asker moved on to the new work.
    pub(crate) forgotten: Vec<Work>,
    pub(crate) delayed_until: Option<Timestamp>,
    /// The class the instance declares, which its handlers answer for every attempt.
    pub(crate) class: sw_kernel_types::ProviderClass,
    /// Until then the provider cannot be reached: a run's request reaches it and its answer
    /// is lost, and every lookup fails, as a runtime daemon restarting does.
    pub(crate) unreachable_until: Option<Timestamp>,
    /// How a lookup reads: from the record of attempts, or from the listing alone.
    pub(crate) lookups: Lookups,
    /// Which machines the allocator deletes.
    pub(crate) deletes: Deletes,
    /// The next write asked commits this much later than its latency, as a request a
    /// provider takes and finishes only later does.
    pub(crate) next_commit_delay: Option<SignedDuration>,
    pub(crate) reads: u64,
    pub(crate) sandboxes: u64,
    #[cfg(feature = "faults")]
    pub(crate) workers: Vec<WorkerFault>,
    pub(crate) faults: Vec<Fault>,
    pub(crate) hang_listing: bool,
    pub(crate) expired: Option<String>,
    /// What a machine's guest checks out, as an instance's configuration names it, which a
    /// simulation of managed guest lifecycle reports (crate::world).
    pub(crate) repositories: Option<Vec<Value>>,
    /// A start the host refuses: the reason and the message every start fails with.
    pub(crate) start_failure: Option<(String, String)>,
    /// What a command in a running machine's guest prints, by the arguments it carries.
    pub(crate) guest: Vec<crate::guest::Answer>,
    /// Optional host process runner from `Deps`, used when `guest_root` backs commands on a real
    /// temporary filesystem.
    pub(crate) process: Option<Arc<dyn ProcessRunner>>,
    /// Optional default host directory backing the fake guest's `$HOME` (or per-machine
    /// subdirectories `<guest_root>/<machine>` when present).
    pub(crate) guest_root: Option<PathBuf>,
    /// Optional explicit host directory per machine bare name.
    pub(crate) machine_guest_roots: BTreeMap<String, PathBuf>,
    /// What each machine's guest has checked out, by machine name, which its facts read
    /// reports.
    pub(crate) checkouts: BTreeMap<String, Vec<Value>>,
    /// Each machine's repositories as files (crate::world).
    pub(crate) trees: crate::world::Trees,
    /// A transition whose provider cannot say what became of it, once, as an instance's
    /// configuration names it: the work is done, its answer is lost, and the first lookups
    /// of its attempt answer unknown before the record answers again.
    pub(crate) cannot_say: Option<CannotSay>,
    /// The lookups of each attempt that still answer unknown.
    pub(crate) unsaid: BTreeMap<OperationId, u32>,
    /// Each capture the provider holds, by its identity, with the machine it is of.
    pub(crate) captures: BTreeMap<String, String>,
    /// Each capture loaded back, by what a create's `from` names, with the machine it was of.
    pub(crate) imported: BTreeMap<String, String>,
    /// Called after each effect the ledger records.
    pub(crate) on_effect: crate::effects::OnEffect,
    pub(crate) sim: crate::economics::SdkSim,
}

/// A transition the provider cannot say what became of: its action and how many lookups of
/// its attempt answer unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CannotSay {
    pub(crate) action: String,
    pub(crate) lookups: u32,
}

pub(crate) fn failed(message: &str) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: message.to_owned(),
    }
}

impl State {
    pub(crate) fn new(name: &str, profile: Profile, clock: Arc<dyn Clock>, seeds: &[Seed]) -> Self {
        let now = clock.now();
        let mut state = State {
            name: name.to_owned(),
            profile,
            clock,
            now,
            resources: BTreeMap::new(),
            last_generation: 0,
            last_id: 0,
            ledger: TruthLedger::default(),
            work: BTreeMap::new(),
            attempts: Attempts::Keyed,
            forgotten: Vec::new(),
            delayed_until: None,
            class: sw_kernel_types::ProviderClass::EvidenceOnly,
            unreachable_until: None,
            lookups: Lookups::ByAttempt,
            deletes: Deletes::StoppedOrBroken,
            next_commit_delay: None,
            reads: 0,
            sandboxes: 0,
            #[cfg(feature = "faults")]
            workers: Vec::new(),
            faults: Vec::new(),
            hang_listing: false,
            expired: None,
            repositories: None,
            start_failure: None,
            guest: Vec::new(),
            process: None,
            guest_root: None,
            machine_guest_roots: BTreeMap::new(),
            checkouts: BTreeMap::new(),
            trees: crate::world::Trees::default(),
            cannot_say: None,
            unsaid: BTreeMap::new(),
            captures: BTreeMap::new(),
            imported: BTreeMap::new(),
            on_effect: crate::effects::OnEffect::default(),
            sim: crate::economics::SdkSim::default(),
        };
        for seed in seeds {
            let id = state.next_id();
            state.last_generation = state.last_generation.max(seed.generation);
            state.resources.insert(
                seed.name.clone(),
                Resource {
                    id,
                    name: seed.name.clone(),
                    external_id: None,
                    generation: ResourceGeneration(seed.generation),
                    state: seed.state.clone(),
                    platform: platform(),
                    memory_mib: None,
                    actions: actions(&seed.state),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: Default::default(),
                },
            );
        }
        state
    }

    pub(crate) fn next_id(&mut self) -> ResourceId {
        self.last_id += 1;
        ResourceId(format!("res_fake_{:06}", self.last_id))
    }

    pub(crate) fn next_generation(&mut self, at_least: u64) -> ResourceGeneration {
        self.last_generation = self.last_generation.max(at_least);
        ResourceGeneration(self.last_generation)
    }

    /// A new resource named `name`, with the next ID and a newer Generation.
    pub(crate) fn new_resource(&mut self, name: &str, state: MachineState) -> Resource {
        let id = self.next_id();
        let generation = self.next_generation(self.last_generation + 1);
        Resource {
            id,
            name: name.to_owned(),
            external_id: None,
            generation,
            actions: actions(&state),
            state,
            platform: platform(),
            memory_mib: None,
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    /// Reads the clock.
    pub(crate) fn sync(&mut self) {
        let now = self.clock.now();
        if now > self.now {
            self.now = now;
        }
    }

    /// Whether the provider cannot be reached now.
    pub(crate) fn unreachable(&self) -> bool {
        self.unreachable_until.is_some_and(|until| self.now < until)
    }

    pub(crate) fn delayed(&self) -> bool {
        self.delayed_until.is_some_and(|until| self.now < until)
    }

    /// Reads the clock and performs every piece of work whose time has come.
    pub(crate) fn tick(&mut self) {
        self.sync();
        if self.delayed() {
            return;
        }
        let due: Vec<(OperationId, Family)> = self
            .work
            .iter()
            .filter(|(_, w)| w.answer.is_none() && w.ready <= self.now)
            .map(|(k, _)| *k)
            .collect();
        for key in due {
            let answer = self.perform(key);
            if let Some(work) = self.work.get_mut(&key) {
                work.answer = Some(answer);
            }
        }
        let now = self.now;
        let (due, waiting): (Vec<Work>, Vec<Work>) = std::mem::take(&mut self.forgotten)
            .into_iter()
            .partition(|w| w.ready <= now);
        self.forgotten = waiting;
        for work in due {
            let _ = self.perform_work(&work);
        }
    }

    /// The refusal every call answers while the credentials are expired.
    pub(crate) fn credentials(&self, action: Action) -> Result<(), ProviderError> {
        match &self.expired {
            Some(error) => Err(ProviderError::from(
                ProviderRefusal::new(reason::SW_PROVIDER_CREDENTIALS_EXPIRED, error.clone())
                    .action(action),
            )),
            None => Ok(()),
        }
    }

    /// Takes the next fault that matches `action` on `resource`.
    pub(crate) fn take_fault(&mut self, action: &Action, resource: &str) -> Option<FaultKind> {
        let i = self.faults.iter().position(|f| {
            &f.action == action && f.resource.as_deref().is_none_or(|r| r == resource)
        })?;
        let kind = self.faults[i].kind.clone();
        self.faults[i].times = self.faults[i].times.saturating_sub(1);
        if self.faults[i].times == 0 {
            self.faults.remove(i);
        }
        Some(kind)
    }

    /// Asks for `request` under `attempt`: the work it already has under the same
    /// Operation, a refusal when that work is another request, or new work.
    pub(crate) fn ask(
        &mut self,
        attempt: Attempt,
        capability: &CapabilityName,
        request: Request,
    ) -> Result<Asked, ProviderError> {
        self.sync();
        let key = (attempt.operation, request.family());
        // Commands and a capture's bytes are an idempotent write's work: the provider keeps that
        // promise whether or not it keys its other writes.
        let keyed = self.attempts == Attempts::Keyed
            || matches!(
                request.family(),
                Family::Exec | Family::Export | Family::Import
            );
        if !keyed && let Some(earlier) = self.work.remove(&key) {
            // The provider does not know this is the same attempt: the earlier work goes on,
            // and this ask is new work.
            if earlier.answer.is_none() {
                self.forgotten.push(earlier);
            }
        }
        if let Some(work) = self.work.get(&key) {
            if work.request != request {
                return Err(ProviderError::from(
                    ProviderRefusal::new(
                        reason::SW_PROVIDER_KEY_CONFLICT,
                        format!(
                            "{} already asked {:?} under this attempt",
                            attempt.operation, work.request
                        ),
                    )
                    .action(request.action()),
                ));
            }
            return Ok(Asked::Work { repeated: true });
        }
        let fault = self.take_fault(&request.action(), &request.resource());
        if fault == Some(FaultKind::HangBefore) {
            return Ok(Asked::HangBefore);
        }
        let latency = request.latency(self.profile)
            + if matches!(
                request.family(),
                Family::Exec | Family::Export | Family::Import
            ) {
                SignedDuration::ZERO
            } else {
                self.next_commit_delay
                    .take()
                    .unwrap_or(SignedDuration::ZERO)
            };
        let unsaid = self
            .cannot_say
            .take_if(|c| c.action == request.action().to_string());
        if let Some(cannot) = &unsaid {
            self.unsaid.insert(attempt.operation, cannot.lookups);
        }
        let ready = self.now.checked_add(latency).unwrap_or(self.now);
        self.work.insert(
            key,
            Work {
                attempt,
                capability: capability.clone(),
                request,
                ready,
                answer: None,
            },
        );
        Ok(match fault {
            Some(FaultKind::HangAfter) => Asked::HangAfter,
            Some(FaultKind::LoseAnswer) => Asked::LoseAnswer,
            _ if unsaid.is_some() => Asked::LoseAnswer,
            // The request reached the provider before it went away: the work goes on and
            // its answer never comes back.
            _ if self.unreachable() => Asked::LoseAnswer,
            _ => Asked::Work { repeated: false },
        })
    }

    /// The answer to the work under `key`, once performed.
    pub(crate) fn answer(
        &mut self,
        key: (OperationId, Family),
    ) -> Option<Result<Performed, ProviderError>> {
        self.tick();
        self.work.get(&key).and_then(|w| w.answer.clone())
    }

    fn record(&mut self, work: &Work, action: &str, resource: &str) {
        self.recorded(TrueEffect {
            attempt: work.attempt,
            capability: work.capability.clone(),
            action: action.to_owned(),
            resource: resource.to_owned(),
            at: self.now,
        });
    }

    fn perform(&mut self, key: (OperationId, Family)) -> Result<Performed, ProviderError> {
        let Some(work) = self.work.get(&key).cloned() else {
            return Err(failed("the provider lost its own work"));
        };
        self.perform_work(&work)
    }

    fn perform_work(&mut self, work: &Work) -> Result<Performed, ProviderError> {
        let work = work.clone();
        if work.request.reads() {
            self.reads += 1;
            let resource = work.request.resource();
            return Ok(Performed::Exec(
                json!({"read": "build", "of": resource, "n": self.reads}),
            ));
        }
        match &work.request {
            Request::Transition(t) => self.transition(&work, t).map(Performed::Transition),
            Request::Allocation(a) => self.allocation(&work, a).map(Performed::Allocation),
            Request::Capture(c) => self.capture(&work, c).map(Performed::Capture),
            Request::Exec { verb, resource } => {
                let action = if verb == "workload" {
                    "write"
                } else {
                    verb.as_str()
                };
                let native = json!({action: resource, "fence": work.attempt.fence.to_string()});
                self.record(&work, action, resource);
                Ok(Performed::Exec(native))
            }
            Request::Export { capture } => {
                let Some(machine) = self.captures.get(capture).cloned() else {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            format!("{} holds no capture {capture}", self.name),
                        )
                        .action(crate::captures::EXPORT)
                        .resource(capture.clone()),
                    ));
                };
                self.record(&work, "export", capture);
                Ok(Performed::Export(crate::captures::bytes(capture, &machine)))
            }
            Request::Import { capture, machine } => {
                self.imported.insert(capture.clone(), machine.clone());
                self.record(&work, "import", capture);
                Ok(Performed::Import(capture.clone()))
            }
        }
    }

    fn transition(
        &mut self,
        work: &Work,
        t: &TransitionRequest,
    ) -> Result<TransitionReceipt, ProviderError> {
        let action = t.action.action();
        let target = match t.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        if let (Some((failure, message)), LifecycleAction::Start) = (&self.start_failure, t.action)
        {
            // The host refuses the start, as a runtime that cannot attach a disk reports it.
            return Err(ProviderError::Failed {
                reason: sw_kernel_types::Reason::read(failure.clone()),
                message: message.clone(),
            });
        }
        let current = self.held(&action, &t.resource)?;
        if t.generation.is_some_and(|g| g != current.generation) {
            return Err(changed(&action, &current));
        }
        if !current.actions.contains(&t.action) {
            return Err(left_out(&current, t.action));
        }
        let changed = current.state != target;
        let mut resource = current;
        if changed {
            resource.state = target;
            // A machine started or stopped is no longer measured idle.
            resource.idle_since = None;
            let next = resource.generation.0 + 1;
            resource.generation = ResourceGeneration(next);
            self.next_generation(next);
            self.resources
                .insert(resource.name.clone(), resource.clone());
        }
        let short = t
            .resource
            .rsplit('/')
            .next()
            .unwrap_or(&t.resource)
            .to_owned();
        self.record(work, action.as_str(), &t.resource);
        Ok(TransitionReceipt {
            action: t.action,
            native: json!({"container": short, "status": resource.state.word()}),
            resource,
            changed,
            repeated: false,
        })
    }

    /// The machine named `name`, or the refusal of `action` on a machine the provider does
    /// not hold.
    fn held(&self, action: &Action, name: &str) -> Result<Resource, ProviderError> {
        self.resources.get(name).cloned().ok_or_else(|| {
            ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("the provider has no machine {name}"),
                )
                .action(action.clone())
                .resource(name.to_owned()),
            )
        })
    }

    /// The machine a capture the provider holds, or loaded back, was of: what a restore from
    /// it, or a create whose `from` names it, reads. A capture the provider holds in neither
    /// is refused before any effect.
    pub(crate) fn restorable(&self, capture: &CaptureId) -> Result<String, ProviderError> {
        self.captures
            .get(&capture.0)
            .or_else(|| self.imported.get(&capture.0))
            .cloned()
            .ok_or_else(|| {
                ProviderError::from(
                    ProviderRefusal::new(
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        format!("{} holds no capture {capture}", self.name),
                    )
                    .action(Action::RESTORE)
                    .resource(capture.0.clone()),
                )
            })
    }

    /// A capture, a restore or a retire. A capture of a stopped machine is taken as the
    /// runtime takes a disk generation: the machine is not changed, and the capture's identity
    /// is the ledger's position. A live machine is refused before anything is captured. A
    /// restore makes a new stopped machine from a capture the provider holds, or puts a
    /// stopped machine back to one in place: the machine keeps its name and ID, and its
    /// Generation moves. A retire forgets a capture, so nothing restores from it again.
    fn capture(
        &mut self,
        work: &Work,
        request: &CaptureRequest,
    ) -> Result<CaptureReceipt, ProviderError> {
        let action = request.action();
        match request {
            CaptureRequest::Capture {
                resource,
                generation,
            } => {
                let current = self.held(&action, resource)?;
                if generation.is_some_and(|g| g != current.generation) {
                    return Err(changed(&action, &current));
                }
                if current.state != MachineState::Stopped {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                            format!(
                                "{} captures only a stopped machine, and {resource} is {}",
                                self.name, current.state
                            ),
                        )
                        .action(action)
                        .resource(resource.clone())
                        .constraint("checkpoint: a stopped machine"),
                    ));
                }
                let capture = format!("capture-{}", self.ledger.effects.len() + 1);
                self.captures.insert(capture.clone(), resource.clone());
                self.record(work, action.as_str(), resource);
                Ok(CaptureReceipt {
                    action,
                    native: json!({"capture": capture, "fence": work.attempt.fence.to_string()}),
                    capture: CaptureId(capture),
                    resource: current,
                    repeated: false,
                })
            }
            CaptureRequest::Restore { capture, into } => {
                self.restorable(capture)?;
                match into {
                    RestoreInto::New {
                        name,
                        spec,
                        metadata,
                        reap_action,
                        lease_until,
                    } => {
                        if self.resources.contains_key(name) {
                            return Err(ProviderError::from(
                                ProviderRefusal::new(
                                    reason::SW_PROVIDER_RESOURCE_EXISTS,
                                    format!("{name} already holds a resource of another attempt"),
                                )
                                .action(action)
                                .resource(name.clone()),
                            ));
                        }
                        let mut resource = self.new_resource(name, MachineState::Stopped);
                        resource.channel = spec.channel.clone();
                        resource.metadata =
                            merge_lifecycle_metadata(metadata, *lease_until, *reap_action);
                        self.resources.insert(name.clone(), resource.clone());
                        self.record(work, action.as_str(), name);
                        Ok(CaptureReceipt {
                            action,
                            native: json!({"restored": name, "from": capture, "id": resource.id}),
                            capture: capture.clone(),
                            resource,
                            repeated: false,
                        })
                    }
                    RestoreInto::InPlace {
                        resource,
                        generation,
                    } => {
                        let current = self.held(&action, resource)?;
                        if *generation != current.generation {
                            return Err(changed(&action, &current));
                        }
                        let into = RestoreInto::InPlace {
                            resource: resource.clone(),
                            generation: *generation,
                        };
                        into.admit(&Standing::Listed(current.state.clone()))
                            .map_err(ProviderError::from)?;
                        let mut restored = current;
                        restored.generation = self.next_generation(self.last_generation + 1);
                        restored.idle_since = None;
                        self.resources.insert(resource.clone(), restored.clone());
                        self.record(work, action.as_str(), resource);
                        Ok(CaptureReceipt {
                            action,
                            native: json!({"restored": resource, "from": capture, "in_place": true}),
                            capture: capture.clone(),
                            resource: restored,
                            repeated: false,
                        })
                    }
                }
            }
            CaptureRequest::Retire { capture, resource } => {
                if self.captures.remove(&capture.0).is_none()
                    && self.imported.remove(&capture.0).is_none()
                {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            format!("{} holds no capture {capture}", self.name),
                        )
                        .action(action)
                        .resource(capture.0.clone()),
                    ));
                }
                self.record(work, action.as_str(), resource);
                let machine = match self.resources.get(resource) {
                    Some(held) => held.clone(),
                    None => Resource {
                        id: ResourceId(String::new()),
                        name: resource.clone(),
                        external_id: None,
                        generation: ResourceGeneration(0),
                        state: MachineState::Broken {
                            native: "deleted".into(),
                        },
                        platform: platform(),
                        memory_mib: None,
                        actions: std::collections::BTreeSet::new(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata: Default::default(),
                    },
                };
                Ok(CaptureReceipt {
                    action,
                    native: json!({"retired": capture}),
                    capture: capture.clone(),
                    resource: machine,
                    repeated: false,
                })
            }
        }
    }

    fn allocation(
        &mut self,
        work: &Work,
        a: &AllocationRequest,
    ) -> Result<AllocationReceipt, ProviderError> {
        match a {
            AllocationRequest::Create {
                name,
                purpose,
                spec,
                metadata,
                ttl_seconds,
                reap_action,
                lease_until,
            } => {
                if let Some(ttl) = ttl_seconds {
                    self.sim.last_ttl_seconds = Some(*ttl);
                }
                let (name, action) = match name {
                    Some(name) => (name.clone(), "create"),
                    None => {
                        self.sandboxes += 1;
                        (format!("sbx-{:016x}", self.sandboxes), "allocate")
                    }
                };
                if self.resources.contains_key(&name) {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_RESOURCE_EXISTS,
                            format!("{name} already holds a resource of another attempt"),
                        )
                        .action(Action::CREATE)
                        .resource(name),
                    ));
                }
                let id = self.next_id();
                let generation = self.next_generation(self.last_generation + 1);
                let resource = Resource {
                    id,
                    name: name.clone(),
                    external_id: None,
                    generation,
                    state: MachineState::Stopped,
                    platform: platform(),
                    memory_mib: None,
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: spec.channel.clone(),
                    address: None,
                    metadata: merge_lifecycle_metadata(metadata, *lease_until, *reap_action),
                };
                self.resources.insert(name.clone(), resource.clone());
                let ledgered = if action == "allocate" {
                    purpose.clone().unwrap_or_default()
                } else {
                    name.clone()
                };
                self.record(work, action, &ledgered);
                let native = if action == "allocate" {
                    json!({"sandbox": name})
                } else {
                    json!({"created": name, "id": resource.id})
                };
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource,
                    repeated: false,
                    native,
                })
            }
            AllocationRequest::Delete { id, generation } => {
                let found = self.resources.values().find(|r| &r.id == id).cloned();
                let Some(resource) = found else {
                    return Err(ProviderError::from(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_TARGET_ABSENT,
                            format!("the provider lists no resource {id}"),
                        )
                        .action(Action::DELETE)
                        .resource(id.0.clone()),
                    ));
                };
                if &resource.generation != generation {
                    return Err(changed(&Action::DELETE, &resource));
                }
                if self.deletes == Deletes::StoppedOrBroken {
                    Verb::Delete
                        .admit(&resource.name, &Standing::Listed(resource.state.clone()))
                        .map_err(ProviderError::from)?;
                }
                self.resources.remove(&resource.name);
                self.sim.record_deleted(resource.clone());
                self.record(work, "delete", &resource.name);
                Ok(AllocationReceipt {
                    action: Action::DELETE,
                    native: json!({"deleted": resource.name, "id": resource.id}),
                    resource,
                    repeated: false,
                })
            }
        }
    }

    /// The earliest instant after now at which work becomes due or a delay ends while
    /// work waits.
    pub(crate) fn next_ready(&self) -> Option<Timestamp> {
        self.work
            .values()
            .filter(|w| w.answer.is_none())
            .chain(self.forgotten.iter())
            .map(|w| match self.delayed_until {
                Some(until) => w.ready.max(until),
                None => w.ready,
            })
            .filter(|&at| at > self.now)
            .min()
    }
}

pub(crate) fn merge_lifecycle_metadata(
    metadata: &BTreeMap<String, String>,
    lease_until: Option<Timestamp>,
    reap_action: Option<sw_compute::ReapAction>,
) -> BTreeMap<String, String> {
    let mut merged = metadata.clone();
    if let Some(lease) = lease_until {
        merged
            .entry("sw.lease_until".to_owned())
            .or_insert_with(|| lease.to_string());
    }
    if let Some(action) = reap_action {
        merged
            .entry("sw.reap_action".to_owned())
            .or_insert_with(|| action.as_str().to_owned());
    }
    merged
}

pub(crate) fn platform() -> sw_compute::Platform {
    sw_compute::Platform {
        os: "linux".into(),
        arch: "arm64".into(),
    }
}

/// The refusal of a start or a stop `resource` leaves out of its set, before any effect.
pub(crate) fn left_out(resource: &Resource, action: LifecycleAction) -> ProviderError {
    ProviderError::from(
        ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            format!(
                "{} is {}; the provider neither starts nor stops it until it settles",
                resource.name, resource.state
            ),
        )
        .action(action.action())
        .resource(resource.name.clone())
        .constraint("lifecycle: a stopped or running machine"),
    )
}

fn changed(action: &Action, current: &Resource) -> ProviderError {
    ProviderError::from(
        ProviderRefusal::new(
            reason::SW_PROVIDER_TARGET_CHANGED,
            format!(
                "{} is at Generation {} now, not the one read",
                current.name, current.generation
            ),
        )
        .action(action.clone())
        .resource(current.name.clone()),
    )
}
