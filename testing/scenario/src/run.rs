//! Running a scenario file: each step's fault, clock, client action and expectations, the
//! thirteen invariants after every step, and the pass conditions at the end.

use crate::install::{
    CheckInstall, GiveWaySpec, LifetimeExpect, NewerEntry, OperationsExpect, RefusalExpect,
    ViewExpect, typed,
};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use sw_kernel::{Admitted, Body, EntryKind, OperationId, ResourceKind, Seq, WaitSubject};

use crate::invariants::Problem;
use crate::load::{
    Action, ClientState, Expect, IntentOutcome, KillSpec, Lack, LiveNeed, LookupResult, Runnable,
    Scenario, Step,
};
use crate::pass::{Literal, PassCheck, Query};
use crate::world::{Down, World, WorldError, action};

/// Why a step could not be carried out. A failed expectation is not one of these.
#[derive(Debug, thiserror::Error)]
pub enum StepError {
    #[error("fault: {0}")]
    Fault(WorldError),
    #[error("clock: {0}")]
    Clock(WorldError),
    #[error("{0}")]
    Action(WorldError),
    #[error("then: {0}")]
    Then(WorldError),
}

impl StepError {
    /// Whether the step's planned fault or `then` failed, rather than its client action.
    pub fn planned(&self) -> bool {
        matches!(self, StepError::Fault(_) | StepError::Then(_))
    }
}

/// How a run reports one step. Every step of a file is reported, so a step the runner
/// leaves out is never mistaken for one that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepStatus {
    /// Executed, with every expectation and invariant holding after it.
    Passed,
    /// Executed, with failures the report lists.
    Failed,
    /// Live: the step needs what the fake world cannot stand in for.
    NotExecuted { needs: LiveNeed, reason: String },
    /// The step needs kernel work not built yet.
    Blocked { work: Vec<String>, reason: String },
}

/// One step's status, by the step's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    pub step: String,
    pub status: StepStatus,
}

impl fmt::Display for StepReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let step = &self.step;
        match &self.status {
            StepStatus::Passed => write!(f, "{step:?} passed"),
            StepStatus::Failed => write!(f, "{step:?} failed"),
            StepStatus::NotExecuted { needs, reason } => {
                write!(f, "{step:?} not executed, needs {needs}: {reason}")
            }
            StepStatus::Blocked { work, reason } => {
                write!(f, "{step:?} blocked on {}: {reason}", work.join(", "))
            }
        }
    }
}

/// The steps of a file blocked as a whole, one line each after the file's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedFile {
    pub scenario: String,
    pub steps: Vec<StepReport>,
}

impl fmt::Display for BlockedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is blocked: no step ran", self.scenario)?;
        for step in &self.steps {
            write!(f, "\n  {step}")?;
        }
        Ok(())
    }
}

/// Why a run did not complete.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("{scenario} is not runnable yet: it needs {lack}")]
    NotRunnable { scenario: String, lack: Lack },
    /// Every step waits on kernel work not built yet: nothing ran, so nothing passed or
    /// failed, and the pass conditions were not evaluated.
    #[error("{0}")]
    Blocked(BlockedFile),
    #[error("{0}")]
    World(#[from] WorldError),
    #[error("step {step:?}: {error}")]
    Step {
        step: String,
        error: StepError,
        /// What failed before the run stopped.
        failures: Vec<String>,
    },
}

/// A complete run: every step's status, and every expectation, invariant and pass
/// condition that failed.
#[derive(Debug, Default)]
pub struct Report {
    pub failures: Vec<String>,
    /// How many times the invariants were checked.
    pub checks: usize,
    /// Every step of the file, in file order.
    pub steps: Vec<StepReport>,
}

impl Report {
    /// The steps with `status` matching `which`.
    pub fn count(&self, which: impl Fn(&StepStatus) -> bool) -> usize {
        self.steps.iter().filter(|s| which(&s.status)).count()
    }
}

/// A kill the step must place: the child's entry is in the log before the kill and the
/// parent appended no entry of the named kind after it.
#[derive(Debug, Clone)]
struct KillCheck {
    node: usize,
    spec: KillSpec,
    child_seq: Seq,
}

impl Scenario {
    /// Runs the file with each daemon's store under `dir`.
    pub fn run(&self, dir: &Path) -> Result<Report, RunError> {
        match self.runnable() {
            Runnable::Runs => {}
            Runnable::Blocked => {
                return Err(RunError::Blocked(BlockedFile {
                    scenario: self.scenario.clone(),
                    steps: self.unrun(),
                }));
            }
            Runnable::Lacks(lack) => {
                return Err(RunError::NotRunnable {
                    scenario: self.scenario.clone(),
                    lack,
                });
            }
        }
        let mut world = World::new(self, dir)?;
        let mut report = Report::default();
        for step in &self.steps {
            let before = report.failures.len();
            match world.step(step) {
                Ok(failed) => report.failures.extend(
                    failed
                        .into_iter()
                        .map(|f| format!("step {:?}: {f}", step.name)),
                ),
                Err(error) => {
                    return Err(RunError::Step {
                        step: step.name.clone(),
                        error,
                        failures: report.failures,
                    });
                }
            }
            world.record_holders();
            report.checks += 1;
            for problem in world.invariants() {
                report
                    .failures
                    .push(format!("step {:?}: invariants: {problem}", step.name));
            }
            let status = step.unrun().unwrap_or(if report.failures.len() == before {
                StepStatus::Passed
            } else {
                StepStatus::Failed
            });
            report.steps.push(StepReport {
                step: step.name.clone(),
                status,
            });
        }
        for check in &self.pass {
            if let Err(why) = world.pass(check) {
                report
                    .failures
                    .push(format!("pass {:?}: {why}", check.text));
            }
        }
        Ok(report)
    }
}

fn expected(failed: &mut Vec<String>, holds: bool, message: impl FnOnce() -> String) {
    if !holds {
        failed.push(message());
    }
}

impl World {
    /// One step: the fault, the clock, the client's action and the expectations about
    /// clients, the `then`, and the expectations about daemons. It answers the
    /// expectations that failed, or why the step could not be carried out.
    pub fn step(&mut self, step: &Step) -> Result<Vec<String>, StepError> {
        let mut failed = Vec::new();
        if step.marked() {
            return Ok(failed);
        }
        let default = Expect::default();
        let expect = step.expect.as_ref().unwrap_or(&default);
        let mut checks = Vec::new();
        let mut drop = false;
        self.note_step_start();
        if let Some(fault) = &step.fault {
            self.apply(step, fault, &mut checks, &mut drop)
                .map_err(StepError::Fault)?;
        }
        if let Some(clock) = step.clock {
            self.advance(clock.advance.0).map_err(StepError::Clock)?;
        }
        self.refusals.clear();
        self.answered = None;
        self.answered_operation = None;
        if let Some(spec) = step.give_way.as_ref().and_then(typed::<GiveWaySpec>) {
            self.arm_give_way(spec);
        }
        self.act(step, expect, drop, &mut failed)
            .map_err(StepError::Action)?;
        self.restart_killed().map_err(StepError::Action)?;
        if let Some(spec) = step
            .resolve
            .as_ref()
            .and_then(typed::<crate::ownership::ResolveSpec>)
        {
            self.resolve_owner(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .restore
            .as_ref()
            .and_then(typed::<crate::restore::RestoreSpec>)
        {
            self.restore(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .establish
            .as_ref()
            .and_then(typed::<crate::restore::EstablishSpec>)
        {
            self.establish(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .burst
            .as_ref()
            .and_then(typed::<crate::fleet::BurstSpec>)
        {
            let client = step
                .client
                .clone()
                .ok_or_else(|| StepError::Action(action("a burst names the step's client")))?;
            self.burst(&client, &spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .trigger
            .as_ref()
            .and_then(typed::<crate::views::TriggerSpec>)
        {
            let outcome = self.trigger(&spec).map_err(StepError::Action)?;
            if let Some(want) = expect.outcome {
                expected(&mut failed, outcome == want, || {
                    format!("trigger outcome {outcome:?}, want {want:?}")
                });
            }
        }
        if let Some(spec) = step
            .follow
            .as_ref()
            .and_then(typed::<crate::views::FollowSpec>)
        {
            self.follow(&spec).map_err(StepError::Action)?;
        }
        for (spec, kind) in [
            (&step.steer, crate::steer::SteerKind::Steer),
            (&step.queue, crate::steer::SteerKind::Queue),
        ] {
            if let Some(spec) = spec.as_ref().and_then(typed::<crate::steer::SteerSpec>) {
                self.steer(&spec, kind).map_err(StepError::Action)?;
            }
        }
        if let Some(spec) = step
            .answer
            .as_ref()
            .and_then(typed::<crate::interaction::AnswerSpec>)
        {
            self.answer(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .write_newer_entry
            .as_ref()
            .and_then(typed::<NewerEntry>)
        {
            self.write_newer_entry(&spec).map_err(StepError::Action)?;
            self.run().map_err(StepError::Action)?;
        }
        if let Some(spec) = step.check_install.as_ref().and_then(typed::<CheckInstall>) {
            self.check_install(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .register
            .as_ref()
            .and_then(typed::<crate::generations::RegisterSpec>)
        {
            self.register(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .abandon
            .as_ref()
            .and_then(typed::<crate::generations::AbandonSpec>)
        {
            self.abandon(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .invoke
            .as_ref()
            .and_then(typed::<crate::agents::InvokeSpec>)
        {
            self.invoke(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .bundle
            .as_ref()
            .and_then(typed::<crate::bundles::BundleSpec>)
        {
            self.bundle(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .intent
            .as_ref()
            .and_then(typed::<crate::bundles::IntentSpec>)
        {
            self.intent(&spec).map_err(StepError::Action)?;
        }
        self.run_document_steps(step).map_err(StepError::Action)?;
        if let Some(spec) = step
            .register_run
            .as_ref()
            .and_then(typed::<crate::agents::RegisterRunSpec>)
        {
            self.register_run(&spec).map_err(StepError::Action)?;
        }
        if let Some(spec) = step
            .undo
            .as_ref()
            .and_then(typed::<crate::agents::UndoSpec>)
        {
            self.undo(&spec).map_err(StepError::Action)?;
        }
        // A rewind is the client's alone: it rewinds the conversation and files it holds and
        // sends the daemons nothing, so the step's `appended` checks the log did not move.
        if let Some(submit) = &step.submit {
            self.note_submitted(&submit.key);
        }
        if let Some(then) = &step.then {
            self.apply(step, then, &mut checks, &mut drop)
                .map_err(StepError::Then)?;
        }
        for check in checks {
            self.check_kill(&check).map_err(StepError::Fault)?;
        }
        self.expect_world(expect, &mut failed);
        Ok(failed)
    }

    fn apply(
        &mut self,
        step: &Step,
        fault: &Action,
        checks: &mut Vec<KillCheck>,
        drop: &mut bool,
    ) -> Result<(), WorldError> {
        let sweeping = self.armed().sweep.is_some();
        match fault {
            Action::DropResponseAfter(kind) => {
                if step.submit.is_none() {
                    return Err(action(
                        "drop_response_after needs a submit in the same step",
                    ));
                }
                if *kind != EntryKind::Accepted {
                    return Err(action(
                        "a submission's response is sent once it is accepted, so only drop_response_after: accepted applies",
                    ));
                }
                *drop = true;
            }
            Action::KillClient | Action::RestartClient => {
                let client = step.client.as_deref().ok_or_else(|| {
                    action("kill_client and restart_client name the step's client")
                })?;
                self.client(client).alive = *fault == Action::RestartClient;
            }
            Action::Partition([client, daemon]) | Action::Heal([client, daemon]) => {
                self.node(daemon)?;
                let pair = (client.clone(), daemon.clone());
                if matches!(fault, Action::Partition(_)) {
                    self.partitions.insert(pair);
                } else {
                    self.partitions.remove(&pair);
                }
            }
            Action::RestartDaemon(spec) => {
                let index = self.node(&spec.id)?;
                let epoch = self.restart(index)?;
                // A sweep kill while the restarted daemon opens leaves it to the init
                // system, which starts it again before anything else runs.
                if sweeping {
                    self.recover_swept()?;
                }
                // Under the sweep an earlier restart may have taken the planned epoch.
                if !sweeping && epoch != Some(spec.new_epoch) {
                    return Err(action(format!(
                        "{} restarted at epoch {epoch:?}, not {}",
                        spec.id, spec.new_epoch
                    )));
                }
            }
            Action::Suspend(alias) => {
                let index = self.node(alias)?;
                self.nodes[index].suspended = true;
                self.note_suspend();
            }
            Action::KillDaemon(spec) => {
                let index = self.node(&spec.id)?;
                if let Some(check) = self.kill(index, spec)? {
                    checks.push(check);
                }
            }
            Action::Outside(spec) => {
                let spec = typed::<crate::interaction::OutsideSpec>(spec)
                    .ok_or_else(|| action("outside names a consumer and its request or state"))?;
                self.outside(&spec)?;
            }
            Action::Arm(spec) => {
                let spec = typed::<crate::interaction::ArmSpec>(spec)
                    .ok_or_else(|| action("arm names an Operation, an entry kind and an action"))?;
                self.arm(&spec)?;
            }
            Action::SetPipelines(spec) => {
                let pipelines = typed::<Vec<crate::views::Pipeline>>(spec)
                    .ok_or_else(|| action("set_pipelines lists pipelines"))?;
                self.set_pipelines(&pipelines);
            }
            Action::SetSource(spec) => {
                let spec = typed::<crate::namespace::SourceSpec>(spec)
                    .ok_or_else(|| action("set_source describes a source"))?;
                for node in &self.nodes {
                    node.outside.sources.namespaces.set(&spec);
                }
            }
            Action::FailSource(spec) => {
                let spec = typed::<crate::namespace::FailSpec>(spec)
                    .ok_or_else(|| action("fail_source names a source and its error"))?;
                for node in &self.nodes {
                    node.outside
                        .sources
                        .namespaces
                        .fail(&spec)
                        .map_err(action)?;
                }
            }
            Action::ChangeOutside(spec) => {
                let change = typed::<crate::workspace::OutsideChange>(spec).ok_or_else(|| {
                    action("change_outside names a workspace, a path and content")
                })?;
                self.change_outside(&change)?;
            }
            Action::HangListing(spec) => {
                let instance = typed::<String>(spec)
                    .ok_or_else(|| action("hang_listing names a provider instance"))?;
                self.hang_listing(&instance)?;
            }
            Action::ExpireCredentials(spec) => {
                let spec = typed::<crate::fleet::ExpireSpec>(spec)
                    .ok_or_else(|| action("expire_credentials names an instance and its error"))?;
                self.expire_credentials(&spec)?;
            }
            Action::RuntimeUnreachable(spec) => {
                let spec = typed::<crate::ownership::UnreachableSpec>(spec)
                    .ok_or_else(|| action("runtime_unreachable names a daemon and a span"))?;
                self.unreachable(&spec)?;
            }
            Action::EmptyListingBeforeCommit(spec) => {
                let spec = typed::<crate::ownership::EmptyListingSpec>(spec).ok_or_else(|| {
                    action("empty_listing_before_commit names a key, an entry kind and a span")
                })?;
                let arguments = step
                    .submit
                    .as_ref()
                    .map(|s| s.arguments.clone())
                    .ok_or_else(|| {
                        action("empty_listing_before_commit needs a submit in the same step")
                    })?;
                self.empty_listing(&spec, &arguments)?;
            }
            Action::HostSleeps(spec) => {
                let spec = typed::<crate::sleep::SleepSpec>(spec)
                    .ok_or_else(|| action("host_sleeps names a daemon and a span"))?;
                self.host_sleeps(&spec)?;
            }
            Action::KillRuns(spec) => {
                let spec = typed::<crate::runs::RunKillSpec>(spec).ok_or_else(|| {
                    action("kill_runs names an Intent key and counts of lost and landed runs")
                })?;
                self.arm_run_kill(&spec)?;
            }
            Action::KillDuringLookup(spec) => {
                let spec = typed::<crate::lookups::LookupKillSpec>(spec)
                    .ok_or_else(|| action("kill_during_lookup names an Intent key and a count"))?;
                self.arm_lookup_kill(&spec)?;
            }
            Action::CopyStore(spec) => {
                let spec = typed::<crate::restore::CopyStoreSpec>(spec).ok_or_else(|| {
                    action("copy_store names a daemon, an Intent key and an entry kind")
                })?;
                self.arm_copy(&spec)?;
            }
            Action::LoseReceipt(spec) => {
                let spec = typed::<crate::ownership::LoseReceiptSpec>(spec)
                    .ok_or_else(|| action("lose_receipt names an Intent key"))?;
                self.arm_lost_answer(&spec.key);
            }
            Action::ExhaustBudget(spec) => {
                let key = typed::<String>(spec)
                    .ok_or_else(|| action("exhaust_budget names a recurring Operation's key"))?;
                self.exhaust_budget(&key)?;
            }
            Action::DelayRead(delay) => {
                let (index, _) = self.one(&delay.operation_key)?;
                let alias = self.nodes[index].alias.clone();
                self.arm_delay(&alias, &delay.operation_key, delay.for_.0);
            }
        }
        Ok(())
    }

    /// Arms the kill at the child's boundary and drives the world, moving the clock to the
    /// next stored instant when nothing is ready, until it fires. In Rust a child's result
    /// and its settlement commit together, so the kill falls after that transaction; the
    /// parent learns of the settlement in a later one, which the check places.
    fn kill(&mut self, index: usize, spec: &KillSpec) -> Result<Option<KillCheck>, WorldError> {
        let alias = self.nodes[index].alias.clone();
        let fired_before = self.armed().fired.len();
        self.arm_kill(&alias, Some(&spec.at.child), spec.at.after_entry);
        for _ in 0..10_000 {
            self.run()?;
            if self.nodes[index].down == Some(Down::Planned) {
                break;
            }
            let Some(next) = self.next_wake() else {
                return Err(action(format!(
                    "the kill on {alias} never fired: nothing is left to run"
                )));
            };
            self.set_clock(next);
        }
        if self.sweep_fired() {
            // The run follows a path the file did not plan, so where the planned kill
            // landed is no longer the file's to check.
            return Ok(None);
        }
        let boundary = self.armed().fired.get(fired_before).cloned();
        let Some(boundary) = boundary else {
            return Err(action(format!("the kill on {alias} never fired")));
        };
        Ok(Some(KillCheck {
            node: index,
            spec: spec.clone(),
            child_seq: boundary.seq,
        }))
    }

    /// Checks where a planned kill landed, once its daemon is open again.
    fn check_kill(&self, check: &KillCheck) -> Result<(), WorldError> {
        let kernel = self.nodes[check.node]
            .kernel
            .as_ref()
            .ok_or_else(|| action("the killed daemon is still down at the end of its step"))?;
        let (at, child) = self.one(&check.spec.at.child)?;
        let parent = child.parent.filter(|_| at == check.node).ok_or_else(|| {
            action(format!(
                "{} is not a child at {}",
                check.spec.at.child, check.spec.id
            ))
        })?;
        let restarted = self
            .restarted
            .get(&self.nodes[check.node].alias)
            .copied()
            .unwrap_or(Seq::ZERO);
        let late = kernel.journal(parent).iter().find(|e| {
            e.kind() == check.spec.at.before_parent_entry
                && e.seq > check.child_seq
                && e.seq <= restarted
        });
        if let Some(entry) = late {
            return Err(action(format!(
                "the parent appended {:?} {} after {}'s {:?} and before the kill",
                entry.kind(),
                entry.seq,
                check.spec.at.child,
                check.spec.at.after_entry
            )));
        }
        Ok(())
    }

    /// The step's client action and the expectations about clients.
    fn act(
        &mut self,
        step: &Step,
        expect: &Expect,
        drop: bool,
        failed: &mut Vec<String>,
    ) -> Result<(), WorldError> {
        let about_client = expect.client_state.is_some()
            || expect.lookup.is_some()
            || expect.sent_to_other_authority.is_some()
            || expect.outcome.is_some()
            || expect.new_operation.is_some();
        let client = match &step.client {
            Some(name) => name.clone(),
            None if about_client || step.submit.is_some() || step.submit_same.is_some() => {
                return Err(action("the step expects a client and names none"));
            }
            None => String::new(),
        };
        if let Some(submit) = &step.submit {
            self.submit(
                &client,
                &submit.principal,
                &submit.key,
                &submit.capability,
                &submit.arguments,
                drop,
            )?;
        }
        if let Some(key) = &step.submit_same {
            let (outcome, created) = self.submit_same(&client, key)?;
            if let Some(want) = expect.outcome {
                expected(failed, outcome == Some(want), || {
                    format!("outcome {outcome:?}, want {want:?}")
                });
            }
            if let Some(want) = expect.new_operation {
                expected(failed, created == want, || {
                    format!("new_operation {created}, want {want}")
                });
            }
        }
        if let Some(child) = &step.submit_child
            && let Some(refusal) = self.submit_child(
                &child.parent_key,
                &child.key,
                &child.capability,
                &child.arguments,
            )?
        {
            return Err(action(format!("submit child {}: {refusal}", child.key)));
        }
        if let Some(want) = expect.client_state {
            let state = self.client_state(&client);
            expected(failed, state == want, || {
                format!("client_state {state:?}, want {want:?}")
            });
        }
        if let Some(lookup) = &expect.lookup {
            match self.lookup(&client, &lookup.key, &lookup.authority) {
                Ok(id) => {
                    if expect.result == Some(LookupResult::SameOperation) {
                        let original = self.original.get(&lookup.key).copied();
                        expected(failed, original == Some(id), || {
                            format!(
                                "lookup found {id}, but {original:?} was accepted for {}",
                                lookup.key
                            )
                        });
                    }
                }
                Err(why) => failed.push(why),
            }
        }
        if let Some(want) = expect.sent_to_other_authority {
            let sent = self.sent_elsewhere(&client);
            expected(failed, sent == want, || {
                format!("sent_to_other_authority {sent}, want {want}")
            });
        }
        Ok(())
    }

    /// What a client reports for its latest root Intent.
    pub fn client_state(&mut self, client: &str) -> ClientState {
        let c = self.client(client).clone();
        let Some(record) = c.order.last().and_then(|k| c.intents.get(k)) else {
            return ClientState::NotSubmitted;
        };
        if record.operation.is_none() || !self.reachable(client, record.authority) {
            return ClientState::UnknownAcceptance;
        }
        if record.outcome == Some(IntentOutcome::ReconciliationRequired) {
            return ClientState::ReconciliationRequired;
        }
        ClientState::Accepted
    }

    /// The client asks for a persisted Intent by key at the authority the file names, which
    /// must be the Intent's accepting authority.
    fn lookup(&mut self, client: &str, key: &str, authority: &str) -> Result<OperationId, String> {
        let index = self.node(authority).map_err(|e| e.to_string())?;
        let c = self.client(client);
        let record = match c.intents.get(key) {
            Some(record) if c.alive => record.clone(),
            _ => return Err(format!("client {client} cannot look up {key}")),
        };
        if record.authority != index {
            return Err(format!(
                "{authority} is not the authority that accepted {key}"
            ));
        }
        c.contacts.push((key.to_owned(), index));
        if !self.reachable(client, index) {
            return Err(format!("{authority} is unreachable from {client}"));
        }
        let id = self
            .lookup_key(index, &record.intent.principal, &record.intent.key)
            .ok_or_else(|| format!("{authority} holds no Operation under {key}"))?;
        if let Some(record) = self.client(client).intents.get_mut(key) {
            record.operation = Some(id);
        }
        Ok(id)
    }

    /// Whether the client ever sent or asked for an Intent anywhere but at its accepting
    /// authority.
    fn sent_elsewhere(&mut self, client: &str) -> bool {
        let c = self.client(client);
        c.contacts
            .iter()
            .any(|(key, at)| c.intents.get(key).is_some_and(|r| r.authority != *at))
    }

    /// The owner's dispatched children by key, each with its Operation.
    fn children(
        &self,
    ) -> Result<(usize, sw_kernel::Operation, BTreeMap<String, OperationId>), WorldError> {
        let (index, owner) = self.owner()?;
        let children = owner
            .children
            .iter()
            .filter_map(|c| Some((c.key.as_str().to_owned(), c.id?)))
            .collect();
        Ok((index, owner, children))
    }

    /// The expectations about daemons, Operations and Leases.
    fn expect_world(&mut self, expect: &Expect, failed: &mut Vec<String>) {
        let install = [
            (
                "refusal",
                expect
                    .refusal
                    .as_ref()
                    .and_then(typed::<RefusalExpect>)
                    .map(|w| self.expect_refusal(&w)),
            ),
            (
                "lifetimes",
                expect
                    .lifetimes
                    .as_ref()
                    .and_then(typed::<Vec<LifetimeExpect>>)
                    .map(|w| self.expect_lifetimes(&w)),
            ),
            (
                "operations",
                expect
                    .operations
                    .as_ref()
                    .and_then(typed::<Vec<OperationsExpect>>)
                    .map(|w| self.expect_operations(&w)),
            ),
            (
                "view",
                expect
                    .view
                    .as_ref()
                    .and_then(typed::<ViewExpect>)
                    .map(|w| self.expect_view(&w)),
            ),
            (
                "accepted",
                expect
                    .accepted
                    .as_ref()
                    .and_then(typed::<crate::interaction::AcceptedExpect>)
                    .map(|w| self.expect_accepted(&w)),
            ),
            (
                "interaction",
                expect
                    .interaction
                    .as_ref()
                    .and_then(typed::<crate::interaction::InteractionExpect>)
                    .map(|w| self.expect_interaction(&w)),
            ),
            (
                "consumer",
                expect
                    .consumer
                    .as_ref()
                    .and_then(typed::<crate::interaction::ConsumerExpect>)
                    .map(|w| self.expect_consumer(&w)),
            ),
            (
                "secret_absent",
                expect
                    .secret_absent
                    .as_ref()
                    .and_then(typed::<Vec<String>>)
                    .map(|w| self.expect_secrets_absent(&w)),
            ),
            (
                "steers",
                expect
                    .steers
                    .as_ref()
                    .and_then(typed::<crate::steer::SteersExpect>)
                    .map(|w| self.expect_steers(&w)),
            ),
            (
                "arguments",
                expect
                    .arguments
                    .as_ref()
                    .and_then(typed::<crate::steer::ArgumentsExpect>)
                    .map(|w| self.expect_arguments(&w)),
            ),
            (
                "owner",
                expect
                    .owner
                    .as_ref()
                    .and_then(typed::<crate::ownership::OwnerExpect>)
                    .map(|w| self.expect_owner(&w)),
            ),
            (
                "checkpoint",
                expect
                    .checkpoint
                    .as_ref()
                    .and_then(typed::<crate::ownership::CheckpointExpect>)
                    .map(|w| self.expect_checkpoint(&w)),
            ),
            (
                "disposition",
                expect
                    .disposition
                    .as_ref()
                    .and_then(typed::<crate::ownership::DispositionExpect>)
                    .map(|w| self.expect_disposition(&w)),
            ),
            (
                "truth",
                expect
                    .truth
                    .as_ref()
                    .and_then(typed::<crate::ownership::TruthExpect>)
                    .map(|w| self.expect_truth(&w)),
            ),
            (
                "exports",
                expect
                    .exports
                    .as_ref()
                    .and_then(typed::<Vec<crate::exports::ExportExpect>>)
                    .map(|w| self.expect_exports(&w)),
            ),
            (
                "generations",
                expect
                    .generations
                    .as_ref()
                    .and_then(typed::<crate::generations::GenerationsExpect>)
                    .map(|w| self.expect_generations(&w)),
            ),
            (
                "retained",
                expect
                    .retained
                    .as_ref()
                    .and_then(typed::<crate::views::RetainedExpect>)
                    .map(|w| self.expect_retained(&w)),
            ),
            (
                "schedule",
                expect
                    .schedule
                    .as_ref()
                    .and_then(typed::<crate::views::ScheduleExpect>)
                    .map(|w| self.expect_schedule(&w)),
            ),
            (
                "alerts_shown",
                expect
                    .alerts_shown
                    .as_ref()
                    .and_then(typed::<crate::views::AlertsShown>)
                    .map(|w| self.expect_alerts(&w)),
            ),
            (
                "discover",
                expect
                    .discover
                    .as_ref()
                    .and_then(typed::<Vec<crate::agents::DiscoverSpec>>)
                    .map(|w| self.expect_discover(&w)),
            ),
            (
                "recorded",
                expect
                    .recorded
                    .as_ref()
                    .and_then(typed::<crate::agents::RecordedSpec>)
                    .map(|w| self.expect_recorded(&w)),
            ),
            (
                "compensation",
                expect
                    .compensation
                    .as_ref()
                    .and_then(typed::<crate::agents::CompensationSpec>)
                    .map(|w| self.expect_compensation(&w)),
            ),
            (
                "resume",
                expect
                    .resume
                    .as_ref()
                    .and_then(typed::<crate::agents::ResumeSpec>)
                    .map(|w| self.expect_resume(&w)),
            ),
            (
                "appended",
                expect
                    .appended
                    .as_ref()
                    .and_then(typed::<u64>)
                    .map(|w| self.expect_appended(w)),
            ),
            (
                "holds",
                expect
                    .holds
                    .as_ref()
                    .and_then(typed::<BTreeMap<String, sw_kernel::Mode>>)
                    .map(|w| self.expect_holds(&w)),
            ),
            (
                "waits_on_lease",
                expect
                    .waits_on_lease
                    .as_ref()
                    .and_then(typed::<BTreeMap<String, String>>)
                    .map(|w| self.expect_waits(&w)),
            ),
            (
                "fenced",
                expect
                    .fenced
                    .as_ref()
                    .and_then(typed::<Vec<String>>)
                    .map(|w| self.expect_fenced(&w)),
            ),
            (
                "admitted_after_release",
                expect
                    .admitted_after_release
                    .as_ref()
                    .and_then(typed::<BTreeMap<String, String>>)
                    .map(|w| self.expect_admitted_after(&w)),
            ),
            (
                "workspace",
                expect
                    .workspace
                    .as_ref()
                    .and_then(typed::<crate::workspace::WorkspaceExpect>)
                    .map(|w| self.expect_workspace(&w)),
            ),
            (
                "descriptor",
                expect
                    .descriptor
                    .as_ref()
                    .and_then(typed::<crate::workspace::DescriptorExpect>)
                    .map(|w| self.expect_descriptor(&w)),
            ),
            (
                "effect_begun",
                expect
                    .effect_begun
                    .as_ref()
                    .and_then(typed::<crate::fleet::EffectBegunExpect>)
                    .map(|w| self.expect_effect_begun(&w)),
            ),
            (
                "step_p99_ms",
                expect
                    .step_p99_ms
                    .as_ref()
                    .and_then(typed::<crate::load::Count>)
                    .map(|w| self.expect_step_p99(&w)),
            ),
            (
                "largest_entry_bytes",
                expect
                    .largest_entry_bytes
                    .as_ref()
                    .and_then(typed::<crate::load::Count>)
                    .map(|w| self.expect_largest_entry(&w)),
            ),
            (
                "results",
                expect
                    .results
                    .as_ref()
                    .and_then(typed::<Vec<crate::results::ResultCheck>>)
                    .map(|w| self.expect_results(&w)),
            ),
        ];
        self.expect_documents(expect, failed);
        for (name, checked) in install {
            if let Some(Err(problem)) = checked {
                failed.push(format!("{name}: {problem}"));
            }
        }
        let mut check = |result: Result<(), String>| {
            if let Err(why) = result {
                failed.push(why);
            }
        };
        if let Some(lease) = &expect.lease {
            let holders = self.lease_holders(lease.kind);
            check(if holders == [lease.holder_authority.clone()] {
                Ok(())
            } else {
                Err(format!(
                    "{:?} Leases held at {holders:?}, want {}",
                    lease.kind, lease.holder_authority
                ))
            });
        }
        if let Some(want) = expect.owner_operation_state {
            check(match self.owner() {
                Ok((_, owner)) if owner.state.as_str() == want.as_str() => Ok(()),
                Ok((_, owner)) => Err(format!(
                    "owner_operation_state {}, want {want}",
                    owner.state.as_str()
                )),
                Err(e) => Err(e.to_string()),
            });
        }
        if let Some(count) = expect.children_started_since_suspend {
            check(self.children_started(count));
        }
        if let Some(key) = &expect.child_reattached_by_key {
            check(self.reattached(key));
        }
        if let Some(want) = expect.duplicate_children {
            check(match self.duplicates() {
                Ok(n) if n == want => Ok(()),
                Ok(n) => Err(format!("duplicate_children {n}, want {want}")),
                Err(e) => Err(e.to_string()),
            });
        }
        if let Some(want) = expect.lease_taken_by_other_daemon {
            check(self.lease_elsewhere(want));
        }
        if expect.dependent_children_state.is_some() || expect.dependent_subjects.is_some() {
            check(self.dependents(
                expect.dependent_children_state,
                expect.dependent_subjects.as_deref(),
            ));
        }
        if let Some(spec) = &expect.operation_state {
            check(self.operation_state(
                spec,
                expect.restarts,
                expect.resumed_step_failed_before_anything_else_ran,
            ));
        } else if expect.restarts.is_some()
            || expect
                .resumed_step_failed_before_anything_else_ran
                .is_some()
        {
            check(Err(
                "restarts and resumed_step_failed_before_anything_else_ran need an operation_state"
                    .into(),
            ));
        }
    }

    fn children_started(&self, count: crate::load::Count) -> Result<(), String> {
        let (index, _, children) = self.children().map_err(|e| e.to_string())?;
        let alias = &self.nodes[index].alias;
        let since = *self
            .suspended
            .get(alias)
            .ok_or("children_started_since_suspend: nothing was suspended")?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or("the owner's daemon is down")?;
        let started = children
            .values()
            .filter(|id| {
                kernel
                    .journal(**id)
                    .iter()
                    .find(|e| e.kind() == EntryKind::EffectBegun)
                    .is_some_and(|e| e.seq > since)
            })
            .count() as u64;
        if count.comparison.holds(started, count.value) {
            Ok(())
        } else {
            Err(format!(
                "{started} children started since the suspend, want {:?} {}",
                count.comparison, count.value
            ))
        }
    }

    /// After the owner's daemon last restarted, the owner recorded the child under `key`
    /// again, by the Operation it holds now.
    fn reattached(&self, key: &str) -> Result<(), String> {
        let (index, owner, children) = self.children().map_err(|e| e.to_string())?;
        let alias = &self.nodes[index].alias;
        let since = *self
            .restarted
            .get(alias)
            .ok_or_else(|| format!("child_reattached_by_key: {alias} never restarted"))?;
        let child = *children
            .get(key)
            .ok_or_else(|| format!("the owner has no dispatched child {key}"))?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or("the owner's daemon is down")?;
        let found = kernel.journal(owner.id).iter().any(|e| {
            e.seq > since
                && matches!(&e.body, Body::Admitted(Admitted::Child { child: c })
                    if c.key.as_str() == key && c.id == Some(child))
        });
        if found {
            Ok(())
        } else {
            Err(format!(
                "the owner did not reattach {key} by key after the restart"
            ))
        }
    }

    /// Operations beyond the first under each key of the owner's children, across every
    /// daemon.
    fn duplicates(&self) -> Result<u64, WorldError> {
        let (_, owner) = self.owner()?;
        let mut keys: BTreeMap<String, u64> = BTreeMap::new();
        for index in 0..self.nodes.len() {
            let mut key_of = BTreeMap::new();
            for entry in self.entries(index) {
                match &entry.body {
                    Body::Accepted(accepted) => {
                        key_of.insert(entry.operation, accepted.key.as_str().to_owned());
                    }
                    Body::Intent(intent) if intent.parent == Some(owner.id) => {
                        let key = key_of.get(&entry.operation).cloned().unwrap_or_default();
                        *keys.entry(key).or_default() += 1;
                    }
                    _ => {}
                }
            }
        }
        Ok(keys.values().map(|n| n - 1).sum())
    }

    fn lease_elsewhere(&self, want: bool) -> Result<(), String> {
        let (index, _) = self.owner().map_err(|e| e.to_string())?;
        let alias = &self.nodes[index].alias;
        let taken = self
            .lease_holders(ResourceKind::Workflow)
            .iter()
            .any(|a| a != alias);
        if taken == want {
            Ok(())
        } else {
            Err(format!("lease_taken_by_other_daemon {taken}, want {want}"))
        }
    }

    /// The owner's dependent children, those that have waited on a sibling's settlement:
    /// each in `state`, and together waiting on `subjects`, in which `${child.<key>}` names
    /// a child's Operation.
    fn dependents(
        &self,
        state: Option<crate::load::StateName>,
        subjects: Option<&[String]>,
    ) -> Result<(), String> {
        let (index, _, children) = self.children().map_err(|e| e.to_string())?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or("the owner's daemon is down")?;
        let siblings: Vec<WaitSubject> = children
            .values()
            .map(|id| WaitSubject::OperationSettled(*id))
            .collect();
        let mut problems = Vec::new();
        let mut waiting = Vec::new();
        let mut found = 0;
        for (key, id) in &children {
            let dependent = kernel.journal(*id).iter().any(|e| {
                matches!(&e.body, Body::Admitted(Admitted::Wait { subjects, .. })
                    if subjects.iter().any(|s| siblings.contains(s)))
            });
            if !dependent {
                continue;
            }
            found += 1;
            let record = kernel
                .operation(*id)
                .ok_or_else(|| format!("{key} cannot be read"))?;
            if let Some(want) = state
                && record.state.as_str() != want.as_str()
            {
                problems.push(format!(
                    "dependent child {key} is {}, want {want}",
                    record.state.as_str()
                ));
            }
            if let Some(w) = &record.waiting {
                waiting.extend(w.subjects.iter().map(|s| s.subject.to_string()));
            }
        }
        if found == 0 {
            return Err("the owner has no dependent children".into());
        }
        if let Some(subjects) = subjects {
            let mut want = Vec::new();
            for subject in subjects {
                want.push(substitute(subject, &children)?);
            }
            want.sort();
            waiting.sort();
            if want != waiting {
                problems.push(format!(
                    "dependent children wait on {waiting:?}, want {want:?}"
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// The Operation keyed `spec.key`: its state, the error code its result names, its
    /// restarts, and whether each resume failed the step still projected as running before
    /// anything else of it ran.
    fn operation_state(
        &self,
        spec: &crate::load::OperationStateExpect,
        restarts: Option<u32>,
        resumed_failed_first: Option<bool>,
    ) -> Result<(), String> {
        let (index, record) = self.one(&spec.key).map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        if record.state.as_str() != spec.state.as_str() {
            problems.push(format!(
                "{} is {}, want {}",
                spec.key,
                record.state.as_str(),
                spec.state
            ));
        }
        if let Some(reason) = &spec.reason {
            let code = record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| e.code.to_string());
            if code.as_deref() != Some(reason.as_str()) {
                problems.push(format!(
                    "{} ended with code {code:?}, want {reason}",
                    spec.key
                ));
            }
        }
        if let Some(want) = restarts
            && record.restarts.get() != want
        {
            problems.push(format!(
                "{} restarted {} times, want {want}",
                spec.key,
                record.restarts.get()
            ));
        }
        if let Some(want) = resumed_failed_first {
            let journal = self.nodes[index]
                .kernel
                .as_ref()
                .map(|k| k.journal(record.id).to_vec())
                .unwrap_or_default();
            let effects = self.nodes[index]
                .fake
                .ledger()
                .count(&sw_provider_fake::EffectFilter {
                    operation: Some(record.id),
                    action: None,
                });
            let got = resumes_failed_first(&journal) && effects == 0;
            if got != want {
                problems.push(format!(
                    "resumed_step_failed_before_anything_else_ran {got}, want {want}"
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// Evaluates one pass condition at the end of the run.
    pub fn pass(&self, check: &PassCheck) -> Result<(), String> {
        let number = |literal: &Literal| match literal {
            Literal::Number(n) => Ok(*n),
            Literal::Word(w) => Err(format!("{w} is not a number")),
        };
        let got = match &check.query {
            Query::ProviderEffects { action } => self
                .nodes
                .iter()
                .map(|n| {
                    n.ledger().count(&sw_provider_fake::EffectFilter {
                        operation: None,
                        action: Some(action.clone()),
                    }) as u64
                })
                .sum(),
            Query::ProviderReads => self.nodes.iter().map(|n| n.fake.reads()).sum(),
            Query::OperationsByKey { key } => self.by_key(key).len() as u64,
            Query::OperationsByCapability { capability } => (0..self.nodes.len())
                .flat_map(|i| self.entries(i))
                .filter(
                    |e| matches!(&e.body, Body::Accepted(a) if a.capability.as_str() == capability),
                )
                .count() as u64,
            Query::UnsentDrafts => self.clients.values().map(|c| c.drafts.len() as u64).sum(),
            Query::ConsumerReceived { name } => self.consumer(name).received.len() as u64,
            Query::ConsumerStale { name } => self.consumer(name).stale as u64,
            Query::JournalApplied { operation, key } => self.applied(operation, key)?,
            Query::JournalEntries { kind, operation } => {
                let (index, record) = self.one(operation).map_err(|e| e.to_string())?;
                self.nodes[index].kernel.as_ref().map_or(0, |k| {
                    k.journal(record.id)
                        .iter()
                        .filter(|e| e.kind() == *kind)
                        .count()
                }) as u64
            }
            Query::OperationState { key } => {
                let (_, record) = self.one(key).map_err(|e| e.to_string())?;
                let Literal::Word(want) = &check.literal else {
                    return Err("a state compares with a word".into());
                };
                return if record.state.as_str() == want {
                    Ok(())
                } else {
                    Err(format!("{key} is {}", record.state.as_str()))
                };
            }
            Query::LeaseHolder { kind } => {
                let kind: ResourceKind =
                    serde_json::from_value(serde_json::Value::String(kind.clone()))
                        .map_err(|_| format!("{kind} is not a Lease kind"))?;
                let Literal::Word(want) = &check.literal else {
                    return Err("a holder compares with a daemon".into());
                };
                for (i, held) in self.holders.iter().enumerate() {
                    let at = held.get(&kind).cloned().unwrap_or_default();
                    if at != [want.clone()] {
                        return Err(format!(
                            "after step {} {kind:?} Leases were held at {at:?}",
                            i + 1
                        ));
                    }
                }
                return Ok(());
            }
            Query::WorkspaceGeneration { workspace } => self.workspace_generation(workspace)?,
            Query::Owners { resource } => self.owners_of(resource).len() as u64,
            Query::ProviderTruthEffects { operation } => {
                let (index, record) = self.one(operation).map_err(|e| e.to_string())?;
                self.nodes[index]
                    .ledger()
                    .count(&sw_provider_fake::EffectFilter {
                        operation: Some(record.id),
                        action: None,
                    }) as u64
            }
        };
        let want = number(&check.literal)?;
        if check.comparison.holds(got, want) {
            Ok(())
        } else {
            Err(format!("{got}, want {:?} {want}", check.comparison))
        }
    }
}

/// `${child.<key>}` in `text` replaced by the child's Operation.
fn substitute(text: &str, children: &BTreeMap<String, OperationId>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${child.") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + "${child.".len()..];
        let end = tail
            .find('}')
            .ok_or_else(|| format!("{text:?} has an unclosed reference"))?;
        let key = &tail[..end];
        let id = children
            .get(key)
            .ok_or_else(|| format!("no child {key} for {text:?}"))?;
        out.push_str(&id.to_string());
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Whether a journal resumed at least once and, on every resume, nothing of the Operation
/// ran between the run its worker lost and the next `effect_begun`, and nothing ran after
/// the last before its result.
fn resumes_failed_first(journal: &[sw_kernel::Entry]) -> bool {
    let begun: Vec<usize> = journal
        .iter()
        .enumerate()
        .filter(|(_, e)| e.kind() == EntryKind::EffectBegun)
        .map(|(i, _)| i)
        .collect();
    let (Some(&first), Some(&last)) = (begun.first(), begun.last()) else {
        return false;
    };
    first != last
        && journal
            .get(last + 1)
            .is_some_and(|e| e.kind() == EntryKind::Result)
        && journal[first..=last]
            .iter()
            .all(|e| e.kind() == EntryKind::EffectBegun)
}

/// The invariant problems as lines, for a report.
pub fn lines(problems: &[Problem]) -> Vec<String> {
    problems.iter().map(ToString::to_string).collect()
}
