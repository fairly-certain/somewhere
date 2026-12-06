//! One Apple instance: the machines `container machine ls` lists, and their cold start and
//! stop through the container tools.
//!
//! The tools keep no request key, so the instance cannot ask them which attempt did what.
//! The machine's listed state is the evidence: a start's reconcile read finds the machine
//! running or stopped, as a stop's does, and the kernel runs an attempt whose work is
//! absent again under the same attempt. Asking again is safe, because a start of a running
//! machine and a stop of a stopped one change nothing. The instance remembers in memory the
//! attempts it asked for, so the same attempt asked again in this process is answered as a
//! repeat; after a restart the listing alone answers.
//!
//! - **Start.** `container machine run -t -- true` under `script`, which boots the machine
//!   and gives a first boot's user setup its terminal, then a probe after half a second,
//!   because a boot can answer while the machine stops at once, then the listing. A boot that
//!   meets a runtime helper still holding the machine's hostname clears the machine's
//!   orphaned helpers once and boots again; any other failed boot is tried again, three boots
//!   in all.
//! - **Stop.** `container machine stop`, then the runtime helpers are given 15 s to exit, so
//!   the next start does not meet the hostname they hold. A helper left behind by a machine
//!   the tools list as stopped is an orphan and gets SIGTERM.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{
    Action, CoverageScope, InstanceId, Inventory, InventoryPage, InventoryQuery, Lifecycle,
    LifecycleAction, LookupContext, MachineState, OperationContext, PageCoverage, Platform,
    ProviderError, ProviderRefusal, Resource, ResourceGeneration, ResourceId, TransitionReceipt,
    TransitionRequest, reason,
};
use sw_kernel_types::{
    CoverageStatus, Disposition, EffectFuture, Observation as KernelObservation, Reason,
};

use crate::tools::{Machine, ToolError, Tools};

/// How many boots a start tries.
const BOOTS: u32 = 3;
/// How long a boot that answered settles before its probe.
const SETTLE: SignedDuration = SignedDuration::from_millis(500);
/// How often a wait for runtime helpers lists them, and how long it waits after a stop and
/// after SIGTERM.
const HELPER_POLL: SignedDuration = SignedDuration::from_millis(250);
const HELPER_STOP_WAIT: SignedDuration = SignedDuration::from_secs(15);
const HELPER_KILL_WAIT: SignedDuration = SignedDuration::from_secs(10);
/// How many attempts the instance remembers asking for.
const REMEMBERED: usize = 1024;

/// A machine's Generation: the milliseconds of its creation, so a machine created again
/// under the same name reads a later one. The tools record no later change.
pub fn generation(machine: &Machine) -> ResourceGeneration {
    ResourceGeneration(
        machine
            .created_date
            .and_then(|t| u64::try_from(t.as_millisecond()).ok())
            .unwrap_or(0),
    )
}

/// The lifecycle actions the kind takes on the machine `name`: a cold start and a stop,
/// and neither on a machine the instance reserves, such as the published base.
pub fn actions(name: &str, reserved: &BTreeSet<String>) -> BTreeSet<LifecycleAction> {
    if reserved.contains(name) {
        BTreeSet::new()
    } else {
        LifecycleAction::both()
    }
}

/// A listed machine as a resource of an instance that reserves `reserved`. Every Apple
/// guest is arm64 Linux.
pub fn resource(machine: &Machine, reserved: &BTreeSet<String>) -> Resource {
    Resource {
        id: ResourceId(format!("res_apple_{}", machine.id)),
        name: machine.id.clone(),
        external_id: Some(machine.id.clone()),
        generation: generation(machine),
        state: machine.state(),
        platform: Platform {
            os: "linux".into(),
            arch: "arm64".into(),
        },
        memory_mib: machine
            .memory
            .and_then(|bytes| u32::try_from(bytes >> 20).ok()),
        actions: actions(&machine.id, reserved),
        idle_since: None,
        provenance: None,
        channel: None,
        address: machine.ip_address.clone(),
        metadata: Default::default(),
    }
}

/// The instance.
pub(crate) struct Apple {
    pub(crate) id: InstanceId,
    pub(crate) tools: Tools,
    /// Machines the instance never starts or stops: the published base is a stopped disk.
    pub(crate) reserved: BTreeSet<String>,
    /// The pinned OCI image machines are created from when no stored seed is used.
    pub(crate) image: Option<String>,
    /// Default vCPUs passed to `container machine create`.
    pub(crate) cpus: Option<u32>,
    /// Maximum memory allowed per machine.
    pub(crate) max_memory_mib: Option<u32>,
    /// Guest username, used to verify stored seed compatibility.
    pub(crate) user: Option<String>,
    /// Host home directory holding `Library/Application Support/com.apple.container/...`.
    pub(crate) home: Option<std::path::PathBuf>,
    /// Directory holding published seed disks (`<seeds_dir>/<seed>/current`).
    pub(crate) seeds_dir: Option<std::path::PathBuf>,
    /// The attempts this process asked the tools for, by Operation and action, mapping to target name.
    pub(crate) asked: Mutex<BTreeMap<String, String>>,
}

impl std::fmt::Debug for Apple {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Apple")
            .field("id", &self.id)
            .field("tools", &self.tools)
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

/// The transitions the kind makes. Each leaves a machine in one listed state and begins
/// from the other, so where a machine stands against an attempt is read from its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transition {
    Start,
    Stop,
}

/// Where a listed machine stands against a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// In the state the transition leaves it in.
    Done,
    /// In the state the transition begins from.
    NotBegun,
    /// In neither, such as a state the tools add later.
    Neither,
}

impl Transition {
    /// The transition a lifecycle action names.
    fn of(action: LifecycleAction) -> Self {
        match action {
            LifecycleAction::Start => Transition::Start,
            LifecycleAction::Stop => Transition::Stop,
        }
    }

    fn action(self) -> Action {
        self.lifecycle().action()
    }

    fn lifecycle(self) -> LifecycleAction {
        match self {
            Transition::Start => LifecycleAction::Start,
            Transition::Stop => LifecycleAction::Stop,
        }
    }

    fn standing(self, state: &MachineState) -> Standing {
        match (self, state) {
            (Transition::Start, MachineState::Running)
            | (Transition::Stop, MachineState::Stopped) => Standing::Done,
            (Transition::Start, MachineState::Stopped)
            | (Transition::Stop, MachineState::Running) => Standing::NotBegun,
            (
                _,
                MachineState::Paused { .. }
                | MachineState::Moving { .. }
                | MachineState::Broken { .. },
            ) => Standing::Neither,
        }
    }
}

/// A start's one recovery from a runtime helper still holding the machine's hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Orphans {
    /// No boot has met a held hostname yet.
    Untried,
    /// The orphaned helpers were ended, and the boot that met them is not counted.
    Cleared,
    /// A boot met a held hostname and no orphan could be ended; later boots count as
    /// failures.
    NoneEnded,
}

/// What a stop's wait for the machine's runtime helpers came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Helpers {
    /// They exited on their own.
    Exited,
    /// They outlived the wait and were ended with SIGTERM.
    Ended,
    /// These outlived SIGTERM too; the next start clears them if they hold the hostname.
    Left(Vec<u32>),
    /// They could not be listed.
    Unread(String),
}

impl Helpers {
    fn native(&self) -> Value {
        match self {
            Helpers::Exited => json!({"helpers": "exited"}),
            Helpers::Ended => json!({"helpers": "ended"}),
            Helpers::Left(pids) => json!({"helpers": "left", "helpers_left": pids}),
            Helpers::Unread(why) => json!({"helpers": "unread", "detail": why}),
        }
    }
}

/// A failure before any effect: nothing ran.
pub(crate) fn before(action: &Action, error: ToolError) -> ProviderError {
    match error {
        ToolError::Deadline { .. }
        | ToolError::Unanswered {
            source: sw_compute::ProcessError::Timeout { .. },
            ..
        } => ProviderError::refused(
            reason::SW_PROVIDER_TIMEOUT,
            action.clone(),
            error.to_string(),
        ),
        other => ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: other.to_string(),
        },
    }
}

pub(crate) fn refuse(action: &Action, reason: Reason, name: &str, why: String) -> ProviderError {
    ProviderRefusal::new(reason, why)
        .action(action.clone())
        .resource(name)
        .into()
}

impl Apple {
    pub(crate) fn resource(&self, machine: &Machine) -> Resource {
        let mut resource = resource(machine, &self.reserved);
        if let Some(seed) = self
            .home
            .as_deref()
            .and_then(|home| crate::seeds::copied_seed(home, &machine.id))
        {
            resource.metadata.insert("sw.seed.source".into(), seed.seed);
            resource
                .metadata
                .insert("sw.seed.version".into(), seed.version);
        }
        resource
    }

    pub(crate) fn key(op: &OperationContext, action: &Action) -> String {
        format!("{}:{action}", op.attempt.operation)
    }

    pub(crate) fn asked(&self, key: &str) -> Option<String> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    pub(crate) fn remember(&self, key: String, name: String) {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.insert(key, name);
        while asked.len() > REMEMBERED {
            asked.pop_first();
        }
    }

    /// The machine named `name`, as the tools list it now.
    pub(crate) async fn find(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<Machine>, ToolError> {
        Ok(self
            .tools
            .list(deadline)
            .await?
            .into_iter()
            .find(|m| m.id == name))
    }

    pub(crate) fn observation(&self, native: Value) -> KernelObservation {
        KernelObservation {
            provider: self.id.to_string(),
            native,
        }
    }

    /// The effect's failure after it may have begun.
    pub(crate) fn unknown(
        op: &OperationContext,
        action: &Action,
        cause: impl ToString,
    ) -> ProviderError {
        ProviderError::OutcomeUnknown {
            action: action.clone(),
            operation: op.attempt.operation,
            cause: cause.to_string(),
        }
    }

    async fn transit(
        &self,
        op: &OperationContext,
        request: TransitionRequest,
    ) -> Result<TransitionReceipt, ProviderError> {
        let transition = Transition::of(request.action);
        let action = transition.action();
        let name = request.resource.as_str();
        if !actions(name, &self.reserved).contains(&transition.lifecycle()) {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "{name} is the published base, a stopped disk; create a ticket machine, or use sw exec {name} for a disposable inspection copy"
                ),
            )
            .action(action)
            .resource(name)
            .constraint(format!("reserved: {name}"))
            .into());
        }
        let deadline = op.deadline;
        if deadline.is_some_and(|d| self.tools.now() >= d) {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TIMEOUT,
                action,
                "the deadline passed before the tools were asked",
            ));
        }
        let Some(found) = self
            .find(name, deadline)
            .await
            .map_err(|e| before(&action, e))?
        else {
            return Err(refuse(
                &action,
                reason::SW_PROVIDER_TARGET_ABSENT,
                name,
                format!("{} lists no machine {name}", self.id),
            ));
        };
        let current = generation(&found);
        if let Some(read) = request.generation
            && read != current
        {
            return Err(refuse(
                &action,
                reason::SW_PROVIDER_TARGET_CHANGED,
                name,
                format!("{name} is at Generation {current}, not the {read} the request read"),
            ));
        }
        let key = Self::key(op, &action);
        if transition.standing(&found.state()) == Standing::Done {
            return Ok(TransitionReceipt {
                action: transition.lifecycle(),
                repeated: self.asked(&key).as_deref() == Some(name),
                changed: false,
                native: json!({"machine": name, "already": found.state().to_string()}),
                resource: self.resource(&found),
            });
        }
        self.remember(key, name.to_owned());
        let native = match transition {
            Transition::Start => self.boot(op, name).await?,
            Transition::Stop => self.halt(op, name).await?,
        };
        let after = self
            .find(name, deadline)
            .await
            .map_err(|e| {
                Self::unknown(
                    op,
                    &action,
                    format!("the {action} answered and the listing after it failed: {e}"),
                )
            })?
            .ok_or_else(|| {
                Self::unknown(
                    op,
                    &action,
                    format!("{} no longer lists {name} after the {action}", self.id),
                )
            })?;
        Ok(TransitionReceipt {
            action: transition.lifecycle(),
            resource: self.resource(&after),
            changed: true,
            repeated: false,
            native,
        })
    }

    /// Boots `name` until the listing shows it running, at most [`BOOTS`] times.
    async fn boot(&self, op: &OperationContext, name: &str) -> Result<Value, ProviderError> {
        let action = Action::START;
        let deadline = op.deadline;
        let mut orphans = Orphans::Untried;
        let mut last = String::new();
        let mut boots = 0;
        let done = |boots: u32, orphans: Orphans| json!({"machine": name, "boots": boots, "cleared_helpers": orphans == Orphans::Cleared});
        while boots < BOOTS {
            boots += 1;
            let booted = match self.tools.boot(name, deadline).await {
                Ok(()) => {
                    self.tools.pause(SETTLE).await;
                    self.tools.probe(name, deadline).await
                }
                Err(e) => Err(e),
            };
            match booted {
                Ok(()) => match self.find(name, deadline).await {
                    Ok(Some(m)) if m.state() == MachineState::Running => {
                        return Ok(done(boots, orphans));
                    }
                    Ok(listed) => {
                        last = format!(
                            "the machine is {} after its probe",
                            listed
                                .map_or_else(|| "not listed".to_owned(), |m| m.state().to_string())
                        );
                    }
                    Err(e) => return Err(Self::unknown(op, &action, e)),
                },
                Err(e) if e.ambiguous() => return Err(Self::unknown(op, &action, e)),
                Err(e) if e.not_found() => {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        name,
                        e.to_string(),
                    ));
                }
                Err(e) if e.hostname_held() && orphans == Orphans::Untried => {
                    // An orphaned runtime helper still holds the hostname: end it once and
                    // boot again without counting this boot.
                    last = e.to_string();
                    let ended = self
                        .clear_orphans(name, deadline)
                        .await
                        .map_err(|clear| Self::unknown(op, &action, clear))?;
                    if ended {
                        orphans = Orphans::Cleared;
                        boots -= 1;
                        continue;
                    }
                    orphans = Orphans::NoneEnded;
                }
                Err(e) => last = e.to_string(),
            }
            if boots < BOOTS {
                self.tools
                    .pause(SignedDuration::from_millis(300 * i64::from(boots)))
                    .await;
            }
        }
        // Every boot failed. A machine the listing shows running came up after all;
        // one at rest was not changed, so nothing ran to any effect.
        match self.find(name, deadline).await {
            Ok(Some(m)) if m.state() == MachineState::Running => Ok(done(boots, orphans)),
            Ok(_) => {
                let recorded_image = self
                    .home
                    .as_deref()
                    .and_then(|home| crate::seeds::machine_image(home, name));
                let image = recorded_image.as_deref().or(self.image.as_deref());
                Err(refuse(
                    &action,
                    reason::SW_PROVIDER_FAILED,
                    name,
                    crate::host::boot_failure_message(name, boots, &last, image),
                ))
            }
            Err(e) => Err(Self::unknown(op, &action, e)),
        }
    }

    /// Stops `name` and waits for its runtime helpers to exit.
    async fn halt(&self, op: &OperationContext, name: &str) -> Result<Value, ProviderError> {
        let action = Action::STOP;
        let deadline = op.deadline;
        match self.tools.stop(name, deadline).await {
            Ok(()) => {}
            Err(e) if e.ambiguous() => return Err(Self::unknown(op, &action, e)),
            Err(e) if e.not_found() => {
                return Err(refuse(
                    &action,
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    name,
                    e.to_string(),
                ));
            }
            Err(e) => match self.find(name, deadline).await {
                Ok(Some(m)) if m.state() == MachineState::Stopped => {}
                Ok(_) => {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_FAILED,
                        name,
                        e.to_string(),
                    ));
                }
                Err(read) => return Err(Self::unknown(op, &action, read)),
            },
        }
        // The machine is stopped. Its helpers outliving it is reported, never a failure of
        // the stop: the next start clears an orphan that still holds the hostname.
        let helpers = match self.wait_helpers(name, HELPER_STOP_WAIT, deadline).await {
            Ok(left) if left.is_empty() => Helpers::Exited,
            Ok(_) => match self.clear_orphans(name, deadline).await {
                Ok(true) => Helpers::Ended,
                Ok(false) => match self.tools.helpers(name, deadline).await {
                    Ok(left) => Helpers::Left(left),
                    Err(e) => Helpers::Unread(e.to_string()),
                },
                Err(e) => Helpers::Unread(e.to_string()),
            },
            Err(e) => Helpers::Unread(e.to_string()),
        };
        let mut native = helpers.native();
        native["machine"] = json!(name);
        Ok(native)
    }

    /// Lists `name`'s runtime helpers until none is left, `wait` has passed or the deadline
    /// has, and answers those left.
    async fn wait_helpers(
        &self,
        name: &str,
        wait: SignedDuration,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<u32>, ToolError> {
        let until = self.tools.now().checked_add(wait).ok();
        loop {
            let left = self.tools.helpers(name, deadline).await?;
            let now = self.tools.now();
            if left.is_empty()
                || until.is_none_or(|u| now >= u)
                || deadline.is_some_and(|d| now >= d)
            {
                return Ok(left);
            }
            self.tools.pause(HELPER_POLL).await;
        }
    }

    /// Ends the runtime helpers of a machine the tools list as not running, and answers
    /// whether it ended any. It never touches the helper of a running machine.
    async fn clear_orphans(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<bool, ToolError> {
        if self
            .find(name, deadline)
            .await?
            .is_some_and(|m| m.state() == MachineState::Running)
        {
            return Ok(false);
        }
        let pids = self.tools.helpers(name, deadline).await?;
        if pids.is_empty() {
            return Ok(false);
        }
        // A helper may exit between the listing and the signal; the wait is the check.
        let _ = self.tools.terminate(&pids, deadline).await;
        Ok(self
            .wait_helpers(name, HELPER_KILL_WAIT, deadline)
            .await?
            .is_empty())
    }

    async fn reconciled(
        &self,
        _at: &LookupContext,
        request: &TransitionRequest,
    ) -> Result<Disposition, ProviderError> {
        let name = request.resource.as_str();
        // A lookup is a new read after the effect, bounded by the tools' own timeout. Its
        // context carries no deadline (F146).
        let found = self
            .find(name, None)
            .await
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: e.to_string(),
            })?;
        let Some(found) = found else {
            return Ok(Disposition::Unknown {
                observation: self.observation(json!({"machine": name, "listed": false})),
            });
        };
        let state = found.state();
        let at = self.tools.now();
        let observation =
            self.observation(json!({"machine": name, "state": state.to_string(), "at": at}));
        let transition = Transition::of(request.action);
        Ok(match transition.standing(&state) {
            Standing::Done => {
                let receipt = TransitionReceipt {
                    action: transition.lifecycle(),
                    resource: self.resource(&found),
                    changed: true,
                    repeated: true,
                    native: observation.native.clone(),
                };
                Disposition::Completed {
                    outcome: receipt.receipt(&self.id),
                    observation,
                }
            }
            // The tools keep no key, so the machine's state is the proof: it is where the
            // attempt begins, and asking again under the same attempt finishes it.
            Standing::NotBegun => Disposition::absent_from_state(
                observation,
                format!("{} listed {name} {state} at {at}", self.id),
            ),
            Standing::Neither => Disposition::Unknown { observation },
        })
    }
}

impl Inventory for Apple {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            let listed = match self.tools.list(None).await {
                Ok(listed) => listed,
                Err(e) => {
                    return Ok(InventoryPage {
                        resources: Vec::new(),
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Unavailable,
                            complete: false,
                            detail: Some(e.to_string()),
                        }],
                        ..InventoryPage::default()
                    });
                }
            };
            let mut resources: Vec<Resource> = listed
                .iter()
                .filter(|m| query.names.is_empty() || query.names.contains(&m.id))
                .map(|m| self.resource(m))
                .collect();
            resources.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(InventoryPage {
                resources,
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                ..InventoryPage::default()
            })
        })
    }
}

impl Lifecycle for Apple {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        Box::pin(self.transit(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.reconciled(at, request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transition_reads_where_a_machine_stands_from_its_state() {
        let other = crate::tools::state("Booting");
        assert_eq!(
            other,
            MachineState::Moving {
                native: "booting".into()
            }
        );
        for (transition, done, not_begun) in [
            (
                Transition::Start,
                MachineState::Running,
                MachineState::Stopped,
            ),
            (
                Transition::Stop,
                MachineState::Stopped,
                MachineState::Running,
            ),
        ] {
            assert_eq!(transition.standing(&done), Standing::Done);
            assert_eq!(transition.standing(&not_begun), Standing::NotBegun);
            assert_eq!(transition.standing(&other), Standing::Neither);
            assert_eq!(Transition::of(transition.lifecycle()), transition);
        }
        assert_eq!(crate::tools::state("").to_string(), "unknown");
        assert_eq!(crate::tools::state("Running"), MachineState::Running);
    }
}
