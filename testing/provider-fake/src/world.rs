//! The fake's world as a simulation outside the crate reaches it (K1 phase 5): the machines
//! the fake holds, its truth ledger, what each machine's guest has checked out, and each
//! machine's repositories as files. The machines family's lifecycle program and the workspace
//! family's checkout are the families' own traits, which no kind fills, so the harness that
//! stands the fake in for a host simulates them over this world. A [`World`] holds the fake's
//! lock, so one step of a simulation reads and changes the world at once, as the fake's own
//! calls do.
//!
//! The repositories are configured under the instance's `checkouts`: each machine's
//! repository as files at a revision, and the files now.

use std::collections::BTreeMap;
use std::sync::MutexGuard;

use serde::Deserialize;
use serde_json::Value;
use sw_compute::{
    Action, CaptureId, MachineState, OperationContext, ProviderError, ProviderRefusal, reason,
};

use crate::Fake;
use crate::state::{State, TrueEffect};

/// One repository of a machine as an instance's configuration lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TreeConfig {
    machine: String,
    repository: String,
    revision: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

/// One repository's files at its revision and now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    pub revision: String,
    /// The files at the revision.
    pub base: BTreeMap<String, Vec<u8>>,
    /// The files now.
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Each machine's repositories, by the machine's bare name and the repository's path.
#[derive(Debug, Default)]
pub(crate) struct Trees(BTreeMap<(String, String), Tree>);

impl Trees {
    pub(crate) fn add(&mut self, config: TreeConfig) {
        let files: BTreeMap<String, Vec<u8>> = config
            .files
            .into_iter()
            .map(|(p, c)| (p, c.into_bytes()))
            .collect();
        self.0.insert(
            (config.machine, config.repository),
            Tree {
                revision: config.revision,
                base: files.clone(),
                files,
            },
        );
    }
}

/// A machine's bare name: `fake/int-1` and `int-1` are one machine.
fn name_of(machine: &str) -> &str {
    machine.rsplit('/').next().unwrap_or(machine)
}

/// The fake's world, locked for one step of a simulation.
#[derive(Debug)]
pub struct World<'a>(MutexGuard<'a, State>);

impl Fake {
    /// The fake's world, locked until the [`World`] is dropped.
    pub fn world(&self) -> World<'_> {
        World(self.lock())
    }
}

impl World<'_> {
    /// Reads the clock.
    pub fn sync(&mut self) {
        self.0.sync();
    }

    /// The refusal every call answers while the instance's credentials are expired.
    pub fn credentials(&self, action: Action) -> Result<(), ProviderError> {
        self.0.credentials(action)
    }

    /// Whether the fake holds a capture, or one loaded back, that `capture` names: refused
    /// before any effect when it holds neither.
    pub fn restorable(&self, capture: &CaptureId) -> Result<(), ProviderError> {
        self.0.restorable(capture).map(|_| ())
    }

    /// Records a real effect of `action` on `machine` under `op`'s attempt in the truth
    /// ledger, at the fake's now.
    pub fn record(&mut self, op: &OperationContext, action: String, machine: &str) {
        let at = self.0.now;
        self.0.recorded(TrueEffect {
            attempt: op.attempt,
            capability: op.capability.clone(),
            action,
            resource: machine.to_owned(),
            at,
        });
    }

    /// Whether the fake holds a machine named `machine`.
    pub fn holds(&self, machine: &str) -> bool {
        self.0.resources.contains_key(machine)
    }

    /// Makes a running machine named `machine`, unless the fake holds one.
    pub fn make_running(&mut self, machine: &str) {
        self.make_running_with_metadata(machine, BTreeMap::new());
    }

    /// Makes a running machine named `machine` with `metadata`, unless the fake holds one.
    pub fn make_running_with_metadata(
        &mut self,
        machine: &str,
        metadata: BTreeMap<String, String>,
    ) {
        if !self.0.resources.contains_key(machine) {
            let mut resource = self.0.new_resource(machine, MachineState::Running);
            resource.metadata = metadata;
            self.0.resources.insert(machine.to_owned(), resource);
        }
    }

    /// Removes the machine named `machine`. Answers whether the fake held it.
    pub fn remove(&mut self, machine: &str) -> bool {
        self.0.resources.remove(machine).is_some()
    }

    /// What the instance's configuration says a machine's guest checks out, under
    /// `repositories`, when it says.
    pub fn repositories(&self) -> Option<Vec<Value>> {
        self.0.repositories.clone()
    }

    /// Records what the guest of the machine named `name` has checked out, which its facts
    /// read reports.
    pub fn check_out(&mut self, name: &str, repositories: Vec<Value>) {
        self.0.checkouts.insert(name.to_owned(), repositories);
    }

    /// The repository `repository` of a running `machine`, or the machine's state word when
    /// it is not running. A machine the fake does not hold, or a repository it has not, is
    /// refused.
    pub fn tree(
        &mut self,
        machine: &str,
        repository: &str,
    ) -> Result<Result<&mut Tree, String>, ProviderError> {
        let name = name_of(machine);
        let Some(resource) = self.0.resources.get(name) else {
            return Err(ProviderError::from(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("the fake lists no machine {machine}"),
            )));
        };
        if resource.state != MachineState::Running {
            return Ok(Err(resource.state.to_string()));
        }
        self.0
            .trees
            .0
            .get_mut(&(name.to_owned(), repository.to_owned()))
            .map(Ok)
            .ok_or_else(|| {
                ProviderError::from(ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("{machine} has no checkout of {repository}"),
                ))
            })
    }
}
