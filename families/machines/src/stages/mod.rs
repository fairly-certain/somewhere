//! staged guest provisioning as stages (kernel.md, Operation; rust-r2.md, commit 9;
//! provider-kinds.md, "What moves, where it goes, and what stays"; provisioning-on-verbs.md,
//! phase P2). The family's, not a kind's: no provider kind is told a stage, a lifecycle
//! request or a branch.
//!
//! A create, provision or refresh runs as a composite Operation with one child per
//! [`Stage`]. On an instance whose lifecycle runs over its compute verbs with a
//! [`GuestProfile`], the family drives every stage through `Executor::run`, `Allocator`,
//! `Lifecycle` and `Captures`.

pub mod bundle;
pub mod profile;

mod base;
mod companion;
mod credentials;
mod database;
pub(crate) mod guest_io;
mod provision_steps;
mod repositories;
mod runner;
mod services;

pub use profile::{GuestProfile, ProvisionFlow};
pub(crate) use runner::{lookup_stage, run_stage};

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sw_kernel_types::EffectFuture;

use sw_compute::{LookupContext, OperationContext, ProviderError, ReapAction};

/// One stage of a machine's lifecycle. Each is the child capability
/// `machine.stage.<stage>.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Create the machine, or copy the stored disk, and start it.
    Machine,
    /// Check the machine's inherited database copy.
    Database,
    /// Push the credential copies into a mount-less guest.
    Credentials,
    /// Install the verified Forge companion in the guest.
    Companion,
    /// Select the guest's repository branches, or move them to the default branch on
    /// refresh.
    Repositories,
    /// Check the private database copy and build the configured workspace services.
    Build,
    /// Activate the service units and record the provenance stamp.
    Stack,
    /// Run a guest's provisioning, which selects branches and starts the services in one
    /// script, and record the provenance stamp.
    Services,
    /// Refresh a base: the stored seed disk or the application base.
    Base,
}

impl Stage {
    /// Every stage.
    pub const ALL: [Stage; 9] = [
        Stage::Machine,
        Stage::Database,
        Stage::Credentials,
        Stage::Companion,
        Stage::Repositories,
        Stage::Build,
        Stage::Stack,
        Stage::Services,
        Stage::Base,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Machine => "machine",
            Stage::Database => "database",
            Stage::Credentials => "credentials",
            Stage::Companion => "companion",
            Stage::Repositories => "repositories",
            Stage::Build => "build",
            Stage::Stack => "stack",
            Stage::Services => "services",
            Stage::Base => "base",
        }
    }

    /// The child capability that runs the stage.
    pub fn capability(self) -> String {
        format!("machine.stage.{}.v1", self.as_str())
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A stage name no stage has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no lifecycle stage {0:?}")]
pub struct UnknownStage(pub String);

impl FromStr for Stage {
    type Err = UnknownStage;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Stage::ALL
            .into_iter()
            .find(|s| s.as_str() == text)
            .ok_or_else(|| UnknownStage(text.to_owned()))
    }
}

/// Which lifecycle a request runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleKind {
    Create,
    Provision,
    Refresh,
}

impl LifecycleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LifecycleKind::Create => "create",
            LifecycleKind::Provision => "provision",
            LifecycleKind::Refresh => "refresh",
        }
    }

    /// The past tense a result's `action` member names.
    pub fn done(self) -> &'static str {
        match self {
            LifecycleKind::Create => "created",
            LifecycleKind::Provision => "provisioned",
            LifecycleKind::Refresh => "refreshed",
        }
    }
}

/// One create, provision or refresh as a stage reads it: the machine by its bare name on
/// the instance, and the options the CLI takes. A steer may change `offline` between
/// stages; every other member names what the lifecycle holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleRequest {
    pub operation: LifecycleKind,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub offline: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_credentials: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_agent_credentials: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refresh_db: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resume: bool,
    /// Reinstall what the machine's base lacks before the ticket's own provisioning.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repair: bool,
    /// Optional absolute wall-clock lease expiry timestamp for ephemeral sandboxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<Timestamp>,
    /// Optional explicit TTL duration in seconds (`60..=2_592_000`), materialised canonically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// Optional TTL mode (`"sliding"` or `"fixed"`); requires `ttl_seconds`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_mode: Option<String>,
    /// Optional action when `lease_until` elapses (`stop` or `delete`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reap_action: Option<ReapAction>,
    /// Optional provider metadata tags attached on machine creation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// What one stage's run reports: whether the flow reached the stage on this machine, and
/// the lifecycle result members its part set, such as the repositories it selected or the
/// companion it installed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageReport {
    pub stage: Stage,
    pub ran: bool,
    #[serde(default)]
    pub result: Map<String, Value>,
}

/// A reconcilable stage's lookup by content: whether the effect it makes is already in
/// place. An absence names what was read, which is the proof the kernel needs to run the
/// stage again under the same attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "found", rename_all = "snake_case")]
pub enum StageLookup {
    /// The effect is in place; the report is what it reads back.
    InPlace { report: StageReport },
    /// The effect is not in place, as `read` shows.
    Absent { read: String },
}

/// What a deletion did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deleted {
    pub machine: String,
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credentials_removed: bool,
    /// Found gone by observation rather than by the deletion's own answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observed: bool,
}

/// A lifecycle program: runs machine lifecycles on an instance, with the plan, each stage,
/// the lookup of a reconcilable stage, and a machine's deletion with its lookup.
pub trait Provisioner: Send + Sync {
    /// The stages `request` runs, in order. Pure: the kernel calls it on its step loop.
    fn plan(&self, request: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError>;

    /// Runs one stage under its child Operation's attempt.
    fn run_stage<'a>(
        &'a self,
        op: &'a OperationContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>>;

    /// Whether the stage's effect is already in place, read without changing anything. A
    /// lookup carries no deadline, so the instance bounds it by its own read timeout.
    fn lookup_stage<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>>;

    /// Deletes `machine` once its destruction analysis finds no work to lose, or despite it
    /// with `force`.
    fn delete<'a>(
        &'a self,
        op: &'a OperationContext,
        machine: &'a str,
        force: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>>;

    /// Whether `machine` is gone: the lookup of a deletion.
    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_stage_reads_back_from_its_name() {
        for stage in Stage::ALL {
            assert_eq!(stage.as_str().parse::<Stage>(), Ok(stage));
            assert_eq!(
                stage.capability(),
                format!("machine.stage.{}.v1", stage.as_str())
            );
        }
        assert!("everything".parse::<Stage>().is_err());
    }

    #[test]
    fn a_request_reads_strictly_and_writes_only_what_it_sets() {
        let request: LifecycleRequest = serde_json::from_value(serde_json::json!({
            "operation": "provision", "machine": "int-9313", "branch": "INT-9313", "offline": true
        }))
        .expect("a request");
        assert_eq!(request.operation, LifecycleKind::Provision);
        assert_eq!(
            serde_json::to_value(&request).expect("encodes"),
            serde_json::json!({"operation": "provision", "machine": "int-9313", "branch": "INT-9313", "offline": true})
        );
        assert!(
            serde_json::from_value::<LifecycleRequest>(serde_json::json!({
                "operation": "provision", "machine": "m", "colour": "red"
            }))
            .is_err()
        );
    }
}
