//! `sw-machined`'s private protocol as this kind reads it.
//!
//! All shared HTTP wire DTOs are imported directly from [`sw_runtime_wire`] so the
//! provider and runtime cannot drift on field names, optionality, or types. This
//! module retains only Firecracker-local capability policy and helper methods.

use jiff::Timestamp;
use serde::Deserialize;

pub use sw_runtime_wire::{
    ApplicationBaseHead, BasePublication, CaptureRequest, CaptureRestore, ChannelRequest,
    CloneEcho, CloneRequest, DestroyRequest, DiskGeneration, GenerationClone, LaunchAttempt,
    LaunchPage, LaunchProcess, Machine, MachineCapture, MachineDestructionReceipt,
    MachineRetirement, MachineSpec, Observation, Observations, PROTOCOL_HEADER,
    PROTOCOL_VERSION as PROTOCOL, Progress, PublicationCloneRequest, RestoreRequest, RetireRequest,
    SourceMachine, SourceSpec, StartRequest, Status, StopReceipt, StopRequest,
};

/// The runtime capabilities this kind calls: observations and the generation clones'
/// records for inventory, the cold machine lifecycle for start and stop, and the paged
/// launch history for the reconcile read.
pub const NEEDED: &[&str] = &[
    "machine-observations",
    "complete-generation-clones",
    "cold-machine-lifecycle",
    "paged-launch-history",
];

/// The runtime capabilities the kind's captures call besides [`NEEDED`]: the capture owner
/// and generation retirement, which a capture's retire is (`docs/runtime/recovery/machine-captures.md`).
pub const CAPTURES: &[&str] = &["machine-captures", "disk-generation-retirement"];

/// The runtime capability whose host side reaches a machine's broker channel (F181).
pub const BROKER_CHANNELS: &str = "broker-channels";

/// The purpose a clone of a disk generation names, a ticket machine's included.
pub const GENERATION_CLONE: &str = "generation-clone";

/// Where a generation clone's creation stands. The runtime moves a clone forward through
/// these stages and keeps it at `ready` once it booted, took its identity and stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloneStage {
    Preparing,
    IdentityPreparing,
    IdentityReboot,
    Activating,
    Stopping,
    Ready,
    /// Any unrecognised stage string reported by a newer or corrupted runtime response.
    /// Callers must fail closed and never treat `Unknown` as absent or retryable.
    #[serde(other)]
    Unknown,
}

impl CloneStage {
    /// Parses the wire `stage` string into a [`CloneStage`], mapping unrecognised values
    /// to [`CloneStage::Unknown`] so callers fail closed.
    pub fn parse(stage: &str) -> Self {
        match stage {
            "preparing" => Self::Preparing,
            "identity-preparing" => Self::IdentityPreparing,
            "identity-reboot" => Self::IdentityReboot,
            "activating" => Self::Activating,
            "stopping" => Self::Stopping,
            "ready" => Self::Ready,
            _ => Self::Unknown,
        }
    }

    /// Returns `true` only for the five known in-progress clone stages (never `Ready` or `Unknown`).
    pub fn is_unfinished(self) -> bool {
        matches!(
            self,
            Self::Preparing
                | Self::IdentityPreparing
                | Self::IdentityReboot
                | Self::Activating
                | Self::Stopping
        )
    }
}

const _: () = assert!(
    sw_compute::file_transfer::MAX_TRANSFER_CHUNK_BYTES
        >= sw_guest_protocol::wire::fs_transfer::MAX_GUEST_TRANSFER_CHUNK as u64
);

/// Firecracker-local capability checks on [`Status`].
pub trait StatusExt {
    /// The capabilities this kind needs that the runtime does not serve.
    fn missing(&self) -> Vec<&'static str>;
    /// The capture capabilities the runtime does not serve, with its registry identity
    /// when it does serve them all.
    fn captures(&self) -> Result<&str, Vec<&'static str>>;
    /// Whether the runtime binds a machine's broker channel to its guest (F181).
    fn brokers(&self) -> bool;
}

impl StatusExt for Status {
    fn missing(&self) -> Vec<&'static str> {
        self.missing_capabilities(NEEDED)
    }

    fn captures(&self) -> Result<&str, Vec<&'static str>> {
        let missing = self.missing_capabilities(CAPTURES);
        match (&self.registry_id, missing.is_empty()) {
            (Some(id), true) => Ok(id),
            (None, true) => Err(vec!["registry_id"]),
            _ => Err(missing),
        }
    }

    fn brokers(&self) -> bool {
        self.has_capability(BROKER_CHANNELS)
    }
}

/// Firecracker-local timestamp policy on [`Observation`].
pub trait ObservationExt {
    /// The newest instant the runtime recorded a change of this machine: its definition,
    /// its launch journal, a suspension, a resume, or a capture restore.
    fn changed_at(&self) -> Timestamp;
}

impl ObservationExt for Observation {
    fn changed_at(&self) -> Timestamp {
        [
            Some(self.machine.created_at),
            self.attempt_started_at,
            self.journal_updated_at,
            self.suspension.as_ref().map(|s| s.updated_at),
            self.resume.as_ref().map(|r| r.updated_at),
            self.capture_restore.as_ref().map(|r| r.updated_at),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(self.machine.created_at)
    }
}

/// Firecracker-local provenance and settlement policy on [`GenerationClone`].
pub trait GenerationCloneExt {
    /// The publication the clone was made from, none unless the record names one.
    fn publication(&self) -> Option<&str>;
    /// The clone's stage parsed into [`CloneStage`]; unrecognised strings map to
    /// [`CloneStage::Unknown`].
    fn clone_stage(&self) -> CloneStage;
    /// Whether the clone record is at rest (either `ready` or failed with an `error_code`)
    /// and will not advance on its own without a new clone request.
    fn is_settled(&self) -> bool;
}

impl GenerationCloneExt for GenerationClone {
    fn publication(&self) -> Option<&str> {
        self.publication_id.as_deref().filter(|p| !p.is_empty())
    }

    fn clone_stage(&self) -> CloneStage {
        CloneStage::parse(&self.stage)
    }

    fn is_settled(&self) -> bool {
        self.clone_stage() == CloneStage::Ready
            || self
                .error_code
                .as_deref()
                .is_some_and(|code| !code.is_empty())
    }
}

/// Any refusal the runtime answers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub step: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrecognised_clone_stage_parses_and_deserialises_as_unknown() {
        for raw in ["", "future-stage", "ready-ish", "READY"] {
            assert_eq!(CloneStage::parse(raw), CloneStage::Unknown, "raw={raw:?}");
            let de: CloneStage = serde_json::from_str(&format!("\"{raw}\"")).expect("deserialise");
            assert_eq!(de, CloneStage::Unknown, "serde raw={raw:?}");
        }
        assert_eq!(CloneStage::parse("preparing"), CloneStage::Preparing);
        assert_eq!(
            CloneStage::parse("identity-preparing"),
            CloneStage::IdentityPreparing
        );
        assert_eq!(
            CloneStage::parse("identity-reboot"),
            CloneStage::IdentityReboot
        );
        assert_eq!(CloneStage::parse("activating"), CloneStage::Activating);
        assert_eq!(CloneStage::parse("stopping"), CloneStage::Stopping);
        assert_eq!(CloneStage::parse("ready"), CloneStage::Ready);
    }
}
