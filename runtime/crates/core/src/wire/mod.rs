//! Strongly typed wire structs matching `runtime/internal/machined` JSON contracts 1:1.
//!
//! Runtime-free DTOs live in [`sw_runtime_wire`] and are re-exported here so
//! `sw-machined-*` callers share one definition with `sw-provider-firecracker`.
//! Only [`BootLogRecord`] (which uses `base64_bytes`) remains defined locally.

pub use sw_runtime_wire::{
    ApplicationBaseHead, ArtifactDescription, ArtifactFileRecord, ArtifactImportRecord,
    ArtifactReceipt, ArtifactRecord, BackingIdentity, BaseCampaignMember, BaseCampaignRecord,
    BaseGenerationRecord, BaseInspectionRecord, BaseProbeChallengeRecord, BaseProbeRecord,
    BasePublication, BasePublicationRequest, BaseVerificationBootRecord, BaseVerificationClone,
    BaseVerificationRecord, BaseVerificationReleaseRecord, BrokerChannelRecord,
    BuilderSealCaptureRecord, BuilderSealPreparationRecord, BuilderSealReservationRecord,
    BuilderStorageRecord, CaptureRequest, CaptureRestore, ChannelRequest, CleanRootRecord,
    CleanupRecord, CloneEcho, CloneRequest, DataVolumeRecord, DefineMachineRequest, DestroyRequest,
    DestructionReservationRecord, DiskGeneration, DiskGenerationLiveness, DiskGenerationRecord,
    ExitStatusRecord, GenerationClone, GenerationObject, GenerationRetirementRecord,
    GuestActivationBinding, GuestActivationReceipt, GuestIdentityBootRecord, GuestInstanceBinding,
    GuestInstanceIdentity, HostIdentityRecord, ImageTemplateRecord, LaunchAttempt, LaunchPage,
    LaunchProcess, LaunchReviewRecord, Machine, MachineCapture, MachineDestructionReceipt,
    MachineReceipt, MachineRetirement, MachineSpec, NetworkFirewallRecord, NetworkInventoryRecord,
    NetworkLeaseRecord, NetworkRequest, NetworkResolverObservation, NetworkResolverPlan,
    NetworkResolverRecord, NetworkServiceObservation, NetworkServicesRecord, NetworkTopologyRecord,
    Observation, Observations, PersistentStorageRecord, PersistentVolumeRecord, Progress,
    PublicBaseBuildRecord, PublicBaseDataRecord, PublicationCloneRequest, RestoreRequest,
    ResumeRecord, RetireRequest, RootCheckpointRecord, RootDiskRecord, RootRestoreRecord,
    SourceMachine, SourceSpec, StartRequest, Status, StopReceipt, StopRequest,
    StorageCleanupObject, StorageLayoutMemberRecord, StorageLayoutRecord, StoragePoolRecord,
    StorageRequest, SuspensionRecord, VmmStatusRecord, VolumeCheckpoint, VolumeCloneOriginRecord,
    base, machine, null_as_default, ops, storage,
};

use serde::{Deserialize, Serialize};

/// Base64 serde adapter matching Go's `encoding/json` representation of `[]byte`.
pub mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(Vec::new()),
            Some(text) if text.is_empty() => Ok(Vec::new()),
            Some(text) => STANDARD.decode(text).map_err(serde::de::Error::custom),
        }
    }
}

/// Private boot log capture (`machined.BootLog`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootLogRecord {
    pub attempt_id: String,
    pub machine_id: String,
    pub available: bool,
    pub limit_bytes: i64,
    pub truncated: bool,
    pub capture_state: String,
    #[serde(default, with = "base64_bytes")]
    pub data: Vec<u8>,
}
