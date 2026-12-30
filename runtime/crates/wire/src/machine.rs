//! Machine definition, launch, observation, clone, and capture wire structs.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ops::{GuestInstanceIdentity, MachineRetirement};
use super::storage::{DataVolumeRecord, DiskGenerationRecord, RootDiskRecord, StorageLayoutRecord};
use super::{CleanRootRecord, LaunchReviewRecord, VolumeCloneOriginRecord};

/// Machine spec (`machined.MachineSpec`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_identity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    pub name: String,
    #[serde(default)]
    pub cpus: u32,
    #[serde(default)]
    pub memory_mib: u32,
    #[serde(default)]
    pub disk_gib: u32,
    #[serde(default)]
    pub image_sha256: String,
    #[serde(default)]
    pub kernel_sha256: String,
    #[serde(default)]
    pub vmm_sha256: String,
}

/// Request body for `POST /v1/machines`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefineMachineRequest {
    pub request_id: String,
    pub spec: MachineSpec,
}

/// Machine definition (`machined.Machine`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub id: String,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub owner_uid: u32,
    pub created_at: Timestamp,
    #[serde(default)]
    pub state: String,
    pub spec: MachineSpec,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_user: Option<String>,
    #[serde(default)]
    pub guest_protocol: i32,
    #[serde(default)]
    pub runtime_version: String,
    #[serde(default)]
    pub kernel_release: String,
    #[serde(default)]
    pub vsock_cid: u32,
    #[serde(default)]
    pub mac: String,
}

/// Receipt returned from `POST /v1/machines` (`machined.MachineReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineReceipt {
    pub machine: Machine,
    pub already_present: bool,
}

/// Process observation inside `LaunchAttempt` (`machined.LaunchObservation`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchProcess {
    #[serde(default)]
    pub control_ready: bool,
    #[serde(default)]
    pub inactive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_protocol: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_current_bytes: Option<u64>,
}

/// One launch attempt (`machined.LaunchAttempt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchAttempt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_generation_id: Option<String>,
    pub id: String,
    pub machine_id: String,
    pub request_id: String,
    pub actor_uid: u32,
    #[serde(default)]
    pub mode: String,
    pub stage: String,
    pub desired: String,
    #[serde(default)]
    pub host_boot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<LaunchReviewRecord>,
    #[serde(default)]
    pub process: LaunchProcess,
    #[serde(default)]
    pub forced_stop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_actor_uid: Option<u32>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl LaunchAttempt {
    /// Returns true if the guest booted during this attempt.
    pub fn booted(&self) -> bool {
        self.process
            .guest_boot_id
            .as_deref()
            .is_some_and(|id| !id.is_empty())
    }
}

/// Paged launch history response (`GET /v1/launches/page`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPage {
    #[serde(deserialize_with = "crate::null_as_default")]
    pub attempts: Vec<LaunchAttempt>,
    pub through: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// Operation progress summary inside `Observation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    pub id: String,
    pub stage: String,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_physical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_objects: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_launches: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_launches: Option<i32>,
}

/// One machine observation (`machined.MachineObservation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub machine: Machine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk: Option<RootDiskRecord>,
    pub state: String,
    pub desired: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_started_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_updated_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default)]
    pub control_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_version: Option<String>,
    #[serde(default)]
    pub memory_limit_bytes: u64,
    #[serde(default)]
    pub journal_reservation_bytes: u64,
    #[serde(default)]
    pub snapshot_reservation_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_current_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<MachineRetirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_cleanup: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_cleanup: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_cleanup: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_cleanup: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_retirement: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destruction_reservation: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_restore: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_checkpoint: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_restore: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_restore: Option<Value>,
}

/// Response payload for `GET /v1/observations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observations {
    pub started_at: Timestamp,
    pub completed_at: Timestamp,
    #[serde(deserialize_with = "crate::null_as_default")]
    pub machines: Vec<Observation>,
}

/// Request echo nested inside `GenerationClone` (`machined.GenerationCloneRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneEcho {
    pub request_id: String,
    #[serde(default)]
    pub generation_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub cpus: u32,
    #[serde(default)]
    pub memory_mib: u32,
}

/// Minimal source machine wrapper for generation clone records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpec {
    #[serde(default)]
    pub image_sha256: String,
}

/// Minimal source machine wrapper for generation clone records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMachine {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub spec: SourceSpec,
}

/// Disk generation reference inside `GenerationClone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskGeneration {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<String>,
    #[serde(default)]
    pub machine: SourceMachine,
}

/// One generation clone record (`machined.GenerationClone`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationClone {
    pub id: String,
    #[serde(default)]
    pub actor_uid: u32,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_filesystems: Vec<CleanRootRecord>,
    #[serde(
        default,
        deserialize_with = "crate::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub filesystems: Vec<CleanRootRecord>,
    #[serde(
        default,
        deserialize_with = "crate::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub volume_ids: Vec<String>,
    #[serde(default)]
    pub layout_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<CleanRootRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootDiskRecord>,
    #[serde(
        default,
        deserialize_with = "crate::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub data: Vec<DataVolumeRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<StorageLayoutRecord>,
    #[serde(default)]
    pub recipe_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preparation: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<GuestInstanceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_check: Option<Value>,
    pub source: DiskGenerationRecord,
    pub machine: Machine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<CloneEcho>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Request body for `POST /v1/generation-clones`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneRequest {
    pub request_id: String,
    pub generation_id: String,
    pub name: String,
    pub cpus: u32,
    pub memory_mib: u32,
}

/// Volume snapshot checkpoint entry (`machined.VolumeCheckpoint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeCheckpoint {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}

/// One machine capture (`machined.MachineCapture`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineCapture {
    pub id: String,
    pub request_id: String,
    #[serde(default)]
    pub actor_uid: u32,
    pub name: String,
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub snapshots: Vec<VolumeCheckpoint>,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// One in-place capture restore (`machined.CaptureRestore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRestore {
    pub id: String,
    pub request_id: String,
    #[serde(default)]
    pub actor_uid: u32,
    pub capture_id: String,
    pub machine_id: String,
    #[serde(default)]
    pub generation_id: String,
    pub stage: String,
    #[serde(default)]
    pub rolled_back: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// `POST /v1/machines/{id}/captures` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRequest {
    pub request_id: String,
    pub name: String,
}

/// `POST /v1/captures/{id}/restores` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRequest {
    pub request_id: String,
    pub machine_id: String,
}

/// `POST /v1/captures/{id}/retirement` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetireRequest {
    pub request_id: String,
}

/// `POST /v1/machines/{id}/start` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRequest {
    pub request_id: String,
}

/// `POST /v1/machines/{id}/stop` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopRequest {
    #[serde(default)]
    pub force: bool,
}

/// `POST /v1/machines/{id}/stop` response body (`machined.StopReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopReceipt {
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<LaunchAttempt>,
}

/// `POST /v1/machines/{id}/destroy` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestroyRequest {
    pub request_id: String,
    #[serde(default)]
    pub force: bool,
}

/// Convenience alias referencing `DiskGeneration` / `VolumeCloneOriginRecord`.
#[allow(dead_code)]
fn _wire_refs(_: &DiskGeneration, _: &VolumeCloneOriginRecord) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_page_requires_attempts_key_and_accepts_empty_or_null() {
        let missing = serde_json::from_str::<LaunchPage>(r#"{"through": 42}"#);
        assert!(
            missing.is_err(),
            "missing `attempts` key must fail decoding instead of defaulting to empty"
        );

        let empty: LaunchPage =
            serde_json::from_str(r#"{"attempts": [], "through": 42}"#).expect("empty array");
        assert!(empty.attempts.is_empty());

        let null: LaunchPage =
            serde_json::from_str(r#"{"attempts": null, "through": 42}"#).expect("explicit null");
        assert!(null.attempts.is_empty());
    }

    #[test]
    fn observations_requires_machines_key_and_accepts_empty_or_null() {
        let base = r#""started_at":"2026-01-01T00:00:00Z","completed_at":"2026-01-01T00:00:01Z""#;
        let missing = serde_json::from_str::<Observations>(&format!("{{{base}}}"));
        assert!(
            missing.is_err(),
            "missing `machines` key must fail decoding instead of defaulting to empty"
        );

        let empty: Observations =
            serde_json::from_str(&format!(r#"{{{base},"machines":[]}}"#)).expect("empty array");
        assert!(empty.machines.is_empty());

        let null: Observations =
            serde_json::from_str(&format!(r#"{{{base},"machines":null}}"#)).expect("explicit null");
        assert!(null.machines.is_empty());
    }
}
