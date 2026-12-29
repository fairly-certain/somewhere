//! Storage pool, disks, volumes, layouts, generations, checkpoints, and builder storage wire structs.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::machine::{Machine, VolumeCheckpoint};
use super::{
    ArtifactFileRecord, CleanRootRecord, PersistentStorageRecord, VolumeCloneOriginRecord,
};

/// Storage pool setup request (`machined.StorageRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageRequest {
    pub capacity_gib: u32,
    pub state_quota_gib: u32,
}

/// Backing disk identity (`machined.BackingIdentity`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackingIdentity {
    pub device: u64,
    pub inode: u64,
    pub bytes: u64,
}

/// Storage pool journal record (`machined.StoragePool`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePoolRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    pub id: String,
    pub request: StorageRequest,
    pub stage: String,
    pub backing: BackingIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::wire::null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub datasets: BTreeMap<String, String>,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Image template record (`machined.ImageTemplate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageTemplateRecord {
    pub id: String,
    pub store_id: String,
    pub image_sha256: String,
    pub source: ArtifactFileRecord,
    pub capacity_bytes: i64,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_guid: Option<String>,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Root disk record (`machined.RootDisk`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootDiskRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_source: Option<VolumeCloneOriginRecord>,
    pub id: String,
    pub machine_id: String,
    pub store_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    #[serde(default)]
    pub template_id: String,
    pub capacity_bytes: i64,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(default)]
    pub origin_guid: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Data volume record (`machined.DataVolume`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataVolumeRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_source: Option<VolumeCloneOriginRecord>,
    pub id: String,
    pub machine_id: String,
    pub store_id: String,
    pub key: String,
    pub capacity_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    pub stage: String,
    pub actor_uid: u32,
    pub request_id: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Published storage layout record (`machined.StorageLayout`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLayoutRecord {
    pub id: String,
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_layout_id: Option<String>,
    pub actor_uid: u32,
    pub request_id: String,
    pub storage: PersistentStorageRecord,
    pub published_at: Timestamp,
}

/// Member row inside `builder_storage_members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLayoutMemberRecord {
    pub position: i32,
    pub volume_id: String,
    #[serde(default)]
    pub volume_key: String,
    pub capacity_bytes: i64,
    #[serde(default)]
    pub filesystem_uuid: String,
}

/// Disk generation record (`machined.DiskGeneration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskGenerationRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension_id: Option<String>,
    pub id: String,
    pub machine: Machine,
    pub layout: StorageLayoutRecord,
    pub actor_uid: u32,
    pub request_id: String,
    pub stage: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub snapshots: Vec<VolumeCheckpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Missing storage object entry in `DiskGenerationLiveness`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationObject {
    pub role: String,
    pub id: String,
    pub guid: String,
}

/// Disk generation liveness check (`machined.GenerationLiveness`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskGenerationLiveness {
    pub generation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<String>,
    pub live: bool,
    #[serde(
        default,
        deserialize_with = "crate::wire::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub missing: Vec<GenerationObject>,
}

/// Storage cleanup object (`machined.StorageCleanupObject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCleanupObject {
    pub id: String,
    pub name: String,
    pub role: String,
    pub guid: String,
    pub bytes: i64,
}

/// Generation retirement record (`machined.GenerationRetirement`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationRetirementRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_request_id: Option<String>,
    pub id: String,
    pub actor_uid: u32,
    pub request: Value,
    pub plan: Value,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Root checkpoint record (`machined.RootCheckpoint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCheckpointRecord {
    pub id: String,
    pub request_id: String,
    pub actor_uid: u32,
    pub machine: Machine,
    pub root: RootDiskRecord,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_guid: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Root restore record (`machined.RootRestore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRestoreRecord {
    pub id: String,
    pub request_id: String,
    pub actor_uid: u32,
    pub machine: Machine,
    pub root: RootDiskRecord,
    pub source: RootCheckpointRecord,
    pub preservation_checkpoint_id: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_guid: Option<String>,
    pub source_filesystem: CleanRootRecord,
    pub copy: Value,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Builder storage preparation record (`machined.BuilderStorage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderStorageRecord {
    pub id: String,
    pub machine: Machine,
    pub store_id: String,
    pub actor_uid: u32,
    #[serde(default)]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Value>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_ids: Vec<String>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub filesystems: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootDiskRecord>,
    #[serde(
        default,
        deserialize_with = "crate::wire::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub data: Vec<DataVolumeRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<StorageLayoutRecord>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub boots: Vec<Value>,
    #[serde(default)]
    pub recipe_sha256: String,
    pub stage: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl BuilderStorageRecord {
    /// Returns the top-level `request_id` when non-empty, falling back to `request.request_id`
    /// written by Go's `BuilderStorage` JSON schema.
    pub fn effective_request_id(&self) -> &str {
        if !self.request_id.is_empty() {
            return &self.request_id;
        }
        self.request
            .as_ref()
            .and_then(|req| req.get("request_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
    }
}

/// Builder seal reservation record (`machined.BuilderSealReservation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderSealReservationRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<Value>,
    pub id: String,
    pub request_id: String,
    pub actor_uid: u32,
    pub machine: Machine,
    pub root: RootDiskRecord,
    pub attempt_id: String,
    pub host_boot_id: String,
    pub guest_boot_id: String,
    pub invocation_id: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandon_actor_uid: Option<u32>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Builder seal preparation record (`machined.BuilderSealPreparation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderSealPreparationRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<Value>,
    pub reservation_id: String,
    pub binding: Value,
    pub actor_uid: u32,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Builder seal capture record (`machined.BuilderSealCapture`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderSealCaptureRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete: Option<Value>,
    pub reservation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    pub binding: Value,
    pub exit: super::ExitStatusRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<CleanRootRecord>,
    pub actor_uid: u32,
    pub stage: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
