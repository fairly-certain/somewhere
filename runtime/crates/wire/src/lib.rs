//! Runtime-free shared wire DTOs between `sw-machined` and `sw-provider-firecracker`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests decode fixture files from disk"
    )
)]

pub mod base;
pub mod machine;
pub mod ops;
pub mod storage;

pub use base::*;
pub use machine::*;
pub use ops::*;
pub use storage::*;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protocol version spoken on the `sw-machined` Unix socket.
pub const PROTOCOL_VERSION: u32 = 1;

/// HTTP header carrying the protocol version on every request and response.
pub const PROTOCOL_HEADER: &str = "X-Sw-Runtime-Protocol";

/// Deserializes JSON `null` as `T::default()` so Go `nil` slices/maps decode cleanly.
pub fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Response payload for `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub protocol: u32,
    pub registry_schema: u32,
    #[serde(default, deserialize_with = "null_as_default")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_id: Option<String>,
}

impl Status {
    /// Returns true if `capability` is listed in `self.capabilities`.
    pub fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|item| item == capability)
    }

    /// Returns any capabilities from `required` absent from `self.capabilities`.
    pub fn missing_capabilities<'a>(&self, required: &[&'a str]) -> Vec<&'a str> {
        required
            .iter()
            .copied()
            .filter(|cap| !self.has_capability(cap))
            .collect()
    }
}

/// File entry within an artifact description (`runtimeimage.File`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactFileRecord {
    pub path: String,
    pub sha256: String,
    pub bytes: i64,
}

/// Artifact description (`runtimeimage.Description`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDescription {
    pub kind: String,
    pub manifest_sha256: String,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub files: Vec<ArtifactFileRecord>,
}

/// Stored artifact record (`machined.Artifact`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub description: ArtifactDescription,
    pub imported_at: Timestamp,
    pub actor_uid: u32,
    pub validation: String,
    pub boot_tested: bool,
}

/// Artifact import journal record (`machined.ArtifactImport`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactImportRecord {
    pub id: String,
    pub description: ArtifactDescription,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Artifact import receipt (`machined.ArtifactReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReceipt {
    pub import_id: String,
    pub artifact: ArtifactRecord,
    pub already_present: bool,
}

/// Trusted VMM status (`machined.VMMStatus`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmStatusRecord {
    pub version: String,
    pub architecture: String,
    pub manifest_sha256: String,
    pub installed: bool,
    pub integrity_verified: bool,
    pub boot_tested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Broker channel binding (`machined.BrokerChannel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerChannelRecord {
    pub machine_id: String,
    pub actor_uid: u32,
    pub directory: String,
    pub updated_at: Timestamp,
}

/// `PUT /v1/machines/{id}/broker-channel` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRequest {
    pub directory: String,
}

/// Private systemd exit status record (`machined.ExitStatus`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitStatusRecord {
    pub attempt_id: String,
    pub machine_id: String,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Persistent volume descriptor (`machined.PersistentVolume`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentVolumeRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub id: String,
    pub role: String,
    pub store_id: String,
    pub guid: String,
    pub bytes: i64,
}

/// Persistent storage layout descriptor (`machined.PersistentStorage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentStorageRecord {
    pub layout: i32,
    pub machine_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub volumes: Vec<PersistentVolumeRecord>,
}

/// Frozen launch review plan (`machined.LaunchReview`).
///
/// Uses `#[serde(default)]` on fields omitted by older/trimmed runtime fixtures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchReviewRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_layout: Option<Box<StorageLayoutRecord>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Value>,
    pub machine_id: String,
    pub review_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<HostIdentityRecord>,
    pub spec: MachineSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootDiskRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<ArtifactDescription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmm: Option<ArtifactDescription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jail_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_config: Option<Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub outstanding: Vec<String>,
}

/// Clean ext4 filesystem metadata (`machined.CleanRoot`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRootRecord {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub bytes: i64,
    #[serde(default)]
    pub block_size: i64,
    #[serde(default)]
    pub superblock_sha256: String,
}

/// Volume clone origin provenance (`machined.VolumeCloneOrigin`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeCloneOriginRecord {
    #[serde(default)]
    pub generation_id: String,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub layout_id: String,
    #[serde(default)]
    pub position: i32,
    #[serde(default)]
    pub volume_id: String,
    #[serde(default)]
    pub volume_guid: String,
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub snapshot_guid: String,
    #[serde(default)]
    pub bytes: i64,
}
