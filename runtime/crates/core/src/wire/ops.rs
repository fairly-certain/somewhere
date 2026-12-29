//! Network, identity, suspension, resume, destruction, and cleanup wire structs.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::machine::{LaunchAttempt, Machine};
use super::storage::{DataVolumeRecord, DiskGenerationRecord, RootDiskRecord, StoragePoolRecord};

/// Network setup request (`machined.NetworkRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRequest {
    pub subnet: String,
    pub mtu: u32,
}

/// Network topology record (`machined.NetworkTopology`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTopologyRecord {
    pub id: String,
    pub spec: NetworkRequest,
    pub gateway: String,
    pub bridge: String,
    pub bridge_mac: String,
    pub bridge_index: u32,
    pub carrier_index: u32,
    pub host_boot_id: String,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Network lease record (`machined.NetworkLease`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLeaseRecord {
    pub id: String,
    pub network_id: String,
    pub machine_id: String,
    pub name: String,
    pub address: String,
    pub mac: String,
    pub tap: String,
    pub tap_index: u32,
    pub uid: u32,
    pub gid: u32,
    pub host_boot_id: String,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Network service observation (`machined.NetworkServiceObservation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkServiceObservation {
    pub invocation_id: String,
    pub pid: u32,
    pub config_sha256: String,
}

/// Network services record (`machined.NetworkService`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkServicesRecord {
    pub network_id: String,
    pub host_boot_id: String,
    pub config_sha256: String,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub observation: NetworkServiceObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Network firewall record (`machined.NetworkFirewall`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFirewallRecord {
    pub network_id: String,
    pub host_boot_id: String,
    pub desired_sha256: String,
    pub observed_sha256: String,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Network resolver plan (`machined.NetworkResolverPlan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResolverPlan {
    pub network_id: String,
    pub host_boot_id: String,
    pub bridge: String,
    pub bridge_index: i32,
    pub gateway: String,
    pub domain: String,
    pub dns_generation: String,
}

/// Network resolver observation (`machined.NetworkResolverObservation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResolverObservation {
    pub service_owner: String,
    pub resolver_mode: String,
    pub dns_generation: String,
}

/// Network resolver record (`machined.NetworkResolver`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResolverRecord {
    pub plan: NetworkResolverPlan,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub observation: NetworkResolverObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Combined network inventory (`machined.NetworkInventory`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInventoryRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<NetworkResolverRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<NetworkFirewallRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<NetworkServicesRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<NetworkTopologyRecord>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub active_leases: Vec<NetworkLeaseRecord>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub leases: Vec<NetworkLeaseRecord>,
}

/// Host identity record (`machined.HostIdentity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentityRecord {
    pub machine_id: String,
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub stage: String,
    pub actor_uid: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Guest instance binding (`machined.GuestInstanceBinding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestInstanceBinding {
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub name: String,
}

/// Guest instance identity (`machined.GuestInstanceIdentity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestInstanceIdentity {
    pub binding: GuestInstanceBinding,
    pub guest_machine_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub public_keys: BTreeMap<String, String>,
}

/// Guest activation binding (`machined.GuestActivationBinding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestActivationBinding {
    #[serde(flatten)]
    pub instance: GuestInstanceBinding,
    pub attempt_id: String,
    pub host_boot_id: String,
    pub guest_boot_id: String,
    pub invocation_id: String,
    pub recipe_sha256: String,
}

/// Guest activation receipt (`machined.GuestActivationReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestActivationReceipt {
    pub binding: GuestActivationBinding,
    pub identity: GuestInstanceIdentity,
}

/// Guest identity boot record (`machined.GuestIdentityBoot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestIdentityBootRecord {
    pub attempt_id: String,
    pub binding: GuestActivationBinding,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<GuestActivationReceipt>,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub updated_at: Timestamp,
}

/// Machine suspension record (`machined.MachineSuspension`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionRecord {
    pub id: String,
    pub machine: Machine,
    pub source: LaunchAttempt,
    pub actor_uid: u32,
    pub request_id: String,
    pub stage: String,
    pub capture_id: String,
    pub checkpoint_request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Machine resume record (`machined.MachineResume`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeRecord {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clock_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<Value>,
    pub id: String,
    pub machine_id: String,
    pub generation_id: String,
    pub attempt_id: String,
    pub actor_uid: u32,
    pub request_id: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<LaunchAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Destruction reservation record (`machined.MachineDestructionReservation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestructionReservationRecord {
    #[serde(
        default,
        deserialize_with = "crate::wire::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub disk_generations: Vec<DiskGenerationRecord>,
    #[serde(
        default,
        deserialize_with = "crate::wire::null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub data_volumes: Vec<DataVolumeRecord>,
    pub id: String,
    pub request_id: String,
    pub actor_uid: u32,
    pub machine: Machine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootDiskRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<HostIdentityRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<NetworkLeaseRecord>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub attempt_ids: Vec<String>,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandon_actor_uid: Option<u32>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Machine retirement record (`machined.MachineRetirement`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineRetirement {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub account_cleanup_id: String,
    #[serde(default)]
    pub reservation_id: String,
    pub machine: Machine,
    #[serde(default)]
    pub actor_uid: u32,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<Timestamp>,
}

/// Destruction receipt (`machined.MachineDestructionReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineDestructionReceipt {
    pub retirement: MachineRetirement,
    #[serde(default)]
    pub force: bool,
}

/// Generic cleanup record covering process/file/network/storage/account/memory cleanups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupRecord {
    pub id: String,
    pub machine_id: String,
    pub actor_uid: u32,
    pub request_id: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<StoragePoolRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
