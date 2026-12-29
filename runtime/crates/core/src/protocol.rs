//! Runtime protocol constants, capability strings, and `Status` payload.
//!
//! Mirrors `runtime/internal/machined/protocol.go` 1:1, including all 75
//! capabilities in exact Go `ReleaseStatus()` order.

use serde::{Deserialize, Serialize};

/// Protocol version spoken on the `sw-machined` Unix socket.
pub const PROTOCOL_VERSION: u32 = 1;

/// Registry SQLite schema version (`registryVersion` in Go).
pub const REGISTRY_SCHEMA: u32 = 72;

/// Default Unix socket path for `sw-machined`.
pub const DEFAULT_SOCKET: &str = "/run/sw-machined/api.sock";

/// Default state directory for `sw-machined`.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/sw-machined";

/// Unix group permitted to connect to the `sw-machined` socket.
pub const ADMIN_GROUP: &str = "sw-admin";

/// HTTP header carrying the protocol version on every request and response.
pub const PROTOCOL_HEADER: &str = "X-Sw-Runtime-Protocol";

/// Maximum HTTP request/response JSON body size (8 MiB).
pub const MAX_MESSAGE_SIZE: usize = 8 << 20;

// All 75 capability strings in exact Go ReleaseStatus() order.
pub const CAP_ARTIFACT: &str = "artifact-store";
pub const CAP_VMM: &str = "trusted-vmm";
pub const CAP_MACHINE: &str = "machine-definitions";
pub const CAP_BASE_BUILDER: &str = "base-builders";
pub const CAP_BUILDER_STORAGE: &str = "builder-storage-preparation";
pub const CAP_COMPLETE_BUILDER_PREPARATION: &str = "complete-builder-preparation";
pub const CAP_DESTRUCTION_RESERVATION: &str = "machine-destruction-reservations";
pub const CAP_PROCESS_RETIREMENT: &str = "machine-process-retirement";
pub const CAP_FILE_CLEANUP: &str = "machine-file-cleanup";
pub const CAP_NETWORK_CLEANUP: &str = "machine-network-cleanup";
pub const CAP_STORAGE_CLEANUP: &str = "machine-storage-cleanup";
pub const CAP_ACCOUNT_CLEANUP: &str = "machine-account-cleanup";
pub const CAP_MACHINE_RETIREMENT: &str = "machine-retirement";
pub const CAP_MACHINE_DESTRUCTION: &str = "machine-destruction";
pub const CAP_SUSPENSION: &str = "paired-suspend-capture";
pub const CAP_RESUME: &str = "paired-machine-resume";
pub const CAP_RESUME_CLOCK: &str = "resume-clock-sync";
pub const CAP_RESUME_NETWORK: &str = "resume-network-recovery";
pub const CAP_MEMORY_CLEANUP: &str = "machine-memory-cleanup";
pub const CAP_STATE_RETIREMENT: &str = "retained-state-destruction";
pub const CAP_LAUNCH_HISTORY: &str = "paged-launch-history";
pub const CAP_MACHINE_LAUNCH_HISTORY: &str = "machine-launch-history";
pub const CAP_BUILDER_SEAL: &str = "builder-seal-reservations";
pub const CAP_BUILDER_PREPARATION: &str = "builder-guest-preparation";
pub const CAP_APPLICATION_PREPARATION: &str = "application-builder-preparation";
pub const CAP_BASE_VERIFICATION: &str = "base-verification-reservations";
pub const CAP_BASE_INSPECTION: &str = "base-clone-inspection";
pub const CAP_BASE_PROBE: &str = "base-clone-probes";
pub const CAP_BUILDER_CAPTURE: &str = "builder-seal-capture";
pub const CAP_COMPLETE_BUILDER_CAPTURE: &str = "complete-builder-capture";
pub const CAP_BASE_DATA_WRITER_FENCE: &str = "base-data-writer-fence";
pub const CAP_BASE_GENERATION: &str = "application-base-candidates";
pub const CAP_COMPLETE_CANDIDATE: &str = "complete-base-candidates";
pub const CAP_COMPLETE_VERIFICATION: &str = "complete-base-verification";
pub const CAP_BASE_CAMPAIGN: &str = "complete-base-campaigns";
pub const CAP_LOCAL_GATE: &str = "local-base-gate";
pub const CAP_BASE_PUBLICATION: &str = "application-base-publication";
pub const CAP_PUBLISHED_CLONE: &str = "published-application-clones";
pub const CAP_PUBLIC_BUILD: &str = "public-base-builds";
pub const CAP_EXTERNAL_BASE_PACK: &str = "external-base-packs";
pub const CAP_PUBLIC_DATA: &str = "public-base-data";
pub const CAP_PUBLIC_SEALING: &str = "public-base-sealing-provenance";
pub const CAP_REUSABLE_IMAGE: &str = "reusable-image-admission";
pub const CAP_GUEST_IDENTITY: &str = "automatic-guest-identity";
pub const CAP_STORAGE: &str = "owned-storage";
pub const CAP_DISK: &str = "root-disks";
pub const CAP_DATA_VOLUME: &str = "data-volume-staging";
pub const CAP_STORAGE_LAYOUT: &str = "storage-layout-publication";
pub const CAP_SINGLE_ROOT_LAYOUT: &str = "complete-single-root-layouts";
pub const CAP_STORAGE_DEVICE_IDENTITY: &str = "guest-storage-device-identities";
pub const CAP_STORAGE_LAYOUT_REVIEW: &str = "storage-layout-review";
pub const CAP_DISK_GENERATION: &str = "complete-disk-generations";
pub const CAP_GENERATION_LIVENESS: &str = "disk-generation-liveness";
pub const CAP_GENERATION_RETIREMENT: &str = "disk-generation-retirement";
pub const CAP_GENERATION_CLONE: &str = "complete-generation-clones";
pub const CAP_MULTI_DISK_LIFECYCLE: &str = "multi-disk-lifecycle";
pub const CAP_ROOT_CHECKPOINT: &str = "root-checkpoints";
pub const CAP_ROOT_RESTORE: &str = "stopped-root-restoration";
pub const CAP_IDENTITY: &str = "host-identities";
pub const CAP_LAUNCH_REVIEW: &str = "launch-review";
pub const CAP_LIFECYCLE: &str = "bootstrap-canary-lifecycle";
pub const CAP_GUEST_EXECUTION: &str = "guest-execution";
pub const CAP_NETWORK: &str = "network-topology";
pub const CAP_NETWORK_CARRIER: &str = "network-carrier";
pub const CAP_NETWORK_SERVICES: &str = "network-services";
pub const CAP_NETWORK_FIREWALL: &str = "network-firewall";
pub const CAP_NETWORKED_CANARY: &str = "networked-canary-lifecycle";
pub const CAP_NETWORK_RESOLVER: &str = "host-dns-routing";
pub const CAP_COLD_MACHINE: &str = "cold-machine-lifecycle";
pub const CAP_MACHINE_OBSERVATION: &str = "machine-observations";
pub const CAP_MACHINE_OBSERVATION_FILTER: &str = "machine-observation-filter";
pub const CAP_BOOT_LOG: &str = "private-boot-log";
pub const CAP_EXIT_STATUS: &str = "private-exit-status";
pub const CAP_CAPTURE: &str = "machine-captures";
pub const CAP_BROKER_CHANNEL: &str = "broker-channels";

/// Complete ordered list of all 75 capabilities declared by `ReleaseStatus()`.
pub const RELEASE_CAPABILITIES: &[&str] = &[
    CAP_ARTIFACT,
    CAP_VMM,
    CAP_MACHINE,
    CAP_BASE_BUILDER,
    CAP_BUILDER_STORAGE,
    CAP_COMPLETE_BUILDER_PREPARATION,
    CAP_DESTRUCTION_RESERVATION,
    CAP_PROCESS_RETIREMENT,
    CAP_FILE_CLEANUP,
    CAP_NETWORK_CLEANUP,
    CAP_STORAGE_CLEANUP,
    CAP_ACCOUNT_CLEANUP,
    CAP_MACHINE_RETIREMENT,
    CAP_MACHINE_DESTRUCTION,
    CAP_SUSPENSION,
    CAP_RESUME,
    CAP_RESUME_CLOCK,
    CAP_RESUME_NETWORK,
    CAP_MEMORY_CLEANUP,
    CAP_STATE_RETIREMENT,
    CAP_LAUNCH_HISTORY,
    CAP_MACHINE_LAUNCH_HISTORY,
    CAP_BUILDER_SEAL,
    CAP_BUILDER_PREPARATION,
    CAP_APPLICATION_PREPARATION,
    CAP_BASE_VERIFICATION,
    CAP_BASE_INSPECTION,
    CAP_BASE_PROBE,
    CAP_BUILDER_CAPTURE,
    CAP_COMPLETE_BUILDER_CAPTURE,
    CAP_BASE_DATA_WRITER_FENCE,
    CAP_BASE_GENERATION,
    CAP_COMPLETE_CANDIDATE,
    CAP_COMPLETE_VERIFICATION,
    CAP_BASE_CAMPAIGN,
    CAP_LOCAL_GATE,
    CAP_BASE_PUBLICATION,
    CAP_PUBLISHED_CLONE,
    CAP_PUBLIC_BUILD,
    CAP_EXTERNAL_BASE_PACK,
    CAP_PUBLIC_DATA,
    CAP_PUBLIC_SEALING,
    CAP_REUSABLE_IMAGE,
    CAP_GUEST_IDENTITY,
    CAP_STORAGE,
    CAP_DISK,
    CAP_DATA_VOLUME,
    CAP_STORAGE_LAYOUT,
    CAP_SINGLE_ROOT_LAYOUT,
    CAP_STORAGE_DEVICE_IDENTITY,
    CAP_STORAGE_LAYOUT_REVIEW,
    CAP_DISK_GENERATION,
    CAP_GENERATION_LIVENESS,
    CAP_GENERATION_RETIREMENT,
    CAP_GENERATION_CLONE,
    CAP_MULTI_DISK_LIFECYCLE,
    CAP_ROOT_CHECKPOINT,
    CAP_ROOT_RESTORE,
    CAP_IDENTITY,
    CAP_LAUNCH_REVIEW,
    CAP_LIFECYCLE,
    CAP_GUEST_EXECUTION,
    CAP_NETWORK,
    CAP_NETWORK_CARRIER,
    CAP_NETWORK_SERVICES,
    CAP_NETWORK_FIREWALL,
    CAP_NETWORKED_CANARY,
    CAP_NETWORK_RESOLVER,
    CAP_COLD_MACHINE,
    CAP_MACHINE_OBSERVATION,
    CAP_MACHINE_OBSERVATION_FILTER,
    CAP_BOOT_LOG,
    CAP_EXIT_STATUS,
    CAP_CAPTURE,
    CAP_BROKER_CHANNEL,
];

/// Response payload for `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub protocol: u32,
    pub registry_schema: u32,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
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

/// Describes this executable without opening a registry or host resources.
pub fn release_status() -> Status {
    Status {
        protocol: PROTOCOL_VERSION,
        registry_schema: REGISTRY_SCHEMA,
        capabilities: RELEASE_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_owned())
            .collect(),
        registry_id: None,
    }
}
