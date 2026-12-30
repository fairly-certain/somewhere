//! Host OS drivers and deterministic test doubles for `sw-machined`.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

pub mod broker_relay;
#[cfg(feature = "fakes")]
pub mod fake;
#[cfg(feature = "fakes")]
mod fake_vm;
pub mod guest_vsock;
pub mod identities;
mod launch_stage;
pub mod launcher;
pub mod network;
mod network_plan;
pub mod snapshots;
pub mod storage;
mod storage_driver;
mod storage_parse;
pub mod traits;
mod types;
mod vmm_entry;

use std::path::PathBuf;
use std::sync::Arc;

use sw_machined_core::process::CommandRunner;

pub use broker_relay::{
    BrokerRelayManager, check_channel_directory, dial_broker_channel, open_relay,
};
#[cfg(feature = "fakes")]
pub use fake::{FakeIdentityDriver, FakeLaunchDriver, FakeNetworkDriver, FakeStorageDriver};
pub use identities::NativeIdentityDriver;
pub use launcher::{FirecrackerLaunchDriver, capture_boot_output, record_vmm_exit, run_vmm};
pub use network::NativeNetworkDriver;
pub use snapshots::FirecrackerSnapshotDriver;
pub use storage::ZfsStorageDriver;
pub use traits::{
    AccountCleanupEvidence, BOOT_LOG_LIMIT_BYTES, BROKER_SOCKET_NAME, BROKER_VSOCK_PORT,
    BrokerRelaySpec, DEFAULT_STORAGE_POOL, DISK_IMAGE_PROPERTY, DISK_MACHINE_PROPERTY,
    DISK_RESOURCE_PROPERTY, HOST_MEMORY_RESERVE_BYTES, IdentityDriver, JAIL_API_SOCKET_NAME,
    JAIL_VSOCK_SOCKET_NAME, LAUNCH_UNIT_DIRECTORY, LEGACY_STORAGE_POOL, LaunchDriver,
    NETWORK_BRIDGE, NetworkBlocker, NetworkDriver, NetworkFirewallPlan, NetworkLink, NetworkPlan,
    NetworkServicePlan, NetworkSnapshot, PersistentVolumeSpec, PoolObservation, SNAPSHOT_PREFIX,
    STORAGE_OWNER_PROPERTY, STORAGE_ROLE_PROPERTY, SUPERVISOR_DIRECTORY, SnapshotArtifacts,
    SnapshotCompatibility, SnapshotDriver, SnapshotFile, StorageDriver, StorageInspection,
    StoragePoolPlan, TEMPLATE_SNAPSHOT_NAME, UNSUPPORTED_LINUX_MSG, UnitObservation,
    VMM_OVERHEAD_MIB, VmState, VmmInvocation, ZvolInfo, current_host_boot_id, identity_marker,
    identity_name_for_machine, jail_api_socket_path, jail_root_path, jail_vsock_socket_path,
    normalize_snapshot_tag, valid_boot_id, valid_hex_id, valid_identity_name, valid_launch_path,
    valid_pool_name, valid_sha256, vm_unit_name,
};

/// Bundle of pluggable host drivers wired into `sw-machined`.
#[derive(Debug, Clone)]
pub struct HostDrivers {
    pub storage: Arc<dyn StorageDriver>,
    pub identities: Arc<dyn IdentityDriver>,
    pub network: Arc<dyn NetworkDriver>,
    pub launcher: Arc<dyn LaunchDriver>,
    pub snapshots: Arc<dyn SnapshotDriver>,
    pub relays: Arc<BrokerRelayManager>,
}

impl HostDrivers {
    /// Builds native host drivers rooted at `state_dir` using `runner`.
    ///
    /// On Linux these drive ZFS, shadow-utils, iproute2/nftables/dnsmasq/resolved,
    /// Firecracker/systemd, and Unix socket broker relays. On non-Linux hosts every
    /// native call returns `CoreError::Unsupported("forge host runtime requires Linux")`.
    pub fn native(state_dir: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        let dir = state_dir.into();
        Self {
            storage: Arc::new(ZfsStorageDriver::new(dir.clone(), Arc::clone(&runner))),
            identities: Arc::new(NativeIdentityDriver::new(Arc::clone(&runner))),
            network: Arc::new(NativeNetworkDriver::new(dir.clone(), Arc::clone(&runner))),
            launcher: Arc::new(FirecrackerLaunchDriver::new(dir.clone(), runner)),
            snapshots: Arc::new(FirecrackerSnapshotDriver::new(dir)),
            relays: Arc::new(BrokerRelayManager::new()),
        }
    }

    /// Builds deterministic in-memory fake drivers for testing on Linux and macOS.
    #[cfg(feature = "fakes")]
    pub fn fake() -> Self {
        let vm = Arc::new(FakeLaunchDriver::default());
        Self {
            storage: Arc::new(FakeStorageDriver::default()),
            identities: Arc::new(FakeIdentityDriver::default()),
            network: Arc::new(FakeNetworkDriver::default()),
            launcher: Arc::clone(&vm) as Arc<dyn LaunchDriver>,
            snapshots: vm as Arc<dyn SnapshotDriver>,
            relays: Arc::new(BrokerRelayManager::new()),
        }
    }
}
