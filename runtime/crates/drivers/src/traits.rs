//! Pluggable host OS driver traits.

use std::collections::BTreeMap;
use std::path::Path;

use sw_machined_core::error::CoreResult;
use sw_machined_core::wire::{
    BootLogRecord, ExitStatusRecord, HostIdentityRecord, LaunchAttempt, LaunchProcess,
    NetworkLeaseRecord, NetworkRequest, NetworkResolverObservation, NetworkResolverPlan,
    NetworkServiceObservation, NetworkTopologyRecord, StoragePoolRecord,
};

pub use crate::types::*;

/// Storage driver handling ZFS pool, datasets, templates, zvols, and snapshots.
pub trait StorageDriver: Send + Sync + std::fmt::Debug {
    fn inspect_pool(&self, pool: &str, store: &StoragePoolRecord) -> CoreResult<PoolObservation>;
    fn init_pool(&self, pool: &str, store: &StoragePoolRecord) -> CoreResult<PoolObservation>;
    fn ensure_datasets(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
    ) -> CoreResult<BTreeMap<String, String>>;
    fn create_template(
        &self,
        pool: &str,
        store_id: &str,
        template_id: &str,
        image_sha256: &str,
        image_path: &Path,
        bytes: u64,
    ) -> CoreResult<ZvolInfo>;
    fn destroy_template(&self, pool: &str, template_id: &str) -> CoreResult<()>;
    fn create_zvol(
        &self,
        pool: &str,
        store_id: &str,
        machine_id: &str,
        vol_id: &str,
        role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo>;
    #[allow(clippy::too_many_arguments)]
    fn clone_zvol(
        &self,
        pool: &str,
        source_snapshot: &str,
        store_id: &str,
        machine_id: &str,
        vol_id: &str,
        role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo>;
    /// Clones a snapshot (`@bootstrap` or `@forge-<id>`) into a new machine zvol.
    #[allow(clippy::too_many_arguments)]
    fn clone_snapshot(
        &self,
        pool: &str,
        source_snapshot: &str,
        store_id: &str,
        machine_id: &str,
        vol_id: &str,
        role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        self.clone_zvol(
            pool,
            source_snapshot,
            store_id,
            machine_id,
            vol_id,
            role,
            bytes,
        )
    }
    fn snapshot_zvol(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<String>;
    fn rollback_zvol(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<()>;
    fn destroy_snapshot(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<()>;
    fn destroy_dataset(&self, pool: &str, dataset: &str) -> CoreResult<()>;
    fn list_snapshots(&self, pool: &str, dataset: &str) -> CoreResult<Vec<String>>;
    fn snapshot_exists(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<bool>;
    fn destroy_zvol(&self, pool: &str, dataset: &str) -> CoreResult<()>;
    fn get_guid(&self, dataset: &str) -> CoreResult<String>;
    fn inspect_persistent_storage(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
        inspection: &StorageInspection,
    ) -> CoreResult<()>;
}

/// Host identity driver managing isolated per-VM UID/GID accounts.
pub trait IdentityDriver: Send + Sync + std::fmt::Debug {
    fn allocate_identity(
        &self,
        machine_id: &str,
        preferred_uid: Option<u32>,
    ) -> CoreResult<(String, u32, u32)>;
    fn inspect_identity(&self, identity: &HostIdentityRecord) -> CoreResult<Option<(u32, u32)>>;
    fn ensure_identity(&self, identity: &HostIdentityRecord) -> CoreResult<()>;
    fn review_cleanup(&self, identity: &HostIdentityRecord) -> CoreResult<AccountCleanupEvidence>;
    fn remove_identity(
        &self,
        identity: &HostIdentityRecord,
        reviewed: &AccountCleanupEvidence,
    ) -> CoreResult<()>;
}

/// Host networking driver managing bridge, TAPs, nftables, dnsmasq, and resolved.
pub trait NetworkDriver: Send + Sync + std::fmt::Debug {
    fn snapshot_network(&self) -> CoreResult<NetworkSnapshot>;
    fn plan_bridge(
        &self,
        request: &NetworkRequest,
        topology: Option<&NetworkTopologyRecord>,
        snapshot: &NetworkSnapshot,
    ) -> CoreResult<NetworkPlan>;
    fn init_bridge(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<u32>;
    fn inspect_bridge(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<()>;
    fn attach_tap(
        &self,
        topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<u32>;
    fn detach_tap(
        &self,
        topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<()>;
    fn plan_firewall(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkFirewallPlan>;
    fn apply_firewall(
        &self,
        plan: &NetworkFirewallPlan,
        known: &[NetworkFirewallPlan],
    ) -> CoreResult<String>;
    fn plan_dnsmasq(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
        generation: &str,
    ) -> CoreResult<NetworkServicePlan>;
    fn sync_dnsmasq(&self, plan: &NetworkServicePlan) -> CoreResult<NetworkServiceObservation>;
    fn plan_resolver(
        &self,
        topology: &NetworkTopologyRecord,
        dns: &NetworkServicePlan,
    ) -> CoreResult<NetworkResolverPlan>;
    fn sync_resolver(
        &self,
        plan: &NetworkResolverPlan,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkResolverObservation>;
}

/// VMM launch driver managing jails, Firecracker configs, and transient systemd units.
pub trait LaunchDriver: Send + Sync + std::fmt::Debug {
    fn prepare_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
    fn start_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
    fn request_guest_shutdown(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
    fn stop_attempt(&self, attempt: &LaunchAttempt, force: bool) -> CoreResult<()>;
    fn observe_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<LaunchProcess>;
    fn read_boot_log(&self, attempt: &LaunchAttempt) -> CoreResult<BootLogRecord>;
    fn read_exit_status(&self, attempt: &LaunchAttempt) -> CoreResult<ExitStatusRecord>;
    fn cleanup_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
}

/// Snapshot driver managing Firecracker pause/snapshot/load/resume and memory cleanup.
pub trait SnapshotDriver: Send + Sync + std::fmt::Debug {
    fn pause_vm(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
    fn create_snapshot(
        &self,
        attempt: &LaunchAttempt,
        capture_id: &str,
        suspension_id: &str,
    ) -> CoreResult<SnapshotArtifacts>;
    fn load_snapshot(
        &self,
        attempt: &LaunchAttempt,
        generation_id: &str,
        memory_path: &Path,
        state_path: &Path,
    ) -> CoreResult<()>;
    fn resume_vm(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
    fn sync_guest_clock(&self, attempt: &LaunchAttempt) -> CoreResult<()>;
    fn remove_memory_capture(&self, capture_id: &str, attempt_id: Option<&str>) -> CoreResult<()>;
}
