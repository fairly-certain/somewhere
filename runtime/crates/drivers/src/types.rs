//! Shared DTOs, constants, and validation helpers for host OS drivers.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::wire::HostIdentityRecord;

/// Error message returned on non-Linux hosts for native drivers.
pub const UNSUPPORTED_LINUX_MSG: &str = "forge host runtime requires Linux";

/// ZFS custom property recording the owning store ID.
pub const STORAGE_OWNER_PROPERTY: &str = "dev.fairlycertain.somewhere:store";
/// ZFS custom property recording the dataset role.
pub const STORAGE_ROLE_PROPERTY: &str = "dev.fairlycertain.somewhere:role";
/// ZFS custom property recording the disk/volume resource ID.
pub const DISK_RESOURCE_PROPERTY: &str = "dev.fairlycertain.somewhere:resource";
/// ZFS custom property recording the owning machine ID.
pub const DISK_MACHINE_PROPERTY: &str = "dev.fairlycertain.somewhere:machine";
/// ZFS custom property recording the base image SHA-256.
pub const DISK_IMAGE_PROPERTY: &str = "dev.fairlycertain.somewhere:image";

/// Host memory overhead reserved per Firecracker VMM process (MiB).
pub const VMM_OVERHEAD_MIB: u64 = 128;
/// Minimum host memory reserve kept free during launch admission (bytes).
pub const HOST_MEMORY_RESERVE_BYTES: u64 = 2 << 30;
/// Maximum boot log bytes retained per launch attempt.
pub const BOOT_LOG_LIMIT_BYTES: i64 = 256 << 10;
/// Default Firecracker vsock host port mapped to the broker relay socket.
pub const BROKER_VSOCK_PORT: u32 = 7700;
/// Socket filename expected inside a caller's broker channel directory.
pub const BROKER_SOCKET_NAME: &str = "broker.sock";
/// Managed host bridge interface name.
pub const NETWORK_BRIDGE: &str = "swbr0";
/// Default ZFS pool name matching Go `defaultStoragePool`.
pub const DEFAULT_STORAGE_POOL: &str = "somewhere";
/// Legacy ZFS pool name accepted during migration/inspection.
pub const LEGACY_STORAGE_POOL: &str = "forge";
/// Snapshot tag sealed onto base image template zvols.
pub const TEMPLATE_SNAPSHOT_NAME: &str = "bootstrap";
/// Prefix applied to disk generation and checkpoint snapshot tags.
pub const SNAPSHOT_PREFIX: &str = "forge-";
/// Firecracker API Unix socket filename inside a jail root.
pub const JAIL_API_SOCKET_NAME: &str = "a.sock";
/// Firecracker vsock Unix socket filename inside a jail root.
pub const JAIL_VSOCK_SOCKET_NAME: &str = "v.sock";
/// Directory holding transient systemd unit files.
pub const LAUNCH_UNIT_DIRECTORY: &str = "/run/systemd/system";
/// Pinned runtime supervisor install directory.
pub const SUPERVISOR_DIRECTORY: &str = "/usr/local/lib/somewhere/runtime";
/// Account name prefix for newly allocated isolated VM host identities.
pub const VM_ACCOUNT_PREFIX: &str = "sw-vm-";
/// Legacy Go account name prefix accepted during inspection and cleanup.
pub const LEGACY_VM_ACCOUNT_PREFIX: &str = "forge-vm-";

/// Validated storage pool layout plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePoolPlan {
    pub pool: String,
    pub directory: String,
    pub state_directory: String,
    pub host_available_bytes: u64,
    pub host_reserve_bytes: u64,
}

/// Observed state of an imported ZFS storage pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolObservation {
    pub guid: String,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    pub free_bytes: u64,
    pub health: String,
    pub auto_trim: String,
    pub backing_disk_bytes: u64,
    pub reclaimable_bytes: u64,
}

/// Metadata returned when creating or cloning a ZFS volume/template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZvolInfo {
    pub dataset: String,
    pub guid: String,
    pub origin_guid: String,
    pub snapshot_guid: Option<String>,
    pub bytes: u64,
}

/// Expected persistent volume entry for layout verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentVolumeSpec {
    pub id: String,
    pub key: String,
    pub role: String,
    pub store_id: String,
    pub guid: String,
    pub bytes: u64,
}

/// Expected persistent storage layout graph for a machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageInspection {
    pub machine_id: String,
    pub store_id: String,
    pub volumes: Vec<PersistentVolumeSpec>,
}

/// Reviewed host account fingerprint evidence across deletion boundaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCleanupEvidence {
    pub machine_id: String,
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub user_sha256: String,
    pub shadow_sha256: String,
    pub group_sha256: String,
    pub group_shadow_sha256: String,
}

/// Observed host network interface from `ip -json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLink {
    pub name: String,
    pub index: u32,
    pub alias: String,
    pub mac: String,
    pub mtu: u32,
    pub master: String,
    pub kind: String,
    pub up: bool,
    pub carrier: bool,
    pub addresses: Vec<String>,
}

/// Observed IPv4 prefix blocking subnet allocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBlocker {
    pub prefix: String,
    pub source: String,
    pub interface: String,
}

/// Host network inventory snapshot used for subnet planning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub host_boot_id: String,
    pub mtu_limit: u32,
    pub links: Vec<NetworkLink>,
    pub prefixes: Vec<NetworkBlocker>,
}

/// Planned subnet, gateway, and bridge MTU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPlan {
    pub subnet: String,
    pub gateway: String,
    pub mtu: u32,
    pub host_boot_id: String,
}

/// Declarative `nftables` firewall batch for a managed bridge network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFirewallPlan {
    pub network_id: String,
    pub host_boot_id: String,
    pub bridge: String,
    pub subnet: String,
    pub gateway: String,
    pub table_name: String,
    pub nft_json: String,
    pub policy_sha256: String,
}

/// Declarative `dnsmasq` configuration and systemd unit plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkServicePlan {
    pub network_id: String,
    pub host_boot_id: String,
    pub bridge: String,
    pub gateway: String,
    pub domain: String,
    pub generation: String,
    pub unit_name: String,
    pub config: String,
    pub config_sha256: String,
    pub unit: String,
}

/// Observed status of a transient systemd unit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitObservation {
    pub active: bool,
    pub pending: bool,
    pub invocation_id: String,
    pub cgroup: String,
    pub pid: u32,
    pub memory_current_bytes: Option<u64>,
}

/// Firecracker VMM execution state reported by `GET /`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmState {
    NotStarted,
    Running,
    Paused,
}

/// Sealed snapshot file metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Host compatibility fingerprint bound to a memory snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCompatibility {
    pub architecture: String,
    pub host_kernel: String,
    pub cpu_sha256: String,
    pub vmm_sha256: String,
    pub kernel_sha256: String,
    pub memory_bytes: u64,
}

/// Receipt produced by creating a Firecracker full memory+state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotArtifacts {
    pub id: String,
    pub suspension_id: String,
    pub machine_id: String,
    pub source_attempt_id: String,
    pub host_boot_id: String,
    pub compatibility: SnapshotCompatibility,
    pub memory: SnapshotFile,
    pub state: SnapshotFile,
    pub captured_at: String,
}

/// Private immutable invocation written to `launch.json` for `vmm-launch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmmInvocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_generation_id: Option<String>,
    pub attempt_id: String,
    pub machine_id: String,
    pub host_boot_id: String,
    pub vmm_sha256: String,
    pub uid: u32,
    pub gid: u32,
}

/// Desired broker relay binding for one running VM attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerRelaySpec {
    pub attempt_id: String,
    pub machine_id: String,
    pub jail_root: PathBuf,
    pub staging_dir: PathBuf,
    pub channel_dir: PathBuf,
    pub actor_uid: u32,
    pub vm_uid: u32,
    pub vm_gid: u32,
    pub port: u32,
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks that `id` is a 32-character lowercase hexadecimal resource identifier.
pub fn valid_hex_id(id: &str) -> bool {
    id.len() == 32 && is_lower_hex(id)
}

/// Checks that `digest` is a 64-character lowercase hexadecimal SHA-256 string.
pub fn valid_sha256(digest: &str) -> bool {
    digest.len() == 64 && is_lower_hex(digest)
}

/// Checks that `boot_id` matches the lowercase UUID format of `/proc/sys/kernel/random/boot_id`.
pub fn valid_boot_id(boot_id: &str) -> bool {
    let parts: Vec<&str> = boot_id.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts.iter().all(|p| is_lower_hex(p))
}

/// Checks that `pool` is a safe ZFS pool name without shell or dataset separators.
pub fn valid_pool_name(pool: &str) -> bool {
    let bytes = pool.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !pool.contains("..")
}

/// Checks that `path` is an absolute, clean, NUL-free, launch-safe path.
pub fn valid_launch_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2
        && bytes[0] == b'/'
        && !path.ends_with('/')
        && !path.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

/// Formats the canonical isolated account name `sw-vm-<short>` for `machine_id`.
pub fn identity_name_for_machine(machine_id: &str) -> CoreResult<String> {
    if !valid_hex_id(machine_id) {
        return Err(CoreError::invalid(
            "SW_IDENTITY_INVALID",
            format!("invalid machine id for identity allocation: {machine_id}"),
        ));
    }
    Ok(format!("{VM_ACCOUNT_PREFIX}{}", &machine_id[..16]))
}

/// Formats the GECOS marker comment binding an OS account to `machine_id`.
pub fn identity_marker(machine_id: &str) -> String {
    format!("Forge machine {machine_id}")
}

/// Checks that `identity` carries a valid `sw-vm-<short>` or legacy `forge-vm-<short>` name.
pub fn valid_identity_name(identity: &HostIdentityRecord) -> bool {
    if !valid_hex_id(&identity.machine_id) {
        return false;
    }
    let short = &identity.machine_id[..16];
    identity.name == format!("{VM_ACCOUNT_PREFIX}{short}")
        || identity.name == format!("{LEGACY_VM_ACCOUNT_PREFIX}{short}")
}

/// Formats the systemd unit name for a VM launch attempt.
pub fn vm_unit_name(machine_id: &str, attempt_id: &str) -> String {
    format!("forge-vm-{machine_id}-{attempt_id}.service")
}

/// Formats the jail root directory path for an attempt under `state_dir`.
pub fn jail_root_path(state_dir: &Path, attempt_id: &str) -> PathBuf {
    state_dir
        .join("j")
        .join("firecracker")
        .join(attempt_id)
        .join("root")
}

/// Formats the host path to Firecracker's jailed API socket (`<jail_root>/a.sock`).
pub fn jail_api_socket_path(state_dir: &Path, attempt_id: &str) -> PathBuf {
    jail_root_path(state_dir, attempt_id).join(JAIL_API_SOCKET_NAME)
}

/// Formats the host path to Firecracker's jailed vsock socket (`<jail_root>/v.sock`).
pub fn jail_vsock_socket_path(state_dir: &Path, attempt_id: &str) -> PathBuf {
    jail_root_path(state_dir, attempt_id).join(JAIL_VSOCK_SOCKET_NAME)
}

/// Normalizes a snapshot tag to Go's `@bootstrap` or `@forge-<id>` naming.
pub fn normalize_snapshot_tag(snapshot_id: &str) -> String {
    if snapshot_id == TEMPLATE_SNAPSHOT_NAME || snapshot_id.starts_with(SNAPSHOT_PREFIX) {
        snapshot_id.to_owned()
    } else {
        format!("{SNAPSHOT_PREFIX}{snapshot_id}")
    }
}

/// Truncates the first stderr line of a host command to a bounded diagnostic string.
pub fn first_stderr_reason(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.trim().lines().next().unwrap_or("").trim();
    if line.len() > 256 {
        let mut end = 256;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &line[..end])
    } else {
        line.to_owned()
    }
}

/// Parses an unsigned integer strictly (digits only, no surrounding whitespace).
pub fn parse_zfs_number(value: &str) -> CoreResult<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::invalid(
            "SW_ZFS_PARSE",
            format!("invalid numeric ZFS observation: {value}"),
        ));
    }
    value
        .parse::<u64>()
        .map_err(|err| CoreError::invalid("SW_ZFS_PARSE", format!("invalid ZFS number: {err}")))
}

/// Reads the current Linux host boot ID from `/proc/sys/kernel/random/boot_id`.
#[cfg(target_os = "linux")]
pub fn current_host_boot_id() -> CoreResult<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|err| CoreError::io("read /proc/sys/kernel/random/boot_id", err))?;
    let id = raw.trim().to_owned();
    if !valid_boot_id(&id) {
        return Err(CoreError::invalid(
            "SW_HOST_BOOT_ID",
            "invalid host boot identity",
        ));
    }
    Ok(id)
}

#[cfg(not(target_os = "linux"))]
pub fn current_host_boot_id() -> CoreResult<String> {
    Err(CoreError::Unsupported(UNSUPPORTED_LINUX_MSG))
}

/// Convenience helper returning `CoreError::Unsupported(UNSUPPORTED_LINUX_MSG)`.
pub fn unsupported_linux<T>() -> CoreResult<T> {
    Err(CoreError::Unsupported(UNSUPPORTED_LINUX_MSG))
}

/// Extracts serialized JSON bytes from an optional boot config value.
pub fn json_config_bytes(value: &Option<Value>) -> CoreResult<Vec<u8>> {
    match value {
        Some(v) => Ok(serde_json::to_vec(v)?),
        None => Err(CoreError::invalid(
            "SW_LAUNCH_CONFIG",
            "launch plan is missing boot_config",
        )),
    }
}
