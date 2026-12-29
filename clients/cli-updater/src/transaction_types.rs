//! Core configuration, option, and result types for updater transactions.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::free_bytes;
use sw_client_cli_core::process::{CommandRunner, ExecRunner};
use sw_client_cli_core::version;

use crate::daemon_gate::DaemonRunning;
use crate::https::HttpsReleaseSource;
use crate::layout::{DevOverride, LINUX_MACHINED_TARGET, RealClock, UpdaterClock, install_root};
use crate::manifest::{ReleaseManifest, supported_host};
use crate::manifest_binary::verify_release_component;
use crate::trust_roots::TrustRootsConfig;

/// Default disk space safety margin (64 MiB).
pub const DISK_PREFLIGHT_MARGIN_BYTES: u64 = 64 << 20;
/// Default health-gate timeout after daemon give-way (15s).
pub const DEFAULT_HEALTH_GATE_TIMEOUT_MS: u64 = 15_000;
/// Default `--wait-for-drain` timeout (5 minutes).
pub const DEFAULT_DRAIN_TIMEOUT_MS: u64 = 5 * 60 * 1_000;
/// Default `--wait-for-drain` poll interval (2 seconds).
pub const DEFAULT_DRAIN_POLL_MS: u64 = 2_000;

/// Callback type returning available disk bytes for a path.
pub type DiskProbe<'a> = dyn Fn(&Path) -> CliResult<u64> + 'a;
/// Callback reconciling init-system supervisors before daemon transition (`apply_daemon -> stopped`).
pub type ReconcileSupervisorFn = Arc<dyn Fn(bool) -> CliResult<bool> + Send + Sync>;
/// Callback probing a running daemon on a Unix socket.
pub type ProbeDaemonFn = Arc<dyn Fn(&Path) -> CliResult<Option<DaemonRunning>> + Send + Sync>;
/// Callback asking a running daemon to give way `(socket, daemon_id)`.
pub type GiveWayDaemonFn = Arc<dyn Fn(&Path, &str) -> CliResult<()> + Send + Sync>;
/// Callback for stopping or starting the host daemon via an init system.
pub type DaemonLifecycleFn = Arc<dyn Fn() -> CliResult<()> + Send + Sync>;

/// Host environment and injectable seams passed to updater operations.
pub struct UpdaterOptions<'a> {
    /// User home directory owning `~/.local/share/somewhere`.
    pub home_dir: &'a Path,
    /// Running CLI version string.
    pub current_version: String,
    /// Go-style OS name (`linux`, `darwin`).
    pub host_os: String,
    /// Go-style arch name (`amd64`, `arm64`).
    pub host_arch: String,
    /// Optional daemon Unix socket override.
    pub daemon_socket: Option<PathBuf>,
    /// Optional daemon store DB override (`swd.db`).
    pub store_path: Option<PathBuf>,
    /// Optional operator `allowed_signers` file override.
    pub signers_path: Option<PathBuf>,
    /// Optional trust roots override (tests).
    pub trust_roots: Option<&'a TrustRootsConfig>,
    /// Allowed `SHA256:<43>` dev signer fingerprints.
    pub allow_dev_signers: Vec<String>,
    /// Default release channel from config (`updates.channel`).
    pub default_channel: String,
    /// Default mirror/manifest URL from config (`updates.manifest_url`).
    pub default_manifest_url: String,
    /// Return channel recorded in `dev-override.json` (defaults to `default_channel` or `stable`).
    pub return_channel: String,
    /// Optional `PATH` override for `sw` shadow detection.
    pub path_env: Option<String>,
    /// Optional release source override.
    pub source: Option<HttpsReleaseSource>,
    /// Optional command runner override.
    pub runner: Option<Arc<dyn CommandRunner>>,
    /// Optional clock override.
    pub clock: Option<Arc<dyn UpdaterClock>>,
    /// Optional free-disk-bytes probe override (tests).
    pub disk_available: Option<&'a DiskProbe<'a>>,
    /// Optional privileged helper target override (tests).
    pub privileged_targets: Option<&'a [(String, PathBuf)]>,
    /// Drain timeout override (ms).
    pub drain_timeout_ms: Option<u64>,
    /// Drain poll interval override (ms).
    pub drain_poll_ms: Option<u64>,
    /// Health-gate timeout override (ms).
    pub health_gate_timeout_ms: Option<u64>,
    /// Health-gate poll interval override (ms).
    pub health_gate_poll_ms: Option<u64>,
    /// Maximum time waiting for an old daemon to finish giving way (ms).
    pub give_way_wait_ms: Option<u64>,
    /// Optional supervisor reconciliation hook (`apply_daemon -> stopped`).
    pub reconcile_supervisor: Option<ReconcileSupervisorFn>,
    /// Optional daemon probe hook (tests).
    pub probe_daemon: Option<ProbeDaemonFn>,
    /// Optional daemon give-way hook (tests).
    pub give_way_daemon: Option<GiveWayDaemonFn>,
    /// Optional daemon stop hook (tests).
    pub stop_daemon: Option<DaemonLifecycleFn>,
    /// Optional previous-daemon start hook (tests).
    pub start_previous_daemon: Option<DaemonLifecycleFn>,
    /// Skip ELF/Mach-O binary format checks when running with fake test fixtures.
    pub skip_binary_verify: bool,
    /// Optional interactive/idle override (`Some((busy, reason))`).
    pub idle_override: Option<(bool, String)>,
}

impl std::fmt::Debug for UpdaterOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdaterOptions")
            .field("home_dir", &self.home_dir)
            .field("current_version", &self.current_version)
            .field("host_os", &self.host_os)
            .field("host_arch", &self.host_arch)
            .finish_non_exhaustive()
    }
}

impl<'a> UpdaterOptions<'a> {
    /// Creates default production options for `home_dir`.
    pub fn new(home_dir: &'a Path, current_version: impl Into<String>) -> Self {
        Self {
            home_dir,
            current_version: current_version.into(),
            host_os: version::go_os().to_owned(),
            host_arch: version::go_arch().to_owned(),
            daemon_socket: None,
            store_path: None,
            signers_path: None,
            trust_roots: None,
            allow_dev_signers: Vec::new(),
            default_channel: String::new(),
            default_manifest_url: String::new(),
            return_channel: String::new(),
            path_env: None,
            source: None,
            runner: None,
            clock: None,
            disk_available: None,
            privileged_targets: None,
            drain_timeout_ms: None,
            drain_poll_ms: None,
            health_gate_timeout_ms: None,
            health_gate_poll_ms: None,
            give_way_wait_ms: None,
            reconcile_supervisor: None,
            probe_daemon: None,
            give_way_daemon: None,
            stop_daemon: None,
            start_previous_daemon: None,
            skip_binary_verify: false,
            idle_override: None,
        }
    }

    pub(crate) fn platform(&self) -> String {
        format!("{}-{}", self.host_os, self.host_arch)
    }

    pub(crate) fn clock(&self) -> Arc<dyn UpdaterClock> {
        self.clock.clone().unwrap_or_else(|| Arc::new(RealClock))
    }

    pub(crate) fn runner(&self) -> Arc<dyn CommandRunner> {
        self.runner.clone().unwrap_or_else(|| Arc::new(ExecRunner))
    }

    pub(crate) fn socket_path(&self) -> PathBuf {
        self.daemon_socket
            .clone()
            .unwrap_or_else(|| self.home_dir.join(".local/state/somewhere/sw-api.sock"))
    }

    pub(crate) fn store_path(&self) -> PathBuf {
        self.store_path
            .clone()
            .unwrap_or_else(|| self.home_dir.join(".local/state/somewhere/swd.db"))
    }

    pub(crate) fn path_env(&self) -> String {
        self.path_env
            .clone()
            .unwrap_or_else(|| std::env::var("PATH").unwrap_or_default())
    }

    pub(crate) fn validate_host(&self) -> CliResult<()> {
        if self.home_dir.as_os_str().is_empty() {
            return Err(CliError::new(
                "SW_HOME_UNAVAILABLE",
                "cannot determine user home",
            ));
        }
        if !supported_host(&self.host_os, &self.host_arch) {
            return Err(CliError::new(
                "SW_UPDATE_HOST_REQUIRED",
                format!("unsupported host {}/{}", self.host_os, self.host_arch),
            ));
        }
        Ok(())
    }

    pub(crate) fn privileged_target(&self, component: &str) -> Option<PathBuf> {
        if let Some(map) = self.privileged_targets {
            return map
                .iter()
                .find(|(k, _)| k == component)
                .map(|(_, v)| v.clone());
        }
        (self.host_os == "linux" && component == "sw-machined")
            .then(|| PathBuf::from(LINUX_MACHINED_TARGET))
    }

    pub(crate) fn check_disk(&self, manifest: &ReleaseManifest, extra: usize) -> CliResult<()> {
        let mut total = u64::try_from(extra).unwrap_or(0);
        for plat in manifest.platforms.values() {
            for comp in plat.components.values() {
                if comp.size > 0 {
                    total = total.saturating_add(comp.size as u64);
                }
            }
        }
        let required = total
            .saturating_mul(2)
            .saturating_add(DISK_PREFLIGHT_MARGIN_BYTES);
        let root = install_root(self.home_dir);
        let avail = if let Some(probe) = self.disk_available {
            probe(&root)?
        } else {
            let mut cur = root.clone();
            while !cur.exists() && cur.pop() {}
            free_bytes(&cur)?
        };
        if avail < required {
            return Err(CliError::new(
                "SW_UPDATE_DISK_SPACE",
                format!("insufficient disk space: need {required} bytes, have {avail} bytes"),
            ));
        }
        Ok(())
    }

    pub(crate) fn verify_component(
        &self,
        path: &Path,
        platform: &str,
        name: &str,
    ) -> CliResult<()> {
        if self.skip_binary_verify {
            Ok(())
        } else {
            verify_release_component(path, platform, name)
        }
    }
}

/// Options for one update invocation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstallOptions {
    /// Requested exact release version.
    #[serde(default)]
    pub version: String,
    /// Local dist directory (`--from`).
    #[serde(default)]
    pub from: String,
    /// Apply the daemon and wait for health gate.
    #[serde(default)]
    pub apply_daemon: bool,
    /// Optional `allowed_signers` path override.
    #[serde(default)]
    pub signers_path: String,
    /// Optional `allow_dev_signers` override.
    #[serde(default)]
    pub allow_dev_signers: Option<Vec<String>>,
    /// Channel override (`stable`, `beta`, `canary`).
    #[serde(default)]
    pub channel: String,
    /// HTTPS mirror URL override.
    #[serde(default)]
    pub mirror_url: String,
    /// Verify and stage without flipping `current`.
    #[serde(default)]
    pub stage_only: bool,
    /// Poll `--check-store` while `SW_GENERATION_PINNED` is returned.
    #[serde(default)]
    pub wait_for_drain: bool,
    /// Defer activation if the host is busy.
    #[serde(default)]
    pub if_idle: bool,
    /// Activate an already-committed release directory under `releases/`.
    #[serde(default)]
    pub staged: String,
    /// Pin canonical manifest digest (`sha256:<hex>`).
    #[serde(default)]
    pub expect_manifest_digest: String,
    /// Return channel recorded in `dev-override.json`.
    #[serde(default)]
    pub return_channel: String,
    /// Permit downgrading below recorded anti-rollback floor.
    #[serde(default)]
    pub allow_downgrade: bool,
}

/// Result of an update, rollback, or privileged finalization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    /// Installed or activated version.
    pub version: String,
    /// Active CLI symlink path (`~/.local/bin/somewhere`).
    pub active_path: String,
    /// Previous target path.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub previous_target: String,
    /// Canonical manifest digest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_digest: String,
    /// Release directory path under `releases/`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_dir: String,
    /// Verified signing principal.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer_principal: String,
    /// True if daemon link/restart was applied.
    #[serde(default, skip_serializing_if = "is_false")]
    pub daemon_applied: bool,
    /// True if staged without activating.
    #[serde(default, skip_serializing_if = "is_false")]
    pub staged: bool,
    /// True if `--if-idle` deferred activation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deferred: bool,
    /// Deferral reason text.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub defer_reason: String,
    /// True if `--wait-for-drain` waited for pinned operations.
    #[serde(default, skip_serializing_if = "is_false")]
    pub waited_for_drain: bool,
    /// True if a root-owned helper needs `finalize-privileged`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pending_privileged: bool,
    /// Command hint for finalizing privileged helpers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub privileged_hint: String,
    /// Managed sibling units restarted after daemon health gate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restarted_siblings: Vec<String>,
    /// Recorded dev override lease when activating a local build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_override: Option<DevOverride>,
    /// True if an existing dev override lease was cleared.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cleared_dev_override: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub(crate) struct TxInput {
    pub(crate) release_version: String,
    pub(crate) release_dir_name: String,
    pub(crate) manifest: ReleaseManifest,
    pub(crate) canonical_bytes: Vec<u8>,
    pub(crate) sig_bytes: Vec<u8>,
    pub(crate) manifest_digest: String,
    pub(crate) signer_principal: String,
    pub(crate) source_dir: PathBuf,
    pub(crate) apply_daemon: bool,
    pub(crate) stage_only: bool,
    pub(crate) wait_for_drain: bool,
    pub(crate) if_idle: bool,
    pub(crate) return_channel: String,
    pub(crate) allow_downgrade: bool,
    pub(crate) signers_path: String,
    pub(crate) allow_dev_signers: Option<Vec<String>>,
    pub(crate) tx_start_ms: i64,
    pub(crate) from_digest: String,
    pub(crate) health_gate_ms: i64,
}
