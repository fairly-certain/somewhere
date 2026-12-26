//! Passive, non-blocking host pressure observer wired through [`sw_core::ActivitySink`].
//!
//! Reads Linux `/proc` + cgroup v2 (or macOS sysctl/Mach VM counters) without shelling out,
//! caches snapshots for 5 seconds, applies 2-sample downward hysteresis on `Saturated -> Moderate`,
//! uses canonical `Digest` early cutoff to avoid churn on intra-band jitter, and triggers
//! cursor-sequenced `providers` View refreshes on `PressureBand` transitions.
#![cfg_attr(
    target_os = "macos",
    expect(
        unsafe_code,
        reason = "getloadavg, sysctlbyname, and host_statistics64 through libc"
    )
)]

use std::collections::BTreeSet;
use std::fmt;
#[cfg(any(target_os = "linux", test))]
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::{Clock, HostPressure, HostPressureSource, Instance, PressureBand};
use sw_core::{ActivityPhase, ActivitySink, Composer, Daemon, OperationActivity};
use sw_digest::{Digest, Payload};
use sw_kernel::{OperationId, Principal};
use tokio::sync::watch;

use crate::config::{Config, HOST_INSTANCE, HostPressureConfig};

/// Heavy execution capabilities whose active count contributes to host pressure.
pub const HEAVY_CAPABILITIES: &[&str] = &[
    sw_names::BUILD_RUN_V1,
    sw_names::TEST_RUN_V1,
    sw_names::WORKSPACE_RUN_V1,
    sw_names::MACHINE_EXEC_V1,
];

/// Background [`monitor`] sleep interval while pressure is [`PressureBand::Quiet`] and no heavy
/// operations are active.
const IDLE_MONITOR_INTERVAL: SignedDuration = SignedDuration::from_secs(30);

/// Returns true if `capability` counts as an active heavy job for [`HostPressure`].
pub fn is_heavy_capability(capability: &str) -> bool {
    HEAVY_CAPABILITIES.contains(&capability)
}

/// Configurable band thresholds, hysteresis, and cache TTL for [`HostPressureTracker`].
#[derive(Debug, Clone, PartialEq)]
pub struct HostPressureThresholds {
    pub saturated_cpu_load_ratio: f64,
    pub moderate_cpu_load_ratio: f64,
    pub saturated_exit_cpu_load_ratio: f64,
    pub saturated_mem_available_mib: u64,
    pub moderate_mem_available_mib: u64,
    pub saturated_heavy_jobs: u32,
    pub moderate_heavy_jobs: u32,
    pub hysteresis_samples: u32,
    pub cache_ttl: SignedDuration,
}

impl Default for HostPressureThresholds {
    fn default() -> Self {
        Self {
            saturated_cpu_load_ratio: 0.75,
            moderate_cpu_load_ratio: 0.45,
            saturated_exit_cpu_load_ratio: 0.65,
            saturated_mem_available_mib: 6144,
            moderate_mem_available_mib: 12288,
            saturated_heavy_jobs: 2,
            moderate_heavy_jobs: 1,
            hysteresis_samples: 2,
            cache_ttl: SignedDuration::from_secs(5),
        }
    }
}

impl HostPressureThresholds {
    /// Builds thresholds from optional `placement.host_pressure` configuration.
    pub fn from_config(cfg: Option<&HostPressureConfig>) -> Self {
        let mut d = Self::default();
        let Some(cfg) = cfg else {
            return d;
        };
        if let Some(v) = cfg.saturated_cpu_load_ratio {
            d.saturated_cpu_load_ratio = v;
        }
        if let Some(v) = cfg.moderate_cpu_load_ratio {
            d.moderate_cpu_load_ratio = v;
        }
        if let Some(v) = cfg.saturated_exit_cpu_load_ratio {
            d.saturated_exit_cpu_load_ratio = v;
        }
        if let Some(v) = cfg.saturated_mem_available_mib {
            d.saturated_mem_available_mib = v;
        }
        if let Some(v) = cfg.moderate_mem_available_mib {
            d.moderate_mem_available_mib = v;
        }
        if let Some(v) = cfg.saturated_heavy_jobs {
            d.saturated_heavy_jobs = v;
        }
        if let Some(v) = cfg.moderate_heavy_jobs {
            d.moderate_heavy_jobs = v;
        }
        if let Some(secs) = cfg.cache_ttl_seconds.filter(|&s| s > 0) {
            d.cache_ttl = SignedDuration::from_secs(i64::try_from(secs).unwrap_or(5));
        }
        d
    }
}

/// Raw host CPU and memory metrics before band classification.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RawHostSample {
    pub cpu_load_ratio: f64,
    pub mem_available_mib: u64,
    pub mem_total_mib: u64,
}

/// Abstracts host metric probing for deterministic testing.
pub trait MetricsProbe: Send + Sync + fmt::Debug {
    fn probe(&self) -> RawHostSample;
}

/// Native non-blocking host OS metrics reader.
#[derive(Debug, Default)]
pub struct SystemMetricsProbe;

impl MetricsProbe for SystemMetricsProbe {
    fn probe(&self) -> RawHostSample {
        probe_os()
    }
}

#[derive(Debug)]
struct TrackerState {
    active_heavy_ops: BTreeSet<OperationId>,
    band: PressureBand,
    downward_streak: u32,
    last_digest: Option<Digest<Payload>>,
    last_pressure: Option<HostPressure>,
    cached_at: Option<Timestamp>,
    transition_seq: u64,
}

impl Default for TrackerState {
    fn default() -> Self {
        Self {
            active_heavy_ops: BTreeSet::new(),
            band: PressureBand::Quiet,
            downward_streak: 0,
            last_digest: None,
            last_pressure: None,
            cached_at: None,
            transition_seq: 0,
        }
    }
}

/// Thread-safe, 5-second-cached host pressure tracker implementing [`ActivitySink`] and
/// [`HostPressureSource`].
#[derive(Debug)]
pub struct HostPressureTracker {
    clock: Arc<dyn Clock>,
    thresholds: HostPressureThresholds,
    probe: Arc<dyn MetricsProbe>,
    state: Mutex<TrackerState>,
    transitions_tx: watch::Sender<u64>,
    monitor_wake: tokio::sync::Notify,
}

impl HostPressureTracker {
    pub fn new(clock: Arc<dyn Clock>, thresholds: HostPressureThresholds) -> Self {
        Self::with_probe(clock, thresholds, Arc::new(SystemMetricsProbe))
    }

    pub fn with_probe(
        clock: Arc<dyn Clock>,
        thresholds: HostPressureThresholds,
        probe: Arc<dyn MetricsProbe>,
    ) -> Self {
        let (transitions_tx, _) = watch::channel(0_u64);
        Self {
            clock,
            thresholds,
            probe,
            state: Mutex::new(TrackerState::default()),
            transitions_tx,
            monitor_wake: tokio::sync::Notify::new(),
        }
    }

    /// Returns the count of currently running heavy Operations.
    pub fn active_heavy_jobs(&self) -> u32 {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        u32::try_from(state.active_heavy_ops.len()).unwrap_or(u32::MAX)
    }

    /// Monotonic count of confirmed [`PressureBand`] transitions (after hysteresis and Digest cutoff).
    pub fn transition_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .transition_seq
    }

    /// Subscribes to [`PressureBand`] transition sequence changes.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.transitions_tx.subscribe()
    }

    /// Returns the sleep interval [`monitor`] should wait before the next sample:
    /// [`IDLE_MONITOR_INTERVAL`] (at least `cache_ttl`) while quiet with no active heavy jobs, or
    /// `cache_ttl` (at least 1 s) whenever pressure is elevated or heavy work is running.
    fn next_monitor_interval(&self) -> SignedDuration {
        let active_interval = self.thresholds.cache_ttl.max(SignedDuration::from_secs(1));
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.band == PressureBand::Quiet && state.active_heavy_ops.is_empty() {
            active_interval.max(IDLE_MONITOR_INTERVAL)
        } else {
            active_interval
        }
    }

    /// Returns the 5-second-cached [`HostPressure`], sampling the OS only when the cache has
    /// expired or was invalidated by a heavy-job start/settle event.
    pub fn pressure(&self) -> HostPressure {
        let now = self.clock.now();
        {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let (Some(cached_at), Some(cached)) = (state.cached_at, state.last_pressure.as_ref())
                && now.duration_since(cached_at) < self.thresholds.cache_ttl
            {
                return cached.clone();
            }
        }
        let sample = self.probe.probe();
        let mut notify_seq: Option<u64> = None;
        let pressure = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let active_heavy_jobs = u32::try_from(state.active_heavy_ops.len()).unwrap_or(u32::MAX);
            let cpu_load_ratio = if sample.cpu_load_ratio.is_finite() {
                sample.cpu_load_ratio.max(0.0)
            } else {
                0.0
            };
            let (next_band, next_streak) = classify_with_hysteresis(
                state.band,
                state.downward_streak,
                cpu_load_ratio,
                sample.mem_available_mib,
                active_heavy_jobs,
                &self.thresholds,
            );
            state.band = next_band;
            state.downward_streak = next_streak;

            let digest = canonical_band_digest(next_band);
            let band_changed = match (&state.last_digest, digest.as_ref()) {
                (None, _) => next_band != PressureBand::Quiet,
                (Some(prev), Some(curr)) => prev != curr,
                (Some(_), None) => false,
            };
            if let Some(curr) = digest {
                state.last_digest = Some(curr);
            }
            if band_changed {
                state.transition_seq = state.transition_seq.saturating_add(1);
                notify_seq = Some(state.transition_seq);
            }

            let snapshot = HostPressure {
                cpu_load_ratio,
                mem_available_mib: sample.mem_available_mib,
                mem_total_mib: sample.mem_total_mib,
                active_heavy_jobs,
                band: next_band,
                observed_at: now,
            };
            state.last_pressure = Some(snapshot.clone());
            state.cached_at = Some(now);
            snapshot
        };
        if let Some(seq) = notify_seq {
            let _ = self.transitions_tx.send(seq);
        }
        pressure
    }
}

impl HostPressureSource for HostPressureTracker {
    fn pressure(&self) -> HostPressure {
        HostPressureTracker::pressure(self)
    }
}

impl ActivitySink for HostPressureTracker {
    fn on_operation_activity(&self, event: &OperationActivity) {
        if !is_heavy_capability(event.capability.as_str()) {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = match event.phase {
            ActivityPhase::Begun => state.active_heavy_ops.insert(event.operation),
            ActivityPhase::Settled(_) => state.active_heavy_ops.remove(&event.operation),
        };
        if changed {
            state.cached_at = None;
        }
        drop(state);
        if changed {
            self.monitor_wake.notify_one();
        }
    }
}

fn canonical_band_digest(band: PressureBand) -> Option<Digest<Payload>> {
    let payload = json!({ "band": band.as_str() }).to_string();
    sw_digest::digest::<Payload>(&payload).ok()
}

fn classify_with_hysteresis(
    current: PressureBand,
    downward_streak: u32,
    cpu_load_ratio: f64,
    mem_available_mib: u64,
    active_heavy_jobs: u32,
    t: &HostPressureThresholds,
) -> (PressureBand, u32) {
    let raw_saturated = cpu_load_ratio >= t.saturated_cpu_load_ratio
        || mem_available_mib < t.saturated_mem_available_mib
        || active_heavy_jobs >= t.saturated_heavy_jobs;
    let raw_moderate = cpu_load_ratio >= t.moderate_cpu_load_ratio
        || mem_available_mib < t.moderate_mem_available_mib
        || active_heavy_jobs >= t.moderate_heavy_jobs;
    let raw_band = if raw_saturated {
        PressureBand::Saturated
    } else if raw_moderate {
        PressureBand::Moderate
    } else {
        PressureBand::Quiet
    };

    if current == PressureBand::Saturated {
        let can_step_down = cpu_load_ratio < t.saturated_exit_cpu_load_ratio
            && mem_available_mib >= t.saturated_mem_available_mib
            && active_heavy_jobs < t.saturated_heavy_jobs;
        if can_step_down {
            let next_streak = downward_streak.saturating_add(1);
            if next_streak >= t.hysteresis_samples.max(1) {
                return (raw_band, 0);
            }
            return (PressureBand::Saturated, next_streak);
        }
        return (PressureBand::Saturated, 0);
    }
    (raw_band, 0)
}

/// Attaches a [`HostPressureTracker`] to `composer` as an [`ActivitySink`] and returns it.
pub fn attach(
    composer: &mut Composer,
    config: &Config,
    clock: Arc<dyn Clock>,
) -> Arc<HostPressureTracker> {
    let thresholds = HostPressureThresholds::from_config(config.placement.host_pressure.as_ref());
    let tracker = Arc::new(HostPressureTracker::new(clock, thresholds));
    composer.activity_sink(tracker.clone());
    tracker
}

/// Whether `instance` runs workloads on the local host (as opposed to a remote cloud provider),
/// decided from its declared [`sw_compute::DataLocality`] and [`sw_compute::Constraints`]
/// rather than provider kind names.
pub(crate) fn is_local_instance(instance: &Instance) -> bool {
    if let Some(locality) = instance.placement.data_locality.as_ref() {
        if locality.residency == Some(sw_compute::DataResidency::Local)
            || locality.jurisdiction == Some(sw_compute::DataJurisdiction::Local)
        {
            return true;
        }
        if locality.region.is_some()
            || locality.residency.is_some()
            || locality.jurisdiction.is_some()
        {
            return false;
        }
    }
    instance.id.as_str() == HOST_INSTANCE
        || !instance.constraints.hosts.is_empty()
        || instance.constraints.channel
}

/// Binds `tracker` as [`Instance::host_pressure`] when `instance` runs on the local host.
pub fn bind_local(instance: &mut Instance, tracker: &Arc<HostPressureTracker>) {
    if is_local_instance(instance) {
        instance.host_pressure = Some(tracker.clone());
    }
}

/// Attaches a [`HostPressureTracker`] to `composer`, binds local instances, and returns it.
pub fn wire(
    composer: &mut Composer,
    config: &Config,
    clock: &Arc<dyn Clock>,
    instances: &mut [Instance],
) -> Arc<HostPressureTracker> {
    let tracker = attach(composer, config, clock.clone());
    for instance in instances {
        bind_local(instance, &tracker);
    }
    tracker
}

/// Spawns [`monitor`] on `background`.
pub fn spawn(
    background: &mut tokio::task::JoinSet<()>,
    tracker: Arc<HostPressureTracker>,
    daemon: &Daemon,
    no_schedules: bool,
) {
    background.spawn(monitor(tracker, daemon.clone(), no_schedules));
}

/// Background sampler emitting a cursor-sequenced `providers` View refresh on band transitions.
pub async fn monitor(tracker: Arc<HostPressureTracker>, daemon: Daemon, no_schedules: bool) {
    if no_schedules {
        return;
    }
    let mut last_seq = tracker.transition_seq();
    loop {
        let notified = tracker.monitor_wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let interval = tracker.next_monitor_interval();
        tokio::select! {
            _ = notified => {}
            _ = tracker.clock.sleep(interval) => {}
        }
        let _ = tracker.pressure();
        let seq = tracker.transition_seq();
        if seq != last_seq {
            last_seq = seq;
            let _ = daemon
                .refresh_view_if_stale("providers", 0, 0, Principal::Daemon(daemon.info().id))
                .await;
        }
    }
}

#[cfg(any(target_os = "linux", test))]
const CGROUP_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(target_os = "linux")]
static SELF_CGROUP_V2_REL: Mutex<Option<(std::time::Duration, PathBuf)>> = Mutex::new(None);

#[cfg(target_os = "linux")]
static CGROUP_CLOCK_ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[cfg(any(target_os = "linux", test))]
fn cached_cgroup_v2_rel(
    cache: &Mutex<Option<(std::time::Duration, PathBuf)>>,
    cgroup_file: &Path,
    now_elapsed: std::time::Duration,
) -> Option<PathBuf> {
    {
        let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cached_at, ref rel)) = *guard
            && now_elapsed.saturating_sub(cached_at) < CGROUP_CACHE_TTL
        {
            return Some(rel.clone());
        }
    }
    // Never cache `None` permanently so transient read failures retry on the next sample.
    let fresh = read_cgroup_v2_rel(cgroup_file);
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = fresh.as_ref().map(|rel| (now_elapsed, rel.clone()));
    fresh
}

#[cfg(target_os = "linux")]
fn probe_os() -> RawHostSample {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    #[expect(
        clippy::disallowed_methods,
        reason = "bounded monotonic TTL for refreshing /proc/self/cgroup path"
    )]
    let origin = *CGROUP_CLOCK_ORIGIN.get_or_init(std::time::Instant::now);
    let now_elapsed = origin.elapsed();
    let cgroup_rel = cached_cgroup_v2_rel(
        &SELF_CGROUP_V2_REL,
        Path::new("/proc/self/cgroup"),
        now_elapsed,
    );
    probe_linux_with_cgroup(
        Path::new("/proc"),
        Path::new("/sys/fs/cgroup"),
        cpus,
        cgroup_rel.as_deref(),
    )
}

#[cfg(test)]
fn probe_linux_at(proc_root: &Path, cgroup_root: &Path, host_cpus: f64) -> RawHostSample {
    let cgroup_rel = read_cgroup_v2_rel(&proc_root.join("self/cgroup"));
    probe_linux_with_cgroup(proc_root, cgroup_root, host_cpus, cgroup_rel.as_deref())
}

#[cfg(any(target_os = "linux", test))]
fn probe_linux_with_cgroup(
    proc_root: &Path,
    cgroup_root: &Path,
    host_cpus: f64,
    cgroup_rel: Option<&Path>,
) -> RawHostSample {
    let mut effective_cpus = host_cpus.max(1.0);
    let (mut mem_total_mib, mut mem_available_mib) = read_proc_meminfo(&proc_root.join("meminfo"));
    let load1 = read_proc_load1(&proc_root.join("loadavg"));

    if let Some(rel) = cgroup_rel {
        let mut cursor = rel;
        loop {
            let dir = if cursor.as_os_str() == "." {
                cgroup_root.to_path_buf()
            } else {
                cgroup_root.join(cursor)
            };
            if let Some(quota_cpus) = read_cgroup_cpu_max(&dir.join("cpu.max")) {
                effective_cpus = effective_cpus.min(quota_cpus);
            }
            if let Some((limit_mib, avail_mib)) = read_cgroup_memory(&dir) {
                if mem_total_mib == 0 {
                    mem_total_mib = limit_mib;
                } else {
                    mem_total_mib = mem_total_mib.min(limit_mib);
                }
                mem_available_mib = mem_available_mib.min(avail_mib);
            }
            if cursor.as_os_str() == "." {
                break;
            }
            cursor = match cursor.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
        }
    }

    let cpu_load_ratio = (load1 / effective_cpus.max(0.01)).max(0.0);
    RawHostSample {
        cpu_load_ratio,
        mem_available_mib,
        mem_total_mib,
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_proc_meminfo(path: &Path) -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (0, 0);
    };
    let mut total_kib: u64 = 0;
    let mut avail_kib: u64 = 0;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(num) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kib = num,
            "MemAvailable" => avail_kib = num,
            _ => {}
        }
    }
    (total_kib / 1024, avail_kib / 1024)
}

#[cfg(any(target_os = "linux", test))]
fn read_proc_load1(path: &Path) -> f64 {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0.0;
    };
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup_v2_rel(path: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(raw) = line.strip_prefix("0::/") {
            let cleaned: PathBuf = Path::new(raw.trim())
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .collect();
            return Some(if cleaned.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                cleaned
            });
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup_cpu_max(path: &Path) -> Option<f64> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut parts = text.split_whitespace();
    let quota = parts.next()?;
    let period = parts.next()?.parse::<u64>().ok()?;
    if quota == "max" || period == 0 {
        return None;
    }
    let limit = quota.parse::<u64>().ok()?;
    (limit > 0).then_some(limit as f64 / period as f64)
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup_memory(dir: &Path) -> Option<(u64, u64)> {
    let max_raw = std::fs::read_to_string(dir.join("memory.max")).ok()?;
    let trimmed = max_raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let max_bytes = trimmed.parse::<u64>().ok()?;
    let cur_raw = std::fs::read_to_string(dir.join("memory.current")).ok()?;
    let cur_bytes = cur_raw.trim().parse::<u64>().ok()?;
    let avail_bytes = max_bytes.saturating_sub(cur_bytes);
    Some((max_bytes / (1024 * 1024), avail_bytes / (1024 * 1024)))
}

#[cfg(target_os = "macos")]
fn probe_os() -> RawHostSample {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let mut load = [0.0_f64; 1];
    // SAFETY: `load` has room for 1 `c_double` and `nelem` is 1.
    let load1 = if unsafe { libc::getloadavg(load.as_mut_ptr(), 1) } == 1 {
        load[0].max(0.0)
    } else {
        0.0
    };

    let mut mem_bytes: u64 = 0;
    let mut mem_len = std::mem::size_of::<u64>();
    let name = c"hw.memsize";
    // SAFETY: `name` is a NUL-terminated static C string, `mem_bytes` is valid writable u64
    // storage, and `mem_len` holds its byte size.
    let rc_mem = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut mem_bytes).cast(),
            &raw mut mem_len,
            std::ptr::null_mut(),
            0,
        )
    };
    let mem_total_mib = if rc_mem == 0 {
        mem_bytes / (1024 * 1024)
    } else {
        0
    };

    // SAFETY: `_SC_PAGESIZE` is a valid sysconf name returning > 0 on macOS.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_bytes = u64::try_from(page_size).unwrap_or(4096);
    let mut vm = std::mem::MaybeUninit::<libc::vm_statistics64_data_t>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    #[allow(deprecated)]
    // SAFETY: `mach_host_self()` returns the host port and `vm` has `HOST_VM_INFO64_COUNT`
    // integer words of writable storage.
    let rc_vm = unsafe {
        libc::host_statistics64(
            libc::mach_host_self(),
            libc::HOST_VM_INFO64,
            vm.as_mut_ptr().cast(),
            &raw mut count,
        )
    };
    let mem_available_mib = if rc_vm == libc::KERN_SUCCESS {
        // SAFETY: `host_statistics64` returned `KERN_SUCCESS` so `vm` is initialized.
        let vm = unsafe { vm.assume_init() };
        let free_pages = u64::from(vm.free_count)
            .saturating_add(u64::from(vm.inactive_count))
            .saturating_add(u64::from(vm.purgeable_count));
        free_pages.saturating_mul(page_bytes) / (1024 * 1024)
    } else {
        0
    };

    RawHostSample {
        cpu_load_ratio: (load1 / cpus.max(1.0)).max(0.0),
        mem_available_mib,
        mem_total_mib,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn probe_os() -> RawHostSample {
    RawHostSample {
        cpu_load_ratio: 0.0,
        mem_available_mib: 0,
        mem_total_mib: 0,
    }
}

#[cfg(test)]
mod tests {
    use sw_compute::ManualClock;
    use sw_kernel::{CapabilityName, TerminalKind};

    use super::*;

    #[derive(Debug)]
    struct StubProbe {
        next: Mutex<RawHostSample>,
    }

    impl StubProbe {
        fn new(sample: RawHostSample) -> Self {
            Self {
                next: Mutex::new(sample),
            }
        }

        fn set(&self, sample: RawHostSample) {
            *self.next.lock().unwrap() = sample;
        }
    }

    impl MetricsProbe for StubProbe {
        fn probe(&self) -> RawHostSample {
            *self.next.lock().unwrap()
        }
    }

    fn op(n: u128) -> OperationId {
        OperationId::from_parts(Timestamp::UNIX_EPOCH, n)
    }

    fn heavy_event(id: u128, cap: &str, phase: ActivityPhase, at: Timestamp) -> OperationActivity {
        OperationActivity {
            operation: op(id),
            capability: CapabilityName::new(cap).unwrap(),
            target_machine: Some("local/dev-1".into()),
            phase,
            at,
        }
    }

    #[test]
    fn band_classification_covers_cpu_memory_and_heavy_jobs() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let probe = Arc::new(StubProbe::new(RawHostSample {
            cpu_load_ratio: 0.20,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        }));
        let tracker = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds::default(),
            probe.clone(),
        );

        assert_eq!(tracker.pressure().band, PressureBand::Quiet);

        // Moderate via CPU (>= 0.45)
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.50,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Moderate);

        // Moderate via RAM (< 12288)
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.10,
            mem_available_mib: 10000,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Moderate);

        // Saturated via RAM (< 6144)
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.10,
            mem_available_mib: 5000,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Saturated);
    }

    #[test]
    fn downward_hysteresis_requires_two_samples_below_exit_ratio() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let probe = Arc::new(StubProbe::new(RawHostSample {
            cpu_load_ratio: 0.85,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        }));
        let tracker = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds::default(),
            probe.clone(),
        );

        assert_eq!(tracker.pressure().band, PressureBand::Saturated);
        assert_eq!(tracker.transition_seq(), 1);

        // 0.70 is below 0.75 entry, but above 0.65 exit -> stays Saturated indefinitely.
        for _ in 0..3 {
            clock.advance(SignedDuration::from_secs(6));
            probe.set(RawHostSample {
                cpu_load_ratio: 0.70,
                mem_available_mib: 32768,
                mem_total_mib: 65536,
            });
            assert_eq!(tracker.pressure().band, PressureBand::Saturated);
        }
        assert_eq!(tracker.transition_seq(), 1);

        // Sample 1 below 0.65 -> still Saturated (hysteresis streak = 1).
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.60,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Saturated);
        assert_eq!(tracker.transition_seq(), 1);

        // Intervening spike >= 0.65 resets streak.
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.68,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Saturated);

        // Two consecutive samples < 0.65 -> steps down to Moderate.
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.60,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Saturated);
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.58,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Moderate);
        assert_eq!(tracker.transition_seq(), 2);
    }

    #[test]
    fn digest_early_cutoff_suppresses_transitions_on_intra_band_jitter_and_respects_5s_cache() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let probe = Arc::new(StubProbe::new(RawHostSample {
            cpu_load_ratio: 0.12,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        }));
        let tracker = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds::default(),
            probe.clone(),
        );
        let rx = tracker.subscribe();

        let p0 = tracker.pressure();
        assert_eq!(p0.band, PressureBand::Quiet);
        assert_eq!(tracker.transition_seq(), 0);

        // Within 5s TTL: cached values are returned even if probe changes.
        clock.advance(SignedDuration::from_secs(2));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.90,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        let p_cached = tracker.pressure();
        assert_eq!(p_cached.cpu_load_ratio, 0.12);
        assert_eq!(p_cached.observed_at, Timestamp::UNIX_EPOCH);

        // Past 5s TTL with intra-band jitter (0.12 -> 0.30, still Quiet): updates metrics without transition.
        probe.set(RawHostSample {
            cpu_load_ratio: 0.30,
            mem_available_mib: 32000,
            mem_total_mib: 65536,
        });
        clock.advance(SignedDuration::from_secs(4));
        let p_jitter = tracker.pressure();
        assert_eq!(p_jitter.band, PressureBand::Quiet);
        assert_eq!(p_jitter.cpu_load_ratio, 0.30);
        assert_eq!(tracker.transition_seq(), 0);
        assert_eq!(*rx.borrow(), 0);

        // Band transition Quiet -> Moderate increments transition_seq and notifies watch.
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.55,
            mem_available_mib: 32000,
            mem_total_mib: 65536,
        });
        let p_mod = tracker.pressure();
        assert_eq!(p_mod.band, PressureBand::Moderate);
        assert_eq!(tracker.transition_seq(), 1);
        assert_eq!(*rx.borrow(), 1);
    }

    #[test]
    fn activity_sink_counts_heavy_jobs_and_invalidates_cache() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let probe = Arc::new(StubProbe::new(RawHostSample {
            cpu_load_ratio: 0.10,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        }));
        let tracker = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds::default(),
            probe,
        );

        assert_eq!(tracker.pressure().band, PressureBand::Quiet);

        // Non-heavy capability ignored.
        tracker.on_operation_activity(&heavy_event(
            1,
            sw_names::INVENTORY_OBSERVE_V1,
            ActivityPhase::Begun,
            clock.now(),
        ));
        assert_eq!(tracker.active_heavy_jobs(), 0);

        // 1 heavy job -> invalidates 5s cache immediately -> Moderate.
        tracker.on_operation_activity(&heavy_event(
            2,
            sw_names::BUILD_RUN_V1,
            ActivityPhase::Begun,
            clock.now(),
        ));
        // Duplicate Begun for same op does not double-count.
        tracker.on_operation_activity(&heavy_event(
            2,
            sw_names::BUILD_RUN_V1,
            ActivityPhase::Begun,
            clock.now(),
        ));
        assert_eq!(tracker.active_heavy_jobs(), 1);
        assert_eq!(tracker.pressure().band, PressureBand::Moderate);

        // 2nd heavy job -> Saturated.
        tracker.on_operation_activity(&heavy_event(
            3,
            sw_names::WORKSPACE_RUN_V1,
            ActivityPhase::Begun,
            clock.now(),
        ));
        assert_eq!(tracker.active_heavy_jobs(), 2);
        let p = tracker.pressure();
        assert_eq!(p.band, PressureBand::Saturated);
        assert_eq!(p.active_heavy_jobs, 2);

        // Settle both -> 2-sample hysteresis steps back to Quiet.
        tracker.on_operation_activity(&heavy_event(
            2,
            sw_names::BUILD_RUN_V1,
            ActivityPhase::Settled(TerminalKind::Succeeded),
            clock.now(),
        ));
        tracker.on_operation_activity(&heavy_event(
            3,
            sw_names::WORKSPACE_RUN_V1,
            ActivityPhase::Settled(TerminalKind::Failed),
            clock.now(),
        ));
        assert_eq!(tracker.active_heavy_jobs(), 0);
        assert_eq!(tracker.pressure().band, PressureBand::Saturated);
        clock.advance(SignedDuration::from_secs(6));
        assert_eq!(tracker.pressure().band, PressureBand::Quiet);
    }

    #[test]
    fn linux_probe_parses_proc_and_cgroup_v2_limits() {
        let dir = tempfile::tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let cg_dir = dir.path().join("cgroup");
        std::fs::create_dir_all(proc_dir.join("self")).unwrap();
        std::fs::create_dir_all(cg_dir.join("user.slice/forge")).unwrap();

        std::fs::write(
            proc_dir.join("meminfo"),
            "MemTotal:       67108864 kB\nMemFree:        1048576 kB\nMemAvailable:   33554432 kB\n",
        )
        .unwrap();
        std::fs::write(proc_dir.join("loadavg"), "3.00 2.50 2.00 2/400 12345\n").unwrap();
        std::fs::write(proc_dir.join("self/cgroup"), "0::/user.slice/forge\n").unwrap();
        std::fs::write(cg_dir.join("user.slice/forge/cpu.max"), "400000 100000\n").unwrap();
        std::fs::write(
            cg_dir.join("user.slice/forge/memory.max"),
            "17179869184\n", // 16384 MiB
        )
        .unwrap();
        std::fs::write(
            cg_dir.join("user.slice/forge/memory.current"),
            "4294967296\n", // 4096 MiB
        )
        .unwrap();

        let sample = probe_linux_at(&proc_dir, &cg_dir, 16.0);
        // load 3.0 / 4.0 cgroup-clamped CPUs = 0.75
        assert!((sample.cpu_load_ratio - 0.75).abs() < 1e-9);
        assert_eq!(sample.mem_total_mib, 16384);
        assert_eq!(sample.mem_available_mib, 12288);
    }

    #[test]
    fn cached_cgroup_path_is_read_once_and_probe_linux_at_remains_dynamic() {
        let dir = tempfile::tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let cg_dir = dir.path().join("cgroup");
        std::fs::create_dir_all(proc_dir.join("self")).unwrap();
        std::fs::create_dir_all(cg_dir.join("user.slice/forge")).unwrap();
        std::fs::create_dir_all(cg_dir.join("user.slice/other")).unwrap();

        std::fs::write(
            proc_dir.join("meminfo"),
            "MemTotal:       67108864 kB\nMemAvailable:   33554432 kB\n",
        )
        .unwrap();
        std::fs::write(proc_dir.join("loadavg"), "2.00 1.50 1.00 2/400 12345\n").unwrap();
        let cg_file = proc_dir.join("self/cgroup");
        std::fs::write(&cg_file, "0::/user.slice/forge\n").unwrap();
        std::fs::write(cg_dir.join("user.slice/forge/cpu.max"), "400000 100000\n").unwrap();
        std::fs::write(cg_dir.join("user.slice/other/cpu.max"), "200000 100000\n").unwrap();

        let cache = Mutex::new(None);
        let t0 = std::time::Duration::ZERO;
        let first = cached_cgroup_v2_rel(&cache, &cg_file, t0);
        assert_eq!(first.as_deref(), Some(Path::new("user.slice/forge")));

        // Updating self/cgroup within the TTL window uses the cached path.
        std::fs::write(&cg_file, "0::/user.slice/other\n").unwrap();
        let second =
            cached_cgroup_v2_rel(&cache, &cg_file, t0 + std::time::Duration::from_secs(60));
        assert_eq!(second.as_deref(), Some(Path::new("user.slice/forge")));

        let cached_sample = probe_linux_with_cgroup(&proc_dir, &cg_dir, 16.0, second.as_deref());
        // load 2.0 / 4.0 CPUs from cached forge cgroup = 0.5
        assert!((cached_sample.cpu_load_ratio - 0.5).abs() < 1e-9);

        // After TTL expiry, cgroup migration is picked up cleanly.
        let refreshed = cached_cgroup_v2_rel(
            &cache,
            &cg_file,
            t0 + CGROUP_CACHE_TTL + std::time::Duration::from_secs(1),
        );
        assert_eq!(refreshed.as_deref(), Some(Path::new("user.slice/other")));

        // Missing file is never cached permanently, so subsequent recovery succeeds immediately.
        std::fs::remove_file(&cg_file).unwrap();
        assert_eq!(
            cached_cgroup_v2_rel(
                &cache,
                &cg_file,
                t0 + CGROUP_CACHE_TTL + CGROUP_CACHE_TTL + std::time::Duration::from_secs(2),
            ),
            None
        );
        std::fs::write(&cg_file, "0::/user.slice/other\n").unwrap();
        assert_eq!(
            cached_cgroup_v2_rel(
                &cache,
                &cg_file,
                t0 + CGROUP_CACHE_TTL + CGROUP_CACHE_TTL + std::time::Duration::from_secs(3),
            )
            .as_deref(),
            Some(Path::new("user.slice/other"))
        );

        // Uncached probe_linux_at observes the live file directly.
        let fresh_sample = probe_linux_at(&proc_dir, &cg_dir, 16.0);
        // load 2.0 / 2.0 CPUs from other cgroup = 1.0
        assert!((fresh_sample.cpu_load_ratio - 1.0).abs() < 1e-9);
    }

    #[test]
    fn monitor_interval_widens_when_idle_and_tightens_for_active_or_elevated_pressure() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let probe = Arc::new(StubProbe::new(RawHostSample {
            cpu_load_ratio: 0.10,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        }));
        let tracker = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds::default(),
            probe.clone(),
        );

        // Initial quiet state with zero heavy jobs widens to IDLE_MONITOR_INTERVAL (30s).
        assert_eq!(tracker.next_monitor_interval(), IDLE_MONITOR_INTERVAL);
        assert_eq!(tracker.pressure().band, PressureBand::Quiet);
        assert_eq!(tracker.next_monitor_interval(), IDLE_MONITOR_INTERVAL);

        // Elevated pressure (Moderate) tightens to cache_ttl (5s).
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.55,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Moderate);
        assert_eq!(
            tracker.next_monitor_interval(),
            SignedDuration::from_secs(5)
        );

        // Returning to Quiet with no heavy jobs widens back to 30s.
        clock.advance(SignedDuration::from_secs(6));
        probe.set(RawHostSample {
            cpu_load_ratio: 0.10,
            mem_available_mib: 32768,
            mem_total_mib: 65536,
        });
        assert_eq!(tracker.pressure().band, PressureBand::Quiet);
        assert_eq!(tracker.next_monitor_interval(), IDLE_MONITOR_INTERVAL);

        // An active heavy job immediately tightens to cache_ttl (5s) even before re-sampling.
        tracker.on_operation_activity(&heavy_event(
            1,
            sw_names::BUILD_RUN_V1,
            ActivityPhase::Begun,
            clock.now(),
        ));
        assert_eq!(
            tracker.next_monitor_interval(),
            SignedDuration::from_secs(5)
        );
        tracker.on_operation_activity(&heavy_event(
            1,
            sw_names::BUILD_RUN_V1,
            ActivityPhase::Settled(TerminalKind::Succeeded),
            clock.now(),
        ));
        assert_eq!(tracker.next_monitor_interval(), IDLE_MONITOR_INTERVAL);

        // A cache_ttl longer than IDLE_MONITOR_INTERVAL is respected.
        let slow = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds {
                cache_ttl: SignedDuration::from_secs(45),
                ..HostPressureThresholds::default()
            },
            probe.clone(),
        );
        assert_eq!(slow.next_monitor_interval(), SignedDuration::from_secs(45));

        // A small cache_ttl uses cache_ttl when active and IDLE_MONITOR_INTERVAL when idle.
        let fast = HostPressureTracker::with_probe(
            clock.clone(),
            HostPressureThresholds {
                cache_ttl: SignedDuration::from_secs(2),
                ..HostPressureThresholds::default()
            },
            probe,
        );
        assert_eq!(fast.next_monitor_interval(), IDLE_MONITOR_INTERVAL);
        fast.on_operation_activity(&heavy_event(
            2,
            sw_names::TEST_RUN_V1,
            ActivityPhase::Begun,
            clock.now(),
        ));
        assert_eq!(fast.next_monitor_interval(), SignedDuration::from_secs(2));
    }

    #[test]
    fn is_local_instance_uses_constraints_and_data_locality_not_kind_names() {
        use sw_compute::{
            Allocation, Constraints, DataLocality, DataResidency, Factory, InstanceId, Isolation,
            Persistence, ProviderKind,
        };
        use sw_kernel::{ProviderClass, SchemaDoc};

        let build = |id: &str,
                     kind: &str,
                     hosts: Vec<String>,
                     channel: bool,
                     locality: Option<DataLocality>| {
            let factory = Factory {
                kind: ProviderKind::new(kind).unwrap(),
                schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
                verbs: BTreeSet::new(),
                constraints: Constraints {
                    architectures: vec!["x86_64".into()],
                    isolation: Isolation::Vm,
                    persistence: Persistence::Persistent,
                    max_memory_mib: None,
                    allocation: Allocation::Allocate,
                    hosts,
                    channel,
                },
                class: ProviderClass::EvidenceOnly,
                build: Arc::new(|_, _, _| unreachable!()),
            };
            let mut instance = Instance::new(InstanceId::new(id).unwrap(), &factory);
            instance.placement.data_locality = locality;
            instance
        };

        // Custom local provider kind detected via Constraints::hosts without hardcoding kind name.
        assert!(is_local_instance(&build(
            "lima-local",
            "lima",
            vec!["darwin/arm64".into()],
            false,
            None
        )));
        // Explicit DataLocality::local() marks local even without hosts/channel.
        assert!(is_local_instance(&build(
            "custom-box",
            "custom",
            Vec::new(),
            false,
            Some(DataLocality::local())
        )));
        // Remote cloud instance (no hosts, no channel) is non-local.
        assert!(!is_local_instance(&build(
            "boat-eu",
            "boat",
            Vec::new(),
            false,
            None
        )));
        // Explicit remote region/residency overrides local constraints.
        assert!(!is_local_instance(&build(
            "remote-fc",
            "firecracker",
            vec!["linux/amd64".into()],
            true,
            Some(DataLocality {
                region: Some("eu-west-1".into()),
                residency: Some(DataResidency::Eu),
                jurisdiction: None,
            })
        )));
    }
}
