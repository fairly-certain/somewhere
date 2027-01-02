//! The host a Firecracker instance runs on: its checks, real Linux memory capacity, and live
//! local-free economics accounting.
//!
//! Host memory is read from `/proc/meminfo` (`MemTotal` and `MemAvailable`, falling back to
//! `MemFree + Buffers + Cached` when `MemAvailable` is absent) and combined with active
//! (running, starting, or resuming — never stopped or retired) VM memory allocations reported by
//! `sw-machined`. Because Firecracker guest RAM is demand-paged, bounding available memory by
//! `min(MemAvailable, MemTotal - active_vm_mib)` reflects both real host pressure and committed
//! microVM allocations without double-counting stopped VMs.

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use sw_compute::{
    BillingModel, CheckLevel, Clock, DataLocality, Economics, EconomicsSource, HostCapacity,
    HostCheck, HostReport, ProviderEconomics, ProviderError, QuotaWindow, Quotas, reason,
};
use sw_kernel_types::EffectFuture;

use crate::client::Runtime;
use crate::instance::Firecracker;
use crate::wire::Observation;

/// The host checks, in the order they are reported.
pub const CHECKS: &[&str] = &["firecracker-runtime", "kvm"];

const DEFAULT_MEMINFO_PATH: &str = "/proc/meminfo";
const DEFAULT_KVM_PATH: &str = "/dev/kvm";

/// States in which a Firecracker microVM actively holds or commits host RAM.
const ACTIVE_MEMORY_STATES: &[&str] = &[
    "running",
    "planned",
    "preparing",
    "prepared",
    "starting",
    "resuming",
];

/// Minimum available memory (MiB) required to advertise that new microVM starts are unblocked.
const MIN_START_MEMORY_MIB: u64 = 512;

/// Nominal per-VM memory unit (MiB) used to express remaining local sandbox headroom as a
/// [`QuotaWindow`] count alongside `running_count`.
const QUOTA_UNIT_MIB: u64 = 1024;

/// Why `/proc/meminfo` could not be parsed into host memory capacity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapacityError {
    #[error("/proc/meminfo reported no positive MemTotal")]
    Total,
    #[error("/proc/meminfo reported neither MemAvailable nor MemFree")]
    Available,
}

/// Active microVM count and committed memory observed from `sw-machined`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActiveVmAccounting {
    /// Non-retired microVMs currently in state `"running"` (excludes stopped/broken/moving VMs).
    pub running_count: u64,
    /// Total configured memory (MiB) of non-retired microVMs actively consuming or reserving RAM
    /// (`running`, `starting`/`planned`/`preparing`/`prepared`, `resuming`).
    pub active_memory_mib: u64,
}

/// Counts strictly running microVMs and sums memory committed by active (non-stopped,
/// non-retired) microVMs from runtime observations.
pub fn active_vm_accounting(observations: &[Observation]) -> ActiveVmAccounting {
    let mut accounting = ActiveVmAccounting::default();
    for obs in observations {
        if obs.retirement.is_some() {
            continue;
        }
        if obs.state == "running" {
            accounting.running_count = accounting.running_count.saturating_add(1);
        }
        if ACTIVE_MEMORY_STATES.contains(&obs.state.as_str()) {
            accounting.active_memory_mib = accounting
                .active_memory_mib
                .saturating_add(u64::from(obs.machine.spec.memory_mib));
        }
    }
    accounting
}

/// Parses `MemTotal` and available memory in MiB from Linux `/proc/meminfo` text.
pub fn parse_meminfo(meminfo: &str) -> Result<(u64, u64), CapacityError> {
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    let mut free_kib: Option<u64> = None;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in meminfo.lines() {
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
            "MemTotal" => total_kib = Some(num),
            "MemAvailable" => avail_kib = Some(num),
            "MemFree" => free_kib = Some(num),
            "Buffers" => buffers_kib = num,
            "Cached" => cached_kib = num,
            _ => {}
        }
    }

    let total_mib = total_kib
        .map(|kib| kib >> 10)
        .filter(|&mib| mib > 0)
        .ok_or(CapacityError::Total)?;
    let available_kib = avail_kib
        .or_else(|| {
            free_kib.map(|free| free.saturating_add(buffers_kib).saturating_add(cached_kib))
        })
        .ok_or(CapacityError::Available)?;
    let available_mib = (available_kib >> 10).min(total_mib);
    Ok((total_mib, available_mib))
}

/// Computes [`HostCapacity`] from `/proc/meminfo` text and committed active VM memory, warning
/// when less than a tenth of total host memory remains available.
pub fn capacity_from_meminfo(
    meminfo: &str,
    active_vm_mib: u64,
) -> Result<HostCapacity, CapacityError> {
    let (total_mib, mem_available_mib) = parse_meminfo(meminfo)?;
    let unallocated_mib = total_mib.saturating_sub(active_vm_mib);
    let available_mib = mem_available_mib.min(unallocated_mib);
    let warning = (available_mib < total_mib / 10).then(|| {
        "Host memory is under pressure; sleep unused machines before waking more.".to_owned()
    });
    Ok(HostCapacity {
        total_mib,
        available_mib,
        warning,
    })
}

/// The Firecracker host report and live local-free economics observer.
pub(crate) struct Host {
    runtime: Runtime,
    clock: Arc<dyn Clock>,
    provider: Weak<Firecracker>,
    meminfo_path: PathBuf,
    kvm_path: PathBuf,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("runtime", &self.runtime)
            .field("meminfo_path", &self.meminfo_path)
            .field("kvm_path", &self.kvm_path)
            .finish_non_exhaustive()
    }
}

impl Host {
    pub(crate) fn new(
        runtime: Runtime,
        clock: Arc<dyn Clock>,
        provider: Weak<Firecracker>,
    ) -> Self {
        Self {
            runtime,
            clock,
            provider,
            meminfo_path: PathBuf::from(DEFAULT_MEMINFO_PATH),
            kvm_path: PathBuf::from(DEFAULT_KVM_PATH),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_paths(
        mut self,
        meminfo_path: impl Into<PathBuf>,
        kvm_path: impl Into<PathBuf>,
    ) -> Self {
        self.meminfo_path = meminfo_path.into();
        self.kvm_path = kvm_path.into();
        self
    }

    async fn read_capacity(&self) -> Result<HostCapacity, ProviderError> {
        let failed = |message: String| ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message,
        };
        let meminfo_path = self.meminfo_path.clone();
        let meminfo = crate::guest::blocking("fc-host-meminfo", move || {
            std::fs::read_to_string(&meminfo_path)
                .map_err(|e| format!("read {}: {e}", meminfo_path.display()))
        })
        .await
        .map_err(|e| failed(e.to_string()))?
        .map_err(failed)?;
        // Degrade gracefully when sw-machined is temporarily unreachable so host memory still
        // reports real `/proc/meminfo` readings rather than failing or reporting 0/0.
        let active_vm_mib = match self.runtime.observations(None).await {
            Ok(observed) => active_vm_accounting(&observed.machines).active_memory_mib,
            Err(_) => 0,
        };
        capacity_from_meminfo(&meminfo, active_vm_mib).map_err(|e| failed(e.to_string()))
    }

    async fn managed_running_count(&self) -> Option<u64> {
        let provider = self.provider.upgrade()?;
        let members = provider.managed(None).await.ok()?;
        let running = members
            .iter()
            .filter(|m| m.observation.retirement.is_none() && m.observation.state == "running")
            .count();
        Some(running as u64)
    }
}

fn check(name: &str, level: CheckLevel, message: impl Into<String>) -> HostCheck {
    HostCheck {
        name: name.to_owned(),
        level,
        message: message.into(),
    }
}

impl HostReport for Host {
    fn checks(&self) -> EffectFuture<'_, Vec<HostCheck>> {
        Box::pin(async move {
            let runtime = match self.runtime.known(None).await {
                Ok(status) => check(
                    CHECKS[0],
                    CheckLevel::Ok,
                    format!(
                        "sw-machined answers protocol {} with {} capabilities",
                        status.protocol,
                        status.capabilities.len()
                    ),
                ),
                Err(error) => check(
                    CHECKS[0],
                    CheckLevel::Fail,
                    format!("sw-machined is unavailable: {error}"),
                ),
            };
            let kvm_path = self.kvm_path.clone();
            let kvm_present =
                crate::guest::blocking("fc-host-kvm", move || std::fs::metadata(&kvm_path).is_ok())
                    .await
                    .unwrap_or(false);
            let kvm = if kvm_present {
                check(
                    CHECKS[1],
                    CheckLevel::Ok,
                    format!("{} is present", self.kvm_path.display()),
                )
            } else {
                check(
                    CHECKS[1],
                    CheckLevel::Fail,
                    format!(
                        "{} is unavailable; Firecracker microVMs require KVM",
                        self.kvm_path.display()
                    ),
                )
            };
            vec![runtime, kvm]
        })
    }

    fn capacity(&self) -> EffectFuture<'_, Result<HostCapacity, ProviderError>> {
        Box::pin(async move { self.read_capacity().await })
    }
}

impl Economics for Host {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        Box::pin(async move {
            let capacity = self.read_capacity().await.ok();
            let running = self.managed_running_count().await;

            let (source, quotas, notes) = match (capacity, running) {
                (Some(cap), Some(running_count)) => {
                    let headroom = cap.available_mib / QUOTA_UNIT_MIB;
                    let can_start = cap.available_mib >= MIN_START_MEMORY_MIB;
                    let quotas = Quotas {
                        active_sandboxes: Some(QuotaWindow {
                            used: running_count,
                            limit: running_count.saturating_add(headroom),
                            remaining: Some(headroom),
                            overage_usd_per_unit: None,
                        }),
                        can_start: Some(can_start),
                        start_blocked_reason: (!can_start).then(|| {
                            format!(
                                "host available memory is {} MiB (below {MIN_START_MEMORY_MIB} MiB minimum)",
                                cap.available_mib
                            )
                        }),
                        ..Quotas::default()
                    };
                    let notes = format!(
                        "Local Firecracker microVMs on this host ($0/h; {} MiB available of {} MiB, {} running).",
                        cap.available_mib, cap.total_mib, running_count
                    );
                    (EconomicsSource::Api, Some(quotas), notes)
                }
                (Some(cap), None) => {
                    let notes = format!(
                        "Local Firecracker microVMs on this host ($0/h; {} MiB available of {} MiB).",
                        cap.available_mib, cap.total_mib
                    );
                    (EconomicsSource::Api, None, notes)
                }
                (None, _) => (
                    EconomicsSource::ProviderDefault,
                    None,
                    "Local Firecracker microVMs on this host ($0/h, bounded by host memory)."
                        .into(),
                ),
            };

            Ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::LocalFree,
                source,
                as_of: None,
                observed_at: Some(self.clock.now().to_string()),
                tiers: Vec::new(),
                allowance: None,
                quotas,
                data_locality: Some(DataLocality::local()),
                notes: Some(notes),
                account_scope: None,
                server_ttl_exempt: true,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use jiff::Timestamp;
    use serde_json::json;
    use sw_compute::{
        Deps, HttpRequest, HttpResponse, HttpUpgrade, InstanceConfig, InstanceId, ManualClock,
        ProcessError, ProviderKind, UnixHttp,
    };
    use sw_kernel_types::EffectFuture;

    use super::*;
    use crate::wire::{Machine, MachineSpec};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        use std::sync::{Condvar, PoisonError};
        use std::task::Wake;

        struct Notify {
            woken: Mutex<bool>,
            cv: Condvar,
        }
        impl Wake for Notify {
            fn wake(self: Arc<Self>) {
                *self.woken.lock().unwrap_or_else(PoisonError::into_inner) = true;
                self.cv.notify_all();
            }
        }
        let notify = Arc::new(Notify {
            woken: Mutex::new(false),
            cv: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&notify));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => {
                    let guard = notify.woken.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut guard = notify
                        .cv
                        .wait_while(guard, |w| !*w)
                        .unwrap_or_else(PoisonError::into_inner);
                    *guard = false;
                }
            }
        }
    }

    fn obs(
        id: &str,
        name: &str,
        state: &str,
        memory_mib: Option<u32>,
        retired: bool,
    ) -> Observation {
        Observation {
            machine: Machine {
                id: id.into(),
                request_id: String::new(),
                owner_uid: 0,
                created_at: Timestamp::UNIX_EPOCH,
                state: String::new(),
                architecture: "amd64".into(),
                guest_user: Some("dev".into()),
                guest_protocol: 0,
                runtime_version: String::new(),
                kernel_release: String::new(),
                vsock_cid: 0,
                mac: String::new(),
                spec: MachineSpec {
                    name: name.into(),
                    memory_mib: memory_mib.unwrap_or(0),
                    cpus: 4,
                    ..MachineSpec::default()
                },
            },
            root_disk: None,
            state: state.into(),
            desired: state.into(),
            source: String::new(),
            reason: None,
            attempt_id: None,
            attempt_mode: None,
            stage: None,
            attempt_started_at: None,
            journal_updated_at: None,
            control_ready: state == "running",
            address: None,
            error_code: None,
            memory_limit_bytes: 0,
            journal_reservation_bytes: 0,
            snapshot_reservation_bytes: 0,
            memory_current_bytes: None,
            suspension: None,
            resume: None,
            retirement: retired.then(|| crate::wire::MachineRetirement {
                id: String::new(),
                account_cleanup_id: String::new(),
                reservation_id: String::new(),
                machine: Machine {
                    id: id.into(),
                    request_id: String::new(),
                    owner_uid: 0,
                    created_at: Timestamp::UNIX_EPOCH,
                    state: String::new(),
                    architecture: "amd64".into(),
                    guest_user: Some("dev".into()),
                    guest_protocol: 0,
                    runtime_version: String::new(),
                    kernel_release: String::new(),
                    vsock_cid: 0,
                    mac: String::new(),
                    spec: MachineSpec {
                        name: name.into(),
                        memory_mib: memory_mib.unwrap_or(0),
                        cpus: 4,
                        ..MachineSpec::default()
                    },
                },
                actor_uid: 0,
                request_id: "req-retired".into(),
                retired_at: None,
            }),
            account_cleanup: None,
            storage_cleanup: None,
            network_cleanup: None,
            file_cleanup: None,
            process_retirement: None,
            physical_state: None,
            destruction_reservation: None,
            root_restore: None,
            root_checkpoint: None,
            capture_restore: None,
            broker_channel: None,
            guest_version: None,
            admitted_restore: None,
        }
    }

    #[derive(Debug)]
    struct StaticHttp {
        routes: HashMap<String, (u16, Vec<u8>)>,
    }

    impl StaticHttp {
        fn new(routes: impl IntoIterator<Item = (&'static str, u16, serde_json::Value)>) -> Self {
            Self {
                routes: routes
                    .into_iter()
                    .map(|(path, status, body)| {
                        (path.to_owned(), (status, body.to_string().into_bytes()))
                    })
                    .collect(),
            }
        }
    }

    impl UnixHttp for StaticHttp {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            let answer = self.routes.get(&request.path).cloned();
            Box::pin(async move {
                match answer {
                    Some((status, body)) => Ok(HttpResponse {
                        status,
                        headers: Vec::new(),
                        body,
                    }),
                    None => Err(ProcessError::Io {
                        program: "fake-runtime".into(),
                        message: format!("unmocked path {}", request.path),
                    }),
                }
            })
        }

        fn upgrade(
            &self,
            _request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpUpgrade, ProcessError>> {
            Box::pin(async move {
                Err(ProcessError::Io {
                    program: "fake-runtime".into(),
                    message: "upgrade unsupported in test".into(),
                })
            })
        }
    }

    #[test]
    fn parses_meminfo_with_available_and_fallback_and_rejects_invalid() {
        let normal = "\
MemTotal:       62495744 kB
MemFree:         2097152 kB
MemAvailable:   19922944 kB
Buffers:          524288 kB
Cached:         12582912 kB
";
        assert_eq!(parse_meminfo(normal), Ok((61031, 19456)));

        // Older kernel without MemAvailable falls back to MemFree + Buffers + Cached.
        let legacy = "\
MemTotal:       16777216 kB
MemFree:         1048576 kB
Buffers:         1048576 kB
Cached:          2097152 kB
";
        assert_eq!(parse_meminfo(legacy), Ok((16384, 4096)));

        assert_eq!(
            parse_meminfo("MemAvailable: 1024 kB\n"),
            Err(CapacityError::Total)
        );
        assert_eq!(
            parse_meminfo("MemTotal: 0 kB\nMemAvailable: 0 kB\n"),
            Err(CapacityError::Total)
        );
        assert_eq!(
            parse_meminfo("MemTotal: 16777216 kB\n"),
            Err(CapacityError::Available)
        );
    }

    #[test]
    fn active_vm_accounting_counts_only_running_and_active_ram_not_stopped_or_retired() {
        let observations = vec![
            obs(
                "a0000000000000000000000000000001",
                "vm-run",
                "running",
                Some(8192),
                false,
            ),
            obs(
                "a0000000000000000000000000000002",
                "vm-stop-1",
                "stopped",
                Some(8192),
                false,
            ),
            obs(
                "a0000000000000000000000000000003",
                "vm-stop-2",
                "stopped",
                Some(16384),
                false,
            ),
            obs(
                "a0000000000000000000000000000004",
                "vm-stop-3",
                "stopped",
                Some(4096),
                false,
            ),
            obs(
                "a0000000000000000000000000000005",
                "vm-starting",
                "starting",
                Some(4096),
                false,
            ),
            obs(
                "a0000000000000000000000000000006",
                "vm-retired",
                "running",
                Some(8192),
                true,
            ),
            obs(
                "a0000000000000000000000000000007",
                "vm-suspended",
                "suspended",
                Some(8192),
                false,
            ),
        ];
        let acc = active_vm_accounting(&observations);
        assert_eq!(
            acc.running_count, 1,
            "only non-retired running VMs count as running"
        );
        assert_eq!(
            acc.active_memory_mib,
            8192 + 4096,
            "running + starting VMs commit RAM; stopped, suspended, and retired VMs do not"
        );
    }

    #[test]
    fn capacity_bounds_available_by_memavailable_and_unallocated_and_warns_below_tenth() {
        // 61031 MiB total, 19456 MiB MemAvailable, 1 running 8192 MiB VM -> 19456 MiB available.
        let meminfo = "MemTotal: 62495744 kB\nMemAvailable: 19922944 kB\n";
        let cap = capacity_from_meminfo(meminfo, 8192).expect("capacity");
        assert_eq!(cap.total_mib, 61031);
        assert_eq!(cap.available_mib, 19456);
        assert_eq!(cap.warning, None);

        // Demand-paged VMs: MemAvailable looks high (50 GiB), but 56 GiB is committed to active
        // VMs on a 60 GiB host -> only 4 GiB unallocated, triggers pressure warning (< 10%).
        let demand_paged = "MemTotal: 62914560 kB\nMemAvailable: 52428800 kB\n";
        let cap = capacity_from_meminfo(demand_paged, 57344).expect("capacity");
        assert_eq!(cap.total_mib, 61440);
        assert_eq!(cap.available_mib, 4096);
        assert!(cap.warning.is_some(), "below 10% free must emit warning");
    }

    #[test]
    fn host_report_and_economics_reflect_real_meminfo_and_running_only_count() {
        let dir = std::env::temp_dir().join(format!("fc-host-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let meminfo_path = dir.join("meminfo");
        let kvm_path = dir.join("kvm");
        std::fs::write(
            &meminfo_path,
            "MemTotal: 62495744 kB\nMemAvailable: 18874368 kB\n",
        )
        .expect("write meminfo");
        std::fs::write(&kvm_path, "").expect("write fake kvm");

        let id1 = "a0000000000000000000000000000001";
        let id2 = "a0000000000000000000000000000002";
        let id3 = "a0000000000000000000000000000003";
        let id4 = "a0000000000000000000000000000004";
        let make_obs = |id: &str, name: &str, state: &str, mem: u32| {
            json!({
                "machine": {
                    "id": id,
                    "created_at": "2026-11-26T09:00:00Z",
                    "architecture": "amd64",
                    "guest_user": "dev",
                    "spec": { "name": name, "memory_mib": mem, "cpus": 4, "purpose": "" }
                },
                "state": state,
                "desired": state,
                "control_ready": state == "running"
            })
        };
        let http: Arc<dyn UnixHttp> = Arc::new(StaticHttp::new([
            (
                "/v1/status",
                200,
                json!({
                    "protocol": 1,
                    "registry_schema": 72,
                    "capabilities": [
                        "machine-observations",
                        "complete-generation-clones",
                        "cold-machine-lifecycle",
                        "paged-launch-history"
                    ]
                }),
            ),
            (
                "/v1/observations",
                200,
                json!({
                    "started_at": "2026-11-26T09:00:00Z",
                    "completed_at": "2026-11-26T09:00:01Z",
                    "machines": [
                        make_obs(id1, "vm-1", "running", 8192),
                        make_obs(id2, "vm-2", "stopped", 8192),
                        make_obs(id3, "vm-3", "stopped", 8192),
                        make_obs(id4, "vm-4", "stopped", 8192),
                    ]
                }),
            ),
            ("/v1/generation-clones", 200, json!([])),
        ]));
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
            "2026-11-26T09:00:00Z".parse().expect("ts"),
        ));
        let configured: BTreeSet<String> = [id1, id2, id3, id4]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let runtime = Runtime::new(http.clone(), PathBuf::from("/fake.sock"), clock.clone());
        let provider = Arc::new(Firecracker {
            id: InstanceId::new("firecracker").expect("id"),
            runtime: runtime.clone(),
            clock: clock.clone(),
            configured,
            guest: crate::guest::GuestChannel {
                socket: PathBuf::from("/fake.sock"),
            },
            generation: Mutex::new(None),
            runtime_known: AtomicBool::new(false),
            exec_ids: Mutex::new(HashMap::new()),
            guest_versions: Mutex::new(HashMap::new()),
            cached_clones: crate::clones_cache::ClonesCache::new(),
            machine_metadata: Mutex::new(HashMap::new()),
            metadata_path: None,
            metadata_persist: None,
            workspace: Arc::new(crate::pool::MuxPool::new(
                Box::new(crate::pool::RuntimeDial {
                    socket: PathBuf::from("/fake.sock"),
                }),
                clock.clone(),
            )),
        });
        let host = Host::new(runtime, clock, Arc::downgrade(&provider))
            .with_paths(&meminfo_path, &kvm_path);

        let checks = block_on(host.checks());
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].name, "firecracker-runtime");
        assert_eq!(checks[0].level, CheckLevel::Ok);
        assert_eq!(checks[1].name, "kvm");
        assert_eq!(checks[1].level, CheckLevel::Ok);

        let cap = block_on(host.capacity()).expect("capacity");
        assert_eq!(cap.total_mib, 61031);
        assert_eq!(
            cap.available_mib, 18432,
            "reflects real MemAvailable (18432 MiB), not full 61031 MiB quota"
        );
        assert_eq!(cap.warning, None);

        let econ = block_on(host.observe()).expect("economics");
        assert_eq!(econ.billing_model, BillingModel::LocalFree);
        assert_eq!(econ.source, EconomicsSource::Api);
        let active = econ
            .quotas
            .as_ref()
            .and_then(|q| q.active_sandboxes.as_ref())
            .expect("active_sandboxes quota");
        assert_eq!(
            active.used, 1,
            "1 running + 3 stopped VMs must report used=1, not 4"
        );
        assert_eq!(active.remaining, Some(18));
        assert_eq!(active.limit, 19);
        assert!(
            econ.notes
                .as_deref()
                .is_some_and(|n| n.contains("18432 MiB available") && n.contains("1 running")),
            "{:?}",
            econ.notes
        );

        // Also verify factory() wires instance.host and instance.economics on a built Instance.
        let factory = crate::factory().expect("factory");
        let cfg = InstanceConfig {
            id: InstanceId::new("local").expect("id"),
            kind: ProviderKind::new("firecracker").expect("kind"),
            configuration: json!({}),
        };
        let deps = Deps {
            clock: provider.clock.clone(),
            process: None,
            http: Some(http),
            secrets: None,
        };
        let built = (factory.build)(&factory, &cfg, &deps).expect("build");
        assert!(built.host.is_some(), "Firecracker must wire HostReport");
        assert!(built.economics.is_some(), "Firecracker must wire Economics");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
