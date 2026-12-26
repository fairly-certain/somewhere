//! Freed heap returned to the system on Linux (P7, rust-r2.md, "Built in R2 commit 26") and
//! Tier 0 soft-RSS high-water mark cache shedding (Phase 2).
//!
//! glibc keeps the pages that freed allocations leave inside its heap, so a catalogue that folds
//! 10,000 replicated machines idled at 110 to 174 MiB of anonymous memory on Linux, where the
//! Mac's allocator gave the same pages back and its footprint was about 68 MiB. Once a minute
//! the daemon asks glibc to return them with `malloc_trim(0)`. When resident memory crosses the
//! soft-RSS high-water mark, [`MemoryMonitor`] evicts settled kernel caches and paged views
//! early, trims the heap, and surfaces memory pressure in `readiness` without dropping any
//! in-flight Operation.
#![cfg_attr(
    all(target_os = "linux", target_env = "gnu"),
    expect(
        unsafe_code,
        reason = "mallopt and malloc_trim are glibc's own C functions"
    )
)]
#![cfg_attr(
    target_os = "macos",
    expect(
        unsafe_code,
        reason = "proc_pid_rusage and malloc_zone_pressure_relief through libc"
    )
)]

use std::sync::{Arc, Mutex, PoisonError};

/// How often freed pages are returned.
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Default Tier 0 soft-RSS high-water mark in MiB (128 MiB).
pub(crate) const DEFAULT_SOFT_RSS_MIB: u64 = 128;

/// Number of newest settled records kept after a Tier 0 soft-RSS shed.
pub(crate) const SHED_KEEP_SETTLED: usize = 128;

/// Tunes glibc's allocator on Linux to limit per-thread arena fragmentation and return large
/// allocations/freed heap tops promptly. Must be called at the very start of `main()` before
/// worker threads or the Tokio runtime are spawned. No-op on other targets.
pub fn configure_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `mallopt` with `M_ARENA_MAX`, `M_MMAP_THRESHOLD`, and `M_TRIM_THRESHOLD` adjusts
    // glibc's global allocator tuning parameters. Called once at startup before any worker
    // threads are spawned.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 131_072);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 131_072);
    }
}

/// Asks the platform allocator to return freed heap pages to the OS (`malloc_trim(0)` on
/// Linux glibc; `malloc_zone_pressure_relief(NULL, 0)` on macOS; no-op elsewhere).
pub(crate) fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim takes no pointer and only gives back pages the allocator holds
    // free; glibc locks each arena it walks, so any thread may call it at any time.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: Apple `<malloc/malloc.h>` specifies that passing a NULL zone relieves all
        // malloc zones of unused reclaimable pages, and `goal = 0` releases all reclaimable
        // pages safely from any thread.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

/// Returns freed heap pages to the system once a minute, for as long as the runtime runs.
pub(crate) async fn return_freed_pages() {
    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the allocator trim runs every EVERY on tokio's timer"
        )]
        tokio::time::sleep(EVERY).await;
        trim_heap();
    }
}

/// Source of the process's current resident set size (RSS) in bytes, injectable for tests.
pub(crate) trait RssReader: Send + Sync + std::fmt::Debug {
    fn rss_bytes(&self) -> Option<u64>;
}

/// Reads the current process's resident memory from `/proc/self/statm` on Linux or
/// `ri_phys_footprint` via `proc_pid_rusage(RUSAGE_INFO_V4)` on macOS.
#[derive(Debug, Default)]
pub(crate) struct ProcessRss;

impl RssReader for ProcessRss {
    fn rss_bytes(&self) -> Option<u64> {
        #[cfg(target_os = "linux")]
        {
            let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
            let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            // Standard 4 KiB fallback if sysconf is unavailable.
            let page_size: u64 = 4096;
            Some(resident_pages.saturating_mul(page_size))
        }
        #[cfg(target_os = "macos")]
        {
            let pid = libc::c_int::try_from(std::process::id()).ok()?;
            let mut info = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
            // SAFETY: `info` is a properly aligned, zero-initialised `rusage_info_v4` buffer
            // matching `RUSAGE_INFO_V4`.
            let rc = unsafe {
                libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, info.as_mut_ptr().cast())
            };
            if rc != 0 {
                return None;
            }
            // SAFETY: `proc_pid_rusage` returned 0, so it initialised `info`.
            let info = unsafe { info.assume_init() };
            Some(info.ri_phys_footprint)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    }
}

/// Observed state of the Tier 0 soft-RSS monitor surfaced in `readiness`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemorySnapshot {
    pub(crate) under_pressure: bool,
    pub(crate) rss_bytes: u64,
    pub(crate) soft_limit_bytes: u64,
    pub(crate) shed_count: u64,
    pub(crate) last_evicted: usize,
}

/// Monitors process RSS against a Tier 0 soft high-water mark, shedding settled caches and
/// trimming the heap whenever RSS crosses the threshold without disturbing in-flight work.
#[derive(Debug, Clone)]
pub(crate) struct MemoryMonitor {
    soft_limit_bytes: u64,
    reader: Arc<dyn RssReader>,
    state: Arc<Mutex<MemorySnapshot>>,
}

impl MemoryMonitor {
    pub(crate) fn new(soft_limit_bytes: u64) -> Self {
        Self::with_reader(soft_limit_bytes, Arc::new(ProcessRss))
    }

    pub(crate) fn with_reader(soft_limit_bytes: u64, reader: Arc<dyn RssReader>) -> Self {
        Self {
            soft_limit_bytes,
            reader,
            state: Arc::new(Mutex::new(MemorySnapshot {
                under_pressure: false,
                rss_bytes: 0,
                soft_limit_bytes,
                shed_count: 0,
                last_evicted: 0,
            })),
        }
    }

    /// Current memory pressure reading for `readiness`.
    pub(crate) fn snapshot(&self) -> MemorySnapshot {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Samples RSS; if at or above `soft_limit_bytes`, evicts settled kernel caches down to
    /// `keep`, trims the heap, updates pressure state, and logs a warning without dropping
    /// in-flight Operations.
    pub(crate) async fn check_and_shed(
        &self,
        daemon: &sw_core::Daemon,
        keep: usize,
    ) -> MemorySnapshot {
        let Some(rss_bytes) = self.reader.rss_bytes() else {
            return self.snapshot();
        };
        if rss_bytes >= self.soft_limit_bytes {
            let evicted = daemon.shed_settled_caches(keep).await.unwrap_or(0);
            trim_heap();
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.under_pressure = true;
            st.rss_bytes = rss_bytes;
            st.shed_count = st.shed_count.saturating_add(1);
            st.last_evicted = evicted;
            tracing::warn!(
                rss_bytes,
                soft_limit_bytes = self.soft_limit_bytes,
                evicted,
                shed_count = st.shed_count,
                "memory.soft_rss_shed: RSS crossed soft high-water mark; evicted settled caches"
            );
            return st.clone();
        }
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.under_pressure = false;
        st.rss_bytes = rss_bytes;
        st.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use jiff::Timestamp;
    use serde_json::{Map, json};
    use sw_compute::Clock;
    use sw_core::Composer;
    use sw_core::driver::{DriverConfig, Open, open};
    use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use sw_kernel::{
        CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectError, EffectFuture,
        Execute, Intent, IntentKey, KernelConfig, Receipt, RngIds, SchemaDoc,
    };
    use tokio::sync::Notify;

    use super::*;

    #[derive(Debug)]
    struct FixedClock(Timestamp);
    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            self.0
        }
        fn manual(&self) -> bool {
            true
        }
        fn sleep(&self, _span: jiff::SignedDuration) -> EffectFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[derive(Debug)]
    struct FakeRss(AtomicU64);
    impl RssReader for FakeRss {
        fn rss_bytes(&self) -> Option<u64> {
            Some(self.0.load(Ordering::SeqCst))
        }
    }

    struct FastOrGate {
        gate: Arc<Notify>,
        started: Arc<Notify>,
    }
    impl Execute for FastOrGate {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let block = call
                .arguments
                .get("block")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let gate = self.gate.clone();
            let started = self.started.clone();
            Box::pin(async move {
                if block {
                    started.notify_one();
                    gate.notified().await;
                }
                Ok(Receipt {
                    provider: "fake".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    fn allow_policy() -> Policy {
        let allow = Layer::parse(
            "user",
            "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: '*'}, effect: allow}\n",
        )
        .unwrap();
        Policy {
            layers: vec![Layer::shipped("test").unwrap(), allow],
            ceilings: BTreeMap::new(),
            saved: Saved::new(
                "saved",
                vec![SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        }
    }

    #[tokio::test]
    async fn soft_rss_sheds_settled_caches_keeps_inflight_and_reports_readiness() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("swd.db");
        let gate = Arc::new(Notify::new());
        let started = Arc::new(Notify::new());
        let mut composer = Composer::new();
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        composer.daemon_capability(CapabilityDecl::new(
            CapabilityName::new("test.mem.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(FastOrGate {
                gate: gate.clone(),
                started: started.clone(),
            })),
            sw_core::DAEMON_PROVIDER,
        ));
        let composition = composer.compose(1).unwrap();
        let started_daemon = open(
            &composition,
            Open {
                path: &store,
                policy: allow_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(7)),
                clock: Arc::new(FixedClock(Timestamp::UNIX_EPOCH)),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .unwrap();
        let daemon = started_daemon.daemon.clone();

        // Settle 20 Operations.
        for i in 0..20 {
            let op = daemon
                .submit(Intent {
                    principal: "example@mac".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(format!("settled-{i}")).unwrap(),
                    capability: CapabilityName::new("test.mem.v1").unwrap(),
                    arguments: json!({"block": false}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                })
                .await
                .unwrap()
                .operation();
            loop {
                if daemon
                    .operation(op)
                    .await
                    .unwrap()
                    .is_some_and(|r| r.record.settled())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }

        // Start 1 in-flight Operation and wait until it is running.
        let live_op = daemon
            .submit(Intent {
                principal: "example@mac".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("in-flight").unwrap(),
                capability: CapabilityName::new("test.mem.v1").unwrap(),
                arguments: json!({"block": true}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .unwrap()
            .operation();
        started.notified().await;

        // Cross the injected soft-RSS limit (10 MiB threshold, 12 MiB observed).
        let rss = Arc::new(FakeRss(AtomicU64::new(12 << 20)));
        let monitor = MemoryMonitor::with_reader(10 << 20, rss.clone());
        let snap = monitor.check_and_shed(&daemon, 4).await;
        assert!(snap.under_pressure);
        assert_eq!(snap.shed_count, 1);
        assert!(
            snap.last_evicted >= 16,
            "expected >=16 evicted, got {}",
            snap.last_evicted
        );

        // Readiness row reports pressure (`holds: false`), including through `readiness::Live`.
        let row = crate::readiness::memory_pressure_row(99, &snap);
        assert_eq!(row["holds"], json!(false));
        assert_eq!(row["under_pressure"], json!(true));
        #[derive(Debug)]
        struct Plenty;
        impl sw_kernel::Volume for Plenty {
            fn free(&self, _: &std::path::Path) -> std::io::Result<u64> {
                Ok(10 << 30)
            }
        }
        let live = crate::readiness::Live::new(crate::readiness::Store {
            path: store.clone(),
            gauge: sw_kernel::Gauge {
                floor: sw_kernel::Gauge::FLOOR,
                volume: Arc::new(Plenty),
            },
        })
        .with_memory(monitor.clone());
        let mut live_steps = Vec::new();
        sw_transport::Readiness::at(&live, &mut live_steps, Timestamp::UNIX_EPOCH);
        let mem_step = live_steps
            .iter()
            .find(|s| s["key"] == "daemon#memory pressure")
            .expect("live readiness should surface memory pressure row");
        assert_eq!(mem_step["holds"], json!(false));

        // In-flight Operation is still intact and settles cleanly when unblocked!
        let mid = daemon.operation(live_op).await.unwrap().unwrap();
        assert!(!mid.record.settled());
        gate.notify_one();
        loop {
            if daemon
                .operation(live_op)
                .await
                .unwrap()
                .is_some_and(|r| r.record.settled())
            {
                break;
            }
            tokio::task::yield_now().await;
        }

        // Dropping RSS below threshold clears readiness pressure.
        rss.0.store(6 << 20, Ordering::SeqCst);
        let clear = monitor.check_and_shed(&daemon, 4).await;
        assert!(!clear.under_pressure);
        let row_clear = crate::readiness::memory_pressure_row(99, &clear);
        assert_eq!(row_clear["holds"], json!(true));

        daemon.stop();
        let _ = started_daemon.thread.join();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn process_rss_reader_reports_nonzero_footprint() {
        let bytes = ProcessRss.rss_bytes().expect("rss_bytes should succeed");
        assert!(
            bytes > 0,
            "expected positive process footprint, got {bytes}"
        );
    }

    #[test]
    fn configure_allocator_and_trim_heap_run_cleanly() {
        configure_allocator();
        trim_heap();
    }
}
