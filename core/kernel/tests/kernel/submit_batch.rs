//! Integration tests for `Kernel::submit_batch` (group-commit batching): per-intent
//! isolation, same-batch deduplication, admission/lease isolation, commit-failure rollback,
//! durability across reopen, and a real `synchronous=FULL` benchmark.

use std::time::Instant;

use jiff::SignedDuration;
use serde_json::json;
use sw_kernel::{
    AdmissionBudget, CapabilityDecl, CausalLineage, ChildSpec, Code, Composite, Effect, Kernel,
    KernelConfig, LeaseDecl, Mode, Rate, RegistryBuilder, ResourceKind, RngIds, SchemaDoc,
    Submitted, WaitPolicy, reason,
};

use crate::support::{Fake, World, key, name, operation_of, person, policy};

#[test]
fn mixed_batch_isolates_refusals_deduplicates_same_batch_and_persists() {
    let mut world = World::new();
    let now = world.now;
    let (daemon, epoch) = world.kernel().daemon();
    let cursor = sw_kernel::Cursor {
        authority: daemon,
        epoch,
        seq: sw_kernel::Seq::new(1),
    };

    let batch = vec![
        (
            person("machine.start.v1", "k1", json!({"machine": "apple/int-1"})),
            None,
        ),
        (
            person(
                "no.such.cap.v1",
                "k-bad-cap",
                json!({"machine": "apple/int-9"}),
            ),
            None,
        ),
        (
            person(sw_kernel::approval::APPROVAL_SAVE, "k-kernel", json!({})),
            None,
        ),
        // Same (scope, key) and payload as item 0 -> must see Existing pointing to item 0.
        (
            person("machine.start.v1", "k1", json!({"machine": "apple/int-1"})),
            None,
        ),
        // Same (scope, key) as item 0 with different payload -> payload mismatch refusal.
        (
            person(
                "machine.start.v1",
                "k1",
                json!({"machine": "apple/int-999"}),
            ),
            None,
        ),
        // Lease clash against item 0 on apple/int-1.
        (
            person(
                "machine.start.v1",
                "k-lease-clash",
                json!({"machine": "apple/int-1"}),
            ),
            None,
        ),
        // Independent valid submit after multiple refusals -> must still succeed.
        (
            person("machine.start.v1", "k2", json!({"machine": "apple/int-2"})),
            None,
        ),
        // Invalid causal lineage hops (> MAX_CAUSAL_HOPS).
        (
            person(
                "machine.start.v1",
                "k-bad-cause",
                json!({"machine": "apple/int-4"}),
            ),
            Some(CausalLineage {
                cause_cursor: cursor,
                hops: sw_kernel::MAX_CAUSAL_HOPS + 1,
            }),
        ),
        // Another valid submit with valid causal lineage.
        (
            person("machine.create.v1", "k3", json!({"machine": "apple/int-3"})),
            Some(CausalLineage {
                cause_cursor: cursor,
                hops: 1,
            }),
        ),
    ];

    let results = world
        .kernel()
        .submit_batch(batch, now)
        .expect("batch transaction must commit");
    assert_eq!(results.len(), 9);

    let op1 = match &results[0] {
        Ok(s @ Submitted::Accepted { .. }) => operation_of(s),
        other => panic!("item 0 expected Accepted, got {other:?}"),
    };
    match &results[1] {
        Err(r) => assert_eq!(r.code, Code::UnknownCapability),
        other => panic!("item 1 expected UnknownCapability, got {other:?}"),
    }
    match &results[2] {
        Err(r) => assert_eq!(r.reason, reason::SW_CAPABILITY_KERNEL),
        other => panic!("item 2 expected SW_CAPABILITY_KERNEL, got {other:?}"),
    }
    match &results[3] {
        Ok(Submitted::Existing { operation }) => assert_eq!(*operation, op1),
        other => panic!("item 3 expected Existing({op1}), got {other:?}"),
    }
    match &results[4] {
        Err(r) => assert_eq!(r.reason, reason::SW_INTENT_PAYLOAD_MISMATCH),
        other => panic!("item 4 expected SW_INTENT_PAYLOAD_MISMATCH, got {other:?}"),
    }
    match &results[5] {
        Err(r) => assert_eq!(r.code, Code::LeaseHeld),
        other => panic!("item 5 expected LeaseHeld, got {other:?}"),
    }
    let op2 = match &results[6] {
        Ok(s @ Submitted::Accepted { .. }) => operation_of(s),
        other => panic!("item 6 expected Accepted, got {other:?}"),
    };
    match &results[7] {
        Err(r) => assert_eq!(r.reason, reason::SW_ARGUMENTS_INVALID),
        other => panic!("item 7 expected SW_ARGUMENTS_INVALID, got {other:?}"),
    }
    let op3 = match &results[8] {
        Ok(s @ Submitted::Accepted { .. }) => operation_of(s),
        other => panic!("item 8 expected Accepted, got {other:?}"),
    };
    assert_ne!(op1, op2);
    assert_ne!(op2, op3);
    assert_ne!(op1, op3);

    let scope = sw_kernel::Scope::root("example@mac".parse().expect("principal"));
    for refused in ["k-bad-cap", "k-kernel", "k-lease-clash", "k-bad-cause"] {
        assert_eq!(
            world.kernel().by_key(&scope, &key(refused)),
            None,
            "refused key {refused} must not be stored"
        );
    }

    // Reopen the store and verify durability of accepted items and absence of refused ones.
    world.crash();
    world.open();
    assert_eq!(world.kernel().by_key(&scope, &key("k1")), Some(op1));
    assert_eq!(world.kernel().by_key(&scope, &key("k2")), Some(op2));
    assert_eq!(world.kernel().by_key(&scope, &key("k3")), Some(op3));
    for refused in ["k-bad-cap", "k-kernel", "k-lease-clash", "k-bad-cause"] {
        assert_eq!(
            world.kernel().by_key(&scope, &key(refused)),
            None,
            "refused key {refused} must stay absent after reopen"
        );
    }
}

#[test]
fn batch_respects_admission_bucket_isolation_and_same_batch_dedup() {
    let mut world = World::with_config(|| KernelConfig {
        admission: Some(AdmissionBudget {
            capacity: 2,
            refill: Rate {
                tokens_per_hour: 0.0,
            },
        }),
        ..KernelConfig::default()
    });
    let now = world.now;
    let batch = vec![
        (
            person("machine.start.v1", "b1", json!({"machine": "apple/int-1"})),
            None,
        ),
        // Retry of b1 in the same batch must return Existing without consuming a second token.
        (
            person("machine.start.v1", "b1", json!({"machine": "apple/int-1"})),
            None,
        ),
        (
            person("machine.start.v1", "b2", json!({"machine": "apple/int-2"})),
            None,
        ),
        // Third fresh intent must hit BudgetExceeded.
        (
            person("machine.start.v1", "b3", json!({"machine": "apple/int-3"})),
            None,
        ),
    ];
    let results = world.kernel().submit_batch(batch, now).expect("commit");
    let op1 = match &results[0] {
        Ok(s @ Submitted::Accepted { .. }) => operation_of(s),
        other => panic!("b1 expected Accepted, got {other:?}"),
    };
    assert_eq!(results[1], Ok(Submitted::Existing { operation: op1 }));
    let op2 = match &results[2] {
        Ok(s @ Submitted::Accepted { .. }) => operation_of(s),
        other => panic!("b2 expected Accepted, got {other:?}"),
    };
    match &results[3] {
        Err(r) => assert_eq!(r.code, Code::BudgetExceeded),
        other => panic!("b3 expected BudgetExceeded, got {other:?}"),
    }

    world.crash();
    world.open();
    let scope = sw_kernel::Scope::root("example@mac".parse().expect("principal"));
    assert_eq!(world.kernel().by_key(&scope, &key("b1")), Some(op1));
    assert_eq!(world.kernel().by_key(&scope, &key("b2")), Some(op2));
    assert_eq!(world.kernel().by_key(&scope, &key("b3")), None);
}

#[test]
fn batch_composite_child_refusal_rolls_back_lease_for_next_intent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("ts");
    let fake = Fake::new("apple");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut builder = RegistryBuilder::new(1);

    let mut parent = CapabilityDecl::new(
        name("machine.parent.v1"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(fake.clone()),
        "apple",
    );
    parent.leases = vec![LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(5),
    )];
    parent.composite = Some(Composite {
        plan: std::sync::Arc::new(|_, _| {
            vec![ChildSpec {
                key: Some(key("missing-child")),
                capability: name("does.not.exist.v1"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }]
            .into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    builder.register(parent).expect("parent");

    let mut sibling = CapabilityDecl::new(
        name("machine.take.v1"),
        any.clone(),
        any,
        Effect::IdempotentWrite(fake),
        "apple",
    );
    sibling.leases = vec![LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(5),
    )];
    builder.register(sibling).expect("sibling");

    let registry = builder.build().expect("registry");
    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(1)),
        now,
    )
    .expect("open");

    let results = kernel
        .submit_batch(
            vec![
                (
                    person("machine.parent.v1", "comp-1", json!({"machine": "m1"})),
                    None,
                ),
                // Takes the exact same lease `m1` that comp-1 acquired before its child failed.
                (
                    person("machine.take.v1", "take-1", json!({"machine": "m1"})),
                    None,
                ),
            ],
            now,
        )
        .expect("batch commits");

    match &results[0] {
        Err(r) => assert_eq!(r.code, Code::UnknownCapability),
        other => panic!("comp-1 expected UnknownCapability from child, got {other:?}"),
    }
    match &results[1] {
        Ok(Submitted::Accepted { .. }) => {}
        other => panic!("take-1 must acquire m1 after comp-1 rolled back, got {other:?}"),
    }

    let scope = sw_kernel::Scope::root("example@mac".parse().expect("principal"));
    assert_eq!(kernel.by_key(&scope, &key("comp-1")), None);
    assert!(kernel.by_key(&scope, &key("take-1")).is_some());
}

#[cfg(feature = "faults")]
#[test]
fn batch_commit_failure_rolls_back_all_items() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("ts");
    let fakes = crate::support::Fakes::new();
    let registry = fakes.registry();
    struct DiskFull(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl sw_kernel::faults::FaultHook for DiskFull {
        fn at(&mut self, _: &sw_kernel::faults::Boundary) -> sw_kernel::faults::FaultAction {
            sw_kernel::faults::FaultAction::Continue
        }

        fn full(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::Acquire)
        }
    }
    let full_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let config = KernelConfig {
        faults: sw_kernel::faults::Faults {
            hook: Some(Box::new(DiskFull(full_flag.clone()))),
            ..Default::default()
        },
        ..KernelConfig::default()
    };
    let (mut kernel, _) = Kernel::open(
        &path,
        registry.clone(),
        policy(),
        config,
        Box::new(RngIds::seeded(42)),
        now,
    )
    .expect("open");

    full_flag.store(true, std::sync::atomic::Ordering::Release);
    let batch = || {
        vec![
            (
                person("machine.start.v1", "f1", json!({"machine": "apple/int-1"})),
                None,
            ),
            (
                person("machine.start.v1", "f2", json!({"machine": "apple/int-2"})),
                None,
            ),
            (
                person("machine.start.v1", "f3", json!({"machine": "apple/int-3"})),
                None,
            ),
        ]
    };
    let err = kernel
        .submit_batch(batch(), now)
        .expect_err("full volume must fail entire batch");
    assert!(matches!(err, sw_kernel::KernelError::Store(_)), "{err:?}");

    let scope = sw_kernel::Scope::root("example@mac".parse().expect("principal"));
    for k in ["f1", "f2", "f3"] {
        assert_eq!(kernel.by_key(&scope, &key(k)), None, "{k} must roll back");
    }

    full_flag.store(false, std::sync::atomic::Ordering::Release);
    let results = kernel
        .submit_batch(batch(), now)
        .expect("retry after space freed commits");
    for res in results {
        assert!(matches!(res, Ok(Submitted::Accepted { .. })), "{res:?}");
    }
    drop(kernel);

    let (reopened, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(43)),
        now + SignedDuration::from_secs(1),
    )
    .expect("reopen");
    for k in ["f1", "f2", "f3"] {
        assert!(reopened.by_key(&scope, &key(k)).is_some());
    }
}

/// Returns `(page_size, salt1, salt2, frame_count, commit_frames_after_start)` by inspecting
/// SQLite's WAL file directly. Zero timing assumptions, exact ground truth of committed
/// write transactions.
fn read_wal_state(wal_path: &std::path::Path) -> (u32, [u8; 8], usize, usize) {
    let bytes = std::fs::read(wal_path).expect("read wal file");
    assert!(bytes.len() >= 32, "wal header must exist");
    let page_size = u32::from_be_bytes(bytes[8..12].try_into().expect("page_size"));
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&bytes[16..24]);
    let frame_stride = 24 + page_size as usize;
    let frame_count = (bytes.len() - 32) / frame_stride;
    let mut commits = 0;
    for i in 0..frame_count {
        let off = 32 + i * frame_stride;
        let frame_salt = &bytes[off + 8..off + 16];
        if frame_salt != salt {
            continue;
        }
        let db_size = u32::from_be_bytes(bytes[off + 4..off + 8].try_into().expect("db_size"));
        if db_size != 0 {
            commits += 1;
        }
    }
    (page_size, salt, frame_count, commits)
}

#[test]
fn group_commit_64_submits_uses_single_sqlite_transaction() {
    const N: usize = 64;
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("ts");
    let fakes = crate::support::Fakes::new();
    let registry = fakes.registry();

    let dir_single = tempfile::tempdir().expect("tempdir");
    let path_single = dir_single.path().join("single.db");
    let (mut kernel_single, _) = Kernel::open(
        &path_single,
        registry.clone(),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(100)),
        now,
    )
    .expect("open single");

    kernel_single
        .submit(
            person("machine.start.v1", "warm", json!({"machine": "apple/warm"})),
            now,
        )
        .expect("warm");

    let wal_single = path_single.with_extension("db-wal");
    let (mut prev_salt, mut prev_commits) = {
        let (_, salt, _, commits) = read_wal_state(&wal_single);
        (salt, commits)
    };
    let mut single_commits = 0usize;
    for i in 0..N {
        kernel_single
            .submit(
                person(
                    "machine.start.v1",
                    &format!("single-{i:03}"),
                    json!({"machine": format!("apple/s-{i:03}")}),
                ),
                now,
            )
            .expect("single submit");
        let (_, salt, _, commits) = read_wal_state(&wal_single);
        if salt == prev_salt {
            single_commits += commits - prev_commits;
        } else {
            // Auto-checkpoint restarted the WAL header salt: `commits` counts frames in the
            // new generation since the reset.
            single_commits += commits;
            prev_salt = salt;
        }
        prev_commits = commits;
    }
    assert_eq!(
        single_commits, N,
        "expected {N} SQLite commit frames for {N} single submits"
    );

    let dir_batch = tempfile::tempdir().expect("tempdir");
    let path_batch = dir_batch.path().join("batch.db");
    let (mut kernel_batch, _) = Kernel::open(
        &path_batch,
        registry.clone(),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(200)),
        now,
    )
    .expect("open batch");

    kernel_batch
        .submit(
            person("machine.start.v1", "warm", json!({"machine": "apple/warm"})),
            now,
        )
        .expect("warm");

    let wal_batch = path_batch.with_extension("db-wal");
    let (_, salt_b0, _, commits_b0) = read_wal_state(&wal_batch);
    let batch: Vec<_> = (0..N)
        .map(|i| {
            (
                person(
                    "machine.start.v1",
                    &format!("batch-{i:03}"),
                    json!({"machine": format!("apple/b-{i:03}")}),
                ),
                None,
            )
        })
        .collect();
    let results = kernel_batch.submit_batch(batch, now).expect("batch submit");
    let (_, salt_b1, _, commits_b1) = read_wal_state(&wal_batch);
    assert_eq!(salt_b0, salt_b1, "WAL must not have reset mid-measurement");
    assert_eq!(
        commits_b1 - commits_b0,
        1,
        "expected exactly 1 SQLite commit frame for a batch of {N} submits"
    );
    assert_eq!(results.len(), N);
    for res in results {
        assert!(matches!(res, Ok(Submitted::Accepted { .. })));
    }

    drop(kernel_single);
    drop(kernel_batch);

    let (reopened_batch, _) = Kernel::open(
        &path_batch,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(201)),
        now + SignedDuration::from_secs(1),
    )
    .expect("reopen batch");
    let scope = sw_kernel::Scope::root("example@mac".parse().expect("principal"));
    for i in 0..N {
        assert!(
            reopened_batch
                .by_key(&scope, &key(&format!("batch-{i:03}")))
                .is_some()
        );
    }
}

#[test]
#[ignore = "opt-in benchmark: run explicitly with --ignored --nocapture"]
fn group_commit_benchmark_64_submits() {
    const N: usize = 64;
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("ts");
    let fakes = crate::support::Fakes::new();
    let registry = fakes.registry();

    let dir_single = tempfile::tempdir().expect("tempdir");
    let path_single = dir_single.path().join("single.db");
    let (mut kernel_single, _) = Kernel::open(
        &path_single,
        registry.clone(),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(100)),
        now,
    )
    .expect("open single");

    // Warm up WAL creation with one write before timing.
    kernel_single
        .submit(
            person("machine.start.v1", "warm", json!({"machine": "apple/warm"})),
            now,
        )
        .expect("warm");

    let single_intents: Vec<_> = (0..N)
        .map(|i| {
            person(
                "machine.start.v1",
                &format!("single-{i:03}"),
                json!({"machine": format!("apple/s-{i:03}")}),
            )
        })
        .collect();
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): group-commit benchmark measurement
    let t_single = Instant::now();
    for intent in single_intents {
        kernel_single.submit(intent, now).expect("single submit");
    }
    let single_elapsed = t_single.elapsed();

    let dir_batch = tempfile::tempdir().expect("tempdir");
    let path_batch = dir_batch.path().join("batch.db");
    let (mut kernel_batch, _) = Kernel::open(
        &path_batch,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(200)),
        now,
    )
    .expect("open batch");

    kernel_batch
        .submit(
            person("machine.start.v1", "warm", json!({"machine": "apple/warm"})),
            now,
        )
        .expect("warm");

    let batch: Vec<_> = (0..N)
        .map(|i| {
            (
                person(
                    "machine.start.v1",
                    &format!("batch-{i:03}"),
                    json!({"machine": format!("apple/b-{i:03}")}),
                ),
                None,
            )
        })
        .collect();
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): group-commit benchmark measurement
    let t_batch = Instant::now();
    let results = kernel_batch.submit_batch(batch, now).expect("batch submit");
    let batch_elapsed = t_batch.elapsed();
    assert_eq!(results.len(), N);
    for res in results {
        assert!(matches!(res, Ok(Submitted::Accepted { .. })));
    }

    let speedup = single_elapsed.as_secs_f64() / batch_elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "kernel submit_batch benchmark ({N} submits, fullfsync + synchronous=FULL): single={:.2} ms ({:.3} ms/op), batch={:.2} ms ({:.3} ms/op), speedup={:.2}x",
        single_elapsed.as_secs_f64() * 1000.0,
        single_elapsed.as_secs_f64() * 1000.0 / N as f64,
        batch_elapsed.as_secs_f64() * 1000.0,
        batch_elapsed.as_secs_f64() * 1000.0 / N as f64,
        speedup,
    );
}

#[test]
fn batch_rechecks_headroom_gauge_per_fresh_item_with_same_batch_retry() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Debug)]
    struct FlipVolume {
        low: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
        floor: u64,
    }
    impl sw_kernel::Volume for FlipVolume {
        fn free(&self, _: &std::path::Path) -> std::io::Result<u64> {
            let n = self.calls.fetch_add(1, Ordering::AcqRel);
            let is_low = self.low.load(Ordering::Acquire);
            // First fresh check passes, then flip low mid-batch before the next fresh check.
            if n == 0 {
                self.low.store(true, Ordering::Release);
            }
            if is_low {
                Ok(self.floor - 1)
            } else {
                Ok(self.floor * 2)
            }
        }
    }

    let floor = 10 << 20;
    let low = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("ts");
    let fakes = crate::support::Fakes::new();
    let (mut kernel, _) = Kernel::open(
        &path,
        fakes.registry(),
        policy(),
        KernelConfig {
            headroom: Some(sw_kernel::Gauge {
                floor,
                volume: Arc::new(FlipVolume {
                    low: low.clone(),
                    calls: calls.clone(),
                    floor,
                }),
            }),
            ..KernelConfig::default()
        },
        Box::new(RngIds::seeded(77)),
        now,
    )
    .expect("open");
    // Reset call count after `Kernel::open`'s initial headroom probe.
    calls.store(0, Ordering::Release);
    low.store(false, Ordering::Release);

    let batch = vec![
        // Fresh item 0: sees clear headroom -> Accepted, and flips volume low for subsequent items.
        (
            person("machine.start.v1", "h1", json!({"machine": "apple/h-1"})),
            None,
        ),
        // Same-batch retry of h1 while volume is low -> Existing without consuming a gauge read.
        (
            person("machine.start.v1", "h1", json!({"machine": "apple/h-1"})),
            None,
        ),
        // Fresh item 2 while volume is low -> refused with SW_STORE_HEADROOM (retryable).
        (
            person("machine.start.v1", "h2", json!({"machine": "apple/h-2"})),
            None,
        ),
        // Another retry of h1 while volume is low -> still Existing.
        (
            person("machine.start.v1", "h1", json!({"machine": "apple/h-1"})),
            None,
        ),
    ];

    let results = kernel.submit_batch(batch, now).expect("batch commits");
    let op1 = match &results[0] {
        Ok(s @ Submitted::Accepted { .. }) => operation_of(s),
        other => panic!("h1 expected Accepted, got {other:?}"),
    };
    assert_eq!(results[1], Ok(Submitted::Existing { operation: op1 }));
    match &results[2] {
        Err(r) => {
            assert_eq!(r.reason, reason::SW_STORE_HEADROOM);
            assert!(r.retryable);
        }
        other => panic!("h2 expected SW_STORE_HEADROOM, got {other:?}"),
    }
    assert_eq!(results[3], Ok(Submitted::Existing { operation: op1 }));
    // Only fresh items (h1 and h2) polled the volume gauge.
    assert_eq!(calls.load(Ordering::Acquire), 2);

    let scope = sw_kernel::Scope::root("example@mac".parse().expect("principal"));
    assert_eq!(kernel.by_key(&scope, &key("h1")), Some(op1));
    assert_eq!(kernel.by_key(&scope, &key("h2")), None);

    // Space recovers -> retrying h2 now succeeds.
    low.store(false, Ordering::Release);
    let res = kernel
        .submit(
            person("machine.start.v1", "h2", json!({"machine": "apple/h-2"})),
            now,
        )
        .expect("h2 succeeds after recovery");
    assert!(matches!(res, Submitted::Accepted { .. }));
}

#[test]
fn batch_bundle_lifecycle_sees_same_batch_live_operations() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use sw_kernel::{
        Bundle, BundleSource, EffectCall, EffectError, EffectFuture, Execute, Host, Offered,
        Receipt, TerminalKind,
    };

    struct OkMod;
    impl Execute for OkMod {
        fn execute<'a>(
            &'a self,
            _: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test-mod".into(),
                    native: json!({}),
                    output: serde_json::Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    #[derive(Debug)]
    struct TwoGenBundle {
        v1: sw_digest::Digest<sw_digest::Bundle>,
        v2: sw_digest::Digest<sw_digest::Bundle>,
    }
    impl BundleSource for TwoGenBundle {
        fn offered(&self) -> Vec<Offered> {
            vec![
                Offered {
                    id: "test-mod".into(),
                    version: "1.0.0".into(),
                    digest: self.v1,
                },
                Offered {
                    id: "test-mod".into(),
                    version: "2.0.0".into(),
                    digest: self.v2,
                },
            ]
        }
        fn bundle(&self, digest: &sw_digest::Digest<sw_digest::Bundle>) -> Option<Bundle> {
            let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
            let kept = CapabilityDecl::new(
                name("mod.kept.v1"),
                any.clone(),
                any.clone(),
                Effect::IdempotentWrite(Arc::new(OkMod)),
                "test-mod",
            );
            let dropped = CapabilityDecl::new(
                name("mod.dropped.v1"),
                any.clone(),
                any,
                Effect::IdempotentWrite(Arc::new(OkMod)),
                "test-mod",
            );
            let (version, decls) = if *digest == self.v1 {
                ("1.0.0", vec![kept, dropped])
            } else if *digest == self.v2 {
                // v2 drops `mod.dropped.v1`.
                ("2.0.0", vec![kept])
            } else {
                return None;
            };
            Some(Bundle {
                id: "test-mod".into(),
                version: version.into(),
                digest: *digest,
                host: Host::Compiled,
                requires: Vec::new(),
                holds: false,
                renderers: BTreeMap::new(),
                decls,
            })
        }
    }

    let v1 = sw_digest::digest::<sw_digest::Bundle>(r#"{"mod":"v1"}"#).expect("v1");
    let v2 = sw_digest::digest::<sw_digest::Bundle>(r#"{"mod":"v2"}"#).expect("v2");
    let source: Arc<dyn BundleSource> = Arc::new(TwoGenBundle { v1, v2 });
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("ts");

    let open_started = |seed: u64| {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("swd.db");
        let mut builder = RegistryBuilder::new(1);
        let noop: Arc<dyn Execute> = Arc::new(OkMod);
        builder
            .modules(&sw_kernel::bundle::ModuleHandlers {
                start: noop.clone(),
                drain: noop.clone(),
                stop: noop.clone(),
                uninstall: noop.clone(),
            })
            .expect("register module handlers");
        let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        let mut wrap_mod = CapabilityDecl::new(
            name("host.wrap_mod.v1"),
            any.clone(),
            any,
            Effect::IdempotentWrite(noop),
            "host",
        );
        wrap_mod.composite = Some(Composite {
            plan: Arc::new(|_, _| {
                vec![
                    ChildSpec {
                        key: Some(key("bundle-child")),
                        capability: name("mod.dropped.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    },
                    ChildSpec {
                        key: Some(key("missing-child")),
                        capability: name("does.not.exist.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    },
                ]
                .into()
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
        builder
            .register(wrap_mod)
            .expect("register host.wrap_mod.v1");
        let registry = builder.build().expect("registry");
        let (mut kernel, _) = Kernel::open(
            &path,
            registry,
            policy(),
            KernelConfig {
                bundles: Some(source.clone()),
                ..KernelConfig::default()
            },
            Box::new(RngIds::seeded(seed)),
            now,
        )
        .expect("open");

        let daemon_principal = sw_kernel::Principal::Daemon(kernel.daemon().0);
        let start_op = operation_of(
            &kernel
                .submit(
                    sw_kernel::Intent {
                        principal: daemon_principal,
                        delegation: None,
                        parent: None,
                        key: key("start-v1"),
                        capability: name(sw_kernel::bundle::START),
                        arguments: json!({"bundle": "test-mod", "digest": v1.to_string()}),
                        expires: None,
                        preconditions: Vec::new(),
                        context: Default::default(),
                    },
                    now,
                )
                .expect("start v1"),
        );
        for _ in 0..8 {
            let step = kernel.step(now).expect("step");
            for eff in step.effects {
                let mut out = serde_json::Map::new();
                out.insert(
                    "module".into(),
                    json!({
                        "bundle": "test-mod",
                        "version": "1.0.0",
                        "digest": v1.to_string(),
                        "state": "ready",
                    }),
                );
                kernel
                    .effect_done(
                        sw_kernel::EffectDone {
                            attempt: eff.attempt,
                            outcome: sw_kernel::EffectOutcome::Ran(Ok(sw_kernel::Receipt {
                                provider: "kernel".into(),
                                native: json!({}),
                                output: out,
                                summary: "ready".into(),
                                resource_generation: None,
                            })),
                        },
                        now,
                    )
                    .expect("effect_done");
            }
            if kernel
                .operation(start_op)
                .and_then(|o| o.result.as_ref())
                .is_some_and(|r| r.state == TerminalKind::Succeeded)
            {
                break;
            }
        }
        assert_eq!(
            kernel
                .operation(start_op)
                .and_then(|o| o.result.as_ref())
                .map(|r| r.state),
            Some(TerminalKind::Succeeded)
        );
        (dir, kernel)
    };

    let uninstall_intent = |k: &str, p: sw_kernel::Principal| sw_kernel::Intent {
        principal: p,
        delegation: None,
        parent: None,
        key: key(k),
        capability: name(sw_kernel::bundle::UNINSTALL),
        arguments: json!({"bundle": "test-mod"}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let upgrade_intent = |k: &str, p: sw_kernel::Principal| sw_kernel::Intent {
        principal: p,
        delegation: None,
        parent: None,
        key: key(k),
        capability: name(sw_kernel::bundle::START),
        arguments: json!({"bundle": "test-mod", "digest": v2.to_string()}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };

    // Case 1: Uninstall — sequential vs batched must both refuse SW_MODULE_RETAINED.
    let (_d1, mut k_seq_uninst) = open_started(101);
    let dp1 = sw_kernel::Principal::Daemon(k_seq_uninst.daemon().0);
    k_seq_uninst
        .submit(person("mod.dropped.v1", "use-1", json!({})), now)
        .expect("use-1");
    let seq_uninst_err = match k_seq_uninst.submit(uninstall_intent("uninst", dp1), now) {
        Err(sw_kernel::KernelError::Refused(r)) => r,
        other => panic!("sequential uninstall expected Refused, got {other:?}"),
    };
    assert_eq!(seq_uninst_err.reason, reason::SW_MODULE_RETAINED);

    let (_d2, mut k_bat_uninst) = open_started(102);
    let dp2 = sw_kernel::Principal::Daemon(k_bat_uninst.daemon().0);
    let bat_uninst = k_bat_uninst
        .submit_batch(
            vec![
                (person("mod.dropped.v1", "use-1", json!({})), None),
                (uninstall_intent("uninst", dp2), None),
            ],
            now,
        )
        .expect("batch commits");
    assert!(matches!(bat_uninst[0], Ok(Submitted::Accepted { .. })));
    match &bat_uninst[1] {
        Err(r) => assert_eq!(r.reason, seq_uninst_err.reason),
        other => panic!("batched uninstall expected SW_MODULE_RETAINED, got {other:?}"),
    }

    // Case 2: Upgrade dropping a pinned capability — sequential vs batched must both refuse SW_MODULE_RETAINED.
    let (_d3, mut k_seq_upg) = open_started(103);
    let dp3 = sw_kernel::Principal::Daemon(k_seq_upg.daemon().0);
    k_seq_upg
        .submit(person("mod.dropped.v1", "use-1", json!({})), now)
        .expect("use-1");
    let seq_upg_err = match k_seq_upg.submit(upgrade_intent("upg", dp3), now) {
        Err(sw_kernel::KernelError::Refused(r)) => r,
        other => panic!("sequential upgrade expected Refused, got {other:?}"),
    };
    assert_eq!(seq_upg_err.reason, reason::SW_MODULE_RETAINED);

    let (_d4, mut k_bat_upg) = open_started(104);
    let dp4 = sw_kernel::Principal::Daemon(k_bat_upg.daemon().0);
    let bat_upg = k_bat_upg
        .submit_batch(
            vec![
                (person("mod.dropped.v1", "use-1", json!({})), None),
                (upgrade_intent("upg", dp4), None),
            ],
            now,
        )
        .expect("batch commits");
    assert!(matches!(bat_upg[0], Ok(Submitted::Accepted { .. })));
    match &bat_upg[1] {
        Err(r) => assert_eq!(r.reason, seq_upg_err.reason),
        other => panic!("batched upgrade expected SW_MODULE_RETAINED, got {other:?}"),
    }

    // Case 3: A registry composite (`host.wrap_mod.v1`) records child 1 (`mod.dropped.v1`, a
    // `test-mod` capability) into `core.pending` and then fails during child 2 dispatch
    // (`does.not.exist.v1`). Savepoint rollback + `restore_tx` must truncate `core.pending` so
    // the rolled-back `mod.dropped.v1` child does NOT retain `test-mod` for the same-batch
    // uninstall.
    let (_d5, mut k_rb) = open_started(105);
    let dp5 = sw_kernel::Principal::Daemon(k_rb.daemon().0);
    let bat_rb = k_rb
        .submit_batch(
            vec![
                (person("host.wrap_mod.v1", "wrap-rb", json!({})), None),
                (uninstall_intent("uninst", dp5), None),
            ],
            now,
        )
        .expect("batch commits");
    match &bat_rb[0] {
        Err(r) => assert_eq!(r.code, Code::UnknownCapability),
        other => panic!("expected post-record child dispatch refusal, got {other:?}"),
    }
    assert!(
        matches!(bat_rb[1], Ok(Submitted::Accepted { .. })),
        "savepoint-rolled-back child must truncate pending and not retain test-mod: {bat_rb:?}"
    );
}
