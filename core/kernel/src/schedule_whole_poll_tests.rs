//! Tests for failed scheduled whole-poll coverage marking across live, replica (including a
//! different registry), and SQLite reopen, production `source: None` multi-instance attribution,
//! compaction parity, cancelled healthy poll preservation, and non-read `ViewUpdate::whole`.

use jiff::SignedDuration;
use serde_json::{Map, json};
use std::sync::Arc;

use super::backoff_tests::{allow_all, fail_effect, intent, next_effect, t, view_req};
use crate::bucket::Rate;
use crate::effect::{Effect, EffectDone, EffectOutcome, Receipt};
use crate::fold::{CoverageStatus, FoldSpec};
use crate::id::RngIds;
use crate::intent::OperationIntent;
use crate::kernel::{Kernel, KernelConfig, ViewDecl, ViewUpdate};
use crate::principal::{CapabilityName, Principal};
use crate::registry::{CapabilityDecl, RegistryBuilder};
use crate::replica::ReplicaFold;
use crate::schedule::{Recurrence, SourceBudget};
use crate::schema::SchemaDoc;
use crate::state::Retention;

struct NoopExecute;

impl crate::effect::Execute for NoopExecute {
    fn execute<'a>(
        &'a self,
        _call: crate::effect::EffectCall<'a>,
    ) -> crate::effect::EffectFuture<'a, Result<Receipt, crate::EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn compact_op(kernel: &mut Kernel, op: crate::id::OperationId, at: jiff::Timestamp) {
    let rec = kernel.operation(op).unwrap().clone();
    let plan = crate::compact::plan(&rec, kernel.journal(op)).expect("compactable plan");
    let Kernel { store, core } = kernel;
    let journals_copy = core.records.journals_map().clone();
    let (deleted, _) = store
        .full(|tx| {
            crate::compact::delete(
                tx,
                &mut core.writer,
                std::slice::from_ref(&plan),
                &|id| journals_copy.get(&id).cloned().unwrap_or_default(),
                at,
            )
            .map_err(|e| match e {
                crate::compact::CompactError::Store(s) => s,
                crate::compact::CompactError::TooLarge(l) => panic!("too large: {l}"),
            })
        })
        .unwrap();
    assert!(deleted.entries > 0, "compaction must delete older entries");
}

fn build_registry(poll_provider: &str) -> crate::registry::Registry {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut reg = RegistryBuilder::new(1);
    reg.register(CapabilityDecl::new(
        CapabilityName::new("machine.list.v1").unwrap(),
        schema.clone(),
        schema.clone(),
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "local",
    ))
    .unwrap();
    let mut poll = CapabilityDecl::new(
        CapabilityName::new("inventory.poll.v1").unwrap(),
        schema.clone(),
        schema.clone(),
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        poll_provider,
    );
    poll.retention = Retention::LatestOnly;
    poll.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::from_secs(0),
        while_failing: None,
        source: Arc::new(|args| {
            Ok(args
                .get("instance")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("local")
                .into())
        }),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(poll).unwrap();
    reg.register(CapabilityDecl::new(
        CapabilityName::new("machine.delete.v1").unwrap(),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "local",
    ))
    .unwrap();
    reg.build().unwrap()
}

fn machines_view_decl() -> ViewDecl {
    // Production `machines` View declaration shape: `source: None`.
    ViewDecl {
        fold: FoldSpec {
            view: "machines".into(),
            key: "/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new("machine.list.v1").unwrap(),
        rows: "/machines".into(),
        source: None,
        updates: vec![
            ViewUpdate {
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
                rows: "/machines".into(),
                whole: true,
            },
            ViewUpdate {
                capability: CapabilityName::new("machine.delete.v1").unwrap(),
                rows: "/machines".into(),
                whole: true,
            },
        ],
        completeness: None,
        resources: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    }
}

fn cov_for<'a>(cov: &'a [crate::fold::Coverage], source: &str) -> &'a crate::fold::Coverage {
    cov.iter()
        .find(|c| c.source == source)
        .unwrap_or_else(|| panic!("missing coverage for {source:?}: {cov:?}"))
}

fn succeed_poll(
    kernel: &mut Kernel,
    attempt: crate::attempt::Attempt,
    provider: &str,
    now: jiff::Timestamp,
) {
    let mut ok_out = Map::new();
    ok_out.insert(
        "machines".into(),
        json!([{"id": format!("m-{provider}"), "state": "running"}]),
    );
    kernel
        .effect_done(
            EffectDone {
                attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: provider.into(),
                    native: json!({}),
                    output: ok_out,
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();
}

#[test]
fn failed_scheduled_whole_update_marks_unavailable_in_live_replica_and_reopen_while_failed_write_does_not()
 {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let make_config = || KernelConfig {
        views: vec![machines_view_decl()],
        ..KernelConfig::default()
    };

    let now = t(0);
    let (mut kernel, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(13)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);

    // 1. Seed a healthy `local` listing via inventory.poll.v1.
    let local_op = kernel
        .submit(
            intent(
                principal.clone(),
                "poll-local",
                "inventory.poll.v1",
                json!({"instance": "local"}),
            ),
            now,
        )
        .unwrap()
        .operation();
    let req = next_effect(&mut kernel, now);
    assert_eq!(req.attempt.operation, local_op);
    succeed_poll(&mut kernel, req.attempt, "local", now);

    // 2. A failed write (machine.delete.v1) with ViewUpdate::whole must NOT mark coverage Unavailable.
    kernel
        .submit(
            intent(
                principal.clone(),
                "del-m1",
                "machine.delete.v1",
                json!({"instance": "local"}),
            ),
            now + SignedDuration::from_secs(1),
        )
        .unwrap();
    let del_req = next_effect(&mut kernel, now + SignedDuration::from_secs(1));
    fail_effect(
        &mut kernel,
        del_req.attempt,
        "delete refused",
        now + SignedDuration::from_secs(2),
    );
    let page_after_del = kernel
        .view(view_req("machines"), now + SignedDuration::from_secs(2))
        .unwrap();
    assert_eq!(
        cov_for(&page_after_del.coverage, "local").status,
        CoverageStatus::Checked
    );

    // 3. Fail `modal` BEFORE any success -> must attribute Unavailable to `modal`, NOT `local`.
    let modal_at = now + SignedDuration::from_secs(3);
    let modal_op = kernel
        .submit(
            intent(
                principal.clone(),
                "poll-modal",
                "inventory.poll.v1",
                json!({"instance": "modal"}),
            ),
            modal_at,
        )
        .unwrap()
        .operation();
    let modal_req = next_effect(&mut kernel, modal_at);
    assert_eq!(modal_req.attempt.operation, modal_op);
    fail_effect(&mut kernel, modal_req.attempt, "HTTP 404", modal_at);

    let assert_modal_down_local_up = |cov: &[crate::fold::Coverage], expected_detail: &str| {
        assert_eq!(cov_for(cov, "local").status, CoverageStatus::Checked);
        let modal = cov_for(cov, "modal");
        assert_eq!(modal.status, CoverageStatus::Unavailable);
        assert_eq!(modal.detail.as_deref(), Some(expected_detail));
    };

    let page_live = kernel.view(view_req("machines"), modal_at).unwrap();
    assert_modal_down_local_up(&page_live.coverage, "HTTP 404");

    // 4. Replica parity with a DIFFERENT registry (provider `"other"` instead of `"local"`).
    drop(kernel);
    let mut replica = ReplicaFold::new([machines_view_decl()]);
    let alt_registry = build_registry("other");
    for logged in crate::inspect::log(&db).unwrap() {
        replica
            .apply(&alt_registry, logged.entry.unwrap(), &|_| None)
            .unwrap();
    }
    let (_, rep_state) = replica.view("machines").unwrap();
    assert_modal_down_local_up(&rep_state.coverage(modal_at), "HTTP 404");

    // 5. Reopen SQLite and verify pre-success failure attribution survives reopen.
    let (mut reopened, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(13)),
        modal_at,
    )
    .unwrap();
    let page_reopened = reopened.view(view_req("machines"), modal_at).unwrap();
    assert_modal_down_local_up(&page_reopened.coverage, "HTTP 404");

    // 6. Succeed `modal`, then fail `modal` again, compact `modal`, and verify attribution holds
    //    live, via ReplicaFold (different registry), and after SQLite reopen.
    let take_both = |kernel: &mut Kernel, at: jiff::Timestamp| {
        let (mut a, mut b) = (None, None);
        for _ in 0..4 {
            let step = kernel.step(at).unwrap();
            for req in step.effects {
                if req.attempt.operation == local_op {
                    a = Some(req.attempt);
                } else if req.attempt.operation == modal_op {
                    b = Some(req.attempt);
                }
            }
            if a.is_some() && b.is_some() {
                break;
            }
        }
        (a.expect("local poll due"), b.expect("modal poll due"))
    };

    let t_recover = modal_at + SignedDuration::from_secs(61);
    let (local_ok_attempt, modal_ok_attempt) = take_both(&mut reopened, t_recover);
    succeed_poll(&mut reopened, local_ok_attempt, "local", t_recover);
    succeed_poll(&mut reopened, modal_ok_attempt, "modal", t_recover);

    let t_fail2 = t_recover + SignedDuration::from_secs(61);
    let (local_ok_attempt2, modal_fail_attempt) = take_both(&mut reopened, t_fail2);
    succeed_poll(&mut reopened, local_ok_attempt2, "local", t_fail2);
    fail_effect(
        &mut reopened,
        modal_fail_attempt,
        "modal down after compact",
        t_fail2,
    );
    compact_op(
        &mut reopened,
        modal_op,
        t_fail2 + SignedDuration::from_secs(1),
    );
    drop(reopened);

    let mut replica2 = ReplicaFold::new([machines_view_decl()]);
    for logged in crate::inspect::log(&db).unwrap() {
        replica2
            .apply(&alt_registry, logged.entry.unwrap(), &|_| None)
            .unwrap();
    }
    let (_, rep_state2) = replica2.view("machines").unwrap();
    assert_modal_down_local_up(&rep_state2.coverage(t_fail2), "modal down after compact");

    let (reopened2, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(13)),
        t_fail2 + SignedDuration::from_secs(2),
    )
    .unwrap();
    let page_reopened2 = reopened2
        .view(view_req("machines"), t_fail2 + SignedDuration::from_secs(2))
        .unwrap();
    assert_modal_down_local_up(&page_reopened2.coverage, "modal down after compact");
}

#[test]
fn cancelling_healthy_waiting_poll_keeps_coverage_checked() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let now = t(0);
    let make_config = || KernelConfig {
        views: vec![machines_view_decl()],
        ..KernelConfig::default()
    };

    let (mut kernel, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(29)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);
    let poll_op = kernel
        .submit(
            intent(
                principal.clone(),
                "poll-local",
                "inventory.poll.v1",
                json!({"instance": "local"}),
            ),
            now,
        )
        .unwrap()
        .operation();
    let req = next_effect(&mut kernel, now);
    succeed_poll(&mut kernel, req.attempt, "local", now);

    let cancel_at = now + SignedDuration::from_secs(5);
    kernel
        .deliver(
            poll_op,
            OperationIntent::Cancel {
                key: crate::principal::IntentKey::new("cancel-poll").unwrap(),
            },
            &principal,
            cancel_at,
        )
        .unwrap();
    let _ = kernel.step(cancel_at).unwrap();

    let page_live = kernel.view(view_req("machines"), cancel_at).unwrap();
    assert_eq!(
        cov_for(&page_live.coverage, "local").status,
        CoverageStatus::Checked
    );

    drop(kernel);
    let (reopened, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(29)),
        cancel_at,
    )
    .unwrap();
    let page_reopened = reopened.view(view_req("machines"), cancel_at).unwrap();
    assert_eq!(
        cov_for(&page_reopened.coverage, "local").status,
        CoverageStatus::Checked
    );
}

#[test]
fn non_default_context_failed_scheduled_whole_update_does_not_leak_into_shared_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let make_config = || KernelConfig {
        views: vec![machines_view_decl()],
        ..KernelConfig::default()
    };
    let now = t(0);
    let (mut kernel, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(31)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);

    // Seed healthy default-context local inventory.
    kernel
        .submit(
            intent(
                principal.clone(),
                "poll-local",
                "inventory.poll.v1",
                json!({"instance": "local"}),
            ),
            now,
        )
        .unwrap();
    let local_req = next_effect(&mut kernel, now);
    succeed_poll(&mut kernel, local_req.attempt, "local", now);

    // Fail scheduled whole-update polls in private non-default context `ctx-b`.
    let fail_at = now + SignedDuration::from_secs(3);
    for (key, inst) in [("poll-ctx-b-modal", "modal"), ("poll-ctx-b-local", "local")] {
        let mut ctx_intent = intent(
            principal.clone(),
            key,
            "inventory.poll.v1",
            json!({"instance": inst}),
        );
        ctx_intent.context = "ctx-b".parse().unwrap();
        kernel.submit(ctx_intent, fail_at).unwrap();
        let req = next_effect(&mut kernel, fail_at);
        fail_effect(
            &mut kernel,
            req.attempt,
            "ctx-b-private-provider-err",
            fail_at + SignedDuration::from_secs(1),
        );
    }

    let check_page = |page: &crate::ViewPage| {
        assert_eq!(
            cov_for(&page.coverage, "local").status,
            CoverageStatus::Checked
        );
        assert!(
            page.coverage.iter().all(|c| c.source != "modal"),
            "non-default poll failure must not inject modal coverage: {:?}",
            page.coverage
        );
        assert!(
            page.coverage.iter().all(|c| {
                c.detail
                    .as_deref()
                    .is_none_or(|d| !d.contains("ctx-b-private-provider-err"))
            }),
            "non-default poll error leaked into shared coverage: {:?}",
            page.coverage
        );
    };

    let live = kernel
        .view(view_req("machines"), fail_at + SignedDuration::from_secs(2))
        .unwrap();
    check_page(&live);

    drop(kernel);
    let (reopened, _) = Kernel::open(
        &db,
        build_registry("local"),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(31)),
        fail_at + SignedDuration::from_secs(2),
    )
    .unwrap();
    let after_reopen = reopened
        .view(view_req("machines"), fail_at + SignedDuration::from_secs(2))
        .unwrap();
    check_page(&after_reopen);
}
