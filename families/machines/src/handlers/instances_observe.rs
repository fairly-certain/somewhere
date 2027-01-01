//! Generation-fenced `inventory.observe.v1` execution for [`Instances`].

use std::sync::Arc;

use serde_json::json;
use sw_compute::{InstanceId, Inventory, InventoryQuery, OperationContext};
use sw_kernel_types::EffectError;

use crate::freshness::{PollFence, is_moving_state};
use crate::reason;
use crate::row::MachineRow;

use super::instances::{Instances, ObservedInventory, refused};

/// Maximum number of retries when an in-flight observation is fenced off by a concurrent
/// `invalidate_instance` call or superseded by a newer publication.
const MAX_STALE_GEN_RETRIES: usize = 2;

fn invalidated_error(id: &InstanceId) -> EffectError {
    EffectError {
        retryable: true,
        ..refused(
            sw_compute::reason::SW_PROVIDER_READ_FAILED,
            format!("the {id} instance's inventory was invalidated during observation"),
        )
    }
}

impl Instances {
    /// Reconciled inventory read for `inventory.observe.v1`: fences reads by the instance's
    /// freshness generation and publication revision so concurrent invalidations never coalesce
    /// onto stale flights, retry during supervisor recovery, treat `not_modified` without a cached
    /// snapshot as empty, consume tombstones prematurely, or let obsolete rows overwrite newer state.
    pub(crate) async fn observe_inventory(
        &self,
        op: &OperationContext,
        id: &InstanceId,
    ) -> Result<ObservedInventory, EffectError> {
        let served = self.by_id.get(id).ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("this daemon has no provider instance {id}"),
            )
        })?;
        let inventory: Arc<dyn Inventory> = served.inventory.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("the {id} instance keeps no inventory"),
            )
        })?;
        for attempt in 0..=MAX_STALE_GEN_RETRIES {
            let (obs_gen, obs_pub_seq, etag, cached_rows, recovering) =
                self.freshness.snapshot_with_recovery(id.as_str());
            if recovering {
                return Err(invalidated_error(id));
            }
            let query = InventoryQuery {
                names: Vec::new(),
                if_none_match: if cached_rows.is_some() { etag } else { None },
            };
            let (flight_id, page) = self
                .observe_coalesced_with_flight(op, id, served, &inventory, obs_gen, query)
                .await?;
            if !page.not_modified && !page.complete() {
                let detail = page
                    .coverage
                    .iter()
                    .filter_map(|c| c.detail.clone())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(EffectError {
                    retryable: true,
                    ..refused(
                        sw_compute::reason::SW_PROVIDER_READ_FAILED,
                        format!("the {id} instance's inventory is incomplete: {detail}"),
                    )
                });
            }
            let now = self.now();
            let (raw_has_moving, raw_rows) = if page.not_modified {
                if self.freshness.generation(id.as_str()) != obs_gen || cached_rows.is_none() {
                    if attempt < MAX_STALE_GEN_RETRIES && !self.freshness.is_recovering(id.as_str())
                    {
                        continue;
                    }
                    return Err(invalidated_error(id));
                }
                (false, cached_rows.unwrap_or_default())
            } else {
                let moving = page.resources.iter().any(|r| is_moving_state(&r.state));
                let rows = page
                    .resources
                    .iter()
                    .map(|r| {
                        MachineRow::of(&self.host_name, served.kind.as_str(), id, r)
                            .with_preview_capable(served.preview.is_some())
                    })
                    .collect();
                (moving, rows)
            };
            if self.freshness.generation(id.as_str()) != obs_gen {
                if attempt < MAX_STALE_GEN_RETRIES && !self.freshness.is_recovering(id.as_str()) {
                    continue;
                }
                return Err(invalidated_error(id));
            }
            let (mut reconciled, tombstone_commit) = self
                .freshness
                .tombstones
                .preview_reconcile_rows(id.as_str(), raw_rows, now);
            self.freshness.activity.project_rows(
                id.as_str(),
                &self.host_name,
                served.kind.as_str(),
                &mut reconciled.rows,
            );
            for row in &mut reconciled.rows {
                self.enrich_guestd_version(row);
                self.enrich_machine_context(id, row)?;
            }
            // A provider ETag says nothing about files inside the machines or on the host.
            let provider_rows = reconciled.rows.len();
            served
                .observe_emulators(op, id, &self.host_name, &mut reconciled.rows, true)
                .await;
            let mut committed_alerts = Vec::new();
            match self.freshness.record_poll_fenced_for_flight_committing(
                id.as_str(),
                obs_gen,
                obs_pub_seq,
                Some(flight_id),
                &reconciled.rows,
                raw_has_moving,
                &page,
                provider_rows,
                || {
                    let alerts = self
                        .freshness
                        .tombstones
                        .commit_reconcile(id.as_str(), tombstone_commit);
                    committed_alerts = alerts.clone();
                    alerts
                },
            ) {
                PollFence::Committed(decision) => {
                    return Ok(ObservedInventory {
                        rows: reconciled.rows,
                        coverage: json!(page.coverage),
                        decision,
                        resurrected: committed_alerts,
                    });
                }
                PollFence::Coalesced {
                    decision,
                    rows,
                    resurrected,
                } => {
                    return Ok(ObservedInventory {
                        rows,
                        coverage: json!(page.coverage),
                        decision,
                        resurrected,
                    });
                }
                PollFence::Invalidated | PollFence::Superseded => {
                    if attempt < MAX_STALE_GEN_RETRIES && !self.freshness.is_recovering(id.as_str())
                    {
                        continue;
                    }
                    return Err(invalidated_error(id));
                }
            }
        }
        Err(invalidated_error(id))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use jiff::Timestamp;
    use sw_compute::{
        CoverageScope, Inventory, InventoryPage, InventoryQuery, Isolation, MachineState,
        OperationContext, PageCoverage, Platform, ProviderError, ProviderKind, Resource,
        ResourceGeneration, ResourceId,
    };
    use sw_kernel_types::{
        CapabilityName, CoverageStatus, DaemonId, DaemonIdentity, EffectFuture, OperationId,
        ProviderClass,
    };
    use tokio::sync::Notify;

    use super::*;
    use crate::freshness::{FreshnessHandles, InventoryFreshness};
    use crate::handlers::Idleness;
    use crate::handlers::instances::Served;

    #[derive(Debug)]
    struct ScriptedInventory {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        calls: Mutex<Vec<Option<String>>>,
        responses: Mutex<VecDeque<InventoryPage>>,
        block_first: AtomicBool,
    }

    impl ScriptedInventory {
        fn new(responses: Vec<InventoryPage>) -> (Arc<Self>, Arc<Notify>, Arc<Notify>) {
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let inv = Arc::new(Self {
                entered: entered.clone(),
                release: release.clone(),
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
                block_first: AtomicBool::new(true),
            });
            (inv, entered, release)
        }
    }

    impl Inventory for ScriptedInventory {
        fn observe(
            &self,
            query: InventoryQuery,
        ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
            self.calls.lock().unwrap().push(query.if_none_match);
            let should_block = self.block_first.swap(false, Ordering::SeqCst);
            let page = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted page");
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                if should_block {
                    entered.notify_one();
                    release.notified().await;
                }
                Ok(page)
            })
        }
    }

    fn test_resource(name: &str, state: MachineState) -> Resource {
        Resource {
            id: ResourceId(format!("id-{name}")),
            name: name.to_owned(),
            state,
            generation: ResourceGeneration(1),
            external_id: None,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: BTreeSet::new(),
            address: None,
            idle_since: None,
            provenance: None,
            channel: None,
            metadata: BTreeMap::new(),
        }
    }

    fn test_op() -> OperationContext {
        OperationContext::unleased(
            OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
            DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new(sw_names::INVENTORY_OBSERVE_V1).expect("cap"),
            None,
        )
    }

    fn complete_page(
        resources: Vec<Resource>,
        etag: Option<&str>,
        not_modified: bool,
    ) -> InventoryPage {
        InventoryPage {
            resources,
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: etag.map(str::to_owned),
            not_modified,
        }
    }

    fn make_instances(inv: Arc<dyn Inventory>) -> (Instances, InstanceId, Arc<InventoryFreshness>) {
        let id = InstanceId::new("boat").expect("id");
        let s = Served {
            emulator_path: None,
            kind: ProviderKind::new("boat").expect("kind"),
            class: ProviderClass::EvidenceOnly,
            isolation: Isolation::Container,
            inventory: Some(inv),
            lifecycle: None,
            provisioning: crate::provisioning::Provisioning::None,
            ready: None,
            guest: None,
            idleness: Idleness::Reported,
            captures: None,
            executor: None,
            file_transfer: None,
            preview: None,
            channel: false,
            restores: None,
            data_locality: None,
            cost: None,
            economics: None,
        };
        let freshness = Arc::new(InventoryFreshness::new(FreshnessHandles::default()));
        let instances = Instances::new(
            id.clone(),
            "local".into(),
            BTreeMap::from([(id.clone(), s)]),
            sw_core::Composer::new().family_daemon(),
            freshness.clone(),
            &crate::GuestUpgradeOptions::default(),
            None,
        );
        (instances, id, freshness)
    }

    #[tokio::test]
    async fn not_modified_after_invalidation_retries_unconditionally_instead_of_empty() {
        let (inv, entered, release) = ScriptedInventory::new(vec![
            complete_page(Vec::new(), Some("etag-v1"), true),
            complete_page(
                vec![test_resource("dev", MachineState::Stopped)],
                Some("etag-v2"),
                false,
            ),
        ]);
        let (instances, id, freshness) = make_instances(inv.clone());
        let seed_rows = vec![MachineRow::of(
            "local",
            "boat",
            &id,
            &test_resource("dev", MachineState::Running),
        )];
        let seed_page = complete_page(Vec::new(), Some("etag-v1"), false);
        freshness.record_poll(
            "boat",
            &seed_rows,
            false,
            &seed_page,
            seed_rows.len(),
            false,
        );

        let op = test_op();
        let fut = async { instances.observe_inventory(&op, &id).await };
        tokio::pin!(fut);

        let obs = tokio::select! {
            res = &mut fut => panic!("finished before blocking: {res:?}"),
            () = entered.notified() => {
                freshness.invalidate_instance("boat");
                release.notify_one();
                fut.await.expect("retry succeeds")
            }
        };

        assert_eq!(obs.rows.len(), 1, "must never publish empty inventory");
        assert_eq!(obs.rows[0].observed, "stopped");
        let calls = inv.calls.lock().unwrap().clone();
        assert_eq!(calls, vec![Some("etag-v1".into()), None]);
        assert_eq!(freshness.last_etag("boat").as_deref(), Some("etag-v2"));
    }

    #[tokio::test]
    async fn stale_full_observation_after_invalidation_does_not_overwrite_cache() {
        let (inv, entered, release) = ScriptedInventory::new(vec![
            complete_page(
                vec![test_resource("dev", MachineState::Running)],
                Some("etag-old"),
                false,
            ),
            complete_page(
                vec![test_resource("dev", MachineState::Stopped)],
                Some("etag-new"),
                false,
            ),
        ]);
        let (instances, id, freshness) = make_instances(inv.clone());
        let op = test_op();
        let fut = async { instances.observe_inventory(&op, &id).await };
        tokio::pin!(fut);

        let obs = tokio::select! {
            res = &mut fut => panic!("finished before blocking: {res:?}"),
            () = entered.notified() => {
                freshness.invalidate_instance("boat");
                release.notify_one();
                fut.await.expect("retry succeeds with fresh rows")
            }
        };

        assert_eq!(obs.rows.len(), 1);
        assert_eq!(
            obs.rows[0].observed, "stopped",
            "stale pre-invalidation running row must be discarded"
        );
        let cached = freshness.last_rows("boat").expect("cached rows");
        assert_eq!(cached[0].observed, "stopped");
        assert_eq!(freshness.last_etag("boat").as_deref(), Some("etag-new"));
    }

    #[derive(Debug)]
    struct BlockingProbeExecutor {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        block_first: AtomicBool,
    }

    impl sw_compute::Executor for BlockingProbeExecutor {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: sw_compute::RunRequest,
        ) -> EffectFuture<'a, Result<sw_compute::RunReply, ProviderError>> {
            let should_block = self.block_first.swap(false, Ordering::SeqCst);
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                if should_block {
                    entered.notify_one();
                    release.notified().await;
                }
                Err(sw_compute::ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_READ_FAILED,
                    "no probe",
                )
                .into())
            })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a sw_compute::LookupContext,
            _request: &'a sw_compute::RunRequest,
        ) -> EffectFuture<'a, Result<sw_kernel_types::Disposition, ProviderError>> {
            unreachable!("not used")
        }
    }

    fn make_instances_with_executor(
        inv: Arc<dyn Inventory>,
        executor: Arc<dyn sw_compute::Executor>,
    ) -> (Instances, InstanceId, Arc<InventoryFreshness>) {
        let id = InstanceId::new("boat").expect("id");
        let s = Served {
            emulator_path: None,
            kind: ProviderKind::new("boat").expect("kind"),
            class: ProviderClass::EvidenceOnly,
            isolation: Isolation::Container,
            inventory: Some(inv),
            lifecycle: None,
            provisioning: crate::provisioning::Provisioning::None,
            ready: None,
            guest: None,
            idleness: Idleness::Reported,
            captures: None,
            executor: Some(executor),
            file_transfer: None,
            preview: None,
            channel: false,
            restores: None,
            data_locality: None,
            cost: None,
            economics: None,
        };
        let freshness = Arc::new(InventoryFreshness::new(FreshnessHandles::default()));
        let instances = Instances::new(
            id.clone(),
            "local".into(),
            BTreeMap::from([(id.clone(), s)]),
            sw_core::Composer::new().family_daemon(),
            freshness.clone(),
            &crate::GuestUpgradeOptions::default(),
            None,
        );
        (instances, id, freshness)
    }

    #[tokio::test]
    async fn recovery_during_observe_returns_retryable_immediately_without_retry_rpc() {
        let (inv, entered, release) = ScriptedInventory::new(vec![
            complete_page(
                vec![test_resource("dev", MachineState::Running)],
                Some("etag-v1"),
                false,
            ),
            complete_page(
                vec![test_resource("dev", MachineState::Stopped)],
                Some("etag-v2"),
                false,
            ),
        ]);
        let (instances, id, freshness) = make_instances(inv.clone());
        let op = test_op();
        let fut = async { instances.observe_inventory(&op, &id).await };
        tokio::pin!(fut);

        let err = tokio::select! {
            res = &mut fut => panic!("finished before blocking: {res:?}"),
            () = entered.notified() => {
                freshness.begin_recovery("boat");
                assert!(freshness.is_recovering("boat"));
                release.notify_one();
                fut.await.expect_err("must fail without retrying during recovery")
            }
        };

        assert!(err.retryable);
        assert_eq!(err.reason, sw_compute::reason::SW_PROVIDER_READ_FAILED);
        assert_eq!(
            inv.calls.lock().unwrap().len(),
            1,
            "zero retry RPCs while recovering"
        );

        freshness.end_recovery("boat");
        assert!(!freshness.is_recovering("boat"));
        let after = instances
            .observe_inventory(&op, &id)
            .await
            .expect("succeeds after recovery settles");
        assert_eq!(after.rows.len(), 1);
        assert_eq!(after.rows[0].observed, "stopped");
        assert_eq!(freshness.last_etag("boat").as_deref(), Some("etag-v2"));
    }

    #[tokio::test]
    async fn same_generation_superseded_observation_does_not_overwrite_newer_snapshot() {
        let (inv, _inv_entered, _inv_release) = ScriptedInventory::new(vec![
            complete_page(
                vec![test_resource("dev", MachineState::Running)],
                Some("etag-1"),
                false,
            ),
            complete_page(
                vec![test_resource("dev", MachineState::Stopped)],
                Some("etag-2"),
                false,
            ),
        ]);
        inv.block_first.store(false, Ordering::SeqCst);
        let probe_entered = Arc::new(Notify::new());
        let probe_release = Arc::new(Notify::new());
        let exec = Arc::new(BlockingProbeExecutor {
            entered: probe_entered.clone(),
            release: probe_release.clone(),
            block_first: AtomicBool::new(true),
        });
        let (instances, id, freshness) = make_instances_with_executor(inv.clone(), exec);
        let op = test_op();

        // Start obs1: completes provider read (running, etag-1), then pauses inside probe.
        let obs1 = async { instances.observe_inventory(&op, &id).await };
        tokio::pin!(obs1);
        let (obs1_res, obs2_res) = tokio::select! {
            res = &mut obs1 => panic!("obs1 finished before probe: {res:?}"),
            () = probe_entered.notified() => {
                // obs2 runs in the SAME generation and publishes (stopped, etag-2).
                let obs2 = instances.observe_inventory(&op, &id).await.expect("obs2 succeeds");
                assert_eq!(obs2.rows[0].observed, "stopped");
                assert_eq!(freshness.last_etag("boat").as_deref(), Some("etag-2"));
                // Now resume obs1; publish_seq changed so obs1 must be superseded (and NOT overwrite obs2).
                // Script one fresh page for obs1's retry so it returns the latest truth.
                inv.responses.lock().unwrap().push_back(complete_page(
                    vec![test_resource("dev", MachineState::Stopped)],
                    Some("etag-3"),
                    false,
                ));
                probe_release.notify_one();
                (obs1.await, obs2)
            }
        };

        assert_eq!(obs2_res.rows[0].observed, "stopped");
        let final_obs1 = obs1_res.expect("obs1 retries cleanly");
        assert_eq!(final_obs1.rows[0].observed, "stopped");
        assert_eq!(
            freshness.last_rows("boat").unwrap()[0].observed,
            "stopped",
            "stale running row from obs1 must never overwrite stopped row from obs2"
        );
        assert_eq!(freshness.last_etag("boat").as_deref(), Some("etag-3"));
    }

    #[tokio::test]
    async fn tombstone_and_resurrection_alert_survive_discarded_observation() {
        let (inv, _inv_entered, _inv_release) = ScriptedInventory::new(vec![
            complete_page(
                vec![
                    test_resource("alive", MachineState::Running),
                    test_resource("zombie", MachineState::Stopped),
                ],
                Some("etag-1"),
                false,
            ),
            complete_page(
                vec![
                    test_resource("alive", MachineState::Running),
                    test_resource("zombie", MachineState::Stopped),
                ],
                Some("etag-2"),
                false,
            ),
        ]);
        inv.block_first.store(false, Ordering::SeqCst);
        let probe_entered = Arc::new(Notify::new());
        let probe_release = Arc::new(Notify::new());
        let exec = Arc::new(BlockingProbeExecutor {
            entered: probe_entered.clone(),
            release: probe_release.clone(),
            block_first: AtomicBool::new(true),
        });
        let (instances, id, freshness) = make_instances_with_executor(inv, exec);

        // Record an already-expired tombstone for "zombie" (deleted 120s ago; grace is 60s).
        let deleted_at = instances
            .now()
            .checked_sub(jiff::SignedDuration::from_secs(120))
            .expect("deleted_at");
        freshness
            .tombstones
            .record_deleted("boat", "zombie", deleted_at);
        assert_eq!(freshness.tombstones.active_for_instance("boat").len(), 1);
        assert!(freshness.tombstones.alerts().is_empty());

        let op = test_op();
        let obs1 = async { instances.observe_inventory(&op, &id).await };
        tokio::pin!(obs1);
        let obs = tokio::select! {
            res = &mut obs1 => panic!("obs1 finished before probe: {res:?}"),
            () = probe_entered.notified() => {
                // Invalidate after preview_reconcile_rows ran (inside observe_emulators), before commit.
                freshness.invalidate_instance("boat");
                assert_eq!(
                    freshness.tombstones.active_for_instance("boat").len(),
                    1,
                    "tombstone must not be consumed before publication commits"
                );
                assert!(
                    freshness.tombstones.alerts().is_empty(),
                    "resurrection alert must not be persisted before publication commits"
                );
                probe_release.notify_one();
                obs1.await.expect("retry succeeds")
            }
        };

        assert_eq!(
            obs.resurrected.len(),
            1,
            "subsequent valid observation must still emit the resurrection alert"
        );
        assert_eq!(obs.resurrected[0].machine, "boat/zombie");
        assert!(freshness.tombstones.active_for_instance("boat").is_empty());
        assert_eq!(freshness.tombstones.alerts().len(), 1);
    }

    #[tokio::test]
    async fn observe_started_during_recovery_rejects_before_dispatch() {
        let (inv, _entered, _release) = ScriptedInventory::new(vec![complete_page(
            vec![test_resource("dev", MachineState::Running)],
            Some("etag-v1"),
            false,
        )]);
        let (instances, id, freshness) = make_instances(inv.clone());
        freshness.begin_recovery("boat");
        let op = test_op();

        let err = instances
            .observe_inventory(&op, &id)
            .await
            .expect_err("must reject immediately while recovery is active");

        assert!(err.retryable);
        assert_eq!(err.reason, sw_compute::reason::SW_PROVIDER_READ_FAILED);
        assert_eq!(
            inv.calls.lock().unwrap().len(),
            0,
            "zero provider RPCs may be dispatched while recovering"
        );
    }

    #[tokio::test]
    async fn coalesced_follower_returns_leaders_exact_rows_alerts_and_decision() {
        let (inv, entered, release) = ScriptedInventory::new(vec![complete_page(
            vec![
                test_resource("alive", MachineState::Running),
                test_resource("zombie", MachineState::Stopped),
            ],
            Some("etag-coalesce"),
            false,
        )]);
        let (instances, id, freshness) = make_instances(inv.clone());
        let deleted_at = instances
            .now()
            .checked_sub(jiff::SignedDuration::from_secs(120))
            .expect("deleted_at");
        freshness
            .tombstones
            .record_deleted("boat", "zombie", deleted_at);

        let op = test_op();
        let mut obs1 = Box::pin(instances.observe_inventory(&op, &id));
        let mut obs2 = Box::pin(instances.observe_inventory(&op, &id));

        tokio::select! {
            res = &mut obs1 => panic!("leader finished before blocking: {res:?}"),
            () = entered.notified() => {}
        }
        // Poll follower once synchronously so it attaches to the leader's singleflight slot.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            obs2.as_mut().poll(&mut cx),
            std::task::Poll::Pending
        ));

        release.notify_one();
        // Await leader first so its commit consumes the tombstone before follower reconciles.
        let leader = obs1.await.expect("leader succeeds");
        assert!(freshness.tombstones.active_for_instance("boat").is_empty());
        let follower = obs2.await.expect("follower succeeds");

        assert_eq!(inv.calls.lock().unwrap().len(), 1);
        assert_eq!(leader.resurrected.len(), 1);
        assert_eq!(follower.rows, leader.rows);
        assert_eq!(follower.resurrected, leader.resurrected);
        assert_eq!(follower.decision, leader.decision);
    }
}
