//! Startup reconciliation of durable write-ahead allocation and restore intents.
//!
//! Pre-open intents are snapshotted before `driver::open` spawns background work so newly
//! admitted or resumed operations are never scanned. Reconciliation runs on `swd`'s background
//! task set AFTER the Unix socket is serving `/v1/daemon` and extension provider bundles have
//! started, with bounded per-candidate and overall timeouts so a slow or unavailable external
//! provider never deadlocks daemon boot or starves healthy providers.

use std::collections::BTreeSet;
use std::time::Duration;

use sw_family_machines::intent::{AllocationIntent, IntentResolution};

use crate::SwdError;

use super::bootstrap::composition_error;

/// Maximum wall-clock time spent reconciling a single pre-open allocation intent at startup.
pub(crate) const STARTUP_INTENT_PER_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum total wall-clock time spent on startup allocation intent reconciliation before
/// remaining candidates are left pending on disk.
pub(crate) const STARTUP_INTENT_RECONCILE_TIMEOUT: Duration = Duration::from_secs(30);

/// Startup intent reconciler bundled with the pre-`driver::open` snapshot of unsettled intents
/// so live operations dispatched by the driver thread can never have their fresh intents scanned.
#[derive(Debug)]
pub(crate) struct StartupIntents {
    pub(crate) reconciler: sw_family_machines::StartupIntentReconciler,
    pub(crate) pre_open: Vec<AllocationIntent>,
}

/// Snapshots unsettled intents BEFORE `driver::open` spawns background work.
pub(crate) fn snapshot(
    reconciler: Option<sw_family_machines::StartupIntentReconciler>,
) -> Result<Option<StartupIntents>, SwdError> {
    let Some(reconciler) = reconciler else {
        return Ok(None);
    };
    let pre_open = reconciler
        .snapshot_unsettled()
        .map_err(|e| composition_error(e.to_string()))?;
    Ok(Some(StartupIntents {
        reconciler,
        pre_open,
    }))
}

/// Spawns bounded background startup intent reconciliation on `background` so `swd` binds and
/// serves `/v1/daemon` and starts extension provider bundles without waiting on external
/// providers.
pub(super) fn spawn(
    background: &mut tokio::task::JoinSet<()>,
    intents: Option<StartupIntents>,
    daemon: &sw_core::Daemon,
    recovery: sw_kernel::Recovery,
) {
    let Some(intents) = intents else {
        return;
    };
    if intents.pre_open.is_empty() || recovery.transfer.is_some() {
        return;
    }
    let daemon = daemon.clone();
    background.spawn(async move {
        reconcile_startup_intents(Some(&intents), &daemon, &recovery).await;
    });
}

/// Runs startup reconciliation of pre-open unsettled write-ahead allocation and restore intents
/// unless the daemon opened as a transferring store awaiting `kernel.daemon.establish.v1`,
/// skipping any operation in `recovery.interrupted` OR still non-terminal (`Live`) in the kernel.
pub(crate) async fn reconcile_startup_intents(
    intents: Option<&StartupIntents>,
    daemon: &sw_core::Daemon,
    recovery: &sw_kernel::Recovery,
) -> Vec<IntentResolution> {
    reconcile_startup_intents_with_timeout(
        intents,
        daemon,
        recovery,
        STARTUP_INTENT_PER_CANDIDATE_TIMEOUT,
        STARTUP_INTENT_RECONCILE_TIMEOUT,
    )
    .await
}

/// Runs startup intent reconciliation with explicit per-candidate and overall time budgets.
pub(crate) async fn reconcile_startup_intents_with_timeout(
    intents: Option<&StartupIntents>,
    daemon: &sw_core::Daemon,
    recovery: &sw_kernel::Recovery,
    per_candidate_timeout: Duration,
    overall_timeout: Duration,
) -> Vec<IntentResolution> {
    if recovery.transfer.is_some() {
        return Vec::new();
    }
    let Some(intents) = intents else {
        return Vec::new();
    };
    if intents.pre_open.is_empty() {
        return Vec::new();
    }
    let identity = sw_kernel::DaemonIdentity::alone(recovery.daemon);
    let mut skip: BTreeSet<_> = recovery.interrupted.iter().map(|(id, _)| *id).collect();
    for candidate in &intents.pre_open {
        if skip.contains(&candidate.operation_id) {
            continue;
        }
        match daemon.operation(candidate.operation_id).await {
            Ok(Some(op_read)) => {
                if matches!(op_read.record.state, sw_kernel::OperationState::Live(_)) {
                    skip.insert(candidate.operation_id);
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    attempt_key = %candidate.attempt_key,
                    operation = %candidate.operation_id,
                    %error,
                    "startup intent check could not read kernel operation; preserving intent"
                );
                skip.insert(candidate.operation_id);
            }
        }
    }

    let mut resolutions = Vec::with_capacity(intents.pre_open.len());
    let mut processed = 0usize;
    let pass = async {
        for candidate in &intents.pre_open {
            match tokio::time::timeout(
                per_candidate_timeout,
                intents
                    .reconciler
                    .reconcile_candidates(vec![candidate.clone()], &identity, &skip),
            )
            .await
            {
                Ok(Ok(batch)) => {
                    for res in batch {
                        log_resolution(&res);
                        resolutions.push(res);
                    }
                }
                Ok(Err(error)) => {
                    tracing::warn!(
                        attempt_key = %candidate.attempt_key,
                        machine = %candidate.target_name,
                        instance = %candidate.provider_instance,
                        %error,
                        "startup intent reconciliation failed"
                    );
                }
                Err(_) => {
                    let reason = format!(
                        "startup intent reconciliation timed out after {}ms; leaving intent pending",
                        per_candidate_timeout.as_millis()
                    );
                    tracing::warn!(
                        attempt_key = %candidate.attempt_key,
                        machine = %candidate.target_name,
                        instance = %candidate.provider_instance,
                        timeout_ms = per_candidate_timeout.as_millis() as u64,
                        "startup intent reconciliation timed out; leaving intent pending"
                    );
                    resolutions.push(IntentResolution::StillPending {
                        intent: candidate.clone(),
                        reason,
                    });
                }
            }
            processed += 1;
        }
    };
    if tokio::time::timeout(overall_timeout, pass).await.is_err() {
        for candidate in intents.pre_open.iter().skip(processed) {
            let reason = format!(
                "startup intent reconciliation exceeded overall {}ms budget; leaving intent pending",
                overall_timeout.as_millis()
            );
            tracing::warn!(
                attempt_key = %candidate.attempt_key,
                machine = %candidate.target_name,
                instance = %candidate.provider_instance,
                overall_timeout_ms = overall_timeout.as_millis() as u64,
                "startup intent reconciliation timed out overall; leaving remaining intent pending"
            );
            resolutions.push(IntentResolution::StillPending {
                intent: candidate.clone(),
                reason,
            });
        }
    }

    resolutions
}

fn log_resolution(res: &IntentResolution) {
    match res {
        IntentResolution::Adopted {
            intent,
            adopted_via_lifecycle,
            ..
        } => tracing::info!(
            attempt_key = %intent.attempt_key,
            machine = %intent.target_name,
            instance = %intent.provider_instance,
            adopted_via_lifecycle,
            "startup intent reconciled: adopted"
        ),
        IntentResolution::Abandoned { intent, reason } => tracing::info!(
            attempt_key = %intent.attempt_key,
            machine = %intent.target_name,
            instance = %intent.provider_instance,
            %reason,
            "startup intent reconciled: abandoned"
        ),
        IntentResolution::StillPending { intent, reason } => tracing::warn!(
            attempt_key = %intent.attempt_key,
            machine = %intent.target_name,
            instance = %intent.provider_instance,
            %reason,
            "startup intent reconciliation deferred"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    use std::time::Duration;

    use sw_compute::{
        Allocation, Clock, Constraints, CoverageScope, Factory, Instance, Inventory, InventoryPage,
        InventoryQuery, Isolation, PageCoverage, Persistence, ProviderError, ProviderKind,
        ReapAction, Spec, Verb,
    };
    use sw_core::DriverConfig;
    use sw_core::driver::{self, Open};
    use sw_family_machines::intent::{
        AllocationIntent, IntentResolution, IntentStore, PersistedIntentRequest,
    };
    use sw_kernel::{
        CoverageStatus, EffectFuture, KernelConfig, OperationId, Principal, ProviderClass, RngIds,
        SchemaDoc,
    };
    use sw_transport::Owner;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::config::{self, Config};
    use crate::flags::Flags;
    use crate::listen;
    use crate::serve::bootstrap::{Tailnet, build_runtime};
    use crate::serve::catalogue::Reads;
    use crate::serve::{Composed, Extras, Paths, Peers, Serving, compose, lifetime};

    #[derive(Clone, Default)]
    struct HangingProvider {
        entered: Option<(Arc<std::sync::atomic::AtomicBool>, Arc<tokio::sync::Notify>)>,
    }

    impl Inventory for HangingProvider {
        fn observe<'a>(
            &'a self,
            _: InventoryQuery,
        ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
            let entered = self.entered.clone();
            Box::pin(async move {
                if let Some((flag, notify)) = entered {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    notify.notify_waiters();
                }
                std::future::pending().await
            })
        }
    }

    #[derive(Clone, Default)]
    struct EmptyHealthyProvider;

    impl Inventory for EmptyHealthyProvider {
        fn observe<'a>(
            &'a self,
            _: InventoryQuery,
        ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
            Box::pin(async {
                Ok(InventoryPage {
                    resources: Vec::new(),
                    coverage: vec![PageCoverage {
                        scope: CoverageScope::Inventory,
                        status: CoverageStatus::Checked,
                        complete: true,
                        detail: None,
                    }],
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    fn inventory_factory<P>(kind: &str, provider: Arc<P>) -> Factory
    where
        P: Inventory + Send + Sync + 'static,
    {
        Factory {
            kind: ProviderKind::new(kind).expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::from([Verb::Inventory]),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Allocate,
                hosts: Vec::new(),
                channel: false,
            },
            build: Arc::new(move |fac, cfg, _| {
                let mut inst = Instance::new(cfg.id.clone(), fac);
                inst.inventory = Some(provider.clone());
                Ok(inst)
            }),
        }
    }

    fn create_intent(
        attempt_key: &str,
        target_name: &str,
        provider_instance: &str,
        t0: jiff::Timestamp,
        seq: u128,
    ) -> AllocationIntent {
        AllocationIntent {
            attempt_key: attempt_key.into(),
            target_name: target_name.into(),
            provider_instance: sw_compute::InstanceId::new(provider_instance).unwrap(),
            created_at: t0,
            operation_id: OperationId::from_parts(t0, seq),
            restart: 0,
            fence: 1,
            request: Some(PersistedIntentRequest::Create {
                spec: Spec::default(),
                ttl_seconds: None,
            }),
            snapshot_recorded: true,
            effective_metadata: BTreeMap::from([("sw.attempt".into(), attempt_key.into())]),
            effective_lease_until: None,
            effective_reap_action: Some(ReapAction::Stop),
        }
    }

    #[test]
    fn lifetime_serves_daemon_endpoint_while_startup_intent_provider_hangs() {
        struct HangingExtras {
            provider: Arc<HangingProvider>,
        }
        impl Extras for HangingExtras {
            fn command(&self) -> &'static str {
                "forged-test"
            }
            fn observe_accounts_at_start(&self) -> bool {
                false
            }
            fn kinds(&self) -> Result<Vec<Factory>, SwdError> {
                Ok(vec![inventory_factory("hangprov", self.provider.clone())])
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(
            &config_path,
            "instances:\n  - id: hang-inst\n    kind: hangprov\n",
        )
        .expect("write config");
        let config: Config = config::load(&config_path).expect("load config");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: state_dir.clone(),
            config: config_path,
            control: None,
        };

        let t0: jiff::Timestamp = "2026-11-28T10:05:00Z".parse().unwrap();
        let store = IntentStore::open(state_dir.join("allocation-intents")).expect("open intents");
        store
            .record(&create_intent(
                "hung-provider-intent",
                "stuck-vm",
                "hang-inst",
                t0,
                101,
            ))
            .expect("record hung intent");

        let reconcile_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reconcile_notify = Arc::new(tokio::sync::Notify::new());
        let extras = HangingExtras {
            provider: Arc::new(HangingProvider {
                entered: Some((reconcile_flag.clone(), reconcile_notify.clone())),
            }),
        };
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let rt = build_runtime().expect("rt");
        let Composed {
            composition,
            driver: _,
            extensions,
            federation,
            brokered,
            terminals,
            forwards,
            mobile_sessions,
            preview_urls,
            device_seats,
            offload_artifacts,
            web_proxy,
            fast,
            pressure,
            startup_intents,
            allowed_contexts,
            context_policies,
            convergence,
            vpn_keeper,
        } = compose(
            &extras,
            &clock,
            &config,
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: false,
            },
            Tailnet::off(),
        )
        .expect("compose");
        assert_eq!(
            startup_intents.as_ref().expect("some").pre_open.len(),
            1,
            "hung intent must be snapshotted before driver::open"
        );

        let started = driver::open(
            &composition,
            Open {
                path: &paths.store,
                policy: crate::serve::policy::load(&paths.config).expect("policy"),
                kernel: KernelConfig {
                    served_beside: sw_transport::VIEWS
                        .iter()
                        .map(|v| (*v).to_owned())
                        .collect(),
                    ..KernelConfig::default()
                },
                ids: Box::new(RngIds::seeded(778)),
                clock: clock.clone(),
                runtime: rt.handle().clone(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        struct StopOnDrop(sw_core::Daemon);
        impl Drop for StopOnDrop {
            fn drop(&mut self) {
                self.0.stop();
            }
        }
        let _stop_on_drop = StopOnDrop(started.daemon.clone());
        let daemon_handle = started.daemon.clone();
        let listener = listen::bind(&paths.socket).expect("bind socket");
        let owner = Owner {
            uid: std::fs::metadata(&state_dir).expect("meta").uid(),
            principal: Principal::Person("dev@somewhere".into()),
        };
        let memory = crate::memory::MemoryMonitor::new(crate::memory::DEFAULT_SOFT_RSS_MIB << 20);
        let (_tailnet_stop, tailnet_stopped) = tokio::sync::watch::channel(false);
        let flags = Flags {
            no_schedules: true,
            ..Flags::default()
        };

        let socket_path = paths.socket.clone();
        let log_path = dir.path().join("swd.log");
        let exit = rt.block_on(async move {
            let empty_schedule_contexts = std::collections::BTreeMap::new();
            let lifetime_fut = lifetime(
                started,
                Serving {
                    owner,
                    listener,
                    log: log_path,
                    readiness: crate::readiness::Live::new(crate::readiness::Store {
                        path: paths.store.clone(),
                        gauge: crate::space::gauge(),
                    })
                    .with_memory(memory.clone()),
                    memory,
                    brokered,
                    terminals,
                    forwards,
                    mobile_sessions,
                    preview_urls,
                    device_seats,
                    offload_artifacts,
                    client_devices: crate::serve::bootstrap::client_devices(&paths, &clock)
                        .expect("client devices"),
                    web_proxy,
                    fast,
                    context_policies,
                    pressure,
                    startup_intents,
                    allowed_contexts,
                    convergence,
                    vpn_keeper,
                },
                &extras,
                &clock,
                &flags,
                Peers {
                    federation,
                    incoming: None,
                    stop: tailnet_stopped,
                },
                Reads {
                    at_start: &[],
                    schedules: None,
                    schedule_contexts: &empty_schedule_contexts,
                    extensions: extensions.as_ref(),
                },
            );
            let probe_fut = async move {
                // Confirm background startup reconciliation has actively entered and hung on the
                // provider before querying `/v1/daemon`.
                let notified = reconcile_notify.notified();
                if !reconcile_flag.load(std::sync::atomic::Ordering::SeqCst) {
                    notified.await;
                }
                let mut stream = tokio::net::UnixStream::connect(&socket_path)
                    .await
                    .expect("swd socket must accept connections despite hanging startup intent");
                stream
                    .write_all(
                        b"GET /v1/daemon HTTP/1.1\r\nHost: localhost\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .expect("write request");
                let mut response = Vec::new();
                stream
                    .read_to_end(&mut response)
                    .await
                    .expect("read response");
                let text = String::from_utf8_lossy(&response);
                assert!(
                    text.starts_with("HTTP/1.1 200"),
                    "expected HTTP 200 from /v1/daemon, got: {text}"
                );
                assert!(
                    text.contains("\"daemon\""),
                    "expected daemon payload from /v1/daemon, got: {text}"
                );
                daemon_handle.stop();
            };
            let (exit, ()) = tokio::join!(lifetime_fut, probe_fut);
            exit
        });
        assert!(exit.is_ok(), "expected clean exit, got: {exit:?}");
        assert!(
            store.get("hung-provider-intent").unwrap().is_some(),
            "hung intent must remain preserved on disk"
        );
    }

    #[test]
    fn reconcile_startup_intents_bounds_hanging_provider_and_continues_to_healthy_provider() {
        struct MixedExtras {
            hung: Arc<HangingProvider>,
            healthy: Arc<EmptyHealthyProvider>,
        }
        impl Extras for MixedExtras {
            fn command(&self) -> &'static str {
                "forged-test"
            }
            fn observe_accounts_at_start(&self) -> bool {
                false
            }
            fn kinds(&self) -> Result<Vec<Factory>, SwdError> {
                Ok(vec![
                    inventory_factory("hangprov", self.hung.clone()),
                    inventory_factory("okprov", self.healthy.clone()),
                ])
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(
            &config_path,
            "instances:\n  - id: hang-inst\n    kind: hangprov\n  - id: ok-inst\n    kind: okprov\n",
        )
        .expect("write config");
        let config: Config = config::load(&config_path).expect("load config");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: state_dir.clone(),
            config: config_path,
            control: None,
        };

        let t0: jiff::Timestamp = "2026-11-28T10:05:00Z".parse().unwrap();
        let store = IntentStore::open(state_dir.join("allocation-intents")).expect("open intents");
        store
            .record(&create_intent(
                "01-hung-intent",
                "stuck-vm",
                "hang-inst",
                t0,
                201,
            ))
            .expect("rec hung");
        store
            .record(&create_intent(
                "02-healthy-intent",
                "absent-vm",
                "ok-inst",
                t0,
                202,
            ))
            .expect("rec healthy");

        let extras = MixedExtras {
            hung: Arc::new(HangingProvider::default()),
            healthy: Arc::new(EmptyHealthyProvider),
        };
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let rt = build_runtime().expect("rt");
        let Composed {
            composition,
            startup_intents,
            ..
        } = compose(
            &extras,
            &clock,
            &config,
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: false,
            },
            Tailnet::off(),
        )
        .expect("compose");
        let started = driver::open(
            &composition,
            Open {
                path: &paths.store,
                policy: crate::serve::policy::load(&paths.config).expect("policy"),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(779)),
                clock,
                runtime: rt.handle().clone(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");

        let resolutions = rt.block_on(reconcile_startup_intents_with_timeout(
            startup_intents.as_ref(),
            &started.daemon,
            &started.recovery,
            Duration::from_millis(80),
            Duration::from_secs(2),
        ));
        assert!(
            resolutions.iter().any(|r| matches!(
                r,
                IntentResolution::StillPending { intent, reason }
                    if intent.attempt_key == "01-hung-intent" && reason.contains("timed out")
            )),
            "hung intent must time out as StillPending: {resolutions:?}"
        );
        assert!(
            resolutions.iter().any(|r| matches!(
                r,
                IntentResolution::Abandoned { intent, .. }
                    if intent.attempt_key == "02-healthy-intent"
            )),
            "healthy intent must still reconcile after hung intent times out: {resolutions:?}"
        );
        assert!(store.get("01-hung-intent").unwrap().is_some());
        assert_eq!(store.get("02-healthy-intent").unwrap(), None);

        started.daemon.stop();
        let _ = started.thread.join();
    }
}
