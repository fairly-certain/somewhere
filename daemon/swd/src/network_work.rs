//! Composition root wiring for `forge-family-network` and `forge-family-work` (Track F3),
//! per-VPN network path offers (`HostGatewayKind` / `WireGuardKind`) for every enabled
//! profile in `config.resolved_vpns()`, and the [`VpnConditionEmitter`] bridging
//! `vpn.observe.v1` into the kernel's `conditions` View (`gateway.reach.v1` / `host.reach.v1`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_bundle::network_role::GuestRunner;
use sw_claims::ClaimTypeRegistry;
use sw_compute::{
    Clock, Executor, InstanceId, Inventory, InventoryQuery, OperationContext, ProviderError,
    RunOutput, RunReply, RunRequest, SystemClock,
};
use sw_conditions::{
    Condition, ConditionEvidence, ConditionObserver, ConditionRow, DEFAULT_SCOPE, GATEWAY_REACH_V1,
    HOST_REACH_V1, Holds, condition_digest,
};
use sw_config::{Config, VpnDriver};
use sw_core::{Composer, DaemonSlot};
use sw_family_network::{ConfiguredNetwork, HostGatewayKind, HostRoutesKind, WireGuardKind};
use sw_family_vpn::ConditionEmitter;
use sw_family_work::{
    AllowAllAccess, OfferSource, RecipeCatalog, StaticOffers, StaticRecipeCatalog, WorkStore,
};
use sw_kernel::{
    Attempt, Budget, CapabilityName, DaemonId, DaemonIdentity, EffectFuture, OperationId,
    ViewRequest,
};

use crate::SwdError;

fn composition_error(e: impl std::fmt::Display) -> SwdError {
    SwdError::Failed(e.to_string())
}

/// Emits canonical [`ConditionRow`]s (`gateway.reach.v1` / `host.reach.v1`) for
/// `forge-family-vpn`'s `vpn.observe.v1` into the kernel `conditions` View.
#[derive(Debug, Default, Clone, Copy)]
pub struct VpnConditionEmitter;

impl VpnConditionEmitter {
    fn observer(kind: &str, instance: &str) -> ConditionObserver {
        ConditionObserver {
            daemon: "local".into(),
            operation: sw_family_vpn::OBSERVE.into(),
            kind: kind.into(),
            instance: instance.into(),
        }
    }
}

impl ConditionEmitter for VpnConditionEmitter {
    fn gateway_reach(
        &self,
        scope: &str,
        gateway: &str,
        service: &str,
        connected: bool,
        health_ok: bool,
        at: Timestamp,
        detail: &str,
    ) -> Option<Value> {
        let arguments = BTreeMap::from([
            ("gateway".into(), json!(gateway)),
            ("service".into(), json!(service)),
        ]);
        let digest = condition_digest(GATEWAY_REACH_V1, &arguments, scope).ok()?;
        let row = ConditionRow {
            scope: scope.to_owned(),
            condition: Condition {
                condition_type: GATEWAY_REACH_V1.into(),
                arguments,
                digest,
                scope: scope.to_owned(),
            },
            holds: if connected && health_ok {
                Holds::True
            } else {
                Holds::False
            },
            observer: Self::observer("vpn-gateway", gateway),
            observed_generation: 0,
            at,
            stale_at: at.checked_add(SignedDuration::from_secs(600)).ok(),
            evidence: vec![ConditionEvidence {
                kind: "vpn-gateway".into(),
                selector: format!("gateway={gateway} connected={connected} health_ok={health_ok}"),
                summary: detail.to_owned(),
            }],
            access: None,
        };
        serde_json::to_value(row).ok()
    }

    fn host_reach(
        &self,
        mode: &str,
        target: &str,
        holds: bool,
        at: Timestamp,
        detail: &str,
    ) -> Option<Value> {
        let arguments = BTreeMap::from([
            ("host".into(), json!("local")),
            ("target".into(), json!(target)),
        ]);
        let digest = condition_digest(HOST_REACH_V1, &arguments, DEFAULT_SCOPE).ok()?;
        let row = ConditionRow {
            scope: DEFAULT_SCOPE.into(),
            condition: Condition {
                condition_type: HOST_REACH_V1.into(),
                arguments,
                digest,
                scope: DEFAULT_SCOPE.into(),
            },
            holds: if holds { Holds::True } else { Holds::False },
            observer: Self::observer("vpn-host", mode),
            observed_generation: 0,
            at,
            stale_at: at.checked_add(SignedDuration::from_secs(300)).ok(),
            evidence: vec![ConditionEvidence {
                kind: "vpn-host".into(),
                selector: format!("mode={mode} target={target}"),
                summary: detail.to_owned(),
            }],
            access: None,
        };
        serde_json::to_value(row).ok()
    }
}

fn build_paths(config: &Config) -> BTreeMap<String, ConfiguredNetwork> {
    let mut paths = BTreeMap::new();
    paths.insert(
        "host-routes".into(),
        ConfiguredNetwork::HostRoutes(Arc::new(HostRoutesKind::new("host-routes"))),
    );
    paths.insert(
        "host-gateway".into(),
        ConfiguredNetwork::HostGateway(Arc::new(HostGatewayKind::new("host-gateway"))),
    );
    for (id, profile) in config.resolved_vpns() {
        if !profile.enabled {
            continue;
        }
        let instance = format!("vpn-{id}");
        let scope = if id == sw_config::DEFAULT_VPN_ID {
            DEFAULT_SCOPE.to_owned()
        } else {
            format!("vpn:{id}")
        };
        let configured = match profile.driver {
            VpnDriver::WireGuard => {
                let mut kind = WireGuardKind::new(instance.clone());
                kind.scope = scope;
                ConfiguredNetwork::WireGuard(Arc::new(kind))
            }
            _ => {
                let mut kind = HostGatewayKind::new(instance.clone());
                kind.scope = scope;
                ConfiguredNetwork::HostGateway(Arc::new(kind))
            }
        };
        paths.insert(instance, configured);
    }
    paths
}

/// Compute instance entry used by [`InstanceGuestRunner`] to locate a guest and run
/// `network.verify.v1` probes inside it through the instance's [`Executor`].
#[derive(Clone)]
struct GuestExecutorEntry {
    id: InstanceId,
    inventory: Option<Arc<dyn Inventory>>,
    executor: Arc<dyn Executor>,
}

tokio::task_local! {
    static ACTIVE_GUEST_OP: OperationContext;
}

/// Adapts all configured compute instances' [`Executor`]s into a single [`GuestRunner`]
/// so `network.verify.v1` runs connectivity probes from inside the target guest.
pub struct InstanceGuestRunner {
    entries: Vec<GuestExecutorEntry>,
    daemon: Option<DaemonSlot>,
    clock: Arc<dyn Clock>,
    timeout: SignedDuration,
    seq: AtomicU64,
}

impl std::fmt::Debug for InstanceGuestRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.entries.iter().map(|e| e.id.as_str()).collect();
        f.debug_struct("InstanceGuestRunner")
            .field("instances", &ids)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl InstanceGuestRunner {
    fn from_composer(composer: &Composer) -> Option<Arc<dyn GuestRunner>> {
        let entries: Vec<GuestExecutorEntry> = composer
            .instances()
            .filter_map(|inst| {
                Some(GuestExecutorEntry {
                    id: inst.id.clone(),
                    inventory: inst.inventory.clone(),
                    executor: inst.executor.clone()?,
                })
            })
            .collect();
        if entries.is_empty() {
            return None;
        }
        Some(Arc::new(Self {
            entries,
            daemon: Some(composer.daemon()),
            clock: Arc::new(SystemClock),
            timeout: SignedDuration::from_secs(30),
            seq: AtomicU64::new(1),
        }))
    }

    /// Runs `f` with `op` bound as the active [`OperationContext`] for [`GuestRunner::run_in_guest`].
    pub async fn with_operation_context<F: std::future::Future>(
        op: OperationContext,
        f: F,
    ) -> F::Output {
        ACTIVE_GUEST_OP.scope(op, f).await
    }

    /// Runs `argv` inside `guest` using an explicit [`OperationContext`] from the caller.
    pub async fn run_in_guest_with_context(
        &self,
        op: &OperationContext,
        guest: &str,
        argv: &[String],
    ) -> Result<RunOutput, ProviderError> {
        let (executor, target_name) = self.resolve_executor(guest).await?;
        let request = RunRequest::home(&target_name, argv.to_vec(), self.timeout);
        match executor.run(op, request).await? {
            RunReply::Ran(session) => session.output().await,
            RunReply::NotRunning { state } => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!("guest {guest:?} is not running ({state:?})"),
            }),
        }
    }

    fn operation_context(&self) -> OperationContext {
        if let Ok(active) = ACTIVE_GUEST_OP.try_with(Clone::clone) {
            return active;
        }
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let (now, identity, epoch_fence) = match self.daemon.as_ref().and_then(DaemonSlot::get) {
            Some(d) => (
                d.now(),
                DaemonIdentity::alone(d.info().id),
                d.info().epoch.get().max(1),
            ),
            None => {
                let now = self.clock.now();
                (now, DaemonIdentity::alone(DaemonId::from_parts(now, 0)), 1)
            }
        };
        let op_id = OperationId::from_parts(now, u128::from(n));
        let fence: sw_kernel::Fence = serde_json::from_value(json!(epoch_fence))
            .unwrap_or_else(|_| unreachable!("non-zero epoch is a valid Fence"));
        let attempt = Attempt {
            operation: op_id,
            restart: sw_kernel::RestartCount::ZERO,
            fence,
        };
        let capability = CapabilityName::new(sw_family_network::VERIFY)
            .unwrap_or_else(|_| unreachable!("VERIFY is a valid capability name"));
        OperationContext::new(attempt, identity, capability, None)
    }

    async fn resolve_from_machines_view(&self, bare: &str) -> Option<(Arc<dyn Executor>, String)> {
        let daemon = self.daemon.as_ref().and_then(DaemonSlot::get)?;
        let page = daemon
            .view(ViewRequest {
                view: "machines".into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
            .ok()?;
        let suffix = format!("/{bare}");
        let mut matches: Vec<&GuestExecutorEntry> = Vec::new();
        for row in &page.rows {
            let current = row.get("current").unwrap_or(row);
            let Some(machine) = current.get("machine").and_then(Value::as_str) else {
                continue;
            };
            if let Some(instance) = machine.strip_suffix(&suffix)
                && !instance.contains('/')
                && let Some(entry) = self.entries.iter().find(|e| e.id.as_str() == instance)
            {
                matches.push(entry);
            }
        }
        if matches.len() == 1 {
            return Some((matches[0].executor.clone(), bare.to_owned()));
        }
        None
    }

    async fn resolve_executor(
        &self,
        guest: &str,
    ) -> Result<(Arc<dyn Executor>, String), ProviderError> {
        // Qualified `<instance>/<guest>` skips inventory scans entirely.
        if let Some((instance, bare)) = guest.split_once('/')
            && !instance.is_empty()
            && !bare.is_empty()
        {
            return self
                .entries
                .iter()
                .find(|e| e.id.as_str() == instance)
                .map(|e| (e.executor.clone(), bare.to_owned()))
                .ok_or_else(|| ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("no compute instance {instance:?} found for guest {guest:?}"),
                });
        }
        if let Some(found) = self.resolve_from_machines_view(guest).await {
            return Ok(found);
        }
        let checks = futures_util::future::join_all(self.entries.iter().map(|entry| async move {
            let Some(inventory) = &entry.inventory else {
                return None;
            };
            let page = inventory.observe(InventoryQuery::default()).await.ok()?;
            page.resources
                .iter()
                .any(|r| r.name == guest)
                .then_some(entry)
        }))
        .await;
        let matches: Vec<&GuestExecutorEntry> = checks.into_iter().flatten().collect();
        match matches.as_slice() {
            [only] => Ok((only.executor.clone(), guest.to_owned())),
            [] => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!("no compute instance found owning guest {guest:?}"),
            }),
            many => {
                let ids: Vec<&str> = many.iter().map(|e| e.id.as_str()).collect();
                Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!(
                        "guest {guest:?} exists on multiple instances ({}); qualify as <instance>/{guest}",
                        ids.join(", ")
                    ),
                })
            }
        }
    }
}

impl GuestRunner for InstanceGuestRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        let guest = guest.to_owned();
        let argv = argv.to_vec();
        Box::pin(async move {
            let op = self.operation_context();
            self.run_in_guest_with_context(&op, &guest, &argv).await
        })
    }
}

/// Context-aware `CodeHost` resolver backed by installed Protocol 2 `code_role` bundles.
#[derive(Debug, Clone)]
struct RolesCodeHost {
    roles: sw_extensions::Roles,
}

impl sw_family_work::ContextCodeHost for RolesCodeHost {
    fn for_context(
        &self,
        context: &sw_kernel::ContextId,
    ) -> Option<Arc<dyn sw_bundle::code_role::DynCodeHost>> {
        self.roles.any_code_host_in(context)
    }
}

/// Opens the durable [`WorkStore`] persisted at `<state_dir>/work-state.json` via
/// `sw_store::durable::replace` so `work.start.v1` records survive daemon restarts.
pub(crate) fn open_work_store(state_dir: &Path) -> Arc<WorkStore> {
    Arc::new(WorkStore::open_durable(
        state_dir.join("work-state.json"),
        |path, bytes| {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(err) = sw_store::durable::replace(path, bytes) {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to persist work-state.json"
                );
            }
        },
    ))
}

/// Registers the built-in network path family (`network.verify.v1` + `conditions` View),
/// one network path offer per enabled VPN profile (`WireGuardKind` for `wireguard` profiles,
/// `HostGatewayKind` for gateway-backed profiles), and the work planning/lifecycle family
/// (`work.*`, `plans` View, `workspaces` View).
pub fn register(
    composer: &mut Composer,
    config: &Config,
    claim_types: ClaimTypeRegistry,
    roles: sw_extensions::Roles,
    state_dir: &Path,
) -> Result<(), SwdError> {
    let paths = build_paths(config);
    let guest_runner = InstanceGuestRunner::from_composer(composer);
    let network_settings = sw_family_network::Settings {
        paths,
        claim_types: Some(claim_types.clone()),
        guest_runner,
    };
    let offers: Arc<dyn OfferSource> = Arc::new(StaticOffers(network_settings.offers()));
    let recipes: Arc<dyn RecipeCatalog> = Arc::new(StaticRecipeCatalog::default());
    let work_store = open_work_store(state_dir);
    sw_family_network::register(composer, &network_settings).map_err(composition_error)?;
    sw_family_work::register_with_store(
        composer,
        &sw_family_work::Settings {
            offers,
            access: Arc::new(AllowAllAccess),
            recipes,
            code_for_context: Some(Arc::new(RolesCodeHost { roles })),
            claim_types: Some(claim_types),
            ..sw_family_work::Settings::default()
        },
        work_store,
    )
    .map_err(composition_error)?;
    composer.classes(sw_family_network::CLASSES);
    composer.classes(sw_family_work::CLASSES);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_profile_registers_wireguard_network_offer_with_scope() {
        let mut cfg = Config::default();
        cfg.vpns.insert(
            "work".into(),
            sw_config::VpnProfile {
                driver: VpnDriver::OpenConnect,
                placement: Some("native".into()),
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        cfg.vpns.insert(
            "partner".into(),
            sw_config::VpnProfile {
                driver: VpnDriver::WireGuard,
                placement: Some("userspace".into()),
                enabled: true,
                config_file: Some("/etc/wireguard/partner.conf".into()),
                domains: vec!["partner.internal".into()],
                synthetic_prefix: Some("198.18.0.0/16".into()),
                ..sw_config::VpnProfile::default()
            },
        );
        let paths = build_paths(&cfg);
        assert!(matches!(
            paths.get("vpn-work"),
            Some(ConfiguredNetwork::HostGateway(_))
        ));
        assert!(matches!(
            paths.get("vpn-partner"),
            Some(ConfiguredNetwork::WireGuard(_))
        ));
        let partner_offers = paths["vpn-partner"].offers();
        assert_eq!(partner_offers.len(), 1);
        assert_eq!(partner_offers[0].scope, "vpn:partner");
        assert!(
            partner_offers[0].offer.starts_with("wireguard."),
            "unexpected offer: {}",
            partner_offers[0].offer
        );
    }

    #[test]
    fn vpn_condition_emitter_builds_canonical_gateway_and_host_reach_rows() {
        let emitter = VpnConditionEmitter;
        let at: Timestamp = "2026-11-25T18:00:00Z".parse().expect("timestamp");

        let gw_val = emitter
            .gateway_reach(
                DEFAULT_SCOPE,
                "native",
                "work",
                true,
                true,
                at,
                "VPN connected",
            )
            .expect("gateway row");
        let gw_row: ConditionRow = serde_json::from_value(gw_val).expect("ConditionRow");
        assert_eq!(gw_row.condition.condition_type, GATEWAY_REACH_V1);
        assert_eq!(gw_row.holds, Holds::True);
        assert_eq!(
            gw_row.condition.digest,
            gw_row.condition.canonical_digest().expect("digest")
        );

        let host_val = emitter
            .host_reach(
                "external",
                "db.internal:5432",
                false,
                at,
                "db.internal:5432 unreachable",
            )
            .expect("host row");
        let host_row: ConditionRow = serde_json::from_value(host_val).expect("ConditionRow");
        assert_eq!(host_row.condition.condition_type, HOST_REACH_V1);
        assert_eq!(host_row.holds, Holds::False);
        assert_eq!(
            host_row.condition.digest,
            host_row.condition.canonical_digest().expect("digest")
        );
    }

    struct StaticInventory(Vec<String>);

    impl Inventory for StaticInventory {
        fn observe(
            &self,
            _query: InventoryQuery,
        ) -> EffectFuture<'_, Result<sw_compute::InventoryPage, ProviderError>> {
            let resources = self
                .0
                .iter()
                .map(|name| sw_compute::Resource {
                    id: sw_compute::ResourceId(name.clone()),
                    name: name.clone(),
                    external_id: None,
                    generation: sw_compute::ResourceGeneration(1),
                    state: sw_compute::MachineState::Running,
                    platform: sw_compute::Platform {
                        os: "linux".into(),
                        arch: "arm64".into(),
                    },
                    memory_mib: None,
                    actions: std::collections::BTreeSet::new(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: Default::default(),
                })
                .collect();
            Box::pin(async move {
                Ok(sw_compute::InventoryPage {
                    resources,
                    coverage: Vec::new(),
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    struct StubExecutor {
        label: &'static str,
        running: bool,
    }

    impl Executor for StubExecutor {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            Box::pin(async move {
                if !self.running {
                    return Ok(RunReply::NotRunning {
                        state: sw_compute::MachineState::Stopped,
                    });
                }
                let out = format!(
                    "{}:{}:{}",
                    self.label,
                    request.machine,
                    request.argv.join(" ")
                );
                Ok(RunReply::Ran(sw_compute::ExecSession::from(RunOutput {
                    status: 0,
                    stdout: out.into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })))
            })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a sw_compute::LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<sw_kernel::Disposition, ProviderError>> {
            unreachable!("stub executor does not reconcile")
        }
    }

    #[tokio::test]
    async fn instance_guest_runner_routes_to_owning_executor_and_reports_stopped_guests() {
        let runner = InstanceGuestRunner {
            entries: vec![
                GuestExecutorEntry {
                    id: InstanceId::new("fc-host").expect("id"),
                    inventory: Some(Arc::new(StaticInventory(vec!["ticket-1".into()]))),
                    executor: Arc::new(StubExecutor {
                        label: "fc",
                        running: true,
                    }),
                },
                GuestExecutorEntry {
                    id: InstanceId::new("apple-host").expect("id"),
                    inventory: Some(Arc::new(StaticInventory(vec!["ticket-2".into()]))),
                    executor: Arc::new(StubExecutor {
                        label: "apple",
                        running: false,
                    }),
                },
            ],
            daemon: None,
            clock: Arc::new(sw_compute::ManualClock::new(
                "2026-11-28T01:00:00Z".parse().unwrap(),
            )),
            timeout: SignedDuration::from_secs(10),
            seq: AtomicU64::new(1),
        };
        let argv = vec!["curl".into(), "-s".into(), "https://db.internal".into()];
        let out = runner
            .run_in_guest("ticket-1", &argv)
            .await
            .expect("runs in ticket-1");
        assert_eq!(out.status, 0);
        assert_eq!(
            String::from_utf8(out.stdout).expect("utf8"),
            "fc:ticket-1:curl -s https://db.internal"
        );
        let err = runner
            .run_in_guest("ticket-2", &argv)
            .await
            .expect_err("stopped guest fails");
        assert!(err.to_string().contains("not running"), "{err}");

        // Qualified `<instance>/<guest>` routes directly without needing inventory scan.
        let qualified = runner
            .run_in_guest("fc-host/ticket-99", &argv)
            .await
            .expect("qualified route");
        assert_eq!(
            String::from_utf8(qualified.stdout).expect("utf8"),
            "fc:ticket-99:curl -s https://db.internal"
        );

        // Single-entry runner never silently falls back to entries[0] for an unknown bare guest.
        let single = InstanceGuestRunner {
            entries: vec![GuestExecutorEntry {
                id: InstanceId::new("fc-host").expect("id"),
                inventory: Some(Arc::new(StaticInventory(vec!["ticket-1".into()]))),
                executor: Arc::new(StubExecutor {
                    label: "fc",
                    running: true,
                }),
            }],
            daemon: None,
            clock: Arc::new(sw_compute::ManualClock::new(
                "2026-11-28T01:00:00Z".parse().unwrap(),
            )),
            timeout: SignedDuration::from_secs(10),
            seq: AtomicU64::new(1),
        };
        assert!(single.run_in_guest("unknown-guest", &argv).await.is_err());

        // Generated OperationContext never fabricates UNIX_EPOCH.
        let op = single.operation_context();
        assert_ne!(
            op.attempt.operation,
            OperationId::from_parts(Timestamp::UNIX_EPOCH, 1)
        );
    }

    #[test]
    fn open_work_store_persists_records_across_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let record = sw_family_work::WorkRecord {
            ticket: "SW-42".into(),
            subject: "machine/dev-1".into(),
            scope: DEFAULT_SCOPE.into(),
            placement: "local".into(),
            path_offer: None,
            path_instance: None,
            recipe: sw_family_work::DEFAULT_RECIPE_NAME.into(),
            recipe_digest: "sha256:abc".into(),
            plan_digest: "sha256:def".into(),
            state: "active".into(),
            ready: true,
            owned_resources: Vec::new(),
            cleanup_pending: Vec::new(),
            replan_count: 0,
            without: Vec::new(),
            preferences: Vec::new(),
            focus_owner: None,
            uncommitted: None,
            retention: None,
            implements_claim: sw_family_work::implements_claim_value("machine/dev-1", "SW-42"),
            focuses_claim: None,
            updated_at: "2026-12-04T00:00:00Z".into(),
        };

        let store = open_work_store(&state_dir);
        store.upsert(record.clone());
        assert!(
            state_dir.join("work-state.json").is_file(),
            "work-state.json must be persisted under state_dir"
        );

        let reopened = open_work_store(&state_dir);
        assert_eq!(reopened.get("SW-42"), Some(record));
    }
}
