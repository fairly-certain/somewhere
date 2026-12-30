//! Unified bundle store roots, runtime `[bundles.<id>].settings` extraction, and Protocol 2
//! pack role/provider preloading for [`super::compose`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sw_compute::{Clock, InstanceRegistry};
use sw_core::Composer;
use sw_kernel::ContextId;

use super::bootstrap::composition_error;
use super::{Extras, Paths};
use crate::config::{self, Config};
use crate::{SwdError, process};

pub(super) struct BundleSetup {
    pub(super) state_bundles: PathBuf,
    pub(super) config_bundles: PathBuf,
    pub(super) release_bundles: Option<PathBuf>,
    pub(super) ceilings: sw_extensions::scope::Ceilings,
    pub(super) providers: sw_extensions::Providers,
    pub(super) roles: sw_extensions::Roles,
    pub(super) preloaded: sw_extensions::installed::LoadedBundles,
    pub(super) desired_trust: BTreeMap<String, sw_extensions::installed::Trust>,
    pub(super) bundle_destinations: bool,
}

/// How many effects of one class run at once on an instance of a bundled provider that names no
/// limit of its own: its cloud's quota is the bound, and this only keeps one stuck cloud from
/// taking every task.
const BUNDLED_PROVIDER_BULKHEAD: usize = 64;

impl BundleSetup {
    /// The driver's bounds: each instance of a bundled provider at the call limit its manifest
    /// declares, else [`BUNDLED_PROVIDER_BULKHEAD`]. The providers compiled in run machines on
    /// this host and keep the driver's own, small one.
    pub(super) fn driver_config(&self, config: &Config) -> sw_core::DriverConfig {
        let by_kind: BTreeMap<String, usize> = self
            .preloaded
            .installed
            .iter()
            .filter(|i| self.preloaded.current.get(i.manifest.id()) == Some(&i.generation))
            .filter_map(|i| {
                let limit = i.manifest.in_flight_limit();
                Some((
                    i.manifest.provider()?.kind.to_string(),
                    limit.unwrap_or(BUNDLED_PROVIDER_BULKHEAD),
                ))
            })
            .collect();
        let bulkheads = config
            .instances
            .iter()
            .filter_map(|spec| Some((spec.id.clone(), *by_kind.get(&spec.kind)?)))
            .collect();
        sw_core::DriverConfig {
            bulkheads,
            ..Default::default()
        }
    }
}

pub(super) fn prepare(paths: &Paths, config: &Config) -> BundleSetup {
    let config_dir = paths.config.parent().unwrap_or(Path::new("."));
    let state_bundles = paths.state.join("bundles");
    let config_bundles = config_dir.join("bundles");
    // A managed release carries its matching providers beside swd. Keep the operator's
    // bundle roots first. A foreground binary in an arbitrary directory loads neither
    // neighbours of that binary nor bundles from the current working directory.
    let install_root = paths.home.join(".local/share/somewhere");
    let release_bundles = std::env::current_exe().ok().and_then(|exe| {
        let dir = exe.parent()?;
        (dir.starts_with(install_root.join("daemons"))
            || dir.starts_with(install_root.join("releases")))
        .then(|| dir.join("bundles"))
    });
    let mut roots = vec![state_bundles.as_path(), config_bundles.as_path()];
    roots.extend(release_bundles.as_deref());
    let ceilings = config::ceilings(&config.extensions);
    let forbidden = sw_bundle::Forbidden {
        socket: Some(paths.socket.clone()),
        state: Some(paths.state.clone()),
    };
    // Single boot scan across all bundle roots (`P5`), reused by providers, roles, and Modules.
    // Enforce current host config `[bundles.<id>].trust` on all admin-managed bundles (Option A).
    let mut preloaded = sw_extensions::installed::load_from_roots(&roots, &ceilings);
    let desired_trust = crate::bundle_registry::desired_trust_map(config);
    sw_extensions::installed::apply_host_trust(&mut preloaded, &desired_trust, &ceilings);
    let providers = sw_extensions::providers_from_loaded(&preloaded, forbidden.clone());
    let roles = sw_extensions::Roles::from_installed_with_http(
        &preloaded.installed,
        &preloaded.current,
        forbidden.clone(),
        Some(Arc::new(crate::http::UnixClient)),
    );
    // Restore Context-scoped pinned role templates BEFORE `tickets::register_with_roles` computes
    // scheduled Contexts so a Context whose only ticket source is pinned `v1` is scheduled at boot.
    sw_extensions::restore_pinned_roles_from_work(
        &roles,
        &preloaded.installed,
        &preloaded.current,
        &paths.state.join("extensions"),
        &forbidden,
    );
    let bundle_destinations = preloaded
        .installed
        .iter()
        .any(|i| !i.manifest.manifest.destinations.is_empty());
    BundleSetup {
        state_bundles,
        config_bundles,
        release_bundles,
        ceilings,
        providers,
        roles,
        preloaded,
        desired_trust,
        bundle_destinations,
    }
}

pub(super) fn validate_and_bind_provider_contexts(
    setup: &BundleSetup,
    config: &Config,
    added: &[sw_compute::Factory],
) -> Result<(), SwdError> {
    let compiled_kinds: std::collections::BTreeSet<&str> = [
        sw_provider_firecracker::KIND,
        sw_provider_apple::KIND,
        sw_provider_hostdir::KIND,
    ]
    .into_iter()
    .chain(added.iter().map(|a| a.kind.as_str()))
    .collect();
    let bundle_kinds: std::collections::BTreeSet<&str> = setup
        .providers
        .sessions()
        .map(|s| s.provider().kind.as_str())
        .collect();
    crate::context_guards::validate_provider_ownership_with_kinds(
        config,
        &compiled_kinds,
        &bundle_kinds,
    )?;
    for spec in &config.instances {
        if let Some(ctx) = crate::contexts::context_for_provider(&config.contexts, &spec.id)
            && bundle_kinds.contains(spec.kind.as_str())
        {
            let id = sw_compute::InstanceId::new(spec.id.clone()).map_err(composition_error)?;
            setup.providers.bind_instance_context(id, ctx);
        }
    }
    Ok(())
}

pub(super) fn register_providers(
    registry: &mut InstanceRegistry,
    setup: &BundleSetup,
    config: &Config,
    extras: &dyn Extras,
) -> Result<(), SwdError> {
    for default_session in setup.providers.sessions() {
        let bundle_id = default_session.bundle().to_owned();
        let base_factory = default_session.factory();
        if registry.factories().any(|f| f.kind == base_factory.kind) {
            return Err(SwdError::Config {
                reason: "SW_CONFIG_KIND_TWICE",
                message: format!(
                    "the {} kind is compiled into this build and also installed as a provider bundle under {} or {}; remove one",
                    base_factory.kind,
                    setup.state_bundles.display(),
                    setup.config_bundles.display()
                ),
            });
        }
        let mut contexts = std::collections::BTreeSet::from([ContextId::default()]);
        for spec in &config.instances {
            if spec.kind == base_factory.kind.as_str()
                && let Some(ctx) = crate::contexts::context_for_provider(&config.contexts, &spec.id)
            {
                contexts.insert(ctx);
            }
        }
        let mut wrapped_by_ctx: BTreeMap<ContextId, sw_compute::Factory> = BTreeMap::new();
        for ctx in contexts {
            if let Some(session) = setup.providers.ensure_session_in(&bundle_id, &ctx) {
                let wrapped = extras.factory(session.factory(), Some(&session));
                wrapped_by_ctx.insert(ctx, wrapped);
            }
        }
        let providers = setup.providers.clone();
        let mut routing = base_factory;
        routing.build = Arc::new(move |fac, cfg, deps| {
            let ctx = providers.instance_context(&cfg.id);
            let mut instance = if let Some(inner) = wrapped_by_ctx.get(&ctx) {
                (inner.build)(fac, cfg, deps)?
            } else {
                let session = providers
                    .ensure_session_in(&bundle_id, &ctx)
                    .ok_or_else(|| {
                        sw_compute::ProviderError::from(sw_compute::ProviderRefusal::new(
                            sw_compute::reason::SW_PROVIDER_CONFIGURATION,
                            format!("provider bundle {bundle_id} is not installed"),
                        ))
                    })?;
                let inner = session.factory();
                (inner.build)(fac, cfg, deps)?
            };
            sw_extensions::provider::wrap_context_filtered_economics(&mut instance);
            Ok(instance)
        });
        registry.register(routing).map_err(composition_error)?;
    }
    Ok(())
}

pub(super) struct ExtensionInputs<'a> {
    pub(super) paths: &'a Paths,
    pub(super) config: &'a Config,
    pub(super) clock: &'a Arc<dyn Clock>,
    pub(super) setup: BundleSetup,
    pub(super) compiled: Vec<sw_extensions::Compiled>,
    pub(super) brokered: Option<Arc<crate::access::Brokered>>,
    pub(super) claim_types: sw_claims::ClaimTypeRegistry,
}

pub(super) fn register_extensions(
    composer: &mut Composer,
    inputs: ExtensionInputs<'_>,
) -> Result<Option<sw_extensions::Extensions>, SwdError> {
    let ExtensionInputs {
        paths,
        config,
        clock,
        setup,
        compiled,
        brokered,
        claim_types,
    } = inputs;
    let config_dir = paths.config.parent().unwrap_or(Path::new("."));
    let reading = clock.clone();
    let mut served_sockets: Vec<PathBuf> = paths.control.iter().cloned().collect();
    for spec in &config.instances {
        if let Some(session) = setup
            .providers
            .sessions()
            .find(|s| s.provider().kind.as_str() == spec.kind)
        {
            served_sockets.extend(session.provider().confined_sockets(&spec.configuration));
        }
    }
    let bundle_settings: BTreeMap<String, Value> = config
        .bundles
        .iter()
        .map(|(id, cfg)| {
            (
                id.clone(),
                Value::Object(cfg.settings.clone().into_iter().collect()),
            )
        })
        .collect();
    let mut context_bundle_settings: BTreeMap<ContextId, BTreeMap<String, Value>> = BTreeMap::new();
    for (ctx_name, ctx_cfg) in &config.contexts {
        if let Ok(ctx_id) = ctx_name.parse::<ContextId>() {
            let map: BTreeMap<String, Value> = ctx_cfg
                .bundles
                .iter()
                .map(|(id, cfg)| {
                    (
                        id.clone(),
                        Value::Object(cfg.settings.clone().into_iter().collect()),
                    )
                })
                .collect();
            if !map.is_empty() {
                context_bundle_settings.insert(ctx_id, map);
            }
        }
    }
    sw_extensions::register_with_runtime(
        composer,
        sw_extensions::Settings {
            installed: setup.state_bundles,
            compiled,
            work: paths.state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(process::kill_group),
            brokering: brokered.map(|b| b as Arc<dyn sw_extensions::Brokering>),
            confine: sw_extensions::confine::Confine {
                state: paths.state.clone(),
                socket: paths.socket.clone(),
                config: config_dir.to_path_buf(),
                runtime: std::env::var_os("XDG_RUNTIME_DIR")
                    .map(PathBuf::from)
                    .filter(|d| d.is_absolute()),
                sockets: served_sockets,
            },
            providers: setup.providers,
            ceilings: setup.ceilings,
            claim_types: Some(claim_types),
        },
        sw_extensions::RuntimeConfig {
            extra_installed: std::iter::once(setup.config_bundles)
                .chain(setup.release_bundles)
                .collect(),
            bundle_settings,
            context_bundle_settings,
            roles: Some(setup.roles),
            preloaded: Some(setup.preloaded),
            desired_trust: setup.desired_trust,
        },
    )
    .map_err(|e| match e {
        sw_extensions::ExtensionError::Manifest {
            reason: "SW_CONFIG_VALIDATION_FAILED",
            message,
        } => SwdError::Config {
            reason: "SW_CONFIG_VALIDATION_FAILED",
            message,
        },
        other => composition_error(other),
    })
}

pub(super) fn spawn_control_server(
    servers: &mut tokio::task::JoinSet<()>,
    control: Option<axum::Router>,
    path: Option<&std::path::Path>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) -> Result<(), SwdError> {
    if let (Some(router), Some(path)) = (control, path) {
        let listener = tokio::net::UnixListener::from_std(crate::listen::bind(path)?)
            .map_err(|e| SwdError::Socket(e.to_string()))?;
        servers.spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stopped.wait_for(|s| *s).await;
                })
                .await;
        });
    }
    Ok(())
}

/// Transport-edge context policy pair produced by composition.
#[derive(Debug)]
pub struct ContextPolicies {
    pub view: Arc<dyn sw_transport::ContextViewPolicy>,
    pub boundary: Arc<dyn sw_transport::ContextBoundaryPolicy>,
}

/// Wires capability context-boundary guards on `composer` and returns the transport policy pair.
pub(super) fn enforce_context_policies(
    composer: &mut Composer,
    config: &Config,
    pools: &sw_family_pools::Pools,
) -> ContextPolicies {
    let guard = Arc::new(
        crate::context_guards::enforce_capability_context_boundaries(composer, config, pools),
    );
    ContextPolicies {
        view: Arc::new(guard.policy().clone()),
        boundary: guard,
    }
}

/// Machine durability wiring produced by [`compose_machine_durability`].
pub(super) struct MachineDurability {
    pub(super) daily_spend: Arc<sw_compute::DailySpendTracker>,
    pub(super) preview_slot: Arc<sw_family_machines::PreviewUrlSlot>,
    pub(super) durability: sw_family_machines::DurabilityOptions,
    pub(super) startup_intents_slot: sw_family_machines::StartupIntentReconcilerSlot,
    pub(super) freshness_slot: sw_family_machines::InventoryFreshnessSlot,
}

/// Opens machine durability options wired with a fresh inventory-freshness slot and boundary policy.
pub(super) fn compose_machine_durability(
    composer: &Composer,
    paths: &Paths,
    config: &Config,
    clock: &Arc<dyn Clock>,
) -> Result<MachineDurability, SwdError> {
    let daily_spend = Arc::new(sw_compute::DailySpendTracker::open_durable(
        Some(paths.state.join("daily-spend.json")),
        |path, bytes| {
            sw_store::durable::replace(path, bytes).map_err(|error| {
                tracing::error!(
                    path = %path.display(),
                    %error,
                    "daily-spend: failed to persist ledger"
                );
                error.to_string()
            })
        },
    ));
    let preview_slot = Arc::new(sw_family_machines::PreviewUrlSlot::new());
    let freshness_slot: sw_family_machines::InventoryFreshnessSlot =
        Arc::new(std::sync::OnceLock::new());
    let policy =
        Arc::new(crate::context_guards::ProviderBoundaryPolicy::from_composer(composer, config));
    let (mut durability, startup_intents_slot) = super::bootstrap::machine_durability_options(
        paths,
        config,
        clock,
        &preview_slot,
        &daily_spend,
        freshness_slot.clone(),
        policy,
    )?;
    durability.machine_activity_path = Some(paths.state.join("machine-activity.json"));
    durability.sweep_contexts = super::catalogue::sweep_contexts_for_config(config);
    Ok(MachineDurability {
        daily_spend,
        preview_slot,
        durability,
        startup_intents_slot,
        freshness_slot,
    })
}

/// Attaches peer-dialer, cloud preview resolver, and wake controller hooks around `federation`.
pub(super) fn attach_federation_hooks(
    forwards: &Arc<crate::forward::TcpForwarder>,
    web_proxy: &Arc<crate::web_proxy::WebProxy>,
    federation: &Arc<sw_federation::Federation>,
    preview_slot: Arc<sw_family_machines::PreviewUrlSlot>,
    daemon: sw_core::DaemonSlot,
    clock: &Arc<dyn Clock>,
) -> Arc<dyn sw_transport::PreviewUrls> {
    forwards.attach_peer_dialer(federation.clone());
    web_proxy.attach_peer_dialer(Arc::new(crate::web_proxy::FederationPeerDialer(
        federation.clone(),
    )));
    web_proxy.attach_cloud_resolver(Arc::new(crate::web_proxy::PreviewCloudResolver {
        slot: preview_slot.clone(),
        daemon: daemon.clone(),
        clock: clock.clone(),
    }));
    web_proxy.attach_wake_controller(Arc::new(crate::web_proxy::DaemonWakeController { daemon }));
    super::preview::adapter(preview_slot, federation.clone(), web_proxy.clone())
}

/// Installs [`ProviderExitObserver`] on `extensions` when present.
pub(super) fn attach_exit_observer(
    extensions: &sw_extensions::Extensions,
    config: &Config,
    freshness: sw_family_machines::InventoryFreshnessSlot,
    daemon: sw_core::DaemonSlot,
) {
    extensions
        .modules()
        .set_lifecycle_hook(Arc::new(ProviderExitObserver::from_config(
            extensions, config, freshness, daemon,
        )));
}

/// Immediately invalidates cached inventory ETags/hashes and submits a fresh
/// `inventory.observe.v1` whenever a provider bundle process exits unexpectedly or restarts.
#[derive(Debug)]
pub(super) struct ProviderExitObserver {
    bundle_kinds: BTreeMap<String, String>,
    instances_by_kind: BTreeMap<String, Vec<(String, ContextId)>>,
    freshness: sw_family_machines::InventoryFreshnessSlot,
    daemon: sw_core::DaemonSlot,
    tasks: std::sync::Mutex<tokio::task::JoinSet<()>>,
}

impl Drop for ProviderExitObserver {
    fn drop(&mut self) {
        self.tasks
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_all();
    }
}

impl ProviderExitObserver {
    pub(super) fn from_config(
        extensions: &sw_extensions::Extensions,
        config: &Config,
        freshness: sw_family_machines::InventoryFreshnessSlot,
        daemon: sw_core::DaemonSlot,
    ) -> Self {
        let bundle_kinds = extensions.modules().provider_bundle_kinds();
        let mut instances_by_kind: BTreeMap<String, Vec<(String, ContextId)>> = BTreeMap::new();
        for spec in &config.instances {
            let owner_ctx = crate::contexts::context_for_provider(&config.contexts, &spec.id)
                .unwrap_or_default();
            instances_by_kind
                .entry(spec.kind.clone())
                .or_default()
                .push((spec.id.clone(), owner_ctx));
        }
        Self {
            bundle_kinds,
            instances_by_kind,
            freshness,
            daemon,
            tasks: std::sync::Mutex::new(tokio::task::JoinSet::new()),
        }
    }

    fn for_context_instances(
        &self,
        bundle: &str,
        context: &ContextId,
        op: fn(&sw_family_machines::InventoryFreshness, &str),
    ) {
        let Some(kind) = self.bundle_kinds.get(bundle) else {
            return;
        };
        let Some(instances) = self.instances_by_kind.get(kind) else {
            return;
        };
        let Some(freshness) = self.freshness.get() else {
            return;
        };
        for (inst, owner) in instances {
            if owner == context {
                op(freshness, inst);
            }
        }
    }

    fn invalidate_and_observe(
        &self,
        tag: &'static str,
        bundle: &str,
        context: &ContextId,
        start: sw_kernel::OperationId,
    ) {
        let Some(kind) = self.bundle_kinds.get(bundle) else {
            return;
        };
        let Some(instances) = self.instances_by_kind.get(kind) else {
            return;
        };
        let matching: Vec<String> = instances
            .iter()
            .filter(|(_, owner)| owner == context)
            .map(|(id, _)| id.clone())
            .collect();
        if matching.is_empty() {
            return;
        }
        if let Some(freshness) = self.freshness.get() {
            for inst in &matching {
                freshness.end_recovery(inst);
                freshness.invalidate_instance(inst);
            }
        }
        let Some(daemon) = self.daemon.get().cloned() else {
            return;
        };
        let ctx = context.clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        drop(tasks.spawn_on(
            async move {
                let principal = sw_kernel::Principal::Daemon(daemon.info().id);
                let Ok(capability) = sw_kernel::CapabilityName::new(sw_names::INVENTORY_OBSERVE_V1)
                else {
                    return;
                };
                for inst in matching {
                    let raw_key = format!("{tag}-invalidate-{start}-{inst}");
                    let key = match sw_kernel::IntentKey::new(raw_key) {
                        Ok(k) => k,
                        Err(_) => continue,
                    };
                    let intent = sw_kernel::Intent {
                        principal: principal.clone(),
                        delegation: None,
                        parent: None,
                        key,
                        capability: capability.clone(),
                        arguments: serde_json::json!({"instance": inst}),
                        expires: None,
                        preconditions: Vec::new(),
                        context: ctx.clone(),
                    };
                    if let Err(err) = daemon.submit(intent).await {
                        let msg = err.to_string();
                        if msg.contains("SW_DAEMON_GIVING_WAY") || msg.contains("SW_DAEMON_STOPPED")
                        {
                            return;
                        }
                        tracing::warn!(
                            instance = %inst,
                            %err,
                            "provider {tag}: fresh inventory.observe.v1 was refused"
                        );
                    }
                }
            },
            &handle,
        ));
    }
}

impl sw_extensions::ModuleLifecycleHook for ProviderExitObserver {
    fn on_module_exit_invalidate(&self, bundle: &str, context: &ContextId) {
        self.for_context_instances(
            bundle,
            context,
            sw_family_machines::InventoryFreshness::begin_recovery,
        );
    }

    fn on_module_recovery_settled(&self, bundle: &str, context: &ContextId) {
        self.for_context_instances(
            bundle,
            context,
            sw_family_machines::InventoryFreshness::end_recovery,
        );
    }

    fn on_module_given_up(&self, bundle: &str, context: &ContextId, start: sw_kernel::OperationId) {
        self.invalidate_and_observe("given-up", bundle, context, start);
    }

    fn on_module_restarted(
        &self,
        bundle: &str,
        context: &ContextId,
        start: sw_kernel::OperationId,
    ) {
        self.invalidate_and_observe("restart", bundle, context, start);
    }
}

/// Restores held modules and starts configured provider bundles excluding restored pairs.
pub(super) async fn restore_and_start(
    daemon: &sw_core::Daemon,
    extensions: Option<&sw_extensions::Extensions>,
) {
    if let Some(extensions) = extensions {
        let restored = extensions.restore(daemon).await;
        extensions
            .start_providers_excluding(daemon, &restored)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;
    use sha2::Digest as _;
    use sw_extensions::installed;

    use super::*;

    /// Installs a provider bundle of `kind` under `bundles`, as `sw provider install` lays it
    /// out, with `in_flight` as its manifest's call limit.
    fn install_provider(bundles: &Path, kind: &str, in_flight: Option<u64>) {
        let id = format!("sw-kind-{kind}");
        let schema = json!({"type": "object"});
        let schema_digest = sw_digest::digest::<sw_digest::Schema>(&schema.to_string())
            .expect("a digest")
            .to_string();
        let mut manifest = json!({
            "bundle": id,
            "version": "1.0.0",
            "publisher": "somewhere",
            "host": "subprocess",
            "host_protocol": {"min": 2, "max": 2},
            "platforms": ["any"],
            "configuration": schema_digest,
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "provider": {
                "kind": kind,
                "configuration": schema_digest,
                "verbs": ["inventory"],
                "constraints": {
                    "architectures": ["amd64"],
                    "isolation": "container",
                    "persistence": "persistent",
                    "allocation": "allocate"
                },
                "class": "evidence_only",
                "ready": [],
                "sockets": [],
                "narrowing": {},
                "sealed": {"pointers": [], "pattern": "."}
            },
            "provides": []
        });
        if let Some(limit) = in_flight {
            manifest["limits"] = json!({"in_flight": limit});
        }
        let manifest = manifest.to_string();
        let program = b"#!/bin/sh\nexit 0\n";
        let sha: String = sha2::Sha256::digest(program)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let digest = sw_digest::digest::<sw_digest::Bundle>(&manifest).expect("a digest");
        let generation = installed::generation(&digest, &sha).expect("a Generation");
        let name = installed::digest_dir_name(&generation);
        let dir = bundles.join(&id).join(&name);
        std::fs::create_dir_all(&dir).expect("a directory");
        let write = |file: &str, bytes: &[u8]| {
            std::fs::write(dir.join(file), bytes).expect("written");
        };
        write(installed::MANIFEST, manifest.as_bytes());
        let schemas = json!({ schema_digest: schema });
        write(installed::SCHEMAS, schemas.to_string().as_bytes());
        write(&id, program);
        std::fs::set_permissions(dir.join(&id), std::fs::Permissions::from_mode(0o755))
            .expect("executable");
        let install = json!({"executable": id, "executable_sha256": sha, "trust": "trusted"});
        write(installed::INSTALL, install.to_string().as_bytes());
        std::fs::write(bundles.join(&id).join(installed::CURRENT), name).expect(".current");
    }

    /// The driver the daemon runs gets each bundled instance's own bulkhead, and a kind compiled
    /// in keeps the driver's own.
    #[test]
    fn a_bundled_instance_runs_64_effects_at_once_or_its_manifests_limit() {
        let dir = tempfile::tempdir().expect("a directory");
        let bundles = dir.path().join("state").join("bundles");
        install_provider(&bundles, "cloudy", None);
        install_provider(&bundles, "narrow", Some(7));
        let config_path = dir.path().join("config.yaml");
        std::fs::write(
            &config_path,
            "instances:\n  - {id: cloud-a, kind: cloudy}\n  - {id: cloud-b, kind: cloudy}\n  - {id: small, kind: narrow}\n  - {id: local, kind: built-in}\n",
        )
        .expect("a config");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: dir.path().join("state"),
            config: config_path.clone(),
            control: None,
        };
        struct WithBuiltIn;
        impl Extras for WithBuiltIn {
            fn command(&self) -> &'static str {
                "swd-test"
            }
            fn observe_accounts_at_start(&self) -> bool {
                false
            }
            fn kinds(&self) -> Result<Vec<sw_compute::Factory>, SwdError> {
                Ok(vec![sw_compute::Factory {
                    kind: sw_compute::ProviderKind::new("built-in").expect("a kind"),
                    schema: sw_kernel::SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
                    verbs: Default::default(),
                    class: sw_kernel::ProviderClass::EvidenceOnly,
                    constraints: sw_compute::Constraints {
                        architectures: vec!["amd64".into()],
                        isolation: sw_compute::Isolation::Vm,
                        persistence: sw_compute::Persistence::Persistent,
                        max_memory_mib: None,
                        allocation: sw_compute::Allocation::Allocate,
                        hosts: Vec::new(),
                        channel: false,
                    },
                    build: Arc::new(|factory, config, _| {
                        Ok(sw_compute::Instance::new(config.id.clone(), factory))
                    }),
                }])
            }
        }
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let runtime = crate::serve::bootstrap::build_runtime().expect("a runtime");
        let _entered = runtime.enter();
        let composed = crate::serve::compose_offline(
            &WithBuiltIn,
            &clock,
            &config::load(&config_path).expect("loads"),
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: false,
            },
        )
        .expect("composes");
        let own = |id: &str, places: usize| (id.to_owned(), places);
        assert_eq!(
            composed.driver.bulkheads,
            BTreeMap::from([own("cloud-a", 64), own("cloud-b", 64), own("small", 7)])
        );
        assert_eq!(
            composed.driver.bulkhead,
            sw_core::DriverConfig::default().bulkhead
        );
    }

    #[test]
    fn empty_bundle_settings_block_is_preserved_for_schema_validation() {
        let mut config = Config::default();
        config
            .bundles
            .insert("acme-pack".into(), Default::default());
        let bundle_settings: BTreeMap<String, Value> = config
            .bundles
            .iter()
            .map(|(id, cfg)| {
                (
                    id.clone(),
                    Value::Object(cfg.settings.clone().into_iter().collect()),
                )
            })
            .collect();
        assert_eq!(
            bundle_settings.get("acme-pack"),
            Some(&serde_json::json!({})),
            "empty [bundles.<id>] block must produce `{{}}` so required config_schema fields are enforced"
        );
    }
}
