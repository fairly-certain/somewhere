//! The module host: the Generations this daemon can run, the declarations the kernel loads,
//! the handlers of the daemon's own lifecycle Operations, context- and authority-keyed live
//! processes, and the supervision that records an unasked exit and starts the module again.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use serde_json::{Map, Value, json};
use sw_bundle::frame::{self as protocol, Incoming, RpcError};
use sw_core::{Daemon, DaemonSlot};
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::bundle::{self, Arguments, Change};
use sw_kernel::{
    Bundle, BundleSource, Checked, Code, ContextId, EffectCall, EffectError, EffectFuture, Execute,
    Interacted, InteractionReply, ModuleHandlers, Offered, OperationId, Reason, Receipt, reason,
};

use crate::compiled::{Compiled, Held, Runs};
use crate::host::{self, Asked, Process, Supervision};
use crate::installed::Installed;
use crate::manifest::Manifest;
use crate::modules_decl::declarations;
use crate::modules_invoke::invalid;
pub(crate) use crate::modules_submit::{
    submit_settled_in_context, submit_settled_ready_in_context, submit_settled_within_context,
};
use crate::{ExtensionError, Settings};

/// How often a paused invocation looks again for its requirement, besides being woken when
/// it is ready.
pub(crate) const POLL: Duration = Duration::from_secs(60);

/// How many times one module's process may end unasked in an epoch and be started again.
pub(crate) const RESTART_LIMIT: u32 = 5;

/// Composite key for a live bundle process and its restart counter.
///
/// Stateless pure compute/network role bundles without Context-scoped broker destinations or
/// host callback permissions share `(digest, None, None)`. Capability/pack bundles declaring
/// broker `destinations` or `host_permissions` isolate their live process and broker principal
/// per `(digest, Some(context), authority)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessKey {
    pub digest: Digest<BundleKind>,
    pub context: Option<ContextId>,
    pub authority: Option<String>,
}

impl ProcessKey {
    /// Shared process key for stateless bundles without Context or authority isolation.
    pub fn shared(digest: Digest<BundleKind>) -> Self {
        Self {
            digest,
            context: None,
            authority: None,
        }
    }

    /// Context- and optional authority-isolated process key.
    pub fn scoped(
        digest: Digest<BundleKind>,
        context: ContextId,
        authority: Option<String>,
    ) -> Self {
        Self {
            digest,
            context: Some(context),
            authority,
        }
    }

    /// Derives the composite process key for `manifest` invoked in `context` with optional
    /// `authority`.
    pub fn for_manifest(
        digest: Digest<BundleKind>,
        manifest: &Manifest,
        context: &ContextId,
        authority: Option<String>,
    ) -> Self {
        if manifest.is_context_isolated() {
            Self::scoped(digest, context.clone(), authority)
        } else {
            Self::shared(digest)
        }
    }
}

pub use crate::bundle_lock::{broker_principal, broker_principal_for_key};

/// The code behind one Generation.
#[derive(Debug, Clone)]
pub(crate) enum Behind {
    Compiled {
        compiled: Compiled,
        runs: BTreeMap<String, Arc<Runs>>,
    },
    Installed(Installed),
}

/// One Generation this daemon can run.
#[derive(Debug, Clone)]
pub(crate) struct Offer {
    pub(crate) manifest: Manifest,
    pub(crate) code: Behind,
}

impl Offer {
    pub(crate) fn holds(&self) -> bool {
        match &self.code {
            Behind::Compiled { compiled, .. } => compiled.start.is_some(),
            Behind::Installed(_) => true,
        }
    }
}

/// What a started module holds while it runs.
#[derive(Debug)]
pub(crate) enum Running {
    /// A compiled module, with what its start hook holds, released as it is dropped.
    Compiled {
        _held: Option<HeldBox>,
    },
    Process(Arc<Process>),
}

/// What a compiled start hook acquired, released when it is dropped.
pub(crate) struct HeldBox {
    _held: Held,
}

impl std::fmt::Debug for HeldBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held")
    }
}

/// The module host.
#[derive(Debug)]
pub struct Modules {
    pub(crate) me: Weak<Modules>,
    pub(crate) settings: Settings,
    pub(crate) lifecycle_hook:
        std::sync::OnceLock<Arc<dyn crate::modules_hooks::ModuleLifecycleHook>>,
    pub(crate) offered: RwLock<BTreeMap<Digest<BundleKind>, Offer>>,
    pub(crate) offered_by_bundle: RwLock<BTreeMap<String, BTreeSet<Digest<BundleKind>>>>,
    /// Active `.current` Generation per bundle ID across roots, updated on boot, reload, and
    /// hot-upgrade so multi-generation stores select `.current` deterministically.
    pub(crate) active_generations: RwLock<BTreeMap<String, Digest<BundleKind>>>,
    /// Bundle IDs whose `.current` pointer exists on disk but is invalid/dangling; unpinned
    /// starts fail closed instead of implicitly selecting a nested generation (P1 #6).
    pub(crate) invalid_current_bundles: RwLock<BTreeSet<String>>,
    /// Host config `[bundles.<id>].trust` tiers enforced on boot and cold-start reloads (Option A).
    pub(crate) desired_trust: RwLock<BTreeMap<String, crate::installed::Trust>>,
    /// Last started Generation per `(bundle_id, ContextId)`, persisted for exact restore.
    pub(crate) context_generations: crate::generation_pins::ContextGenerations,
    /// Boot-scan failure inventory and per-context failed-start input fingerprints (Phase 4).
    pub(crate) repair: crate::repair::RepairState,
    /// Provider bundle IDs with a hot-upgrade currently in flight, preventing concurrent
    /// starts from racing with the swap.
    pub(crate) upgrading_bundles: Mutex<BTreeSet<String>>,
    /// Global `[bundles.<id>].settings` from `forge.yaml`.
    pub(crate) bundle_settings: BTreeMap<String, Value>,
    /// Per-Context `[contexts.<ctx>.bundles.<id>].settings` overrides from `forge.yaml`.
    pub(crate) context_bundle_settings: BTreeMap<ContextId, BTreeMap<String, Value>>,
    /// Active Protocol 2 pack role sessions (`ticket_role`, `code_role`, `registry_role`).
    pub(crate) roles: crate::roles::Roles,
    pub(crate) running: Mutex<BTreeMap<ProcessKey, Running>>,
    pub(crate) last_failures:
        Mutex<BTreeMap<ContextId, BTreeMap<String, crate::availability::StartFailure>>>,
    pub(crate) stopped_contexts: Mutex<BTreeSet<(String, ContextId)>>,
    pub(crate) wake_seq: std::sync::atomic::AtomicU64,
    pub(crate) in_flight_wakes: Mutex<BTreeMap<(String, ContextId), String>>,
    pub(crate) lazy_starts: Mutex<BTreeMap<ProcessKey, Arc<tokio::sync::Mutex<()>>>>,
    pub(crate) restarts: Mutex<BTreeMap<ProcessKey, u32>>,
    /// Whether the working directories an earlier daemon process left were removed, which
    /// this process does before it spawns its first.
    cleared: std::sync::Once,
    pub(crate) slot: DaemonSlot,
    pub(crate) tasks: Mutex<tokio::task::JoinSet<()>>,
    pub(crate) startup_limit: Arc<tokio::sync::Semaphore>,
    pub(crate) grant_limit: Arc<tokio::sync::Semaphore>,
}

pub(crate) fn failed(reason: Reason, message: impl Into<String>) -> EffectError {
    EffectError::new(Code::Failed, reason, message)
}

impl Modules {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_runtime(
        mut settings: Settings,
        installed: Vec<Installed>,
        active_generations: BTreeMap<String, Digest<BundleKind>>,
        bundle_settings: BTreeMap<String, Value>,
        context_bundle_settings: BTreeMap<ContextId, BTreeMap<String, Value>>,
        roles: crate::roles::Roles,
        boot_failures: Vec<sw_kernel::bundle::BundleFailure>,
        slot: DaemonSlot,
    ) -> Result<Arc<Modules>, ExtensionError> {
        let claims = settings.claim_types.as_ref();
        let mut offered = BTreeMap::new();
        for compiled in std::mem::take(&mut settings.compiled) {
            let digest = compiled.manifest.digest;
            let reference = compiled.manifest.reference();
            compiled.manifest.register_claims(claims, &digest)?;
            let runs = compiled
                .manifest
                .manifest
                .provides
                .iter()
                .filter_map(|p| {
                    let handler = compiled.handlers.get(p.capability.as_str())?.clone();
                    Some((
                        p.capability.as_str().to_owned(),
                        Arc::new(Runs::new(
                            handler,
                            p.timeout_seconds,
                            compiled.late.clone(),
                            reference.clone(),
                        )),
                    ))
                })
                .collect();
            let offer = Offer {
                manifest: compiled.manifest.clone(),
                code: Behind::Compiled { compiled, runs },
            };
            if offered.insert(digest, offer).is_some() {
                return Err(ExtensionError::Duplicate(reference));
            }
        }
        for installed in installed {
            let digest = installed.generation;
            let reference = installed.manifest.reference();
            installed.manifest.register_claims(claims, &digest)?;
            let offer = Offer {
                manifest: installed.manifest.clone(),
                code: Behind::Installed(installed),
            };
            if offered.insert(digest, offer).is_some() {
                return Err(ExtensionError::Duplicate(reference));
            }
        }
        let mut offered_by_bundle: BTreeMap<String, BTreeSet<Digest<BundleKind>>> = BTreeMap::new();
        for (digest, offer) in &offered {
            offered_by_bundle
                .entry(offer.manifest.id().to_owned())
                .or_default()
                .insert(*digest);
        }
        let context_generations = crate::generation_pins::open(&settings.work, &active_generations);
        let repair = crate::repair::RepairState::new(&settings.work, boot_failures);
        let limit = || {
            Arc::new(tokio::sync::Semaphore::new(
                crate::startup::STARTUP_CONCURRENCY,
            ))
        };
        let modules = Arc::new_cyclic(|me| Modules {
            me: me.clone(),
            settings,
            lifecycle_hook: std::sync::OnceLock::new(),
            offered: RwLock::new(offered),
            offered_by_bundle: RwLock::new(offered_by_bundle),
            active_generations: RwLock::new(active_generations),
            invalid_current_bundles: RwLock::default(),
            desired_trust: RwLock::default(),
            context_generations,
            repair,
            upgrading_bundles: Mutex::default(),
            bundle_settings,
            context_bundle_settings,
            roles,
            running: Mutex::default(),
            last_failures: Mutex::default(),
            stopped_contexts: Mutex::default(),
            wake_seq: std::sync::atomic::AtomicU64::new(0),
            in_flight_wakes: Mutex::default(),
            lazy_starts: Mutex::default(),
            restarts: Mutex::default(),
            cleared: std::sync::Once::new(),
            slot,
            tasks: Mutex::new(tokio::task::JoinSet::new()),
            startup_limit: limit(),
            grant_limit: limit(),
        });
        modules.bind_role_wakes();
        modules.rehydrate_persisted_failures();
        Ok(modules)
    }

    pub(crate) fn work(&self) -> std::path::PathBuf {
        let own = std::process::id().to_string();
        let work = &self.settings.work;
        self.cleared
            .call_once(|| crate::repair::clear_stale_work_dirs(work, &own));
        work.join(own)
    }

    /// The lifecycle handlers over this host.
    pub(crate) fn handlers(&self) -> ModuleHandlers {
        let lifecycle = |change| -> Arc<dyn Execute> {
            Arc::new(Lifecycle {
                modules: self.me.clone(),
                change,
            })
        };
        ModuleHandlers {
            start: lifecycle(Change::Start),
            drain: lifecycle(Change::Drain),
            stop: lifecycle(Change::Stop),
            uninstall: lifecycle(Change::Uninstall),
        }
    }

    pub(crate) fn offered_read(
        &self,
    ) -> std::sync::RwLockReadGuard<'_, BTreeMap<Digest<BundleKind>, Offer>> {
        self.offered.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every late answer of a compiled bundle's detached run, by Operation.
    pub fn late(&self) -> Vec<OperationId> {
        self.offered_read()
            .values()
            .filter_map(|o| match &o.code {
                Behind::Compiled { compiled, .. } => Some(compiled.late.heard()),
                Behind::Installed(_) => None,
            })
            .flatten()
            .collect()
    }

    /// How the process of each started subprocess module stands, by bundle (with `#ctx:<ctx>`
    /// suffix for non-default Contexts so sibling Context processes never collide).
    pub fn supervision(&self) -> BTreeMap<String, Supervision> {
        let offered = self.offered_read();
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running
            .iter()
            .filter_map(|(key, r)| match r {
                Running::Process(p) => {
                    let id = offered.get(&key.digest)?.manifest.id();
                    let label = match &key.context {
                        Some(ctx) if !ctx.is_default() => format!("{id}#ctx:{}", ctx.as_str()),
                        _ => id.to_owned(),
                    };
                    Some((label, p.supervision()))
                }
                Running::Compiled { .. } => None,
            })
            .collect()
    }

    /// All currently active composite [`ProcessKey`] entries.
    pub fn process_keys(&self) -> Vec<ProcessKey> {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Broker principal bound to the live process under `key`, if any.
    pub fn process_principal(&self, key: &ProcessKey) -> Option<String> {
        self.process(key).and_then(|p| p.principal.clone())
    }

    pub(crate) fn process(&self, key: &ProcessKey) -> Option<Arc<Process>> {
        match self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
        {
            Some(Running::Process(p)) => Some(p.clone()),
            _ => None,
        }
    }

    pub(crate) fn has_any_running(&self, digest: &Digest<BundleKind>) -> bool {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .any(|k| &k.digest == digest)
    }

    pub(crate) fn compiled_running(&self, key: &ProcessKey) -> bool {
        matches!(
            self.running
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key),
            Some(Running::Compiled { .. })
        )
    }

    /// The Generation a lifecycle Intent names: its explicit digest, its active (`.current`)
    /// Generation, or the only one offered.
    pub(crate) fn offer_of(
        &self,
        arguments: &Arguments,
    ) -> Result<(Digest<BundleKind>, Offer), EffectError> {
        let offered = self.offered_read();
        if let Some(text) = &arguments.digest {
            let digest: Digest<BundleKind> = text
                .parse()
                .map_err(|e| failed(reason::SW_MODULE_UNKNOWN, format!("digest: {e}")))?;
            return offered
                .get(&digest)
                .filter(|o| o.manifest.id() == arguments.bundle)
                .map(|o| (digest, o.clone()))
                .ok_or_else(|| {
                    failed(
                        reason::SW_MODULE_UNKNOWN,
                        format!("{} has no Generation {text}", arguments.bundle),
                    )
                });
        }
        if self
            .invalid_current_bundles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&arguments.bundle)
        {
            return Err(failed(
                Reason::new("SW_BUNDLE_POINTER_INVALID"),
                format!(
                    "{} has an invalid or dangling .current pointer; refusing implicit start",
                    arguments.bundle
                ),
            ));
        }
        if let Some(active) = self
            .active_generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&arguments.bundle)
            .copied()
            && let Some(offer) = offered
                .get(&active)
                .filter(|o| o.manifest.id() == arguments.bundle)
        {
            return Ok((active, offer.clone()));
        }
        let mut of_bundle = offered
            .iter()
            .filter(|(_, o)| o.manifest.id() == arguments.bundle);
        match (of_bundle.next(), of_bundle.next()) {
            (Some((digest, offer)), None) => Ok((*digest, offer.clone())),
            (None, _) => Err(failed(
                reason::SW_MODULE_UNKNOWN,
                format!("no bundle {} is compiled in or installed", arguments.bundle),
            )),
            (Some(_), Some(_)) => Err(failed(
                reason::SW_MODULE_STATE,
                format!(
                    "{} has more than one Generation; name its digest",
                    arguments.bundle
                ),
            )),
        }
    }

    /// Starts `offer` under `key` for the start Operation `start`.
    pub(crate) async fn start(
        &self,
        key: ProcessKey,
        offer: &Offer,
        start: OperationId,
        replaced: Option<Digest<BundleKind>>,
    ) -> Result<Option<Value>, EffectError> {
        if self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&key)
        {
            return Ok(match &offer.code {
                Behind::Installed(installed) => Some(host::isolation(installed)),
                Behind::Compiled { .. } => None,
            });
        }
        match &offer.code {
            Behind::Compiled { compiled, .. } => {
                let held = match &compiled.start {
                    Some(hook) => Some(HeldBox {
                        _held: hook.start().map_err(|why| {
                            failed(
                                Reason::new("SW_MODULE_START_FAILED"),
                                format!("{}'s start hook: {why}", offer.manifest.reference()),
                            )
                        })?,
                    }),
                    None => None,
                };
                self.running
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key, Running::Compiled { _held: held });
                Ok(None)
            }
            Behind::Installed(installed) => {
                crate::quarantine::refuse(
                    &installed.dir,
                    installed.manifest.id(),
                    &installed.generation.to_string(),
                    crate::quarantine::Phase::Start,
                )?;
                let reference = installed.manifest.reference();
                if (installed.signer.is_some()
                    || installed.trust == crate::installed::Trust::Untrusted)
                    && !cfg!(feature = "planted")
                {
                    let cfg = &self.settings.confine.config;
                    let msg = |w| format!("{reference} did not start: {w}; nothing ran");
                    crate::signature::check(installed, cfg)
                        .map_err(|w| failed(crate::signature::REASON, msg(w)))?;
                }
                let default_ctx = ContextId::default();
                let ctx_for_settings = key.context.as_ref().unwrap_or(&default_ctx);
                self.guard_provider_start(installed, ctx_for_settings)?;
                let resolved_settings =
                    self.settings_for(installed.manifest.id(), ctx_for_settings);
                if resolved_settings.is_some() || installed.manifest.config_schema().is_some() {
                    let effective_settings = resolved_settings.clone().unwrap_or_else(|| json!({}));
                    installed
                        .manifest
                        .validate_settings(&effective_settings)
                        .map_err(|err| match err {
                            ExtensionError::Manifest { reason, message } => {
                                failed(Reason::new(reason), message)
                            }
                            other => failed(
                                Reason::new("SW_CONFIG_VALIDATION_FAILED"),
                                other.to_string(),
                            ),
                        })?;
                }
                let principal = self.grant(installed, start, &key).await?;
                let brokering = self.settings.brokering.clone();
                let broker = principal
                    .as_deref()
                    .zip(brokering.as_deref())
                    .map(|(principal, brokering)| (brokering, principal));
                let spawned = host::spawn(
                    installed,
                    start,
                    &self.work(),
                    &self.settings.kill_group,
                    broker,
                    &self.settings.confine,
                    resolved_settings.as_ref(),
                )
                .await;
                let (process, requests) = match spawned {
                    Ok(spawned) => spawned,
                    Err(error) => {
                        if let Some(principal) = principal.as_deref() {
                            self.close_broker_if_unused(principal);
                        }
                        return Err(error);
                    }
                };
                let session = self
                    .settings
                    .providers
                    .session_in(installed.manifest.id(), ctx_for_settings);
                let epoch = match &session {
                    Some(session) => {
                        let attached = session
                            .attach_with_broker(
                                process.conn.clone(),
                                process.limit.clone(),
                                key.digest.to_string(),
                                process.group().map(|group| {
                                    let kill = self.settings.kill_group.clone();
                                    Arc::new(move || kill(group)) as sw_bundle::remote::End
                                }),
                                process.broker_socket(),
                            )
                            .await;
                        match attached {
                            Ok(epoch) => Some(epoch),
                            Err(why) => {
                                process.stop(&self.settings.kill_group).await;
                                if let Some(principal) = principal.as_deref() {
                                    self.close_broker_if_unused(principal);
                                }
                                return Err(failed(
                                    sw_compute::reason::SW_PROVIDER_CONFIGURATION,
                                    format!(
                                        "{} did not start: an instance's configuration: {why}; unwound its process",
                                        installed.manifest.reference()
                                    ),
                                ));
                            }
                        }
                    }
                    None => None,
                };
                let inserted =
                    match self.commit_installed(key.clone(), offer, process.clone(), replaced) {
                        Ok(inserted) => inserted,
                        Err(err) => {
                            if let Some((s, ep)) = session.as_ref().zip(epoch) {
                                s.detach(ep);
                            }
                            process.stop(&self.settings.kill_group).await;
                            if let Some(principal) = principal.as_deref() {
                                self.close_broker_if_unused(principal);
                            }
                            return Err(err);
                        }
                    };
                if !inserted {
                    if let Some((s, ep)) = session.as_ref().zip(epoch) {
                        s.detach(ep);
                    }
                    process.stop(&self.settings.kill_group).await;
                    if let Some(principal) = principal.as_deref() {
                        self.close_broker_if_unused(principal);
                    }
                    return Ok(Some(host::isolation(installed)));
                }
                let role_session =
                    self.role_session_for(installed.manifest.id(), &key, ctx_for_settings);
                let role_epoch = role_session.as_ref().map(|rs| {
                    rs.attach_with_broker(
                        process.conn.clone(),
                        process.limit.clone(),
                        key.digest.to_string(),
                        process.group().map(|group| {
                            let kill = self.settings.kill_group.clone();
                            Arc::new(move || kill(group)) as sw_bundle::remote::End
                        }),
                        process.broker_socket(),
                    )
                });
                self.spawn_task(supervise(
                    self.me.clone(),
                    process,
                    requests,
                    key,
                    installed.manifest.id().to_owned(),
                    session.zip(epoch),
                    role_session.zip(role_epoch),
                ));
                Ok(Some(host::isolation(installed)))
            }
        }
    }

    /// Grants each destination `installed`'s manifest names to its process's Context- and
    /// authority-scoped principal (`bundle:<id>@<exec_digest>[#ctx:<ctx>][#auth:<hash>]`).
    pub(crate) async fn grant(
        &self,
        installed: &Installed,
        start: OperationId,
        key: &ProcessKey,
    ) -> Result<Option<String>, EffectError> {
        let destinations = &installed.manifest.manifest.destinations;
        if destinations.is_empty() {
            return Ok(None);
        }
        let reference = installed.manifest.reference();
        let refused = |why: String| {
            failed(
                host::GRANT,
                format!("{reference} did not start: {why}; nothing ran"),
            )
        };
        let Some(brokering) = self.settings.brokering.clone() else {
            return Err(refused(
                "it names destinations and this daemon brokers no access".into(),
            ));
        };
        let principal = broker_principal_for_key(installed, key);
        let values: Vec<Value> = destinations
            .iter()
            .filter_map(|d| serde_json::to_value(d).ok())
            .collect();
        brokering
            .declare(&principal, &installed.executable_sha256, &values)
            .map_err(|why| refused(format!("its destinations: {why}")))?;
        let Some(daemon) = self.slot.get() else {
            return Err(refused(
                "the daemon is not open to grant its destinations".into(),
            ));
        };
        let _grant_permit = self
            .grant_limit
            .acquire()
            .await
            .map_err(|_| refused("the module host stopped".into()))?;
        let ctx = key.context.clone().unwrap_or_default();
        for destination in destinations {
            let name = destination.name.to_string();
            let arguments = json!({"principal": principal, "destination": name});
            let grant_key = format!("grant-{start}-{name}");
            let settled = submit_settled_in_context(
                daemon,
                &grant_key,
                GRANT_CAPABILITY,
                arguments,
                ctx.clone(),
            )
            .await
            .map_err(|why| refused(format!("the grant of {name}: {why}")))?;
            if settled != "succeeded" {
                self.close_broker_if_unused(&principal);
                return Err(refused(format!("the grant of {name} {settled}")));
            }
        }
        Ok(Some(principal))
    }

    /// Starts every `(bundle, ContextId)` provider session with a configured instance, as the
    /// daemon's own start keyed by the bundle, Context, and epoch (decision 6).
    pub(crate) async fn start_providers(&self, daemon: &Daemon) {
        self.start_configured_providers_excluding(daemon, &BTreeSet::new())
            .await;
    }

    /// Starts every configured `(bundle, ContextId)` provider session not already in
    /// `already_scheduled` (while still registering idle wake callbacks for every session).
    pub(crate) async fn start_providers_excluding(
        &self,
        daemon: &Daemon,
        already_scheduled: &BTreeSet<(String, ContextId)>,
    ) {
        self.start_configured_providers_excluding(daemon, already_scheduled)
            .await;
    }
}

/// The capability a bundle's destinations are granted with.
const GRANT_CAPABILITY: &str = sw_names::ACCESS_GRANT_V1;

impl BundleSource for Modules {
    fn offered(&self) -> Vec<Offered> {
        self.offered_read()
            .iter()
            .map(|(digest, offer)| Offered {
                id: offer.manifest.id().to_owned(),
                version: offer.manifest.manifest.version.clone(),
                digest: *digest,
            })
            .collect()
    }

    fn bundle(&self, digest: &Digest<BundleKind>) -> Option<Bundle> {
        let offer = self.offered_read().get(digest)?.clone();
        match declarations(&self.me, *digest, &offer) {
            Ok(decls) => Some(Bundle {
                id: offer.manifest.id().to_owned(),
                version: offer.manifest.manifest.version.clone(),
                digest: *digest,
                host: offer.manifest.host(),
                requires: offer.manifest.requires().ok()?,
                holds: offer.holds(),
                renderers: offer.manifest.renderers(),
                decls,
            }),
            Err(error) => {
                tracing::warn!(bundle = %offer.manifest.reference(), %error, "a bundle's declarations cannot be built");
                None
            }
        }
    }

    fn boot_failures(&self) -> Vec<sw_kernel::bundle::BundleFailure> {
        self.collect_boot_failures_for(None)
    }

    fn boot_failures_for_context(
        &self,
        context: Option<&ContextId>,
    ) -> Vec<sw_kernel::bundle::BundleFailure> {
        self.collect_boot_failures_for(context)
    }
}

/// A lifecycle capability's handler.
#[derive(Debug)]
struct Lifecycle {
    modules: Weak<Modules>,
    change: Change,
}

impl Execute for Lifecycle {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(failed(
                reason::SW_EFFECT_FAILED,
                "a lifecycle change answers through interact",
            ))
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let arguments = serde_json::from_value::<Arguments>(call.arguments.clone());
        let start = call.attempt.operation;
        let context = call.context.clone();
        let authority = call.delegation.map(|d| d.granted_by.to_string());
        Box::pin(async move {
            let modules = self
                .modules
                .upgrade()
                .ok_or_else(|| failed(host::NOT_RUNNING, "the module host is gone"))?;
            let arguments =
                arguments.map_err(|e| failed(reason::SW_ARGUMENTS_INVALID, e.to_string()))?;
            let mut row = Map::new();
            row.insert("bundle".into(), json!(arguments.bundle));
            let state = match self.change {
                Change::Start => {
                    let state = modules
                        .run_start_lifecycle(&arguments, start, &context, authority, &mut row)
                        .await?;
                    if state == "ready" {
                        modules.notify_module_restarted(&arguments.bundle, &context, start);
                    }
                    state
                }
                Change::Drain => "draining",
                Change::Stop => {
                    if let Some(failure) = &arguments.failure {
                        if let Ok(start_op) = failure.start.parse::<OperationId>() {
                            modules
                                .release_start_in_context(&arguments.bundle, &context, start_op)
                                .await;
                        }
                        row.insert("detail".into(), json!(failure.detail));
                        if modules.has_any_running_bundle(&arguments.bundle) {
                            "ready"
                        } else {
                            "failed"
                        }
                    } else {
                        let next = modules.stop_in_context(&arguments.bundle, &context).await;
                        modules.mark_stopped_in_context(&arguments.bundle, &context);
                        next
                    }
                }
                Change::Uninstall => {
                    modules.release(&arguments.bundle).await;
                    modules.forget_bundle_generations(&arguments.bundle);
                    "declared"
                }
            };
            row.insert("state".into(), json!(state));
            let mut output = Map::new();
            output.insert("module".into(), Value::Object(row));
            Ok(Interacted::Checked(Checked {
                output,
                summary: format!("{} is {state}.", arguments.bundle),
            }))
        })
    }
}

/// Serves what one process sends, and records its unasked end: the daemon's own stop with
/// the failure, then, under the restart limit, a new start.
pub(crate) async fn supervise(
    modules: Weak<Modules>,
    process: Arc<Process>,
    mut requests: tokio::sync::mpsc::UnboundedReceiver<Incoming>,
    key: ProcessKey,
    bundle: String,
    provider: Option<(sw_bundle::Session, u64)>,
    role: Option<(sw_bundle::RoleSession, u64)>,
) {
    loop {
        tokio::select! {
            request = requests.recv() => {
                let Some(request) = request else { break };
                let served = provider
                    .as_ref()
                    .is_some_and(|(session, epoch)| session.serve(*epoch, &request))
                    || role
                        .as_ref()
                        .is_some_and(|(session, epoch)| session.serve(*epoch, &request));
                if !served
                    && !crate::host_callbacks::dispatch(&modules, &process, &key, &bundle, &request)
                {
                    serve(&process, request);
                }
            }
            _ = process.conn.closed() => break,
        }
    }
    if let Some((session, epoch)) = &provider {
        session.detach(*epoch);
    }
    if let Some((session, epoch)) = &role {
        session.detach(*epoch);
    }
    if process.stopping.load(Ordering::SeqCst) {
        if let Some(principal) = &process.principal
            && let Some(modules) = modules.upgrade()
        {
            modules.close_broker_if_unused(principal);
        }
        return;
    }
    let Some(modules) = modules.upgrade() else {
        return;
    };
    let ended = process.conn.ended().unwrap_or(protocol::Ended::Closed);
    let detail = process.exited(host::STOP_GRACE).await;
    let reason = if ended.violated() {
        host::PROTOCOL
    } else {
        host::EXITED
    };
    process.release(&modules.settings.kill_group).await;
    {
        let mut running = modules
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(running.get(&key), Some(Running::Process(p)) if Arc::ptr_eq(p, &process)) {
            running.remove(&key);
        }
    }
    if let Some(principal) = &process.principal {
        modules.close_broker_if_unused(principal);
    }
    let restarts = {
        let mut counts = modules
            .restarts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key.clone()).or_insert(0);
        let before = *count;
        *count += 1;
        before
    };
    process.transition(|s| s.ended(restarts, RESTART_LIMIT));
    let supervision = process.supervision();
    tracing::warn!(bundle = %bundle, %reason, %detail, ?supervision, "module.exited");
    let start = process.start;
    let ctx = key.context.clone().unwrap_or_default();
    modules.notify_module_exit_invalidate(&bundle, &ctx);
    let mut guard = crate::modules_hooks::RecoveryGuard::new(&modules, &bundle, &ctx);
    let Some(daemon) = modules.slot.get() else {
        return;
    };
    if !modules.has_any_running(&key.digest) {
        let failure = json!({"bundle": bundle, "failure": {"start": start.to_string(), "reason": reason.to_string(), "detail": detail}});
        let stop_key = format!("exited-{start}");
        let settled =
            submit_settled_in_context(daemon, &stop_key, bundle::STOP, failure, ctx.clone()).await;
        if settled.as_deref() != Ok("succeeded") {
            tracing::warn!(bundle = %bundle, ?settled, "the stop for an exit was refused");
            return;
        }
    }
    if matches!(supervision, Supervision::GivenUp) {
        let digest = Some(key.digest.to_string());
        modules.record_start_failure(&bundle, &ctx, digest, reason.clone(), detail.clone(), None);
        if key.authority.is_none() {
            guard.disarm();
            modules.notify_module_given_up(&bundle, &ctx, start);
        }
    }
    if let Supervision::Restarted(_) = supervision {
        if key.authority.is_some() {
            tracing::info!(bundle = %bundle, authority = ?key.authority, "leaving exited delegated bundle process stopped for authorized restart");
        } else {
            let again = json!({"bundle": bundle, "digest": key.digest.to_string()});
            let restart_key = format!("restart-{start}");
            match submit_settled_ready_in_context(
                daemon,
                &restart_key,
                bundle::START,
                again,
                ctx.clone(),
            )
            .await
            {
                Ok(true) => guard.disarm(),
                Ok(false) => {
                    tracing::warn!(bundle = %bundle, "the restart after an exit did not reach ready")
                }
                Err(error) => {
                    tracing::warn!(bundle = %bundle, %error, "the restart after an exit was refused")
                }
            }
        }
    }
}

/// Answers one request the process sent: an ask goes to its invocation.
fn serve(process: &Process, request: Incoming) {
    let operation = request.params["operation"]
        .as_str()
        .and_then(|o| o.parse::<OperationId>().ok());
    match request.method.as_str() {
        protocol::ASK => {
            let sender = operation.and_then(|op| {
                process
                    .asking
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&op)
                    .cloned()
            });
            let sent = sender.is_some_and(|s| {
                s.send(Asked {
                    id: request.id,
                    params: request.params.clone(),
                })
                .is_ok()
            });
            if !sent {
                let _ = process.conn.answer(
                    request.id,
                    Err(invalid(
                        "an ask is valid only during the invocation that raised it",
                    )),
                );
            }
        }
        other => {
            let _ = process.conn.answer(
                request.id,
                Err(RpcError {
                    code: protocol::METHOD_NOT_FOUND,
                    message: format!("{other} is not served by this host"),
                    data: None,
                }),
            );
        }
    }
}
