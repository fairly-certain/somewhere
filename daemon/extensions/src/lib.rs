//! Bundles, module lifecycle and the supervised external host (capabilities.md,
//! "Registration and discovery" and "Module lifecycle"; rust-r2.md, "forge-extensions").
//!
//! A bundle is a manifest checked before anything is built from it ([`manifest`]) and the
//! code behind it: compiled into this build ([`Compiled`]), or a process installed beside
//! the daemon's configuration and supervised over private pipes ([`installed`], [`host`],
//! [`sw_bundle::frame`]), each process boxed away from the daemon's own directories ([`confine`]).
//! A bundle with the provider role serves a provider kind: [`provider`] turns each into a
//! factory whose instances reach its process through a session the module host fills. The kernel holds the registry and each module's standing
//! (`sw_kernel::bundle`); this crate offers the kernel every Generation it can run, builds
//! each capability's declaration with the handler that reaches its code, and supplies the
//! handlers of the daemon's own lifecycle Operations, which do the host's work: start a
//! compiled bundle's hook, or spawn its process, say hello and probe it; stop it; release
//! what it held. A module's host is supervised: a process that ends unasked fails only its
//! own Operations, and the daemon records the module failed through its own stop and starts
//! it again as a new start, up to the restart limit ([`host::Supervision`]).
//!
//! What runs nowhere else: the composition root registers the crate once, with the clock,
//! the directory installed bundles live in, its compiled bundles and the one process call
//! that needs `unsafe`, killing a process group, which stays in `forged`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::Value;
use sw_core::{Composer, Daemon};
use sw_kernel::{Builtin, BundleSource, ContextId, ModuleHandlers, Registry};

mod availability;
mod bundle_lock;
pub mod class;
pub mod compiled;
pub mod confine;
mod generation_pins;
mod hints;
pub mod host;
mod host_callbacks;
mod host_callbacks_cursor;
pub mod installed;
mod lifecycle_ext;
pub mod manifest;
pub mod manifest_ext;
mod manifest_notify;
mod modules;
mod modules_decl;
mod modules_hooks;
mod modules_invoke;
mod modules_submit;
pub mod network;
mod parked;
pub mod provider;
pub mod quarantine;
mod repair;
pub mod roles;
pub mod scope;
pub mod signature;
mod startup;
mod state_file;
pub mod upgrade;
mod upgrade_commit;
mod upgrade_health;
mod upgrade_journal;
mod upgrade_rollback;
mod upgrade_stage;

pub use hints::HINTS;

pub use compiled::{Answer, Call, Compiled, CompiledHandler, Held, StartHook};
pub use modules::{Modules, ProcessKey, broker_principal, broker_principal_for_key};
pub use modules_hooks::ModuleLifecycleHook;
pub use provider::Providers;
pub use roles::{REGISTERED_ROLE_KINDS, RoleKind, Roles};

/// Why the extensions cannot be composed or a bundle cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExtensionError {
    #[error("{reason}: {message}")]
    Manifest {
        reason: &'static str,
        message: String,
    },
    #[error("{path}: {message}")]
    Installed { path: String, message: String },
    #[error("{0} is offered twice")]
    Duplicate(String),
}

/// Reads the daemon's clock.
pub type Now = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Kills a process group by its ID: the composition root's, the one call that needs
/// `unsafe`.
pub type KillGroup = Arc<dyn Fn(u32) + Send + Sync>;

/// The broker's side of a bundle's destinations (provider-kinds-k3.md, "The broker for
/// bundles"): `forged` implements it over its brokered access. A bundle holds no secret: its
/// process reaches each HTTPS destination its manifest names through the broker's socket in
/// its private directory, and the broker adds the credential.
pub trait Brokering: Send + Sync + std::fmt::Debug {
    /// Declares the destinations `principal` may be granted, in the manifest's shape, and its
    /// channel: the executable's digest.
    fn declare(
        &self,
        principal: &str,
        channel: &str,
        destinations: &[serde_json::Value],
    ) -> Result<(), String>;

    /// Opens `principal`'s socket at `socket`, answering once the broker listens on it.
    fn open<'a>(
        &'a self,
        principal: &'a str,
        socket: &'a std::path::Path,
    ) -> sw_kernel::EffectFuture<'a, Result<(), String>>;

    /// Closes `principal`'s socket and ends its grants: its process ended.
    fn close(&self, principal: &str);
}

/// What the composition root registers the extensions with.
#[derive(Clone)]
pub struct Settings {
    /// The directory installed bundles live in, one directory each; a missing one holds
    /// none.
    pub installed: PathBuf,
    /// The bundles compiled into this build besides the built-in one.
    pub compiled: Vec<Compiled>,
    /// The directory each process's private working directory is made in.
    pub work: PathBuf,
    pub now: Now,
    pub kill_group: KillGroup,
    /// The broker for a bundle's destinations; none refuses the start of a bundle that
    /// names one.
    pub brokering: Option<Arc<dyn Brokering>>,
    /// The daemon's own paths every bundle's process is boxed away from.
    pub confine: confine::Confine,
    /// The provider bundles' sessions, which [`providers`] read before the instances were
    /// configured; each module start of one fills its session.
    pub providers: Providers,
    /// The operator's ceilings on an untrusted bundle's limits (K4): one that asks for more
    /// does not load.
    pub ceilings: scope::Ceilings,
    /// Shared claim and condition type registry (edges.md): bundles register their checked
    /// `claim_types` and `named_walks` into it as they load.
    pub claim_types: Option<sw_claims::ClaimTypeRegistry>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("installed", &self.installed)
            .field("compiled", &self.compiled.len())
            .field("work", &self.work)
            .field("confine", &self.confine)
            .finish_non_exhaustive()
    }
}

/// Additional runtime options for [`register_with_runtime`]: fallback bundle roots,
/// `[bundles.<id>].settings` (global and per-Context), and pre-built pack [`Roles`].
#[derive(Debug, Clone, Default)]
pub struct RuntimeConfig {
    /// Additional bundle store roots scanned after [`Settings::installed`] in precedence order
    /// (e.g. legacy `<config_dir>/bundles` fallback after `<state_dir>/bundles`).
    pub extra_installed: Vec<PathBuf>,
    /// Global `[bundles.<id>].settings` JSON objects from `forge.yaml`.
    pub bundle_settings: BTreeMap<String, Value>,
    /// Context-scoped `[contexts.<ctx>.bundles.<id>].settings` JSON overrides from `forge.yaml`.
    pub context_bundle_settings: BTreeMap<ContextId, BTreeMap<String, Value>>,
    /// Optional pre-built [`Roles`] registry shared with composition-root consumers (`tickets`,
    /// `bundle_registry`, `code`). When `None`, built automatically from loaded bundles.
    pub roles: Option<Roles>,
    /// Optional pre-scanned [`installed::LoadedBundles`] snapshot so boot scans bundle roots
    /// once across `providers`, `roles`, and `Modules` (`P5`).
    pub preloaded: Option<installed::LoadedBundles>,
    /// Current host config `[bundles.<id>].trust` tiers enforced on boot AND every cold-start
    /// reload so a host downgrade cannot be undone by an older on-disk `install.json` (Option A).
    pub desired_trust: BTreeMap<String, installed::Trust>,
}

/// The extensions as the composition registered them.
#[derive(Debug, Clone)]
pub struct Extensions {
    modules: Arc<Modules>,
    /// The installed bundle directories that did not load, each with why.
    pub problems: Vec<ExtensionError>,
}

impl Extensions {
    /// The Generations the kernel loads from.
    pub fn source(&self) -> Arc<dyn BundleSource> {
        self.modules.clone()
    }

    /// The module host, for the composition root's restore and the harness's reads.
    pub fn modules(&self) -> &Arc<Modules> {
        &self.modules
    }

    /// Active Protocol 2 role sessions and adapters (`DynTicketSource`, `DynCodeHost`,
    /// `DynArtifactRegistry`) for installed packs.
    pub fn roles(&self) -> &Roles {
        &self.modules.roles
    }

    /// Starts again every module the log leaves ready or draining whose host holds
    /// something, as the daemon's own start keyed by the epoch. Returns the scheduled
    /// `(bundle_id, ContextId)` pairs so startup provider starts skip duplicates.
    pub async fn restore(&self, daemon: &Daemon) -> BTreeSet<(String, ContextId)> {
        self.modules.restore(daemon).await
    }

    /// Starts every provider bundle with a configured instance, as the daemon's own
    /// `kernel.module.start.v1` keyed by the bundle and the epoch (decision 6).
    pub async fn start_providers(&self, daemon: &Daemon) {
        self.modules.start_providers(daemon).await;
    }

    /// Starts every configured `(bundle_id, ContextId)` provider bundle not already in
    /// `already_scheduled`, preserving pinned restore Generations while registering idle
    /// wake callbacks for every session.
    pub async fn start_providers_excluding(
        &self,
        daemon: &Daemon,
        already_scheduled: &BTreeSet<(String, ContextId)>,
    ) {
        self.modules
            .start_providers_excluding(daemon, already_scheduled)
            .await;
    }

    /// Declarative `FoldSpec` Views declared by offered bundles.
    pub fn view_decls(&self) -> Vec<sw_kernel::ViewDecl> {
        self.modules.view_decls()
    }

    /// Declarative notification rules declared by offered bundles.
    pub fn notification_rules(&self) -> Vec<sw_kernel::NotificationRule> {
        self.modules.notification_rules()
    }

    /// Scoped boot-scan and active runtime bundle failures (sanitized, no raw host paths).
    pub fn module_failures(&self) -> Vec<sw_kernel::bundle::BundleFailure> {
        self.modules.collect_boot_failures_for(None)
    }
}

/// Restores Context-scoped role templates onto `roles` from persisted `context_generations`
/// pins under `work_dir` BEFORE schedule calculation or routing is exposed (P1 #8/#9), so
/// contexts whose only ticket role comes from a pinned `v1` generation are scheduled at boot
/// even when active `v2` dropped or renamed that role.
pub fn restore_pinned_roles_from_work(
    roles: &Roles,
    installed: &[installed::Installed],
    current: &BTreeMap<String, sw_digest::Digest<sw_digest::Bundle>>,
    work_dir: &Path,
    forbidden: &sw_bundle::Forbidden,
) {
    let by_digest: BTreeMap<sw_digest::Digest<sw_digest::Bundle>, &installed::Installed> =
        installed.iter().map(|i| (i.generation, i)).collect();
    for ((bundle, ctx), pinned_digest) in generation_pins::load_pins_following(work_dir, current) {
        if current.get(&bundle) == Some(&pinned_digest) {
            continue;
        }
        if let Some(inst) = by_digest.get(&pinned_digest) {
            roles.refresh_bundle_in(inst, forbidden, &ctx);
        }
    }
}

/// The provider bundles installed in `dir`, each as a factory and the session its
/// instances reach its process through. The composition root registers each factory before
/// it configures the instances, and hands the result to [`register`] in [`Settings`].
pub fn providers(
    dir: &Path,
    forbidden: sw_bundle::Forbidden,
    ceilings: &scope::Ceilings,
) -> Providers {
    provider::providers(dir, forbidden, ceilings)
}

/// The provider bundles installed across `roots` in precedence order, preferring each bundle's
/// active `.current` generation.
pub fn providers_from_roots(
    roots: &[&Path],
    forbidden: sw_bundle::Forbidden,
    ceilings: &scope::Ceilings,
) -> Providers {
    provider::providers_from_roots(roots, forbidden, ceilings)
}

/// Builds [`Providers`] from a pre-scanned [`installed::LoadedBundles`] snapshot so boot scans
/// bundle roots once (`P5`).
pub fn providers_from_loaded(
    loaded: &installed::LoadedBundles,
    forbidden: sw_bundle::Forbidden,
) -> Providers {
    provider::providers_from_loaded(loaded, forbidden)
}

/// Registers the extensions: the lifecycle capabilities over the module host, and the
/// Generations the kernel loads from. A composition that offers no bundle registers
/// nothing, so its registry and tool lists stay as they were.
pub fn register(
    composer: &mut Composer,
    settings: Settings,
) -> Result<Option<Extensions>, ExtensionError> {
    register_with_runtime_inner(composer, settings, RuntimeConfig::default(), false)
}

/// Registers the extensions with fallback bundle roots, runtime `[bundles.<id>].settings`
/// validation/delivery, and Protocol 2 pack [`Roles`] wiring.
///
/// Always registers one configured [`Modules`] host on `composer` even when initial installed
/// bundle inventory is empty, so pre-configured bundle settings and lifecycle handlers remain
/// active for fresh installations via `kernel.module.upgrade.v1`.
pub fn register_with_runtime(
    composer: &mut Composer,
    settings: Settings,
    runtime: RuntimeConfig,
) -> Result<Option<Extensions>, ExtensionError> {
    register_with_runtime_inner(composer, settings, runtime, true)
}

fn register_with_runtime_inner(
    composer: &mut Composer,
    settings: Settings,
    runtime: RuntimeConfig,
    always_register: bool,
) -> Result<Option<Extensions>, ExtensionError> {
    let mut root_bufs = vec![settings.installed.clone()];
    for extra in &runtime.extra_installed {
        if !root_bufs.contains(extra) {
            root_bufs.push(extra.clone());
        }
    }
    let root_refs: Vec<&Path> = root_bufs.iter().map(PathBuf::as_path).collect();
    let loaded = runtime
        .preloaded
        .unwrap_or_else(|| installed::load_from_roots(&root_refs, &settings.ceilings));
    let installed = loaded.installed;
    let current = loaded.current;
    let invalid_current = loaded.invalid_current;
    let problems = loaded.problems;
    for problem in &problems {
        tracing::warn!(%problem, "an installed bundle does not load; it is skipped");
    }
    if !always_register
        && installed.is_empty()
        && settings.compiled.is_empty()
        && problems.is_empty()
    {
        return Ok(None);
    }
    let boot_failures = repair::sanitize_boot_problems(&root_refs, &problems, (settings.now)());
    // Validate configured `[bundles.<id>].settings` and `[contexts.<ctx>.bundles.<id>].settings`
    // against every active bundle's `config_schema` before booting anything (fail closed).
    for inst in &installed {
        let id = inst.manifest.id();
        if current.get(id).is_none_or(|d| *d == inst.generation) {
            startup::validate_configured_settings(
                &inst.manifest,
                &runtime.bundle_settings,
                &runtime.context_bundle_settings,
            )?;
        }
    }
    // A provider bundle's class is raised by a person, one build at a time (K4).
    if installed.iter().any(|i| i.manifest.provider().is_some()) {
        composer.adapter("extensions");
        composer.capability(class::declaration(&installed)?);
    }
    let forbidden = sw_bundle::Forbidden {
        socket: Some(settings.confine.socket.clone()),
        state: Some(settings.confine.state.clone()),
    };
    let roles = runtime
        .roles
        .unwrap_or_else(|| Roles::from_installed(&installed, &current, forbidden.clone()));
    let modules = Modules::new_with_runtime(
        settings,
        installed,
        current,
        runtime.bundle_settings,
        runtime.context_bundle_settings,
        roles,
        boot_failures,
        composer.daemon(),
    )?;
    modules.set_invalid_current_bundles(invalid_current);
    modules.set_desired_trust(runtime.desired_trust);
    modules.restore_pinned_role_templates(&forbidden);
    for (bundle, view) in modules.bundle_view_decls() {
        if !composer.folds(&view.fold.view) {
            composer.fold_for_bundle(bundle, view);
        }
    }
    for (bundle, rule) in modules.bundle_notification_rules() {
        composer.notify_for_bundle(bundle, rule);
    }
    let handlers: ModuleHandlers = modules.handlers();
    composer.modules(handlers, modules.clone());
    Ok(Some(Extensions { modules, problems }))
}

/// Constructs an empty [`Modules`] host (used when registering `kernel.module.upgrade.v1`
/// before any bundles are installed on disk).
pub fn empty_modules(
    settings: Settings,
    roles: Roles,
    desired_trust: BTreeMap<String, installed::Trust>,
    daemon: sw_core::DaemonSlot,
) -> Result<Arc<Modules>, ExtensionError> {
    let modules = Modules::new_with_runtime(
        settings,
        Vec::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        roles,
        Vec::new(),
        daemon,
    )?;
    modules.set_desired_trust(desired_trust);
    Ok(modules)
}

/// The built-in bundle: the digest of the manifest generated from the registry's own
/// registrations, `builtin@<build>`.
pub fn builtin(registry: &Registry, build: &str) -> Result<Builtin, ExtensionError> {
    let provides: Vec<serde_json::Value> = registry
        .decls()
        .map(|d| {
            serde_json::json!({
                "capability": d.name.as_str(),
                "schema_in": d.input.digest().to_string(),
                "schema_out": d.output.digest().to_string(),
                "effect": d.class(),
            })
        })
        .collect();
    let manifest = serde_json::json!({
        "bundle": "builtin",
        "version": build,
        "publisher": "forge",
        "host": "compiled",
        "provides": provides,
    });
    let digest =
        sw_digest::digest(&manifest.to_string()).map_err(|e| ExtensionError::Manifest {
            reason: "SW_MANIFEST_INCOMPLETE",
            message: e.to_string(),
        })?;
    Ok(Builtin {
        digest,
        reference: format!("builtin@{build}"),
    })
}
