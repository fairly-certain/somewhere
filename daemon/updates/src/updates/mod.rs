//! Host and thin-client updates, as the daemon sees them (Stage 1): the `updates` View, which
//! the daemon's recurring `updates.check.v1` read folds, and the thin clients'
//! `updates.client.register.v1` and `updates.client.reload.v1` writes update.
//!
//! The Go host updater (`sw update`) verifies, stages and applies a release; `forged`
//! never changes its own build. It reads what the updater left under
//! `~/.local/share/somewhere/` (`staged.json`, `update-state.json`, and
//! `release-manifest.json` when no `updates.manifest_url` is configured), fetches the channel's
//! manifest when one is, and reports the host's row (`key: host`) beside one row per thin
//! client that registered its presence (`key: client:<id>`). The manifest's `clients` catalog
//! says which thin-client release this daemon serves; a client is told of a newer one in its
//! row, and asked to reload, after the host activated a release, through the
//! `client.reload_requested` notification rule.

mod check;
mod components;
mod components_io;
#[cfg(test)]
mod components_tests;
mod gc;
mod presence;
pub mod quarantine;
mod receipts;
pub mod repair;
mod snooze;
pub mod version;

use std::path::Path;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::Clock;
use sw_config::Config;
use sw_core::{Composer, StartRead};
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectError, FoldSpec, Rate, Reason, Recurrence,
    SchemaDoc, SourceBudget, ViewDecl, ViewUpdate,
};

pub use self::check::{
    ClientRelease, ClientReleaseTarget, Fetch, HttpFetch, LocalSource, Observed, UpdateSource,
};
pub use self::components::{ComponentReceipt, ComponentRow, ComponentState, DevOverride};
pub use self::presence::{ClientPresence, ClientPresenceStore, reload_requested};
pub use self::quarantine::{QuarantineEntry, QuarantineStore};
pub use self::repair::{PermittedNextAction, RepairMetadata, convergence_halted_metadata};
use self::version::Channel;
use crate::{HostRuntime, UpdatesError};

/// Local `Verb` trait keeping each capability's `const NAME` inside `impl Verb for <Ty>`.
pub(crate) trait Verb {
    const NAME: &'static str;
}

/// The capabilities, their View and the notification rule a reload raises.
pub const CHECK: &str = "updates.check.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name, which it registers; forge-names is generated from its declaration
pub const REGISTER: &str = "updates.client.register.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name, which it registers; forge-names is generated from its declaration
pub const RELOAD: &str = "updates.client.reload.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name, which it registers; forge-names is generated from its declaration
pub const VIEW: &str = "updates";
pub const RELOAD_RULE: &str = "client.reload_requested";

/// The source the recurring check spends.
const SOURCE: &str = "updates";

/// The reasons the capabilities fail with, or a row of the View carries.
pub mod reason {
    use sw_kernel::Reason;

    /// The channel's manifest could not be fetched or does not read as a release manifest.
    pub const SW_UPDATES_MANIFEST_UNREADABLE: Reason =
        Reason::new("SW_UPDATES_MANIFEST_UNREADABLE");
    /// The manifest names another channel than the one checked.
    pub const SW_UPDATES_CHANNEL_MISMATCH: Reason = Reason::new("SW_UPDATES_CHANNEL_MISMATCH");
    /// The host updater's `staged.json` or `update-state.json` does not read.
    pub const SW_UPDATES_STATE_UNREADABLE: Reason = Reason::new("SW_UPDATES_STATE_UNREADABLE");
    /// A reload names a client that has not registered.
    pub const SW_UPDATES_CLIENT_UNKNOWN: Reason = Reason::new("SW_UPDATES_CLIENT_UNKNOWN");
    /// A client's arguments do not read, which admission's schema check should have refused.
    pub const SW_UPDATES_ARGUMENTS: Reason = Reason::new("SW_UPDATES_ARGUMENTS");
}

pub(crate) fn failed(reason: Reason, message: String, retryable: bool) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable,
    }
}

/// What the composition root decides.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The channel `updates.channel` names.
    pub channel: Channel,
    /// The running build, `forged --version`'s version.
    pub current_version: String,
    /// The contract version this daemon serves, which a client's `api_version` must match.
    pub daemon_api: u32,
    /// The schedule, or none when `updates.check_interval` is 0.
    pub interval: Option<SignedDuration>,
    /// Whether the daemon follows the recurring check. The harness never does.
    pub follow: bool,
}

const OUTPUT: &str = r#"{"type":"object","properties":{"rows":{"type":"array"}}}"#;
const RELOAD_OUTPUT: &str =
    r#"{"type":"object","properties":{"rows":{"type":"array"},"signal":{"type":"object"}}}"#;

fn prerequisite(name: &str) -> Vec<Prerequisite> {
    vec![Prerequisite {
        name: name.into(),
        detail: None,
    }]
}

fn check_describe() -> Describe {
    Describe {
        summary: "Check the release channel for a newer host release and thin-client releases, and fold the host's and each registered client's row into the updates View.".into(),
        use_when: Some(
            "Never directly: the daemon checks for updates on its schedule; read sw://views/updates.".into(),
        ),
        avoid_when: Some("To install an update: the host updater stages and applies it.".into()),
        prerequisites: prerequisite("updates.manifest_url in config.toml, or a manifest the host updater cached"),
        example: Some(json!({"channel": "stable"})),
        arguments: sw_kernel::describe::arguments(&[(
            "channel",
            "The channel to check, stable, beta, canary or local; updates.channel in config.toml when omitted.",
        )]),
        cli: None,
    }
}

fn register_describe() -> Describe {
    Describe {
        summary: "Record a thin client's presence, its version and how it updates itself, and fold its row, with whether it is compatible and any newer release for it, into the updates View.".into(),
        use_when: Some(
            "Never directly: thin Somewhere UI clients register presence on connect; read sw://views/updates.".into(),
        ),
        avoid_when: None,
        prerequisites: prerequisite("a thin client connected to this daemon's socket"),
        example: Some(json!({
            "client_id": "mac-7f3a",
            "client_kind": "mac-app",
            "version": "0.42.0",
            "platform": "darwin-arm64",
            "update_driver": "sparkle",
            "api_version": 8
        })),
        arguments: sw_kernel::describe::arguments(&[
            ("client_id", "The client's stable ID, unique on this host."),
            ("client_kind", "Its kind, as the manifest's clients catalog names it, such as mac-app."),
            ("version", "The client's own version, such as 0.42.0."),
            ("platform", "Its platform, such as darwin-arm64."),
            ("update_driver", "How it updates itself, such as sparkle, or somewhere when the host updater replaces it."),
            ("api_version", "The contract_version the client speaks."),
        ]),
        cli: None,
    }
}

fn reload_describe() -> Describe {
    Describe {
        summary: "Ask the registered thin clients it names to reload, mark their rows of the updates View, and raise the client.reload_requested notification.".into(),
        use_when: Some(
            "Never directly: the host updater signals connected thin clients to reload after activation; read sw://views/updates.".into(),
        ),
        avoid_when: None,
        prerequisites: prerequisite("a host release the updater activated"),
        example: Some(json!({"reason": "host activated v0.43.0", "client_kind": "mac-app", "target_version": "v0.43.0"})),
        arguments: sw_kernel::describe::arguments(&[
            ("reason", "Why the clients reload, which each row and the notification carry."),
            ("client_id", "Only this client; every matching client when omitted."),
            ("client_kind", "Only clients of this kind."),
            ("target_version", "The release the clients reload into."),
        ]),
        cli: None,
    }
}

/// The settings `config` gives, with the running build's version and contract version.
pub fn settings(
    config: &Config,
    current_version: &str,
    daemon_api: u32,
    follow: bool,
) -> Result<Settings, UpdatesError> {
    let bad = |e: sw_config::ConfigError| UpdatesError::Config {
        reason: e.reason,
        message: e.message,
    };
    let channel = config.updates.channel().map_err(bad)?;
    Ok(Settings {
        channel: Channel::parse(channel).unwrap_or(Channel::Stable),
        current_version: current_version.to_owned(),
        daemon_api,
        interval: config.updates.check_interval().map_err(bad)?,
        follow,
    })
}

/// Declares the `updates` View and every capability fold update for both local registration
/// and federated catalogue replication (`serve/catalogue.rs`).
pub fn view() -> Result<ViewDecl, UpdatesError> {
    let bad = |e: &dyn std::fmt::Display| UpdatesError::Failed(format!("the updates View: {e}"));
    let check_name = CapabilityName::new(CHECK).map_err(|e| bad(&e))?;
    let register_name = CapabilityName::new(REGISTER).map_err(|e| bad(&e))?;
    let reload_name = CapabilityName::new(RELOAD).map_err(|e| bad(&e))?;
    let mut decl = ViewDecl::new(
        FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(3600),
            unavailable_seconds: None,
        },
        check_name,
        "/rows",
    );
    for cap in [
        register_name,
        reload_name,
        gc::capability_name()?,
        quarantine::capability_name()?,
        snooze::capability_name()?,
        crate::convergence::host_upgrade_name()?,
        crate::convergence::bundle_sync_name()?,
        crate::convergence::fleet_converge_name()?,
    ] {
        decl.updates.push(ViewUpdate::rows(cap, "/rows"));
    }
    Ok(decl)
}

/// Optional Stage 7 convergence hooks injected by tests into `compose`/`compose_offline`.
#[derive(Clone, Debug)]
pub struct ConvergenceHooks {
    pub quarantines: Arc<QuarantineStore>,
    pub executor: Arc<dyn crate::convergence::ConvergenceExecutor>,
    pub state: Arc<crate::convergence::ConvergenceState>,
}

/// Registers the updates capabilities, convergence capabilities, the `updates` View,
/// notification rules, and, when configured, the recurring check.
pub fn register(
    composer: &mut Composer,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    follow: bool,
    runtime: &HostRuntime,
) -> Result<(), UpdatesError> {
    register_with_hooks(composer, config, home, clock, follow, None, runtime).map(|_| ())
}

/// The convergence hooks a composition with no injected ones gets, by `updates` in
/// `config.toml`:
///
/// - `experimental_convergence` unset or false: every convergence verb fails closed
///   (`SW_CONVERGE_DISABLED`), whatever `live_convergence` says.
/// - `experimental_convergence: true` alone: the simulated [`crate::convergence::DefaultConvergenceExecutor`],
///   which changes nothing on any target.
/// - both `experimental_convergence` and `live_convergence` true: the
///   [`crate::convergence::live::LiveConvergenceExecutor`], which upgrades real targets.
///
/// Its quarantines, deferred targets, activation checkpoints and rollback records are kept
/// under `~/.local/state/somewhere/convergence`, so they outlive a restart.
pub fn default_hooks(
    composer: &Composer,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    runtime: &HostRuntime,
) -> Result<ConvergenceHooks, UpdatesError> {
    use crate::convergence::ConvergenceExecutor;
    use crate::convergence::live;
    use crate::convergence::sleeping_sweep::{DEFAULT_MIN_AVAILABLE_MIB, HostPressureGate};

    let dir = live::state_dir(home);
    let unreadable = |e: String| UpdatesError::Failed(format!("convergence state: {e}"));
    let quarantines =
        Arc::new(QuarantineStore::durable(dir.join("quarantine.json")).map_err(unreadable)?);
    let state = Arc::new(crate::convergence::ConvergenceState::durable(&dir).map_err(unreadable)?);
    let experimental = config.updates.experimental_convergence();
    if !config.updates.live_convergence() {
        return Ok(ConvergenceHooks {
            quarantines,
            executor: Arc::new(crate::convergence::DefaultConvergenceExecutor {
                experimental_enabled: experimental,
            }),
            state,
        });
    }
    let mut local_names = vec!["local".to_owned(), runtime.short_host_name.clone()];
    if let Some(name) = config.fleet.local_name.as_deref().map(str::trim)
        && !name.is_empty()
    {
        local_names.push(name.to_owned());
    }
    let settings = live::LiveSettings {
        local_names,
        channel: config.updates.channel().ok().map(str::to_owned),
        apply_daemon: true,
    };
    let program = live::ProcessHostUpdater::discover(home);
    let dispatch = Arc::new(
        live::DaemonDispatch::durable(composer.daemon(), clock.clone(), &dir)
            .map_err(unreadable)?,
    );
    let ports = live::LivePorts {
        dispatch: dispatch.clone(),
        updater: Arc::new(live::ProcessHostUpdater::new(
            runtime.runner.clone(),
            program.clone(),
        )),
        releases: Arc::new(
            live::StagedReleaseLocator::under(home)
                .with_verifier(runtime.manifest_verifier.clone()),
        ),
        quarantines: quarantines.clone(),
        clock,
        activation: Arc::new(live::ProcessActivationLauncher::new(runtime.runner.clone())),
        program,
        state_dir: Some(dir),
    };
    let executor = live::LiveConvergenceExecutor::new(settings, ports).map_err(unreadable)?;
    executor.attach_wake_lookup(dispatch);
    executor.attach_pressure_gate(Arc::new(HostPressureGate::new(
        runtime.pressure_source.clone(),
        DEFAULT_MIN_AVAILABLE_MIB,
    )));
    Ok(ConvergenceHooks {
        quarantines,
        executor: Arc::new(executor),
        state,
    })
}

/// [`register`] with optional injected convergence hooks; none composes [`default_hooks`].
/// Answers the hooks it registered, whose deferred targets the daemon's reconnect watcher
/// replays ([`crate::convergence::reconnect::run`]).
pub fn register_with_hooks(
    composer: &mut Composer,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    follow: bool,
    hooks: Option<ConvergenceHooks>,
    runtime: &HostRuntime,
) -> Result<ConvergenceHooks, UpdatesError> {
    let settings = settings(config, &runtime.current_version, runtime.daemon_api, follow)?;
    let manifest_url = config
        .updates
        .manifest_url()
        .map_err(|e| UpdatesError::Config {
            reason: e.reason,
            message: e.message,
        })?
        .map(str::to_owned);
    let source: Arc<dyn UpdateSource> =
        Arc::new(LocalSource::under(home, manifest_url, Arc::new(HttpFetch)));
    let hooks = match hooks {
        Some(hooks) => hooks,
        None => default_hooks(composer, config, home, clock.clone(), runtime)?,
    };
    register_with_convergence(
        composer,
        settings,
        source,
        home,
        clock,
        hooks.quarantines.clone(),
        hooks.executor.clone(),
        hooks.state.clone(),
        runtime.short_host_name.clone(),
    )?;
    Ok(hooks)
}

/// [`register`] with the source the tests inject.
pub fn register_with(
    composer: &mut Composer,
    settings: Settings,
    source: Arc<dyn UpdateSource>,
    clock: Arc<dyn Clock>,
) -> Result<(), UpdatesError> {
    register_with_convergence(
        composer,
        settings,
        source,
        Path::new("/tmp"),
        clock,
        Arc::new(QuarantineStore::new()),
        Arc::new(crate::convergence::DefaultConvergenceExecutor::default()),
        Arc::new(crate::convergence::ConvergenceState::new()),
        "local".to_owned(),
    )
}

/// [`register`] with injected source, home, quarantine store, convergence executor, and state.
#[allow(clippy::too_many_arguments)]
pub fn register_with_convergence(
    composer: &mut Composer,
    settings: Settings,
    source: Arc<dyn UpdateSource>,
    home: &Path,
    clock: Arc<dyn Clock>,
    quarantines: Arc<QuarantineStore>,
    executor: Arc<dyn crate::convergence::ConvergenceExecutor>,
    convergence_state: Arc<crate::convergence::ConvergenceState>,
    local_host: String,
) -> Result<(), UpdatesError> {
    let bad = |e: &dyn std::fmt::Display| UpdatesError::Failed(format!("the updates View: {e}"));
    let store = Arc::new(ClientPresenceStore::new(settings.daemon_api));
    let check_name = CapabilityName::new(CHECK).map_err(|e| bad(&e))?;
    let register_name = CapabilityName::new(REGISTER).map_err(|e| bad(&e))?;
    let reload_name = CapabilityName::new(RELOAD).map_err(|e| bad(&e))?;
    let interval = settings.interval.unwrap_or(check::DEFAULT_INTERVAL);

    let mut decl = CapabilityDecl::new(
        check_name.clone(),
        SchemaDoc::parse(check::INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(check::Check {
            source,
            store: store.clone(),
            quarantines: quarantines.clone(),
            clock: clock.clone(),
            channel: settings.channel,
            current_version: settings.current_version.clone(),
            daemon: Some(composer.daemon()),
        })),
        sw_core::DAEMON_PROVIDER,
    )
    .recurring(Recurrence {
        interval,
        jitter: SignedDuration::from_secs(60),
        while_failing: None,
        source: Arc::new(|_| Ok(SOURCE.to_owned())),
        budget: SourceBudget {
            capacity: 4,
            refill: Rate {
                tokens_per_hour: 2.0 * 3600.0 / interval.as_secs_f64().max(60.0),
            },
        },
    });
    decl.timeout = SignedDuration::from_secs(60);
    decl.describe = check_describe();
    decl.publishes = vec![VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);

    let mut decl = CapabilityDecl::new(
        register_name,
        SchemaDoc::parse(presence::REGISTER_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(presence::Register {
            store: store.clone(),
            clock: clock.clone(),
        })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(10);
    decl.describe = register_describe();
    decl.publishes = vec![VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);

    let mut decl = CapabilityDecl::new(
        reload_name,
        SchemaDoc::parse(presence::RELOAD_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(RELOAD_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(presence::Reload {
            store: store.clone(),
            clock: clock.clone(),
        })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(10);
    decl.describe = reload_describe();
    decl.publishes = vec![VIEW.into(), "notifications".into(), "operation".into()];
    composer.daemon_capability(decl);

    gc::register(composer, home, clock.clone())?;
    quarantine::register(composer, quarantines.clone(), clock.clone())?;
    snooze::register(composer, clock.clone())?;

    composer.fold(view()?);
    composer.notify(presence::reload_requested());
    crate::convergence::register_with(
        composer,
        quarantines,
        store,
        clock,
        executor,
        convergence_state,
        local_host,
    )?;

    if settings.follow && settings.interval.is_some() {
        composer.follow(StartRead {
            name: SOURCE.into(),
            capability: check_name,
            arguments: json!({}),
        });
    }
    Ok(())
}
