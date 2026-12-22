//! One run of `forged`: the version, the registry, the install check, or the daemon's
//! lifetime, from the socket to the exit.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use serde_json::json;
use sw_compute::{
    Clock, Deps, Factory, Instance, InstanceConfig, InstanceId, InstanceRegistry, ProviderKind,
    SystemClock,
};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, Composition, Daemon, DriverConfig, Exit};
use sw_federation::{Endpoint, Federation, Incoming};
use sw_kernel::{KernelConfig, RngIds};
use sw_transport::{Owner, Transport};

use crate::config::{self, Config};
use crate::flags::Flags;
use crate::{SwdError, activation, http, listen, process, stamp};

mod bootstrap;
mod bundles;
mod catalogue;
mod devices;
mod devices_agent;
mod devices_screen;
mod offload_artifacts;
pub mod peer_transfer;
mod policy;
mod preview;
mod startup_intents;
mod workspace;

pub use bootstrap::Paths;
use bootstrap::{
    Tailnet, build_runtime, check_store_row, composition_error, compute_allowance_policy,
    install_logging, join_driver, machine_durability_options, out, owner_principal, place_export,
    protocol, rebuild_catalogue, registry_rows, spawn_memory_monitor,
};

/// What a binary adds to the composition: the harness adds the fake kind, its clock and its
/// control socket. Both binaries compose the configured instances and every family the same
/// way.
pub trait Extras {
    /// The command name `--version` reports.
    fn command(&self) -> &'static str;

    /// The socket owner's journal identity. Scripted evals use a fixture identity.
    fn owner_principal(&self) -> Result<sw_kernel::Principal, SwdError> {
        owner_principal()
    }

    /// The daemon's clock.
    fn clock(&self, flags: &Flags) -> Result<Arc<dyn Clock>, SwdError> {
        let _ = flags;
        Ok(Arc::new(SystemClock))
    }

    /// Provider kinds beyond the shipped ones; one named as a shipped kind replaces it.
    fn kinds(&self) -> Result<Vec<Factory>, SwdError> {
        Ok(Vec::new())
    }

    /// A kind's factory as the composition registers it, compiled in or a provider bundle's
    /// with its `session`: the harness wraps the kinds its kill gates reach, whichever form
    /// they take. The shipped daemon registers each as it is.
    fn factory(&self, factory: Factory, session: Option<&sw_bundle::Session>) -> Factory {
        let _ = session;
        factory
    }

    /// Sees each instance the configuration built, before the families register over it,
    /// and may register what the binary adds for it, such as the harness's raw output.
    fn configured(&self, instance: &Instance, composer: &mut Composer) {
        let _ = (instance, composer);
    }

    /// The lifecycle program the machines family runs for `instance`, given `composed`, the
    /// one the composition gives it: the harness gives its fakes a simulation, and wraps the
    /// composed program in the live kill gate's death.
    fn program(
        &self,
        instance: &Instance,
        composed: Option<sw_family_machines::Program>,
    ) -> Option<sw_family_machines::Program> {
        let _ = instance;
        composed
    }

    /// The checkout the workspace family reaches on `instance` instead of running git, which
    /// the harness gives its fakes. The shipped daemon gives none.
    fn checkout(&self, instance: &Instance) -> Option<Arc<dyn sw_family_workspace::Checkout>> {
        let _ = instance;
        None
    }

    /// Registers what the binary adds beside the families, such as the harness's fake
    /// source of pipelines and its rule.
    fn register(&self, composer: &mut Composer) -> Result<(), SwdError> {
        let _ = composer;
        Ok(())
    }

    /// Whether the daemon checks every account with its service at each start and on its
    /// schedule. The harness says no, so a gate never reaches a real service or a person's
    /// tokens.
    fn observe_accounts_at_start(&self) -> bool {
        true
    }

    /// Whether the daemon follows the recurring read of the AWS session, given whether the
    /// configuration names a profile.
    fn follow_aws_session(&self, configured: bool) -> bool {
        let _ = configured;
        true
    }

    /// Optional pipeline row override injected by the harness's `/pipelines` control route.
    fn pipeline_override(&self) -> Option<crate::pipelines::PipelineOverride> {
        None
    }

    /// Called on clean daemon exit (`Exit::GaveWay` / `Exit::Stopped`) before returning.
    fn on_exit(&self, _exit: &Exit) {}

    /// Whether the daemon follows the recurring reads of the work VPN gateway and its
    /// checklist, given whether the configuration names `vpn.placement`. The harness follows
    /// them only when it does, so a gate never reaches a real gateway.
    fn follow_vpn(&self, configured: bool) -> bool {
        let _ = configured;
        true
    }

    /// Whether the daemon follows the recurring refresh of the host's Git mirrors. The
    /// harness says no, so a gate never reaches GitLab.
    fn follow_mirrors(&self) -> bool {
        true
    }

    /// Whether the daemon serves the machine web proxy on the host's loopback ports. The
    /// harness says no, so a gate never binds a port a person's machines use.
    fn serve_web_proxy(&self) -> bool {
        true
    }

    /// Whether the daemon composes the work VPN family. The harness leaves it out of a world
    /// that has none, as the evaluation's are.
    fn vpn_family(&self) -> bool {
        true
    }

    /// The process runner handed to providers and families. Tests override to fake external tools.
    fn process_runner(&self) -> Arc<dyn sw_compute::ProcessRunner> {
        Arc::new(process::Runner)
    }

    /// Guest upgrade options; tests override target version or evidence path.
    fn guest_upgrade_options(
        &self,
        defaults: sw_family_machines::GuestUpgradeOptions,
    ) -> sw_family_machines::GuestUpgradeOptions {
        defaults
    }

    /// Stage 7 convergence hooks; tests inject executor, quarantine store, and state.
    fn convergence_hooks(&self) -> Option<crate::updates::ConvergenceHooks> {
        None
    }

    /// The private control socket's routes, for the harness.
    fn control(&self, daemon: &Daemon, clock: &Arc<dyn Clock>) -> Option<axum::Router> {
        let _ = (daemon, clock);
        None
    }

    /// Bundles compiled into this binary besides the built-in one: the harness's test
    /// bundles. The shipped daemon compiles none.
    fn bundles(&self) -> Vec<sw_extensions::Compiled> {
        Vec::new()
    }

    /// Sees the extensions the composition registered, for the harness's control routes.
    fn extensions(&self, extensions: &sw_extensions::Extensions) {
        let _ = extensions;
    }

    /// The kernel's fault hook, which only the harness arms.
    #[cfg(feature = "harness")]
    fn faults(&self) -> sw_kernel::faults::Faults {
        sw_kernel::faults::Faults::default()
    }

    /// Where the host's `tailscaled` answers its LocalAPI, for `--tailnet`. The harness
    /// hands the fake LocalAPI its gate serves.
    fn localapi(&self, flags: &Flags) -> Endpoint {
        let _ = flags;
        Endpoint::discover().unwrap_or_else(|error| {
            tracing::warn!(%error, "tailnet: no LocalAPI found; the listener waits for one");
            Endpoint::Socket(sw_federation::localapi::LINUX_SOCKETS[0].into())
        })
    }

    /// The gate every peer request passes first: the harness holds the peer routes through
    /// it from its control socket. The shipped daemon has none.
    fn peer_gate(&self) -> Option<sw_federation::PeerGate> {
        None
    }

    /// Certificates the peer client trusts beside the system's, as PEM. The harness trusts
    /// its fake tailnet's.
    fn peer_roots(&self, flags: &Flags) -> Result<Vec<u8>, SwdError> {
        let _ = flags;
        Ok(Vec::new())
    }
}

/// The shipped daemon.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shipped;

impl Extras for Shipped {
    fn command(&self) -> &'static str {
        "swd"
    }
}

/// What [`compose`] builds: the composition, the extensions it registered, the federation,
/// and brokered access when access.yaml names a destination.
#[derive(Debug)]
pub struct Composed {
    pub composition: Composition,
    extensions: Option<sw_extensions::Extensions>,
    pub federation: Arc<Federation>,
    pub brokered: Option<Arc<crate::access::Brokered>>,
    terminals: Arc<crate::terminal::TerminalHub>,
    forwards: Arc<crate::forward::TcpForwarder>,
    preview_urls: Arc<dyn sw_transport::PreviewUrls>,
    device_seats: Arc<devices::Coordinator>,
    offload_artifacts: Arc<dyn sw_compute::OffloadArtifactStore>,
    web_proxy: Arc<crate::web_proxy::WebProxy>,
    pub fast: Option<Arc<dyn sw_transport::FastReads>>,
    pressure: Arc<crate::host_pressure::HostPressureTracker>,
    pub(crate) startup_intents: Option<startup_intents::StartupIntents>,
    pub allowed_contexts: sw_transport::AllowedContexts,
    /// The convergence hooks, whose deferred targets the lifetime replays on reconnect.
    pub convergence: crate::updates::ConvergenceHooks,
    /// Restores the VPN and sharing a person left on, run by the lifetime.
    vpn_keeper: Option<crate::vpn_keeper::Keeper>,
}

/// Composes `forged` without joining a tailnet (for offline/integration tests).
pub fn compose_offline(
    extras: &dyn Extras,
    clock: &Arc<dyn Clock>,
    config: &Config,
    paths: &Paths,
    running: crate::readiness::Running,
) -> Result<Composed, SwdError> {
    compose(extras, clock, config, paths, running, Tailnet::off())
}

fn compose(
    extras: &dyn Extras,
    clock: &Arc<dyn Clock>,
    config: &Config,
    paths: &Paths,
    running: crate::readiness::Running,
    tailnet: Tailnet,
) -> Result<Composed, SwdError> {
    let config_path = paths.config.as_path();
    let bundle_setup = bundles::prepare(paths, config);
    let mut registry = InstanceRegistry::new();
    // A kind the binary adds under a shipped kind's name stands in for it, as the harness's
    // fake answers as `apple` in an evaluation's world.
    let added = extras.kinds()?;
    bundles::validate_and_bind_provider_contexts(&bundle_setup, config, &added)?;
    let replaced = |kind: &str| added.iter().any(|a| a.kind.as_str() == kind);
    // Two kinds are compiled in. Every other kind is an installed provider bundle's, which
    // runs as a process (K2).
    let shipped = [
        crate::machine_host::firecracker_factory().map_err(composition_error)?,
        sw_provider_apple::factory().map_err(composition_error)?,
    ];
    for factory in shipped {
        if !replaced(factory.kind.as_str()) {
            registry
                .register(extras.factory(factory, None))
                .map_err(composition_error)?;
        }
    }
    let firecracker = !replaced(sw_provider_firecracker::KIND);
    let apple = !replaced(sw_provider_apple::KIND);
    // The kinds whose machines host managed guests: the shipped Firecracker and Apple kinds,
    // which run the managed guest stack and companion, and every kind the binary adds, as the
    // harness's fake stands in for one. These are the kinds that filled `Guest` before K1's
    // phase 4. A provider bundle's kind hosts none until the guest stack is provisioned over the verbs.
    let guest_kinds: std::collections::BTreeSet<String> =
        [sw_provider_firecracker::KIND, sw_provider_apple::KIND]
            .into_iter()
            .map(str::to_owned)
            .chain(added.iter().map(|a| a.kind.as_str().to_owned()))
            .collect();
    for factory in added {
        registry.register(factory).map_err(composition_error)?;
    }
    // A bundle's kind named as a kind this build already has stops the composition with
    // both named: one kind has one form.
    bundles::register_providers(&mut registry, &bundle_setup, config, extras)?;
    let runner = extras.process_runner();
    let mirror_runner = runner.clone();
    let deps = Deps {
        clock: clock.clone(),
        process: Some(runner.clone()),
        http: Some(Arc::new(http::UnixClient)),
        secrets: None,
    };
    let mut composer = Composer::new();
    // The instances whose machines the machines family measures idle with its busy probe:
    // the Firecracker kind's, which measured the same way itself before K1's phase 4.
    let mut idle_probe = std::collections::BTreeSet::new();
    let mut managed_guests = std::collections::BTreeSet::new();
    let mut programs = BTreeMap::new();
    let mut profiles = BTreeMap::new();
    let mut checkouts = BTreeMap::new();
    let mut instances = Vec::new();
    for spec in &config.instances {
        // An instance of a kind this build does not know, such as the harness's fake in a
        // home the shipped binary reads for its install check, is skipped and named, as a
        // configuration key another build wrote is.
        if !registry.factories().any(|f| f.kind.as_str() == spec.kind) {
            tracing::warn!(instance = %spec.id, kind = %spec.kind, "SW_CONFIG_KIND_UNKNOWN: this build has no factory for the kind; the instance is skipped");
            continue;
        }
        let mut configuration = if spec.configuration.is_null() {
            json!({})
        } else {
            spec.configuration.clone()
        };
        if firecracker
            && spec.kind == sw_provider_firecracker::KIND
            && let Some(members) = configuration.as_object_mut()
        {
            members
                .entry("config")
                .or_insert_with(|| json!(config_path.display().to_string()));
            idle_probe.insert(InstanceId::new(spec.id.clone()).map_err(composition_error)?);
        }
        // The Apple kind's guests run commands as the host's user and default to ubuntu:24.04
        // when no explicit image is configured.
        crate::machine_host::inject_apple_defaults(apple, spec, &paths.home, &mut configuration);
        if guest_kinds.contains(&spec.kind) {
            managed_guests.insert(InstanceId::new(spec.id.clone()).map_err(composition_error)?);
        }
        let id = InstanceId::new(spec.id.clone()).map_err(composition_error)?;
        let kind = ProviderKind::new(spec.kind.clone()).map_err(composition_error)?;
        // The configuration Generation a placement plan pins, of the whole configuration the
        // instance was given.
        let configured = json!({"id": id, "kind": kind, "configuration": configuration});
        crate::machine_host::inject_fc_meta(firecracker, spec, &paths.state, &mut configuration);
        // Shipped Firecracker and Apple instances run staged guest provisioning directly over
        // their compute verbs through GuestProfile (provisioning-on-verbs.md, phase P2).
        let profile = ((firecracker && spec.kind == sw_provider_firecracker::KIND)
            || (apple && spec.kind == sw_provider_apple::KIND))
            .then(|| {
                crate::machine_host::guest_profile_for_config(
                    &spec.kind,
                    &mut configuration,
                    &paths.home,
                    config_path,
                    config,
                    runner.clone(),
                    clock.clone(),
                )
            })
            .flatten();
        let built = InstanceConfig {
            id,
            kind,
            configuration,
        };
        let mut instance = registry
            .configure(&built, &deps)
            .map_err(|e| SwdError::Config {
                reason: "SW_CONFIG_VALIDATION_FAILED",
                message: e.to_string(),
            })?
            .clone();
        // The owner's placement terms, which the kind never reads.
        instance.configuration = Some(
            sw_digest::digest::<sw_digest::Payload>(&configured.to_string())
                .map_err(composition_error)?
                .to_string(),
        );
        instance.placement = config::placement_terms_for(spec);
        if let Some(program) = extras.program(&instance, None) {
            programs.insert(instance.id.clone(), program);
        } else if let Some(profile) = profile {
            profiles.insert(instance.id.clone(), profile);
        }
        if let Some(checkout) = extras.checkout(&instance) {
            checkouts.insert(instance.id.clone(), checkout);
        }
        extras.configured(&instance, &mut composer);
        instances.push(instance);
    }
    // Brokered access (track D's D2): access.yaml beside forge.yaml names the destinations.
    // With none, the family registers and no machine is given a channel.
    let (access_file, destinations) = crate::access::load(config_path)?;
    let brokering = !destinations.is_empty();
    // A bundle that names destinations reaches them through the broker too (K3): its
    // module's start grants each one, and its process's socket opens in its private
    // directory. Its machines take no channel unless access.yaml names a destination.
    let bundle_destinations = bundle_setup.bundle_destinations;
    let scoped_secrets = crate::secrets::register_and_scope(
        &mut composer,
        config,
        paths,
        runner.clone(),
        clock.clone(),
    )?;
    let reading_access = clock.clone();
    let access = Arc::new(sw_family_access::Access::new(
        destinations,
        scoped_secrets.clone(),
        Arc::new(move || reading_access.now()),
    ));
    crate::contexts::bind_access_contexts(&access, config);
    let brokered = (brokering || bundle_destinations).then(|| {
        Arc::new(
            crate::access::Brokered::new(access.clone(), &access_file, &paths.state, clock.clone())
                .with_contexts(config.contexts.clone()),
        )
    });
    let terminals = Arc::new(crate::terminal::TerminalHub::new());
    let forwards = Arc::new(crate::forward::TcpForwarder::new(clock.clone()));
    let settings = workspace::machine_settings(
        config,
        managed_guests.clone(),
        idle_probe,
        programs,
        profiles,
        brokered.as_ref(),
        brokering,
        terminals.clone(),
        forwards.clone(),
        runner.clone(),
    )?;
    let machine_ctx = crate::contexts::machine_context_options(config_path, config);
    let guest_upgrade =
        extras.guest_upgrade_options(crate::contexts::machine_guest_upgrade_options());
    // What each instance serves, for placement and the `providers` View: the machines
    // family's capabilities on it. A kind lists none. The workspace family's run on a
    // workspace, not on an instance's machines, and no instance ever listed them.
    let pressure = crate::host_pressure::wire(&mut composer, config, clock, &mut instances);
    crate::output::GuestOutputReader::register(&mut composer, &instances);
    for mut instance in instances {
        instance.capabilities = sw_family_machines::offered_with_guest_upgrade(
            &instance,
            &settings,
            &machine_ctx,
            &guest_upgrade,
        );
        composer.instance(instance);
    }
    let daily_spend = Arc::new(sw_compute::DailySpendTracker::open_durable(
        Some(paths.state.join("daily-spend.json")),
        |path, bytes| {
            let _ = sw_store::durable::replace(path, bytes);
        },
    ));
    let preview_slot = Arc::new(sw_family_machines::PreviewUrlSlot::new());
    let (durability, startup_intents_slot) =
        machine_durability_options(paths, config, clock, &preview_slot, &daily_spend)?;
    sw_family_machines::register_with_guest_upgrade(
        &mut composer,
        &settings,
        &machine_ctx,
        &guest_upgrade,
        &durability,
    )
    .map_err(composition_error)?;
    let accounts = crate::accounts::family(
        config,
        &paths.config,
        &paths.home,
        clock.clone(),
        runner.clone(),
    )?;
    let has_aws_profile = accounts.reach.aws.profile.is_some();
    sw_family_accounts::register(
        &mut composer,
        sw_family_accounts::Settings {
            observe_accounts_at_start: extras.observe_accounts_at_start(),
            follow_aws_session: extras.follow_aws_session(has_aws_profile),
        },
        accounts,
    )
    .map_err(composition_error)?;
    sw_family_access::register(
        &mut composer,
        sw_family_access::Settings {
            follow: brokered.is_some(),
        },
        access,
    )
    .map_err(composition_error)?;
    crate::contexts::allow_scoped_bundle_principals(&mut composer)?;
    // Pools of warm machines (track D's D3): pools.yaml beside forge.yaml names them.
    let instance_ids: Vec<_> = config.instances.iter().map(|s| s.id.clone()).collect();
    let pools = crate::pools::load(config_path, &instance_ids)?;
    sw_family_pools::register(
        &mut composer,
        sw_family_pools::Settings {
            follow: !pools.is_empty(),
            pools: pools.clone(),
        },
    )
    .map_err(composition_error)?;
    // After the machines family, which folds the readiness View the vpn checklist updates.
    let vpn_keeper = if extras.vpn_family() {
        crate::vpn::register(
            &mut composer,
            config,
            config_path,
            &paths.home,
            clock.clone(),
            runner,
            Some(scoped_secrets.clone()),
            Some(bundle_setup.roles.clone()),
            |c| extras.follow_vpn(c),
        )?
    } else {
        None
    };
    crate::pipelines::register(
        &mut composer,
        config,
        bundle_setup.roles.clone(),
        true,
        extras.pipeline_override(),
    )?;
    let claim_types = sw_claims::ClaimTypeRegistry::new();
    let workspaces = workspace::Workspaces {
        managed_guests,
        checkouts,
        claim_types: claim_types.clone(),
        follow_git: extras.follow_mirrors(),
        secrets: Some(scoped_secrets),
    };
    let fast = workspace::register(&mut composer, config, workspaces)?;
    let crate::host_services::HostServices {
        web_proxy,
        ticket_snapshots,
        allowed_contexts,
        convergence,
    } = crate::host_services::register(
        &mut composer,
        mirror_runner,
        clock.clone(),
        paths,
        config,
        extras,
        bundle_setup.roles.clone(),
    )?;
    // Last of the families, so the reads the others follow at each start are submitted in
    // the order they were before it: the QA family's versions read takes its applications
    // from the status read's View, and their order within a step is the Operations' IDs'.
    let offload_artifacts = offload_artifacts::open_and_register_compute(
        &mut composer,
        &paths.state,
        clock.clone(),
        config,
        compute_allowance_policy(config.placement.allowance.as_ref()),
        daily_spend,
    )
    .map_err(composition_error)?;
    sw_family_claims::register(&mut composer, claim_types.clone(), ticket_snapshots)
        .map_err(composition_error)?;
    crate::network_work::register(
        &mut composer,
        config,
        claim_types.clone(),
        bundle_setup.roles.clone(),
        &paths.state,
    )?;
    let federation = Arc::new(Federation::new(
        composer.daemon(),
        tailnet.node,
        tailnet.listener.clone(),
        tailnet.replicas,
        // The catalogue Views, which a replica folds whether or not this daemon runs machines.
        catalogue::views()?,
    ));
    crate::convergence::peer_release::attach(&convergence, &federation, paths, config);
    forwards.attach_peer_dialer(federation.clone());
    web_proxy.attach_peer_dialer(Arc::new(crate::web_proxy::FederationPeerDialer(
        federation.clone(),
    )));
    web_proxy.attach_cloud_resolver(Arc::new(crate::web_proxy::PreviewCloudResolver {
        slot: preview_slot.clone(),
        daemon: composer.daemon(),
        clock: clock.clone(),
    }));
    web_proxy.attach_wake_controller(Arc::new(crate::web_proxy::DaemonWakeController {
        daemon: composer.daemon(),
    }));
    let preview_urls = preview::adapter(preview_slot, federation.clone(), web_proxy.clone());
    let device_seats = devices::adapter(federation.clone(), &paths.state, clock.clone());
    peer_transfer::attach(&federation, &composer, &offload_artifacts, clock);
    sw_federation::register(&mut composer, &federation).map_err(composition_error)?;
    crate::readiness::register(
        &mut composer,
        running,
        tailnet.listener,
        crate::readiness::Installed::under(&paths.home),
        crate::readiness::Store {
            path: paths.store.clone(),
            gauge: crate::space::cached_gauge(),
        },
        brokered.as_ref().map(|b| b.health.clone()),
        Some(web_proxy.clone()).filter(|p| p.serving()),
    )?;
    // The extensions register last: they add no read a start submits, and a composition
    // with no bundle installed or compiled in registers nothing.
    let extensions = bundles::register_extensions(
        &mut composer,
        bundles::ExtensionInputs {
            paths,
            config,
            clock,
            setup: bundle_setup,
            compiled: extras.bundles(),
            brokered: brokered.clone(),
            claim_types,
        },
    )?;
    if let Some(extensions) = &extensions {
        extras.extensions(extensions);
    }
    crate::notify::register(&mut composer)?;
    // What each family's reasons name as the next action when the site said none, and
    // which of them hold until the call changes.
    for hints in crate::hints::lists(extras.vpn_family()) {
        composer.hints(hints);
    }
    composer.classes(sw_family_machines::CLASSES);
    composer.classes(sw_family_access::CLASSES);
    composer.classes(sw_family_claims::CLASSES);
    composer.classes(sw_family_ingress::CLASSES);
    composer.classes(sw_family_pools::CLASSES);
    extras.register(&mut composer)?;
    crate::context_guards::enforce_capability_context_boundaries(&mut composer, config, &pools);
    composer.approvals(Arc::new(crate::approvals::FileApprovals::new(
        crate::approvals::path(config_path),
    )));
    Ok(Composed {
        composition: composer.compose(1).map_err(composition_error)?,
        extensions,
        federation,
        brokered,
        terminals,
        forwards,
        preview_urls,
        device_seats,
        offload_artifacts,
        web_proxy,
        fast,
        pressure,
        startup_intents: startup_intents::snapshot(startup_intents_slot.get().cloned())?,
        allowed_contexts,
        convergence,
        vpn_keeper,
    })
}

/// Runs `forged` with `flags` and answers the exit.
pub fn run(flags: &Flags, extras: &dyn Extras) -> Result<Exit, SwdError> {
    if flags.version {
        out(&stamp::version(extras.command(), activation::ACTIVATION))?;
        return Ok(Exit::Stopped);
    }
    let clock = extras.clock(flags)?;
    let paths = Paths::of(flags)?;
    if let Some(export) = &flags.restore_from {
        place_export(export, &paths.store)?;
    }
    let config: Config = bootstrap::load_config(&paths.config, !flags.print_registry)?;
    let running = crate::readiness::Running {
        activated: false,
        schedules: !flags.no_schedules,
    };
    if flags.print_registry || flags.check_store {
        // `--print-registry` emits the daemon's complete built-in capability catalog for
        // generated client names and agent skills regardless of whether the host has a
        // VPN configured in its local forge.yaml.
        let mut effective = config.clone();
        if flags.print_registry && effective.vpn.mode.is_none() && effective.vpn.placement.is_none()
        {
            effective.vpn.mode = Some("managed".into());
        }
        let Composed { composition, .. } =
            compose(extras, &clock, &effective, &paths, running, Tailnet::off())?;
        if flags.print_registry {
            out(&registry_rows(&composition)?)?;
            return Ok(Exit::Stopped);
        }
        out(&check_store_row(&paths.store, &composition.registry)?)?;
        return Ok(Exit::Stopped);
    }
    // A catalogue rebuild runs while the daemon is stopped, since it takes the store's lock:
    // it serves no socket and reaches the authorities through the host's tailscaled.
    let rebuilding = flags.rebuild_catalogue;
    let mut bound_here = false;
    let activated = if rebuilding {
        None
    } else {
        activation::activated()?
    };
    let running = crate::readiness::Running {
        activated: activated.is_some(),
        ..running
    };
    let listener = match activated {
        _ if rebuilding => None,
        Some(listener) => Some(listener),
        None if flags.foreground => {
            bound_here = true;
            Some(listen::bind(&paths.socket)?)
        }
        None => {
            return Err(SwdError::Activation(
                "forged is started by the init system through its socket: run sw daemon install, or forged --foreground to serve the socket from this process".into(),
            ));
        }
    };
    std::fs::create_dir_all(&paths.state)
        .and_then(|()| {
            std::fs::set_permissions(&paths.state, std::fs::Permissions::from_mode(0o700))
        })
        .map_err(|e| SwdError::Failed(format!("{}: {e}", paths.state.display())))?;
    let log = install_logging(&paths.state, clock.clone())?;
    for skipped in &config.skipped {
        tracing::warn!(key = %skipped.key, "{}", skipped.report(&stamp::build()));
    }
    let generation = config::generation(&paths.state, &config.digest)?;
    tracing::info!(build = %stamp::build(), socket = %paths.socket.display(), store = %paths.store.display(), log = %log.display(), configuration = generation, "daemon.start");
    let runtime = build_runtime()?;
    // Under --tailnet the listener follows the host's tailscaled from the start, so the
    // peer routes serve once the node runs, whether or not it runs yet.
    let (tailnet_stop, tailnet_stopped) = tokio::sync::watch::channel(false);
    let (tailnet, incoming) = if flags.tailnet || rebuilding {
        let (tailnet, incoming) = Tailnet::join(
            extras,
            flags,
            &config,
            &paths,
            &runtime,
            tailnet_stopped.clone(),
        )?;
        (tailnet, (!rebuilding).then_some(incoming))
    } else {
        (Tailnet::off(), None)
    };
    let Composed {
        composition,
        extensions,
        federation,
        brokered,
        terminals,
        forwards,
        preview_urls,
        device_seats,
        offload_artifacts,
        web_proxy,
        fast,
        pressure,
        startup_intents,
        allowed_contexts,
        convergence,
        vpn_keeper,
    } = compose(extras, &clock, &config, &paths, running, tailnet)?;
    // A daemon that runs bundles pins the built-in bundle's Generation on every Operation
    // of a registered capability; one that runs none keeps its tuple as it was.
    let builtin = composition
        .bundles
        .is_some()
        .then(|| sw_extensions::builtin(&composition.registry, &stamp::build()))
        .transpose()
        .map_err(composition_error)?;
    // A copy of another daemon's store starts as a new incarnation that writes nothing
    // until a person establishes its ownership; every other start continues the store's.
    let enter = if flags.restore || flags.restore_from.is_some() {
        driver::restore
    } else {
        driver::open
    };
    let started = enter(
        &composition,
        Open {
            path: &paths.store,
            policy: policy::load(&paths.config)?,
            kernel: KernelConfig {
                build: stamp::build(),
                protocol: protocol(),
                configuration: Some(generation),
                contract: Some(sw_contract::CONTRACT_VERSION),
                // The heartbeat and the compaction, unless the host runs no schedules.
                own: if flags.no_schedules {
                    sw_kernel::OwnSchedules::default()
                } else {
                    sw_kernel::OwnSchedules::ALL
                },
                bundles: composition.bundles.clone(),
                builtin,
                // The transport serves the daemon View beside the kernel's (`app` below).
                served_beside: sw_transport::VIEWS.iter().map(|&v| v.to_owned()).collect(),
                // Below the floor nothing new is admitted, before the store wedges.
                headroom: Some(crate::space::gauge()),
                flight_recorder: Some(crate::log::flight_recorder()),
                #[cfg(feature = "harness")]
                faults: extras.faults(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::from_system()),
            clock: clock.clone(),
            runtime: runtime.handle().clone(),
            driver: DriverConfig::default(),
        },
    )?;
    let Some(listener) = listener else {
        let exit = runtime.block_on(rebuild_catalogue(started, &federation))?;
        let _ = tailnet_stop.send(true);
        tracing::info!(exit = ?exit, "daemon.exit");
        return Ok(exit);
    };
    let owner = bootstrap::socket_owner(&paths, extras)?;
    let memory = crate::memory::MemoryMonitor::new(crate::memory::DEFAULT_SOFT_RSS_MIB << 20);
    let readiness = crate::readiness::live(&paths.store, &memory, &extensions, &started.daemon);
    let exit = runtime.block_on(lifetime(
        started,
        Serving {
            owner,
            listener,
            log,
            readiness,
            memory,
            brokered,
            terminals,
            forwards,
            preview_urls,
            device_seats,
            offload_artifacts,
            client_devices: bootstrap::client_devices(&paths, &clock)?,
            web_proxy,
            fast,
            pressure,
            startup_intents,
            allowed_contexts,
            convergence,
            vpn_keeper,
        },
        extras,
        &clock,
        flags,
        Peers {
            federation,
            incoming,
            stop: tailnet_stopped,
        },
        catalogue::Reads {
            at_start: &composition.at_start,
            schedules: (!flags.no_schedules).then_some(&composition.schedules[..]),
            schedule_contexts: &composition.schedule_contexts,
            extensions: extensions.as_ref(),
        },
    ))?;
    let _ = tailnet_stop.send(true);
    // A socket this process bound goes with it, so a client sees a daemon that stopped
    // rather than a socket nobody answers; one the init system passed stays the init
    // system's.
    if bound_here && let Err(error) = std::fs::remove_file(&paths.socket) {
        tracing::warn!(%error, socket = %paths.socket.display(), "the socket was not removed");
    }
    extras.on_exit(&exit);
    tracing::info!(exit = ?exit, "daemon.exit");
    Ok(exit)
}

/// The socket the daemon serves, the person it serves and the file it logs to, which its
/// daemon View names.
struct Serving {
    owner: Owner,
    listener: std::os::unix::net::UnixListener,
    log: std::path::PathBuf,
    /// What brings the readiness View to the moment of each read: the store's headroom.
    readiness: crate::readiness::Live,
    memory: crate::memory::MemoryMonitor,
    /// Brokered access, which answers `forge-broker` beside the socket, when access.yaml
    /// names a destination.
    brokered: Option<Arc<crate::access::Brokered>>,
    terminals: Arc<crate::terminal::TerminalHub>,
    forwards: Arc<crate::forward::TcpForwarder>,
    preview_urls: Arc<dyn sw_transport::PreviewUrls>,
    device_seats: Arc<devices::Coordinator>,
    offload_artifacts: Arc<dyn sw_compute::OffloadArtifactStore>,
    client_devices: Arc<sw_federation::ClientDeviceStore>,
    /// The machine web proxy, which the lifetime serves beside the driver.
    web_proxy: Arc<crate::web_proxy::WebProxy>,
    /// The workspace family's reads, served outside any Operation.
    fast: Option<Arc<dyn sw_transport::FastReads>>,
    pressure: Arc<crate::host_pressure::HostPressureTracker>,
    startup_intents: Option<startup_intents::StartupIntents>,
    allowed_contexts: sw_transport::AllowedContexts,
    convergence: crate::updates::ConvergenceHooks,
    vpn_keeper: Option<crate::vpn_keeper::Keeper>,
}

/// The federation and, under `--tailnet`, the connections its listener accepts.
struct Peers {
    federation: Arc<Federation>,
    incoming: Option<Incoming>,
    stop: tokio::sync::watch::Receiver<bool>,
}

/// The lifetime: serve the socket, and the control socket for the harness, until the driver
/// exits; a signal is the daemon's own give-way. Once the socket serves, the daemon submits
/// its start reads as itself, so every start, the empty store's first among them, reads every
/// instance's inventory.
async fn lifetime(
    started: Started,
    serving: Serving,
    extras: &dyn Extras,
    clock: &Arc<dyn Clock>,
    flags: &Flags,
    peers: Peers,
    reads: catalogue::Reads<'_>,
) -> Result<Exit, SwdError> {
    let Started {
        daemon,
        recovery,
        thread,
    } = started;
    tracing::info!(daemon = %recovery.daemon, epoch = recovery.epoch.get(), opened = ?recovery.opened, interrupted = recovery.interrupted.len(), headroom = %recovery.headroom, "daemon.opened");
    if let Some(transfer) = recovery.transfer {
        tracing::warn!(daemon = %recovery.daemon, %transfer, "daemon.restored: this daemon writes nothing until a person delivers kernel.daemon.establish.v1 to its transfer, with evidence that the daemon its store was copied from is stopped");
    }
    if !recovery.headroom.admits() {
        tracing::warn!(headroom = %recovery.headroom, "daemon.headroom: the store's volume is below its floor; nothing new is admitted until space is freed, and accepted work settles");
    }
    let listener = tokio::net::UnixListener::from_std(serving.listener)
        .map_err(|e| SwdError::Socket(e.to_string()))?;
    // The signal handlers, installed before either socket answers (F196).
    let watcher = crate::signals::give_way_on_signal(daemon.clone(), clock.clone());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut servers = tokio::task::JoinSet::new();
    let mut background = tokio::task::JoinSet::new();
    devices::retry_screen_cleanups(&mut background, &serving.device_seats, &stopped);
    background.spawn(crate::memory::return_freed_pages());
    spawn_memory_monitor(
        &mut background,
        serving.memory,
        daemon.clone(),
        clock.clone(),
        flags.no_schedules,
    );
    crate::host_pressure::spawn(
        &mut background,
        serving.pressure,
        &daemon,
        flags.no_schedules,
    );
    let shutdown = |mut stopped: tokio::sync::watch::Receiver<bool>| async move {
        let _ = stopped.wait_for(|s| *s).await;
    };
    bundles::spawn_control_server(
        &mut servers,
        extras.control(&daemon, clock),
        flags.control.as_deref(),
        stopped.clone(),
    )?;
    // The contract's socket serves only once the control socket is bound, so a client that
    // reaches the daemon also reaches its control socket.
    let transport = Transport::new(daemon.clone())
        .with_log(serving.log.clone())
        .with_fleet(peers.federation.clone())
        .with_readiness(Arc::new(serving.readiness))
        .with_terminals(serving.terminals)
        .with_forwards(serving.forwards)
        .with_preview_urls(serving.preview_urls)
        .with_device_seats(serving.device_seats)
        .with_offload_artifacts(serving.offload_artifacts)
        .with_client_devices(serving.client_devices.clone())
        .with_shared_allowed_contexts(serving.allowed_contexts);
    let app = sw_transport::app(
        workspace::serving(transport.clone(), serving.fast, &peers.federation),
        serving.owner.clone(),
    );
    // The peer routes and enrolled client devices on the tailnet listener, and the carriers.
    bootstrap::spawn_carriers(
        &mut background,
        &serving.log,
        bootstrap::TailnetServing {
            federation: peers.federation.clone(),
            incoming: peers.incoming,
            stop: peers.stop.clone(),
            gate: extras.peer_gate(),
            owner: serving.owner.principal.clone(),
            clock: clock.clone(),
        },
        serving.client_devices,
        transport,
        stopped.clone(),
    );
    servers.spawn(async move {
        if let Err(e) = sw_transport::serve(listener, app, shutdown(stopped)).await {
            tracing::warn!(error = %e, "the socket's server ended with an error");
        }
    });
    let signals = background.spawn(watcher);
    catalogue::submit_startup_reads(&daemon, &reads).await;
    // Brokered access loads the grants the log holds, starts forge-broker and follows the
    // machines View for the sockets it opens.
    if let Some(b) = serving.brokered {
        background.spawn(b.run(daemon.clone()));
    }
    // Wake-on-reconnect replays the targets fleet.converge.v1 deferred, as peers answer again,
    // and reconciles in-flight detached activations to publish verified PeerClaim v2 digests.
    background.spawn(crate::convergence::reconnect::run(
        serving.convergence,
        daemon.clone(),
        clock.clone(),
    ));
    if let Some(keeper) = serving.vpn_keeper {
        background.spawn(keeper.run(daemon.clone()));
    }
    bundles::restore_and_start(&daemon, reads.extensions).await;
    startup_intents::spawn(&mut background, serving.startup_intents, &daemon, recovery);
    // The web proxy serves until the driver exits, its tasks owned by this future.
    let exit = serving
        .web_proxy
        .serve_while(join_driver(thread))
        .await?
        .unwrap_or_else(|_| Exit::Failed("the driver thread panicked".into()));
    let _ = stop.send(true);
    signals.abort();
    crate::signals::drain_servers(&mut servers, clock).await;
    background.abort_all();
    while background.join_next().await.is_some() {}
    Ok(exit)
}

#[cfg(test)]
mod offered;

#[cfg(test)]
mod lifecycle_profile {
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn guest_profile_strips_config_override_and_builds_flow() {
        let clock: Arc<dyn sw_compute::Clock> = Arc::new(sw_compute::SystemClock);
        let runner: Arc<dyn sw_compute::ProcessRunner> = Arc::new(process::Runner);
        let mut configuration = json!({"socket": "/run/s.sock", "forge": "/opt/forge", "config": "/home/me/forge.yaml"});
        let profile = crate::machine_host::guest_profile(
            sw_provider_firecracker::KIND,
            &mut configuration,
            Path::new("/home/me"),
            Path::new("/default/forge.yaml"),
            runner.clone(),
            clock.clone(),
        )
        .expect("firecracker profile");
        assert_eq!(
            profile.flow,
            sw_family_machines::ProvisionFlow::SingleScript
        );
        assert_eq!(
            profile.base_refresh_program,
            Some(PathBuf::from("/opt/forge"))
        );
        assert_eq!(
            profile.config_path,
            Some(PathBuf::from("/home/me/forge.yaml"))
        );
        assert_eq!(
            configuration,
            json!({"socket": "/run/s.sock", "forge": "/opt/forge"})
        );
        let mut apple_cfg = json!({"user": "example"});
        let apple_profile = crate::machine_host::guest_profile(
            sw_provider_apple::KIND,
            &mut apple_cfg,
            Path::new("/Users/dev"),
            Path::new("/Users/dev/.config/somewhere/forge.yaml"),
            runner,
            clock,
        )
        .expect("apple profile");
        assert_eq!(
            apple_profile.flow,
            sw_family_machines::ProvisionFlow::PhasedSeed
        );
        assert_eq!(apple_profile.guest_user, "example");
    }
}

/// Every capability the harness's composition registers describes itself: a summary, one
/// example its input schema takes, and what each argument means (the agent-interface-cost
/// note's proposal 4). The composition is the shipped one's families over the fake kind.
#[cfg(all(test, feature = "harness"))]
mod descriptors {
    use super::*;

    const CONFIG: &str = "fleet:\n  local_name: gate\nvpn:\n  placement: remote\ninstances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n";

    #[test]
    fn every_capability_has_a_summary_an_example_its_schema_takes_and_its_arguments_described() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(&config_path, CONFIG).expect("the configuration");
        let config: Config = config::load(&config_path).expect("the configuration reads");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: dir.path().into(),
            config: config_path,
            control: None,
        };
        let extras = crate::harness::Harness::new(paths.store.clone(), &paths.config);
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let Composed { composition, .. } = compose(
            &extras,
            &clock,
            &config,
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: true,
            },
            Tailnet::off(),
        )
        .expect("the composition");
        let mut problems = Vec::new();
        let (mut described, mut without_example, mut without_prerequisites) = (0, 0, 0);
        for decl in composition
            .registry
            .decls()
            .filter(|d| !d.name.as_str().starts_with("kernel."))
        {
            described += 1;
            let d = &decl.describe;
            if d.summary.trim().is_empty() {
                problems.push(format!("{}: no summary", decl.name));
            }
            if d.use_when.is_none() {
                problems.push(format!("{}: no use_when", decl.name));
            }
            if d.prerequisites.is_empty() {
                without_prerequisites += 1;
            }
            match &d.example {
                None => {
                    without_example += 1;
                    problems.push(format!("{}: no example", decl.name));
                }
                Some(example) => {
                    if let Err(why) = decl.input.check(example) {
                        problems.push(format!(
                            "{}: its example fails its schema: {why}",
                            decl.name
                        ));
                    }
                }
            }
            let properties = decl
                .input
                .value()
                .get("properties")
                .and_then(serde_json::Value::as_object)
                .cloned()
                .unwrap_or_default();
            for name in properties.keys() {
                if !d.arguments.contains_key(name) {
                    problems.push(format!("{}: {name} is not described", decl.name));
                }
            }
            for name in d.arguments.keys() {
                if !properties.contains_key(name) {
                    problems.push(format!(
                        "{}: describes {name}, which its schema lacks",
                        decl.name
                    ));
                }
            }
        }
        eprintln!(
            "{described} capabilities described; {without_example} without an example, {without_prerequisites} without prerequisites"
        );
        assert!(described > 20, "{described}");
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

/// Every reason the daemon can answer a caller with names the next action
/// (notes/2026-11-08-next-action-audit.md): each reason any crate writes has a hint in the
/// composition's list, and every hint, listed or written where a refusal is raised, follows
/// the grammar `sw_kernel::next::check` holds it to, naming only capabilities this
/// composition registers, Views this daemon serves and commands the forge CLI has.
#[cfg(all(test, feature = "harness"))]
mod next_actions {
    use std::collections::BTreeSet;
    use std::path::Path;

    use sw_kernel::next::{Known, MAX_HINT_BYTES, check};

    use super::*;

    const CONFIG: &str = "fleet:\n  local_name: gate\nvpn:\n  placement: remote\ninstances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n";

    /// The forge commands a hint may name, each a top-level command of the Go CLI
    /// (`forge --help`); a hint names the person's command only where an agent cannot act.
    const COMMANDS: &[&str] = &[
        "admin",
        "agent",
        "aws",
        "compute",
        "config",
        "daemon",
        "fleet",
        "generations",
        "logs",
        "mcp",
        "offload",
        "operation",
        "ownership",
        "provider",
        "readiness",
        "secrets",
        "vpn",
    ];

    /// Names that look like reasons and are not: the sweep's kill, which no shipped build has,
    /// and the environment variables swd reads.
    const NOT_REASONS: &[&str] = &[
        "SW_KILLED",
        "SW_STATE_DIR",
        "SW_IROH_BIND_ADDR",
        "SW_IROH_ENABLE",
        "SW_IROH_RELAYS",
        "SW_IROH_RELAY_REGION",
        "SW_IROH_RELAY_TOKEN",
        "SW_RENDEZVOUS_ACCESS_KEY_ID",
        "SW_RENDEZVOUS_BEARER_TOKEN",
        "SW_RENDEZVOUS_BUCKET",
        "SW_RENDEZVOUS_CROSSOVER_BYTES",
        "SW_RENDEZVOUS_ENDPOINT",
        "SW_RENDEZVOUS_PREFIX",
        "SW_RENDEZVOUS_PROVIDER",
        "SW_RENDEZVOUS_REGION",
        "SW_RENDEZVOUS_SECRET_ACCESS_KEY",
        "SW_RENDEZVOUS_SESSION_TOKEN",
    ];

    /// The crates that answer no caller: the scenario runner and the boundary test.
    const NOT_SERVED: &[&str] = &["scenario", "boundary", "contract-gen"];

    /// One source file's code before its first test module.
    fn shipped(text: &str) -> &str {
        let at = ["#[cfg(test)]", "#[cfg(all(test"]
            .iter()
            .filter_map(|m| text.find(m))
            .min()
            .unwrap_or(text.len());
        &text[..at]
    }

    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir)
            .expect("a source directory")
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n == "tests.rs"
                        || n == "fuzz.rs"
                        || n.starts_with("tests_")
                        || n.ends_with("_tests.rs")
                })
            {
                out.push(path);
            }
        }
    }

    /// The folders that hold the daemon's crates.
    const GROUPS: [&str; 7] = [
        "core",
        "daemon",
        "families",
        "providers/compute",
        "providers/network",
        "sdk",
        "testing",
    ];

    /// Every `FORGE_…` reason the shipped code of each group's `*/src` names, with the first file
    /// that names it, and every hint written as a literal where a refusal is raised.
    fn written() -> (BTreeMap<String, String>, Vec<(String, String)>) {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        for group in GROUPS {
            let entries = std::fs::read_dir(crates.join(group)).expect("a group of crates");
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if NOT_SERVED.contains(&name.as_str()) {
                    continue;
                }
                let src = entry.path().join("src");
                if src.is_dir() {
                    sources(&src, &mut files);
                }
            }
        }
        let mut reasons = BTreeMap::new();
        let mut literals = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(&file).expect("a source file");
            let code = shipped(&text);
            let shown = file
                .strip_prefix(&crates)
                .unwrap_or(&file)
                .display()
                .to_string();
            for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
                let mut rest = line;
                while let Some(at) = rest.find("SW_") {
                    let on_boundary = at == 0
                        || (!rest.as_bytes()[at - 1].is_ascii_alphanumeric()
                            && rest.as_bytes()[at - 1] != b'_');
                    if !on_boundary {
                        rest = &rest[at + "SW_".len()..];
                        continue;
                    }
                    let token: String = rest[at..]
                        .chars()
                        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                        .collect();
                    rest = &rest[at + token.len().max(1)..];
                    if token.ends_with('_') || NOT_REASONS.contains(&token.as_str()) {
                        continue;
                    }
                    reasons.entry(token).or_insert_with(|| shown.clone());
                }
            }
            let mut rest = code;
            while let Some(at) = rest.find(".with_hint(") {
                rest = &rest[at + ".with_hint(".len()..];
                let literal = rest.trim_start();
                if let Some(body) = literal.strip_prefix('"')
                    && let Some(end) = body.find('"')
                {
                    literals.push((shown.clone(), body[..end].to_owned()));
                }
            }
        }
        (reasons, literals)
    }

    #[test]
    fn every_reason_names_its_next_action_in_the_grammar() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(&config_path, CONFIG).expect("the configuration");
        let config: Config = config::load(&config_path).expect("the configuration reads");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: dir.path().into(),
            config: config_path,
            control: None,
        };
        let extras = crate::harness::Harness::new(paths.store.clone(), &paths.config);
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let Composed { composition, .. } = compose(
            &extras,
            &clock,
            &config,
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: true,
            },
            Tailnet::off(),
        )
        .expect("the composition");
        let hints = &composition.hints;
        assert!(
            hints.twice().is_empty(),
            "listed twice: {:?}",
            hints.twice()
        );

        // The Intents a person delivers to an Operation, as the kernel describes them, and the
        // restored daemon's establishment: a hint names them though no registry row does.
        let operation_intents: Vec<String> = sw_kernel::describe::operation_intents()
            .expect("the kernel describes its Operation Intents")
            .into_iter()
            .map(|(name, _, _)| name.to_owned())
            .chain([sw_kernel::restore::ESTABLISH.to_owned()])
            .collect();
        let mut capabilities: BTreeSet<String> = composition
            .registry
            .decls()
            .map(|d| d.name.as_str().to_owned())
            .chain(operation_intents)
            .collect();
        // The module lifecycle is registered when the composition runs bundles, which is
        // the only time a module's reasons are written.
        for module in [
            sw_kernel::bundle::START,
            sw_kernel::bundle::STOP,
            sw_kernel::bundle::DRAIN,
            sw_kernel::bundle::UNINSTALL,
            sw_extensions::class::CAPABILITY,
        ] {
            capabilities.insert(module.to_owned());
        }
        let views: BTreeSet<String> = composition
            .views
            .iter()
            .map(|v| v.fold.view.clone())
            .chain(composition.packets.iter().map(|p| p.0.name().to_owned()))
            .chain(sw_kernel::BUILTIN_VIEWS.iter().map(|v| (*v).to_owned()))
            .chain(sw_transport::VIEWS.iter().map(|v| (*v).to_owned()))
            // Served when the composition declares a rule, and when it runs bundles.
            .chain(["notifications", "modules"].map(str::to_owned))
            .collect();
        let known = Known {
            capabilities,
            views,
            commands: COMMANDS.iter().map(|c| (*c).to_owned()).collect(),
        };

        let mut problems = Vec::new();
        let (reasons, literals) = written();
        for (reason, file) in &reasons {
            if hints.get(reason).is_none() {
                problems.push(format!("{reason} ({file}) has no hint"));
            }
        }
        for (reason, next) in hints.iter() {
            if let Err(why) = check(next, &known) {
                problems.push(format!("{reason}: {why}: {next}"));
            }
            if next.len() > MAX_HINT_BYTES {
                problems.push(format!(
                    "{reason}: {} bytes, over {MAX_HINT_BYTES}",
                    next.len()
                ));
            }
        }
        for (file, next) in &literals {
            if let Err(why) = check(next, &known) {
                problems.push(format!("{file}: a site's hint {why}: {next}"));
            }
        }
        // A reason's persistence is classified only where some crate writes the reason.
        for (reason, _) in composition.classes.iter() {
            if !reasons.contains_key(reason.as_str()) {
                problems.push(format!("{reason} is classified but no crate writes it"));
            }
        }
        eprintln!(
            "{} reasons written, {} hinted, {} site hints checked",
            reasons.len(),
            hints.iter().count(),
            literals.len()
        );
        assert!(reasons.len() > 150, "{}", reasons.len());
        assert!(problems.is_empty(), "{problems:#?}");
    }

    // machine-wake-readiness on MCP, warm (the post-fix Mistral baseline, 2026-11-08): a
    // machine's name where a provider instance belongs was admitted as a recurring read
    // that failed every read alike. The readiness check refuses it, and an instance this
    // daemon has no checklist for, before an Operation exists; its reason names the
    // providers View and ends a recurring read that fails with it.
    #[test]
    fn a_readiness_read_naming_no_instance_with_a_checklist_is_refused_at_admission() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(&config_path, CONFIG).expect("the configuration");
        let config: Config = config::load(&config_path).expect("the configuration reads");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: dir.path().into(),
            config: config_path,
            control: None,
        };
        let extras = crate::harness::Harness::new(paths.store.clone(), &paths.config);
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let Composed { composition, .. } = compose(
            &extras,
            &clock,
            &config,
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: true,
            },
            Tailnet::off(),
        )
        .expect("the composition");
        let check = composition
            .registry
            .decls()
            .find(|d| d.name.as_str() == sw_family_machines::readiness::CHECK)
            .expect("the readiness check");
        let source = &check.schedule.as_ref().expect("a recurring read").source;
        assert!(
            check
                .input
                .check(&serde_json::json!({"instance": "apple/int-9440"}))
                .is_err(),
            "a machine's provider/name is not an instance ID"
        );
        let known = serde_json::json!({"instance": "apple"});
        assert!(check.input.check(&known).is_ok());
        assert_eq!(source(&known).as_deref(), Ok("readiness:machine:apple"));
        let unknown = serde_json::json!({"instance": "int-9440"});
        assert!(check.input.check(&unknown).is_ok());
        let refused = source(&unknown).expect_err("an instance with no checklist");
        assert_eq!(
            refused.reason,
            sw_family_machines::reason::SW_MACHINE_INSTANCE_UNKNOWN
        );
        assert!(
            composition
                .hints
                .get(refused.reason.as_str())
                .is_some_and(|h| h.contains("providers View")),
            "the refusal names the providers View"
        );
        assert_eq!(
            composition.classes.of(&refused.reason),
            sw_kernel::reason::Persistence::Permanent
        );
    }

    #[test]
    fn compose_wires_allocation_intents_directory_in_state() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(&config_path, CONFIG).expect("the configuration");
        let config: Config = config::load(&config_path).expect("the configuration reads");
        let state_dir = dir.path().join("state");
        let paths = Paths {
            home: dir.path().into(),
            socket: dir.path().join("sw-api.sock"),
            store: dir.path().join("swd.db"),
            state: state_dir.clone(),
            config: config_path,
            control: None,
        };
        let extras = crate::harness::Harness::new(paths.store.clone(), &paths.config);
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let _composed = compose(
            &extras,
            &clock,
            &config,
            &paths,
            crate::readiness::Running {
                activated: false,
                schedules: true,
            },
            Tailnet::off(),
        )
        .expect("the composition");
        assert!(
            state_dir.join("allocation-intents").is_dir(),
            "compose must open and wire paths.state/allocation-intents for DurabilityOptions.intents"
        );
    }

    #[test]
    fn forged_startup_reconciles_unsettled_create_and_restore_intents_and_respects_interrupted() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Mutex;

        use serde_json::{Map, Value, json};
        use sw_compute::{
            Allocation, CaptureId, CaptureReceipt, CaptureRequest, Captures, Constraints,
            CoverageScope, ExportedCapture, Factory, ImportedCapture, Instance, Inventory,
            InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, LookupContext,
            MachineState, OperationContext, PageCoverage, Persistence, Platform, ProviderError,
            ProviderKind, ReapAction, Resource, ResourceGeneration, ResourceId, RestoreInto, Spec,
            TransitionReceipt, TransitionRequest, Verb,
        };
        use sw_family_machines::intent::{
            AllocationIntent, IntentResolution, IntentStore, PersistedIntentRequest,
        };
        use sw_kernel::{
            CapabilityDecl, CapabilityName, CoverageStatus, Disposition, Effect, EffectCall,
            EffectError, EffectFuture, Execute, Intent, IntentKey, Observation, OperationId,
            OperationState, Principal, ProviderClass, Receipt, SchemaDoc, Submitted,
        };

        #[derive(Clone, Default)]
        struct CapOnlyProvider {
            resources: Arc<Mutex<BTreeMap<String, Resource>>>,
            adopts: Arc<Mutex<Vec<String>>>,
            reconciled_captures: Arc<Mutex<Vec<CaptureRequest>>>,
        }
        impl Inventory for CapOnlyProvider {
            fn observe<'a>(
                &'a self,
                _: InventoryQuery,
            ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
                let resources = self.resources.lock().unwrap().values().cloned().collect();
                Box::pin(async move {
                    Ok(InventoryPage {
                        resources,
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
        impl Lifecycle for CapOnlyProvider {
            fn transition<'a>(
                &'a self,
                _: &'a OperationContext,
                _: TransitionRequest,
            ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
                unreachable!()
            }
            fn reconcile<'a>(
                &'a self,
                _: &'a LookupContext,
                _: &'a TransitionRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                unreachable!()
            }
            fn adopt<'a>(
                &'a self,
                _: &'a OperationContext,
                resource: &'a str,
            ) -> EffectFuture<'a, Result<(), ProviderError>> {
                self.adopts.lock().unwrap().push(resource.to_owned());
                Box::pin(async { Ok(()) })
            }
        }
        impl Captures for CapOnlyProvider {
            fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
                Ok(())
            }
            fn apply<'a>(
                &'a self,
                _: &'a OperationContext,
                _: CaptureRequest,
            ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
                unreachable!()
            }
            fn reconcile<'a>(
                &'a self,
                _: &'a LookupContext,
                request: &'a CaptureRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                self.reconciled_captures
                    .lock()
                    .unwrap()
                    .push(request.clone());
                let name = match request {
                    CaptureRequest::Restore {
                        into: RestoreInto::New { name, .. },
                        ..
                    } => name.clone(),
                    _ => String::new(),
                };
                let found = self.resources.lock().unwrap().get(&name).cloned();
                Box::pin(async move {
                    let Some(resource) = found else {
                        return Ok(Disposition::Unknown {
                            observation: Observation {
                                provider: "caponly".into(),
                                native: json!({}),
                            },
                        });
                    };
                    let mut out = Map::new();
                    out.insert("resource".into(), serde_json::to_value(&resource).unwrap());
                    Ok(Disposition::Completed {
                        outcome: Receipt {
                            provider: "caponly".into(),
                            output: out,
                            native: json!({}),
                            summary: "restored".into(),
                            resource_generation: Some(resource.generation.0),
                        },
                        observation: Observation {
                            provider: "caponly".into(),
                            native: json!({"found": true}),
                        },
                    })
                })
            }
            fn sealed(&self, _: &Value) -> Option<CaptureId> {
                None
            }
            fn export<'a>(
                &'a self,
                _: &'a OperationContext,
                _: &'a Value,
                _: &'a Path,
            ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
                unreachable!()
            }
            fn import<'a>(
                &'a self,
                _: &'a OperationContext,
                _: &'a Path,
            ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
                unreachable!()
            }
        }

        struct HoldExec {
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        impl Execute for HoldExec {
            fn execute<'a>(
                &'a self,
                _: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                let entered = self.entered.clone();
                let release = self.release.clone();
                Box::pin(async move {
                    entered.notify_one();
                    release.notified().await;
                    Ok(Receipt {
                        provider: "test".into(),
                        output: Map::new(),
                        native: json!({}),
                        summary: "held".into(),
                        resource_generation: None,
                    })
                })
            }
        }

        struct TestExtras {
            provider: Arc<CapOnlyProvider>,
            hold_entered: Arc<tokio::sync::Notify>,
            hold_release: Arc<tokio::sync::Notify>,
        }
        impl Extras for TestExtras {
            fn command(&self) -> &'static str {
                "forged-test"
            }
            fn observe_accounts_at_start(&self) -> bool {
                false
            }
            fn register(&self, composer: &mut Composer) -> Result<(), SwdError> {
                composer.capability(CapabilityDecl::new(
                    CapabilityName::new("test.hold.v1").expect("cap"),
                    SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
                    SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
                    Effect::RepeatableRead(Arc::new(HoldExec {
                        entered: self.hold_entered.clone(),
                        release: self.hold_release.clone(),
                    })),
                    "cap-inst",
                ));
                Ok(())
            }
            fn kinds(&self) -> Result<Vec<Factory>, SwdError> {
                let prov = self.provider.clone();
                Ok(vec![Factory {
                    kind: ProviderKind::new("caponly").expect("kind"),
                    schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
                    verbs: BTreeSet::from([
                        Verb::Inventory,
                        Verb::Start,
                        Verb::Stop,
                        Verb::Capture,
                        Verb::Restore,
                    ]),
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
                        inst.inventory = Some(prov.clone());
                        inst.lifecycle = Some(prov.clone());
                        inst.captures = Some(prov.clone());
                        // Explicitly NO allocator!
                        Ok(inst)
                    }),
                }])
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let config_path = dir.path().join("forge.yaml");
        std::fs::write(
            &config_path,
            "instances:\n  - id: cap-inst\n    kind: caponly\n",
        )
        .expect("write config");
        std::fs::write(
            dir.path().join("policy.yaml"),
            "version: 1\nlayer: user\nstatements:\n  - id: ask-hold\n    when:\n      principal: [\"*@*\"]\n      action: [\"test.hold.v1\"]\n    effect: ask\n    ask:\n      replies: [once, reject]\n      deadline: 1h\n      on_expiry: deny\n    reason: \"test\"\n  - id: allow-test\n    when:\n      principal: [\"*@*\"]\n      action: \"*\"\n    effect: allow\n    reason: \"test\"\n",
        )
        .expect("write policy");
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
        let lease_1020: jiff::Timestamp = "2026-11-28T10:20:00Z".parse().unwrap();
        let store = IntentStore::open(state_dir.join("allocation-intents")).expect("open intents");
        let inst_id = sw_compute::InstanceId::new("cap-inst").unwrap();

        // Seed 3 unsettled intents on disk BEFORE forged startup:
        // 1) Absent Create -> should be Abandoned & deleted.
        // 2) RestoreNew (10:20 lease, forge.context = acme) -> should reconcile via Captures, adopt, persist context, and settle.
        // 3) Interrupted op intent -> MUST remain untouched on disk!
        let interrupted_op = OperationId::from_parts(t0, 33);
        store
            .record(&AllocationIntent {
                attempt_key: "forged-absent-create".into(),
                target_name: "ghost-vm".into(),
                provider_instance: inst_id.clone(),
                created_at: t0,
                operation_id: OperationId::from_parts(t0, 11),
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::Create {
                    spec: Spec::default(),
                    ttl_seconds: None,
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([(
                    "sw.attempt".into(),
                    "forged-absent-create".into(),
                )]),
                effective_lease_until: None,
                effective_reap_action: Some(ReapAction::Stop),
            })
            .expect("rec absent");
        store
            .record(&AllocationIntent {
                attempt_key: "forged-restore-1020".into(),
                target_name: "restored-cap-vm".into(),
                provider_instance: inst_id.clone(),
                created_at: t0,
                operation_id: OperationId::from_parts(t0, 22),
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::RestoreNew {
                    capture: CaptureId("cap-forged-r12".into()),
                    spec: Spec::default(),
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
                effective_lease_until: Some(lease_1020),
                effective_reap_action: Some(ReapAction::Delete),
            })
            .expect("rec restore");
        store
            .record(&AllocationIntent {
                attempt_key: "forged-interrupted-restore".into(),
                target_name: "inflight-cap-vm".into(),
                provider_instance: inst_id,
                created_at: t0,
                operation_id: interrupted_op,
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::RestoreNew {
                    capture: CaptureId("cap-forged-r12".into()),
                    spec: Spec::default(),
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
                effective_lease_until: Some(lease_1020),
                effective_reap_action: Some(ReapAction::Delete),
            })
            .expect("rec interrupted");

        let provider = Arc::new(CapOnlyProvider::default());
        provider.resources.lock().unwrap().insert(
            "restored-cap-vm".into(),
            Resource {
                id: ResourceId("res-restored-cap".into()),
                name: "restored-cap-vm".into(),
                external_id: Some("ext-restored-cap".into()),
                generation: ResourceGeneration(1),
                state: MachineState::Stopped,
                platform: Platform {
                    os: "linux".into(),
                    arch: "amd64".into(),
                },
                memory_mib: Some(2048),
                actions: LifecycleAction::both(),
                idle_since: None,
                provenance: None,
                channel: None,
                address: None,
                metadata: BTreeMap::new(),
            },
        );

        let hold_entered = Arc::new(tokio::sync::Notify::new());
        let hold_release = Arc::new(tokio::sync::Notify::new());
        let extras = TestExtras {
            provider: provider.clone(),
            hold_entered: hold_entered.clone(),
            hold_release: hold_release.clone(),
        };
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::ManualClock::new(
            "2026-11-28T10:35:00Z".parse().unwrap(),
        ));
        let rt = build_runtime().expect("rt");

        // W1-R14: seed a real durably-waiting (`OperationState::Live(Waiting)`) operation into
        // `&paths.store` BEFORE `compose(...)` via a policy `ask` (no effect open, so NOT in
        // `recovery.interrupted`), then record its intent on disk so `compose(...)` snapshots all
        // 4 pre-open intents organically without manual `pre_open.push(...)`.
        let seed_composed = compose(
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
        .expect("seed compose");
        let first = driver::open(
            &seed_composed.composition,
            Open {
                path: &paths.store,
                policy: crate::serve::policy::load(&paths.config).expect("policy"),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(776)),
                clock: clock.clone(),
                runtime: rt.handle().clone(),
                driver: DriverConfig::default(),
            },
        )
        .expect("first open");
        let live_op = rt.block_on(async {
            let Submitted::Asked { operation, .. } = first
                .daemon
                .submit(Intent {
                    principal: Principal::Person("dev@forge".into()),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new("hold-live-op").expect("key"),
                    capability: CapabilityName::new("test.hold.v1").expect("cap"),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                })
                .await
                .expect("submit hold")
            else {
                panic!("expected Submitted::Asked for policy effect: ask");
            };
            let op_read = first
                .daemon
                .operation(operation)
                .await
                .expect("op")
                .expect("present");
            assert!(matches!(
                op_read.record.state,
                OperationState::Live(sw_kernel::Live::Waiting)
            ));
            operation
        });
        first.daemon.stop();
        let _ = first.thread.join();

        store
            .record(&AllocationIntent {
                attempt_key: "forged-live-nonterminal".into(),
                target_name: "live-nonterminal-vm".into(),
                provider_instance: sw_compute::InstanceId::new("cap-inst").unwrap(),
                created_at: t0,
                operation_id: live_op,
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::Create {
                    spec: Spec::default(),
                    ttl_seconds: None,
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([(
                    "sw.attempt".into(),
                    "forged-live-nonterminal".into(),
                )]),
                effective_lease_until: None,
                effective_reap_action: Some(ReapAction::Stop),
            })
            .expect("rec live nonterminal");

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
        assert!(startup_intents.is_some());
        assert_eq!(
            startup_intents.as_ref().expect("some").pre_open.len(),
            4,
            "compose must organically snapshot all 4 intents present before driver::open"
        );

        let started = driver::open(
            &composition,
            Open {
                path: &paths.store,
                policy: crate::serve::policy::load(&paths.config).expect("policy"),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(777)),
                clock,
                runtime: rt.handle().clone(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        assert!(
            !started
                .recovery
                .interrupted
                .iter()
                .any(|(id, _)| *id == live_op),
            "waiting ask op must NOT be in recovery.interrupted"
        );
        rt.block_on(async {
            let op_read = started
                .daemon
                .operation(live_op)
                .await
                .expect("op")
                .expect("present");
            assert!(matches!(
                op_read.record.state,
                OperationState::Live(sw_kernel::Live::Waiting)
            ));
        });

        // W1-R13 Edge Case 1a: an intent written AFTER `driver::open` (e.g. a newly
        // dispatched or resumed queued op) is NOT in the pre-open snapshot and MUST NOT
        // be touched or abandoned by startup reconciliation.
        store
            .record(&AllocationIntent {
                attempt_key: "forged-post-open-live".into(),
                target_name: "post-open-vm".into(),
                provider_instance: sw_compute::InstanceId::new("cap-inst").unwrap(),
                created_at: t0,
                operation_id: OperationId::from_parts(t0, 44),
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::Create {
                    spec: Spec::default(),
                    ttl_seconds: None,
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([(
                    "sw.attempt".into(),
                    "forged-post-open-live".into(),
                )]),
                effective_lease_until: None,
                effective_reap_action: Some(ReapAction::Stop),
            })
            .expect("rec post-open");

        let mut recovery = started.recovery;
        recovery
            .interrupted
            .push((interrupted_op, sw_kernel::EffectClass::ReconcilableWrite));

        // Execute the exact startup reconciliation hook called by `lifetime(...)`.
        let resolutions = rt.block_on(startup_intents::reconcile_startup_intents(
            startup_intents.as_ref(),
            &started.daemon,
            &recovery,
        ));
        assert!(resolutions.iter().any(|r| matches!(
            r,
            IntentResolution::Abandoned { intent, .. } if intent.attempt_key == "forged-absent-create"
        )));
        assert!(resolutions.iter().any(|r| matches!(
            r,
            IntentResolution::Adopted { intent, adopted_via_lifecycle: true, .. }
                if intent.attempt_key == "forged-restore-1020"
        )));
        assert!(resolutions.iter().any(|r| matches!(
            r,
            IntentResolution::StillPending { intent, .. }
                if intent.attempt_key == "forged-interrupted-restore"
        )));
        assert!(resolutions.iter().any(|r| matches!(
            r,
            IntentResolution::StillPending { intent, .. }
                if intent.attempt_key == "forged-live-nonterminal"
        )));
        assert!(
            !resolutions.iter().any(|r| match r {
                IntentResolution::Adopted { intent, .. }
                | IntentResolution::Abandoned { intent, .. }
                | IntentResolution::StillPending { intent, .. } => {
                    intent.attempt_key == "forged-post-open-live"
                }
            }),
            "post-open intent must not even be evaluated by startup reconciliation: {resolutions:?}"
        );

        // Captures::reconcile received 10:20 lease and forge.context = acme!
        let seen = provider.reconciled_captures.lock().unwrap();
        assert_eq!(seen.len(), 1);
        match &seen[0] {
            CaptureRequest::Restore {
                into:
                    RestoreInto::New {
                        metadata,
                        lease_until,
                        ..
                    },
                ..
            } => {
                assert_eq!(metadata.get("sw.context").map(String::as_str), Some("acme"));
                assert_eq!(*lease_until, Some(lease_1020));
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(
            provider.adopts.lock().unwrap().as_slice(),
            &["restored-cap-vm"]
        );
        let ctx = std::fs::read_to_string(state_dir.join("machine-contexts.json"))
            .expect("machine-contexts persisted by startup reconciliation");
        assert!(ctx.contains("instance:cap-inst/restored-cap-vm") && ctx.contains("acme"));
        assert_eq!(store.get("forged-absent-create").unwrap(), None);
        assert_eq!(store.get("forged-restore-1020").unwrap(), None);
        assert!(store.get("forged-interrupted-restore").unwrap().is_some());
        assert!(store.get("forged-live-nonterminal").unwrap().is_some());
        assert!(store.get("forged-post-open-live").unwrap().is_some());

        hold_release.notify_one();
        started.daemon.stop();
        let _ = started.thread.join();

        // W1-R14: When `daemon.operation(...)` returns `Err(...)` (e.g. driver Busy or stopped),
        // startup reconciliation MUST preserve the candidate as `StillPending` rather than
        // abandoning it!
        store
            .record(&AllocationIntent {
                attempt_key: "forged-err-lookup".into(),
                target_name: "err-lookup-vm".into(),
                provider_instance: sw_compute::InstanceId::new("cap-inst").unwrap(),
                created_at: t0,
                operation_id: OperationId::from_parts(t0, 55),
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::Create {
                    spec: Spec::default(),
                    ttl_seconds: None,
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([(
                    "sw.attempt".into(),
                    "forged-err-lookup".into(),
                )]),
                effective_lease_until: None,
                effective_reap_action: Some(ReapAction::Stop),
            })
            .expect("rec err-lookup");
        let err_intents = startup_intents::snapshot(Some(
            startup_intents
                .as_ref()
                .expect("reconciler")
                .reconciler
                .clone(),
        ))
        .expect("snapshot err-lookup");
        let err_resolutions = rt.block_on(startup_intents::reconcile_startup_intents(
            err_intents.as_ref(),
            &started.daemon,
            &recovery,
        ));
        assert!(
            err_resolutions.iter().any(|r| matches!(
                r,
                IntentResolution::StillPending { intent, .. }
                    if intent.attempt_key == "forged-err-lookup"
            )),
            "daemon.operation Err must preserve candidate as StillPending: {err_resolutions:?}"
        );
        assert!(store.get("forged-err-lookup").unwrap().is_some());
    }
}
