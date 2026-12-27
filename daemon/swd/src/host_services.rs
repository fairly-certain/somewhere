//! Composition-root registration of host-level services owned by `forged`:
//! Git mirrors, artifact cache, Linux network gateway, the machine web proxy, and the
//! `updates` View over the host updater's state.

use std::sync::Arc;

use sw_compute::{Clock, ProcessRunner};
use sw_core::Composer;

use crate::SwdError;
use crate::config::Config;
use crate::serve::Paths;

pub(crate) struct HostServices {
    pub(crate) web_proxy: Arc<crate::web_proxy::WebProxy>,
    pub(crate) ticket_snapshots: Arc<crate::tickets::TicketSnapshots>,
    pub(crate) allowed_contexts: sw_transport::AllowedContexts,
    /// The convergence hooks registered, whose deferred targets the lifetime replays.
    pub(crate) convergence: crate::updates::ConvergenceHooks,
}

pub(crate) fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    paths: &Paths,
    config: &Config,
    extras: &dyn crate::serve::Extras,
    roles: sw_extensions::Roles,
) -> Result<HostServices, SwdError> {
    let follow_mirrors = extras.follow_mirrors();
    let serve_web_proxy = extras.serve_web_proxy();
    let convergence_hooks = extras.convergence_hooks();
    let resolved_ctx = crate::contexts::active_context(&paths.config, config, None).ok();
    let ctx_name = resolved_ctx.as_ref().map(|r| r.name.clone());
    let integrations = resolved_ctx
        .as_ref()
        .and_then(|r| r.config.as_ref())
        .and_then(|c| c.integrations.clone());
    let has_mirror_base = !config.gitlab.ssh_base_url.trim().is_empty()
        || integrations
            .as_ref()
            .and_then(|i| i.gitlab_ssh_base_url.as_deref())
            .is_some_and(|s| !s.trim().is_empty());
    crate::mirror::register(
        composer,
        runner.clone(),
        clock.clone(),
        crate::mirror::Settings {
            home: paths.home.clone(),
            context: ctx_name.clone(),
            integrations: integrations.clone(),
            gitlab_ssh_base: config.gitlab.ssh_base_url.clone(),
            interval: config.machines.mirror_refresh()?,
            follow: follow_mirrors && has_mirror_base,
        },
    )?;
    crate::artifacts::register(composer, runner.clone(), clock.clone(), paths.home.clone())?;
    crate::gateway::register(composer, runner.clone(), clock.clone(), paths.state.clone())?;
    let (web_proxy, route_reader) = crate::web_proxy::register(
        composer,
        runner.clone(),
        clock.clone(),
        paths.home.clone(),
        paths.state.clone(),
        serve_web_proxy,
        Some(".config/somewhere/routes"),
    )?;
    let ingress_authority = crate::config::short_host_name();
    let share_backend = Arc::new(crate::web_proxy::HostShareBackend::new(
        roles.clone(),
        runner.clone(),
    ));
    let share_manager = Arc::new(crate::web_proxy::ShareManager::new(
        web_proxy.clone(),
        clock.clone(),
        share_backend,
        paths.state.join("ingress-shares.json"),
        ingress_authority.clone(),
    ));
    let personas_config_path = paths
        .config
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(crate::web_proxy::PERSONAS_CONFIG_FILE);
    let persona_manager = Arc::new(crate::web_proxy::PersonaManager::new(
        web_proxy.clone(),
        clock.clone(),
        personas_config_path,
        paths.state.join("ingress-personas.json"),
        ingress_authority.clone(),
    ));
    let grant_manager = Arc::new(
        crate::web_proxy::GrantManager::new(
            web_proxy.clone(),
            clock.clone(),
            paths.state.join("ingress-grants.json"),
            ingress_authority.clone(),
        )
        .with_personas(persona_manager.clone()),
    );
    let observed_store = Arc::new(crate::web_proxy::ObservedStore::new(Some(
        paths.state.join("ingress-observed.json"),
    )));
    let binding_manager = Arc::new(crate::web_proxy::BindingManager::new(
        web_proxy.clone(),
        clock.clone(),
        paths.state.join("ingress-bindings.json"),
        ingress_authority.clone(),
    ));
    web_proxy.set_shares(share_manager.clone());
    web_proxy.set_personas(persona_manager.clone());
    web_proxy.set_grants(grant_manager.clone());
    web_proxy.set_observed(observed_store.clone());
    web_proxy.set_bindings(binding_manager.clone());
    let ingress_runtime = Arc::new(
        crate::web_proxy::WebProxyIngress::new(web_proxy.clone(), ingress_authority)
            .with_reader(route_reader)
            .with_shares(share_manager)
            .with_grants(grant_manager)
            .with_personas(persona_manager)
            .with_observed(observed_store)
            .with_bindings(binding_manager),
    );
    sw_family_ingress::register_with_personas(
        composer,
        sw_family_ingress::Settings {
            follow: web_proxy.serving(),
        },
        ingress_runtime,
    )
    .map_err(|e| SwdError::Failed(format!("the ingress family: {e}")))?;
    redact_ingress_grant_result(composer);
    crate::bases::register(composer, runner.clone())?;
    let runner_for_updates = runner.clone();
    crate::host_setup::register(composer, runner)?;
    let ticket_contexts = crate::tickets::TicketContextStore::new(
        crate::tickets::TicketContextMap::from_config(config),
    );
    let ticket_snapshots = crate::tickets::register_for_context_store(
        composer,
        follow_mirrors,
        ticket_contexts.clone(),
        Some(roles.clone()),
    )?;
    let allowed_contexts = sw_transport::AllowedContexts::new(crate::contexts::allowed_set(config));
    let daemon_slot = composer.daemon();
    crate::contexts::register_with_tickets(
        composer,
        paths,
        config,
        allowed_contexts.clone(),
        Some(crate::contexts::TicketReloadHooks {
            store: ticket_contexts,
            snapshots: ticket_snapshots.clone(),
            roles: Some(roles.clone()),
            daemon: daemon_slot,
            follow_schedules: follow_mirrors,
        }),
    )?;
    crate::bundle_registry::register_with_roles(
        composer,
        paths,
        config,
        clock.clone(),
        Some(roles),
    )?;
    let convergence = crate::updates::register_with_hooks(
        composer,
        config,
        &paths.home,
        clock,
        follow_mirrors,
        convergence_hooks,
        runner_for_updates,
    )?;
    Ok(HostServices {
        web_proxy,
        ticket_snapshots,
        allowed_contexts,
        convergence,
    })
}

/// Scrubs one-time `swg_*` bootstrap tokens from `ingress.grant.v1` results before `Body::Result`
/// or retained artifacts touch `swd.db`, while keeping the unredacted output in RAM for the live
/// caller.
pub(crate) fn redact_ingress_grant_result(composer: &mut Composer) {
    composer.redact_result_journal(sw_names::INGRESS_GRANT_V1, |val| {
        if let Some(obj) = val.as_object_mut()
            && let Some(token) = obj.get_mut("token")
            && token.as_str().is_some_and(|s| !s.is_empty())
        {
            *token = serde_json::Value::String("[REDACTED]".into());
        }
    });
}
