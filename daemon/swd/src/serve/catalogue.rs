//! The catalogue Views every federated daemon folds for its enrolled peers.

use std::collections::{BTreeMap, BTreeSet};

use sw_core::{Daemon, StartRead};
use sw_kernel::{CapabilityName, ContextId, ViewDecl};

use super::composition_error;
use crate::error::SwdError;

/// What the daemon reads as itself once its socket serves: the reads of each start, the
/// recurring reads it follows (`None` under `--no-schedules`, which also skips orphan schedule
/// reconciliation so existing durable schedules are preserved), and the modules it starts again.
pub(super) struct Reads<'a> {
    pub(super) at_start: &'a [StartRead],
    pub(super) schedules: Option<&'a [StartRead]>,
    pub(super) schedule_contexts: &'a BTreeMap<String, ContextId>,
    pub(super) extensions: Option<&'a sw_extensions::Extensions>,
}

/// Submits the daemon's one-shot startup reads and recurring schedules (honoring per-Context
/// schedule bindings and cancelling orphaned per-Context ticket schedules for removed Contexts
/// only when schedule management is enabled), logging each outcome.
pub(super) async fn submit_startup_reads(daemon: &Daemon, reads: &Reads<'_>) {
    let at_start = reads.at_start;
    let schedule_contexts = reads.schedule_contexts;
    for (name, answer) in daemon.submit_start_reads(at_start).await {
        match answer {
            Ok(submitted) => {
                tracing::info!(read = %name, outcome = ?submitted, "daemon.start-read")
            }
            Err(error) => tracing::warn!(read = %name, %error, "the start read was refused"),
        }
    }
    let Some(schedules) = reads.schedules else {
        return;
    };
    if let Ok(ticket_cap) = CapabilityName::new(crate::tickets::SNAPSHOTS_OBSERVE_CAPABILITY) {
        let active_ticket_contexts: BTreeSet<ContextId> = schedules
            .iter()
            .filter(|s| s.capability == ticket_cap)
            .map(|s| schedule_contexts.get(&s.name).cloned().unwrap_or_default())
            .collect();
        match daemon
            .cancel_orphaned_context_schedules(&ticket_cap, &active_ticket_contexts)
            .await
        {
            Ok(removed) if removed > 0 => {
                tracing::info!(
                    removed,
                    "daemon.schedule.orphaned_ticket_contexts_cancelled"
                );
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(
                    %error,
                    "daemon.schedule.orphaned_ticket_contexts_cancel_failed"
                );
            }
        }
    }
    for (name, answer) in daemon
        .submit_schedules_with_contexts(schedules, schedule_contexts)
        .await
    {
        match answer {
            Ok(submitted) => {
                tracing::info!(schedule = %name, outcome = ?submitted, "daemon.schedule")
            }
            Err(error) => tracing::warn!(schedule = %name, %error, "the schedule was refused"),
        }
    }
}

/// The catalogue Views a replica folds whether or not this daemon runs local machines.
pub(super) fn views() -> Result<Vec<ViewDecl>, SwdError> {
    let mut views = vec![
        sw_family_machines::view().map_err(composition_error)?,
        sw_family_claims::view().map_err(composition_error)?,
        sw_family_compute::providers_view().map_err(composition_error)?,
        sw_family_compute::placements_view().map_err(composition_error)?,
        crate::updates::view()?,
    ];
    views.extend(sw_family_ingress::views().map_err(composition_error)?);
    Ok(views)
}

/// Computes per-instance sweep scheduling contexts matching [`ProviderBoundaryPolicy::allows_instance`]
/// (non-delegated): `default` first when allowed, followed by sorted configured contexts that may access
/// the instance.
pub(super) fn sweep_contexts_for_config(
    config: &crate::config::Config,
) -> BTreeMap<sw_compute::InstanceId, Vec<ContextId>> {
    let policy = crate::context_guards::ProviderBoundaryPolicy::from_config(config);
    let configured: BTreeSet<ContextId> = config
        .contexts
        .keys()
        .filter_map(|name| name.parse::<ContextId>().ok())
        .filter(|ctx| !ctx.is_default())
        .collect();
    let default_ctx = ContextId::default();
    let mut map = BTreeMap::new();
    for spec in &config.instances {
        let Ok(id) = sw_compute::InstanceId::new(spec.id.clone()) else {
            continue;
        };
        let mut ctxs = Vec::new();
        if policy.allows_instance(&default_ctx, false, &spec.id) {
            ctxs.push(default_ctx.clone());
        }
        for ctx in &configured {
            if policy.allows_instance(ctx, false, &spec.id) {
                ctxs.push(ctx.clone());
            }
        }
        if ctxs.is_empty() {
            ctxs.push(default_ctx.clone());
        }
        map.insert(id, ctxs);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str) -> crate::config::InstanceSpec {
        crate::config::InstanceSpec {
            id: id.into(),
            kind: "cloud".into(),
            configuration: serde_json::Value::Object(serde_json::Map::new()),
            placement: crate::config::PlacementTerms::default(),
        }
    }

    fn ctx_cfg(providers: &[&str]) -> sw_config::ContextConfig {
        sw_config::ContextConfig {
            providers: providers.iter().map(|s| (*s).into()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn sweep_contexts_match_provider_boundary_policy() {
        let mut cfg = crate::config::Config {
            instances: vec![spec("ops-cloud"), spec("def-cloud"), spec("shared")],
            ..Default::default()
        };
        cfg.contexts
            .insert("default".into(), ctx_cfg(&["def-cloud"]));
        cfg.contexts.insert("ops".into(), ctx_cfg(&["ops-cloud"]));
        cfg.contexts.insert("open".into(), ctx_cfg(&[]));
        let map = sweep_contexts_for_config(&cfg);
        let names = |id: &str| -> Vec<String> {
            map[&sw_compute::InstanceId::new(id).unwrap()]
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect()
        };
        assert_eq!(names("ops-cloud"), vec!["default", "ops"]);
        assert_eq!(names("def-cloud"), vec!["default"]);
        assert_eq!(names("shared"), vec!["default", "open"]);
    }
}
