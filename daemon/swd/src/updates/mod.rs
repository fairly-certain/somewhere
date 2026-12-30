//! Thin wiring shim re-exporting `sw_updates::updates` and binding `swd`'s concrete
//! version, contract version, hostname, process runner, manifest verifier, and pressure tracker.

use std::path::Path;
use std::sync::Arc;

use sw_compute::Clock;
use sw_config::Config;
use sw_core::Composer;
use sw_kernel::ViewDecl;

pub use sw_updates::updates::{
    CHECK, ClientPresence, ClientPresenceStore, ClientRelease, ClientReleaseTarget,
    ComponentReceipt, ComponentRow, ComponentState, ConvergenceHooks, DevOverride, Fetch,
    HttpFetch, LocalSource, Observed, PermittedNextAction, QuarantineEntry, QuarantineStore,
    REGISTER, RELOAD, RELOAD_RULE, RepairMetadata, Settings, UpdateSource, VIEW,
    convergence_halted_metadata, quarantine, reason, repair, version,
};

use crate::SwdError;

fn map_err(err: sw_updates::UpdatesError) -> SwdError {
    match err {
        sw_updates::UpdatesError::Config { reason, message } => {
            SwdError::Config { reason, message }
        }
        sw_updates::UpdatesError::Failed(msg) => SwdError::Failed(msg),
    }
}

fn host_runtime(
    clock: Arc<dyn Clock>,
    runner: Arc<dyn sw_compute::ProcessRunner>,
) -> sw_updates::HostRuntime {
    sw_updates::HostRuntime {
        current_version: crate::stamp::VERSION.to_owned(),
        daemon_api: sw_contract::CONTRACT_VERSION,
        short_host_name: crate::config::short_host_name(),
        runner,
        manifest_verifier: Arc::new(sw_family_machines::guest_release::verify_manifest_signature),
        pressure_source: Arc::new(crate::host_pressure::HostPressureTracker::new(
            clock,
            crate::host_pressure::HostPressureThresholds::default(),
        )),
    }
}

/// The settings `config` gives, with the running build's version and contract version.
pub fn settings(config: &Config, follow: bool) -> Result<Settings, SwdError> {
    sw_updates::updates::settings(
        config,
        crate::stamp::VERSION,
        sw_contract::CONTRACT_VERSION,
        follow,
    )
    .map_err(map_err)
}

/// Declares the `updates` View and every capability fold update for both local registration
/// and federated catalogue replication (`serve/catalogue.rs`).
pub fn view() -> Result<ViewDecl, SwdError> {
    sw_updates::updates::view().map_err(map_err)
}

/// Registers the updates capabilities, convergence capabilities, the `updates` View,
/// notification rules, and, when configured, the recurring check.
pub fn register(
    composer: &mut Composer,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    follow: bool,
) -> Result<(), SwdError> {
    let runtime = host_runtime(clock.clone(), Arc::new(crate::process::Runner));
    sw_updates::updates::register(composer, config, home, clock, follow, &runtime).map_err(map_err)
}

/// Composes the default convergence hooks wired to `swd`'s process runner, manifest signature
/// verifier, hostname, and host pressure tracker.
pub fn default_hooks(
    composer: &Composer,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn sw_compute::ProcessRunner>,
) -> Result<ConvergenceHooks, SwdError> {
    let runtime = host_runtime(clock.clone(), runner);
    sw_updates::updates::default_hooks(composer, config, home, clock, &runtime).map_err(map_err)
}

/// [`register`] with optional injected convergence hooks; none composes [`default_hooks`].
pub fn register_with_hooks(
    composer: &mut Composer,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    follow: bool,
    hooks: Option<ConvergenceHooks>,
    runner: Arc<dyn sw_compute::ProcessRunner>,
) -> Result<ConvergenceHooks, SwdError> {
    let runtime = host_runtime(clock.clone(), runner);
    sw_updates::updates::register_with_hooks(composer, config, home, clock, follow, hooks, &runtime)
        .map_err(map_err)
}

/// [`register`] with the source the tests inject.
pub fn register_with(
    composer: &mut Composer,
    settings: Settings,
    source: Arc<dyn UpdateSource>,
    clock: Arc<dyn Clock>,
) -> Result<(), SwdError> {
    sw_updates::updates::register_with(composer, settings, source, clock).map_err(map_err)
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
) -> Result<(), SwdError> {
    sw_updates::updates::register_with_convergence(
        composer,
        settings,
        source,
        home,
        clock,
        quarantines,
        executor,
        convergence_state,
        crate::config::short_host_name(),
    )
    .map_err(map_err)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn reload_rule_key_differs_from_operation_settled() {
        let rule = sw_updates::updates::reload_requested();
        assert_ne!(rule.key, crate::notify::operation_settled().key);
    }

    #[test]
    fn sleeping_guests_pending_emits_zero_transport_issues() {
        let updates_rows = vec![json!({
            "key": "host",
            "current": {
                "sleeping_guests_pending": 6,
                "sleeping_guests_summary": "6 sleeping VMs will upgrade on next start"
            }
        })];
        let machines_rows = (0..6)
            .map(|i| {
                json!({
                    "key": format!("res_fc_sleep_{i}"),
                    "current": {
                        "machine": format!("firecracker/sleep-{i}"),
                        "resource": {"id": format!("res_fc_sleep_{i}"), "generation": 1},
                        "observed": "stopped",
                        "guestd_version": "0.1.0",
                        "guest_update_pending": true,
                        "fleet": {"name": format!("sleep-{i}"), "provider": "firecracker", "state": "stopped"}
                    }
                })
            })
            .collect();
        let issues = sw_transport::issues::derive_issues(&sw_transport::issues::IssuesInput {
            local_daemon_id: "dmn_local".into(),
            updates_rows,
            machines_rows,
            ..Default::default()
        });
        assert!(issues.is_empty(), "expected 0 issues, got {issues:?}");
    }
}
