//! Track F4 typed reachability conditions emitted by `vpn.observe.v1` into the kernel's
//! `conditions` View:
//!
//! - `gateway.reach.v1` for `VpnMode::Managed` (per enabled managed VPN profile)
//! - `host.reach.v1` for `VpnMode::External` (from probe targets) and `VpnMode::None`

use std::fmt;

use jiff::Timestamp;
use serde_json::Value;

use crate::Family;
use crate::mode::{ProbeOutcome, VpnMode};
use crate::profile_store::StoredProfileRow;

/// Name of the checked-conditions View (`sw_conditions::CONDITIONS_VIEW`).
pub const CONDITIONS_VIEW: &str = "conditions";
/// Default condition scope (`sw_conditions::DEFAULT_SCOPE`).
pub(crate) const DEFAULT_SCOPE: &str = "default";

/// Builds typed `gateway.reach.v1` / `host.reach.v1` condition rows for the `conditions` View.
/// Implemented by the composition root using `sw-conditions`.
pub trait ConditionEmitter: Send + Sync + fmt::Debug {
    #[expect(clippy::too_many_arguments, reason = "explicit typed condition fields")]
    fn gateway_reach(
        &self,
        scope: &str,
        gateway: &str,
        service: &str,
        connected: bool,
        health_ok: bool,
        at: Timestamp,
        detail: &str,
    ) -> Option<Value>;

    fn host_reach(
        &self,
        mode: &str,
        target: &str,
        holds: bool,
        at: Timestamp,
        detail: &str,
    ) -> Option<Value>;
}

/// Builds `gateway.reach.v1` condition rows for `VpnMode::Managed` from managed multi-VPN profiles
/// and Split-Tunnel Gateway health.
pub(crate) fn gateway_reach_rows(
    family: &Family,
    emitter: &dyn ConditionEmitter,
    profiles: &[StoredProfileRow],
    gateway_name: &str,
    gateway_healthy: bool,
    detail: &str,
) -> Vec<Value> {
    let now = family.reach.clock.now();
    let enabled: Vec<&StoredProfileRow> = profiles.iter().filter(|p| p.enabled).collect();
    if enabled.is_empty() {
        return emitter
            .gateway_reach(
                DEFAULT_SCOPE,
                gateway_name,
                "work",
                false,
                gateway_healthy,
                now,
                detail,
            )
            .into_iter()
            .collect();
    }
    enabled
        .into_iter()
        .filter_map(|profile| {
            let scope = if profile.default {
                DEFAULT_SCOPE.to_owned()
            } else {
                format!("vpn:{}", profile.id)
            };
            let connected = profile.state.eq_ignore_ascii_case("connected");
            let profile_healthy = gateway_healthy && profile.problem.is_none();
            emitter.gateway_reach(
                &scope,
                gateway_name,
                &profile.id,
                connected,
                profile_healthy,
                now,
                detail,
            )
        })
        .collect()
}

/// Builds `host.reach.v1` condition rows for `VpnMode::External` or `VpnMode::None`.
pub(crate) fn host_reach_rows(
    family: &Family,
    emitter: &dyn ConditionEmitter,
    mode: VpnMode,
    probes: &[ProbeOutcome],
) -> Vec<Value> {
    let now = family.reach.clock.now();
    let items: Vec<(String, bool, String)> = match mode {
        VpnMode::None => vec![(
            "direct".into(),
            true,
            "VPN mode is none; using direct networking".into(),
        )],
        VpnMode::External if probes.is_empty() => vec![(
            "external".into(),
            true,
            "external VPN mode with no probe_targets configured".into(),
        )],
        VpnMode::External => probes
            .iter()
            .map(|p| {
                let output = if p.reachable {
                    format!("{} reachable", p.target)
                } else {
                    format!(
                        "{} unreachable ({})",
                        p.target,
                        p.error.as_deref().unwrap_or("connection failed")
                    )
                };
                (p.target.clone(), p.reachable, output)
            })
            .collect(),
        VpnMode::Managed => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|(target, holds, detail)| {
            emitter.host_reach(mode.as_str(), &target, holds, now, &detail)
        })
        .collect()
}
