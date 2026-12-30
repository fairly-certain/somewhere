//! Composition-root wiring for the Multi-VPN and Split-Tunnel Gateway family (`sw-family-vpn`):
//! connects `sw-vpn-host`'s profile store, Split-Tunnel Gateway controller, keeper, and BP2 VPN
//! pack source to `sw-family-vpn`.

use std::path::Path;
use std::sync::Arc;

use sw_compute::{Clock, ProcessRunner, SecretReader};
use sw_family_vpn::{ModeOptions, MultiGateway, Reach, VpnMode};

pub use sw_vpn_host::{
    is_root_multi_helper_installed, is_root_netd_helper_installed, legacy_multi_socket,
    multi_socket, multi_state_dir, netd_socket, netd_state_dir, root_multi_socket,
    root_netd_socket, user_netd_socket,
};

use crate::SwdError;
use crate::config::Config;

/// The VPN operating mode (`none`, `external`, or `managed`) and external probe targets.
pub fn mode_options(config: &Config) -> Result<ModeOptions, SwdError> {
    let raw_mode = std::env::var("SOMEWHERE_VPN_MODE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mode_str = raw_mode
        .as_deref()
        .unwrap_or_else(|| config.vpn.effective_mode());
    let mode: VpnMode = mode_str.parse().map_err(|e| SwdError::Config {
        reason: "SW_CONFIG_VALIDATION_FAILED",
        message: format!("vpn.mode: {e}"),
    })?;
    let probe_targets = match std::env::var("SOMEWHERE_VPN_PROBE_TARGETS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => config.vpn.probe_targets.clone(),
    };
    Ok(ModeOptions {
        mode,
        probe_targets,
        ..ModeOptions::default()
    })
}

fn has_non_empty(opt: Option<&str>) -> bool {
    opt.map(str::trim).is_some_and(|s| !s.is_empty())
}

/// Converts explicitly configured `[vpns.<id>]` profiles (or a legacy `vpn.placement`/target
/// fallback when actually configured) into declarative store profiles. A fresh host with an
/// empty `vpns` map and no legacy `vpn.placement`/`vpn.target`/`vpn.remote_target` returns
/// an empty list so `sw vpn list` / `status` stay empty until a profile is configured.
fn declarative_profiles_from_config(
    config: &Config,
) -> Vec<sw_vpn_host::vpn_profiles_io::StoredConfigProfile> {
    if !config.vpns.is_empty() {
        return config
            .vpns
            .iter()
            .map(|(id, prof)| {
                sw_vpn_host::vpn_profiles_io::StoredConfigProfile::from_config_profile(
                    id.clone(),
                    prof,
                )
            })
            .collect();
    }
    let has_legacy_vpn = has_non_empty(config.vpn.placement.as_deref())
        || has_non_empty(config.vpn.target.as_deref())
        || has_non_empty(config.vpn.remote_target.as_deref());
    if !has_legacy_vpn {
        return Vec::new();
    }
    config
        .resolved_vpns()
        .into_iter()
        .map(|(id, prof)| {
            sw_vpn_host::vpn_profiles_io::StoredConfigProfile::from_config_profile(id, &prof)
        })
        .collect()
}

/// Wires the Multi-VPN profile store, Split-Tunnel Gateway controller, and BP2 VPN packs, with the
/// keeper that restores what a person left on, for the daemon's lifetime to run.
#[allow(clippy::too_many_arguments)]
fn reach(
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
    secrets: Option<Arc<dyn SecretReader>>,
    roles: Option<sw_extensions::Roles>,
) -> Result<(Reach, sw_vpn_host::Keeper), SwdError> {
    let http: Arc<dyn sw_compute::UnixHttp> = Arc::new(crate::http::UnixClient);
    let multi_gateway = Some(MultiGateway {
        socket: multi_socket(home),
        http: http.clone(),
    });
    let mut companion_dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        companion_dirs.push(dir.to_path_buf());
    }
    let declarative_profiles = declarative_profiles_from_config(config);
    let profile_store = Arc::new(
        sw_vpn_host::HostVpnProfileStore::new(home, clock.clone(), companion_dirs, http)
            .with_allow_host_root_socket(!cfg!(any(test, feature = "harness")))
            .with_declarative_profiles(declarative_profiles),
    );
    let gateway_controller = Arc::new(
        sw_vpn_host::HostVpnGatewayController::new(
            home,
            runner.clone(),
            clock.clone(),
            profile_store.clone(),
        )
        .with_host_name(crate::config::short_host_name()),
    );
    let keeper = sw_vpn_host::Keeper {
        store: profile_store.clone(),
        gateway: gateway_controller.clone(),
        secrets: secrets.clone(),
        clock: clock.clone(),
    };
    let pack_source = roles.map(|r| {
        Arc::new(sw_vpn_host::HostVpnPackSource::new(r, config))
            as Arc<dyn sw_family_vpn::VpnPackSource>
    });
    let reach = Reach {
        runner,
        clock,
        contract_version: sw_contract::CONTRACT_VERSION,
        multi_gateway,
        profile_store: Some(profile_store),
        secrets,
        gateway_controller: Some(gateway_controller),
        pack_source,
    };
    Ok((reach, keeper))
}

/// Registers the Multi-VPN & Split-Tunnel Gateway family with conditions onto `composer`, and
/// answers the keeper to run while the daemon serves. Neither where `extras` has no VPN family, and
/// no keeper where it leaves the VPN alone.
#[allow(clippy::too_many_arguments)]
pub(crate) fn register(
    composer: &mut sw_core::Composer,
    extras: &dyn crate::serve::Extras,
    config: &Config,
    home: &Path,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
    secrets: Arc<dyn SecretReader>,
    roles: sw_extensions::Roles,
) -> Result<Option<sw_vpn_host::Keeper>, SwdError> {
    if !extras.vpn_family() {
        return Ok(None);
    }
    let mode_options = mode_options(config)?;
    let follow = extras.follow_vpn(mode_options.mode != VpnMode::None);
    let (reach, keeper) = reach(config, home, clock, runner, Some(secrets), Some(roles))?;
    sw_family_vpn::register_with_conditions(
        composer,
        sw_family_vpn::Settings { follow },
        reach,
        mode_options,
        Arc::new(crate::network_work::VpnConditionEmitter),
    )
    .map_err(|e| SwdError::Failed(format!("composition: {e}")))?;
    Ok(follow.then_some(keeper))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_options_honor_vpn_config() {
        let mut cfg = Config::default();
        assert_eq!(mode_options(&cfg).expect("default").mode, VpnMode::None);

        cfg.vpn.placement = Some("native".into());
        assert_eq!(mode_options(&cfg).expect("legacy").mode, VpnMode::Managed);

        cfg.vpn.mode = Some("external".into());
        cfg.vpn.probe_targets = vec!["db.internal:5432".into()];
        let opts = mode_options(&cfg).expect("external");
        assert_eq!(opts.mode, VpnMode::External);
        assert_eq!(opts.probe_targets, vec!["db.internal:5432"]);
    }

    #[test]
    fn declarative_profiles_stay_empty_on_unconfigured_host() {
        let mut cfg = Config::default();
        assert!(declarative_profiles_from_config(&cfg).is_empty());

        cfg.vpn.placement = Some("native".into());
        let legacy = declarative_profiles_from_config(&cfg);
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].id, sw_config::DEFAULT_VPN_ID);

        cfg.vpns.insert(
            "corp".into(),
            sw_config::VpnProfile {
                domains: vec!["corp.example".into()],
                ..sw_config::VpnProfile::default()
            },
        );
        let explicit = declarative_profiles_from_config(&cfg);
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].id, "corp");
    }
}
