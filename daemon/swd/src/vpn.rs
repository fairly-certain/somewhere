//! Composition-root wiring for the Multi-VPN and Split-Tunnel Gateway family (`sw-family-vpn`):
//! connects the host multi-VPN profile store (`vpns.yaml` + `0600` configs), the privileged
//! `sw-vpnd multi` Unix control socket, the Tailscale Split-Tunnel Gateway controller, and
//! enrolled BP2 `vpn_pack_role` packs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sw_compute::{Clock, ProcessRunner, SecretReader};
use sw_family_vpn::{ModeOptions, MultiGateway, Reach, VpnMode};

use crate::SwdError;
use crate::config::Config;

/// Neutral Somewhere VPN state directory under `home` (`~/.local/state/somewhere/vpns`).
pub fn multi_state_dir(home: &Path) -> PathBuf {
    home.join(".local")
        .join("state")
        .join("somewhere")
        .join("vpns")
}

/// Hardened root-owned v2 multi-VPN helper socket path.
#[must_use]
pub fn root_multi_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/somewhere/vpnd/control.sock")
    } else {
        PathBuf::from("/run/somewhere/vpnd/control.sock")
    }
}

/// Reports whether the privileged OS service (macOS LaunchDaemon or Linux systemd unit)
/// for `sw-vpnd multi` is installed on this host.
#[must_use]
pub fn is_root_multi_helper_installed() -> bool {
    if cfg!(target_os = "macos") {
        Path::new("/Library/LaunchDaemons/dev.fairlycertain.somewhere.multi-vpn.plist").exists()
    } else {
        Path::new("/etc/systemd/system/sw-vpnd-multi.service").exists()
    }
}

/// Control socket for `sw-vpnd multi`: prefers the root-owned v2 socket whenever present
/// or whenever the root helper service is installed, falling back to the legacy user socket.
pub fn multi_socket(home: &Path) -> PathBuf {
    let root = root_multi_socket();
    if root.exists() || is_root_multi_helper_installed() {
        return root;
    }
    multi_state_dir(home).join("control.sock")
}

/// Legacy user-mode control socket path (`~/.local/state/somewhere/vpns/control.sock`).
#[must_use]
pub fn legacy_multi_socket(home: &Path) -> PathBuf {
    multi_state_dir(home).join("control.sock")
}

/// Neutral Somewhere `sw-netd` state directory under `home`
/// (`$XDG_STATE_HOME/somewhere/netd` when `home == $HOME`, else `~/.local/state/somewhere/netd`).
#[must_use]
pub fn netd_state_dir(home: &Path) -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty() && v.to_str().is_none_or(|s| !s.trim().is_empty()))
        && std::env::var_os("HOME").is_some_and(|h| Path::new(&h) == home)
    {
        return PathBuf::from(xdg).join("somewhere").join("netd");
    }
    home.join(".local")
        .join("state")
        .join("somewhere")
        .join("netd")
}

/// Hardened root-owned `sw-netd` control socket path.
#[must_use]
pub fn root_netd_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/somewhere/netd/control.sock")
    } else {
        PathBuf::from("/run/somewhere/netd/control.sock")
    }
}

/// Reports whether the privileged OS service (macOS LaunchDaemon or Linux systemd unit)
/// for `sw-netd` is installed on this host.
#[must_use]
pub fn is_root_netd_helper_installed() -> bool {
    if cfg!(target_os = "macos") {
        Path::new("/Library/LaunchDaemons/dev.fairlycertain.somewhere.netd.plist").exists()
    } else {
        Path::new("/etc/systemd/system/sw-netd.service").exists()
    }
}

/// User-mode `sw-netd` control socket path (`~/.local/state/somewhere/netd/control.sock`).
#[must_use]
pub fn user_netd_socket(home: &Path) -> PathBuf {
    netd_state_dir(home).join("control.sock")
}

/// Control socket for `sw-netd`: prefers the root-owned socket whenever present
/// or whenever the root helper service is installed, falling back to the user socket.
#[must_use]
pub fn netd_socket(home: &Path) -> PathBuf {
    let root = root_netd_socket();
    if root.exists() || is_root_netd_helper_installed() {
        return root;
    }
    user_netd_socket(home)
}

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
) -> Vec<crate::vpn_profiles_io::StoredConfigProfile> {
    if !config.vpns.is_empty() {
        return config
            .vpns
            .iter()
            .map(|(id, prof)| {
                crate::vpn_profiles_io::StoredConfigProfile::from_config_profile(id.clone(), prof)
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
            crate::vpn_profiles_io::StoredConfigProfile::from_config_profile(id, &prof)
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
) -> Result<(Reach, crate::vpn_keeper::Keeper), SwdError> {
    let multi_gateway = Some(MultiGateway {
        socket: multi_socket(home),
        http: Arc::new(crate::http::UnixClient),
    });
    let mut companion_dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        companion_dirs.push(dir.to_path_buf());
    }
    let declarative_profiles = declarative_profiles_from_config(config);
    let profile_store = Arc::new(
        crate::vpn_profiles::HostVpnProfileStore::new(home, clock.clone(), companion_dirs)
            .with_declarative_profiles(declarative_profiles),
    );
    let gateway_controller = Arc::new(crate::vpn_gateway::HostVpnGatewayController::new(
        home,
        runner.clone(),
        clock.clone(),
        profile_store.clone(),
    ));
    let keeper = crate::vpn_keeper::Keeper {
        store: profile_store.clone(),
        gateway: gateway_controller.clone(),
        secrets: secrets.clone(),
        clock: clock.clone(),
    };
    let pack_source = roles.map(|r| {
        Arc::new(crate::vpn_packs::HostVpnPackSource::new(r, config))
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
) -> Result<Option<crate::vpn_keeper::Keeper>, SwdError> {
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
