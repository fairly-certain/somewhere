//! What the vpn family reaches, built here because only the composition root reads the
//! environment and the filesystem: `vpn.placement`, read again at each check; the native
//! gateway's control socket, from the settings file `sw vpn native profile` writes; the
//! switch record on this computer; and the CLI the family's setup steps, the cloud machine
//! and the upgrade run through.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{Clock, ProcessRunner, SecretReader};
use sw_family_vpn::{
    Gateway, Host, ModeOptions, MultiGateway, NativeGateway, NativeHostSteps, Placement, Reach,
    RemoteGateway, VpnDriver, VpnMode, VpnProfileSpec,
};

use crate::SwdError;
use crate::config::{self, Config};

/// Legacy state directory under `home` (kept as fallback for pre-existing native VPN profiles).
fn legacy_state(home: &Path) -> PathBuf {
    home.join(".local").join("state").join("somewhere")
}

/// Neutral Forge VPN state directory under `home` (`~/.local/state/somewhere/vpns`).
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

/// Control socket for a local gateway placement (`native` or `userspace`).
pub fn local_socket(home: &Path, placement: Placement) -> PathBuf {
    if placement == Placement::Userspace {
        multi_socket(home)
    } else {
        native_socket(home)
    }
}

/// The native gateway's control socket: `control.sock` in the state folder the settings
/// file names, or in the default folder when there is no settings file yet.
pub fn native_socket(home: &Path) -> PathBuf {
    #[derive(Deserialize)]
    struct Settings {
        #[serde(default)]
        state_dir: String,
    }
    let folder = legacy_state(home).join("vpn-native");
    let settings = folder.join("profile").join("settings.json");
    std::fs::read_to_string(settings)
        .ok()
        .and_then(|text| serde_json::from_str::<Settings>(&text).ok())
        .map(|s| s.state_dir)
        .filter(|d| !d.is_empty())
        .map_or(folder, PathBuf::from)
        .join("control.sock")
}

/// The remote cloud gateway target: `SOMEWHERE_VPN_REMOTE_TARGET` or `SOMEWHERE_VPN_TARGET`, then
/// `vpn.remote_target` or `vpn.target`, then the default profile's `vpns.<id>.target`, then
/// the legacy fallback `sw_family_vpn::REMOTE_TARGET`.
pub fn remote_target(config: &Config) -> String {
    let env_target = std::env::var("SOMEWHERE_VPN_REMOTE_TARGET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("SOMEWHERE_VPN_TARGET").ok());
    remote_target_with_env(config, env_target.as_deref())
}

fn remote_target_with_env(config: &Config, env_target: Option<&str>) -> String {
    let non_empty = |s: Option<&str>| {
        s.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    if let Some(target) = non_empty(env_target) {
        return target;
    }
    if let Some(target) = non_empty(config.vpn.remote_target.as_deref()) {
        return target;
    }
    if let Some(target) = non_empty(config.vpn.target.as_deref()) {
        return target;
    }
    let resolved = config.resolved_vpns();
    if let Some(target) = resolved
        .get(sw_config::DEFAULT_VPN_ID)
        .or_else(|| resolved.values().next())
        .and_then(|prof| non_empty(prof.target.as_deref()))
    {
        return target;
    }
    sw_family_vpn::REMOTE_TARGET.to_owned()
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
        signed_gateway_upgrade: true,
        ..ModeOptions::default()
    })
}

/// The placement `SOMEWHERE_VPN_PLACEMENT` or the configuration names.
fn placement_of(configured: Option<&str>) -> Result<Placement, String> {
    match std::env::var("SOMEWHERE_VPN_PLACEMENT")
        .ok()
        .filter(|p| !p.is_empty())
    {
        Some(overridden) => overridden
            .parse()
            .map_err(|e| format!("SOMEWHERE_VPN_PLACEMENT: {e}")),
        None => configured
            .unwrap_or_default()
            .parse()
            .map_err(|e| format!("vpn.placement: {e}")),
    }
}

/// This computer, as the family reads and records it.
#[derive(Debug)]
pub struct Computer {
    config: PathBuf,
    switch: PathBuf,
    profiles_dir: PathBuf,
    clock: Arc<dyn Clock>,
}

#[derive(Deserialize)]
struct SwitchFile {
    #[serde(default)]
    off: bool,
}

impl Computer {
    fn write_switch_file(&self, path: &Path, off: bool) -> Result<(), String> {
        let text = serde_json::json!({"off": off, "at": self.clock.now().to_string()});
        crate::approvals::replace_private(path, format!("{text}\n").as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn profile_switch_path(&self, id: &str) -> PathBuf {
        self.profiles_dir.join(id).join("switch.json")
    }
}

impl Host for Computer {
    fn placement(&self) -> Result<Placement, String> {
        let config = config::load(&self.config).map_err(|e| e.to_string())?;
        placement_of(config.vpn.placement.as_deref())
    }

    fn switched_off(&self) -> bool {
        std::fs::read_to_string(&self.switch)
            .ok()
            .and_then(|t| serde_json::from_str::<SwitchFile>(&t).ok())
            .is_some_and(|f| f.off)
    }

    /// Writes the record to a private file beside it and renames it over it.
    fn record_switch(&self, off: bool) -> Result<(), String> {
        self.write_switch_file(&self.switch, off)
    }

    fn profile_switched_off(&self, id: &str) -> bool {
        let path = self.profile_switch_path(id);
        if let Ok(text) = std::fs::read_to_string(&path) {
            return serde_json::from_str::<SwitchFile>(&text)
                .ok()
                .is_some_and(|f| f.off);
        }
        id == sw_config::DEFAULT_VPN_ID && self.switched_off()
    }

    fn record_profile_switch(&self, id: &str, off: bool) -> Result<(), String> {
        self.write_switch_file(&self.profile_switch_path(id), off)
    }
}

fn convert_driver(d: sw_config::VpnDriver) -> VpnDriver {
    match d {
        sw_config::VpnDriver::OpenVpn => VpnDriver::OpenVpn,
        sw_config::VpnDriver::WireGuard => VpnDriver::WireGuard,
        sw_config::VpnDriver::Tailscale => VpnDriver::Tailscale,
        sw_config::VpnDriver::OpenConnect => VpnDriver::OpenConnect,
        sw_config::VpnDriver::HostInterface => VpnDriver::HostInterface,
    }
}

/// The family over this computer: the placement the configuration names now, its gateway,
/// named multi-VPN profiles, the switch record and native host steps.
pub fn reach(
    config: &Config,
    config_path: &Path,
    home: &Path,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
    secrets: Option<Arc<dyn SecretReader>>,
    roles: Option<sw_extensions::Roles>,
) -> Result<Reach, SwdError> {
    let placement =
        placement_of(config.vpn.placement.as_deref()).map_err(|message| SwdError::Config {
            reason: "SW_CONFIG_VALIDATION_FAILED",
            message,
        })?;
    let target = remote_target(config);
    let gateway = match placement {
        Placement::Native => Some(Gateway::Native(NativeGateway {
            socket: native_socket(home),
            http: Arc::new(crate::http::UnixClient),
        })),
        Placement::Userspace => Some(Gateway::Native(NativeGateway {
            socket: multi_socket(home),
            http: Arc::new(crate::http::UnixClient),
        })),
        Placement::Remote => Some(Gateway::Remote(RemoteGateway {
            target: target.clone(),
            runner: runner.clone(),
        })),
        Placement::Local => None,
    };
    let resolved = config.resolved_vpns();
    let mut profiles = BTreeMap::new();
    let mut has_multi_or_userspace = resolved.len() > 1 || placement == Placement::Userspace;
    for (id, prof) in &resolved {
        let p: Placement = prof
            .effective_placement()
            .parse()
            .map_err(|e| SwdError::Config {
                reason: "SW_CONFIG_VALIDATION_FAILED",
                message: format!("vpns.{id}.placement: {e}"),
            })?;
        if p == Placement::Userspace {
            has_multi_or_userspace = true;
        }
        profiles.insert(
            id.clone(),
            VpnProfileSpec {
                id: id.clone(),
                driver: convert_driver(prof.driver),
                placement: p,
                target: prof.target.clone(),
                domains: prof.domains.clone(),
                routes: prof.routes.clone(),
                synthetic_prefix: prof.synthetic_prefix.clone(),
                socks_listen: prof.socks_listen.clone(),
                http_listen: prof.http_listen.clone(),
                priority: prof.priority,
                enabled: prof.enabled,
            },
        );
    }
    let default_vpn = if profiles.contains_key(sw_config::DEFAULT_VPN_ID) {
        sw_config::DEFAULT_VPN_ID.to_owned()
    } else {
        profiles
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| sw_config::DEFAULT_VPN_ID.to_owned())
    };
    let multi_gateway = has_multi_or_userspace.then(|| MultiGateway {
        socket: multi_socket(home),
        http: Arc::new(crate::http::UnixClient),
    });
    let mut steps = NativeHostSteps::new(
        home.to_path_buf(),
        config_path.to_path_buf(),
        runner.clone(),
        clock.clone(),
        placement,
        target,
        sw_contract::CONTRACT_VERSION,
    );
    let mut companion_dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        steps.companion_dirs.push(dir.to_path_buf());
        companion_dirs.push(dir.to_path_buf());
    }
    if let Some(commit) = option_env!("SOMEWHERE_COMMIT").filter(|c| !c.is_empty()) {
        steps.build_commit = Some(commit.to_owned());
    }
    #[cfg(feature = "harness")]
    apply_harness_overrides(&mut steps);
    let profile_store = Arc::new(crate::vpn_profiles::HostVpnProfileStore::new(
        home,
        clock.clone(),
        companion_dirs,
    ));
    let gateway_controller = Arc::new(crate::vpn_gateway::HostVpnGatewayController::new(
        home,
        runner.clone(),
        clock.clone(),
    ));
    let pack_source = roles.map(|r| {
        Arc::new(crate::vpn_packs::HostVpnPackSource::new(r, config))
            as Arc<dyn sw_family_vpn::VpnPackSource>
    });
    Ok(Reach {
        placement,
        gateway,
        runner,
        clock: clock.clone(),
        host: Arc::new(Computer {
            config: config_path.to_path_buf(),
            switch: legacy_state(home).join("vpn-switch.json"),
            profiles_dir: multi_state_dir(home),
            clock,
        }),
        steps: Some(Arc::new(steps)),
        guards: cfg!(target_os = "macos") && config.vpn.effective_guards() != "off",
        contract_version: sw_contract::CONTRACT_VERSION,
        profiles,
        default_vpn,
        multi_gateway,
        profile_store: Some(profile_store),
        secrets,
        gateway_controller: Some(gateway_controller),
        pack_source,
    })
}

/// Registers the VPN family with conditions onto `composer` when enabled.
#[allow(clippy::too_many_arguments)]
pub fn register(
    composer: &mut sw_core::Composer,
    config: &Config,
    config_path: &Path,
    home: &Path,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
    secrets: Option<Arc<dyn SecretReader>>,
    roles: Option<sw_extensions::Roles>,
    follow_vpn: impl FnOnce(bool) -> bool,
) -> Result<(), SwdError> {
    let mode_options = mode_options(config)?;
    let configured = mode_options.mode != VpnMode::None;
    let reach = reach(config, config_path, home, clock, runner, secrets, roles)?;
    sw_family_vpn::register_with_conditions(
        composer,
        sw_family_vpn::Settings {
            follow: configured && follow_vpn(configured),
        },
        reach,
        mode_options,
        Arc::new(crate::network_work::VpnConditionEmitter),
    )
    .map_err(|e| SwdError::Failed(format!("composition: {e}")))
}

#[cfg(feature = "harness")]
fn apply_harness_overrides(steps: &mut NativeHostSteps) {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    if let Some(base) = var("SOMEWHERE_VPN_HARNESS_TAILSCALE_API_BASE") {
        steps.tailscale_api_base = base;
    }
    if let Some(dir) = var("SOMEWHERE_VPN_HARNESS_LAUNCH_DAEMONS_DIR") {
        steps.launch_daemons_dir = PathBuf::from(dir);
    }
    if let Some(dir) = var("SOMEWHERE_VPN_HARNESS_HELPER_INSTALL_DIR") {
        steps.helper_install_dir = PathBuf::from(dir);
    }
    if let Some(dir) = var("SOMEWHERE_VPN_HARNESS_HELPER_LEGACY_DIR") {
        steps.helper_legacy_dir = PathBuf::from(dir);
    }
    if let Some(sock) = var("SOMEWHERE_VPN_HARNESS_HELPER_SOCKET") {
        steps.helper_socket = PathBuf::from(sock);
    }
    if let Some(dir) = var("SOMEWHERE_VPN_HARNESS_RESOLVER_DIR") {
        steps.resolver_dir = PathBuf::from(dir);
    }
    if let Some(account) = var("SOMEWHERE_VPN_HARNESS_ACCOUNT") {
        steps.account = Some(account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_native_socket_is_in_the_settings_state_folder_and_the_switch_is_recorded_privately() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(
            native_socket(home.path()),
            home.path()
                .join(".local/state/somewhere/vpn-native/control.sock")
        );
        let profile = home
            .path()
            .join(".local/state/somewhere/vpn-native/profile");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(
            profile.join("settings.json"),
            r#"{"hostname":"forge-native","state_dir":"/var/gateway","helper":"/h.sock"}"#,
        )
        .unwrap();
        assert_eq!(
            native_socket(home.path()),
            Path::new("/var/gateway/control.sock")
        );
        let computer = Computer {
            config: home.path().join("forge.yaml"),
            switch: legacy_state(home.path()).join("vpn-switch.json"),
            profiles_dir: multi_state_dir(home.path()),
            clock: Arc::new(sw_compute::SystemClock),
        };
        assert!(!computer.switched_off());
        computer.record_switch(true).unwrap();
        assert!(computer.switched_off());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&computer.switch)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        computer.record_switch(false).unwrap();
        assert!(!computer.switched_off());
        // Independent per-profile switches live under ~/.local/state/somewhere/vpns/<id>/switch.json.
        assert!(!computer.profile_switched_off("client-b"));
        computer.record_profile_switch("client-b", true).unwrap();
        assert!(computer.profile_switched_off("client-b"));
        assert!(!computer.profile_switched_off("work"));
        computer.record_profile_switch("client-b", false).unwrap();
        assert!(!computer.profile_switched_off("client-b"));
        std::fs::write(&computer.config, "vpn:\n  placement: native\n").unwrap();
        assert_eq!(computer.placement(), Ok(Placement::Native));
    }

    #[test]
    fn remote_target_prefers_env_then_config_then_profile_then_default() {
        let mut cfg = Config::default();
        assert_eq!(
            remote_target_with_env(&cfg, None),
            sw_family_vpn::REMOTE_TARGET
        );
        cfg.vpns.insert(
            sw_config::DEFAULT_VPN_ID.into(),
            sw_config::VpnProfile {
                target: Some("profile-gw.example.ts.net".into()),
                ..sw_config::VpnProfile::default()
            },
        );
        assert_eq!(
            remote_target_with_env(&cfg, None),
            "profile-gw.example.ts.net"
        );
        cfg.vpn.target = Some("config-gw.example.ts.net".into());
        assert_eq!(
            remote_target_with_env(&cfg, None),
            "config-gw.example.ts.net"
        );
        cfg.vpn.remote_target = Some("remote-gw.example.ts.net".into());
        assert_eq!(
            remote_target_with_env(&cfg, None),
            "remote-gw.example.ts.net"
        );
        assert_eq!(
            remote_target_with_env(&cfg, Some("  env-gw.example.ts.net  ")),
            "env-gw.example.ts.net"
        );
    }

    #[test]
    fn mode_options_and_remote_target_honor_phase2_vpn_config() {
        let mut cfg = Config::default();
        assert_eq!(mode_options(&cfg).expect("default").mode, VpnMode::None);
        assert_eq!(remote_target(&cfg), sw_family_vpn::REMOTE_TARGET);

        cfg.vpn.placement = Some("native".into());
        assert_eq!(mode_options(&cfg).expect("legacy").mode, VpnMode::Managed);

        cfg.vpn.mode = Some("external".into());
        cfg.vpn.remote_target = Some("gw.custom.ts.net".into());
        cfg.vpn.probe_targets = vec!["db.internal:5432".into()];
        let opts = mode_options(&cfg).expect("external");
        assert_eq!(opts.mode, VpnMode::External);
        assert_eq!(opts.probe_targets, vec!["db.internal:5432"]);
        assert!(opts.signed_gateway_upgrade);
        assert_eq!(remote_target(&cfg), "gw.custom.ts.net");
    }
}
