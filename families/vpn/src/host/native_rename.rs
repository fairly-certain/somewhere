//! Legacy native gateway rename migration (`Step::Rename`). Matches
//! `cli/internal/workvpn/native/migrate.go` and `cli/internal/runtimecli/vpn_rename.go`.

use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::ProcessRequest;

use crate::gateway::Gateway;
use crate::host::native_agent::{LEGACY_AGENT_LABEL, launch_agent_plist};
use crate::host::native_profile::{
    HelperConfig, NATIVE_HOSTNAME, NativeSettings, PROFILE_FILE_DIRECTIVES, load_native_settings,
};
use crate::host::{NativeHostSteps, RootWork, StepError, write_private};
use crate::setup::StepReading;

fn legacy_state_dir(host: &NativeHostSteps) -> PathBuf {
    host.state_dir().join("vpn-native-spike")
}

fn relocated_client_conf(conf: &str, legacy_dir: &str, install_dir: &str) -> (String, bool) {
    let mut out = String::new();
    let mut changed = false;
    let prefix = format!("{legacy_dir}/");
    for line in conf.split_inclusive('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2
            && PROFILE_FILE_DIRECTIVES.contains(&fields[0])
            && let Some(rest) = fields[1].strip_prefix(&prefix)
        {
            out.push_str(&line.replacen(fields[1], &format!("{install_dir}/{rest}"), 1));
            changed = true;
            continue;
        }
        out.push_str(line);
    }
    (out, changed)
}

fn rename_pending(host: &NativeHostSteps) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let legacy_state = legacy_state_dir(host);
    if legacy_state.exists() {
        out.push(format!("the state folder {}", legacy_state.display()));
    }
    let settings_path = host.native_settings_path();
    let s_raw = std::fs::read(&settings_path).map_err(|e| {
        format!(
            "no native gateway settings at {}: {e}",
            settings_path.display()
        )
    })?;
    let s: NativeSettings = serde_json::from_slice(&s_raw).map_err(|e| e.to_string())?;
    if s.hostname != NATIVE_HOSTNAME {
        out.push(format!("the node name {}", s.hostname));
    }
    let want_state = host.native_state_dir().to_string_lossy().into_owned();
    if s.state_dir != want_state {
        out.push(format!("the settings' state folder {}", s.state_dir));
    }
    let helper_path = host.native_profile_dir().join("helper.json");
    if let Ok(h_raw) = std::fs::read(&helper_path)
        && let Ok(h) = serde_json::from_slice::<HelperConfig>(&h_raw)
    {
        let dir = Path::new(&h.profile)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        if dir != host.helper_install_dir {
            out.push(format!("helper.json's folder {}", dir.display()));
        }
    }
    let profile_conf = host.native_profile_dir().join("client.conf");
    if let Ok(conf) = std::fs::read_to_string(&profile_conf) {
        let (_, legacy) = relocated_client_conf(
            &conf,
            &host.helper_legacy_dir.to_string_lossy(),
            &host.helper_install_dir.to_string_lossy(),
        );
        if legacy {
            out.push(format!(
                "client.conf names {}",
                host.helper_legacy_dir.display()
            ));
        }
    }
    if launch_agent_plist(host, LEGACY_AGENT_LABEL).is_file() {
        out.push(format!("the LaunchAgent {LEGACY_AGENT_LABEL}"));
    }
    Ok(out)
}

fn helper_waiting(host: &NativeHostSteps) -> Option<String> {
    if host.helper_legacy_dir.exists() {
        return Some(format!(
            "the root helper still runs from {}",
            host.helper_legacy_dir.display()
        ));
    }
    let installed = host.helper_install_dir.join("client.conf");
    let legacy_str = host.helper_legacy_dir.to_string_lossy();
    let install_str = host.helper_install_dir.to_string_lossy();
    if let Ok(conf) = std::fs::read_to_string(&installed)
        && relocated_client_conf(&conf, &legacy_str, &install_str).1
    {
        return Some(format!(
            "{} names {}",
            installed.display(),
            host.helper_legacy_dir.display()
        ));
    }
    let profile_conf = host.native_profile_dir().join("client.conf");
    if let Ok(conf) = std::fs::read_to_string(&profile_conf)
        && relocated_client_conf(&conf, &legacy_str, &install_str).1
    {
        return Some(format!(
            "the profile's client.conf names {}",
            host.helper_legacy_dir.display()
        ));
    }
    if let (Ok(inst_meta), Ok(prof_meta)) = (
        std::fs::metadata(&installed),
        std::fs::metadata(&profile_conf),
    ) && let (Ok(inst_t), Ok(prof_t)) = (inst_meta.modified(), prof_meta.modified())
        && prof_t > inst_t
    {
        return Some(format!(
            "{} predates the profile's client.conf",
            installed.display()
        ));
    }
    None
}

pub(crate) async fn check_rename(host: &NativeHostSteps, gateway: Option<&Gateway>) -> StepReading {
    if let Err(err) = load_native_settings(&host.native_settings_path()) {
        return StepReading::lacks(err);
    }
    let where_str = match gateway {
        Some(gw) => match gw.rules(None).await {
            Ok(rules) if !rules.dns_address.is_empty() => format!(" at {}", rules.dns_address),
            _ => String::new(),
        },
        None => String::new(),
    };
    let pending = match rename_pending(host) {
        Ok(p) => p,
        Err(err) => return StepReading::lacks(err),
    };
    if !pending.is_empty() {
        return StepReading::lacks(format!("still named the first way: {}", pending.join(", ")));
    }
    if let Some(waiting) = helper_waiting(host) {
        let Some(helper_bin) = host.companion("sw-vpn-helper") else {
            return StepReading::lacks(
                "no sw-vpn-helper beside somewhere or on PATH; make install-local installs it",
            );
        };
        let mut command = format!(
            "sudo {} install --from {}",
            helper_bin.display(),
            host.native_profile_dir().display()
        );
        if let Some(openvpn) = host
            .companion("sw-openvpn")
            .or_else(|| host.companion("forge-openvpn"))
        {
            command.push_str(&format!(" --openvpn {}", openvpn.display()));
        }
        return StepReading {
            holds: false,
            detail: format!(
                "the node is {NATIVE_HOSTNAME}{where_str}, its state in {}; {waiting} until you run {command}",
                host.native_state_dir().display()
            ),
            fix: Some(json!({
                "kind": "copy",
                "title": format!("Copy {command}"),
                "args": [command],
            })),
        };
    }
    StepReading::holds(format!(
        "the node is {NATIVE_HOSTNAME}{where_str}, its state in {}, the root helper in {}",
        host.native_state_dir().display(),
        host.helper_install_dir.display()
    ))
}

pub(crate) async fn root_rename(
    host: &NativeHostSteps,
    _gateway: Option<&Gateway>,
) -> Result<RootWork, StepError> {
    let _ = load_native_settings(&host.native_settings_path()).map_err(StepError::Failed)?;
    let pending = rename_pending(host).map_err(StepError::Failed)?;
    if !pending.is_empty() {
        apply_user_rename(host).await?;
    }
    if helper_waiting(host).is_none() {
        return Err(StepError::Failed(format!(
            "nothing of the rename needs root: the root helper and its profile no longer name {}",
            host.helper_legacy_dir.display()
        )));
    }
    if host.companion("sw-vpn-helper").is_none() {
        return Err(StepError::Failed(
            "no sw-vpn-helper beside somewhere or on PATH; make install-local installs it".into(),
        ));
    }
    let account = host.local_account().await?;
    Ok(RootWork {
        account,
        purpose: format!(
            "Forge moves the work VPN's root helper from {} to {} and its LaunchDaemon to the final name, with the profile that names the new folder: the helper runs as root to open the VPN tunnel and set its routes.",
            host.helper_legacy_dir.display(),
            host.helper_install_dir.display()
        ),
    })
}

async fn apply_user_rename(host: &NativeHostSteps) -> Result<(), StepError> {
    let uid = host.local_uid().await?;
    let legacy_plist = launch_agent_plist(host, LEGACY_AGENT_LABEL);
    if legacy_plist.exists() {
        let _ = host
            .runner
            .run(ProcessRequest {
                program: "launchctl".into(),
                args: vec!["bootout".into(), format!("gui/{uid}/{LEGACY_AGENT_LABEL}")],
                stdin: None,
                timeout: SignedDuration::from_secs(15),
                output_cap: 16 << 10,
            })
            .await;
        let _ = sw_store::durable::remove(&legacy_plist);
    }
    let legacy = legacy_state_dir(host);
    let target = host.native_state_dir();
    if let Ok(entries) = std::fs::read_dir(&legacy) {
        let items: Vec<_> = entries.filter_map(Result::ok).collect();
        for entry in &items {
            let name = entry.file_name();
            if name != "control.sock" && target.join(&name).exists() {
                return Err(StepError::Failed(format!(
                    "{} is already there; move {} by hand",
                    target.join(&name).display(),
                    entry.path().display()
                )));
            }
        }
        std::fs::create_dir_all(&target)
            .map_err(|e| StepError::Failed(format!("{}: {e}", target.display())))?;
        for entry in &items {
            let name = entry.file_name();
            if name == "control.sock" {
                let _ = sw_store::durable::remove(&entry.path());
            } else {
                sw_store::durable::rename(&entry.path(), &target.join(&name))
                    .map_err(|e| StepError::Failed(e.to_string()))?;
            }
        }
        let _ = std::fs::remove_dir(&legacy);
    }
    let settings_path = host.native_settings_path();
    let mut s: NativeSettings = serde_json::from_slice(
        &std::fs::read(&settings_path).map_err(|e| StepError::Failed(e.to_string()))?,
    )
    .map_err(|e| StepError::Failed(e.to_string()))?;
    let target_str = target.to_string_lossy().into_owned();
    if s.hostname != NATIVE_HOSTNAME || s.state_dir != target_str {
        s.hostname = NATIVE_HOSTNAME.into();
        s.state_dir = target_str;
        let mut raw =
            serde_json::to_vec_pretty(&s).map_err(|e| StepError::Failed(e.to_string()))?;
        raw.push(b'\n');
        write_private(&settings_path, &raw)?;
    }
    let profile_conf = host.native_profile_dir().join("client.conf");
    if let Ok(conf) = std::fs::read_to_string(&profile_conf) {
        let (updated, changed) = relocated_client_conf(
            &conf,
            &host.helper_legacy_dir.to_string_lossy(),
            &host.helper_install_dir.to_string_lossy(),
        );
        if changed {
            write_private(&profile_conf, updated.as_bytes())?;
        }
    }
    Ok(())
}
