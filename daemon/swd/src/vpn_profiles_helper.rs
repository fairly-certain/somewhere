//! Helper-socket discovery, v2 content-only payload building, and lazy helper spawning
//! for [`crate::vpn_profiles::HostVpnProfileStore`].

use std::path::PathBuf;
use std::process::Stdio;

use sw_family_vpn::{MultiGateway, VpnDriver};

use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_io::{StoredConfigProfile, read_auth_file};

impl HostVpnProfileStore {
    pub(crate) fn active_gateway(&self) -> MultiGateway {
        let root = crate::vpn::root_multi_socket();
        let sock = if root.exists() {
            root
        } else {
            let legacy = crate::vpn::legacy_multi_socket(&self.home);
            if legacy.exists() {
                legacy
            } else if crate::vpn::is_root_multi_helper_installed() {
                root
            } else {
                self.multi_gateway.socket.clone()
            }
        };
        self.multi_gateway.with_socket(sock)
    }

    pub(crate) fn build_v2_profile_payload(
        &self,
        stored: &StoredConfigProfile,
    ) -> Result<serde_json::Value, String> {
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), serde_json::json!(stored.id));
        obj.insert("driver".into(), serde_json::json!(stored.driver));
        if let Some(ref mode) = stored.routing_mode {
            obj.insert("routing_mode".into(), serde_json::json!(mode));
        }
        if let Some(ref target) = stored.target {
            obj.insert("target".into(), serde_json::json!(target));
        }
        if let Some(ref proto) = stored.protocol {
            obj.insert("protocol".into(), serde_json::json!(proto));
        }
        if !stored.domains.is_empty() {
            obj.insert("domains".into(), serde_json::json!(stored.domains));
        }
        if !stored.routes.is_empty() {
            obj.insert("routes".into(), serde_json::json!(stored.routes));
        }
        if !stored.dns.is_empty() {
            obj.insert("dns".into(), serde_json::json!(stored.dns));
        }
        if let Some(ref pref) = stored.synthetic_prefix {
            obj.insert("synthetic_prefix".into(), serde_json::json!(pref));
        }
        if let Some(ref socks) = stored.socks_listen {
            obj.insert("socks_listen".into(), serde_json::json!(socks));
        }
        if let Some(ref http) = stored.http_listen {
            obj.insert("http_listen".into(), serde_json::json!(http));
        }
        if let Some(ref mfa) = stored.mfa_mode {
            obj.insert("mfa_mode".into(), serde_json::json!(mfa));
        }
        if let Some(ref remote) = stored.remote {
            obj.insert("remote".into(), serde_json::json!(remote));
        }
        if let Some(mtu) = stored.mtu {
            obj.insert("mtu".into(), serde_json::json!(mtu));
        }
        obj.insert("priority".into(), serde_json::json!(stored.priority));
        obj.insert("enabled".into(), serde_json::json!(stored.enabled));
        if let Some(auth) = read_auth_file(stored.auth_file.as_deref())
            && !auth.username.is_empty()
        {
            obj.insert("username".into(), serde_json::json!(auth.username));
        }
        if let Some(cfg_path) = stored.config_file.as_deref() {
            let content = std::fs::read_to_string(cfg_path)
                .map_err(|e| format!("read stored VPN config {cfg_path}: {e}"))?;
            match stored.driver {
                VpnDriver::OpenVpn => {
                    let base_dir = std::path::Path::new(cfg_path).parent();
                    let sanitized = sw_family_vpn::ovpn_sanitize::sanitize_ovpn_for_v2_helper(
                        &content, base_dir,
                    );
                    obj.insert("ovpn".into(), serde_json::json!(sanitized.content));
                }
                VpnDriver::WireGuard => {
                    obj.insert("wg_config".into(), serde_json::json!(content));
                }
                _ => {}
            }
        }
        Ok(serde_json::Value::Object(obj))
    }

    pub(crate) async fn push_profile_to_helper(
        &self,
        gw: &MultiGateway,
        stored: &StoredConfigProfile,
    ) -> Result<(), String> {
        let ver = gw.version().await?;
        if ver.protocol >= 2 {
            let payload = self.build_v2_profile_payload(stored)?;
            gw.upsert_profile(payload).await?;
            return Ok(());
        }
        if ver.root_mode || crate::vpn::is_root_multi_helper_installed() {
            return Err(
                "SW_VPN_HELPER_UPGRADE_REQUIRED: installed privileged VPN helper speaks legacy protocol v1; run `sudo sw admin vpn multi-helper install` to upgrade to v2"
                    .into(),
            );
        }
        if let Ok(val) = serde_json::to_value(stored) {
            gw.upsert_profile(val).await?;
        }
        Ok(())
    }

    fn find_sw_vpnd(&self) -> Option<PathBuf> {
        self.companion_dirs
            .iter()
            .map(|d| d.join("sw-vpnd"))
            .chain(std::iter::once(
                self.home.join(".local").join("bin").join("sw-vpnd"),
            ))
            .chain(std::env::var_os("PATH").into_iter().flat_map(|paths| {
                std::env::split_paths(&paths)
                    .map(|d| d.join("sw-vpnd"))
                    .collect::<Vec<_>>()
            }))
            .find(|p| p.is_file())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "append-only diagnostic log for long-lived sw-vpnd multi daemon"
    )]
    fn open_multi_log(&self) -> Result<(PathBuf, std::fs::File, std::fs::File), String> {
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("create {}: {e}", self.state_dir.display()))?;
        let log_path = self.state_dir.join("multi.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("open {}: {e}", log_path.display()))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("clone log handle: {e}"))?;
        Ok((log_path, log_file, log_err))
    }

    pub(crate) async fn ensure_multi_running(&self) -> Result<MultiGateway, String> {
        let gw = self.active_gateway();
        if gw.list().await.is_ok() {
            return Ok(gw);
        }
        // NEVER spawn an unprivileged user-mode helper when the root LaunchDaemon / systemd
        // unit is installed; wait with backoff up to 15s for the root service to come up.
        if crate::vpn::is_root_multi_helper_installed() {
            let deadline = self.clock.now() + jiff::SignedDuration::from_secs(15);
            while self.clock.now() < deadline {
                let probed = self.active_gateway();
                if probed.list().await.is_ok() {
                    return Ok(probed);
                }
                self.clock
                    .sleep(jiff::SignedDuration::from_millis(250))
                    .await;
            }
            return Err(format!(
                "privileged multi-VPN helper is installed but {} did not answer within 15s; check service logs or run `sudo sw admin vpn multi-helper install`",
                crate::vpn::root_multi_socket().display()
            ));
        }
        let bin = self.find_sw_vpnd().ok_or_else(|| {
            "sw-vpnd binary not found beside swd or on PATH; reinstall Somewhere binaries"
                .to_owned()
        })?;
        let (log_path, log_file, log_err) = self.open_multi_log()?;
        #[expect(
            clippy::disallowed_methods,
            reason = "long-lived sw-vpnd multi daemon spawned through crate::spawn_tokio"
        )]
        let mut cmd = tokio::process::Command::new(&bin);
        cmd.arg("multi")
            .arg("--no-autostart")
            .arg("--config")
            .arg(&self.vpns_yaml)
            .arg("--socket")
            .arg(&self.multi_gateway.socket)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        let _child = crate::spawn_tokio(&mut cmd)
            .map_err(|e| format!("spawn {} multi: {e}", bin.display()))?;

        let deadline = self.clock.now() + jiff::SignedDuration::from_secs(6);
        while self.clock.now() < deadline {
            if self.multi_gateway.list().await.is_ok() {
                return Ok(self.multi_gateway.clone());
            }
            self.clock
                .sleep(jiff::SignedDuration::from_millis(150))
                .await;
        }
        Err(format!(
            "sw-vpnd multi did not start on {}; check {}",
            self.multi_gateway.socket.display(),
            log_path.display()
        ))
    }
}
