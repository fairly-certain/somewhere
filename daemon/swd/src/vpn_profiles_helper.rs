//! Helper-socket discovery, v2 content-only payload building, and lazy helper spawning
//! for [`crate::vpn_profiles::HostVpnProfileStore`].

use std::path::PathBuf;
use std::process::Stdio;

use sw_compute::UnixHttp;
use sw_family_vpn::{
    GatewayCapabilityCheck, HelperVersion, MultiGateway, ProfileConnectRequest, VpnDriver,
};

use crate::vpn_gateway_probes::HELPER_INSTALL_CMD;
use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile, read_auth_file};
use crate::vpn_profiles_netd::ActiveVpnBackend;

const EXPECTED_PHASE2_FEATURES: &[&str] = &["bound_egress", "event_self_heal"];

/// Wire response from `sw-vpnd multi`'s `GET /v1/version`, including Phase 2
/// negotiated capabilities and any startup profile restore errors.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct HelperVersionResponse {
    #[serde(default)]
    pub(crate) protocol: u32,
    #[serde(default)]
    pub(crate) root_mode: bool,
    #[serde(default)]
    pub(crate) binary_sha256: Option<String>,
    #[serde(default)]
    pub(crate) openvpn_binary: Option<String>,
    #[serde(default)]
    pub(crate) openvpn_sha256: Option<String>,
    #[serde(default)]
    pub(crate) state_dir: Option<String>,
    #[serde(default)]
    pub(crate) warning: Option<String>,
    #[serde(default)]
    pub(crate) features: Vec<String>,
    #[serde(default)]
    pub(crate) restore_errors: Vec<String>,
}

impl HelperVersionResponse {
    pub(crate) fn to_helper_version(&self) -> HelperVersion {
        HelperVersion {
            protocol: self.protocol,
            root_mode: self.root_mode,
            binary_sha256: self.binary_sha256.clone(),
            openvpn_binary: self.openvpn_binary.clone(),
            openvpn_sha256: self.openvpn_sha256.clone(),
            state_dir: self.state_dir.clone(),
            warning: self.warning.clone(),
        }
    }
}

pub(crate) async fn query_helper_version_response(
    socket: PathBuf,
) -> Result<HelperVersionResponse, String> {
    query_helper_version_response_with(&crate::http::UnixClient, socket).await
}

pub(crate) async fn query_helper_version_response_with(
    http: &dyn UnixHttp,
    socket: PathBuf,
) -> Result<HelperVersionResponse, String> {
    let resp = http
        .request(sw_compute::HttpRequest {
            socket: socket.clone(),
            method: "GET".into(),
            path: "/v1/version".into(),
            headers: Vec::new(),
            body: None,
            timeout: jiff::SignedDuration::from_secs(3),
            limit: 64 << 10,
            transfer: sw_compute::Transfer::InMemory,
        })
        .await
        .map_err(|e| format!("multi-vpn socket unreachable: {e}"))?;
    if resp.status == 404 {
        if let Ok(hello) = http
            .request(sw_compute::HttpRequest {
                socket,
                method: "GET".into(),
                path: "/v1/hello".into(),
                headers: Vec::new(),
                body: None,
                timeout: jiff::SignedDuration::from_secs(3),
                limit: 64 << 10,
                transfer: sw_compute::Transfer::InMemory,
            })
            .await
            && hello.status == 200
            && serde_json::from_slice::<sw_family_vpn::NetdHello>(&hello.body)
                .is_ok_and(|h| h.protocol == sw_family_vpn::NETD_PROTOCOL)
        {
            return Ok(HelperVersionResponse {
                protocol: 2,
                features: vec![
                    "bound_egress".into(),
                    "event_self_heal".into(),
                    "gateway_v1".into(),
                ],
                ..HelperVersionResponse::default()
            });
        }
        return Ok(HelperVersionResponse {
            protocol: 1,
            ..HelperVersionResponse::default()
        });
    }
    if resp.status != 200 {
        return Err(format!(
            "multi-vpn GET /v1/version returned {}",
            resp.status
        ));
    }
    let mut parsed: HelperVersionResponse = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("multi-vpn /v1/version invalid JSON: {e}"))?;
    if parsed.protocol == 0 {
        parsed.protocol = 1;
    }
    Ok(parsed)
}

pub(crate) fn evaluate_helper_version_response(
    helper_res: Result<HelperVersionResponse, String>,
) -> (u32, Option<String>, Vec<GatewayCapabilityCheck>) {
    let ver = match helper_res {
        Ok(ver) => ver,
        Err(err) => {
            let (proto, warn, check) = crate::vpn_gateway_probes::evaluate_helper_version(Err(err));
            return (proto, warn, vec![check]);
        }
    };
    let (protocol, warning, mut helper_check) =
        crate::vpn_gateway_probes::evaluate_helper_version(Ok(ver.to_helper_version()));
    if ver.protocol >= 2 && !ver.features.is_empty() {
        let missing: Vec<&str> = EXPECTED_PHASE2_FEATURES
            .iter()
            .copied()
            .filter(|feat| !ver.features.iter().any(|f| f == feat))
            .collect();
        if missing.is_empty() {
            helper_check
                .detail
                .push_str(&format!(" Negotiated {} feature(s).", ver.features.len()));
        } else {
            helper_check.detail.push_str(&format!(
                " Negotiated {} feature(s); missing expected Phase 2 feature(s): {}.",
                ver.features.len(),
                missing.join(", ")
            ));
            if helper_check.state == "ok" {
                helper_check.state = "warn".into();
            }
            if helper_check.fix.is_none() {
                helper_check.fix = Some(format!("Upgrade helper: {HELPER_INSTALL_CMD}"));
            }
        }
    }
    let mut checks = vec![helper_check];
    if !ver.restore_errors.is_empty() {
        checks.push(GatewayCapabilityCheck {
            capability: "helper_restore".into(),
            state: "fail".into(),
            detail: format!(
                "VPN helper reported {} startup profile restore error(s): {}",
                ver.restore_errors.len(),
                ver.restore_errors.join("; ")
            ),
            fix: Some(
                "Inspect or re-upsert the affected VPN profile(s) and verify the helper desired-state store."
                    .into(),
            ),
        });
    }
    (protocol, warning, checks)
}

impl HostVpnProfileStore {
    pub(crate) fn active_gateway(&self) -> MultiGateway {
        if !self.allow_host_root_socket {
            return self.multi_gateway.clone();
        }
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

    pub(crate) async fn sync_upsert_to_helper(
        &self,
        cfg: &MultiConfigFile,
        stored: &StoredConfigProfile,
        make_default: bool,
    ) -> Result<(), String> {
        let gw = match self.probe_running_backend().await {
            Some(ActiveVpnBackend::Netd(netd)) => {
                return self
                    .sync_netd_upsert(&netd, cfg, stored, make_default)
                    .await;
            }
            Some(ActiveVpnBackend::LegacyMulti(gw)) => gw,
            None => return Ok(()),
        };
        let Ok(live) = gw.list().await else {
            return Ok(());
        };
        if !cfg.default.is_empty()
            && cfg.default != stored.id
            && !live.contains_key(&cfg.default)
            && let Some(def_prof) = cfg.profiles.iter().find(|p| p.id == cfg.default)
        {
            self.push_profile_to_helper(&gw, def_prof)
                .await
                .map_err(|e| {
                    format!(
                        "saved vpns.yaml, but live helper rejected default profile '{}': {e}",
                        def_prof.id
                    )
                })?;
        }
        self.push_profile_to_helper(&gw, stored)
            .await
            .map_err(|e| {
                format!(
                    "saved vpns.yaml, but live helper rejected profile '{}': {e}",
                    stored.id
                )
            })?;
        let target_default = if make_default {
            stored.id.as_str()
        } else {
            cfg.default.as_str()
        };
        if !target_default.is_empty() {
            gw.control("switch-default", target_default)
                .await
                .map_err(|e| {
                    format!(
                        "saved vpns.yaml, but live helper failed to switch default to '{target_default}': {e}"
                    )
                })?;
        }
        Ok(())
    }

    pub(crate) async fn sync_default_to_helper(
        &self,
        cfg: &MultiConfigFile,
        id: &str,
    ) -> Result<(), String> {
        let gw = match self.probe_running_backend().await {
            Some(ActiveVpnBackend::Netd(netd)) => {
                return self.sync_netd_default(&netd, cfg, id).await;
            }
            Some(ActiveVpnBackend::LegacyMulti(gw)) => gw,
            None => return Ok(()),
        };
        let Ok(live) = gw.list().await else {
            return Ok(());
        };
        if !live.contains_key(id)
            && let Some(def_prof) = cfg.profiles.iter().find(|p| p.id == id)
        {
            self.push_profile_to_helper(&gw, def_prof)
                .await
                .map_err(|e| {
                    format!("saved vpns.yaml, but live helper rejected profile '{id}': {e}")
                })?;
        }
        gw.control("switch-default", id).await.map_err(|e| {
            format!("saved vpns.yaml, but live helper failed to switch default to '{id}': {e}")
        })?;
        Ok(())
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
            return Err(format!(
                "SW_VPN_HELPER_UPGRADE_REQUIRED: installed privileged VPN helper speaks legacy protocol v1; run `{HELPER_INSTALL_CMD}` to upgrade to v2"
            ));
        }
        if let Ok(val) = serde_json::to_value(stored) {
            gw.upsert_profile(val).await?;
        }
        Ok(())
    }

    pub(crate) async fn connect_via_legacy_multi(
        &self,
        gw: &MultiGateway,
        stored: &StoredConfigProfile,
        req: &ProfileConnectRequest,
    ) -> Result<(), String> {
        if let Some(code) = req.code.as_deref() {
            gw.submit_code(&req.id, req.attempt_id.as_deref(), code)
                .await?;
            return Ok(());
        }
        // Always verify protocol version & sync profile (v2 metadata-only upserts
        // hot-apply without tearing down connected tunnels).
        let live_map = gw.list().await.unwrap_or_default();
        let keep_existing = live_map
            .get(&req.id)
            .is_some_and(|st| st.state == "connected" || st.state == "needs_code");
        if !keep_existing {
            self.push_profile_to_helper(gw, stored).await?;
        }
        let stored_auth = read_auth_file(stored.auth_file.as_deref());
        let username = stored_auth
            .as_ref()
            .map(|a| a.username.as_str())
            .filter(|s| !s.is_empty());
        let password = req.password_override.as_deref().or_else(|| {
            stored_auth
                .as_ref()
                .map(|a| a.password.as_str())
                .filter(|s| !s.is_empty())
        });
        let passphrase = stored_auth
            .as_ref()
            .map(|a| a.passphrase.as_str())
            .filter(|s| !s.is_empty());
        gw.control_up_with_credentials(&req.id, username, password, passphrase)
            .await?;
        Ok(())
    }

    pub(crate) fn find_companion_binary(&self, name: &str) -> Option<PathBuf> {
        self.companion_dirs
            .iter()
            .map(|d| d.join(name))
            .chain(std::iter::once(
                self.home.join(".local").join("bin").join(name),
            ))
            .chain(std::env::var_os("PATH").into_iter().flat_map(|paths| {
                std::env::split_paths(&paths)
                    .map(|d| d.join(name))
                    .collect::<Vec<_>>()
            }))
            .find(|p| p.is_file())
    }

    fn find_sw_vpnd(&self) -> Option<PathBuf> {
        self.find_companion_binary("sw-vpnd")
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

    pub(crate) async fn wait_multi_ready(
        &self,
        gw: &MultiGateway,
        timeout_secs: i64,
        step_ms: i64,
    ) -> bool {
        let deadline = self.clock.now() + jiff::SignedDuration::from_secs(timeout_secs);
        while self.clock.now() < deadline {
            if gw.list().await.is_ok() {
                return true;
            }
            self.clock
                .sleep(jiff::SignedDuration::from_millis(step_ms))
                .await;
        }
        false
    }

    pub(crate) async fn ensure_multi_running(&self) -> Result<MultiGateway, String> {
        let gw = self.active_gateway();
        if gw.list().await.is_ok() {
            return Ok(gw);
        }
        // NEVER spawn an unprivileged user-mode helper when the root LaunchDaemon / systemd
        // unit is installed; wait with backoff up to 15s for the root service to come up.
        if self.allow_host_root_socket && crate::vpn::is_root_multi_helper_installed() {
            let root_gw = self
                .multi_gateway
                .with_socket(crate::vpn::root_multi_socket());
            if self.wait_multi_ready(&root_gw, 15, 250).await {
                return Ok(root_gw);
            }
            return Err(format!(
                "privileged multi-VPN helper is installed but {} did not answer within 15s; check service logs or run `{HELPER_INSTALL_CMD}`",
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

        if self.wait_multi_ready(&self.multi_gateway, 6, 150).await {
            return Ok(self.multi_gateway.clone());
        }
        Err(format!(
            "sw-vpnd multi did not start on {}; check {}",
            self.multi_gateway.socket.display(),
            log_path.display()
        ))
    }
}
