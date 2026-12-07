//! Native `sw.net.v1` (`sw-netd`) client wiring, zero-disk secret separation, and daemon
//! auto-spawn for [`crate::vpn_profiles::HostVpnProfileStore`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::{Map, Value, json};
use sw_family_vpn::{
    LiveProfileStatus, MultiGateway, NetdClient, NetdProfileMeta, NetdProfileStatus,
    NetdUpsertProfileRequest, ProfileConnectRequest, VpnDriver, split_ovpn_for_netd,
    split_wireguard_for_netd,
};

use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile, read_auth_file};

/// Active local VPN control-plane backend: native `sw.net.v1` (`sw-netd`) preferred, with
/// seamless fallback to legacy `sw-vpnd multi`.
#[derive(Debug, Clone)]
pub(crate) enum ActiveVpnBackend {
    Netd(NetdClient),
    LegacyMulti(MultiGateway),
}

fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn insert_str(map: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(v) = val.filter(|s| !s.is_empty()) {
        map.insert(key.into(), json!(v));
    }
}

fn is_compat_default(prof: &NetdProfileStatus) -> bool {
    prof.meta
        .config
        .get("compat_default")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn normalize_openconnect_mode(protocol: Option<&str>) -> String {
    match protocol
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "gp" | "globalprotect" => "gp".into(),
        "pulse" | "nc" | "juniper" => "pulse".into(),
        "fortinet" | "fortigate" => "fortinet".into(),
        _ => "anyconnect".into(),
    }
}

fn extend_unique(dst: &mut Vec<String>, items: &[String]) {
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
            dst.push(trimmed.to_owned());
        }
    }
}

impl HostVpnProfileStore {
    pub(crate) fn active_netd_client(&self) -> NetdClient {
        if !self.allow_host_root_socket {
            return self.netd_client.clone();
        }
        let root = crate::vpn::root_netd_socket();
        let sock = if root.exists() || crate::vpn::is_root_netd_helper_installed() {
            root
        } else {
            let user = crate::vpn::user_netd_socket(&self.home);
            if user.exists() {
                user
            } else {
                self.netd_client.socket.clone()
            }
        };
        self.netd_client.with_socket(sock)
    }

    pub(crate) async fn probe_running_backend(&self) -> Option<ActiveVpnBackend> {
        let netd = self.active_netd_client();
        if netd.hello().await.is_ok() {
            return Some(ActiveVpnBackend::Netd(netd));
        }
        let gw = self.active_gateway();
        if gw.list().await.is_ok() {
            return Some(ActiveVpnBackend::LegacyMulti(gw));
        }
        None
    }

    pub(crate) async fn fetch_live_statuses(&self) -> BTreeMap<String, LiveProfileStatus> {
        match self.probe_running_backend().await {
            Some(ActiveVpnBackend::Netd(netd)) => {
                netd.list_live_statuses().await.unwrap_or_default()
            }
            Some(ActiveVpnBackend::LegacyMulti(gw)) => gw.list().await.unwrap_or_default(),
            None => BTreeMap::new(),
        }
    }

    /// Builds a strictly secret-free `sw.net.v1` profile upsert request paired with ephemeral
    /// in-memory connect secrets. Passwords, passphrases, WireGuard private/preshared keys, and
    /// inline OpenVPN secret blocks are placed exclusively in the returned secret map.
    pub(crate) fn build_netd_profile_and_secrets(
        &self,
        stored: &StoredConfigProfile,
        is_default: bool,
        password_override: Option<&str>,
    ) -> Result<(NetdUpsertProfileRequest, BTreeMap<String, String>), String> {
        let driver = match stored.driver {
            VpnDriver::HostInterface => "hostiface",
            other => other.as_str(),
        };
        let mode = match driver {
            "wireguard" => Some("userspace-netstack".to_owned()),
            "openconnect" => Some(normalize_openconnect_mode(stored.protocol.as_deref())),
            "tailscale" => Some("tsnet-gateway".to_owned()),
            "hostiface" => Some("enrolled-interface".to_owned()),
            _ => None,
        };

        let mut endpoint = trim_non_empty(stored.remote.as_deref().or(stored.target.as_deref()));
        let mut dns_servers = stored.dns.clone();
        let mut domains = stored.domains.clone();
        let mut routes = stored.routes.clone();
        let mut mtu = stored.mtu.map(u32::from);
        let mut config = Map::new();
        let mut secrets = BTreeMap::new();

        if let Some(cfg_path) = stored
            .config_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            match stored.driver {
                VpnDriver::OpenVpn => {
                    let content = std::fs::read_to_string(cfg_path)
                        .map_err(|e| format!("read stored VPN config {cfg_path}: {e}"))?;
                    let (public_ovpn, ovpn_secrets) =
                        split_ovpn_for_netd(&content, Path::new(cfg_path).parent())?;
                    config.insert("ovpn".into(), json!(public_ovpn));
                    secrets.extend(ovpn_secrets);
                }
                VpnDriver::WireGuard => {
                    let content = std::fs::read_to_string(cfg_path)
                        .map_err(|e| format!("read stored VPN config {cfg_path}: {e}"))?;
                    let (wg_cfg, wg_secrets) = split_wireguard_for_netd(&content)?;
                    config = wg_cfg.to_config_map(&stored.routes, &stored.dns);
                    secrets.extend(wg_secrets);
                    extend_unique(&mut routes, &wg_cfg.allowed_ips);
                    extend_unique(&mut dns_servers, &wg_cfg.dns_servers);
                    extend_unique(&mut domains, &wg_cfg.dns_domains);
                    if endpoint.is_none() {
                        endpoint = trim_non_empty(wg_cfg.endpoint.as_deref());
                    }
                    if mtu.is_none() {
                        mtu = wg_cfg.mtu.filter(|&m| m > 0);
                    }
                }
                _ => {}
            }
        }

        for (k, v) in [
            ("compat_routing_mode", stored.routing_mode.as_deref()),
            ("compat_socks_listen", stored.socks_listen.as_deref()),
            ("compat_http_listen", stored.http_listen.as_deref()),
            ("mfa_mode", stored.mfa_mode.as_deref()),
            ("protocol", stored.protocol.as_deref()),
        ] {
            insert_str(&mut config, k, v);
        }
        config.insert("compat_enabled".into(), json!(stored.enabled));
        config.insert("compat_priority".into(), json!(stored.priority));
        config.insert("compat_default".into(), json!(is_default));

        let auth = read_auth_file(stored.auth_file.as_deref()).unwrap_or_default();
        if !auth.username.is_empty() {
            config.insert("username".into(), json!(auth.username));
            secrets.insert("username".into(), auth.username);
        }
        let password = password_override
            .filter(|s| !s.is_empty())
            .or_else(|| (!auth.password.is_empty()).then_some(auth.password.as_str()));
        if let Some(pw) = password {
            secrets.insert("password".into(), pw.to_owned());
            if stored.driver == VpnDriver::Tailscale {
                secrets.insert("ts_auth_key".into(), pw.to_owned());
            }
        }
        if !auth.passphrase.is_empty() {
            secrets.insert("passphrase".into(), auth.passphrase);
        }

        let meta = NetdProfileMeta {
            id: stored.id.clone(),
            driver: driver.to_owned(),
            mode,
            endpoint,
            dns_servers,
            domains,
            routes,
            mtu,
            config,
            ..NetdProfileMeta::default()
        };
        Ok((
            NetdUpsertProfileRequest {
                meta,
                expected_revision: None,
            },
            secrets,
        ))
    }

    async fn upsert_netd_default_flag(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        existing: &NetdProfileStatus,
        is_default: bool,
    ) -> Result<(), String> {
        let req = if let Some(prof) = self.find_profile(cfg, &existing.meta.id) {
            self.build_netd_profile_and_secrets(&prof, is_default, None)?
                .0
        } else {
            let mut meta = existing.meta.clone();
            meta.config
                .insert("compat_default".into(), json!(is_default));
            NetdUpsertProfileRequest {
                meta,
                expected_revision: None,
            }
        };
        netd.upsert_profile(&req, None).await?;
        Ok(())
    }

    async fn reconcile_netd_defaults(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        profiles: &[NetdProfileStatus],
        target_default: &str,
        skip_id: &str,
    ) -> Result<(), String> {
        for existing in profiles {
            if existing.meta.id == skip_id {
                continue;
            }
            let want = !target_default.is_empty() && existing.meta.id == target_default;
            if is_compat_default(existing) != want {
                self.upsert_netd_default_flag(netd, cfg, existing, want)
                    .await
                    .map_err(|e| {
                        format!(
                            "saved vpns.yaml, but live helper failed to update default state on '{}': {e}",
                            existing.meta.id
                        )
                    })?;
            }
        }
        Ok(())
    }

    pub(crate) async fn sync_netd_upsert(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        stored: &StoredConfigProfile,
        make_default: bool,
    ) -> Result<(), String> {
        let snapshot = netd.status().await.map_err(|e| {
            format!("saved vpns.yaml, but live helper failed to report status: {e}")
        })?;
        let target_default = if make_default {
            &stored.id
        } else {
            &cfg.default
        };

        if !target_default.is_empty()
            && target_default != &stored.id
            && !snapshot
                .profiles
                .iter()
                .any(|p| p.meta.id == *target_default)
            && let Some(def_prof) = self.find_profile(cfg, target_default)
        {
            let (req, _) = self.build_netd_profile_and_secrets(&def_prof, true, None)?;
            netd.upsert_profile(&req, None).await.map_err(|e| {
                format!(
                    "saved vpns.yaml, but live helper rejected default profile '{}': {e}",
                    def_prof.id
                )
            })?;
        }

        let (req, _) =
            self.build_netd_profile_and_secrets(stored, target_default == &stored.id, None)?;
        netd.upsert_profile(&req, None).await.map_err(|e| {
            format!(
                "saved vpns.yaml, but live helper rejected profile '{}': {e}",
                stored.id
            )
        })?;

        if !target_default.is_empty() {
            self.reconcile_netd_defaults(netd, cfg, &snapshot.profiles, target_default, &stored.id)
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn sync_netd_default(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        id: &str,
    ) -> Result<(), String> {
        let snapshot = netd.status().await.map_err(|e| {
            format!("saved vpns.yaml, but live helper failed to report status: {e}")
        })?;
        if let Some(target_prof) = self.find_profile(cfg, id) {
            let (req, _) = self.build_netd_profile_and_secrets(&target_prof, true, None)?;
            netd.upsert_profile(&req, None).await.map_err(|e| {
                format!("saved vpns.yaml, but live helper failed to switch default to '{id}': {e}")
            })?;
        } else if let Some(existing) = snapshot.profiles.iter().find(|p| p.meta.id == id) {
            self.upsert_netd_default_flag(netd, cfg, existing, true)
                .await
                .map_err(|e| {
                    format!(
                        "saved vpns.yaml, but live helper failed to switch default to '{id}': {e}"
                    )
                })?;
        }
        self.reconcile_netd_defaults(netd, cfg, &snapshot.profiles, id, id)
            .await
    }

    pub(crate) async fn connect_via_netd(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        stored: &StoredConfigProfile,
        req: &ProfileConnectRequest,
    ) -> Result<(), String> {
        if let Some(code) = req.code.as_deref() {
            return netd
                .submit_code(&req.id, req.attempt_id.as_deref(), code, None)
                .await;
        }
        let live_map = netd.list_live_statuses().await.unwrap_or_default();
        let live_default = live_map.values().find(|l| l.default).map(|l| l.id.as_str());
        let is_default = live_default.map_or_else(
            || {
                cfg.default == stored.id
                    || (cfg.default.is_empty()
                        && (stored.id == sw_config::DEFAULT_VPN_ID
                            || self.merged_profiles(cfg).len() == 1))
            },
            |def| def == stored.id,
        );
        let (upsert_req, secrets) = self.build_netd_profile_and_secrets(
            stored,
            is_default,
            req.password_override.as_deref(),
        )?;
        let keep_existing = live_map
            .get(&req.id)
            .is_some_and(|st| st.state == "connected" || st.state == "needs_code");
        if !keep_existing {
            netd.upsert_profile(&upsert_req, None).await?;
        }
        netd.connect_profile(&req.id, &secrets, None, None).await?;
        Ok(())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "append-only diagnostic log for long-lived sw-netd daemon"
    )]
    fn open_netd_log(&self) -> Result<(PathBuf, std::fs::File, std::fs::File), String> {
        let netd_dir = crate::vpn::netd_state_dir(&self.home);
        for dir in [
            Some(netd_dir.as_path()),
            Some(netd_dir.join("state").as_path()),
            self.netd_client.socket.parent(),
            self.multi_gateway.socket.parent(),
        ]
        .into_iter()
        .flatten()
        {
            std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        let log_path = netd_dir.join("netd.log");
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

    async fn wait_netd_ready(&self, client: &NetdClient, timeout_secs: i64, step_ms: i64) -> bool {
        let deadline = self.clock.now() + jiff::SignedDuration::from_secs(timeout_secs);
        while self.clock.now() < deadline {
            if client.hello().await.is_ok() {
                return true;
            }
            self.clock
                .sleep(jiff::SignedDuration::from_millis(step_ms))
                .await;
        }
        false
    }

    pub(crate) async fn ensure_backend_running(&self) -> Result<ActiveVpnBackend, String> {
        if let Some(backend) = self.probe_running_backend().await {
            return Ok(backend);
        }
        if crate::vpn::is_root_netd_helper_installed() {
            let probed = self.active_netd_client();
            if self.wait_netd_ready(&probed, 15, 250).await {
                return Ok(ActiveVpnBackend::Netd(probed));
            }
            return Err(format!(
                "privileged sw-netd helper is installed but {} did not answer within 15s; check service logs",
                crate::vpn::root_netd_socket().display()
            ));
        }
        if crate::vpn::is_root_multi_helper_installed() {
            return self
                .ensure_multi_running()
                .await
                .map(ActiveVpnBackend::LegacyMulti);
        }
        if let Some(bin) = self.find_companion_binary("sw-netd") {
            let netd_dir = crate::vpn::netd_state_dir(&self.home);
            let (log_path, log_file, log_err) = self.open_netd_log()?;
            #[expect(
                clippy::disallowed_methods,
                reason = "long-lived sw-netd daemon spawned through crate::spawn_tokio"
            )]
            let mut cmd = tokio::process::Command::new(&bin);
            cmd.args(["serve", "--socket"])
                .arg(&self.netd_client.socket)
                .arg("--state-dir")
                .arg(netd_dir.join("state"))
                .arg("--run-dir")
                .arg(&netd_dir)
                .args(["--compat-vpnd", "--compat-socket"])
                .arg(&self.multi_gateway.socket)
                .arg("--vpns-config")
                .arg(&self.vpns_yaml)
                .arg("--no-autostart")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err));
            let _child = crate::spawn_tokio(&mut cmd)
                .map_err(|e| format!("spawn {} serve: {e}", bin.display()))?;
            if self.wait_netd_ready(&self.netd_client, 6, 150).await {
                return Ok(ActiveVpnBackend::Netd(self.netd_client.clone()));
            }
            return Err(format!(
                "sw-netd did not start on {}; check {}",
                self.netd_client.socket.display(),
                log_path.display()
            ));
        }
        self.ensure_multi_running()
            .await
            .map(ActiveVpnBackend::LegacyMulti)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex as StdMutex};

    use serde_json::{Value, json};
    use sw_compute::{Clock, HttpRequest, HttpResponse, ProcessError, UnixHttp};
    use sw_family_vpn::{
        NETD_PROTOCOL, NetdChallenge, NetdClient, NetdProfileStatus, NetdStatus,
        NetdUpsertProfileRequest, ProfileConnectRequest, ProfileUpsertRequest, VpnDriver,
        VpnProfileStore,
    };
    use sw_kernel::EffectFuture;

    use crate::vpn_profiles::HostVpnProfileStore;
    use crate::vpn_profiles_io::StoredConfigProfile;

    #[derive(Debug)]
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> jiff::Timestamp {
            "2026-12-07T12:00:00Z".parse().expect("ts")
        }
        fn sleep(&self, _duration: jiff::SignedDuration) -> EffectFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[derive(Debug, Default)]
    struct FakeNetdState {
        profiles: BTreeMap<String, NetdProfileStatus>,
        challenges: Vec<NetdChallenge>,
        require_challenge_for: BTreeSet<String>,
        put_raw_bodies: Vec<(String, String)>,
        connect_secrets: Vec<(String, BTreeMap<String, String>)>,
        supplied_challenges: Vec<(String, Value)>,
        disconnected_ids: Vec<String>,
        deleted_ids: Vec<String>,
        next_revision: u64,
    }

    #[derive(Debug, Default)]
    struct FakeNetdHttp {
        state: StdMutex<FakeNetdState>,
    }

    impl FakeNetdHttp {
        fn with_challenge_for(profile_id: &str) -> Self {
            let mut st = FakeNetdState::default();
            st.require_challenge_for.insert(profile_id.to_owned());
            Self {
                state: StdMutex::new(st),
            }
        }
    }

    impl UnixHttp for FakeNetdHttp {
        fn request(
            &self,
            req: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            let method = req.method;
            let path = req.path;
            let body = req.body.unwrap_or_default();
            Box::pin(async move {
                fn ok_json<T: serde::Serialize>(val: &T) -> HttpResponse {
                    HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(val).expect("serialize fake netd json"),
                        headers: Vec::new(),
                    }
                }

                if method == "GET" && path == "/v1/hello" {
                    return Ok(ok_json(&json!({
                        "protocol": NETD_PROTOCOL,
                        "daemon_instance_id": "netd-test-1",
                        "seq": 1,
                        "policy_rev": 1,
                        "drivers": {}
                    })));
                }
                if method == "GET" && path == "/v1/status" {
                    let st = self.state.lock().expect("lock");
                    let snapshot = NetdStatus {
                        daemon_instance_id: "netd-test-1".into(),
                        seq: 2,
                        policy_rev: 1,
                        dns_revision: 1,
                        profiles: st.profiles.values().cloned().collect(),
                        challenges: st.challenges.clone(),
                        uplinks: Vec::new(),
                        gateway: Default::default(),
                    };
                    return Ok(ok_json(&snapshot));
                }
                if method == "GET" && path == "/v1/challenges" {
                    let st = self.state.lock().expect("lock");
                    return Ok(ok_json(&json!({ "challenges": st.challenges })));
                }
                if method == "PUT"
                    && let Some(id) = path.strip_prefix("/v1/profiles/")
                    && !id.contains('/')
                {
                    let raw = String::from_utf8(body.clone()).expect("utf8 body");
                    let upsert: NetdUpsertProfileRequest =
                        serde_json::from_slice(&body).expect("parse upsert");
                    let mut st = self.state.lock().expect("lock");
                    st.put_raw_bodies.push((id.to_owned(), raw));
                    st.next_revision += 1;
                    let rev = st.next_revision;
                    let mut meta = upsert.meta;
                    meta.revision = rev;
                    let prev = st.profiles.get(id).cloned();
                    let status = NetdProfileStatus {
                        meta,
                        state: prev
                            .as_ref()
                            .map_or_else(|| "disconnected".into(), |p| p.state.clone()),
                        session_id: prev.as_ref().and_then(|p| p.session_id.clone()),
                        attempt_id: prev.as_ref().and_then(|p| p.attempt_id.clone()),
                        stats: json!({}),
                        ..NetdProfileStatus::default()
                    };
                    st.profiles.insert(id.to_owned(), status.clone());
                    return Ok(ok_json(&status));
                }
                if method == "POST"
                    && let Some(rest) = path.strip_prefix("/v1/profiles/")
                    && let Some(id) = rest.strip_suffix("/connect")
                {
                    let payload: Value = serde_json::from_slice(&body).expect("connect json");
                    let secrets: BTreeMap<String, String> = payload
                        .get("secrets")
                        .cloned()
                        .map(|v| serde_json::from_value(v).expect("secrets map"))
                        .unwrap_or_default();
                    let mut st = self.state.lock().expect("lock");
                    st.connect_secrets.push((id.to_owned(), secrets));
                    let needs_challenge = st.require_challenge_for.contains(id);
                    let Some(prof) = st.profiles.get_mut(id) else {
                        return Ok(HttpResponse {
                            status: 404,
                            body: br#"{"error":{"code":"SW_NET_NOT_FOUND","message":"unknown profile"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    };
                    let attempt = if needs_challenge {
                        let att = format!("att-{id}-1");
                        prof.state = "needs_auth".into();
                        prof.attempt_id = Some(att.clone());
                        Some(att)
                    } else {
                        prof.state = "connected".into();
                        prof.session_id = Some(format!("sess-{id}-1"));
                        prof.attempt_id = None;
                        None
                    };
                    let prof_clone = prof.clone();
                    if let Some(att) = attempt.clone() {
                        st.challenges.retain(|c| c.profile_id != id);
                        st.challenges.push(NetdChallenge {
                            id: format!("ch-{id}-1"),
                            daemon_instance_id: "netd-test-1".into(),
                            profile_id: id.to_owned(),
                            attempt_id: att,
                            responder_uid: 1000,
                            kind: "totp".into(),
                            prompt: "Enter 6-digit authenticator code:".into(),
                            url: None,
                        });
                    }
                    return Ok(ok_json(&json!({
                        "event": { "attempt_id": attempt.unwrap_or_default() },
                        "profile": prof_clone
                    })));
                }
                if method == "POST"
                    && let Some(rest) = path.strip_prefix("/v1/profiles/")
                    && let Some(id) = rest.strip_suffix("/disconnect")
                {
                    let mut st = self.state.lock().expect("lock");
                    st.disconnected_ids.push(id.to_owned());
                    st.challenges.retain(|c| c.profile_id != id);
                    let Some(prof) = st.profiles.get_mut(id) else {
                        return Ok(HttpResponse {
                            status: 404,
                            body: br#"{"error":{"code":"SW_NET_NOT_FOUND","message":"unknown profile"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    };
                    prof.state = "disconnected".into();
                    prof.attempt_id = None;
                    let prof_clone = prof.clone();
                    return Ok(ok_json(&json!({ "profile": prof_clone })));
                }
                if method == "DELETE"
                    && let Some(id) = path.strip_prefix("/v1/profiles/")
                    && !id.contains('/')
                {
                    let mut st = self.state.lock().expect("lock");
                    st.deleted_ids.push(id.to_owned());
                    st.challenges.retain(|c| c.profile_id != id);
                    let existed = st.profiles.remove(id).is_some();
                    if !existed {
                        return Ok(HttpResponse {
                            status: 404,
                            body: br#"{"error":{"code":"SW_NET_NOT_FOUND","message":"unknown profile"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    }
                    return Ok(ok_json(&json!({ "deleted": true })));
                }
                if method == "POST"
                    && let Some(rest) = path.strip_prefix("/v1/challenges/")
                    && let Some(ch_id) = rest.strip_suffix("/supply")
                {
                    let payload: Value = serde_json::from_slice(&body).expect("supply json");
                    let mut st = self.state.lock().expect("lock");
                    st.supplied_challenges.push((ch_id.to_owned(), payload));
                    let Some(pos) = st.challenges.iter().position(|c| c.id == ch_id) else {
                        return Ok(HttpResponse {
                            status: 404,
                            body: br#"{"error":{"code":"SW_NET_NOT_FOUND","message":"unknown challenge"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    };
                    let ch = st.challenges.remove(pos);
                    if let Some(prof) = st.profiles.get_mut(&ch.profile_id) {
                        prof.state = "connected".into();
                        prof.attempt_id = None;
                        prof.session_id = Some(format!("sess-{}-2", ch.profile_id));
                    }
                    return Ok(ok_json(&json!({ "ok": true })));
                }
                Ok(HttpResponse {
                    status: 404,
                    body: Vec::new(),
                    headers: Vec::new(),
                })
            })
        }
    }

    fn blank_upsert(id: &str) -> ProfileUpsertRequest {
        ProfileUpsertRequest {
            id: id.into(),
            driver: None,
            config_content: None,
            config_file: None,
            target: None,
            protocol: None,
            routing_mode: None,
            username: None,
            password: None,
            passphrase: None,
            clear_credentials: false,
            mfa_mode: None,
            otp_binding: None,
            clear_otp_binding: false,
            password_binding: None,
            clear_password_binding: false,
            domains: None,
            routes: None,
            dns: None,
            synthetic_prefix: None,
            socks_listen: None,
            http_listen: None,
            mtu: None,
            priority: None,
            enabled: None,
            make_default: false,
        }
    }

    #[tokio::test]
    async fn wireguard_zero_disk_secret_lifecycle_via_netd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let wg_conf = "\
[Interface]
PrivateKey = SENTINEL_WG_PRIV_KEY
Address = 10.66.0.2/32
DNS = 10.66.0.1, corp.internal
MTU = 1380

[Peer]
PublicKey = WG_PEER_PUBLIC_KEY_BASE64
PresharedKey = SENTINEL_WG_PSK
Endpoint = wg.corp.example:51820
AllowedIPs = 10.66.0.0/16
";
        let mut req = blank_upsert("wg-corp");
        req.driver = Some(VpnDriver::WireGuard);
        req.config_content = Some(wg_conf.into());
        req.make_default = true;

        let (upserted, _) = store.upsert(req).await.expect("upsert wg-corp");
        assert_eq!(upserted.id, "wg-corp");
        assert_eq!(upserted.driver, VpnDriver::WireGuard);

        {
            let st = netd_http.state.lock().expect("lock");
            assert!(
                st.put_raw_bodies.iter().any(|(id, _)| id == "wg-corp"),
                "PUT /v1/profiles/wg-corp should have been sent"
            );
            for (id, raw) in &st.put_raw_bodies {
                assert!(
                    !raw.contains("SENTINEL_WG_PRIV_KEY"),
                    "PUT body for {id} leaked WireGuard PrivateKey: {raw}"
                );
                assert!(
                    !raw.contains("SENTINEL_WG_PSK"),
                    "PUT body for {id} leaked WireGuard PresharedKey: {raw}"
                );
            }
            let stored_prof = st.profiles.get("wg-corp").expect("profile in netd");
            assert_eq!(stored_prof.meta.driver, "wireguard");
            assert_eq!(stored_prof.meta.mode.as_deref(), Some("userspace-netstack"));
            assert_eq!(
                stored_prof.meta.endpoint.as_deref(),
                Some("wg.corp.example:51820")
            );
            assert_eq!(stored_prof.meta.mtu, Some(1380));
            assert!(stored_prof.meta.routes.iter().any(|r| r == "10.66.0.0/16"));
            assert!(
                stored_prof
                    .meta
                    .dns_servers
                    .iter()
                    .any(|d| d == "10.66.0.1")
            );
            assert!(
                stored_prof
                    .meta
                    .domains
                    .iter()
                    .any(|d| d == "corp.internal")
            );
        }

        let (connected, _) = store
            .connect(ProfileConnectRequest {
                id: "wg-corp".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("connect wg-corp");
        assert_eq!(connected.state, "connected");

        let st = netd_http.state.lock().expect("lock");
        let (_, secrets) = st.connect_secrets.last().expect("connect request recorded");
        assert_eq!(
            secrets.get("wg_private_key").map(String::as_str),
            Some("SENTINEL_WG_PRIV_KEY")
        );
        assert_eq!(
            secrets.get("wg_preshared_key").map(String::as_str),
            Some("SENTINEL_WG_PSK")
        );
    }

    #[tokio::test]
    async fn openvpn_inline_key_and_2fa_challenge_lifecycle_via_netd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::with_challenge_for("corp-ovpn"));
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let ovpn = "\
client
proto udp
remote vpn.corp.example 1194
<ca>
PUBLIC_CA_CERT
</ca>
<key>
-----BEGIN PRIVATE KEY-----
SENTINEL_OVPN_PEM
-----END PRIVATE KEY-----
</key>
";
        let mut req = blank_upsert("corp-ovpn");
        req.driver = Some(VpnDriver::OpenVpn);
        req.config_content = Some(ovpn.into());
        req.username = Some("alice".into());
        req.password = Some("SENTINEL_OVPN_PASS".into());
        req.make_default = true;

        store.upsert(req).await.expect("upsert corp-ovpn");

        {
            let st = netd_http.state.lock().expect("lock");
            assert!(!st.put_raw_bodies.is_empty());
            for (id, raw) in &st.put_raw_bodies {
                assert!(
                    !raw.contains("SENTINEL_OVPN_PEM"),
                    "PUT body for {id} leaked inline <key>: {raw}"
                );
                assert!(
                    !raw.contains("SENTINEL_OVPN_PASS"),
                    "PUT body for {id} leaked password: {raw}"
                );
                assert!(
                    raw.contains("PUBLIC_CA_CERT"),
                    "PUT body for {id} should retain public <ca> block"
                );
            }
        }

        let (needs_code, _) = store
            .connect(ProfileConnectRequest {
                id: "corp-ovpn".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("initial connect");
        assert_eq!(needs_code.state, "needs_code");
        assert_eq!(needs_code.attempt_id.as_deref(), Some("att-corp-ovpn-1"));
        assert_eq!(
            needs_code.challenge_prompt.as_deref(),
            Some("Enter 6-digit authenticator code:")
        );

        {
            let st = netd_http.state.lock().expect("lock");
            let (_, secrets) = st.connect_secrets.last().expect("connect secrets");
            assert!(
                secrets
                    .get("ovpn_key")
                    .is_some_and(|k| k.contains("SENTINEL_OVPN_PEM")),
                "connect secrets missing ovpn_key: {secrets:?}"
            );
            assert_eq!(secrets.get("username").map(String::as_str), Some("alice"));
            assert_eq!(
                secrets.get("password").map(String::as_str),
                Some("SENTINEL_OVPN_PASS")
            );
        }

        let (connected, _) = store
            .connect(ProfileConnectRequest {
                id: "corp-ovpn".into(),
                code: Some("654321".into()),
                attempt_id: needs_code.attempt_id.clone(),
                password_override: None,
            })
            .await
            .expect("submit 2FA code");
        assert_eq!(connected.state, "connected");
        assert!(connected.attempt_id.is_none());

        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(st.supplied_challenges.len(), 1);
            let (ch_id, payload) = &st.supplied_challenges[0];
            assert_eq!(ch_id, "ch-corp-ovpn-1");
            assert_eq!(payload["attempt_id"].as_str(), Some("att-corp-ovpn-1"));
            assert_eq!(payload["secrets"]["totp"].as_str(), Some("654321"));
        }

        let (disconnected, _) = store.disconnect("corp-ovpn").await.expect("disconnect");
        assert_eq!(disconnected.state, "disconnected");

        let (deleted, after) = store.delete("corp-ovpn").await.expect("delete");
        assert!(deleted);
        assert!(after.is_empty());

        let st = netd_http.state.lock().expect("lock");
        assert_eq!(st.disconnected_ids, vec!["corp-ovpn"]);
        assert_eq!(st.deleted_ids, vec!["corp-ovpn"]);
        assert!(st.profiles.is_empty());
    }

    #[tokio::test]
    async fn single_default_preserved_on_netd_across_edit_and_switch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let work = StoredConfigProfile::from_config_profile(
            "work".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                domains: vec!["work.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let client = StoredConfigProfile::from_config_profile(
            "client".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::WireGuard,
                domains: vec!["client.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new())
            .with_declarative_profiles(vec![work, client]);
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut edit = blank_upsert("client");
        edit.password_binding = Some("client-pass".into());

        let (updated, rows) = store
            .upsert(edit)
            .await
            .expect("edit non-default profile with sw-netd active");
        assert!(!updated.default, "editing client must not make it default");
        assert_eq!(rows.iter().filter(|r| r.default).count(), 1);
        assert!(rows.iter().find(|r| r.id == "work").expect("work").default);

        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(
                st.profiles["work"].meta.config.get("compat_default"),
                Some(&Value::Bool(true))
            );
            assert_eq!(
                st.profiles["client"].meta.config.get("compat_default"),
                Some(&Value::Bool(false))
            );
        }

        let (switched, switched_rows) = store
            .switch_default("client")
            .await
            .expect("switch_default to client");
        assert_eq!(switched, "client");
        assert_eq!(switched_rows.iter().filter(|r| r.default).count(), 1);
        assert!(
            switched_rows
                .iter()
                .find(|r| r.id == "client")
                .expect("client")
                .default
        );

        let st = netd_http.state.lock().expect("lock");
        assert_eq!(
            st.profiles["client"].meta.config.get("compat_default"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            st.profiles["work"].meta.config.get("compat_default"),
            Some(&Value::Bool(false))
        );
    }
}
