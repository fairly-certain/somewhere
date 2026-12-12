//! Native `sw.net.v1` (`sw-netd`) client wiring, zero-disk secret separation, and daemon
//! auto-spawn for [`crate::vpn_profiles::HostVpnProfileStore`].

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::{Map, Value, json};
use sw_family_vpn::{
    LiveProfileStatus, MultiGateway, NetdClient, NetdProfileMeta, NetdUpsertProfileRequest,
    VpnDriver, VpnRoutingMode, normalize_cidr_or_host_route, split_ovpn_for_netd,
    split_wireguard_for_netd,
};

use crate::vpn_gateway_probes::HELPER_INSTALL_CMD;
use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_io::{StoredConfigProfile, read_auth_file};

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

fn is_loopback_host_port(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("127.0.0.1:")
        || lower.starts_with("localhost:")
        || lower.starts_with("[::1]:")
}

fn push_unique_trimmed(dst: &mut Vec<String>, item: &str) {
    let trimmed = item.trim();
    if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
        dst.push(trimmed.to_owned());
    }
}

fn push_unique_domain(dst: &mut Vec<String>, item: &str) {
    let normalized = item
        .trim()
        .trim_start_matches('~')
        .trim_end_matches('.')
        .trim();
    if !normalized.is_empty() && !dst.iter().any(|existing| existing == normalized) {
        dst.push(normalized.to_owned());
    }
}

pub(crate) fn apply_routing_mode_config(config: &mut Map<String, Value>, raw_mode: Option<&str>) {
    let mode = raw_mode.map(VpnRoutingMode::parse).unwrap_or_default();
    config.insert("routing_mode".into(), json!(mode.as_str()));
    config.insert("compat_routing_mode".into(), json!(mode.as_str()));
    config.insert(
        "full_tunnel".into(),
        json!(mode == VpnRoutingMode::FullTunnel),
    );
    config.insert(
        "route_nopull".into(),
        json!(mode == VpnRoutingMode::ProxyOnly),
    );
}

fn extend_unique(dst: &mut Vec<String>, items: &[String]) {
    for item in items {
        push_unique_trimmed(dst, item);
    }
}

fn is_http_5xx(lower: &str) -> bool {
    for prefix in ["http 5", "returned 5"] {
        let mut rest = lower;
        while let Some(idx) = rest.find(prefix) {
            let digits = &rest[idx + prefix.len() - 1..];
            if digits.len() >= 3
                && digits.as_bytes()[0] == b'5'
                && digits.as_bytes()[1].is_ascii_digit()
                && digits.as_bytes()[2].is_ascii_digit()
            {
                return true;
            }
            rest = &rest[idx + prefix.len()..];
        }
    }
    lower.contains("internal server error")
}

pub(crate) fn is_live_daemon_probe_error(socket: &Path, err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    if lower.contains("no such file")
        || lower.contains("enoent")
        || lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("not a socket")
        || lower.contains("enotsock")
        || lower.contains("404")
    {
        return false;
    }
    let is_timeout = (lower.contains("ran past its") && lower.contains("deadline"))
        || lower.contains("timed out")
        || lower.contains("timeout");
    if is_timeout || is_http_5xx(&lower) || lower.contains("_internal:") {
        return true;
    }
    socket.exists()
        && (lower.contains("permission denied")
            || lower.contains("connection reset")
            || lower.contains("broken pipe"))
}

async fn probe_netd_for_teardown(client: &NetdClient) -> Result<Option<ActiveVpnBackend>, String> {
    match client.hello().await {
        Ok(_) => Ok(Some(ActiveVpnBackend::Netd(client.clone()))),
        Err(err) if is_live_daemon_probe_error(&client.socket, &err) => Err(format!(
            "live VPN daemon on {} failed health probe during teardown: {err}",
            client.socket.display()
        )),
        Err(_) => Ok(None),
    }
}

async fn probe_multi_for_teardown(gw: &MultiGateway) -> Result<Option<ActiveVpnBackend>, String> {
    match gw.list().await {
        Ok(_) => Ok(Some(ActiveVpnBackend::LegacyMulti(gw.clone()))),
        Err(err) if is_live_daemon_probe_error(&gw.socket, &err) => Err(format!(
            "live VPN helper on {} failed health probe during teardown: {err}",
            gw.socket.display()
        )),
        Err(_) => Ok(None),
    }
}

impl HostVpnProfileStore {
    pub(crate) async fn probe_running_backend(&self) -> Option<ActiveVpnBackend> {
        if !self.allow_host_root_socket {
            if self.netd_client.hello().await.is_ok() {
                return Some(ActiveVpnBackend::Netd(self.netd_client.clone()));
            }
            if self.multi_gateway.list().await.is_ok() {
                return Some(ActiveVpnBackend::LegacyMulti(self.multi_gateway.clone()));
            }
            return None;
        }
        // Tier 1: privileged root `sw-netd`.
        let root_netd = self.netd_client.with_socket(crate::vpn::root_netd_socket());
        if root_netd.hello().await.is_ok() {
            return Some(ActiveVpnBackend::Netd(root_netd));
        }
        // Tier 2: privileged root `sw-vpnd multi`.
        let root_multi = self
            .multi_gateway
            .with_socket(crate::vpn::root_multi_socket());
        if root_multi.list().await.is_ok() {
            return Some(ActiveVpnBackend::LegacyMulti(root_multi));
        }
        // Never regress to an unprivileged user daemon on a host with an installed root helper.
        if crate::vpn::is_root_netd_helper_installed()
            || crate::vpn::is_root_multi_helper_installed()
        {
            return None;
        }
        // Tier 3: user-mode `sw-netd`.
        let user_netd = self
            .netd_client
            .with_socket(crate::vpn::user_netd_socket(&self.home));
        if user_netd.hello().await.is_ok() {
            return Some(ActiveVpnBackend::Netd(user_netd));
        }
        // Tier 4: legacy user-mode `sw-vpnd multi`.
        let user_multi = self
            .multi_gateway
            .with_socket(crate::vpn::legacy_multi_socket(&self.home));
        if user_multi.list().await.is_ok() {
            return Some(ActiveVpnBackend::LegacyMulti(user_multi));
        }
        None
    }

    /// Probes for a running VPN control-plane backend during `disconnect` / `delete` teardown,
    /// failing closed (`Err`) when a live daemon times out or returns a server error instead of
    /// collapsing the failure into `Ok(None)`.
    pub(crate) async fn probe_running_backend_for_teardown(
        &self,
    ) -> Result<Option<ActiveVpnBackend>, String> {
        if !self.allow_host_root_socket {
            if let Some(b) = probe_netd_for_teardown(&self.netd_client).await? {
                return Ok(Some(b));
            }
            return probe_multi_for_teardown(&self.multi_gateway).await;
        }
        let root_netd_sock = crate::vpn::root_netd_socket();
        if root_netd_sock.exists()
            && let Some(b) =
                probe_netd_for_teardown(&self.netd_client.with_socket(root_netd_sock)).await?
        {
            return Ok(Some(b));
        }
        let root_multi_sock = crate::vpn::root_multi_socket();
        if root_multi_sock.exists()
            && let Some(b) =
                probe_multi_for_teardown(&self.multi_gateway.with_socket(root_multi_sock)).await?
        {
            return Ok(Some(b));
        }
        if crate::vpn::is_root_netd_helper_installed()
            || crate::vpn::is_root_multi_helper_installed()
        {
            return Ok(None);
        }
        let user_netd_sock = crate::vpn::user_netd_socket(&self.home);
        if user_netd_sock.exists()
            && let Some(b) =
                probe_netd_for_teardown(&self.netd_client.with_socket(user_netd_sock)).await?
        {
            return Ok(Some(b));
        }
        let user_multi_sock = crate::vpn::legacy_multi_socket(&self.home);
        if user_multi_sock.exists()
            && let Some(b) =
                probe_multi_for_teardown(&self.multi_gateway.with_socket(user_multi_sock)).await?
        {
            return Ok(Some(b));
        }
        Ok(None)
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
        let mut dns_servers = Vec::new();
        let mut domains = Vec::new();
        for raw_domain in &stored.domains {
            push_unique_domain(&mut domains, raw_domain);
        }
        for raw_dns in &stored.dns {
            let trimmed = raw_dns.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.parse::<IpAddr>().is_ok() {
                push_unique_trimmed(&mut dns_servers, trimmed);
            } else {
                push_unique_domain(&mut domains, trimmed);
            }
        }
        let mut normalized_stored_routes = Vec::new();
        for raw_route in &stored.routes {
            let trimmed = raw_route.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized =
                normalize_cidr_or_host_route(trimmed).unwrap_or_else(|_| trimmed.to_owned());
            push_unique_trimmed(&mut normalized_stored_routes, &normalized);
        }
        let mut routes = normalized_stored_routes.clone();
        let mut mtu = stored.mtu.map(u32::from);
        let mut config = Map::new();
        let mut secrets = BTreeMap::new();

        let cfg_path = stored
            .config_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match stored.driver {
            VpnDriver::OpenVpn => {
                let loaded = if let Some(path) = cfg_path {
                    let content = std::fs::read_to_string(path)
                        .map_err(|e| format!("read stored VPN config {path}: {e}"))?;
                    Some((content, Path::new(path).parent().map(Path::to_path_buf)))
                } else {
                    stored
                        .extra
                        .get("ovpn")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| (s.to_owned(), None))
                };
                if let Some((content, base_dir)) = loaded {
                    let (public_ovpn, ovpn_secrets) =
                        split_ovpn_for_netd(&content, base_dir.as_deref())?;
                    config.insert("ovpn".into(), json!(public_ovpn));
                    secrets.extend(ovpn_secrets);
                }
            }
            VpnDriver::WireGuard => {
                let loaded = if let Some(path) = cfg_path {
                    Some(
                        std::fs::read_to_string(path)
                            .map_err(|e| format!("read stored VPN config {path}: {e}"))?,
                    )
                } else {
                    stored
                        .extra
                        .get("wg_config")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                };
                if let Some(content) = loaded {
                    let (wg_cfg, wg_secrets) = split_wireguard_for_netd(&content)?;
                    // Keep WireGuard peer `allowed_ips` distinct from gateway routes.
                    config = wg_cfg.to_config_map(&[], &dns_servers);
                    secrets.extend(wg_secrets);
                    extend_unique(&mut routes, &wg_cfg.allowed_ips);
                    extend_unique(&mut dns_servers, &wg_cfg.dns_servers);
                    for dom in &wg_cfg.dns_domains {
                        push_unique_domain(&mut domains, dom);
                    }
                    if endpoint.is_none() {
                        endpoint = trim_non_empty(wg_cfg.endpoint.as_deref());
                    }
                    if mtu.is_none() {
                        mtu = wg_cfg.mtu.filter(|&m| m > 0);
                    }
                }
            }
            VpnDriver::OpenConnect => {
                if let Some(ep) = endpoint.take() {
                    let lower = ep.to_ascii_lowercase();
                    if lower.starts_with("https://") || lower.starts_with("http://") {
                        endpoint = Some(ep);
                    } else if is_loopback_host_port(&ep) {
                        config.insert("socks_addr".into(), json!(ep));
                    } else {
                        endpoint = Some(format!("https://{ep}"));
                    }
                } else if let Some(socks) = trim_non_empty(stored.socks_listen.as_deref()) {
                    config.insert("socks_addr".into(), json!(socks));
                }
            }
            _ => {}
        }

        if !normalized_stored_routes.is_empty() {
            config.insert(
                "compat_gateway_routes".into(),
                json!(normalized_stored_routes),
            );
        }

        apply_routing_mode_config(&mut config, stored.routing_mode.as_deref());
        for (k, v) in [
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
        config.insert("compat_from_vpns_yaml".into(), json!(true));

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
        if stored.driver == VpnDriver::Tailscale
            && !secrets.contains_key("ts_auth_key")
            && let Some(ak) = stored
                .extra
                .get("auth_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            secrets.insert("ts_auth_key".into(), ak.to_owned());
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

    #[expect(
        clippy::disallowed_methods,
        reason = "append-only diagnostic log for long-lived sw-netd daemon"
    )]
    fn open_netd_log(
        &self,
        netd_socket: &Path,
        compat_socket: &Path,
    ) -> Result<(PathBuf, std::fs::File, std::fs::File), String> {
        let netd_dir = crate::vpn::netd_state_dir(&self.home);
        for dir in [
            Some(netd_dir.as_path()),
            Some(netd_dir.join("state").as_path()),
            netd_socket.parent(),
            compat_socket.parent(),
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

    async fn spawn_user_netd(
        &self,
        bin: &Path,
        client: &NetdClient,
        compat_socket: &Path,
    ) -> Result<NetdClient, String> {
        let netd_dir = crate::vpn::netd_state_dir(&self.home);
        let (log_path, log_file, log_err) = self.open_netd_log(&client.socket, compat_socket)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "long-lived sw-netd daemon spawned through crate::spawn_tokio"
        )]
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(["serve", "--socket"])
            .arg(&client.socket)
            .arg("--state-dir")
            .arg(netd_dir.join("state"))
            .arg("--run-dir")
            .arg(&netd_dir)
            .args(["--compat-vpnd", "--compat-socket"])
            .arg(compat_socket)
            .arg("--vpns-config")
            .arg(&self.vpns_yaml)
            .arg("--no-autostart")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        let _child = crate::spawn_tokio(&mut cmd)
            .map_err(|e| format!("spawn {} serve: {e}", bin.display()))?;
        if self.wait_netd_ready(client, 6, 150).await {
            return Ok(client.clone());
        }
        Err(format!(
            "sw-netd did not start on {}; check {}",
            client.socket.display(),
            log_path.display()
        ))
    }

    pub(crate) async fn ensure_backend_running(&self) -> Result<ActiveVpnBackend, String> {
        if !self.allow_host_root_socket {
            if let Some(backend) = self.probe_running_backend().await {
                return Ok(backend);
            }
            if let Some(bin) = self.find_companion_binary("sw-netd") {
                return self
                    .spawn_user_netd(&bin, &self.netd_client, &self.multi_gateway.socket)
                    .await
                    .map(ActiveVpnBackend::Netd);
            }
            return self
                .ensure_multi_running()
                .await
                .map(ActiveVpnBackend::LegacyMulti);
        }

        // Tier 1: privileged root `sw-netd`.
        let root_netd = self.netd_client.with_socket(crate::vpn::root_netd_socket());
        if root_netd.hello().await.is_ok() {
            return Ok(ActiveVpnBackend::Netd(root_netd));
        }
        if crate::vpn::is_root_netd_helper_installed() {
            if self.wait_netd_ready(&root_netd, 15, 250).await {
                return Ok(ActiveVpnBackend::Netd(root_netd));
            }
            return Err(format!(
                "privileged sw-netd helper is installed but {} did not answer within 15s; check service logs",
                crate::vpn::root_netd_socket().display()
            ));
        }

        // Tier 2: privileged root `sw-vpnd multi`.
        let root_multi = self
            .multi_gateway
            .with_socket(crate::vpn::root_multi_socket());
        if root_multi.list().await.is_ok() {
            return Ok(ActiveVpnBackend::LegacyMulti(root_multi));
        }
        if crate::vpn::is_root_multi_helper_installed() {
            if self.wait_multi_ready(&root_multi, 15, 250).await {
                return Ok(ActiveVpnBackend::LegacyMulti(root_multi));
            }
            return Err(format!(
                "privileged multi-VPN helper is installed but {} did not answer within 15s; check service logs or run `{HELPER_INSTALL_CMD}`",
                crate::vpn::root_multi_socket().display()
            ));
        }

        // Tier 3 (running): user-mode `sw-netd`.
        let user_netd = self
            .netd_client
            .with_socket(crate::vpn::user_netd_socket(&self.home));
        if user_netd.hello().await.is_ok() {
            return Ok(ActiveVpnBackend::Netd(user_netd));
        }

        // Tier 4 (running): legacy user-mode `sw-vpnd multi`.
        let user_multi = self
            .multi_gateway
            .with_socket(crate::vpn::legacy_multi_socket(&self.home));
        if user_multi.list().await.is_ok() {
            return Ok(ActiveVpnBackend::LegacyMulti(user_multi));
        }

        // Tier 3 (spawn): auto-spawn user-mode `sw-netd serve ...`.
        if let Some(bin) = self.find_companion_binary("sw-netd") {
            return self
                .spawn_user_netd(&bin, &user_netd, &user_multi.socket)
                .await
                .map(ActiveVpnBackend::Netd);
        }

        // Tier 4 (spawn): fallback spawn `sw-vpnd multi`.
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
        VpnMfaMode, VpnProfileStore, VpnRoutingMode,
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
        put_expected_revisions: Vec<(String, Option<u64>)>,
        put_idempotency_keys: Vec<Option<String>>,
        connect_secrets: Vec<(String, BTreeMap<String, String>)>,
        connect_expected_revisions: Vec<(String, Option<u64>)>,
        connect_idempotency_keys: Vec<Option<String>>,
        supplied_challenges: Vec<(String, Value)>,
        disconnected_ids: Vec<String>,
        disconnect_idempotency_keys: Vec<Option<String>>,
        deleted_ids: Vec<String>,
        op_log: Vec<String>,
        status_get_count: usize,
        fail_status: bool,
        fail_disconnect: bool,
        fail_delete: bool,
        fail_hello_timeout: bool,
        bump_revision_on_disconnect: bool,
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
            let headers = req.headers;
            let body = req.body.unwrap_or_default();
            Box::pin(async move {
                let idem_key = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("idempotency-key"))
                    .map(|(_, v)| v.clone());
                fn ok_json<T: serde::Serialize>(val: &T) -> HttpResponse {
                    HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(val).expect("serialize fake netd json"),
                        headers: Vec::new(),
                    }
                }

                if method == "GET" && path == "/v1/hello" {
                    if self.state.lock().expect("lock").fail_hello_timeout {
                        return Err(ProcessError::Timeout {
                            program: req.socket.display().to_string(),
                            timeout: req.timeout,
                        });
                    }
                    return Ok(ok_json(&json!({
                        "protocol": NETD_PROTOCOL,
                        "daemon_instance_id": "netd-test-1",
                        "seq": 1,
                        "policy_rev": 1,
                        "drivers": {}
                    })));
                }
                if method == "GET" && path == "/v1/status" {
                    let mut st = self.state.lock().expect("lock");
                    st.status_get_count += 1;
                    if st.fail_status {
                        return Ok(HttpResponse {
                            status: 500,
                            body: br#"{"error":{"code":"SW_NET_INTERNAL","message":"forced status error"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    }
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
                    st.op_log.push(format!("PUT:{id}"));
                    st.put_raw_bodies.push((id.to_owned(), raw));
                    st.put_expected_revisions
                        .push((id.to_owned(), upsert.expected_revision));
                    st.put_idempotency_keys.push(idem_key);
                    let prev = st.profiles.get(id).cloned();
                    if let Some(exp) = upsert.expected_revision {
                        let current_rev = prev.as_ref().map_or(0, |p| p.meta.revision);
                        if exp != current_rev {
                            return Ok(HttpResponse {
                                status: 409,
                                body: format!(
                                    r#"{{"error":{{"code":"SW_NET_CONFLICT","message":"revision mismatch: expected {exp}, got {current_rev}"}}}}"#
                                )
                                .into_bytes(),
                                headers: Vec::new(),
                            });
                        }
                    }
                    let prev_rev = prev.as_ref().map_or(0, |p| p.meta.revision);
                    let rev = st.next_revision.max(prev_rev) + 1;
                    st.next_revision = rev;
                    let mut meta = upsert.meta;
                    meta.revision = rev;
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
                    let expected_revision =
                        payload.get("expected_revision").and_then(Value::as_u64);
                    let mut st = self.state.lock().expect("lock");
                    st.connect_secrets.push((id.to_owned(), secrets));
                    st.connect_expected_revisions
                        .push((id.to_owned(), expected_revision));
                    st.connect_idempotency_keys.push(idem_key);
                    let needs_challenge = st.require_challenge_for.contains(id);
                    let Some(prof) = st.profiles.get_mut(id) else {
                        return Ok(HttpResponse {
                            status: 404,
                            body: br#"{"error":{"code":"SW_NET_NOT_FOUND","message":"unknown profile"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    };
                    if let Some(exp) = expected_revision
                        && prof.meta.revision != exp
                    {
                        let current_rev = prof.meta.revision;
                        return Ok(HttpResponse {
                            status: 409,
                            body: format!(
                                r#"{{"error":{{"code":"SW_NET_CONFLICT","message":"connect revision mismatch: expected {exp}, got {current_rev}"}}}}"#
                            )
                            .into_bytes(),
                            headers: Vec::new(),
                        });
                    }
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
                            url: Some("https://sso.corp.example/verify".into()),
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
                    st.disconnect_idempotency_keys.push(idem_key);
                    if st.fail_disconnect {
                        return Ok(HttpResponse {
                            status: 500,
                            body: br#"{"error":{"code":"SW_NET_INTERNAL","message":"forced disconnect error"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    }
                    st.op_log.push(format!("DISCONNECT:{id}"));
                    st.disconnected_ids.push(id.to_owned());
                    st.challenges.retain(|c| c.profile_id != id);
                    let bump_rev = st.bump_revision_on_disconnect;
                    let Some(prof) = st.profiles.get_mut(id) else {
                        return Ok(HttpResponse {
                            status: 404,
                            body: br#"{"error":{"code":"SW_NET_NOT_FOUND","message":"unknown profile"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    };
                    prof.state = "disconnected".into();
                    prof.session_id = None;
                    prof.attempt_id = None;
                    if bump_rev {
                        prof.meta.revision += 1;
                    }
                    let prof_clone = prof.clone();
                    return Ok(ok_json(&json!({ "profile": prof_clone })));
                }
                if method == "DELETE"
                    && let Some(id) = path.strip_prefix("/v1/profiles/")
                    && !id.contains('/')
                {
                    let mut st = self.state.lock().expect("lock");
                    if st.fail_delete {
                        return Ok(HttpResponse {
                            status: 500,
                            body: br#"{"error":{"code":"SW_NET_INTERNAL","message":"forced delete error"}}"#
                                .to_vec(),
                            headers: Vec::new(),
                        });
                    }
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
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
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
                    raw.contains("-----BEGIN CERTIFICATE-----"),
                    "PUT body for {id} should retain public <ca> PEM block"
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
        assert!(
            needs_code
                .challenge_prompt
                .as_deref()
                .is_some_and(|p| p.contains("Enter 6-digit authenticator code:")),
            "unexpected prompt: {:?}",
            needs_code.challenge_prompt
        );
        let live = store
            .live_profile("corp-ovpn")
            .await
            .expect("live_profile should return active status");
        assert_eq!(live.challenge_kind, "totp");
        assert_eq!(live.challenge_url, "https://sso.corp.example/verify");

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
        let client_wg_path = dir.path().join("client.conf");
        std::fs::write(
            &client_wg_path,
            "[Interface]\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = CLIENT_PUB_KEY\nEndpoint = wg.client.example:51820\nAllowedIPs = 10.66.0.0/16\n",
        )
        .expect("write client wg conf");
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
                config_file: Some(client_wg_path.display().to_string()),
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

    #[tokio::test]
    async fn vpns_yaml_round_trip_preserves_unknown_fields_and_legacy_inline_configs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        std::fs::create_dir_all(store.vpns_yaml.parent().expect("parent")).expect("mkdir");
        let initial_yaml = r#"default: corp
socks_proxy: "127.0.0.1:1080"
custom_top_level: "keep-top"
profiles:
  - id: corp
    driver: openvpn
    domains: ["corp.example"]
  - id: legacy-wg
    driver: wireguard
    custom_note: "keep-profile-extra"
    wg_config: |
      [Interface]
      PrivateKey = INLINE_WG_PRIV_KEY
      Address = 10.77.0.2/32
      [Peer]
      PublicKey = INLINE_WG_PEER_PUB
      Endpoint = wg.legacy.example:51820
      AllowedIPs = 10.77.0.0/16
  - id: ts-legacy
    driver: tailscale
    auth_key: "tskey-auth-legacy-secret"
"#;
        std::fs::write(&store.vpns_yaml, initial_yaml).expect("write vpns.yaml");

        // Editing `corp` must preserve top-level `socks_proxy`/`custom_top_level` and
        // `legacy-wg`'s inline `wg_config`/`custom_note`.
        let mut edit_corp = blank_upsert("corp");
        edit_corp.domains = Some(vec!["corp.example".into(), "eng.corp.example".into()]);
        store.upsert(edit_corp).await.expect("edit corp");

        let reloaded =
            crate::vpn_profiles_io::load_multi_config(&store.vpns_yaml).expect("reload vpns.yaml");
        assert_eq!(reloaded.socks_proxy, "127.0.0.1:1080");
        assert_eq!(
            reloaded
                .extra
                .get("custom_top_level")
                .and_then(Value::as_str),
            Some("keep-top")
        );
        let legacy_wg = reloaded
            .profiles
            .iter()
            .find(|p| p.id == "legacy-wg")
            .expect("legacy-wg preserved");
        assert_eq!(
            legacy_wg.extra.get("custom_note").and_then(Value::as_str),
            Some("keep-profile-extra")
        );
        assert!(
            legacy_wg
                .extra
                .get("wg_config")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("INLINE_WG_PEER_PUB"))
        );

        // `build_netd_profile_and_secrets` must fall back to inline `wg_config` and `auth_key`.
        let (wg_req, wg_secrets) = store
            .build_netd_profile_and_secrets(legacy_wg, false, None)
            .expect("build netd from inline wg_config");
        assert_eq!(
            wg_req
                .meta
                .config
                .get("peer_public_key")
                .and_then(Value::as_str),
            Some("INLINE_WG_PEER_PUB")
        );
        assert_eq!(
            wg_secrets.get("wg_private_key").map(String::as_str),
            Some("INLINE_WG_PRIV_KEY")
        );

        let ts_legacy = reloaded
            .profiles
            .iter()
            .find(|p| p.id == "ts-legacy")
            .expect("ts-legacy preserved");
        let (_, ts_secrets) = store
            .build_netd_profile_and_secrets(ts_legacy, false, None)
            .expect("build netd from inline ts auth_key");
        assert_eq!(
            ts_secrets.get("ts_auth_key").map(String::as_str),
            Some("tskey-auth-legacy-secret")
        );

        // Replacing `legacy-wg` config clears stale inline `wg_config` while keeping `custom_note`.
        let mut replace_wg = blank_upsert("legacy-wg");
        replace_wg.config_content = Some(
            "[Interface]\nPrivateKey = NEW_PRIV\nAddress = 10.78.0.2/32\n[Peer]\nPublicKey = NEW_PUB\nEndpoint = wg2.example:51820\nAllowedIPs = 10.78.0.0/16\n"
                .into(),
        );
        store
            .upsert(replace_wg)
            .await
            .expect("replace legacy-wg config");
        let after_replace = crate::vpn_profiles_io::load_multi_config(&store.vpns_yaml)
            .expect("reload after replace");
        let replaced_wg = after_replace
            .profiles
            .iter()
            .find(|p| p.id == "legacy-wg")
            .expect("legacy-wg present");
        assert!(!replaced_wg.extra.contains_key("wg_config"));
        assert_eq!(
            replaced_wg.extra.get("custom_note").and_then(Value::as_str),
            Some("keep-profile-extra")
        );
    }

    #[tokio::test]
    async fn cancellation_only_stops_the_current_pending_tunnel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let http = Arc::new(FakeNetdHttp::with_challenge_for("mfa-vpn"));
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), http);
        let store = Arc::new(store);
        let first = "op_01J00000000000000000000001".parse().expect("id");
        let retry = "op_01J00000000000000000000002".parse().expect("id");
        for (id, expected) in [("mfa-vpn", "needs_code"), ("direct-vpn", "connected")] {
            let mut profile = blank_upsert(id);
            profile.driver = Some(VpnDriver::OpenVpn);
            profile.target = Some("vpn.test:1194".into());
            store.upsert(profile).await.expect("upsert");
            for operation in [first, retry] {
                store
                    .clone()
                    .connect_for(
                        operation,
                        ProfileConnectRequest {
                            id: id.into(),
                            code: None,
                            attempt_id: None,
                            password_override: None,
                        },
                    )
                    .await
                    .expect("connect");
            }
            store
                .finish_connection(first, sw_kernel::TerminalKind::Cancelled)
                .await;
            assert_eq!(
                store.poll_profile(id).await.expect("status").state,
                expected
            );
            store
                .finish_connection(retry, sw_kernel::TerminalKind::Cancelled)
                .await;
            let state = store.poll_profile(id).await.expect("status").state;
            if id == "direct-vpn" {
                assert_eq!(state, "connected");
            } else {
                assert!(matches!(state.as_str(), "off" | "disconnected"));
            }
        }
    }

    #[tokio::test]
    async fn connect_via_netd_is_idempotent_when_connected_or_needs_code() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::with_challenge_for("mfa-vpn"));
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut direct_req = blank_upsert("direct-vpn");
        direct_req.driver = Some(VpnDriver::OpenVpn);
        direct_req.target = Some("vpn.direct.example:1194".into());
        store.upsert(direct_req).await.expect("upsert direct-vpn");

        let (first, _) = store
            .connect(ProfileConnectRequest {
                id: "direct-vpn".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("first connect");
        assert_eq!(first.state, "connected");
        assert_eq!(
            netd_http.state.lock().expect("lock").connect_secrets.len(),
            1
        );

        // Second connect on already-connected profile makes ZERO extra /connect calls,
        // even when `password_binding` pre-populates `password_override`.
        let (second, _) = store
            .connect(ProfileConnectRequest {
                id: "direct-vpn".into(),
                code: None,
                attempt_id: None,
                password_override: Some("resolved-from-binding".into()),
            })
            .await
            .expect("second connect");
        assert_eq!(second.state, "connected");
        assert_eq!(
            netd_http.state.lock().expect("lock").connect_secrets.len(),
            1
        );

        let mut mfa_req = blank_upsert("mfa-vpn");
        mfa_req.driver = Some(VpnDriver::OpenVpn);
        mfa_req.target = Some("vpn.mfa.example:1194".into());
        store.upsert(mfa_req).await.expect("upsert mfa-vpn");

        let (needs_code, _) = store
            .connect(ProfileConnectRequest {
                id: "mfa-vpn".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("mfa initial connect");
        assert_eq!(needs_code.state, "needs_code");
        assert_eq!(
            netd_http.state.lock().expect("lock").connect_secrets.len(),
            2
        );

        // Second connect on needs_code profile makes ZERO extra /connect calls, even with
        // `password_override` populated from `password_binding`.
        let (still_needs_code, _) = store
            .connect(ProfileConnectRequest {
                id: "mfa-vpn".into(),
                code: None,
                attempt_id: None,
                password_override: Some("resolved-from-binding".into()),
            })
            .await
            .expect("mfa idempotent reconnect");
        assert_eq!(still_needs_code.state, "needs_code");
        assert_eq!(
            netd_http.state.lock().expect("lock").connect_secrets.len(),
            2
        );
    }

    #[tokio::test]
    async fn sync_netd_preserves_native_fields_sets_expected_revision_and_disconnects_on_spec_change()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut req = blank_upsert("corp");
        req.driver = Some(VpnDriver::OpenVpn);
        req.target = Some("vpn1.corp.example:1194".into());
        req.make_default = true;
        store.upsert(req).await.expect("upsert corp");

        store
            .connect(ProfileConnectRequest {
                id: "corp".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("connect corp");

        // Seed native-only fields on the live sw-netd profile.
        let seeded_rev = {
            let mut st = netd_http.state.lock().expect("lock");
            let prof = st.profiles.get_mut("corp").expect("corp in netd");
            prof.meta.allow_hosts = vec!["10.40.0.10".into(), "db.corp.example".into()];
            prof.meta.kill_switch = true;
            prof.meta.auto_reconnect = true;
            prof.meta.dns_mode = Some("split".into());
            prof.meta
                .secret_refs
                .insert("password".into(), "op://vault/vpn".into());
            prof.meta.revision
        };

        // switch_default preserves native fields and sends expected_revision.
        store
            .switch_default("corp")
            .await
            .expect("switch_default corp");
        let rev_after_switch = {
            let st = netd_http.state.lock().expect("lock");
            let prof = &st.profiles["corp"];
            assert_eq!(prof.meta.allow_hosts, vec!["10.40.0.10", "db.corp.example"]);
            assert!(prof.meta.kill_switch);
            assert!(prof.meta.auto_reconnect);
            assert_eq!(prof.meta.dns_mode.as_deref(), Some("split"));
            assert_eq!(
                prof.meta.secret_refs.get("password").map(String::as_str),
                Some("op://vault/vpn")
            );
            assert_eq!(
                st.put_expected_revisions.last(),
                Some(&("corp".to_owned(), Some(seeded_rev)))
            );
            assert!(
                st.put_idempotency_keys.iter().all(Option::is_some),
                "all PUT requests should carry Idempotency-Key"
            );
            assert!(st.disconnected_ids.is_empty());
            prof.meta.revision
        };

        // Changing endpoint on an active connected profile preserves native fields, sends
        // expected_revision, and disconnects the stale session.
        let mut change_ep = blank_upsert("corp");
        change_ep.target = Some("vpn2.corp.example:1194".into());
        store.upsert(change_ep).await.expect("change endpoint");

        let st = netd_http.state.lock().expect("lock");
        let prof = &st.profiles["corp"];
        assert_eq!(
            prof.meta.endpoint.as_deref(),
            Some("vpn2.corp.example:1194")
        );
        assert_eq!(prof.meta.allow_hosts, vec!["10.40.0.10", "db.corp.example"]);
        assert!(prof.meta.kill_switch);
        assert_eq!(
            st.put_expected_revisions.last(),
            Some(&("corp".to_owned(), Some(rev_after_switch)))
        );
        assert_eq!(st.disconnected_ids, vec!["corp"]);
        assert!(
            st.disconnect_idempotency_keys.iter().all(Option::is_some),
            "disconnect requests should carry Idempotency-Key"
        );
    }

    #[tokio::test]
    async fn delete_and_disconnect_propagate_live_daemon_errors_and_preserve_vpns_yaml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut req = blank_upsert("corp");
        req.driver = Some(VpnDriver::OpenVpn);
        req.config_content = Some("client\nremote vpn.corp.example 1194\n".into());
        store.upsert(req).await.expect("upsert corp");
        assert!(store.state_dir.join("profiles").join("corp").exists());

        netd_http.state.lock().expect("lock").fail_disconnect = true;
        let disc_err = store
            .disconnect("corp")
            .await
            .expect_err("disconnect failure must propagate");
        assert!(disc_err.contains("forced disconnect error"), "{disc_err}");

        netd_http.state.lock().expect("lock").fail_delete = true;
        let del_err = store
            .delete("corp")
            .await
            .expect_err("delete failure must propagate");
        assert!(del_err.contains("forced delete error"), "{del_err}");

        // vpns.yaml and profile_dir must remain intact and retryable after delete failure.
        let cfg =
            crate::vpn_profiles_io::load_multi_config(&store.vpns_yaml).expect("load vpns.yaml");
        assert!(
            cfg.profiles.iter().any(|p| p.id == "corp"),
            "vpns.yaml must retain corp after failed live delete"
        );
        assert!(
            store.state_dir.join("profiles").join("corp").exists(),
            "profile dir must remain intact after failed live delete"
        );

        // Retry succeeds once the daemon stops failing.
        netd_http.state.lock().expect("lock").fail_delete = false;

        // A hung live daemon (timeout during /v1/hello health probe) must fail closed on both
        // disconnect and delete instead of being collapsed into "no daemon running".
        netd_http.state.lock().expect("lock").fail_hello_timeout = true;
        let timeout_disc_err = store
            .disconnect("corp")
            .await
            .expect_err("timed-out daemon probe must fail closed on disconnect");
        assert!(timeout_disc_err.contains("teardown"), "{timeout_disc_err}");
        let timeout_del_err = store
            .delete("corp")
            .await
            .expect_err("timed-out daemon probe must fail closed on delete");
        assert!(timeout_del_err.contains("teardown"), "{timeout_del_err}");
        let cfg_still_intact =
            crate::vpn_profiles_io::load_multi_config(&store.vpns_yaml).expect("load vpns.yaml");
        assert!(
            cfg_still_intact.profiles.iter().any(|p| p.id == "corp"),
            "vpns.yaml must remain intact when teardown health probe times out"
        );
        netd_http.state.lock().expect("lock").fail_hello_timeout = false;

        let (deleted, after) = store.delete("corp").await.expect("retry delete");
        assert!(deleted);
        assert!(after.is_empty());
        assert!(!store.state_dir.join("profiles").join("corp").exists());
    }

    #[tokio::test]
    async fn tunnel_spec_change_on_socks_addr_disconnects_before_upsert_and_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut oc = blank_upsert("oc-socks");
        oc.driver = Some(VpnDriver::OpenConnect);
        oc.socks_listen = Some("127.0.0.1:1081".into());
        oc.make_default = true;
        store.upsert(oc).await.expect("upsert oc-socks");

        {
            let st = netd_http.state.lock().expect("lock");
            let meta = &st.profiles["oc-socks"].meta;
            assert!(meta.endpoint.is_none());
            assert_eq!(
                meta.config.get("socks_addr").and_then(Value::as_str),
                Some("127.0.0.1:1081")
            );
            assert_eq!(
                meta.config.get("compat_from_vpns_yaml"),
                Some(&Value::Bool(true))
            );
        }

        store
            .connect(ProfileConnectRequest {
                id: "oc-socks".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("connect oc-socks");

        // If disconnect fails on a socks_addr change, PUT must NOT run so retry still detects
        // the spec mismatch against the old metadata.
        {
            let mut st = netd_http.state.lock().expect("lock");
            st.op_log.clear();
            st.fail_disconnect = true;
        }
        let mut change_socks = blank_upsert("oc-socks");
        change_socks.socks_listen = Some("127.0.0.1:1082".into());
        let err = store
            .upsert(change_socks.clone())
            .await
            .expect_err("failed disconnect must abort PUT");
        assert!(err.contains("forced disconnect error"), "{err}");
        {
            let st = netd_http.state.lock().expect("lock");
            assert!(
                st.op_log.is_empty(),
                "PUT must not execute when pre-upsert disconnect fails: {:?}",
                st.op_log
            );
            assert_eq!(
                st.profiles["oc-socks"]
                    .meta
                    .config
                    .get("socks_addr")
                    .and_then(Value::as_str),
                Some("127.0.0.1:1081"),
                "old sw-netd metadata must remain intact for retry"
            );
        }

        // Once disconnect succeeds, DISCONNECT executes strictly BEFORE PUT.
        netd_http.state.lock().expect("lock").fail_disconnect = false;
        store.upsert(change_socks).await.expect("retry upsert");
        let st = netd_http.state.lock().expect("lock");
        assert_eq!(
            st.op_log,
            vec!["DISCONNECT:oc-socks", "PUT:oc-socks"],
            "disconnect must happen before PUT on socks_addr change"
        );
        assert_eq!(
            st.profiles["oc-socks"]
                .meta
                .config
                .get("socks_addr")
                .and_then(Value::as_str),
            Some("127.0.0.1:1082")
        );

        // Verify expanded tunnel_spec_changed comparisons (mode, mtu, socks_addr, cstp_addr,
        // local_addresses).
        let base = st.profiles["oc-socks"].meta.clone();
        let mut diff_mode = base.clone();
        diff_mode.mode = Some("gp".into());
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &base, &diff_mode
        ));
        let mut diff_mtu = base.clone();
        diff_mtu.mtu = Some(1280);
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &base, &diff_mtu
        ));
        let mut diff_cstp = base.clone();
        diff_cstp
            .config
            .insert("cstp_addr".into(), json!("10.0.0.2"));
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &base, &diff_cstp
        ));
        let mut diff_addrs = base.clone();
        diff_addrs
            .config
            .insert("local_addresses".into(), json!(["10.66.0.2/32"]));
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &base,
            &diff_addrs
        ));
    }

    #[tokio::test]
    async fn wireguard_openconnect_normalization_and_partial_wireguard_skip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        // WireGuard: gateway routes stored in `compat_gateway_routes` separately from peer
        // `allowed_ips`, and non-IP DNS moved to `domains`.
        let mut wg_req = blank_upsert("wg-norm");
        wg_req.driver = Some(VpnDriver::WireGuard);
        wg_req.config_content = Some(
            "[Interface]\nPrivateKey = K\nAddress = 10.80.0.2/32\n[Peer]\nPublicKey = WG_PUB\nEndpoint = wg.norm.example:51820\nAllowedIPs = 10.80.0.0/16\n"
                .into(),
        );
        wg_req.routes = Some(vec!["10.99.0.0/24".into()]);
        wg_req.dns = Some(vec!["10.80.0.1".into(), "internal.norm.example".into()]);
        store.upsert(wg_req).await.expect("upsert wg-norm");
        {
            let st = netd_http.state.lock().expect("lock");
            let meta = &st.profiles["wg-norm"].meta;
            assert_eq!(
                meta.config.get("allowed_ips"),
                Some(&json!(["10.80.0.0/16"]))
            );
            assert_eq!(
                meta.config.get("compat_gateway_routes"),
                Some(&json!(["10.99.0.0/24", "10.80.0.0/16"]))
            );
            assert_eq!(meta.dns_servers, vec!["10.80.0.1"]);
            assert!(meta.domains.iter().any(|d| d == "internal.norm.example"));
            assert!(meta.routes.iter().any(|r| r == "10.99.0.0/24"));
            assert!(meta.routes.iter().any(|r| r == "10.80.0.0/16"));
        }

        // Bare host IP routes in declarative/legacy profiles normalize to /32.
        let bare_route_prof = StoredConfigProfile::from_config_profile(
            "bare-route".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                routes: vec!["10.99.0.5".into()],
                ..sw_config::VpnProfile::default()
            },
        );
        let (bare_req, _) = store
            .build_netd_profile_and_secrets(&bare_route_prof, false, None)
            .expect("normalize bare host route");
        assert_eq!(bare_req.meta.routes, vec!["10.99.0.5/32"]);
        assert_eq!(
            bare_req.meta.config.get("compat_gateway_routes"),
            Some(&json!(["10.99.0.5/32"]))
        );

        // OpenConnect: loopback endpoint -> config["socks_addr"], bare hostname -> https://...
        let mut oc_socks = blank_upsert("oc-socks");
        oc_socks.driver = Some(VpnDriver::OpenConnect);
        oc_socks.target = Some("127.0.0.1:1080".into());
        store.upsert(oc_socks).await.expect("upsert oc-socks");

        let mut oc_host = blank_upsert("oc-host");
        oc_host.driver = Some(VpnDriver::OpenConnect);
        oc_host.target = Some("vpn.oc.example:443".into());
        store.upsert(oc_host).await.expect("upsert oc-host");
        {
            let st = netd_http.state.lock().expect("lock");
            let socks_meta = &st.profiles["oc-socks"].meta;
            assert!(socks_meta.endpoint.is_none());
            assert_eq!(
                socks_meta.config.get("socks_addr").and_then(Value::as_str),
                Some("127.0.0.1:1080")
            );
            let host_meta = &st.profiles["oc-host"].meta;
            assert_eq!(
                host_meta.endpoint.as_deref(),
                Some("https://vpn.oc.example:443")
            );
        }

        // Partial/metadata-only WireGuard upsert (missing config file on disk) skips pushing to
        // live sw-netd cleanly instead of failing upsert.
        let missing_wg = StoredConfigProfile::from_config_profile(
            "wg-decl-missing".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::WireGuard,
                config_file: Some(dir.path().join("does-not-exist.conf").display().to_string()),
                domains: vec!["decl.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        store.declarative_profiles.push(missing_wg);
        let mut bind_only = blank_upsert("wg-decl-missing");
        bind_only.password_binding = Some("wg-pass".into());
        store
            .upsert(bind_only)
            .await
            .expect("partial WireGuard binding-only upsert should succeed");
        assert!(
            !netd_http
                .state
                .lock()
                .expect("lock")
                .profiles
                .contains_key("wg-decl-missing"),
            "partial WireGuard without peer_public_key must not be pushed to sw-netd"
        );
    }

    #[tokio::test]
    async fn connect_via_netd_uses_single_status_snapshot_and_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let stored = StoredConfigProfile::from_config_profile(
            "corp".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                target: Some("vpn.corp.example:1194".into()),
                domains: vec!["corp.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let cfg = crate::vpn_profiles_io::MultiConfigFile {
            default: "corp".into(),
            profiles: vec![stored.clone()],
            ..Default::default()
        };
        let connect_req = ProfileConnectRequest {
            id: "corp".into(),
            code: None,
            attempt_id: None,
            password_override: None,
        };

        // 1. Brand-new profile (absent from status snapshot): makes exactly ONE GET /v1/status,
        // sends expected_revision: Some(0) (create-if-absent), and binds connect to the PUT
        // response's revision.
        store
            .connect_via_netd(&store.netd_client, &cfg, &stored, &connect_req)
            .await
            .expect("connect new profile");
        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(
                st.status_get_count, 1,
                "connect_via_netd must issue exactly one GET /v1/status"
            );
            assert_eq!(
                st.put_expected_revisions,
                vec![("corp".to_owned(), Some(0))]
            );
            assert_eq!(
                st.connect_expected_revisions,
                vec![("corp".to_owned(), Some(1))]
            );
            assert_eq!(st.profiles["corp"].state, "connected");
        }

        // 2. Seed native fields on disconnected profile, then force GET /v1/status to fail (500).
        // connect_via_netd must fail closed WITHOUT issuing PUT or /connect, leaving allow_hosts
        // and kill_switch intact.
        {
            let mut st = netd_http.state.lock().expect("lock");
            let prof = st.profiles.get_mut("corp").expect("corp profile");
            prof.state = "disconnected".into();
            prof.session_id = None;
            prof.meta.allow_hosts = vec!["10.40.0.10".into(), "db.corp.example".into()];
            prof.meta.kill_switch = true;
            prof.meta.revision = 7;
            st.status_get_count = 0;
            st.put_raw_bodies.clear();
            st.put_expected_revisions.clear();
            st.connect_secrets.clear();
            st.connect_expected_revisions.clear();
            st.fail_status = true;
        }
        let err = store
            .connect_via_netd(&store.netd_client, &cfg, &stored, &connect_req)
            .await
            .expect_err("status read error must fail closed");
        assert!(err.contains("forced status error"), "{err}");
        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(st.status_get_count, 1);
            assert!(
                st.put_raw_bodies.is_empty(),
                "PUT must not run when status read fails"
            );
            assert!(
                st.connect_secrets.is_empty(),
                "POST /connect must not run when status read fails"
            );
            let prof = &st.profiles["corp"];
            assert_eq!(prof.meta.allow_hosts, vec!["10.40.0.10", "db.corp.example"]);
            assert!(prof.meta.kill_switch);
            assert_eq!(prof.meta.revision, 7);
        }

        // 3. Once status succeeds again, connect makes ONE GET /v1/status, preserves native fields
        // and sends expected_revision: Some(7).
        {
            let mut st = netd_http.state.lock().expect("lock");
            st.fail_status = false;
            st.status_get_count = 0;
        }
        store
            .connect_via_netd(&store.netd_client, &cfg, &stored, &connect_req)
            .await
            .expect("connect after status recovery");
        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(st.status_get_count, 1);
            assert_eq!(
                st.put_expected_revisions,
                vec![("corp".to_owned(), Some(7))]
            );
            assert_eq!(
                st.connect_expected_revisions,
                vec![("corp".to_owned(), Some(8))]
            );
            let prof = &st.profiles["corp"];
            assert_eq!(prof.meta.allow_hosts, vec!["10.40.0.10", "db.corp.example"]);
            assert!(prof.meta.kill_switch);
            assert_eq!(prof.state, "connected");
        }

        // 4. Already-connected profile returns Ok(()) with ONE GET /v1/status and zero PUT/connect.
        {
            let mut st = netd_http.state.lock().expect("lock");
            st.status_get_count = 0;
            st.put_raw_bodies.clear();
            st.connect_secrets.clear();
        }
        store
            .connect_via_netd(&store.netd_client, &cfg, &stored, &connect_req)
            .await
            .expect("idempotent connect on connected profile");
        let st = netd_http.state.lock().expect("lock");
        assert_eq!(st.status_get_count, 1);
        assert!(st.put_raw_bodies.is_empty());
        assert!(st.connect_secrets.is_empty());
    }

    #[tokio::test]
    async fn sync_upsert_disconnects_active_mfa_connecting_and_aborts_on_revision_conflict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut initial = blank_upsert("corp-mfa");
        initial.driver = Some(VpnDriver::OpenVpn);
        initial.target = Some("vpn1.corp.example:1194".into());
        initial.make_default = true;
        store.upsert(initial).await.expect("initial upsert");

        // Active MFA (needs_auth), authenticating, and connecting states must disconnect before PUT.
        for (idx, (state, attempt_id, next_target)) in [
            ("needs_auth", Some("att-mfa-1"), "vpn2.corp.example:1194"),
            (
                "authenticating",
                Some("att-mfa-2"),
                "vpn3.corp.example:1194",
            ),
            ("connecting", None, "vpn4.corp.example:1194"),
        ]
        .into_iter()
        .enumerate()
        {
            {
                let mut st = netd_http.state.lock().expect("lock");
                let prof = st.profiles.get_mut("corp-mfa").expect("corp-mfa");
                prof.state = state.into();
                prof.attempt_id = attempt_id.map(str::to_owned);
                st.op_log.clear();
            }
            let mut edit = blank_upsert("corp-mfa");
            edit.target = Some(next_target.into());
            store
                .upsert(edit)
                .await
                .unwrap_or_else(|e| panic!("case {idx} ({state}) upsert failed: {e}"));
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(
                st.op_log,
                vec!["DISCONNECT:corp-mfa", "PUT:corp-mfa"],
                "state {state:?} must disconnect before PUT on spec change"
            );
        }

        // Idle disconnected_guarded (kill-switch active, no session/attempt) must NOT needlessly disconnect.
        {
            let mut st = netd_http.state.lock().expect("lock");
            let prof = st.profiles.get_mut("corp-mfa").expect("corp-mfa");
            prof.state = "disconnected_guarded".into();
            prof.session_id = None;
            prof.attempt_id = None;
            prof.meta.kill_switch = true;
            st.op_log.clear();
        }
        let mut guarded_edit = blank_upsert("corp-mfa");
        guarded_edit.target = Some("vpn5.corp.example:1194".into());
        store
            .upsert(guarded_edit)
            .await
            .expect("edit while disconnected_guarded");
        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(
                st.op_log,
                vec!["PUT:corp-mfa"],
                "idle disconnected_guarded must not trigger needless disconnect"
            );
        }

        // Concurrent revision bump during disconnect must abort with SW_NET_CONFLICT and skip PUT.
        let read_rev = {
            let mut st = netd_http.state.lock().expect("lock");
            let prof = st.profiles.get_mut("corp-mfa").expect("corp-mfa");
            prof.state = "connected".into();
            prof.session_id = Some("sess-live".into());
            prof.meta.allow_hosts = vec!["10.50.0.1".into()];
            let rev = prof.meta.revision;
            st.op_log.clear();
            st.bump_revision_on_disconnect = true;
            rev
        };
        let mut conflict_edit = blank_upsert("corp-mfa");
        conflict_edit.target = Some("vpn6.corp.example:1194".into());
        let err = store
            .upsert(conflict_edit)
            .await
            .expect_err("concurrent revision change during disconnect must fail with conflict");
        assert!(err.contains("SW_NET_CONFLICT"), "{err}");
        assert!(err.contains(&read_rev.to_string()), "{err}");

        let st = netd_http.state.lock().expect("lock");
        assert_eq!(
            st.op_log,
            vec!["DISCONNECT:corp-mfa"],
            "PUT must not run after concurrent revision conflict during disconnect"
        );
        let prof = &st.profiles["corp-mfa"];
        assert_eq!(
            prof.meta.endpoint.as_deref(),
            Some("vpn5.corp.example:1194"),
            "previous endpoint must remain intact on sw-netd after conflict abort"
        );
        assert_eq!(prof.meta.allow_hosts, vec!["10.50.0.1"]);
    }

    #[tokio::test]
    async fn routing_mode_flags_forwarded_and_detected_as_tunnel_spec_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let build_for = |mode: Option<VpnRoutingMode>| {
            let mut prof = StoredConfigProfile::from_config_profile(
                "rt-test".into(),
                &sw_config::VpnProfile {
                    driver: sw_config::VpnDriver::OpenVpn,
                    target: Some("vpn.rt.example:1194".into()),
                    ..sw_config::VpnProfile::default()
                },
            );
            prof.routing_mode = mode.map(|m| m.as_str().to_owned());
            store
                .build_netd_profile_and_secrets(&prof, false, None)
                .expect("build netd profile")
                .0
                .meta
        };

        let default_meta = build_for(None);
        assert_eq!(
            default_meta.config.get("routing_mode"),
            Some(&json!("split_gateway"))
        );
        assert_eq!(
            default_meta.config.get("compat_routing_mode"),
            Some(&json!("split_gateway"))
        );
        assert_eq!(default_meta.config.get("full_tunnel"), Some(&json!(false)));
        assert_eq!(default_meta.config.get("route_nopull"), Some(&json!(false)));

        let split_meta = build_for(Some(VpnRoutingMode::SplitGateway));
        assert_eq!(
            split_meta.config.get("routing_mode"),
            Some(&json!("split_gateway"))
        );
        assert_eq!(split_meta.config.get("full_tunnel"), Some(&json!(false)));
        assert_eq!(split_meta.config.get("route_nopull"), Some(&json!(false)));

        let proxy_meta = build_for(Some(VpnRoutingMode::ProxyOnly));
        assert_eq!(
            proxy_meta.config.get("routing_mode"),
            Some(&json!("proxy_only"))
        );
        assert_eq!(
            proxy_meta.config.get("compat_routing_mode"),
            Some(&json!("proxy_only"))
        );
        assert_eq!(proxy_meta.config.get("full_tunnel"), Some(&json!(false)));
        assert_eq!(proxy_meta.config.get("route_nopull"), Some(&json!(true)));

        let full_meta = build_for(Some(VpnRoutingMode::FullTunnel));
        assert_eq!(
            full_meta.config.get("routing_mode"),
            Some(&json!("full_tunnel"))
        );
        assert_eq!(
            full_meta.config.get("compat_routing_mode"),
            Some(&json!("full_tunnel"))
        );
        assert_eq!(full_meta.config.get("full_tunnel"), Some(&json!(true)));
        assert_eq!(full_meta.config.get("route_nopull"), Some(&json!(false)));

        assert!(!crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &default_meta,
            &split_meta
        ));
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &split_meta,
            &proxy_meta
        ));
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &split_meta,
            &full_meta
        ));
        assert!(crate::vpn_profiles_netd_sync::tunnel_spec_changed(
            &full_meta,
            &proxy_meta
        ));

        // End-to-end: switching a connected profile from full_tunnel -> proxy_only disconnects
        // before PUT and overwrites full_tunnel=false, route_nopull=true.
        let mut create = blank_upsert("rt-live");
        create.driver = Some(VpnDriver::OpenVpn);
        create.target = Some("vpn.rt.example:1194".into());
        create.routing_mode = Some(VpnRoutingMode::FullTunnel);
        store.upsert(create).await.expect("upsert full_tunnel");
        store
            .connect(ProfileConnectRequest {
                id: "rt-live".into(),
                code: None,
                attempt_id: None,
                password_override: None,
            })
            .await
            .expect("connect rt-live");
        netd_http.state.lock().expect("lock").op_log.clear();

        let mut switch_proxy = blank_upsert("rt-live");
        switch_proxy.routing_mode = Some(VpnRoutingMode::ProxyOnly);
        store
            .upsert(switch_proxy)
            .await
            .expect("switch to proxy_only");
        let st = netd_http.state.lock().expect("lock");
        assert_eq!(st.op_log, vec!["DISCONNECT:rt-live", "PUT:rt-live"]);
        let live_cfg = &st.profiles["rt-live"].meta.config;
        assert_eq!(live_cfg.get("routing_mode"), Some(&json!("proxy_only")));
        assert_eq!(live_cfg.get("full_tunnel"), Some(&json!(false)));
        assert_eq!(live_cfg.get("route_nopull"), Some(&json!(true)));
    }

    #[test]
    fn dns_and_domain_tokens_normalize_tilde_and_trailing_dots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());

        let prof = StoredConfigProfile::from_config_profile(
            "norm-dns".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                domains: vec![
                    "~corp.example.".into(),
                    "  ~internal.corp.. ".into(),
                    "~.".into(),
                ],
                dns: vec![
                    "10.66.0.1".into(),
                    "~search.corp.example.".into(),
                    "corp.example".into(),
                    " ~. ".into(),
                ],
                ..sw_config::VpnProfile::default()
            },
        );
        let (req, _) = store
            .build_netd_profile_and_secrets(&prof, false, None)
            .expect("build normalized profile");
        assert_eq!(req.meta.dns_servers, vec!["10.66.0.1"]);
        assert_eq!(
            req.meta.domains,
            vec!["corp.example", "internal.corp", "search.corp.example"]
        );
    }

    #[tokio::test]
    async fn connect_via_netd_create_if_absent_and_binds_connect_to_put_revision() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        // Seed next_revision = 6 so the PUT response assigns revision = 7.
        netd_http.state.lock().expect("lock").next_revision = 6;
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let stored = StoredConfigProfile::from_config_profile(
            "fresh-corp".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                target: Some("vpn.fresh.example:1194".into()),
                domains: vec!["fresh.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let cfg = crate::vpn_profiles_io::MultiConfigFile {
            default: "fresh-corp".into(),
            profiles: vec![stored.clone()],
            ..Default::default()
        };
        let connect_req = ProfileConnectRequest {
            id: "fresh-corp".into(),
            code: None,
            attempt_id: None,
            password_override: None,
        };

        store
            .connect_via_netd(&store.netd_client, &cfg, &stored, &connect_req)
            .await
            .expect("connect absent profile");

        let st = netd_http.state.lock().expect("lock");
        assert_eq!(
            st.put_expected_revisions,
            vec![("fresh-corp".to_owned(), Some(0))],
            "absent profile PUT must send expected_revision: 0 (create-if-absent)"
        );
        let (_, raw_put) = st.put_raw_bodies.last().expect("put raw body");
        let put_json: Value = serde_json::from_str(raw_put).expect("parse put body");
        assert_eq!(put_json.get("expected_revision"), Some(&json!(0)));
        assert_eq!(st.profiles["fresh-corp"].meta.revision, 7);
        assert_eq!(
            st.connect_expected_revisions,
            vec![("fresh-corp".to_owned(), Some(7))],
            "POST /connect must bind credentials to the PUT response's revision"
        );
    }

    #[tokio::test]
    async fn sync_upsert_sends_create_if_absent_expected_revision_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut req = blank_upsert("brand-new");
        req.driver = Some(VpnDriver::OpenVpn);
        req.target = Some("vpn.new.example:1194".into());
        req.make_default = true;
        store.upsert(req).await.expect("upsert absent profile");

        {
            let st = netd_http.state.lock().expect("lock");
            assert_eq!(
                st.put_expected_revisions,
                vec![("brand-new".to_owned(), Some(0))],
                "sync_netd_upsert must send expected_revision: 0 when creating an absent profile"
            );
            let (_, raw_put) = st.put_raw_bodies.last().expect("put raw body");
            let put_json: Value = serde_json::from_str(raw_put).expect("parse put body");
            assert_eq!(put_json.get("expected_revision"), Some(&json!(0)));
            assert_eq!(st.profiles["brand-new"].meta.revision, 1);
        }

        // Subsequent edit on the now-present profile sends expected_revision: Some(1).
        let mut edit = blank_upsert("brand-new");
        edit.target = Some("vpn2.new.example:1194".into());
        store.upsert(edit).await.expect("update existing profile");
        let st = netd_http.state.lock().expect("lock");
        assert_eq!(
            st.put_expected_revisions.last(),
            Some(&("brand-new".to_owned(), Some(1)))
        );
    }

    #[tokio::test]
    async fn mfa_mode_change_triggers_tunnel_spec_changed_and_disconnects_active_mfa_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let netd_http = Arc::new(FakeNetdHttp::default());
        let mut store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd_http.clone());

        let mut create = blank_upsert("mfa-edit");
        create.driver = Some(VpnDriver::OpenVpn);
        create.target = Some("vpn.mfa.example:1194".into());
        create.mfa_mode = Some(VpnMfaMode::Auto);
        create.make_default = true;
        store.upsert(create).await.expect("create mfa-edit");

        // Direct unit check on tunnel_spec_changed for mfa_mode.
        {
            let st = netd_http.state.lock().expect("lock");
            let base = st.profiles["mfa-edit"].meta.clone();
            assert!(!crate::vpn_profiles_netd_sync::tunnel_spec_changed(
                &base, &base
            ));
            let mut changed = base.clone();
            changed
                .config
                .insert("mfa_mode".into(), json!("static_challenge"));
            assert!(
                crate::vpn_profiles_netd_sync::tunnel_spec_changed(&base, &changed),
                "editing mfa_mode must mark tunnel_spec_changed == true"
            );
        }

        // End-to-end: editing mfa_mode while in needs_code or authenticating must disconnect
        // before PUT so stale MFA session encoding is not kept alive.
        for (state, attempt_id, next_mode) in [
            ("needs_code", "att-mfa-1", VpnMfaMode::StaticChallenge),
            ("authenticating", "att-mfa-2", VpnMfaMode::OtpPrompt),
        ] {
            {
                let mut st = netd_http.state.lock().expect("lock");
                let prof = st.profiles.get_mut("mfa-edit").expect("mfa-edit");
                prof.state = state.into();
                prof.attempt_id = Some(attempt_id.into());
                st.op_log.clear();
            }
            let mut edit = blank_upsert("mfa-edit");
            edit.mfa_mode = Some(next_mode);
            store
                .upsert(edit)
                .await
                .unwrap_or_else(|e| panic!("edit mfa_mode in {state}: {e}"));

            let st = netd_http.state.lock().expect("lock");
            assert_eq!(
                st.op_log,
                vec!["DISCONNECT:mfa-edit", "PUT:mfa-edit"],
                "mfa_mode edit in {state:?} must disconnect before PUT"
            );
            assert_eq!(
                st.profiles["mfa-edit"]
                    .meta
                    .config
                    .get("mfa_mode")
                    .and_then(Value::as_str),
                Some(next_mode.as_str())
            );
        }
    }
}
