//! Profile synchronization, native field preservation, spec-change reconnect/disconnect,
//! idempotent connect, and failure-propagating delete/disconnect helpers for `sw-netd`
//! (`sw.net.v1`) in [`crate::vpn_profiles::HostVpnProfileStore`].

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use sw_vpn_types::{
    NetdClient, NetdProfileMeta, NetdProfileStatus, NetdUpsertProfileRequest,
    ProfileConnectRequest, VpnDriver, VpnRoutingMode,
};

use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles::local::LocalGatewayFetch;
use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile, read_auth_file};
use crate::vpn_profiles_netd::apply_routing_mode_config;

static IDEMPOTENCY_SEQ: AtomicU64 = AtomicU64::new(1);
static DESIRED_STATE_REV: AtomicU64 = AtomicU64::new(0);

pub(crate) fn is_compat_default(prof: &NetdProfileStatus) -> bool {
    prof.meta
        .config
        .get("compat_default")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub(crate) fn is_profile_absent_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    err.contains("SW_NET_NOT_FOUND")
        || lower.contains("404")
        || lower.contains("not found")
        || lower.contains("unknown")
}

pub(crate) fn apply_existing_native_fields(
    req: &mut NetdUpsertProfileRequest,
    existing: &NetdProfileStatus,
) {
    req.meta.allow_hosts = existing.meta.allow_hosts.clone();
    req.meta.kill_switch = existing.meta.kill_switch;
    req.meta.dns_mode = existing.meta.dns_mode.clone();
    req.meta.secret_refs = existing.meta.secret_refs.clone();
    req.expected_revision = (existing.meta.revision > 0).then_some(existing.meta.revision);
}

pub(crate) fn has_active_netd_session(status: &NetdProfileStatus) -> bool {
    let has_session = status
        .session_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_attempt = status
        .attempt_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    has_session
        || has_attempt
        || !matches!(
            status.state.trim(),
            "" | "disconnected" | "disconnected_guarded"
        )
}

pub(crate) fn tunnel_spec_changed(existing: &NetdProfileMeta, updated: &NetdProfileMeta) -> bool {
    existing.driver != updated.driver
        || existing.mode != updated.mode
        || existing.endpoint != updated.endpoint
        || existing.mtu != updated.mtu
        || existing.routes != updated.routes
        || existing.config.get("ovpn") != updated.config.get("ovpn")
        || existing.config.get("peer_public_key") != updated.config.get("peer_public_key")
        || existing.config.get("socks_addr") != updated.config.get("socks_addr")
        || existing.config.get("cstp_addr") != updated.config.get("cstp_addr")
        || existing.config.get("local_addresses") != updated.config.get("local_addresses")
        || existing.config.get("routing_mode") != updated.config.get("routing_mode")
        || existing.config.get("full_tunnel") != updated.config.get("full_tunnel")
        || existing.config.get("route_nopull") != updated.config.get("route_nopull")
}

/// Whether saving `updated` leaves the live session running on settings it no longer has. How
/// to sign in matters only while signing in: a connected tunnel outlives a change to it.
fn makes_session_stale(existing: &NetdProfileStatus, updated: &NetdProfileMeta) -> bool {
    tunnel_spec_changed(&existing.meta, updated)
        || (existing.state.trim() != "connected"
            && existing.meta.config.get("mfa_mode") != updated.config.get("mfa_mode"))
}

fn is_partial_wireguard_without_config(stored: &StoredConfigProfile) -> bool {
    if stored.driver != VpnDriver::WireGuard {
        return false;
    }
    if let Some(cfg_path) = stored
        .config_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return !Path::new(cfg_path).exists();
    }
    stored
        .extra
        .get("wg_config")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_none_or(str::is_empty)
}

impl HostVpnProfileStore {
    pub(crate) fn next_idempotency_key(&self, op: &str, profile_id: &str) -> String {
        let seq = IDEMPOTENCY_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = self.clock.now().as_millisecond();
        format!("swd-{op}-{profile_id}-{ts}-{seq}")
    }

    pub(crate) fn next_desired_state_revision(&self) -> u64 {
        let now_ms = self.clock.now().as_millisecond().max(1) as u64;
        loop {
            let prev = DESIRED_STATE_REV.load(Ordering::Relaxed);
            let next = prev.saturating_add(1).max(now_ms);
            if DESIRED_STATE_REV
                .compare_exchange(prev, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return next;
            }
        }
    }

    pub(crate) async fn push_desired_state_to_netd(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        default_profile: &str,
        existing_profiles: &[NetdProfileStatus],
    ) -> Result<bool, String> {
        let mut profiles = Vec::new();
        for stored in self.merged_profiles(cfg) {
            let existing = existing_profiles.iter().find(|p| p.meta.id == stored.id);
            let is_default = !default_profile.is_empty() && stored.id == default_profile;
            match self.build_upsert_preserving_existing(&stored, is_default, existing) {
                Ok(Some(req)) => profiles.push(req.meta),
                Ok(None) => {
                    tracing::warn!(
                        profile = %stored.id,
                        "aborting desired-state snapshot because profile could not be fully represented"
                    );
                    return Ok(false);
                }
                Err(err) => {
                    tracing::warn!(
                        profile = %stored.id,
                        %err,
                        "aborting desired-state snapshot because profile failed to build"
                    );
                    return Ok(false);
                }
            }
        }
        let body = json!({
            "revision": self.next_desired_state_revision(),
            "profiles": profiles,
            "default_profile": default_profile,
        });
        netd.put_desired_state(&body).await
    }

    pub(crate) async fn sync_after_delete(
        &self,
        netd_after_delete: Option<NetdClient>,
        cfg: &MultiConfigFile,
    ) {
        let Some(netd) = netd_after_delete else {
            return;
        };
        if !cfg.default.is_empty() {
            if let Err(err) = self.sync_netd_default(&netd, cfg, &cfg.default).await {
                tracing::warn!(default = %cfg.default, %err, "failed to sync default after VPN profile delete");
            }
        } else if let Err(err) = self.push_desired_state_to_netd(&netd, cfg, "", &[]).await {
            tracing::warn!(%err, "failed to push empty desired state after VPN profile delete");
        }
    }

    fn build_upsert_preserving_existing(
        &self,
        stored: &StoredConfigProfile,
        is_default: bool,
        existing: Option<&NetdProfileStatus>,
    ) -> Result<Option<NetdUpsertProfileRequest>, String> {
        if is_partial_wireguard_without_config(stored) {
            if let Some(ex) = existing {
                let mut meta = ex.meta.clone();
                meta.config
                    .insert("compat_default".into(), json!(is_default));
                if let Some(mode) = stored.routing_mode.as_deref() {
                    apply_routing_mode_config(&mut meta.config, Some(mode));
                }
                return Ok(Some(NetdUpsertProfileRequest {
                    meta,
                    expected_revision: (ex.meta.revision > 0).then_some(ex.meta.revision),
                }));
            }
            return Ok(None);
        }
        let (mut req, _) = self.build_netd_profile_and_secrets(stored, is_default, None)?;
        if stored.driver == VpnDriver::WireGuard
            && !req.meta.config.contains_key("peer_public_key")
            && existing.is_none()
        {
            return Ok(None);
        }
        if let Some(ex) = existing {
            apply_existing_native_fields(&mut req, ex);
        } else {
            req.expected_revision = Some(0);
        }
        Ok(Some(req))
    }

    async fn upsert_netd_default_flag(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        existing: &NetdProfileStatus,
        is_default: bool,
    ) -> Result<(), String> {
        let req = if let Some(prof) = self.find_profile(cfg, &existing.meta.id) {
            match self.build_upsert_preserving_existing(&prof, is_default, Some(existing))? {
                Some(r) => r,
                None => return Ok(()),
            }
        } else {
            let mut meta = existing.meta.clone();
            meta.config
                .insert("compat_default".into(), json!(is_default));
            NetdUpsertProfileRequest {
                meta,
                expected_revision: (existing.meta.revision > 0).then_some(existing.meta.revision),
            }
        };
        let key = self.next_idempotency_key("upsert", &existing.meta.id);
        netd.upsert_profile(&req, Some(&key)).await?;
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
            && let Some(req) = self.build_upsert_preserving_existing(&def_prof, true, None)?
        {
            let key = self.next_idempotency_key("upsert", &def_prof.id);
            netd.upsert_profile(&req, Some(&key)).await.map_err(|e| {
                format!(
                    "saved vpns.yaml, but live helper rejected default profile '{}': {e}",
                    def_prof.id
                )
            })?;
        }

        let existing = snapshot.profiles.iter().find(|p| p.meta.id == stored.id);
        if let Some(mut req) =
            self.build_upsert_preserving_existing(stored, target_default == &stored.id, existing)?
        {
            if let Some(ex) = existing
                && has_active_netd_session(ex)
                && makes_session_stale(ex, &req.meta)
            {
                let read_rev = ex.meta.revision;
                let disc_key = self.next_idempotency_key("disconnect", &stored.id);
                let after_disc = netd
                    .disconnect_profile(&stored.id, None, Some(&disc_key))
                    .await
                    .map_err(|e| {
                        format!(
                            "saved vpns.yaml, but live helper failed to disconnect stale session for '{}': {e}",
                            stored.id
                        )
                    })?;
                if after_disc.meta.revision != read_rev {
                    return Err(format!(
                        "SW_NET_CONFLICT: profile {:?} changed concurrently during disconnect (expected revision {}, got {})",
                        stored.id, read_rev, after_disc.meta.revision
                    ));
                }
                req.expected_revision = (read_rev > 0).then_some(read_rev);
            }

            let upsert_key = self.next_idempotency_key("upsert", &stored.id);
            netd.upsert_profile(&req, Some(&upsert_key))
                .await
                .map_err(|e| {
                    format!(
                        "saved vpns.yaml, but live helper rejected profile '{}': {e}",
                        stored.id
                    )
                })?;
        }

        if !target_default.is_empty() {
            self.reconcile_netd_defaults(netd, cfg, &snapshot.profiles, target_default, &stored.id)
                .await?;
        }
        self.push_desired_state_to_netd(netd, cfg, target_default, &snapshot.profiles)
            .await
            .map_err(|e| format!("saved vpns.yaml, but live helper rejected desired state: {e}"))?;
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
        let existing = snapshot.profiles.iter().find(|p| p.meta.id == id);
        if let Some(target_prof) = self.find_profile(cfg, id) {
            if let Some(req) =
                self.build_upsert_preserving_existing(&target_prof, true, existing)?
            {
                let key = self.next_idempotency_key("upsert", id);
                netd.upsert_profile(&req, Some(&key)).await.map_err(|e| {
                    format!(
                        "saved vpns.yaml, but live helper failed to switch default to '{id}': {e}"
                    )
                })?;
            }
        } else if let Some(ex) = existing {
            self.upsert_netd_default_flag(netd, cfg, ex, true)
                .await
                .map_err(|e| {
                    format!(
                        "saved vpns.yaml, but live helper failed to switch default to '{id}': {e}"
                    )
                })?;
        }
        self.reconcile_netd_defaults(netd, cfg, &snapshot.profiles, id, id)
            .await?;
        self.push_desired_state_to_netd(netd, cfg, id, &snapshot.profiles)
            .await
            .map_err(|e| format!("saved vpns.yaml, but live helper rejected desired state: {e}"))?;
        Ok(())
    }

    pub(crate) async fn connect_via_netd(
        &self,
        netd: &NetdClient,
        cfg: &MultiConfigFile,
        stored: &StoredConfigProfile,
        req: &ProfileConnectRequest,
    ) -> Result<(), String> {
        if let Some(code) = req.code.as_deref() {
            let key = self.next_idempotency_key("submit-code", &req.id);
            let password = match (&req.password_override, stored.driver) {
                (Some(password), _) => Some(password.clone()),
                (None, VpnDriver::OpenVpn) => {
                    read_auth_file(stored.auth_file.as_deref()).map(|auth| auth.password)
                }
                (None, _) => None,
            };
            return netd
                .submit_code(
                    &req.id,
                    req.attempt_id.as_deref(),
                    code,
                    password.as_deref(),
                    Some(&key),
                )
                .await;
        }
        let snapshot = netd
            .status()
            .await
            .map_err(|e| format!("live VPN daemon failed to report status before connect: {e}"))?;
        let existing = snapshot.profiles.iter().find(|p| p.meta.id == stored.id);
        let is_connected = existing.is_some_and(|st| st.state == "connected");
        let routing_mode = stored
            .routing_mode
            .as_deref()
            .map(VpnRoutingMode::parse)
            .unwrap_or_default();
        let needs_local_layer1 =
            routing_mode == VpnRoutingMode::SplitGateway && !stored.domains.is_empty();
        let local_healthy_or_legacy = if is_connected {
            if !needs_local_layer1 {
                true
            } else {
                match self.fetch_local_gateway_status(netd).await {
                    LocalGatewayFetch::UnsupportedLegacy => true,
                    LocalGatewayFetch::Ready(lgw) => {
                        if lgw.recovery_state.as_deref() == Some("captive_portal") {
                            let fallback = lgw.problem_reason();
                            let msg = lgw
                                .last_recovery_reason
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                                .or(fallback)
                                .unwrap_or_else(|| {
                                    "SW_VPN_CAPTIVE_PORTAL: Captive portal detected on Wi-Fi; sign in to Wi-Fi before reconnecting VPN."
                                        .into()
                                });
                            return Err(msg);
                        }
                        !lgw.is_degraded_for(&stored.id)
                    }
                    LocalGatewayFetch::Unavailable(_) => false,
                }
            }
        } else {
            false
        };
        // An attempt left waiting for a code is worth keeping only while its request can still be
        // answered; requests expire after two minutes.
        let answerable = snapshot
            .challenges
            .iter()
            .any(|c| c.profile_id == stored.id);
        let keep_existing = (answerable
            && existing.is_some_and(|st| matches!(st.state.as_str(), "needs_auth" | "needs_code")))
            || local_healthy_or_legacy;
        if keep_existing {
            return Ok(());
        }
        let live_default = snapshot
            .profiles
            .iter()
            .find(|p| is_compat_default(p))
            .map(|p| p.meta.id.as_str());
        let is_default = live_default.map_or_else(
            || {
                cfg.default == stored.id
                    || (cfg.default.is_empty()
                        && (stored.id == sw_config::DEFAULT_VPN_ID
                            || self.merged_profiles(cfg).len() == 1))
            },
            |def| def == stored.id,
        );
        let (mut upsert_req, secrets) = self.build_netd_profile_and_secrets(
            stored,
            is_default,
            req.password_override.as_deref(),
        )?;
        if let Some(ex) = existing {
            apply_existing_native_fields(&mut upsert_req, ex);
        } else {
            upsert_req.expected_revision = Some(0);
        }
        let expected_put_rev = upsert_req.expected_revision;
        let upsert_key = self.next_idempotency_key("upsert", &req.id);
        let upserted = netd.upsert_profile(&upsert_req, Some(&upsert_key)).await?;
        let connect_expected_rev = (upserted.meta.revision > 0)
            .then_some(upserted.meta.revision)
            .or_else(|| expected_put_rev.filter(|&r| r > 0));
        let connect_key = self.next_idempotency_key("connect", &req.id);
        netd.connect_profile(&req.id, &secrets, connect_expected_rev, Some(&connect_key))
            .await?;
        Ok(())
    }

    pub(crate) async fn disconnect_via_backend(&self, id: &str) -> Result<(), String> {
        if let Some(netd) = self.probe_running_backend_for_teardown().await? {
            let key = self.next_idempotency_key("disconnect", id);
            if let Err(err) = netd.disconnect_profile(id, None, Some(&key)).await
                && !is_profile_absent_error(&err)
            {
                return Err(format!(
                    "live VPN daemon failed to disconnect '{id}': {err}"
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn delete_via_backend(&self, id: &str) -> Result<Option<NetdClient>, String> {
        if let Some(netd) = self.probe_running_backend_for_teardown().await? {
            if let Err(err) = netd.delete_profile(id, None).await
                && !is_profile_absent_error(&err)
            {
                return Err(format!("live VPN daemon failed to delete '{id}': {err}"));
            }
            return Ok(Some(netd));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use sw_compute::{Clock, HttpRequest, HttpResponse, ProcessError, UnixHttp};
    use sw_kernel_types::EffectFuture;
    use sw_vpn_types::{
        NETD_PROTOCOL, NetdClient, NetdProfileMeta, NetdProfileStatus, NetdStatus,
        ProfileConnectRequest, VpnDriver,
    };

    use crate::vpn_profiles::HostVpnProfileStore;
    use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile};

    #[derive(Debug)]
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> jiff::Timestamp {
            "2026-12-21T12:00:00Z".parse().expect("ts")
        }
        fn sleep(&self, _d: jiff::SignedDuration) -> EffectFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[derive(Debug, Default)]
    struct SyncStubState {
        desired_status: u16,
        desired_bodies: Vec<Value>,
        local_gw_status: u16,
        local_gw_body: Vec<u8>,
        connect_calls: usize,
        upsert_calls: usize,
    }

    #[derive(Debug, Default)]
    struct SyncStubHttp {
        state: Mutex<SyncStubState>,
    }

    impl UnixHttp for SyncStubHttp {
        fn request(
            &self,
            req: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            let method = req.method;
            let path = req.path;
            let body = req.body.unwrap_or_default();
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                if method == "PUT" && path == "/v1/desired-state" {
                    if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                        st.desired_bodies.push(v);
                    }
                    let status = if st.desired_status == 0 {
                        200
                    } else {
                        st.desired_status
                    };
                    return Ok(HttpResponse {
                        status,
                        body: br#"{"mode":"tun","healthy":true}"#.to_vec(),
                        headers: Vec::new(),
                    });
                }
                if method == "GET" && path == "/v1/local-gateway" {
                    let status = if st.local_gw_status == 0 {
                        404
                    } else {
                        st.local_gw_status
                    };
                    return Ok(HttpResponse {
                        status,
                        body: st.local_gw_body.clone(),
                        headers: Vec::new(),
                    });
                }
                if method == "GET" && path == "/v1/status" {
                    let prof = NetdProfileStatus {
                        meta: NetdProfileMeta {
                            id: "work".into(),
                            driver: "openvpn".into(),
                            revision: 1,
                            ..NetdProfileMeta::default()
                        },
                        state: "connected".into(),
                        session_id: Some("sess-1".into()),
                        stats: Default::default(),
                        ..NetdProfileStatus::default()
                    };
                    let snap = NetdStatus {
                        daemon_instance_id: "netd-1".into(),
                        seq: 1,
                        policy_rev: 1,
                        dns_revision: 1,
                        profiles: vec![prof],
                        dns_rules: Vec::new(),
                        challenges: Vec::new(),
                        uplinks: Vec::new(),
                        gateway: Default::default(),
                    };
                    return Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&snap).expect("status json"),
                        headers: Vec::new(),
                    });
                }
                if method == "PUT" && path.starts_with("/v1/profiles/") {
                    st.upsert_calls += 1;
                    let prof = NetdProfileStatus {
                        meta: NetdProfileMeta {
                            id: "work".into(),
                            driver: "openvpn".into(),
                            revision: 2,
                            ..NetdProfileMeta::default()
                        },
                        state: "connected".into(),
                        stats: Default::default(),
                        ..NetdProfileStatus::default()
                    };
                    return Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&prof).expect("upsert resp"),
                        headers: Vec::new(),
                    });
                }
                if method == "POST" && path.ends_with("/connect") {
                    st.connect_calls += 1;
                    let prof = NetdProfileStatus {
                        meta: NetdProfileMeta {
                            id: "work".into(),
                            driver: "openvpn".into(),
                            revision: 2,
                            ..NetdProfileMeta::default()
                        },
                        state: "connected".into(),
                        stats: Default::default(),
                        ..NetdProfileStatus::default()
                    };
                    return Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&json!({ "profile": prof }))
                            .expect("connect resp"),
                        headers: Vec::new(),
                    });
                }
                if method == "GET" && path == "/v1/hello" {
                    return Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&json!({
                            "protocol": NETD_PROTOCOL,
                            "daemon_instance_id": "netd-1",
                            "seq": 1,
                            "policy_rev": 1,
                            "drivers": {}
                        }))
                        .expect("hello"),
                        headers: Vec::new(),
                    });
                }
                Ok(HttpResponse {
                    status: 404,
                    body: Vec::new(),
                    headers: Vec::new(),
                })
            })
        }
    }

    fn work_profile() -> StoredConfigProfile {
        StoredConfigProfile {
            id: "work".into(),
            driver: VpnDriver::OpenVpn,
            config_file: None,
            target: Some("vpn.corp.example:1194".into()),
            protocol: Some("udp".into()),
            routing_mode: Some("split_gateway".into()),
            state_dir: None,
            control_socket: None,
            domains: vec!["corp.example".into()],
            routes: vec!["10.0.0.0/8".into()],
            dns: Vec::new(),
            synthetic_prefix: None,
            socks_listen: None,
            http_listen: None,
            auth_file: None,
            mfa_mode: None,
            otp_binding: None,
            password_binding: None,
            openvpn_binary: None,
            remote: Some("vpn.corp.example:1194".into()),
            mtu: None,
            priority: 0,
            enabled: true,
            extra: Default::default(),
        }
    }

    #[tokio::test]
    async fn push_desired_state_sends_monotonic_revision_and_handles_404_legacy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub = Arc::new(SyncStubHttp::default());
        let store = HostVpnProfileStore::new_for_test(dir.path(), Arc::new(FixedClock), Vec::new());
        let netd = NetdClient::new(dir.path().join("netd.sock"), stub.clone());
        let cfg = MultiConfigFile {
            default: "work".into(),
            profiles: vec![work_profile()],
            ..MultiConfigFile::default()
        };

        let applied_1 = store
            .push_desired_state_to_netd(&netd, &cfg, "work", &[])
            .await
            .expect("first push");
        assert!(applied_1);
        let applied_2 = store
            .push_desired_state_to_netd(&netd, &cfg, "work", &[])
            .await
            .expect("second push");
        assert!(applied_2);

        stub.state.lock().expect("lock").desired_status = 404;
        let legacy = store
            .push_desired_state_to_netd(&netd, &cfg, "work", &[])
            .await
            .expect("404 legacy returns Ok(false)");
        assert!(!legacy);

        let st = stub.state.lock().expect("lock");
        assert_eq!(st.desired_bodies.len(), 3);
        let rev1 = st.desired_bodies[0]["revision"].as_u64().expect("rev1");
        let rev2 = st.desired_bodies[1]["revision"].as_u64().expect("rev2");
        assert!(
            rev2 > rev1,
            "revision must advance monotonically: {rev1} -> {rev2}"
        );
        assert_eq!(st.desired_bodies[0]["default_profile"], "work");
        assert_eq!(st.desired_bodies[0]["profiles"][0]["id"], "work");
    }

    #[tokio::test]
    async fn connect_via_netd_repairs_when_local_gateway_unavailable_and_keeps_on_404_legacy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub = Arc::new(SyncStubHttp::default());
        let store = HostVpnProfileStore::new_for_test(dir.path(), Arc::new(FixedClock), Vec::new());
        let netd = NetdClient::new(dir.path().join("netd.sock"), stub.clone());
        let stored = work_profile();
        let cfg = MultiConfigFile {
            default: "work".into(),
            profiles: vec![stored.clone()],
            ..MultiConfigFile::default()
        };
        let req = ProfileConnectRequest {
            id: "work".into(),
            attempt_id: None,
            code: None,
            password_override: None,
        };

        // Legacy 404 keeps existing connected session.
        stub.state.lock().expect("lock").local_gw_status = 404;
        store
            .connect_via_netd(&netd, &cfg, &stored, &req)
            .await
            .expect("legacy keep existing");
        assert_eq!(stub.state.lock().expect("lock").connect_calls, 0);

        // Unavailable (HTTP 500) must NOT keep existing; falls through to upsert+connect repair.
        stub.state.lock().expect("lock").local_gw_status = 500;
        store
            .connect_via_netd(&netd, &cfg, &stored, &req)
            .await
            .expect("repair on unavailable");
        assert_eq!(stub.state.lock().expect("lock").upsert_calls, 1);
        assert_eq!(stub.state.lock().expect("lock").connect_calls, 1);
    }

    #[tokio::test]
    async fn push_desired_state_aborts_without_sending_when_any_profile_fails_or_skips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub = Arc::new(SyncStubHttp::default());
        let store = HostVpnProfileStore::new_for_test(dir.path(), Arc::new(FixedClock), Vec::new());
        let netd = NetdClient::new(dir.path().join("netd.sock"), stub.clone());

        let mut unreadable = work_profile();
        unreadable.id = "broken-ovpn".into();
        unreadable.config_file = Some(
            dir.path()
                .join("missing.ovpn")
                .to_string_lossy()
                .into_owned(),
        );
        let cfg_err = MultiConfigFile {
            default: "work".into(),
            profiles: vec![work_profile(), unreadable],
            ..MultiConfigFile::default()
        };
        let applied_err = store
            .push_desired_state_to_netd(&netd, &cfg_err, "work", &[])
            .await
            .expect("abort returns Ok(false) on unreadable profile");
        assert!(!applied_err);
        assert!(
            stub.state.lock().expect("lock").desired_bodies.is_empty(),
            "must send 0 PUT /v1/desired-state requests when a profile errors"
        );

        let mut partial_wg = work_profile();
        partial_wg.id = "partial-wg".into();
        partial_wg.driver = VpnDriver::WireGuard;
        partial_wg.config_file = None;
        let cfg_none = MultiConfigFile {
            default: "work".into(),
            profiles: vec![work_profile(), partial_wg],
            ..MultiConfigFile::default()
        };
        let applied_none = store
            .push_desired_state_to_netd(&netd, &cfg_none, "work", &[])
            .await
            .expect("abort returns Ok(false) on partial WireGuard profile");
        assert!(!applied_none);
        assert!(
            stub.state.lock().expect("lock").desired_bodies.is_empty(),
            "must send 0 PUT /v1/desired-state requests when a profile returns Ok(None)"
        );
    }

    #[tokio::test]
    async fn connect_via_netd_keeps_connected_proxy_only_and_routes_only_when_layer1_inactive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub = Arc::new(SyncStubHttp::default());
        let store = HostVpnProfileStore::new_for_test(dir.path(), Arc::new(FixedClock), Vec::new());
        let netd = NetdClient::new(dir.path().join("netd.sock"), stub.clone());
        let req = ProfileConnectRequest {
            id: "work".into(),
            attempt_id: None,
            code: None,
            password_override: None,
        };

        {
            let mut st = stub.state.lock().expect("lock");
            st.local_gw_status = 200;
            st.local_gw_body = br#"{"running":false,"mode":"inactive","healthy":false}"#.to_vec();
        }

        let mut proxy_only = work_profile();
        proxy_only.routing_mode = Some("proxy_only".into());
        let cfg_proxy = MultiConfigFile {
            default: "work".into(),
            profiles: vec![proxy_only.clone()],
            ..MultiConfigFile::default()
        };
        store
            .connect_via_netd(&netd, &cfg_proxy, &proxy_only, &req)
            .await
            .expect("proxy_only keeps existing session");

        let mut routes_only = work_profile();
        routes_only.domains.clear();
        let cfg_routes = MultiConfigFile {
            default: "work".into(),
            profiles: vec![routes_only.clone()],
            ..MultiConfigFile::default()
        };
        store
            .connect_via_netd(&netd, &cfg_routes, &routes_only, &req)
            .await
            .expect("routes_only keeps existing session");

        let st = stub.state.lock().expect("lock");
        assert_eq!(st.upsert_calls, 0);
        assert_eq!(st.connect_calls, 0);
    }

    #[tokio::test]
    async fn connect_via_netd_returns_captive_portal_error_without_reconnecting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub = Arc::new(SyncStubHttp::default());
        {
            let mut st = stub.state.lock().expect("lock");
            st.local_gw_status = 200;
            st.local_gw_body = br#"{"running":true,"mode":"degraded","healthy":false,"recovery_state":"captive_portal","last_recovery_reason":"SW_VPN_CAPTIVE_PORTAL: Hotel Wi-Fi sign-in required"}"#.to_vec();
        }
        let store = HostVpnProfileStore::new_for_test(dir.path(), Arc::new(FixedClock), Vec::new());
        let netd = NetdClient::new(dir.path().join("netd.sock"), stub.clone());
        let stored = work_profile();
        let cfg = MultiConfigFile {
            default: "work".into(),
            profiles: vec![stored.clone()],
            ..MultiConfigFile::default()
        };
        let req = ProfileConnectRequest {
            id: "work".into(),
            attempt_id: None,
            code: None,
            password_override: None,
        };

        let err = store
            .connect_via_netd(&netd, &cfg, &stored, &req)
            .await
            .expect_err("captive portal must fail cleanly without restarting tunnel");
        assert!(err.contains("SW_VPN_CAPTIVE_PORTAL"), "{err}");
        assert!(err.contains("Hotel Wi-Fi sign-in required"), "{err}");
        let st = stub.state.lock().expect("lock");
        assert_eq!(st.upsert_calls, 0);
        assert_eq!(st.connect_calls, 0);
    }
}
