//! Profile synchronization, native field preservation, spec-change reconnect/disconnect,
//! idempotent connect, and failure-propagating delete/disconnect helpers for `sw-netd`
//! (`sw.net.v1`) in [`crate::vpn_profiles::HostVpnProfileStore`].

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use sw_family_vpn::{
    NetdClient, NetdProfileMeta, NetdProfileStatus, NetdUpsertProfileRequest,
    ProfileConnectRequest, VpnDriver,
};

use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile};
use crate::vpn_profiles_netd::ActiveVpnBackend;

static IDEMPOTENCY_SEQ: AtomicU64 = AtomicU64::new(1);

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
    req.meta.auto_reconnect = existing.meta.auto_reconnect;
    req.meta.dns_mode = existing.meta.dns_mode.clone();
    req.meta.secret_refs = existing.meta.secret_refs.clone();
    req.expected_revision = Some(existing.meta.revision);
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
                return Ok(Some(NetdUpsertProfileRequest {
                    meta,
                    expected_revision: Some(ex.meta.revision),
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
                expected_revision: Some(existing.meta.revision),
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
                && ex.state == "connected"
                && tunnel_spec_changed(&ex.meta, &req.meta)
            {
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
                req.expected_revision =
                    (after_disc.meta.revision > 0).then_some(after_disc.meta.revision);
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
            let key = self.next_idempotency_key("submit-code", &req.id);
            return netd
                .submit_code(&req.id, req.attempt_id.as_deref(), code, Some(&key))
                .await;
        }
        let snapshot = netd.status().await.ok();
        let live_map = netd.list_live_statuses().await.unwrap_or_default();
        let keep_existing = live_map
            .get(&req.id)
            .is_some_and(|st| st.state == "connected" || st.state == "needs_code");
        if keep_existing {
            return Ok(());
        }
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
        let (mut upsert_req, secrets) = self.build_netd_profile_and_secrets(
            stored,
            is_default,
            req.password_override.as_deref(),
        )?;
        if let Some(ex) = snapshot
            .as_ref()
            .and_then(|s| s.profiles.iter().find(|p| p.meta.id == stored.id))
        {
            apply_existing_native_fields(&mut upsert_req, ex);
        }
        let upsert_key = self.next_idempotency_key("upsert", &req.id);
        netd.upsert_profile(&upsert_req, Some(&upsert_key)).await?;
        let connect_key = self.next_idempotency_key("connect", &req.id);
        netd.connect_profile(&req.id, &secrets, None, Some(&connect_key))
            .await?;
        Ok(())
    }

    pub(crate) async fn disconnect_via_backend(&self, id: &str) -> Result<(), String> {
        match self.probe_running_backend_for_teardown().await? {
            Some(ActiveVpnBackend::Netd(netd)) => {
                let key = self.next_idempotency_key("disconnect", id);
                if let Err(err) = netd.disconnect_profile(id, None, Some(&key)).await
                    && !is_profile_absent_error(&err)
                {
                    return Err(format!(
                        "live VPN daemon failed to disconnect '{id}': {err}"
                    ));
                }
            }
            Some(ActiveVpnBackend::LegacyMulti(gw)) => {
                if let Err(err) = gw.control("down", id).await
                    && !is_profile_absent_error(&err)
                {
                    return Err(format!(
                        "live VPN helper failed to disconnect '{id}': {err}"
                    ));
                }
            }
            None => {}
        }
        Ok(())
    }

    pub(crate) async fn delete_via_backend(&self, id: &str) -> Result<Option<NetdClient>, String> {
        match self.probe_running_backend_for_teardown().await? {
            Some(ActiveVpnBackend::Netd(netd)) => {
                if let Err(err) = netd.delete_profile(id, None).await
                    && !is_profile_absent_error(&err)
                {
                    return Err(format!("live VPN daemon failed to delete '{id}': {err}"));
                }
                Ok(Some(netd))
            }
            Some(ActiveVpnBackend::LegacyMulti(gw)) => {
                if let Err(err) = gw.control("remove", id).await
                    && !is_profile_absent_error(&err)
                {
                    return Err(format!("live VPN helper failed to delete '{id}': {err}"));
                }
                Ok(None)
            }
            None => Ok(None),
        }
    }
}
