//! Host composition-root implementation of [`sw_family_vpn::VpnProfileStore`].
//!
//! Persists non-secret profile metadata in `~/.config/somewhere/vpns.yaml` (`0600`),
//! stores imported `.ovpn`/`.conf` payloads and auth credentials in `0600` files under
//! `~/.local/state/somewhere/vpns/profiles/<id>/`, and coordinates live tunnels with
//! `sw-vpnd multi` over `~/.local/state/somewhere/vpns/control.sock` (auto-spawning
//! `sw-vpnd multi` on demand when connecting a profile).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sw_compute::Clock;
use sw_family_vpn::{
    LiveProfileStatus, MultiGateway, ProfileConnectRequest, ProfileUpsertRequest, StoredProfileRow,
    VpnDriver, VpnMfaMode, VpnProfileStore, VpnRoutingMode, parse_ovpn_config,
    parse_wireguard_config, validate_profile_id,
};
use sw_kernel::EffectFuture;
use tokio::sync::Mutex;

use crate::vpn_profiles_io::{
    MultiConfigFile, StoredConfigProfile, load_multi_config, read_auth_file, save_multi_config,
};

/// Local filesystem + `sw-vpnd multi` store for managed multi-VPN profiles.
#[derive(Debug)]
pub struct HostVpnProfileStore {
    pub(crate) home: PathBuf,
    pub(crate) vpns_yaml: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) multi_gateway: MultiGateway,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) companion_dirs: Vec<PathBuf>,
    write_lock: Mutex<()>,
}

impl HostVpnProfileStore {
    #[must_use]
    pub fn new(home: &Path, clock: Arc<dyn Clock>, companion_dirs: Vec<PathBuf>) -> Self {
        let vpns_yaml = home.join(".config").join("somewhere").join("vpns.yaml");
        let state_dir = home
            .join(".local")
            .join("state")
            .join("somewhere")
            .join("vpns");
        let socket = state_dir.join("control.sock");
        Self {
            home: home.to_path_buf(),
            vpns_yaml,
            state_dir,
            multi_gateway: MultiGateway {
                socket,
                http: Arc::new(crate::http::UnixClient),
            },
            clock,
            companion_dirs,
            write_lock: Mutex::new(()),
        }
    }

    fn profile_dir(&self, id: &str) -> PathBuf {
        self.state_dir.join("profiles").join(id)
    }

    fn expand_path(&self, raw: &str) -> PathBuf {
        if let Some(rest) = raw.strip_prefix("~/") {
            self.home.join(rest)
        } else if raw == "~" {
            self.home.clone()
        } else {
            PathBuf::from(raw)
        }
    }

    fn load_file(&self) -> Result<MultiConfigFile, String> {
        load_multi_config(&self.vpns_yaml)
    }

    fn save_file(&self, cfg: &MultiConfigFile) -> Result<(), String> {
        save_multi_config(&self.vpns_yaml, cfg)
    }
}

fn non_empty_opt(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

impl HostVpnProfileStore {
    fn to_row(
        &self,
        cfg: &MultiConfigFile,
        prof: &StoredConfigProfile,
        live: Option<&LiveProfileStatus>,
    ) -> StoredProfileRow {
        let auth = read_auth_file(prof.auth_file.as_deref());
        let has_credentials = prof.password_binding.is_some()
            || auth.as_ref().is_some_and(|a| {
                !a.username.is_empty() || !a.password.is_empty() || !a.passphrase.is_empty()
            });
        let username = auth.as_ref().and_then(|a| non_empty_opt(&a.username));
        let has_config_file = prof
            .config_file
            .as_deref()
            .is_some_and(|p| Path::new(p).exists());
        let mfa_mode = live
            .and_then(|l| non_empty_opt(&l.mfa_mode))
            .or_else(|| prof.mfa_mode.clone())
            .as_deref()
            .map_or(VpnMfaMode::Auto, VpnMfaMode::parse);
        let routing_mode = live
            .and_then(|l| non_empty_opt(&l.routing_mode))
            .or_else(|| prof.routing_mode.clone())
            .as_deref()
            .map_or(VpnRoutingMode::SplitGateway, VpnRoutingMode::parse);
        let state = live
            .and_then(|l| non_empty_opt(&l.state))
            .unwrap_or_else(|| "disconnected".into());
        let default = live.map_or_else(
            || cfg.default == prof.id || (cfg.default.is_empty() && cfg.profiles.len() == 1),
            |l| l.default,
        );
        let remote = prof
            .remote
            .clone()
            .or_else(|| prof.target.clone())
            .or_else(|| live.and_then(|l| non_empty_opt(&l.endpoint)));
        StoredProfileRow {
            id: prof.id.clone(),
            driver: prof.driver,
            placement: "userspace".into(),
            default,
            switched_off: state == "off",
            state,
            enabled: prof.enabled,
            routing_mode,
            remote,
            protocol: prof.protocol.clone(),
            domains: prof.domains.clone(),
            routes: prof.routes.clone(),
            dns: prof.dns.clone(),
            synthetic_prefix: prof.synthetic_prefix.clone(),
            socks_addr: live
                .and_then(|l| non_empty_opt(&l.socks_addr))
                .or_else(|| prof.socks_listen.clone()),
            http_addr: live
                .and_then(|l| non_empty_opt(&l.http_addr))
                .or_else(|| prof.http_listen.clone()),
            mfa_mode,
            otp_binding: prof.otp_binding.clone(),
            password_binding: prof.password_binding.clone(),
            has_config_file,
            has_credentials,
            username,
            attempt_id: live.and_then(|l| non_empty_opt(&l.attempt_id)),
            challenge_prompt: live.and_then(|l| non_empty_opt(&l.challenge_prompt)),
            problem: live.and_then(|l| non_empty_opt(&l.problem)),
        }
    }
}

impl HostVpnProfileStore {
    fn save_auth(
        &self,
        id: &str,
        existing: Option<&StoredConfigProfile>,
        req: &ProfileUpsertRequest,
    ) -> Result<Option<String>, String> {
        let auth_path = self.profile_dir(id).join("auth.json");
        if req.clear_credentials {
            let _ = std::fs::remove_file(&auth_path);
            return Ok(None);
        }
        if req.username.is_none() && req.password.is_none() && req.passphrase.is_none() {
            return Ok(existing.and_then(|e| e.auth_file.clone()));
        }
        let mut prev =
            read_auth_file(existing.and_then(|e| e.auth_file.as_deref())).unwrap_or_default();
        prev.username = req.username.clone().unwrap_or(prev.username);
        prev.password = req.password.clone().unwrap_or(prev.password);
        prev.passphrase = req.passphrase.clone().unwrap_or(prev.passphrase);
        let raw = serde_json::to_string(&prev).map_err(|e| format!("serialize auth file: {e}"))?;
        crate::approvals::replace_private(&auth_path, raw.as_bytes())
            .map_err(|e| format!("save credentials {}: {e}", auth_path.display()))?;
        Ok(Some(auth_path.display().to_string()))
    }

    async fn list_rows(&self, cfg: &MultiConfigFile) -> Vec<StoredProfileRow> {
        let live: BTreeMap<String, LiveProfileStatus> =
            self.active_gateway().list().await.unwrap_or_default();
        let mut out: Vec<StoredProfileRow> = cfg
            .profiles
            .iter()
            .map(|p| self.to_row(cfg, p, live.get(&p.id)))
            .collect();
        out.sort_by(|a, b| b.default.cmp(&a.default).then_with(|| a.id.cmp(&b.id)));
        out
    }
}

use crate::vpn_discover::{
    discover_host_vpn_configs_async, load_ovpn_with_inlined_files, merge_unique,
};

impl VpnProfileStore for HostVpnProfileStore {
    fn list(&self) -> EffectFuture<'_, Result<Vec<StoredProfileRow>, String>> {
        Box::pin(async move {
            let cfg = self.load_file()?;
            Ok(self.list_rows(&cfg).await)
        })
    }

    fn discover(&self) -> EffectFuture<'_, Result<sw_family_vpn::DiscoverProfilesResult, String>> {
        Box::pin(async move {
            let cfg = self.load_file()?;
            let existing = self.list_rows(&cfg).await;
            discover_host_vpn_configs_async(self.home.clone(), existing).await
        })
    }

    fn upsert(
        &self,
        req: ProfileUpsertRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            let _guard = self.write_lock.lock().await;
            let id = validate_profile_id(&req.id)?;
            let mut cfg = self.load_file()?;
            let existing = cfg.profiles.iter().find(|p| p.id == id).cloned();

            let prof_dir = self.profile_dir(&id);
            let ext = match req.driver {
                VpnDriver::OpenVpn => "ovpn",
                _ => "conf",
            };

            let mut imported_text = req.config_content.clone();
            if imported_text.is_none()
                && let Some(src_path) = req.config_file.as_deref()
            {
                let expanded = self.expand_path(src_path);
                let text = if req.driver == VpnDriver::OpenVpn {
                    load_ovpn_with_inlined_files(&expanded)?
                } else {
                    std::fs::read_to_string(&expanded)
                        .map_err(|e| format!("read VPN config {}: {e}", expanded.display()))?
                };
                imported_text = Some(text);
            }

            let parsed = imported_text.as_deref().map(|text| match req.driver {
                VpnDriver::OpenVpn => parse_ovpn_config(text),
                VpnDriver::WireGuard => parse_wireguard_config(text),
                _ => Default::default(),
            });

            let domains = merge_unique(
                req.domains.clone(),
                parsed.as_ref().map_or_else(Vec::new, |p| p.domains.clone()),
            );
            let routes = merge_unique(
                req.routes.clone(),
                parsed.as_ref().map_or_else(Vec::new, |p| p.routes.clone()),
            );
            let dns = merge_unique(
                req.dns.clone(),
                parsed.as_ref().map_or_else(Vec::new, |p| p.dns.clone()),
            );
            let ex = existing.as_ref();
            let synthetic_prefix = req
                .synthetic_prefix
                .clone()
                .or_else(|| ex.and_then(|e| e.synthetic_prefix.clone()));

            // Validate every requested & parsed route CIDR, synthetic_prefix CIDR, and
            // cross-profile synthetic_prefix overlap BEFORE writing private config/auth files
            // or vpns.yaml, mirroring `runtime/internal/multivpn/types.go`.
            validate_profile_cidrs(&id, &req.routes, synthetic_prefix.as_deref(), &cfg.profiles)?;
            validate_profile_cidrs(&id, &routes, synthetic_prefix.as_deref(), &cfg.profiles)?;

            let config_file_path = if let Some(text) = imported_text.as_deref() {
                let to_write = if req.driver == VpnDriver::OpenVpn {
                    let src_base = req
                        .config_file
                        .as_deref()
                        .map(|p| self.expand_path(p))
                        .and_then(|p| p.parent().map(Path::to_path_buf));
                    sw_family_vpn::ovpn_sanitize::sanitize_ovpn_for_v2_helper(
                        text,
                        src_base.as_deref(),
                    )
                    .content
                } else {
                    text.to_owned()
                };
                let dest = prof_dir.join(format!("config.{ext}"));
                crate::approvals::replace_private(&dest, to_write.as_bytes())
                    .map_err(|e| format!("save private VPN config {}: {e}", dest.display()))?;
                Some(dest.display().to_string())
            } else {
                existing.as_ref().and_then(|e| e.config_file.clone())
            };

            let auth_file = self.save_auth(&id, existing.as_ref(), &req)?;

            let inferred_mfa = match req.mfa_mode {
                Some(mode) => mode,
                None => {
                    if parsed.as_ref().is_some_and(|p| p.has_static_challenge) {
                        VpnMfaMode::StaticChallenge
                    } else if let Some(prev) = existing.as_ref().and_then(|e| e.mfa_mode.as_deref())
                    {
                        VpnMfaMode::parse(prev)
                    } else {
                        VpnMfaMode::Auto
                    }
                }
            };

            let remote = req
                .target
                .clone()
                .or_else(|| parsed.as_ref().and_then(|p| p.remote.clone()))
                .or_else(|| ex.and_then(|e| e.remote.clone()));
            let protocol = req
                .protocol
                .clone()
                .or_else(|| parsed.as_ref().and_then(|p| p.protocol.clone()))
                .or_else(|| ex.and_then(|e| e.protocol.clone()));
            let mtu = req
                .mtu
                .or_else(|| parsed.as_ref().and_then(|p| p.mtu))
                .or_else(|| ex.and_then(|e| e.mtu));

            let routing_mode = req
                .routing_mode
                .or_else(|| {
                    ex.and_then(|e| e.routing_mode.as_deref())
                        .map(VpnRoutingMode::parse)
                })
                .unwrap_or(VpnRoutingMode::SplitGateway);
            let otp_binding = if req.clear_otp_binding {
                None
            } else {
                req.otp_binding
                    .or_else(|| ex.and_then(|e| e.otp_binding.clone()))
            };
            let password_binding = if req.clear_password_binding {
                None
            } else {
                req.password_binding
                    .or_else(|| ex.and_then(|e| e.password_binding.clone()))
            };

            let stored = StoredConfigProfile {
                id: id.clone(),
                driver: req.driver,
                config_file: config_file_path,
                target: req.target.or_else(|| ex.and_then(|e| e.target.clone())),
                protocol,
                routing_mode: Some(routing_mode.as_str().to_owned()),
                state_dir: Some(prof_dir.display().to_string()),
                control_socket: ex.and_then(|e| e.control_socket.clone()),
                domains,
                routes,
                dns,
                synthetic_prefix,
                socks_listen: req
                    .socks_listen
                    .or_else(|| ex.and_then(|e| e.socks_listen.clone())),
                http_listen: req
                    .http_listen
                    .or_else(|| ex.and_then(|e| e.http_listen.clone())),
                auth_file,
                mfa_mode: Some(inferred_mfa.as_str().to_owned()),
                otp_binding,
                password_binding,
                openvpn_binary: ex.and_then(|e| e.openvpn_binary.clone()),
                remote,
                mtu,
                priority: req.priority,
                enabled: req.enabled,
            };

            cfg.profiles.retain(|p| p.id != id);
            cfg.profiles.push(stored.clone());
            cfg.profiles.sort_by(|a, b| a.id.cmp(&b.id));
            if req.make_default || cfg.default.is_empty() {
                cfg.default = id.clone();
            }
            self.save_file(&cfg)?;

            let gw = self.active_gateway();
            if gw.list().await.is_ok() {
                let _ = self.push_profile_to_helper(&gw, &stored).await;
                if req.make_default {
                    let _ = gw.control("switch-default", &id).await;
                }
            }

            let rows = self.list_rows(&cfg).await;
            let row = rows
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .unwrap_or_else(|| self.to_row(&cfg, &stored, None));
            Ok((row, rows))
        })
    }

    fn delete(&self, id: &str) -> EffectFuture<'_, Result<(bool, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let _guard = self.write_lock.lock().await;
            let mut cfg = self.load_file()?;
            let before = cfg.profiles.len();
            cfg.profiles.retain(|p| p.id != id);
            let existed = cfg.profiles.len() < before;
            if cfg.default == id {
                cfg.default = cfg
                    .profiles
                    .first()
                    .map(|p| p.id.clone())
                    .unwrap_or_default();
            }
            if existed {
                self.save_file(&cfg)?;
                let _ = self.active_gateway().control("remove", &id).await;
                let dir = self.profile_dir(&id);
                if dir.exists() {
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
            let rows = self.list_rows(&cfg).await;
            Ok((existed, rows))
        })
    }

    fn connect(
        &self,
        req: ProfileConnectRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            let cfg = self.load_file()?;
            let stored = cfg
                .profiles
                .iter()
                .find(|p| p.id == req.id)
                .cloned()
                .ok_or_else(|| format!("unknown VPN profile {:?}", req.id))?;
            let gw = self.ensure_multi_running().await?;

            if let Some(code) = req.code.as_deref() {
                gw.submit_code(&req.id, req.attempt_id.as_deref(), code)
                    .await?;
            } else {
                // Always verify protocol version & sync profile (v2 metadata-only upserts
                // hot-apply without tearing down connected tunnels).
                let live_map = gw.list().await.unwrap_or_default();
                let keep_existing = live_map
                    .get(&req.id)
                    .is_some_and(|st| st.state == "connected" || st.state == "needs_code");
                if !keep_existing {
                    self.push_profile_to_helper(&gw, &stored).await?;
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
            }

            let rows = self.list_rows(&cfg).await;
            let row = rows
                .iter()
                .find(|r| r.id == req.id)
                .cloned()
                .unwrap_or_else(|| self.to_row(&cfg, &stored, None));
            Ok((row, rows))
        })
    }

    fn poll_profile(&self, id: &str) -> EffectFuture<'_, Result<StoredProfileRow, String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let cfg = self.load_file()?;
            let stored = cfg
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))?;
            let live = self.active_gateway().list().await.unwrap_or_default();
            Ok(self.to_row(&cfg, &stored, live.get(&id)))
        })
    }

    fn disconnect(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let cfg = self.load_file()?;
            let stored = cfg
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))?;
            let gw = self.active_gateway();
            if gw.list().await.is_ok() {
                let _ = gw.control("down", &id).await;
            }
            let rows = self.list_rows(&cfg).await;
            let row = rows
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .unwrap_or_else(|| self.to_row(&cfg, &stored, None));
            Ok((row, rows))
        })
    }

    fn switch_default(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(String, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let _guard = self.write_lock.lock().await;
            let mut cfg = self.load_file()?;
            if !cfg.profiles.iter().any(|p| p.id == id) {
                return Err(format!("unknown VPN profile {id:?}"));
            }
            cfg.default = id.clone();
            self.save_file(&cfg)?;
            let gw = self.active_gateway();
            if gw.list().await.is_ok() {
                let _ = gw.control("switch-default", &id).await;
            }
            let rows = self.list_rows(&cfg).await;
            Ok((id, rows))
        })
    }
}

#[path = "vpn_profiles_cidr.rs"]
mod cidr;

use cidr::validate_profile_cidrs;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Debug)]
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> jiff::Timestamp {
            "2026-12-02T22:00:00Z".parse().expect("ts")
        }
        fn sleep(&self, _duration: jiff::SignedDuration) -> EffectFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn upserts_parses_ovpn_stores_private_credentials_and_deletes_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());

        let (row, rows) = store
            .upsert(ProfileUpsertRequest {
                id: "corp".into(),
                driver: VpnDriver::OpenVpn,
                config_content: Some(
                    "client\nproto udp\nremote vpn.corp.example 1194\nstatic-challenge \"OTP\" 1\ndhcp-option DOMAIN corp.example\n"
                        .into(),
                ),
                config_file: None,
                target: None,
                protocol: None,
                routing_mode: Some(VpnRoutingMode::ProxyOnly),
                username: Some("alice".into()),
                password: Some("super-secret-pass".into()),
                passphrase: None,
                clear_credentials: false,
                mfa_mode: None,
                otp_binding: Some("work-vpn-otp".into()),
                clear_otp_binding: false,
                password_binding: None,
                clear_password_binding: false,
                domains: vec!["internal.corp".into()],
                routes: vec!["10.42.0.0/16".into()],
                dns: Vec::new(),
                synthetic_prefix: None,
                socks_listen: None,
                http_listen: None,
                mtu: None,
                priority: 10,
                enabled: true,
                make_default: true,
            })
            .await
            .expect("upsert");

        assert_eq!(rows.len(), 1);
        assert_eq!(row.id, "corp");
        assert_eq!(row.remote.as_deref(), Some("vpn.corp.example:1194"));
        assert_eq!(row.routing_mode, VpnRoutingMode::ProxyOnly);
        assert_eq!(row.otp_binding.as_deref(), Some("work-vpn-otp"));
        assert_eq!(row.mfa_mode, VpnMfaMode::StaticChallenge);
        assert!(row.has_config_file);
        assert!(row.has_credentials);
        assert_eq!(row.username.as_deref(), Some("alice"));
        assert_eq!(row.domains, vec!["internal.corp", "corp.example"]);
        // Never leak secrets in serialized view row.
        let serialized = json!(row.to_view_row()).to_string();
        assert!(!serialized.contains("super-secret-pass"));

        let (deleted, after) = store.delete("corp").await.expect("delete");
        assert!(deleted);
        assert!(after.is_empty());
        assert!(!store.profile_dir("corp").exists());
    }
}
