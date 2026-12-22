//! Host composition-root implementation of [`sw_family_vpn::VpnProfileStore`].
//!
//! Persists non-secret profile metadata in `~/.config/somewhere/vpns.yaml` (`0600`),
//! stores imported `.ovpn`/`.conf` payloads and auth credentials in `0600` files under
//! `~/.local/state/somewhere/vpns/profiles/<id>/`, and coordinates live tunnels with
//! coordinates live tunnels with `sw-netd` (`sw.net.v1`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sw_compute::Clock;
use sw_family_vpn::{
    LiveProfileStatus, NetdClient, ProfileConnectRequest, ProfileUpsertRequest, StoredProfileRow,
    VpnDriver, VpnMfaMode, VpnProfileStore, VpnRoutingMode, parse_ovpn_config,
    parse_wireguard_config, validate_profile_id,
};
use sw_kernel::EffectFuture;
use tokio::sync::Mutex;

use crate::vpn_profiles_io::{
    MultiConfigFile, StoredConfigProfile, load_multi_config, read_auth_file, save_multi_config,
};

/// Local filesystem + `sw-netd` store for managed multi-VPN profiles.
#[derive(Debug)]
pub struct HostVpnProfileStore {
    pub(crate) home: PathBuf,
    pub(crate) vpns_yaml: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) netd_client: NetdClient,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) companion_dirs: Vec<PathBuf>,
    pub(crate) declarative_profiles: Vec<StoredConfigProfile>,
    pub(crate) allow_host_root_socket: bool,
    write_lock: Mutex<()>,
    connect_owners: Arc<Mutex<BTreeMap<String, sw_kernel::OperationId>>>,
    connect_runtime: std::sync::OnceLock<tokio::runtime::Handle>,
    connect_tasks: std::sync::Mutex<tokio::task::JoinSet<()>>,
    pub(crate) local_watchdog: Arc<local::LocalWatchdogState>,
    progress: progress::AttemptProgress,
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
        Self {
            home: home.to_path_buf(),
            vpns_yaml,
            state_dir,
            netd_client: NetdClient::new(
                crate::vpn::user_netd_socket(home),
                Arc::new(crate::http::UnixClient),
            ),
            clock,
            companion_dirs,
            declarative_profiles: Vec::new(),
            allow_host_root_socket: !cfg!(test),
            write_lock: Mutex::new(()),
            connect_owners: Arc::default(),
            connect_runtime: std::sync::OnceLock::new(),
            connect_tasks: std::sync::Mutex::default(),
            local_watchdog: Arc::default(),
            progress: progress::AttemptProgress::default(),
        }
    }

    /// Attaches declarative `[vpns.<id>]` profiles resolved from host config so they appear in
    /// `vpn.observe.v1`, `vpn.profiles.observe.v1`, and profile operations unless overridden in
    /// `vpns.yaml`.
    #[must_use]
    pub(crate) fn with_declarative_profiles(mut self, profiles: Vec<StoredConfigProfile>) -> Self {
        self.declarative_profiles = profiles;
        self
    }

    pub(crate) fn merged_profiles(&self, cfg: &MultiConfigFile) -> Vec<StoredConfigProfile> {
        let mut out = cfg.profiles.clone();
        for decl in &self.declarative_profiles {
            if !out.iter().any(|existing| existing.id == decl.id) {
                out.push(decl.clone());
            }
        }
        out
    }

    pub(crate) fn find_profile(
        &self,
        cfg: &MultiConfigFile,
        id: &str,
    ) -> Option<StoredConfigProfile> {
        cfg.profiles
            .iter()
            .find(|p| p.id == id)
            .or_else(|| self.declarative_profiles.iter().find(|p| p.id == id))
            .cloned()
    }

    fn ensure_default_materialized(&self, cfg: &mut MultiConfigFile) {
        if cfg.default.is_empty() || cfg.profiles.iter().any(|p| p.id == cfg.default) {
            return;
        }
        if let Some(decl) = self
            .declarative_profiles
            .iter()
            .find(|p| p.id == cfg.default)
            .cloned()
        {
            cfg.profiles.push(decl);
            cfg.profiles.sort_by(|a, b| a.id.cmp(&b.id));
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

fn resolve_upsert_list(
    requested: Option<&[String]>,
    existing: Option<&[String]>,
    parsed: Option<&[String]>,
) -> Vec<String> {
    let parsed_vec = parsed.map(<[String]>::to_vec).unwrap_or_default();
    match requested {
        Some(list) if existing.is_some() || list.is_empty() => list.to_vec(),
        Some(list) => merge_unique(list.to_vec(), parsed_vec),
        None => merge_unique(
            existing.map(<[String]>::to_vec).unwrap_or_default(),
            parsed_vec,
        ),
    }
}

mod progress;
mod row;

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

    // The store owns starts and cleanup even after an individual connect future is dropped.
    fn track_connection_task(
        &self,
        runtime: &tokio::runtime::Handle,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        let mut tasks = self
            .connect_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(done) = tasks.try_join_next() {
            if let Err(error) = done {
                tracing::warn!(%error, "VPN helper task stopped");
            }
        }
        tasks.spawn_on(task, runtime);
    }

    pub(crate) async fn finish_connection(
        &self,
        operation: sw_kernel::OperationId,
        state: sw_kernel::TerminalKind,
    ) {
        let mut owners = self.connect_owners.lock().await;
        let Some(id) = owners
            .iter()
            .find_map(|(id, owner)| (*owner == operation).then(|| id.clone()))
        else {
            return;
        };
        owners.remove(&id);
        self.note_phase(&id, None);
        if state != sw_kernel::TerminalKind::Succeeded
            && self
                .live_profile(&id)
                .await
                .is_some_and(|p| matches!(p.state.as_str(), "connecting" | "needs_code"))
            && let Err(error) = self.disconnect_via_backend(&id).await
        {
            tracing::warn!(%operation, profile = %id, %error, "could not stop pending VPN connection");
        }
    }

    /// Whether a connect request for `id` is still being worked on.
    pub(crate) async fn is_connecting(&self, id: &str) -> bool {
        self.connect_owners.lock().await.contains_key(id)
    }

    async fn list_rows(&self, cfg: &MultiConfigFile) -> Vec<StoredProfileRow> {
        let live: BTreeMap<String, LiveProfileStatus> = self.fetch_live_statuses().await;
        let merged = self.merged_profiles(cfg);
        let live_default = live.values().find(|l| l.default).map(|l| l.id.as_str());
        let mut out: Vec<StoredProfileRow> = merged
            .iter()
            .map(|p| {
                let mut row = self.to_row(cfg, p, live.get(&p.id));
                if let Some(def_id) = live_default {
                    row.default = row.id == def_id;
                }
                row
            })
            .collect();
        out.sort_by(|a, b| b.default.cmp(&a.default).then_with(|| a.id.cmp(&b.id)));
        self.enrich_rows_with_local_health(&mut out).await;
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
            let existing = self.find_profile(&cfg, &id);
            let ex = existing.as_ref();
            let driver = req
                .driver
                .or_else(|| ex.map(|e| e.driver))
                .unwrap_or(VpnDriver::OpenVpn);

            let prof_dir = self.profile_dir(&id);
            let ext = match driver {
                VpnDriver::OpenVpn => "ovpn",
                _ => "conf",
            };

            let mut imported_text = req.config_content.clone();
            if imported_text.is_none()
                && let Some(src_path) = req.config_file.as_deref()
            {
                let expanded = self.expand_path(src_path);
                let text = if driver == VpnDriver::OpenVpn {
                    load_ovpn_with_inlined_files(&expanded)?
                } else {
                    std::fs::read_to_string(&expanded)
                        .map_err(|e| format!("read VPN config {}: {e}", expanded.display()))?
                };
                imported_text = Some(text);
            }

            let parsed = imported_text.as_deref().map(|text| match driver {
                VpnDriver::OpenVpn => parse_ovpn_config(text),
                VpnDriver::WireGuard => parse_wireguard_config(text),
                _ => Default::default(),
            });

            let domains = resolve_upsert_list(
                req.domains.as_deref(),
                ex.map(|e| e.domains.as_slice()),
                parsed.as_ref().map(|p| p.domains.as_slice()),
            );
            let routes = resolve_upsert_list(
                req.routes.as_deref(),
                ex.map(|e| e.routes.as_slice()),
                parsed.as_ref().map(|p| p.routes.as_slice()),
            );
            let dns = resolve_upsert_list(
                req.dns.as_deref(),
                ex.map(|e| e.dns.as_slice()),
                parsed.as_ref().map(|p| p.dns.as_slice()),
            );
            let synthetic_prefix = req
                .synthetic_prefix
                .clone()
                .or_else(|| ex.and_then(|e| e.synthetic_prefix.clone()));

            // Validate every requested & parsed route CIDR, synthetic_prefix CIDR, and
            // cross-profile synthetic_prefix overlap BEFORE writing private config/auth files
            // or vpns.yaml, mirroring `runtime/internal/multivpn/types.go`.
            let effective_profiles = self.merged_profiles(&cfg);
            if let Some(req_routes) = req.routes.as_deref() {
                validate_profile_cidrs(
                    &id,
                    req_routes,
                    synthetic_prefix.as_deref(),
                    &effective_profiles,
                )?;
            }
            validate_profile_cidrs(
                &id,
                &routes,
                synthetic_prefix.as_deref(),
                &effective_profiles,
            )?;

            let config_file_path = if let Some(text) = imported_text.as_deref() {
                let to_write = if driver == VpnDriver::OpenVpn {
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

            let mut extra = ex.map(|e| e.extra.clone()).unwrap_or_default();
            if req.config_content.is_some() || req.config_file.is_some() {
                extra.remove("ovpn");
                extra.remove("wg_config");
            }

            let stored = StoredConfigProfile {
                id: id.clone(),
                driver,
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
                priority: req.priority.unwrap_or_else(|| ex.map_or(0, |e| e.priority)),
                enabled: req.enabled.unwrap_or_else(|| ex.is_none_or(|e| e.enabled)),
                extra,
            };

            cfg.profiles.retain(|p| p.id != id);
            cfg.profiles.push(stored.clone());
            cfg.profiles.sort_by(|a, b| a.id.cmp(&b.id));
            if req.make_default {
                cfg.default = id.clone();
            } else if cfg.default.is_empty() {
                let effective = self.merged_profiles(&cfg);
                if effective.len() == 1 {
                    cfg.default = id.clone();
                } else if effective.iter().any(|p| p.id == sw_config::DEFAULT_VPN_ID) {
                    cfg.default = sw_config::DEFAULT_VPN_ID.to_owned();
                }
            }
            self.ensure_default_materialized(&mut cfg);
            self.save_file(&cfg)?;
            self.sync_upsert_to_helper(&cfg, &stored, req.make_default)
                .await?;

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
            let existed = cfg.profiles.iter().any(|p| p.id == id);
            if existed {
                let netd_after_delete = self.delete_via_backend(&id).await?;
                cfg.profiles.retain(|p| p.id != id);
                if cfg.default == id {
                    cfg.default = cfg
                        .profiles
                        .first()
                        .map(|p| p.id.clone())
                        .unwrap_or_default();
                }
                self.save_file(&cfg)?;
                self.sync_after_delete(netd_after_delete, &cfg).await;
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
            let stored = self
                .find_profile(&cfg, &req.id)
                .ok_or_else(|| format!("unknown VPN profile {:?}", req.id))?;
            let started = async {
                let netd = self.ensure_backend_running().await?;
                self.connect_via_netd(&netd, &cfg, &stored, &req).await
            }
            .await;
            // From here the engine reports the attempt itself.
            self.note_phase(&req.id, None);
            started?;
            if let Some(code) = req.code.as_deref() {
                self.progress.mark_used(&req.id, code, self.clock.now());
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

    fn connect_for(
        self: Arc<Self>,
        operation: sw_kernel::OperationId,
        req: ProfileConnectRequest,
    ) -> EffectFuture<'static, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            self.ensure_local_dns_watchdog_started();
            let runtime = self
                .connect_runtime
                .get_or_init(tokio::runtime::Handle::current);
            // Keep the helper transaction serialized until its reply even when the driver
            // drops the polling future. Cleanup must not overtake an in-flight start.
            let mut owners = self.connect_owners.clone().lock_owned().await;
            owners.insert(req.id.clone(), operation);
            let (send, receive) = tokio::sync::oneshot::channel();
            let store = self.clone();
            self.track_connection_task(runtime, async move {
                let _guard = owners;
                let _ = send.send(store.connect(req).await);
            });
            receive
                .await
                .map_err(|_| "VPN helper start task stopped".to_owned())?
        })
    }

    fn connect_settled(
        self: Arc<Self>,
        operation: sw_kernel::OperationId,
        state: sw_kernel::TerminalKind,
    ) {
        if let Some(runtime) = self.connect_runtime.get() {
            let store = self.clone();
            self.track_connection_task(runtime, async move {
                store.finish_connection(operation, state).await;
            });
        }
    }

    fn poll_profile(&self, id: &str) -> EffectFuture<'_, Result<StoredProfileRow, String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let cfg = self.load_file()?;
            let stored = self
                .find_profile(&cfg, &id)
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))?;
            let live = self.fetch_live_statuses().await;
            let mut row = self.to_row(&cfg, &stored, live.get(&id));
            self.enrich_rows_with_local_health(std::slice::from_mut(&mut row))
                .await;
            Ok(row)
        })
    }

    fn connection_log(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<Vec<sw_family_vpn::ConnectionLogLine>, String>> {
        let id = id.to_owned();
        Box::pin(async move {
            match self.probe_running_backend().await {
                Some(netd) => netd.connection_log(&id).await,
                None => Ok(Vec::new()),
            }
        })
    }

    fn note_phase(&self, id: &str, phase: Option<&'static str>) {
        self.progress.note(id, phase, self.clock.now());
    }

    fn code_was_used(&self, id: &str, code: &str) -> bool {
        self.progress.was_used(id, code, self.clock.now())
    }

    fn live_profile(&self, id: &str) -> EffectFuture<'_, Option<LiveProfileStatus>> {
        let id = id.to_owned();
        Box::pin(async move { self.fetch_live_statuses().await.remove(&id) })
    }

    fn disconnect(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let cfg = self.load_file()?;
            let stored = self
                .find_profile(&cfg, &id)
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))?;
            self.disconnect_via_backend(&id).await?;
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
            if self.find_profile(&cfg, &id).is_none() {
                return Err(format!("unknown VPN profile {id:?}"));
            }
            cfg.default = id.clone();
            self.ensure_default_materialized(&mut cfg);
            self.save_file(&cfg)?;
            self.sync_default_to_helper(&cfg, &id).await?;
            let rows = self.list_rows(&cfg).await;
            Ok((id, rows))
        })
    }
}

#[path = "vpn_profiles_cidr.rs"]
mod cidr;
#[path = "vpn_profiles_local.rs"]
pub(crate) mod local;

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
                driver: Some(VpnDriver::OpenVpn),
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
                domains: Some(vec!["internal.corp".into()]),
                routes: Some(vec!["10.42.0.0/16".into()]),
                dns: Some(Vec::new()),
                synthetic_prefix: None,
                socks_listen: None,
                http_listen: None,
                mtu: None,
                priority: Some(10),
                enabled: Some(true),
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

    #[tokio::test]
    async fn declarative_config_profiles_merge_with_store_and_deduplicate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let decl = StoredConfigProfile::from_config_profile(
            "work".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::WireGuard,
                config_file: Some("/etc/wireguard/work.conf".into()),
                domains: vec!["corp.example".into()],
                routes: vec!["10.40.0.0/16".into()],
                dns: vec!["10.40.0.2".into()],
                synthetic_prefix: Some("198.19.20.0/24".into()),
                priority: 42,
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new())
            .with_declarative_profiles(vec![decl]);

        let listed = store.list().await.expect("list declarative");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "work");
        assert_eq!(listed[0].driver, VpnDriver::WireGuard);
        assert_eq!(listed[0].domains, vec!["corp.example"]);
        assert!(listed[0].default);

        // switch_default accepts a declarative-only profile visible in list().
        let (switched, _) = store
            .switch_default("work")
            .await
            .expect("switch_default on declarative profile");
        assert_eq!(switched, "work");

        // Overlapping synthetic_prefix against a declarative profile is rejected.
        let overlap_err = store
            .upsert(ProfileUpsertRequest {
                id: "other".into(),
                driver: Some(VpnDriver::OpenVpn),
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
                synthetic_prefix: Some("198.19.20.0/24".into()),
                socks_listen: None,
                http_listen: None,
                mtu: None,
                priority: None,
                enabled: None,
                make_default: false,
            })
            .await
            .expect_err("overlapping synthetic prefix with declarative profile must fail");
        assert!(overlap_err.contains("overlaps"), "{overlap_err}");

        // Binding-only metadata upsert omits driver/domains/routes/dns/priority/enabled and
        // preserves every existing declarative field without downgrading WireGuard to OpenVPN.
        let (updated, after_upsert) = store
            .upsert(ProfileUpsertRequest {
                id: "work".into(),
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
                password_binding: Some("work-vpn-pass".into()),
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
            })
            .await
            .expect("binding-only upsert preserves declarative fields");
        assert_eq!(after_upsert.len(), 1);
        assert_eq!(updated.driver, VpnDriver::WireGuard);
        assert_eq!(updated.domains, vec!["corp.example"]);
        assert_eq!(updated.routes, vec!["10.40.0.0/16"]);
        assert_eq!(updated.dns, vec!["10.40.0.2"]);
        assert_eq!(updated.password_binding.as_deref(), Some("work-vpn-pass"));
        assert!(updated.enabled);
        assert_eq!(updated.synthetic_prefix.as_deref(), Some("198.19.20.0/24"));
        let persisted = store.load_file().expect("load vpns.yaml");
        assert_eq!(persisted.profiles[0].driver, VpnDriver::WireGuard);
        assert_eq!(persisted.profiles[0].priority, 42);
        assert_eq!(
            persisted.profiles[0].config_file.as_deref(),
            Some("/etc/wireguard/work.conf")
        );

        // Explicit empty routes/dns/domains clear wins even when importing a config with AllowedIPs/DNS.
        let (cleared, _) = store
            .upsert(ProfileUpsertRequest {
                id: "work".into(),
                driver: None,
                config_content: Some(
                    "[Interface]\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\n\n[Peer]\nPublicKey = PUB\nEndpoint = wg.example.net:51820\nAllowedIPs = 10.40.0.0/16\n"
                        .into(),
                ),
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
                domains: Some(Vec::new()),
                routes: Some(Vec::new()),
                dns: Some(Vec::new()),
                synthetic_prefix: None,
                socks_listen: None,
                http_listen: None,
                mtu: None,
                priority: None,
                enabled: None,
                make_default: false,
            })
            .await
            .expect("explicit clear alongside config import");
        assert!(cleared.domains.is_empty(), "domains should stay cleared");
        assert!(cleared.routes.is_empty(), "routes should stay cleared");
        assert!(cleared.dns.is_empty(), "dns should stay cleared");
    }

    #[tokio::test]
    async fn binding_only_edit_on_non_default_declarative_profile_preserves_effective_default() {
        let dir = tempfile::tempdir().expect("tempdir");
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
                routes: vec!["10.50.0.0/16".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new())
            .with_declarative_profiles(vec![work, client]);

        let (updated, rows) = store
            .upsert(ProfileUpsertRequest {
                id: "client".into(),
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
                password_binding: Some("client-pass".into()),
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
            })
            .await
            .expect("binding-only edit on client");
        assert_eq!(updated.id, "client");
        assert!(!updated.default, "editing client must not make it default");
        assert_eq!(updated.driver, VpnDriver::WireGuard);
        assert_eq!(updated.password_binding.as_deref(), Some("client-pass"));
        let work_row = rows.iter().find(|r| r.id == "work").expect("work present");
        assert!(work_row.default, "work must remain the effective default");
        assert_eq!(
            rows.iter().filter(|r| r.default).count(),
            1,
            "must report exactly one default"
        );
        // Saved vpns.yaml must materialize `work` alongside `client` so helper restart
        // loading vpns.yaml and calling SwitchDefault("work") succeeds cleanly.
        let persisted = store.load_file().expect("load vpns.yaml");
        assert_eq!(persisted.default, "work");
        assert!(
            persisted.profiles.iter().any(|p| p.id == "work"),
            "vpns.yaml must contain default profile `work` for helper restart: {persisted:?}"
        );
        assert!(persisted.profiles.iter().any(|p| p.id == "client"));
    }

    #[tokio::test]
    async fn binding_only_edit_with_empty_running_helper_keeps_single_default_work() {
        use std::sync::Mutex as StdMutex;
        use sw_compute::{HttpRequest, HttpResponse, ProcessError, UnixHttp};

        #[derive(Debug, Default)]
        struct FakeNetdHttp {
            profiles: StdMutex<BTreeMap<String, sw_family_vpn::NetdProfileStatus>>,
            default_id: StdMutex<String>,
        }
        impl UnixHttp for FakeNetdHttp {
            fn request(
                &self,
                req: HttpRequest,
            ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
                let body = req.body.unwrap_or_default();
                let path = req.path;
                let method = req.method;
                Box::pin(async move {
                    if method == "GET" && path == "/v1/hello" {
                        return Ok(HttpResponse {
                            status: 200,
                            body: serde_json::to_vec(&json!({
                                "protocol": sw_family_vpn::NETD_PROTOCOL,
                                "daemon_instance_id": "netd-test",
                                "seq": 1,
                                "policy_rev": 1,
                                "drivers": {}
                            }))
                            .expect("hello json"),
                            headers: Vec::new(),
                        });
                    }
                    if method == "GET" && path == "/v1/status" {
                        let profiles: Vec<_> = self
                            .profiles
                            .lock()
                            .expect("lock")
                            .values()
                            .cloned()
                            .collect();
                        let snap = sw_family_vpn::NetdStatus {
                            daemon_instance_id: "netd-test".into(),
                            seq: 1,
                            policy_rev: 1,
                            dns_revision: 1,
                            profiles,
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
                    if method == "PUT"
                        && let Some(id) = path.strip_prefix("/v1/profiles/")
                    {
                        let upsert: sw_family_vpn::NetdUpsertProfileRequest =
                            serde_json::from_slice(&body).expect("upsert json");
                        let mut profiles = self.profiles.lock().expect("lock");
                        let mut def = self.default_id.lock().expect("lock");
                        let is_def = upsert
                            .meta
                            .config
                            .get("compat_default")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let mut meta = upsert.meta;
                        meta.revision = profiles.get(id).map_or(1, |p| p.meta.revision + 1);
                        let status = sw_family_vpn::NetdProfileStatus {
                            meta,
                            state: "disconnected".into(),
                            stats: json!({}),
                            ..sw_family_vpn::NetdProfileStatus::default()
                        };
                        profiles.insert(id.to_owned(), status.clone());
                        if is_def {
                            *def = id.to_owned();
                        }
                        return Ok(HttpResponse {
                            status: 200,
                            body: serde_json::to_vec(&status).expect("status json"),
                            headers: Vec::new(),
                        });
                    }
                    if method == "PUT" && path == "/v1/desired-state" {
                        return Ok(HttpResponse {
                            status: 200,
                            body: br#"{"mode":"tun","healthy":true}"#.to_vec(),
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

        let dir = tempfile::tempdir().expect("tempdir");
        let netd = Arc::new(FakeNetdHttp::default());
        let work = StoredConfigProfile::from_config_profile(
            "work".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                domains: vec!["work.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let client_wg_path = dir.path().join("client.conf");
        std::fs::write(
            &client_wg_path,
            "[Interface]\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = CLIENT_PUB_KEY\nEndpoint = wg.client.example:51820\nAllowedIPs = 10.66.0.0/16\n",
        )
        .expect("write client wg conf");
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
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd.clone());

        let (updated, rows) = store
            .upsert(ProfileUpsertRequest {
                id: "client".into(),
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
                password_binding: Some("client-pass".into()),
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
            })
            .await
            .expect("binding-only edit with empty running sw-netd");

        assert!(!updated.default, "client must not become default");
        assert_eq!(rows.iter().filter(|r| r.default).count(), 1);
        assert!(rows.iter().find(|r| r.id == "work").expect("work").default);
        assert_eq!(netd.default_id.lock().expect("lock").as_str(), "work");
        assert!(netd.profiles.lock().expect("lock").contains_key("work"));
        assert!(netd.profiles.lock().expect("lock").contains_key("client"));
    }

    #[tokio::test]
    async fn helper_rejecting_default_aborts_live_sync_before_pushing_client() {
        use std::sync::Mutex as StdMutex;
        use sw_compute::{HttpRequest, HttpResponse, ProcessError, UnixHttp};

        #[derive(Debug, Default)]
        struct RejectWorkNetdHttp {
            profiles: StdMutex<BTreeMap<String, String>>,
            default_id: StdMutex<String>,
        }
        impl UnixHttp for RejectWorkNetdHttp {
            fn request(
                &self,
                req: HttpRequest,
            ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
                let body = req.body.unwrap_or_default();
                let path = req.path;
                let method = req.method;
                Box::pin(async move {
                    if method == "GET" && path == "/v1/hello" {
                        return Ok(HttpResponse {
                            status: 200,
                            body: serde_json::to_vec(&json!({
                                "protocol": sw_family_vpn::NETD_PROTOCOL,
                                "daemon_instance_id": "netd-test",
                                "seq": 1,
                                "policy_rev": 1,
                                "drivers": {}
                            }))
                            .expect("hello json"),
                            headers: Vec::new(),
                        });
                    }
                    if method == "GET" && path == "/v1/status" {
                        let snap = sw_family_vpn::NetdStatus {
                            daemon_instance_id: "netd-test".into(),
                            seq: 1,
                            policy_rev: 1,
                            dns_revision: 1,
                            profiles: Vec::new(),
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
                    if method == "PUT"
                        && let Some(id) = path.strip_prefix("/v1/profiles/")
                    {
                        if id == "work" {
                            return Ok(HttpResponse {
                                status: 400,
                                body: br#"{"error":{"code":"SW_NET_INVALID","message":"unreadable work config"}}"#
                                    .to_vec(),
                                headers: Vec::new(),
                            });
                        }
                        let upsert: sw_family_vpn::NetdUpsertProfileRequest =
                            serde_json::from_slice(&body).expect("upsert json");
                        let mut profiles = self.profiles.lock().expect("lock");
                        let mut def = self.default_id.lock().expect("lock");
                        profiles.insert(id.to_owned(), upsert.meta.driver.clone());
                        if def.is_empty() {
                            *def = id.to_owned();
                        }
                        return Ok(HttpResponse {
                            status: 200,
                            body: serde_json::to_vec(&sw_family_vpn::NetdProfileStatus {
                                meta: upsert.meta,
                                state: "disconnected".into(),
                                stats: json!({}),
                                ..sw_family_vpn::NetdProfileStatus::default()
                            })
                            .expect("status json"),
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

        let dir = tempfile::tempdir().expect("tempdir");
        let netd = Arc::new(RejectWorkNetdHttp::default());
        let work = StoredConfigProfile::from_config_profile(
            "work".into(),
            &sw_config::VpnProfile {
                driver: sw_config::VpnDriver::OpenVpn,
                domains: vec!["work.example".into()],
                enabled: true,
                ..sw_config::VpnProfile::default()
            },
        );
        let client_wg_path = dir.path().join("client.conf");
        std::fs::write(
            &client_wg_path,
            "[Interface]\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = CLIENT_PUB_KEY\nEndpoint = wg.client.example:51820\nAllowedIPs = 10.66.0.0/16\n",
        )
        .expect("write client wg conf");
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
        store.netd_client = NetdClient::new(dir.path().join("netd.sock"), netd.clone());

        let err = store
            .upsert(ProfileUpsertRequest {
                id: "client".into(),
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
                password_binding: Some("client-pass".into()),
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
            })
            .await
            .expect_err("sw-netd rejecting default `work` must fail the live sync");

        assert!(err.contains("saved vpns.yaml"), "{err}");
        assert!(err.contains("work"), "{err}");
        assert!(
            !netd.profiles.lock().expect("lock").contains_key("client"),
            "client must not be pushed after work seeding fails"
        );
        assert!(
            netd.default_id.lock().expect("lock").is_empty(),
            "client must never become the live default"
        );
    }
}
