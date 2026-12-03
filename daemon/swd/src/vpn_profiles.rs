//! Host composition-root implementation of [`sw_family_vpn::VpnProfileStore`].
//!
//! Persists non-secret profile metadata in `~/.config/somewhere/vpns.yaml` (`0600`),
//! stores imported `.ovpn`/`.conf` payloads and auth credentials in `0600` files under
//! `~/.local/state/somewhere/vpns/profiles/<id>/`, and coordinates live tunnels with
//! `sw-vpnd multi` over `~/.local/state/somewhere/vpns/control.sock` (auto-spawning
//! `sw-vpnd multi` on demand when connecting a profile).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sw_compute::Clock;
use sw_family_vpn::{
    LiveProfileStatus, MultiGateway, ProfileConnectRequest, ProfileUpsertRequest, StoredProfileRow,
    VpnDriver, VpnMfaMode, VpnProfileStore, parse_ovpn_config, parse_wireguard_config,
    validate_profile_id,
};
use sw_kernel::EffectFuture;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct MultiConfigFile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    default: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    http_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    socks_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    control_sock: String,
    #[serde(default)]
    profiles: Vec<StoredConfigProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredConfigProfile {
    id: String,
    driver: VpnDriver,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    synthetic_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socks_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mfa_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mtu: Option<u16>,
    #[serde(default)]
    priority: i32,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AuthFile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    passphrase: String,
}

/// Local filesystem + `sw-vpnd multi` store for managed multi-VPN profiles.
#[derive(Debug)]
pub struct HostVpnProfileStore {
    home: PathBuf,
    vpns_yaml: PathBuf,
    state_dir: PathBuf,
    multi_gateway: MultiGateway,
    clock: Arc<dyn Clock>,
    companion_dirs: Vec<PathBuf>,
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
        let text = match std::fs::read_to_string(&self.vpns_yaml) {
            Ok(t) => t,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(MultiConfigFile::default());
            }
            Err(err) => return Err(format!("read {}: {err}", self.vpns_yaml.display())),
        };
        if text.trim().is_empty() {
            return Ok(MultiConfigFile::default());
        }
        serde_saphyr::from_str(&text)
            .or_else(|_| serde_json::from_str(&text))
            .map_err(|err| format!("parse {}: {err}", self.vpns_yaml.display()))
    }

    fn save_file(&self, cfg: &MultiConfigFile) -> Result<(), String> {
        let body = serde_json::to_string_pretty(cfg)
            .map_err(|err| format!("serialize vpns.yaml: {err}"))?;
        crate::approvals::replace_private(&self.vpns_yaml, format!("{body}\n").as_bytes())
            .map_err(|err| format!("write {}: {err}", self.vpns_yaml.display()))
    }

    fn read_auth(&self, path: Option<&str>) -> Option<AuthFile> {
        let p = path.filter(|s| !s.is_empty())?;
        let text = std::fs::read_to_string(p).ok()?;
        serde_json::from_str(&text).ok()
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
        let auth = self.read_auth(prof.auth_file.as_deref());
        let has_credentials = auth.as_ref().is_some_and(|a| {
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
        let mut prev = self
            .read_auth(existing.and_then(|e| e.auth_file.as_deref()))
            .unwrap_or_default();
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
            self.multi_gateway.list().await.unwrap_or_default();
        let mut out: Vec<StoredProfileRow> = cfg
            .profiles
            .iter()
            .map(|p| self.to_row(cfg, p, live.get(&p.id)))
            .collect();
        out.sort_by(|a, b| b.default.cmp(&a.default).then_with(|| a.id.cmp(&b.id)));
        out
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

    async fn ensure_multi_running(&self) -> Result<(), String> {
        if self.multi_gateway.list().await.is_ok() {
            return Ok(());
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
                return Ok(());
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

            let config_file_path = if let Some(text) = imported_text.as_deref() {
                let dest = prof_dir.join(format!("config.{ext}"));
                crate::approvals::replace_private(&dest, text.as_bytes())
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

            let domains = merge_unique(
                req.domains,
                parsed.as_ref().map_or_else(Vec::new, |p| p.domains.clone()),
            );
            let routes = merge_unique(
                req.routes,
                parsed.as_ref().map_or_else(Vec::new, |p| p.routes.clone()),
            );
            let dns = merge_unique(
                req.dns,
                parsed.as_ref().map_or_else(Vec::new, |p| p.dns.clone()),
            );
            let ex = existing.as_ref();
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

            let stored = StoredConfigProfile {
                id: id.clone(),
                driver: req.driver,
                config_file: config_file_path,
                target: req.target.or_else(|| ex.and_then(|e| e.target.clone())),
                protocol,
                state_dir: Some(prof_dir.display().to_string()),
                control_socket: ex.and_then(|e| e.control_socket.clone()),
                domains,
                routes,
                dns,
                synthetic_prefix: req
                    .synthetic_prefix
                    .or_else(|| ex.and_then(|e| e.synthetic_prefix.clone())),
                socks_listen: req
                    .socks_listen
                    .or_else(|| ex.and_then(|e| e.socks_listen.clone())),
                http_listen: req
                    .http_listen
                    .or_else(|| ex.and_then(|e| e.http_listen.clone())),
                auth_file,
                mfa_mode: Some(inferred_mfa.as_str().to_owned()),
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

            if let Ok(val) = serde_json::to_value(&stored) {
                let _ = self.multi_gateway.upsert_profile(val).await;
                if req.make_default {
                    let _ = self.multi_gateway.control("switch-default", &id).await;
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
                let _ = self.multi_gateway.control("remove", &id).await;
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
            self.ensure_multi_running().await?;

            if let Some(code) = req.code.as_deref() {
                self.multi_gateway
                    .submit_code(&req.id, req.attempt_id.as_deref(), code)
                    .await?;
            } else {
                // Ensure the running multi-VPN daemon has the latest stored profile config
                // before connecting (skip overwriting an already active/waiting session).
                if let Ok(live_map) = self.multi_gateway.list().await {
                    let keep_existing = live_map
                        .get(&req.id)
                        .is_some_and(|st| st.state == "connected" || st.state == "needs_code");
                    if !keep_existing && let Ok(val) = serde_json::to_value(&stored) {
                        let _ = self.multi_gateway.upsert_profile(val).await;
                    }
                }
                self.multi_gateway.control("up", &req.id).await?;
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
            let live = self.multi_gateway.list().await.unwrap_or_default();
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
            if self.multi_gateway.list().await.is_ok() {
                let _ = self.multi_gateway.control("down", &id).await;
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
            if self.multi_gateway.list().await.is_ok() {
                let _ = self.multi_gateway.control("switch-default", &id).await;
            }
            let rows = self.list_rows(&cfg).await;
            Ok((id, rows))
        })
    }
}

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
                username: Some("alice".into()),
                password: Some("super-secret-pass".into()),
                passphrase: None,
                clear_credentials: false,
                mfa_mode: None,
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
