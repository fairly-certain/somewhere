//! Composition-root implementation of [`sw_vpn_types::VpnGatewayController`].
//!
//! Reads live `tailscale status --json` and `tailscale dns status` through [`ProcessRunner`],
//! persists optional Split-Tunnel Gateway placement and Split DNS ownership ledger in
//! `~/.local/state/somewhere/vpns/gateway.json` (`0600`), and delegates Tailscale v2 OAuth
//! API calls to [`crate::tailscale_client::TailscaleClient`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use sw_compute::{Clock, ProcessRequest, ProcessRunner};
use sw_vpn_types::gateway_ledger::GATEWAY_STATE_SCHEMA_VERSION;
use sw_vpn_types::{GatewayBridgeStatus, GatewayPlacement};

use crate::tailscale_client::{DEFAULT_TAILSCALE_API_BASE, TailscaleClient};
use crate::vpn_gateway_netd::{
    HelperGatewayResponse, StoredGatewayState, find_live_gateway_socket, gateway_socket_candidates,
    query_bridge_raw, resolve_gateway_socket,
};
use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_helper::{HelperVersionResponse, query_helper_version_response};

mod controller;

#[derive(Debug, Clone, PartialEq, Eq)]
struct StateFileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl StateFileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        }
    }
}

/// Upper bound on trusting cached `gateway.json` metadata against same-len/same-mtime rewrites.
const MAX_STATE_CACHE_AGE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone)]
struct CachedGatewayState {
    stamp: StateFileStamp,
    cached_at: std::time::Instant,
    state: StoredGatewayState,
}

/// Host controller backing `vpn.gateway.reconcile.v1` and `vpn.gateway.verify.v1`.
#[derive(Debug)]
pub struct HostVpnGatewayController {
    home: PathBuf,
    host_name: String,
    state_file: PathBuf,
    state_cache: Mutex<Option<CachedGatewayState>>,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    profile_store: Arc<HostVpnProfileStore>,
    ts: TailscaleClient,
    #[cfg(test)]
    pub(crate) state_file_reads: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    candidate_override: Option<Vec<PathBuf>>,
}

impl HostVpnGatewayController {
    #[must_use]
    pub fn new(
        home: &Path,
        runner: Arc<dyn ProcessRunner>,
        clock: Arc<dyn Clock>,
        profile_store: Arc<HostVpnProfileStore>,
    ) -> Self {
        let state_dir = crate::paths::multi_state_dir(home);
        let state_file = state_dir.join("gateway.json");
        let api_base = std::env::var("SOMEWHERE_VPN_TAILSCALE_API_BASE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TAILSCALE_API_BASE.to_owned());
        Self {
            home: home.to_path_buf(),
            host_name: "local-host".to_owned(),
            state_file,
            state_cache: Mutex::new(None),
            runner,
            clock,
            profile_store,
            ts: TailscaleClient::new(api_base),
            #[cfg(test)]
            state_file_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            candidate_override: None,
        }
    }

    /// Sets the short host name reported as `vantage_point` in gateway verification reports.
    #[must_use]
    pub fn with_host_name(mut self, host_name: impl Into<String>) -> Self {
        let name = host_name.into();
        if !name.trim().is_empty() {
            self.host_name = name;
        }
        self
    }

    pub(crate) fn resolve_socket(&self) -> PathBuf {
        resolve_gateway_socket(&self.home, self.profile_store.allow_host_root_socket)
    }

    fn socket_candidates(&self) -> Vec<PathBuf> {
        #[cfg(test)]
        if let Some(ref cands) = self.candidate_override {
            return cands.clone();
        }
        gateway_socket_candidates(&self.home, self.profile_store.allow_host_root_socket)
    }

    async fn find_live_socket(&self) -> Option<PathBuf> {
        let candidates = self.socket_candidates();
        find_live_gateway_socket(self.profile_store.http.as_ref(), &candidates).await
    }

    pub(crate) async fn resolve_live_socket(&self) -> PathBuf {
        match self.find_live_socket().await {
            Some(sock) => sock,
            None => self.resolve_socket(),
        }
    }

    async fn query_helper_version(&self) -> Result<HelperVersionResponse, String> {
        query_helper_version_response(
            self.profile_store.http.as_ref(),
            self.resolve_live_socket().await,
        )
        .await
    }

    async fn query_bridge_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout_secs: i64,
    ) -> Result<HelperGatewayResponse, String> {
        query_bridge_raw(
            self.profile_store.http.as_ref(),
            self.resolve_live_socket().await,
            method,
            path,
            body,
            timeout_secs,
        )
        .await
    }

    pub(crate) async fn query_bridge(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout_secs: i64,
    ) -> Result<GatewayBridgeStatus, String> {
        self.query_bridge_raw(method, path, body, timeout_secs)
            .await
            .map(HelperGatewayResponse::into_status)
    }

    pub(crate) fn load_state_strict(&self) -> Result<StoredGatewayState, String> {
        match std::fs::read_to_string(&self.state_file) {
            Ok(raw) => serde_json::from_str::<StoredGatewayState>(&raw).map_err(|e| {
                format!(
                    "refusing to overwrite unreadable gateway state {}: {e}",
                    self.state_file.display()
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoredGatewayState {
                schema_version: GATEWAY_STATE_SCHEMA_VERSION,
                ..StoredGatewayState::default()
            }),
            Err(e) => Err(format!("read {}: {e}", self.state_file.display())),
        }
    }

    fn load_state_cached(&self) -> Result<StoredGatewayState, String> {
        let meta = match std::fs::metadata(&self.state_file) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                *self
                    .state_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Ok(StoredGatewayState {
                    schema_version: GATEWAY_STATE_SCHEMA_VERSION,
                    ..StoredGatewayState::default()
                });
            }
            Err(e) => {
                *self
                    .state_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Err(format!("stat {}: {e}", self.state_file.display()));
            }
        };
        let stamp = StateFileStamp::from_metadata(&meta);
        if stamp.modified.is_some() {
            let guard = self
                .state_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.as_ref()
                && cached.stamp == stamp
                && cached.cached_at.elapsed() < MAX_STATE_CACHE_AGE
            {
                return Ok(cached.state.clone());
            }
        }
        let mut file = match std::fs::File::open(&self.state_file) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                *self
                    .state_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Ok(StoredGatewayState {
                    schema_version: GATEWAY_STATE_SCHEMA_VERSION,
                    ..StoredGatewayState::default()
                });
            }
            Err(e) => {
                *self
                    .state_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Err(format!("open {}: {e}", self.state_file.display()));
            }
        };
        #[cfg(test)]
        self.state_file_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let read_stamp = file
            .metadata()
            .ok()
            .map(|m| StateFileStamp::from_metadata(&m));
        let mut raw = String::new();
        if let Err(e) = std::io::Read::read_to_string(&mut file, &mut raw) {
            *self
                .state_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            return Err(format!("read {}: {e}", self.state_file.display()));
        }
        let state = match serde_json::from_str::<StoredGatewayState>(&raw) {
            Ok(state) => state,
            Err(e) => {
                *self
                    .state_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Err(format!(
                    "refusing to overwrite unreadable gateway state {}: {e}",
                    self.state_file.display()
                ));
            }
        };
        if let Some(stamp) = read_stamp
            && stamp.modified.is_some()
        {
            #[expect(
                clippy::disallowed_methods,
                reason = "bounded monotonic TTL for gateway.json metadata cache"
            )]
            let cached_at = std::time::Instant::now();
            *self
                .state_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(CachedGatewayState {
                stamp,
                cached_at,
                state: state.clone(),
            });
        }
        Ok(state)
    }

    /// Returns the configured gateway placement and advertised prefix when sharing is configured
    /// for this host, avoiding file reads/JSON parsing when `gateway.json` is unchanged or absent.
    pub(crate) fn local_sharing_target(&self) -> Option<(GatewayPlacement, Option<String>)> {
        let state = self.load_state_cached().ok()?;
        let here = if cfg!(target_os = "macos") {
            GatewayPlacement::LocalMacos
        } else {
            GatewayPlacement::LocalLinux
        };
        (state.placement == here).then_some((state.placement, state.advertised_prefix))
    }

    fn save_state(&self, state: &StoredGatewayState) -> Result<(), String> {
        let body = serde_json::to_string_pretty(state)
            .map_err(|e| format!("serialize gateway state: {e}"))?;
        crate::io::replace_private(&self.state_file, format!("{body}\n").as_bytes())
            .map_err(|e| format!("write {}: {e}", self.state_file.display()))?;
        *self
            .state_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.profile_store.notify_keeper();
        Ok(())
    }

    async fn run_cmd(&self, program: &str, args: &[&str], timeout_secs: i64, cap: usize) -> String {
        let req = ProcessRequest {
            program: program.into(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: None,
            timeout: SignedDuration::from_secs(timeout_secs),
            output_cap: cap,
        };
        match self.runner.run(req).await {
            Ok(out) if out.status == 0 => String::from_utf8_lossy(&out.stdout).into_owned(),
            _ => String::new(),
        }
    }

    async fn run_tailscale(&self, args: &[&str]) -> String {
        self.run_cmd("tailscale", args, 10, 512 << 10).await
    }

    async fn detect_full_tunnel_shadow(&self) -> bool {
        let (program, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
            ("netstat", &["-rn", "-f", "inet"])
        } else {
            ("ip", &["-4", "route", "show"])
        };
        let text = self.run_cmd(program, args, 5, 128 << 10).await;
        let has_route = |a: &str, b: &str| {
            text.lines()
                .filter_map(|l| l.split_whitespace().next())
                .any(|tok| tok == a || tok == b)
        };
        has_route("0/1", "0.0.0.0/1") && has_route("128.0/1", "128.0.0.0/1")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;
    use sw_kernel_types::EffectFuture;
    use sw_vpn_types::{GatewayVerifyOptions, VpnGatewayController};

    use super::*;
    use crate::vpn_gateway_dns::{collect_gateway_owned_domains, select_active_gateway_target};
    use crate::vpn_gateway_netd::apply_placement_update;
    use crate::vpn_gateway_probes::compute_verdicts;
    use crate::vpn_profiles_helper::evaluate_helper_version_response;

    #[test]
    fn remote_placement_never_falls_back_to_local_bridge_target() {
        let running_bridge = GatewayBridgeStatus {
            running: true,
            tailnet_ip: Some("100.64.0.99".into()),
            synthetic_prefix: Some("198.18.0.0/20".into()),
            ..GatewayBridgeStatus::default()
        };

        let (ip, pref) = select_active_gateway_target(
            GatewayPlacement::Remote,
            Some("100.64.1.10"),
            Some("198.18.128.0/17"),
            &running_bridge,
        );
        assert_eq!(ip.as_deref(), Some("100.64.1.10"));
        assert_eq!(pref.as_deref(), Some("198.18.128.0/17"));

        let (none_ip, none_pref) =
            select_active_gateway_target(GatewayPlacement::Remote, None, None, &running_bridge);
        assert!(none_ip.is_none());
        assert!(none_pref.is_none());
    }

    #[test]
    fn local_placement_prefers_running_bridge_and_falls_back_when_stopped() {
        let running_bridge = GatewayBridgeStatus {
            running: true,
            tailnet_ip: Some("100.64.0.2".into()),
            synthetic_prefix: Some("198.18.16.0/20".into()),
            ..GatewayBridgeStatus::default()
        };
        let (ip, pref) = select_active_gateway_target(
            GatewayPlacement::LocalLinux,
            Some("100.64.0.1"),
            Some("198.18.0.0/20"),
            &running_bridge,
        );
        assert_eq!(ip.as_deref(), Some("100.64.0.2"));
        assert_eq!(pref.as_deref(), Some("198.18.16.0/20"));

        let stopped_bridge = GatewayBridgeStatus {
            running: false,
            tailnet_ip: Some("100.64.0.99".into()),
            synthetic_prefix: Some("198.18.32.0/20".into()),
            ..GatewayBridgeStatus::default()
        };
        let (fallback_ip, fallback_pref) = select_active_gateway_target(
            GatewayPlacement::LocalMacos,
            Some("100.64.0.1"),
            Some("198.18.0.0/20"),
            &stopped_bridge,
        );
        assert_eq!(fallback_ip.as_deref(), Some("100.64.0.1"));
        assert_eq!(fallback_pref.as_deref(), Some("198.18.0.0/20"));
    }

    #[test]
    fn running_bridge_missing_prefix_or_ip_never_mixes_stored_state() {
        let missing_prefix = GatewayBridgeStatus {
            running: true,
            tailnet_ip: Some("100.64.0.2".into()),
            synthetic_prefix: None,
            ..GatewayBridgeStatus::default()
        };
        let (ip, pref) = select_active_gateway_target(
            GatewayPlacement::LocalLinux,
            Some("100.64.0.2"),
            Some("198.18.0.0/20"),
            &missing_prefix,
        );
        assert_eq!(ip.as_deref(), Some("100.64.0.2"));
        assert!(
            pref.is_none(),
            "running bridge missing prefix must NOT borrow stored prefix"
        );

        let missing_ip = GatewayBridgeStatus {
            running: true,
            tailnet_ip: None,
            synthetic_prefix: Some("198.18.16.0/20".into()),
            ..GatewayBridgeStatus::default()
        };
        let (ip2, pref2) = select_active_gateway_target(
            GatewayPlacement::LocalMacos,
            Some("100.64.0.1"),
            Some("198.18.0.0/20"),
            &missing_ip,
        );
        assert!(ip2.is_none());
        assert!(pref2.is_none());
    }

    #[test]
    fn placement_or_ip_change_clears_stale_advertised_prefix() {
        let mut st = StoredGatewayState {
            schema_version: GATEWAY_STATE_SCHEMA_VERSION,
            placement: GatewayPlacement::LocalLinux,
            active_gateway_ip: Some("100.64.0.2".into()),
            advertised_prefix: Some("198.18.0.0/20".into()),
            ..StoredGatewayState::default()
        };

        // Switching to Remote must clear the old local advertised_prefix.
        apply_placement_update(
            &mut st,
            GatewayPlacement::Remote,
            Some("100.64.1.10".into()),
            None,
        );
        assert_eq!(st.placement, GatewayPlacement::Remote);
        assert_eq!(st.active_gateway_ip.as_deref(), Some("100.64.1.10"));
        assert!(st.advertised_prefix.is_none());

        // Switching back to LocalLinux with live bridge prefix stores the new prefix.
        apply_placement_update(
            &mut st,
            GatewayPlacement::LocalLinux,
            Some("100.64.0.9".into()),
            Some("198.18.16.0/20".into()),
        );
        assert_eq!(st.advertised_prefix.as_deref(), Some("198.18.16.0/20"));

        // Changing active IP without a new live prefix clears stale prefix.
        apply_placement_update(
            &mut st,
            GatewayPlacement::LocalLinux,
            Some("100.64.0.10".into()),
            None,
        );
        assert!(st.advertised_prefix.is_none());

        // Turning Off clears IP and prefix.
        st.advertised_prefix = Some("198.18.32.0/20".into());
        apply_placement_update(&mut st, GatewayPlacement::Off, None, None);
        assert!(st.active_gateway_ip.is_none());
        assert!(st.advertised_prefix.is_none());
    }

    #[tokio::test]
    async fn verify_with_unknown_prefix_never_substitutes_default_198_18_slot() {
        #[derive(Debug)]
        struct NoopRunner;
        impl ProcessRunner for NoopRunner {
            fn run(
                &self,
                _req: ProcessRequest,
            ) -> EffectFuture<'_, Result<sw_compute::ProcessOutput, sw_compute::ProcessError>>
            {
                Box::pin(async {
                    Ok(sw_compute::ProcessOutput {
                        status: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                })
            }
        }
        #[derive(Debug)]
        struct FixedClock;
        impl Clock for FixedClock {
            fn now(&self) -> jiff::Timestamp {
                jiff::Timestamp::UNIX_EPOCH
            }
            fn sleep(&self, _d: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async {})
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let store = Arc::new(HostVpnProfileStore::new_for_test(
            dir.path(),
            clock.clone(),
            Vec::new(),
        ));
        let ctrl = HostVpnGatewayController::new(dir.path(), Arc::new(NoopRunner), clock, store);
        let st = StoredGatewayState {
            schema_version: GATEWAY_STATE_SCHEMA_VERSION,
            placement: GatewayPlacement::LocalLinux,
            active_gateway_ip: Some("100.64.0.2".into()),
            advertised_prefix: None,
            ..StoredGatewayState::default()
        };
        ctrl.save_state(&st).expect("save state");
        let report = ctrl
            .verify_gateway_with_options(
                None,
                "tag:sw-vpn-gw".into(),
                GatewayVerifyOptions {
                    canary_host: Some("app.corp.example".into()),
                    ..GatewayVerifyOptions::default()
                },
            )
            .await
            .expect("verify report");
        assert!(
            report.advertised_prefix.is_none(),
            "verify must never substitute hardcoded 198.18.0.0/20 when prefix is unknown"
        );
        let native_dns = report
            .capabilities
            .iter()
            .find(|c| c.capability == "native_app_dns")
            .expect("native_app_dns check");
        assert_eq!(native_dns.state, "skipped");
        assert!(!native_dns.detail.contains("198.18.0.0/20"));
    }

    #[tokio::test]
    async fn verify_sanitizes_canary_url_and_rejects_invalid_target_without_leaking_secrets() {
        #[derive(Debug)]
        struct NoopRunner;
        impl ProcessRunner for NoopRunner {
            fn run(
                &self,
                _req: ProcessRequest,
            ) -> EffectFuture<'_, Result<sw_compute::ProcessOutput, sw_compute::ProcessError>>
            {
                Box::pin(async {
                    Ok(sw_compute::ProcessOutput {
                        status: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                })
            }
        }
        #[derive(Debug)]
        struct FixedClock;
        impl Clock for FixedClock {
            fn now(&self) -> jiff::Timestamp {
                jiff::Timestamp::UNIX_EPOCH
            }
            fn sleep(&self, _d: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async {})
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let store = Arc::new(HostVpnProfileStore::new_for_test(
            dir.path(),
            clock.clone(),
            Vec::new(),
        ));
        let ctrl = HostVpnGatewayController::new(dir.path(), Arc::new(NoopRunner), clock, store);
        let report = ctrl
            .verify_gateway_with_options(
                None,
                "tag:sw-vpn-gw".into(),
                GatewayVerifyOptions {
                    canary_host: Some(
                        "https://alice:TOP_SECRET@App.Corp.Example:8443/path?token=QUERY_SECRET#f"
                            .into(),
                    ),
                    ..GatewayVerifyOptions::default()
                },
            )
            .await
            .expect("verify report with URL canary");
        let serialized = serde_json::to_string(&report).expect("serialize report");
        assert!(!serialized.contains("TOP_SECRET"), "{serialized}");
        assert!(!serialized.contains("QUERY_SECRET"), "{serialized}");
        let route_match = report
            .capabilities
            .iter()
            .find(|c| c.capability == "profile_route_match")
            .expect("profile_route_match check");
        assert!(route_match.detail.contains("app.corp.example"));

        let bad_report = ctrl
            .verify_gateway_with_options(
                None,
                "tag:sw-vpn-gw".into(),
                GatewayVerifyOptions {
                    canary_host: Some("https://bob:BAD_SECRET@10.0.0.1/api?k=BAD_SECRET".into()),
                    ..GatewayVerifyOptions::default()
                },
            )
            .await
            .expect("verify report with IP canary");
        let bad_json = serde_json::to_string(&bad_report).expect("serialize bad report");
        assert!(!bad_json.contains("BAD_SECRET"), "{bad_json}");
        let native_dns = bad_report
            .capabilities
            .iter()
            .find(|c| c.capability == "native_app_dns")
            .expect("native_app_dns check");
        assert_eq!(native_dns.state, "fail");
        assert!(
            native_dns
                .detail
                .starts_with("SW_VPN_TRACE_TARGET_INVALID:"),
            "{}",
            native_dns.detail
        );
    }

    #[test]
    fn owned_domains_excludes_unrelated_tailnet_split_dns_entries() {
        let dns_text = r#"Split DNS:
	- corp.example: 100.64.0.2
	- alpha.unrelated.example: 10.99.0.53
"#;
        let owned = BTreeSet::from(["internal.example".to_owned()]);
        let domains = collect_gateway_owned_domains(
            GatewayPlacement::LocalLinux,
            &owned,
            true,
            &["bridge.example".to_owned()],
            Some("100.64.0.2"),
            dns_text,
        );
        assert_eq!(
            domains,
            vec!["bridge.example", "corp.example", "internal.example"]
        );
    }

    #[test]
    fn helper_version_response_parses_features_and_restore_errors() {
        let full: HelperVersionResponse = serde_json::from_str(
            r#"{
                "protocol": 2,
                "root_mode": true,
                "features": [
                    "bound_egress",
                    "bundled_openvpn",
                    "content_only_v2",
                    "dns_mode_hot_update",
                    "event_self_heal",
                    "staged_reauth"
                ],
                "restore_errors": ["restore desired profile \"bad\": forbidden field"]
            }"#,
        )
        .expect("parse full v2 version response");
        assert_eq!(full.protocol, 2);
        assert_eq!(full.features.len(), 6);
        assert_eq!(full.restore_errors.len(), 1);

        // Older v2 mock omitting `features` and `restore_errors` must still pass cleanly.
        let legacy_v2: HelperVersionResponse =
            serde_json::from_str(r#"{"protocol": 2, "root_mode": true}"#)
                .expect("parse legacy v2 version response");
        assert!(legacy_v2.features.is_empty());
        assert!(legacy_v2.restore_errors.is_empty());
        let (proto, warning, checks) = evaluate_helper_version_response(Ok(legacy_v2));
        assert_eq!(proto, 2);
        assert!(warning.is_none());
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].capability, "helper_v2");
        assert_eq!(checks[0].state, "ok");
    }

    #[test]
    fn helper_restore_errors_fail_setup_verdict() {
        let resp = HelperVersionResponse {
            protocol: 2,
            root_mode: true,
            features: vec![
                "bound_egress".into(),
                "bundled_openvpn".into(),
                "content_only_v2".into(),
                "dns_mode_hot_update".into(),
                "event_self_heal".into(),
                "staged_reauth".into(),
            ],
            restore_errors: vec![
                r#"restore desired profile "bad": config_file is forbidden"#.into(),
            ],
            ..HelperVersionResponse::default()
        };
        let (proto, _, checks) = evaluate_helper_version_response(Ok(resp));
        assert_eq!(proto, 2);
        let helper_v2 = checks
            .iter()
            .find(|c| c.capability == "helper_v2")
            .expect("helper_v2 check");
        assert_eq!(helper_v2.state, "ok");
        assert!(helper_v2.detail.contains("Negotiated 6 feature(s)."));

        let restore = checks
            .iter()
            .find(|c| c.capability == "helper_restore")
            .expect("helper_restore check");
        assert_eq!(restore.state, "fail");
        assert!(restore.detail.contains("restore desired profile \"bad\""));

        let verdicts = compute_verdicts(&checks);
        assert!(!verdicts.ok);
        assert_eq!(verdicts.setup_verdict, "fail");
    }

    #[test]
    fn helper_v2_missing_phase2_features_warns_without_failing() {
        let resp = HelperVersionResponse {
            protocol: 2,
            root_mode: true,
            features: vec!["content_only_v2".into()],
            ..HelperVersionResponse::default()
        };
        let (_, _, checks) = evaluate_helper_version_response(Ok(resp));
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].capability, "helper_v2");
        assert_eq!(checks[0].state, "warn");
        assert!(checks[0].detail.contains("Negotiated 1 feature(s)"));
        assert!(checks[0].detail.contains("bound_egress"));
        assert!(checks[0].detail.contains("event_self_heal"));
        let verdicts = compute_verdicts(&checks);
        assert!(verdicts.ok);
        assert_eq!(verdicts.setup_verdict, "warn");
    }

    #[tokio::test]
    async fn gateway_controller_resolves_user_netd_socket_and_recognizes_sw_net_v1_hello() {
        use sw_compute::{HttpRequest, HttpResponse, ProcessError, UnixHttp};

        #[derive(Debug)]
        struct NoopRunner;
        impl ProcessRunner for NoopRunner {
            fn run(
                &self,
                _req: ProcessRequest,
            ) -> EffectFuture<'_, Result<sw_compute::ProcessOutput, ProcessError>> {
                Box::pin(async {
                    Ok(sw_compute::ProcessOutput {
                        status: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                })
            }
        }
        #[derive(Debug)]
        struct FixedClock;
        impl Clock for FixedClock {
            fn now(&self) -> jiff::Timestamp {
                jiff::Timestamp::UNIX_EPOCH
            }
            fn sleep(&self, _d: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async {})
            }
        }
        #[derive(Debug)]
        struct PureNetdHttp;
        impl UnixHttp for PureNetdHttp {
            fn request(
                &self,
                req: HttpRequest,
            ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
                Box::pin(async move {
                    if req.method == "GET" && req.path == "/v1/version" {
                        return Ok(HttpResponse {
                            status: 404,
                            body: Vec::new(),
                            headers: Vec::new(),
                        });
                    }
                    if req.method == "GET" && req.path == "/v1/hello" {
                        return Ok(HttpResponse {
                            status: 200,
                            body: serde_json::to_vec(&json!({
                                "protocol": sw_vpn_types::NETD_PROTOCOL,
                                "daemon_instance_id": "netd-1",
                                "seq": 1,
                                "policy_rev": 1,
                                "drivers": {}
                            }))
                            .expect("serialize hello"),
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
        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let store = Arc::new(HostVpnProfileStore::new_for_test(
            dir.path(),
            clock.clone(),
            Vec::new(),
        ));
        let ctrl = HostVpnGatewayController::new(dir.path(), Arc::new(NoopRunner), clock, store);

        let user_netd = crate::paths::user_netd_socket(dir.path());
        let legacy_multi = crate::paths::legacy_multi_socket(dir.path());
        // Default fallback before any socket exists prefers user_netd_socket.
        assert_eq!(ctrl.resolve_socket(), user_netd);

        // If only legacy_multi exists, resolves to legacy_multi.
        std::fs::create_dir_all(legacy_multi.parent().expect("parent")).expect("mkdir");
        std::fs::write(&legacy_multi, b"").expect("touch legacy");
        assert_eq!(ctrl.resolve_socket(), legacy_multi);

        // Once user_netd_socket exists, it takes priority over legacy_multi_socket.
        std::fs::create_dir_all(user_netd.parent().expect("parent")).expect("mkdir");
        std::fs::write(&user_netd, b"").expect("touch user_netd");
        assert_eq!(ctrl.resolve_socket(), user_netd);

        // Pure sw.net.v1 socket returning 404 on /v1/version and 200 on /v1/hello is recognized
        // as protocol v2+ capable with expected features.
        let ver = crate::vpn_profiles_helper::query_helper_version_response_with(
            &PureNetdHttp,
            user_netd,
        )
        .await
        .expect("query sw.net.v1 hello");
        assert_eq!(ver.protocol, 2);
        assert!(ver.features.iter().any(|f| f == "bound_egress"));
        assert!(ver.features.iter().any(|f| f == "event_self_heal"));
        assert!(ver.features.iter().any(|f| f == "gateway_v1"));

        let (proto, warning, checks) = evaluate_helper_version_response(Ok(ver));
        assert_eq!(proto, 2);
        assert!(warning.is_none());
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].state, "ok");
    }

    #[tokio::test]
    async fn gateway_controller_skips_dead_stale_socket_and_picks_live_user_netd_socket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        #[derive(Debug)]
        struct NoopRunner;
        impl ProcessRunner for NoopRunner {
            fn run(
                &self,
                _req: ProcessRequest,
            ) -> EffectFuture<'_, Result<sw_compute::ProcessOutput, sw_compute::ProcessError>>
            {
                Box::pin(async {
                    Ok(sw_compute::ProcessOutput {
                        status: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    })
                })
            }
        }
        #[derive(Debug)]
        struct FixedClock;
        impl Clock for FixedClock {
            fn now(&self) -> jiff::Timestamp {
                jiff::Timestamp::UNIX_EPOCH
            }
            fn sleep(&self, _d: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async {})
            }
        }

        // Use /tmp so Unix socket paths stay well under the 103-byte sun_path ceiling.
        let dir = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
        let dead_root = dir.path().join("dead-root.sock");
        {
            // Bind and drop to leave a real stale Unix socket file on disk (ECONNREFUSED).
            let _dead_listener =
                std::os::unix::net::UnixListener::bind(&dead_root).expect("bind stale root socket");
        }
        assert!(dead_root.exists(), "stale socket file must exist on disk");

        let user_netd = crate::paths::user_netd_socket(dir.path());
        std::fs::create_dir_all(user_netd.parent().expect("parent")).expect("mkdir");
        let listener = tokio::net::UnixListener::bind(&user_netd).expect("bind live user netd");

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /v1/version ") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else if req.starts_with("GET /v1/hello ") {
                    let body = serde_json::to_string(&json!({
                        "protocol": sw_vpn_types::NETD_PROTOCOL,
                        "daemon_instance_id": "netd-live-1",
                        "seq": 1,
                        "policy_rev": 1,
                        "drivers": {}
                    }))
                    .expect("hello json");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if req.starts_with("GET /v1/gateway ") {
                    let body = serde_json::to_string(&json!({
                        "enabled": true,
                        "tailnet_ip": "100.64.0.7",
                        "synthetic_prefix": "198.18.0.0/20"
                    }))
                    .expect("gateway json");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let store = Arc::new(HostVpnProfileStore::new_for_test(
            dir.path(),
            clock.clone(),
            Vec::new(),
        ));
        let mut ctrl =
            HostVpnGatewayController::new(dir.path(), Arc::new(NoopRunner), clock, store);
        ctrl.candidate_override = Some(vec![
            dead_root.clone(),
            user_netd.clone(),
            crate::paths::legacy_multi_socket(dir.path()),
        ]);

        // Liveness probe must skip the dead/stale higher-tier socket and pick live user_netd.
        assert_eq!(ctrl.resolve_live_socket().await, user_netd);

        let ver = ctrl
            .query_helper_version()
            .await
            .expect("query_helper_version should reach live user_netd");
        assert_eq!(ver.protocol, 2);

        let bridge = ctrl
            .query_bridge("GET", "/v1/gateway", None, 2)
            .await
            .expect("query_bridge should reach live user_netd");
        assert!(bridge.running);
        assert_eq!(bridge.tailnet_ip.as_deref(), Some("100.64.0.7"));

        server.abort();
    }
}
