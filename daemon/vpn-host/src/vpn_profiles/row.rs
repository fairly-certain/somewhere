use std::path::Path;

use sw_vpn_types::{LiveProfileStatus, StoredProfileRow, VpnMfaMode, VpnRoutingMode};

use super::{HostVpnProfileStore, non_empty_opt};
use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile, read_auth_file};

impl HostVpnProfileStore {
    /// Attaches declarative `[vpns.<id>]` profiles resolved from host config so they appear in
    /// `vpn.observe.v1`, `vpn.profiles.observe.v1`, and profile operations unless overridden in
    /// `vpns.yaml`.
    #[must_use]
    pub fn with_declarative_profiles(mut self, profiles: Vec<StoredConfigProfile>) -> Self {
        self.declarative_profiles = profiles;
        self
    }

    /// Controls whether this store may talk to the host's privileged root VPN helper socket.
    #[must_use]
    pub fn with_allow_host_root_socket(mut self, allow: bool) -> Self {
        self.allow_host_root_socket = allow;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_for_test(
        home: &Path,
        clock: std::sync::Arc<dyn sw_compute::Clock>,
        companion_dirs: Vec<std::path::PathBuf>,
    ) -> Self {
        Self::new(
            home,
            clock,
            companion_dirs,
            std::sync::Arc::new(crate::io::TestUnixHttp),
        )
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

    pub(super) fn to_row(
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
        let total_profiles = self.merged_profiles(cfg).len();
        let default = live.map_or_else(
            || {
                cfg.default == prof.id
                    || (cfg.default.is_empty()
                        && (prof.id == sw_config::DEFAULT_VPN_ID || total_profiles == 1))
            },
            |l| l.default,
        );
        let remote = prof
            .remote
            .clone()
            .or_else(|| prof.target.clone())
            .or_else(|| live.and_then(|l| non_empty_opt(&l.endpoint)));
        let mut row = StoredProfileRow {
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
            local_routing_state: None,
            local_routing_problem: None,
            phase: live.and_then(|l| non_empty_opt(&l.phase)),
            phase_since: live.and_then(|l| non_empty_opt(&l.phase_since)),
            problem_code: live.and_then(|l| non_empty_opt(&l.problem_code)),
            next_action: live.and_then(|l| non_empty_opt(&l.next_action)),
        };
        self.progress.project(&mut row);
        row
    }
}
