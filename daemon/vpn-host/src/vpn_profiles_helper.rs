//! Helper-socket version probing and `sw-netd` profile sync dispatch for
//! [`crate::vpn_profiles::HostVpnProfileStore`].

use std::path::PathBuf;

use sw_compute::UnixHttp;
use sw_vpn_types::{GatewayCapabilityCheck, HelperVersion};

use crate::vpn_gateway_probes::HELPER_INSTALL_CMD;
use crate::vpn_profiles::HostVpnProfileStore;
use crate::vpn_profiles_io::{MultiConfigFile, StoredConfigProfile};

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
    http: &dyn UnixHttp,
    socket: PathBuf,
) -> Result<HelperVersionResponse, String> {
    query_helper_version_response_with(http, socket).await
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
            && serde_json::from_slice::<sw_vpn_types::NetdHello>(&hello.body)
                .is_ok_and(|h| h.protocol == sw_vpn_types::NETD_PROTOCOL)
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
    pub(crate) async fn sync_upsert_to_helper(
        &self,
        cfg: &MultiConfigFile,
        stored: &StoredConfigProfile,
        make_default: bool,
    ) -> Result<(), String> {
        let Some(netd) = self.probe_running_backend().await else {
            return Ok(());
        };
        self.sync_netd_upsert(&netd, cfg, stored, make_default)
            .await
    }

    pub(crate) async fn sync_default_to_helper(
        &self,
        cfg: &MultiConfigFile,
        id: &str,
    ) -> Result<(), String> {
        let Some(netd) = self.probe_running_backend().await else {
            return Ok(());
        };
        self.sync_netd_default(&netd, cfg, id).await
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
}
