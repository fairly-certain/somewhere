//! Wire schemas, validation, and rollback helpers for `MobileBindingKind`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sw_bundle::network_role::{GuestRunner, OwnedResource, ServiceTarget, VerifyRow};
use sw_compute::{ProviderError, ProviderRefusal, reason};

use super::super::OwnedLedger;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct MobileRouteDetail {
    pub(super) guest: String,
    pub(super) service: String,
    pub(super) remote_port: u16,
    pub(super) local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) relay_port: Option<u16>,
    pub(super) boot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) aborted_streams: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) unconfirmed: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct RouteReport {
    #[allow(dead_code)]
    pub(super) serial: String,
    pub(super) boot_id: String,
    pub(super) routes: Vec<RouteEntry>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RouteEntry {
    pub(super) remote_port: u16,
    pub(super) local_port: u16,
    #[serde(default)]
    pub(super) relay_port: Option<u16>,
    #[serde(default)]
    pub(super) boot_id: Option<String>,
    #[serde(default)]
    pub(super) owner: Option<String>,
    pub(super) active: bool,
    pub(super) status: String,
    #[serde(default)]
    pub(super) reason: Option<String>,
    #[serde(default)]
    pub(super) conflict: Option<String>,
    #[serde(default)]
    pub(super) aborted_streams: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(super) struct LivenessReport {
    #[allow(dead_code)]
    pub(super) serial: String,
    pub(super) boot_id: String,
    pub(super) transport_ok: bool,
    pub(super) boot_ok: bool,
    #[serde(default)]
    pub(super) routes: Vec<RouteEntry>,
}

pub(super) enum AddStepError {
    Clean(ProviderError),
    InvalidJsonAfterExitZero(ProviderError),
}

impl AddStepError {
    pub(super) fn into_error(self) -> ProviderError {
        match self {
            Self::Clean(err) | Self::InvalidJsonAfterExitZero(err) => err,
        }
    }
}

pub(super) fn refusal(message: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, message.into()).into()
}

pub(super) fn failed(message: impl Into<String>) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: message.into(),
    }
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost")
}

pub(super) fn validate_loopback_services(services: &[ServiceTarget]) -> Result<(), ProviderError> {
    for svc in services {
        if !is_loopback_host(&svc.host) {
            return Err(refusal(format!(
                "non-IPv4-loopback host {:?} for service {:?} is unsupported; mobile-adb-reverse only accepts 127.0.0.1 or localhost",
                svc.host, svc.service
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_boot_id(boot_id: &str) -> Result<(), ProviderError> {
    if boot_id.is_empty()
        || !boot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(refusal(format!(
            "invalid or missing boot_id {boot_id:?}; expected ^[a-zA-Z0-9._-]+$"
        )));
    }
    Ok(())
}

pub(super) fn validate_attempt_key(attempt_key: &str) -> Result<(), ProviderError> {
    if attempt_key.is_empty()
        || attempt_key.starts_with('-')
        || !attempt_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(refusal(format!(
            "invalid or missing attempt_key {attempt_key:?}"
        )));
    }
    Ok(())
}

pub(super) fn validate_establish_services(services: &[ServiceTarget]) -> Result<(), ProviderError> {
    validate_loopback_services(services)?;
    let mut seen_ports = BTreeSet::new();
    for svc in services {
        if svc.port == 0 {
            return Err(refusal(format!(
                "invalid port 0 for service {:?}",
                svc.service
            )));
        }
        if !seen_ports.insert(svc.port) {
            return Err(refusal(format!(
                "duplicate remote port {} in establish request",
                svc.port
            )));
        }
    }
    Ok(())
}

pub(super) fn parse_route_detail(res: &OwnedResource) -> Option<MobileRouteDetail> {
    res.detail
        .as_deref()
        .and_then(|raw| serde_json::from_str::<MobileRouteDetail>(raw).ok())
}

pub(super) fn resource_matches_guest(res: &OwnedResource, guest: &str) -> bool {
    if let Some(detail) = parse_route_detail(res) {
        return detail.guest == guest;
    }
    res.id
        .strip_prefix(guest)
        .is_some_and(|rest| rest.starts_with(':'))
}

pub(super) fn all_rows_false(services: &[ServiceTarget], evidence: &str) -> Vec<VerifyRow> {
    services
        .iter()
        .map(|svc| VerifyRow {
            service: svc.service.clone(),
            protocol: svc.protocol.clone(),
            dns: svc.dns.clone(),
            holds: false,
            evidence: evidence.to_owned(),
        })
        .collect()
}

pub(super) fn format_blocked_reason(port: u16, entry: &RouteEntry) -> String {
    match (&entry.conflict, &entry.reason) {
        (Some(conflict), Some(r)) if conflict != r => {
            format!(
                "route tcp:{port} status={} active={}: {r} ({conflict})",
                entry.status, entry.active
            )
        }
        (Some(conflict), _) => {
            format!(
                "route tcp:{port} status={} active={}: {conflict}",
                entry.status, entry.active
            )
        }
        (None, Some(r)) => {
            format!(
                "route tcp:{port} status={} active={}: {r}",
                entry.status, entry.active
            )
        }
        (None, None) => {
            format!(
                "route tcp:{port} status={} active={}",
                entry.status, entry.active
            )
        }
    }
}

pub(super) fn output_stderr(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr).trim().to_owned()
}

pub(super) async fn remove_route_confirmed(
    helper: &str,
    guest_id: &str,
    port: u16,
    boot_id: &str,
    guest: &dyn GuestRunner,
) -> Result<Option<u64>, String> {
    let argv = vec![
        helper.to_owned(),
        "route-remove".into(),
        port.to_string(),
        boot_id.to_owned(),
    ];
    let out = guest
        .run_in_guest(guest_id, &argv)
        .await
        .map_err(|err| format!("route-remove failed for tcp:{port}: {err}"))?;
    if !out.succeeded() {
        let stderr = output_stderr(&out.stderr);
        return Err(format!(
            "route-remove for tcp:{port} exited {}: {stderr}",
            out.status
        ));
    }
    let report: RouteReport = serde_json::from_slice(&out.stdout)
        .map_err(|err| format!("invalid route-remove JSON for tcp:{port}: {err}"))?;
    if report.boot_id != boot_id {
        return Err(format!(
            "route-remove boot_id mismatch for tcp:{port}: expected {boot_id}, got {}",
            report.boot_id
        ));
    }
    let entry = report
        .routes
        .iter()
        .find(|r| r.remote_port == port)
        .ok_or_else(|| format!("route-remove response omitted remote_port {port}"))?;
    if entry.status != "removed" || entry.active {
        return Err(format!(
            "route-remove did not confirm removal for tcp:{port}: status={} active={}",
            entry.status, entry.active
        ));
    }
    Ok(entry.aborted_streams)
}

pub(super) async fn rollback_routes(
    helper: &str,
    guest_id: &str,
    boot_id: &str,
    attempt_key: &str,
    added: &[(u16, OwnedResource)],
    ledger: &OwnedLedger,
    guest: &dyn GuestRunner,
) -> Vec<String> {
    let mut errors = Vec::new();
    for (port, resource) in added.iter().rev() {
        match remove_route_confirmed(helper, guest_id, *port, boot_id, guest).await {
            Ok(_) => {
                ledger.remove_where(|r| r.owner_attempt == attempt_key && r.id == resource.id);
            }
            Err(err) => {
                errors.push(format!("{err} (retained {} in ledger)", resource.id));
            }
        }
    }
    errors
}

pub(super) fn unconfirmed_resource(
    guest: &str,
    svc: &ServiceTarget,
    boot_id: &str,
    attempt_key: &str,
) -> Result<OwnedResource, ProviderError> {
    let detail = MobileRouteDetail {
        guest: guest.to_owned(),
        service: svc.service.clone(),
        remote_port: svc.port,
        local_port: svc.port,
        relay_port: None,
        boot_id: boot_id.to_owned(),
        aborted_streams: None,
        unconfirmed: true,
    };
    let detail_json = serde_json::to_string(&detail).map_err(|e| {
        failed(format!(
            "failed to encode unconfirmed route metadata for tcp:{}: {e}",
            svc.port
        ))
    })?;
    Ok(OwnedResource {
        id: format!("{guest}:{}:unconfirmed", svc.port),
        kind: "adb-reverse".into(),
        owner_attempt: attempt_key.to_owned(),
        detail: Some(detail_json),
    })
}

pub(super) fn order_resources_by_services(
    services: &[ServiceTarget],
    by_port: &BTreeMap<u16, OwnedResource>,
) -> Vec<OwnedResource> {
    services
        .iter()
        .filter_map(|svc| by_port.get(&svc.port).cloned())
        .collect()
}
