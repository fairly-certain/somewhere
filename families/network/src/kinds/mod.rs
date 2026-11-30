//! Five network path kinds implementing `sw_bundle::network_role::NetworkKind`
//! (facts-and-offers.md, "The network path" and F3):
//! - `RoutedKind` (`routed`)
//! - `SshForwardKind` (`ssh-forward`)
//! - `TailscaleGuestKind` (`tailscale-guest`)
//! - `HostRoutesKind` (`host-routes`)
//! - `HostGatewayKind` (`host-gateway`)

mod guest;
mod host;

use std::collections::BTreeMap;
use std::sync::Mutex;

use sw_bundle::network_role::{GuestRunner, OwnedResource, ServiceTarget, VerifyRow};
use sw_compute::{ProviderError, ProviderRefusal, reason};
use sw_conditions::{Carries, ConditionClause, REACH_V1};

pub use guest::{RoutedKind, SshForwardKind, TailscaleGuestKind, WireGuardKind};
pub use host::{HostGatewayKind, HostRoutesKind};

pub(super) fn check_carries(
    carries: &Carries,
    services: &[ServiceTarget],
) -> Result<(), ProviderError> {
    for svc in services {
        if !carries.covers(Some(&svc.protocol), Some(&svc.dns)) {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "network path does not carry protocol={:?} dns={:?} for service {:?}",
                    svc.protocol, svc.dns, svc.service
                ),
            )
            .into());
        }
    }
    Ok(())
}

pub(super) fn reach_clauses(protocols: &[&str], dns: &str) -> Vec<ConditionClause> {
    protocols
        .iter()
        .map(|proto| ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "$guest".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), (*proto).into()),
                ("dns".into(), dns.into()),
            ]),
        })
        .collect()
}

/// Runs a guest-side connectivity check for each requested service via [`GuestRunner`].
pub(super) async fn verify_from_guest(
    guest: &str,
    services: &[ServiceTarget],
    runner: &dyn GuestRunner,
) -> Result<Vec<VerifyRow>, ProviderError> {
    let mut rows = Vec::with_capacity(services.len());
    for svc in services {
        let probe = format!(
            "getent hosts {host} >/dev/null 2>&1 || true; exec 3<>/dev/tcp/{host}/{port} 2>/dev/null || nc -z -w 3 {host} {port} 2>/dev/null || true",
            host = svc.host,
            port = svc.port
        );
        let out = runner
            .run_in_guest(guest, &["sh".into(), "-c".into(), probe])
            .await?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let evidence = if out.succeeded() {
            format!(
                "guest probe reached {}:{} ({})",
                svc.host, svc.port, svc.protocol
            )
        } else if stderr.is_empty() {
            format!(
                "guest probe exited {} for {}:{}",
                out.status, svc.host, svc.port
            )
        } else {
            stderr
        };
        rows.push(VerifyRow {
            service: svc.service.clone(),
            protocol: svc.protocol.clone(),
            dns: svc.dns.clone(),
            holds: out.succeeded(),
            evidence,
        });
    }
    Ok(rows)
}

#[derive(Debug, Default)]
pub(super) struct OwnedLedger {
    entries: Mutex<Vec<OwnedResource>>,
}

impl OwnedLedger {
    pub(super) fn with_seeded(resources: Vec<OwnedResource>) -> Self {
        Self {
            entries: Mutex::new(resources),
        }
    }

    pub(super) fn all(&self) -> Vec<OwnedResource> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub(super) fn by_attempt(&self, attempt_key: &str) -> Vec<OwnedResource> {
        self.entries
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|r| r.owner_attempt == attempt_key)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn insert_if_absent(
        &self,
        attempt_key: &str,
        make: impl FnOnce() -> Vec<OwnedResource>,
    ) -> Vec<OwnedResource> {
        let Ok(mut guard) = self.entries.lock() else {
            return Vec::new();
        };
        let existing: Vec<OwnedResource> = guard
            .iter()
            .filter(|r| r.owner_attempt == attempt_key)
            .cloned()
            .collect();
        if !existing.is_empty() {
            return existing;
        }
        let created = make();
        guard.extend(created.clone());
        created
    }

    pub(super) fn remove_attempt(&self, attempt_key: &str) -> Vec<OwnedResource> {
        let Ok(mut guard) = self.entries.lock() else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        guard.retain(|r| {
            if r.owner_attempt == attempt_key {
                removed.push(r.clone());
                false
            } else {
                true
            }
        });
        removed
    }
}
