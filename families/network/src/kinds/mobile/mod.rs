//! Mobile ADB reverse-tunnel network path kind (`mobile-adb-reverse`).
//!
//! Binds requested TCP/HTTP/HTTPS service ports from an Android emulator guest through
//! `sw-android-emu.sh` (`route-add`, `route-remove`, `liveness`) and `sw-emu-bridge` relays.
//! Every binding is tied to an explicit emulator `boot_id` and `attempt_key`, so `verify`
//! catches blocked/conflicted/missing routes and boot changes even when `liveness` exits `0`,
//! and `release` revokes only the caller's owned routes (aborting live HTTP/1.1 keep-alive
//! streams through `sw-emu-bridge`).

mod lock;
mod verify;
mod wire;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_hardening;

use std::collections::{BTreeMap, BTreeSet};

use sw_bundle::network_role::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkVerb, NetworkVerifyRequest, OwnedResource, VerifyRow,
};
use sw_compute::ProviderError;
use sw_conditions::{Carries, ConditionClause, DEFAULT_SCOPE, EXEC_V1, Offer};
use sw_kernel_types::ProviderClass;

use self::lock::GuestLocks;
use self::wire::{
    AddStepError, MobileRouteDetail, RouteReport, failed, format_blocked_reason,
    order_resources_by_services, output_stderr, parse_route_detail, refusal,
    remove_route_confirmed, resource_matches_guest, rollback_routes, unconfirmed_resource,
    validate_attempt_key, validate_boot_id, validate_establish_services,
};
use super::{OwnedLedger, check_carries, reach_clauses};

/// `mobile-adb-reverse`: ADB reverse bindings backed by `sw-android-emu.sh` and `sw-emu-bridge`.
///
/// Trait boundary: `NetworkKind::inspect` and `NetworkKind::lookup` take no `GuestRunner` in the
/// trait signature (matching `SshForwardKind` and `TailscaleGuestKind`), so they return the
/// authoritative `OwnedLedger` state. Live guest reconciliation runs during `verify`, `establish`,
/// and `release`, which serialise per guest via `GuestLocks`.
#[derive(Debug)]
pub struct MobileBindingKind {
    pub instance: String,
    pub scope: String,
    pub helper: String,
    pub boot_id: String,
    ledger: OwnedLedger,
    guest_locks: GuestLocks,
}

impl MobileBindingKind {
    /// Default path to the guest emulator helper script inside the host/VM running Android.
    pub const DEFAULT_HELPER: &'static str = "/usr/local/bin/sw-android-emu.sh";

    pub fn new(instance: impl Into<String>, boot_id: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            helper: Self::DEFAULT_HELPER.into(),
            boot_id: boot_id.into(),
            ledger: OwnedLedger::default(),
            guest_locks: GuestLocks::default(),
        }
    }

    pub fn with_helper(mut self, helper: impl Into<String>) -> Self {
        self.helper = helper.into();
        self
    }

    pub fn with_seeded(
        instance: impl Into<String>,
        boot_id: impl Into<String>,
        seeded: Vec<OwnedResource>,
    ) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            helper: Self::DEFAULT_HELPER.into(),
            boot_id: boot_id.into(),
            ledger: OwnedLedger::with_seeded(seeded),
            guest_locks: GuestLocks::default(),
        }
    }

    fn carries() -> Carries {
        Carries {
            protocols: vec!["tcp".into(), "http".into(), "https".into()],
            dns: vec!["private".into()],
        }
    }
}

impl NetworkKind for MobileBindingKind {
    const NAME: &'static str = "mobile-adb-reverse";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let carries = Self::carries();
        let uses = vec!["adb".into(), "sw-emu-bridge".into()];
        let owns = vec!["adb-reverse".into(), "bridge-relay".into()];
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: uses.clone(),
            carries: carries.clone(),
            owns: owns.clone(),
            offers: vec![Offer {
                offer: "mobile-adb-reverse.work-access.v1".into(),
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses,
                inputs: BTreeMap::from([
                    ("guest".into(), "machine".into()),
                    ("services".into(), "service[]".into()),
                ]),
                requires: vec![ConditionClause {
                    condition_type: EXEC_V1.into(),
                    arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
                }],
                establishes: reach_clauses(&["tcp", "http", "https"], "private"),
                carries,
                owns,
                touches_unowned: Vec::new(),
                effects: vec!["establish".into(), "verify".into(), "release".into()],
            }],
        }
    }

    async fn inspect(&self, guest: &str) -> Result<Vec<OwnedResource>, ProviderError> {
        Ok(self
            .ledger
            .all()
            .into_iter()
            .filter(|r| resource_matches_guest(r, guest))
            .collect())
    }

    async fn establish(
        &self,
        attempt_key: &str,
        request: &NetworkEstablishRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        check_carries(&Self::carries(), &request.services)?;
        validate_attempt_key(attempt_key)?;
        validate_boot_id(&self.boot_id)?;
        validate_establish_services(&request.services)?;

        let _guest_guard = self.guest_locks.lock(&request.guest).await;

        let requested_ports: BTreeSet<u16> = request.services.iter().map(|s| s.port).collect();
        let existing: Vec<OwnedResource> = self
            .ledger
            .by_attempt(attempt_key)
            .into_iter()
            .filter(|r| resource_matches_guest(r, &request.guest))
            .collect();

        let mut existing_by_port: BTreeMap<u16, OwnedResource> = BTreeMap::new();
        for res in &existing {
            let detail = parse_route_detail(res).ok_or_else(|| {
                refusal(format!(
                    "incompatible retry for attempt {attempt_key:?}: existing resource {} has unreadable metadata",
                    res.id
                ))
            })?;
            if detail.unconfirmed {
                return Err(failed(format!(
                    "unconfirmed route tcp:{} for attempt {attempt_key:?} requires release or verify reconciliation before retry",
                    detail.remote_port
                )));
            }
            if detail.boot_id != self.boot_id {
                return Err(refusal(format!(
                    "incompatible retry for attempt {attempt_key:?}: existing route tcp:{} has boot_id {}, requested {}",
                    detail.remote_port, detail.boot_id, self.boot_id
                )));
            }
            if !requested_ports.contains(&detail.remote_port) {
                return Err(refusal(format!(
                    "incompatible retry for attempt {attempt_key:?}: existing route tcp:{} is absent from requested port set",
                    detail.remote_port
                )));
            }
            existing_by_port.insert(detail.remote_port, res.clone());
        }

        if !existing.is_empty() && existing_by_port.len() == requested_ports.len() {
            return Ok(order_resources_by_services(
                &request.services,
                &existing_by_port,
            ));
        }

        let mut added_this_call: Vec<(u16, OwnedResource)> = Vec::new();
        for svc in &request.services {
            if existing_by_port.contains_key(&svc.port) {
                continue;
            }
            let port_str = svc.port.to_string();
            let argv = vec![
                self.helper.clone(),
                "route-add".into(),
                port_str.clone(),
                port_str,
                self.boot_id.clone(),
                attempt_key.to_owned(),
            ];
            let step_result: Result<OwnedResource, AddStepError> = async {
                let out = guest
                    .run_in_guest(&request.guest, &argv)
                    .await
                    .map_err(AddStepError::Clean)?;
                if !out.succeeded() {
                    let stderr = output_stderr(&out.stderr);
                    return Err(AddStepError::Clean(failed(format!(
                        "route-add for tcp:{} exited {}: {stderr}",
                        svc.port, out.status
                    ))));
                }
                let report: RouteReport = serde_json::from_slice(&out.stdout).map_err(|e| {
                    AddStepError::InvalidJsonAfterExitZero(failed(format!(
                        "invalid route-add JSON for tcp:{}: {e}",
                        svc.port
                    )))
                })?;
                if report.boot_id != self.boot_id {
                    return Err(AddStepError::Clean(failed(format!(
                        "route-add boot_id mismatch for tcp:{}: expected {}, got {}",
                        svc.port, self.boot_id, report.boot_id
                    ))));
                }
                let entry = report
                    .routes
                    .iter()
                    .find(|r| r.remote_port == svc.port)
                    .ok_or_else(|| {
                        AddStepError::Clean(failed(format!(
                            "route-add response omitted remote_port {}",
                            svc.port
                        )))
                    })?;
                if entry.remote_port != svc.port || entry.local_port != svc.port {
                    let mismatch_err = failed(format!(
                        "route-add port mismatch for tcp:{}: got remote={} local={}",
                        svc.port, entry.remote_port, entry.local_port
                    ));
                    return Err(
                        if entry.active && !entry.owner.as_deref().is_some_and(|o| o != attempt_key)
                        {
                            AddStepError::InvalidJsonAfterExitZero(mismatch_err)
                        } else {
                            AddStepError::Clean(mismatch_err)
                        },
                    );
                }
                if !entry.active || entry.status != "ok" {
                    return Err(AddStepError::Clean(failed(format_blocked_reason(
                        svc.port, entry,
                    ))));
                }
                if entry.boot_id.as_deref().is_some_and(|b| b != self.boot_id) {
                    return Err(AddStepError::Clean(failed(format!(
                        "route-add entry boot_id mismatch for tcp:{}: expected {}",
                        svc.port, self.boot_id
                    ))));
                }
                if entry.owner.as_deref().is_some_and(|o| o != attempt_key) {
                    return Err(AddStepError::Clean(failed(format!(
                        "route-add owner mismatch for tcp:{}: expected {attempt_key}",
                        svc.port
                    ))));
                }
                let relay_suffix = entry
                    .relay_port
                    .map_or_else(|| "direct".to_owned(), |rp| rp.to_string());
                let detail = MobileRouteDetail {
                    guest: request.guest.clone(),
                    service: svc.service.clone(),
                    remote_port: svc.port,
                    local_port: svc.port,
                    relay_port: entry.relay_port,
                    boot_id: report.boot_id,
                    aborted_streams: None,
                    unconfirmed: false,
                };
                let detail_json = serde_json::to_string(&detail).map_err(|e| {
                    AddStepError::Clean(failed(format!(
                        "failed to encode route metadata for tcp:{}: {e}",
                        svc.port
                    )))
                })?;
                Ok(OwnedResource {
                    id: format!("{}:{}:{relay_suffix}", request.guest, svc.port),
                    kind: "adb-reverse".into(),
                    owner_attempt: attempt_key.to_owned(),
                    detail: Some(detail_json),
                })
            }
            .await;

            match step_result {
                Ok(resource) => {
                    self.ledger.extend(vec![resource.clone()]);
                    existing_by_port.insert(svc.port, resource.clone());
                    added_this_call.push((svc.port, resource));
                }
                Err(step_err) => {
                    let mut notes = Vec::new();
                    if matches!(step_err, AddStepError::InvalidJsonAfterExitZero(_)) {
                        // Record uncertainty BEFORE awaiting cleanup so cancellation mid-cleanup
                        // never drops a potentially live route from the ledger.
                        let unconf =
                            unconfirmed_resource(&request.guest, svc, &self.boot_id, attempt_key)?;
                        let unconf_id = unconf.id.clone();
                        self.ledger.extend(vec![unconf]);
                        match remove_route_confirmed(
                            &self.helper,
                            &request.guest,
                            svc.port,
                            &self.boot_id,
                            guest,
                        )
                        .await
                        {
                            Ok(_) => {
                                self.ledger.remove_where(|r| {
                                    r.owner_attempt == attempt_key && r.id == unconf_id
                                });
                            }
                            Err(cleanup_err) => {
                                notes.push(format!(
                                    "cleanup after uncertain route-add failed: {cleanup_err} (retained unconfirmed {unconf_id} in ledger)"
                                ));
                            }
                        }
                    }
                    let err = step_err.into_error();
                    if !added_this_call.is_empty() {
                        let rb_errs = rollback_routes(
                            &self.helper,
                            &request.guest,
                            &self.boot_id,
                            attempt_key,
                            &added_this_call,
                            &self.ledger,
                            guest,
                        )
                        .await;
                        if !rb_errs.is_empty() {
                            notes.push(format!("rollback errors: {}", rb_errs.join("; ")));
                        }
                    }
                    if notes.is_empty() {
                        return Err(err);
                    }
                    return Err(failed(format!("{err}; {}", notes.join("; "))));
                }
            }
        }

        Ok(order_resources_by_services(
            &request.services,
            &existing_by_port,
        ))
    }

    async fn verify(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<VerifyRow>, ProviderError> {
        self.verify_inner(request, guest).await
    }

    async fn release(
        &self,
        attempt_key: &str,
        request: &NetworkReleaseRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        validate_attempt_key(attempt_key)?;

        let _guest_guard = self.guest_locks.lock(&request.guest).await;

        let owned: Vec<OwnedResource> = self
            .ledger
            .by_attempt(attempt_key)
            .into_iter()
            .filter(|r| resource_matches_guest(r, &request.guest))
            .collect();
        if owned.is_empty() {
            return Ok(Vec::new());
        }

        let mut released = Vec::new();
        let mut failures = Vec::new();

        for mut resource in owned {
            let Some(mut detail) = parse_route_detail(&resource) else {
                failures.push(format!(
                    "resource {} has unreadable route metadata; keeping in ledger",
                    resource.id
                ));
                continue;
            };
            let boot_id = if detail.boot_id.is_empty() {
                self.boot_id.clone()
            } else {
                detail.boot_id.clone()
            };
            if let Err(err) = validate_boot_id(&boot_id) {
                failures.push(format!("resource {}: {err}", resource.id));
                continue;
            }
            let aborted_streams = match remove_route_confirmed(
                &self.helper,
                &request.guest,
                detail.remote_port,
                &boot_id,
                guest,
            )
            .await
            {
                Ok(aborted) => aborted,
                Err(err) => {
                    failures.push(err);
                    continue;
                }
            };

            let removed_id = resource.id.clone();
            self.ledger
                .remove_where(|r| r.owner_attempt == attempt_key && r.id == removed_id);
            detail.aborted_streams = aborted_streams;
            detail.unconfirmed = false;
            if let Ok(encoded) = serde_json::to_string(&detail) {
                resource.detail = Some(encoded);
            }
            released.push(resource);
        }

        if !failures.is_empty() {
            return Err(failed(format!(
                "release incomplete; unconfirmed routes retained in ledger: {}",
                failures.join("; ")
            )));
        }

        Ok(released)
    }

    async fn lookup(
        &self,
        attempt_key: &str,
        guest: &str,
    ) -> Result<NetworkLookupResult, ProviderError> {
        let owned: Vec<OwnedResource> = self
            .ledger
            .by_attempt(attempt_key)
            .into_iter()
            .filter(|r| resource_matches_guest(r, guest))
            .collect();
        if owned.is_empty() {
            Ok(NetworkLookupResult::Absent)
        } else {
            Ok(NetworkLookupResult::Established { resources: owned })
        }
    }
}
