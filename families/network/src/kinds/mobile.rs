//! Mobile ADB reverse-tunnel network path kind (`mobile-adb-reverse`).
//!
//! Binds requested TCP/HTTP/HTTPS service ports from an Android emulator guest through
//! `sw-android-emu.sh` (`route-add`, `route-remove`, `liveness`) and `sw-emu-bridge` relays.
//! Every binding is tied to an explicit emulator `boot_id` and `attempt_key`, so `verify`
//! catches blocked/conflicted/missing routes and boot changes even when `liveness` exits `0`,
//! and `release` revokes only the caller's owned routes (aborting live HTTP/1.1 keep-alive
//! streams through `sw-emu-bridge`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::task::{Context, Poll, Waker};

use serde::{Deserialize, Serialize};
use sw_bundle::network_role::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkVerb, NetworkVerifyRequest, OwnedResource, ServiceTarget,
    VerifyRow,
};
use sw_compute::{ProviderError, ProviderRefusal, reason};
use sw_conditions::{Carries, ConditionClause, DEFAULT_SCOPE, EXEC_V1, Offer};
use sw_kernel_types::ProviderClass;

use super::{OwnedLedger, check_carries, reach_clauses, verify_from_guest};

#[derive(Debug, Default)]
struct GuestLockState {
    next_ticket: u64,
    holder: Option<u64>,
    waiters: VecDeque<(u64, Option<Waker>)>,
}

/// Zero-dependency safe-Rust per-guest FIFO async mutex.
///
/// Each `std::sync::MutexGuard` is dropped before returning `Poll` or waking a waiter,
/// never held across `.await`.
#[derive(Debug, Default)]
struct GuestLocks {
    guests: std::sync::Mutex<BTreeMap<String, Arc<std::sync::Mutex<GuestLockState>>>>,
}

impl GuestLocks {
    fn entry(&self, guest: &str) -> Arc<std::sync::Mutex<GuestLockState>> {
        let mut map = self.guests.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(map.entry(guest.to_owned()).or_default())
    }

    async fn lock(&self, guest: &str) -> GuestLockGuard {
        let state = self.entry(guest);
        GuestLockFuture {
            state,
            ticket: None,
            queued: false,
            acquired: false,
        }
        .await
    }
}

struct GuestLockFuture {
    state: Arc<std::sync::Mutex<GuestLockState>>,
    ticket: Option<u64>,
    queued: bool,
    acquired: bool,
}

impl Future for GuestLockFuture {
    type Output = GuestLockGuard;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut inner = this.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = *this.ticket.get_or_insert_with(|| {
            let assigned = inner.next_ticket;
            inner.next_ticket = inner.next_ticket.wrapping_add(1);
            assigned
        });
        if inner.holder.is_none() {
            let can_acquire = match inner.waiters.front() {
                None => true,
                Some((front, _)) => *front == ticket,
            };
            if can_acquire {
                if this.queued {
                    inner.waiters.pop_front();
                }
                inner.holder = Some(ticket);
                drop(inner);
                this.queued = false;
                this.acquired = true;
                return Poll::Ready(GuestLockGuard {
                    state: Arc::clone(&this.state),
                    ticket,
                });
            }
        }
        if let Some((_, waker)) = inner.waiters.iter_mut().find(|(t, _)| *t == ticket) {
            match waker {
                Some(existing) if existing.will_wake(cx.waker()) => {}
                slot => *slot = Some(cx.waker().clone()),
            }
        } else {
            inner.waiters.push_back((ticket, Some(cx.waker().clone())));
            this.queued = true;
        }
        Poll::Pending
    }
}

impl Drop for GuestLockFuture {
    fn drop(&mut self) {
        if !self.queued || self.acquired {
            return;
        }
        let waker_to_wake = {
            let mut inner = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let pos = inner
                .waiters
                .iter()
                .position(|(t, _)| Some(*t) == self.ticket);
            let was_front = pos == Some(0);
            if let Some(i) = pos {
                inner.waiters.remove(i);
            }
            if was_front && inner.holder.is_none() {
                inner.waiters.front_mut().and_then(|(_, w)| w.take())
            } else {
                None
            }
        };
        if let Some(waker) = waker_to_wake {
            waker.wake();
        }
    }
}

struct GuestLockGuard {
    state: Arc<std::sync::Mutex<GuestLockState>>,
    ticket: u64,
}

impl Drop for GuestLockGuard {
    fn drop(&mut self) {
        let waker_to_wake = {
            let mut inner = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.holder == Some(self.ticket) {
                inner.holder = None;
            }
            inner.waiters.front_mut().and_then(|(_, w)| w.take())
        };
        if let Some(waker) = waker_to_wake {
            waker.wake();
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MobileRouteDetail {
    guest: String,
    service: String,
    remote_port: u16,
    local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_port: Option<u16>,
    boot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aborted_streams: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unconfirmed: bool,
}

#[derive(Debug, Deserialize)]
struct RouteReport {
    #[allow(dead_code)]
    serial: String,
    boot_id: String,
    routes: Vec<RouteEntry>,
}

#[derive(Debug, Deserialize)]
struct RouteEntry {
    remote_port: u16,
    local_port: u16,
    #[serde(default)]
    relay_port: Option<u16>,
    #[serde(default)]
    boot_id: Option<String>,
    #[serde(default)]
    owner: Option<String>,
    active: bool,
    status: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    conflict: Option<String>,
    #[serde(default)]
    aborted_streams: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct LivenessReport {
    #[allow(dead_code)]
    serial: String,
    boot_id: String,
    transport_ok: bool,
    boot_ok: bool,
    #[serde(default)]
    routes: Vec<RouteEntry>,
}

fn refusal(message: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, message.into()).into()
}

fn failed(message: impl Into<String>) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: message.into(),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost")
}

fn validate_loopback_services(services: &[ServiceTarget]) -> Result<(), ProviderError> {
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

fn validate_boot_id(boot_id: &str) -> Result<(), ProviderError> {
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

fn validate_attempt_key(attempt_key: &str) -> Result<(), ProviderError> {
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

fn validate_establish_services(services: &[ServiceTarget]) -> Result<(), ProviderError> {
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

fn parse_route_detail(res: &OwnedResource) -> Option<MobileRouteDetail> {
    res.detail
        .as_deref()
        .and_then(|raw| serde_json::from_str::<MobileRouteDetail>(raw).ok())
}

fn resource_matches_guest(res: &OwnedResource, guest: &str) -> bool {
    if let Some(detail) = parse_route_detail(res) {
        return detail.guest == guest;
    }
    res.id
        .strip_prefix(guest)
        .is_some_and(|rest| rest.starts_with(':'))
}

fn all_rows_false(services: &[ServiceTarget], evidence: &str) -> Vec<VerifyRow> {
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

fn format_blocked_reason(port: u16, entry: &RouteEntry) -> String {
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

fn output_stderr(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr).trim().to_owned()
}

async fn remove_route_confirmed(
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

async fn rollback_routes(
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

enum AddStepError {
    Clean(ProviderError),
    InvalidJsonAfterExitZero(ProviderError),
}

impl AddStepError {
    fn into_error(self) -> ProviderError {
        match self {
            Self::Clean(err) | Self::InvalidJsonAfterExitZero(err) => err,
        }
    }
}

fn unconfirmed_resource(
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

fn order_resources_by_services(
    services: &[ServiceTarget],
    by_port: &BTreeMap<u16, OwnedResource>,
) -> Vec<OwnedResource> {
    services
        .iter()
        .filter_map(|svc| by_port.get(&svc.port).cloned())
        .collect()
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
        check_carries(&Self::carries(), &request.services)?;
        validate_loopback_services(&request.services)?;

        let _guest_guard = self.guest_locks.lock(&request.guest).await;

        if self.boot_id.is_empty() {
            return Ok(all_rows_false(
                &request.services,
                "expected boot_id is not configured",
            ));
        }

        let argv = vec![self.helper.clone(), "liveness".into()];
        let out = guest.run_in_guest(&request.guest, &argv).await?;
        if !out.succeeded() {
            let stderr = output_stderr(&out.stderr);
            let msg = if stderr.is_empty() {
                format!("liveness exited {}", out.status)
            } else {
                format!("liveness exited {}: {stderr}", out.status)
            };
            return Ok(all_rows_false(&request.services, &msg));
        }

        let report: LivenessReport = match serde_json::from_slice(&out.stdout) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Ok(all_rows_false(
                    &request.services,
                    &format!("invalid liveness JSON: {err}"),
                ));
            }
        };

        if !report.transport_ok {
            return Ok(all_rows_false(
                &request.services,
                "liveness reported transport_ok=false",
            ));
        }
        if !report.boot_ok {
            return Ok(all_rows_false(
                &request.services,
                "liveness reported boot_ok=false",
            ));
        }
        if report.boot_id != self.boot_id {
            return Ok(all_rows_false(
                &request.services,
                &format!(
                    "liveness boot_id mismatch: expected {}, got {}",
                    self.boot_id, report.boot_id
                ),
            ));
        }

        let mut rows: Vec<Option<VerifyRow>> = vec![None; request.services.len()];
        let mut ok_indices = Vec::new();
        let mut ok_probe_services = Vec::new();

        for (idx, svc) in request.services.iter().enumerate() {
            let Some(entry) = report.routes.iter().find(|r| r.remote_port == svc.port) else {
                rows[idx] = Some(VerifyRow {
                    service: svc.service.clone(),
                    protocol: svc.protocol.clone(),
                    dns: svc.dns.clone(),
                    holds: false,
                    evidence: format!("route missing for tcp:{} in liveness report", svc.port),
                });
                continue;
            };
            if entry.remote_port != svc.port || entry.local_port != svc.port {
                rows[idx] = Some(VerifyRow {
                    service: svc.service.clone(),
                    protocol: svc.protocol.clone(),
                    dns: svc.dns.clone(),
                    holds: false,
                    evidence: format!(
                        "route tcp:{} port mismatch: expected remote={} local={}, got remote={} local={}",
                        svc.port, svc.port, svc.port, entry.remote_port, entry.local_port
                    ),
                });
                continue;
            }
            if !entry.active || entry.status != "ok" {
                rows[idx] = Some(VerifyRow {
                    service: svc.service.clone(),
                    protocol: svc.protocol.clone(),
                    dns: svc.dns.clone(),
                    holds: false,
                    evidence: format_blocked_reason(svc.port, entry),
                });
                continue;
            }
            match entry.boot_id.as_deref() {
                Some(b) if !b.is_empty() && b == self.boot_id => {}
                Some("") => {
                    rows[idx] = Some(VerifyRow {
                        service: svc.service.clone(),
                        protocol: svc.protocol.clone(),
                        dns: svc.dns.clone(),
                        holds: false,
                        evidence: format!(
                            "route tcp:{} missing boot_id (expected {})",
                            svc.port, self.boot_id
                        ),
                    });
                    continue;
                }
                Some(b) => {
                    rows[idx] = Some(VerifyRow {
                        service: svc.service.clone(),
                        protocol: svc.protocol.clone(),
                        dns: svc.dns.clone(),
                        holds: false,
                        evidence: format!(
                            "route tcp:{} boot_id mismatch: expected {}, got {b}",
                            svc.port, self.boot_id
                        ),
                    });
                    continue;
                }
                None => {
                    rows[idx] = Some(VerifyRow {
                        service: svc.service.clone(),
                        protocol: svc.protocol.clone(),
                        dns: svc.dns.clone(),
                        holds: false,
                        evidence: format!(
                            "route tcp:{} omitted boot_id (expected {})",
                            svc.port, self.boot_id
                        ),
                    });
                    continue;
                }
            }

            let observed_relay = entry.relay_port;
            let observed_owner = entry.owner.as_deref();
            self.ledger.update_where(|res| {
                let Some(mut detail) = parse_route_detail(res) else {
                    return false;
                };
                if detail.guest != request.guest
                    || detail.remote_port != svc.port
                    || detail.boot_id != self.boot_id
                {
                    return false;
                }
                if observed_owner.is_some_and(|owner| owner != res.owner_attempt) {
                    return false;
                }
                if detail.relay_port == observed_relay && !detail.unconfirmed {
                    return false;
                }
                let relay_suffix =
                    observed_relay.map_or_else(|| "direct".to_owned(), |rp| rp.to_string());
                detail.relay_port = observed_relay;
                detail.unconfirmed = false;
                res.id = format!("{}:{}:{relay_suffix}", request.guest, svc.port);
                if let Ok(encoded) = serde_json::to_string(&detail) {
                    res.detail = Some(encoded);
                }
                true
            });

            ok_indices.push(idx);
            ok_probe_services.push(ServiceTarget {
                service: svc.service.clone(),
                host: "127.0.0.1".into(),
                port: svc.port,
                protocol: svc.protocol.clone(),
                dns: svc.dns.clone(),
            });
        }

        if !ok_probe_services.is_empty() {
            let probe_rows = verify_from_guest(&request.guest, &ok_probe_services, guest).await?;
            for (idx, mut probe_row) in ok_indices.into_iter().zip(probe_rows) {
                let port = request.services[idx].port;
                probe_row.evidence = format!(
                    "liveness checked Android reverse binding + relay for tcp:{port} (boot_id={}); guest probe checked sandbox loopback target: {}",
                    self.boot_id, probe_row.evidence
                );
                rows[idx] = Some(probe_row);
            }
        }

        Ok(rows.into_iter().flatten().collect())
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use serde_json::json;
    use sw_bundle::network_role::{
        GuestRunner, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
        NetworkReleaseRequest, NetworkVerifyRequest, ServiceTarget, validate_network_describe,
    };
    use sw_compute::{ProviderError, RunOutput};
    use sw_kernel_types::EffectFuture;

    use super::{MobileBindingKind, MobileRouteDetail};

    const BOOT_ID: &str = "boot-uuid-1234";
    const DEFAULT_HELPER: &str = MobileBindingKind::DEFAULT_HELPER;

    #[derive(Debug, Default)]
    struct MockRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        replies: Mutex<VecDeque<Result<RunOutput, ProviderError>>>,
    }

    impl MockRunner {
        fn with_replies(replies: Vec<Result<RunOutput, ProviderError>>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                replies: Mutex::new(VecDeque::from(replies)),
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().expect("calls lock").clone()
        }
    }

    impl GuestRunner for MockRunner {
        fn run_in_guest<'a>(
            &'a self,
            guest: &'a str,
            argv: &'a [String],
        ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
            self.calls
                .lock()
                .expect("calls lock")
                .push((guest.to_owned(), argv.to_vec()));
            let reply = self
                .replies
                .lock()
                .expect("replies lock")
                .pop_front()
                .unwrap_or_else(|| {
                    Ok(RunOutput {
                        status: 1,
                        stdout: Vec::new(),
                        stderr: b"unexpected guest call".to_vec(),
                        truncated: false,
                    })
                });
            Box::pin(async move { reply })
        }
    }

    fn ok_json(val: serde_json::Value) -> Result<RunOutput, ProviderError> {
        Ok(RunOutput {
            status: 0,
            stdout: serde_json::to_vec(&val).expect("serialize mock json"),
            stderr: Vec::new(),
            truncated: false,
        })
    }

    fn err_exit(status: i32, stderr: &str) -> Result<RunOutput, ProviderError> {
        Ok(RunOutput {
            status,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            truncated: false,
        })
    }

    fn svc(service: &str, port: u16, protocol: &str) -> ServiceTarget {
        ServiceTarget {
            service: service.into(),
            host: "127.0.0.1".into(),
            port,
            protocol: protocol.into(),
            dns: "private".into(),
        }
    }

    fn route_add_reply(
        boot_id: &str,
        remote_port: u16,
        relay_port: Option<u16>,
        owner: &str,
    ) -> Result<RunOutput, ProviderError> {
        let mut route = json!({
            "remote_port": remote_port,
            "local_port": remote_port,
            "boot_id": boot_id,
            "owner": owner,
            "updated_at": "2026-12-27T00:00:00Z",
            "active": true,
            "status": "ok"
        });
        if let Some(rp) = relay_port {
            route["relay_port"] = json!(rp);
        }
        ok_json(json!({
            "serial": "emulator-5554",
            "boot_id": boot_id,
            "routes": [route]
        }))
    }

    fn route_remove_reply(
        boot_id: &str,
        remote_port: u16,
        relay_port: Option<u16>,
        aborted_streams: Option<u64>,
    ) -> Result<RunOutput, ProviderError> {
        let mut route = json!({
            "remote_port": remote_port,
            "local_port": remote_port,
            "boot_id": boot_id,
            "owner": "att-1",
            "updated_at": "2026-12-27T00:00:00Z",
            "active": false,
            "status": "removed"
        });
        if let Some(rp) = relay_port {
            route["relay_port"] = json!(rp);
        }
        if let Some(aborted) = aborted_streams {
            route["aborted_streams"] = json!(aborted);
        }
        ok_json(json!({
            "serial": "emulator-5554",
            "boot_id": boot_id,
            "routes": [route]
        }))
    }

    #[test]
    fn describe_validates_cleanly() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let desc = kind.describe();
        validate_network_describe(&desc).expect("valid mobile-adb-reverse describe");
        assert_eq!(desc.kind, "mobile-adb-reverse");
        assert_eq!(desc.uses, vec!["adb", "sw-emu-bridge"]);
        assert_eq!(desc.owns, vec!["adb-reverse", "bridge-relay"]);
        assert_eq!(desc.carries.protocols, vec!["tcp", "http", "https"]);
        assert_eq!(desc.carries.dns, vec!["private"]);
        assert_eq!(desc.offers.len(), 1);
        assert_eq!(desc.offers[0].offer, "mobile-adb-reverse.work-access.v1");
    }

    #[tokio::test]
    async fn establish_lookup_verify_release_lifecycle_preserves_other_owner() {
        let other_detail = serde_json::to_string(&MobileRouteDetail {
            guest: "emu-guest".into(),
            service: "other-svc".into(),
            remote_port: 9090,
            local_port: 9090,
            relay_port: Some(41000),
            boot_id: BOOT_ID.into(),
            aborted_streams: None,
            unconfirmed: false,
        })
        .expect("detail json");
        let other_res = sw_bundle::network_role::OwnedResource {
            id: "emu-guest:9090:41000".into(),
            kind: "adb-reverse".into(),
            owner_attempt: "att-other".into(),
            detail: Some(other_detail),
        };
        let kind = MobileBindingKind::with_seeded("mob-1", BOOT_ID, vec![other_res.clone()]);

        let services = vec![svc("metro", 8081, "http"), svc("api", 8443, "https")];
        let est_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: services.clone(),
            gateway: None,
        };
        let runner = MockRunner::with_replies(vec![
            route_add_reply(BOOT_ID, 8081, Some(40001), "att-1"),
            route_add_reply(BOOT_ID, 8443, None, "att-1"),
            // liveness reply
            ok_json(json!({
                "serial": "emulator-5554",
                "boot_id": BOOT_ID,
                "transport_ok": true,
                "boot_ok": true,
                "routes": [
                    {"remote_port": 8081, "local_port": 8081, "relay_port": 40001, "boot_id": BOOT_ID, "owner": "att-1", "active": true, "status": "ok"},
                    {"remote_port": 8443, "local_port": 8443, "boot_id": BOOT_ID, "owner": "att-1", "active": true, "status": "ok"}
                ]
            })),
            // verify_from_guest probes (2 ok services)
            ok_json(json!({"ok": true})),
            ok_json(json!({"ok": true})),
            // release replies
            route_remove_reply(BOOT_ID, 8081, Some(40001), Some(3)),
            route_remove_reply(BOOT_ID, 8443, None, None),
        ]);

        let created = kind
            .establish("att-1", &est_req, &runner)
            .await
            .expect("establish");
        assert_eq!(created.len(), 2);
        assert_eq!(created[0].id, "emu-guest:8081:40001");
        assert_eq!(created[1].id, "emu-guest:8443:direct");

        // Idempotent second establish does not invoke guest runner again.
        let again = kind
            .establish("att-1", &est_req, &runner)
            .await
            .expect("idempotent establish");
        assert_eq!(again, created);

        match kind.lookup("att-1", "emu-guest").await.expect("lookup") {
            NetworkLookupResult::Established { resources } => assert_eq!(resources, created),
            other => panic!("expected Established, got {other:?}"),
        }

        let verify_req = NetworkVerifyRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services,
        };
        let rows = kind.verify(&verify_req, &runner).await.expect("verify");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.holds), "expected all ok: {rows:?}");

        let rel_req = NetworkReleaseRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
        };
        let released = kind
            .release("att-1", &rel_req, &runner)
            .await
            .expect("release");
        assert_eq!(released.len(), 2);
        let d0: MobileRouteDetail =
            serde_json::from_str(released[0].detail.as_deref().expect("detail"))
                .expect("parse detail");
        assert_eq!(d0.aborted_streams, Some(3));

        // Other owner's resource remains untouched.
        let remaining = kind.inspect("emu-guest").await.expect("inspect");
        assert_eq!(remaining, vec![other_res]);
        assert!(matches!(
            kind.lookup("att-1", "emu-guest").await.expect("lookup"),
            NetworkLookupResult::Absent
        ));

        let calls = runner.calls();
        assert_eq!(
            calls[0].1,
            vec![
                DEFAULT_HELPER,
                "route-add",
                "8081",
                "8081",
                BOOT_ID,
                "att-1"
            ]
        );
        assert_eq!(
            calls[1].1,
            vec![
                DEFAULT_HELPER,
                "route-add",
                "8443",
                "8443",
                BOOT_ID,
                "att-1"
            ]
        );
        assert_eq!(calls[2].1, vec![DEFAULT_HELPER, "liveness"]);
        assert_eq!(
            calls[5].1,
            vec![DEFAULT_HELPER, "route-remove", "8081", BOOT_ID]
        );
        assert_eq!(
            calls[6].1,
            vec![DEFAULT_HELPER, "route-remove", "8443", BOOT_ID]
        );
    }

    #[tokio::test]
    async fn verify_fails_closed_when_liveness_exits_zero_with_blocked_routes_or_bad_boot() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let req = NetworkVerifyRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![
                svc("conflict-svc", 8081, "http"),
                svc("relay-svc", 8082, "tcp"),
                svc("bridge-svc", 8083, "tcp"),
                svc("missing-svc", 8084, "https"),
            ],
        };

        let runner = MockRunner::with_replies(vec![
            ok_json(json!({
                "serial": "emulator-5554",
                "boot_id": BOOT_ID,
                "transport_ok": true,
                "boot_ok": true,
                "routes": [
                    {
                        "remote_port": 8081,
                        "local_port": 8081,
                        "active": false,
                        "status": "blocked",
                        "reason": "tcp:8081 maps to tcp:9999",
                        "conflict": "tcp:8081 maps to tcp:9999"
                    },
                    {
                        "remote_port": 8082,
                        "local_port": 8082,
                        "relay_port": 40002,
                        "active": false,
                        "status": "blocked",
                        "reason": "relay missing"
                    },
                    {
                        "remote_port": 8083,
                        "local_port": 8083,
                        "relay_port": 40003,
                        "active": false,
                        "status": "blocked",
                        "reason": "bridge unavailable"
                    }
                ]
            })),
            // Mismatched boot_id
            ok_json(json!({
                "serial": "emulator-5554",
                "boot_id": "boot-other",
                "transport_ok": true,
                "boot_ok": true,
                "routes": [
                    {"remote_port": 8081, "local_port": 8081, "active": true, "status": "ok"}
                ]
            })),
        ]);

        let rows = kind.verify(&req, &runner).await.expect("verify blocked");
        assert!(
            rows.iter().all(|r| !r.holds),
            "must not false-pass: {rows:?}"
        );
        assert!(rows[0].evidence.contains("tcp:8081 maps to tcp:9999"));
        assert!(rows[1].evidence.contains("relay missing"));
        assert!(rows[2].evidence.contains("bridge unavailable"));
        assert!(rows[3].evidence.contains("route missing"));

        let boot_rows = kind.verify(&req, &runner).await.expect("verify bad boot");
        assert!(boot_rows.iter().all(|r| !r.holds));
        assert!(boot_rows[0].evidence.contains("boot_id mismatch"));
    }

    #[tokio::test]
    async fn establish_partial_failure_rolls_back_first_route_and_leaves_no_ledger_entry() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("first", 8081, "http"), svc("second", 8082, "https")],
            gateway: None,
        };
        let runner = MockRunner::with_replies(vec![
            route_add_reply(BOOT_ID, 8081, Some(40001), "att-fail"),
            err_exit(
                1,
                "sw-android-emu: route conflict: tcp:8082 already maps to tcp:9000",
            ),
            // Rollback route-remove for 8081
            route_remove_reply(BOOT_ID, 8081, Some(40001), Some(0)),
        ]);

        let err = kind
            .establish("att-fail", &req, &runner)
            .await
            .expect_err("partial failure must err");
        assert!(err.to_string().contains("tcp:8082"));

        assert!(kind.inspect("emu-guest").await.expect("inspect").is_empty());
        assert!(matches!(
            kind.lookup("att-fail", "emu-guest").await.expect("lookup"),
            NetworkLookupResult::Absent
        ));

        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[2].1,
            vec![DEFAULT_HELPER, "route-remove", "8081", BOOT_ID]
        );
    }

    #[tokio::test]
    async fn release_failure_keeps_unconfirmed_resource_in_ledger() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let est_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("metro", 8081, "http")],
            gateway: None,
        };
        let runner = MockRunner::with_replies(vec![
            route_add_reply(BOOT_ID, 8081, Some(40001), "att-keep"),
            err_exit(
                1,
                "sw-android-emu: failed to revoke bridge relay for tcp:8081",
            ),
        ]);

        let created = kind
            .establish("att-keep", &est_req, &runner)
            .await
            .expect("establish");
        assert_eq!(created.len(), 1);

        let rel_req = NetworkReleaseRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
        };
        let err = kind
            .release("att-keep", &rel_req, &runner)
            .await
            .expect_err("release failure must err");
        assert!(err.to_string().contains("unconfirmed routes retained"));

        match kind.lookup("att-keep", "emu-guest").await.expect("lookup") {
            NetworkLookupResult::Established { resources } => assert_eq!(resources, created),
            other => panic!("expected resource kept in ledger, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn refuses_udp_and_invalid_inputs() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let runner = MockRunner::default();

        let udp_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("dns", 53, "udp")],
            gateway: None,
        };
        assert!(kind.establish("att-1", &udp_req, &runner).await.is_err());
        assert!(
            kind.verify(
                &NetworkVerifyRequest {
                    guest: "emu-guest".into(),
                    scope: "default".into(),
                    services: vec![svc("dns", 53, "udp")],
                },
                &runner
            )
            .await
            .is_err()
        );

        let dup_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("a", 8081, "http"), svc("b", 8081, "tcp")],
            gateway: None,
        };
        assert!(kind.establish("att-1", &dup_req, &runner).await.is_err());

        let zero_port_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("a", 0, "tcp")],
            gateway: None,
        };
        assert!(
            kind.establish("att-1", &zero_port_req, &runner)
                .await
                .is_err()
        );

        let no_boot = MobileBindingKind::new("mob-1", "");
        let ok_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("a", 8081, "http")],
            gateway: None,
        };
        assert!(no_boot.establish("att-1", &ok_req, &runner).await.is_err());

        assert!(
            runner.calls().is_empty(),
            "refusals must run no guest commands"
        );
    }

    #[tokio::test]
    async fn establish_additive_retry_and_incompatible_retry_checks() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let runner = MockRunner::with_replies(vec![
            route_add_reply(BOOT_ID, 8081, Some(40001), "att-retry"),
            route_add_reply(BOOT_ID, 8443, Some(40002), "att-retry"),
        ]);

        let req_one = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("metro", 8081, "http")],
            gateway: None,
        };
        let first = kind
            .establish("att-retry", &req_one, &runner)
            .await
            .expect("first establish");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].id, "emu-guest:8081:40001");

        // Additive retry establishes only missing port 8443 and returns combined set.
        let req_two = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("metro", 8081, "http"), svc("api", 8443, "https")],
            gateway: None,
        };
        let second = kind
            .establish("att-retry", &req_two, &runner)
            .await
            .expect("additive establish");
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].id, "emu-guest:8081:40001");
        assert_eq!(second[1].id, "emu-guest:8443:40002");
        assert_eq!(
            runner.calls().len(),
            2,
            "must not re-add existing port 8081"
        );
        assert_eq!(runner.calls()[1].1[2], "8443");

        // Dropping 8443 from a retry for the same attempt_key fails closed.
        let err = kind
            .establish("att-retry", &req_one, &runner)
            .await
            .expect_err("dropping port must fail closed");
        assert!(matches!(err, sw_compute::ProviderError::Refused(_)));
        assert!(err.to_string().contains("8443"));

        // Different boot_id for the same attempt_key fails closed.
        let wrong_boot_detail = serde_json::to_string(&MobileRouteDetail {
            guest: "emu-guest".into(),
            service: "metro".into(),
            remote_port: 8081,
            local_port: 8081,
            relay_port: Some(40001),
            boot_id: "boot-old".into(),
            aborted_streams: None,
            unconfirmed: false,
        })
        .expect("detail json");
        let seeded_wrong_boot = MobileBindingKind::with_seeded(
            "mob-1",
            BOOT_ID,
            vec![sw_bundle::network_role::OwnedResource {
                id: "emu-guest:8081:40001".into(),
                kind: "adb-reverse".into(),
                owner_attempt: "att-boot".into(),
                detail: Some(wrong_boot_detail),
            }],
        );
        let err = seeded_wrong_boot
            .establish("att-boot", &req_one, &runner)
            .await
            .expect_err("mismatched boot_id must fail closed");
        assert!(matches!(err, sw_compute::ProviderError::Refused(_)));
        assert!(err.to_string().contains("boot_id"));
        assert_eq!(
            runner.calls().len(),
            2,
            "incompatible retries must not invoke guest runner"
        );
    }

    #[tokio::test]
    async fn establish_failed_rollback_retains_surviving_port_for_lookup_and_release() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("first", 8081, "http"), svc("second", 8082, "https")],
            gateway: None,
        };
        let runner = MockRunner::with_replies(vec![
            route_add_reply(BOOT_ID, 8081, Some(40001), "att-rb"),
            err_exit(1, "conflict on 8082"),
            // Rollback for 8081 fails.
            err_exit(1, "adb offline during rollback"),
            // Subsequent explicit release succeeds and confirms removal.
            route_remove_reply(BOOT_ID, 8081, Some(40001), Some(0)),
        ]);

        let err = kind
            .establish("att-rb", &req, &runner)
            .await
            .expect_err("establish must fail");
        assert!(err.to_string().contains("rollback errors"));

        match kind.lookup("att-rb", "emu-guest").await.expect("lookup") {
            NetworkLookupResult::Established { resources } => {
                assert_eq!(resources.len(), 1);
                assert_eq!(resources[0].id, "emu-guest:8081:40001");
            }
            other => panic!("expected surviving route retained in ledger, got {other:?}"),
        }

        let rel_req = NetworkReleaseRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
        };
        let released = kind
            .release("att-rb", &rel_req, &runner)
            .await
            .expect("subsequent release");
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].id, "emu-guest:8081:40001");
        assert!(matches!(
            kind.lookup("att-rb", "emu-guest").await.expect("lookup"),
            NetworkLookupResult::Absent
        ));
    }

    #[tokio::test]
    async fn establish_exit_zero_invalid_json_cleans_up_or_retains_unconfirmed() {
        let req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("metro", 8081, "http")],
            gateway: None,
        };

        // Case 1: cleanup succeeds -> ledger stays clean.
        let kind_clean = MobileBindingKind::new("mob-1", BOOT_ID);
        let runner_clean = MockRunner::with_replies(vec![
            Ok(RunOutput {
                status: 0,
                stdout: b"{truncated".to_vec(),
                stderr: Vec::new(),
                truncated: true,
            }),
            route_remove_reply(BOOT_ID, 8081, None, Some(0)),
        ]);
        let err = kind_clean
            .establish("att-json-ok", &req, &runner_clean)
            .await
            .expect_err("invalid json must fail");
        assert!(err.to_string().contains("invalid route-add JSON"));
        assert!(matches!(
            kind_clean
                .lookup("att-json-ok", "emu-guest")
                .await
                .expect("lookup"),
            NetworkLookupResult::Absent
        ));
        assert_eq!(runner_clean.calls().len(), 2);
        assert_eq!(runner_clean.calls()[1].1[1], "route-remove");

        // Case 2: cleanup fails -> unconfirmed entry retained in ledger until release.
        let kind_keep = MobileBindingKind::new("mob-1", BOOT_ID);
        let runner_keep = MockRunner::with_replies(vec![
            Ok(RunOutput {
                status: 0,
                stdout: b"{truncated".to_vec(),
                stderr: Vec::new(),
                truncated: true,
            }),
            err_exit(1, "cleanup failed"),
            route_remove_reply(BOOT_ID, 8081, None, Some(1)),
        ]);
        let err = kind_keep
            .establish("att-json-keep", &req, &runner_keep)
            .await
            .expect_err("invalid json must fail");
        assert!(err.to_string().contains("unconfirmed"));
        match kind_keep
            .lookup("att-json-keep", "emu-guest")
            .await
            .expect("lookup")
        {
            NetworkLookupResult::Established { resources } => {
                assert_eq!(resources.len(), 1);
                let detail_raw = resources[0].detail.as_deref().expect("detail");
                let detail_val: serde_json::Value =
                    serde_json::from_str(detail_raw).expect("detail json");
                assert_eq!(detail_val["unconfirmed"], json!(true));
            }
            other => panic!("expected unconfirmed resource retained, got {other:?}"),
        }

        let released = kind_keep
            .release(
                "att-json-keep",
                &NetworkReleaseRequest {
                    guest: "emu-guest".into(),
                    scope: "default".into(),
                },
                &runner_keep,
            )
            .await
            .expect("release unconfirmed");
        assert_eq!(released.len(), 1);
        assert!(matches!(
            kind_keep
                .lookup("att-json-keep", "emu-guest")
                .await
                .expect("lookup"),
            NetworkLookupResult::Absent
        ));
    }

    #[derive(Debug, Default)]
    struct YieldingRunner {
        in_flight: std::sync::atomic::AtomicUsize,
        max_in_flight: std::sync::atomic::AtomicUsize,
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl YieldingRunner {
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().expect("calls lock").clone()
        }

        fn max_in_flight(&self) -> usize {
            self.max_in_flight.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl GuestRunner for YieldingRunner {
        fn run_in_guest<'a>(
            &'a self,
            guest: &'a str,
            argv: &'a [String],
        ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
            Box::pin(async move {
                let now = self
                    .in_flight
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1;
                self.max_in_flight
                    .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                self.calls
                    .lock()
                    .expect("calls lock")
                    .push((guest.to_owned(), argv.to_vec()));
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
                self.in_flight
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                let verb = argv.get(1).map(String::as_str).unwrap_or("");
                match verb {
                    "route-add" => {
                        let port: u16 = argv[2].parse().expect("port");
                        let boot_id = &argv[4];
                        let owner = &argv[5];
                        route_add_reply(boot_id, port, Some(40000 + port % 1000), owner)
                    }
                    "route-remove" => {
                        let port: u16 = argv[2].parse().expect("port");
                        let boot_id = &argv[3];
                        route_remove_reply(boot_id, port, Some(40000 + port % 1000), Some(0))
                    }
                    _ => err_exit(1, "unexpected verb"),
                }
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_establish_and_release_serialize_per_guest() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let runner = YieldingRunner::default();
        let est_req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("metro", 8081, "http"), svc("api", 8443, "https")],
            gateway: None,
        };

        // Concurrent establish + establish for the same attempt and guest.
        let (r1, r2) = tokio::join!(
            kind.establish("att-conc", &est_req, &runner),
            kind.establish("att-conc", &est_req, &runner),
        );
        let res1 = r1.expect("establish 1");
        let res2 = r2.expect("establish 2");
        assert_eq!(res1, res2);
        assert_eq!(runner.max_in_flight(), 1, "per-guest lock must serialize");
        let est_calls = runner.calls();
        assert_eq!(
            est_calls.len(),
            2,
            "second establish must reuse ledger instead of double-adding"
        );
        assert_eq!(
            kind.inspect("emu-guest").await.expect("inspect").len(),
            2,
            "zero duplicate ledger entries allowed"
        );

        // Concurrent establish + release for a fresh attempt on the same guest.
        let runner2 = YieldingRunner::default();
        let est_req2 = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![svc("metro", 8081, "http")],
            gateway: None,
        };
        let rel_req = NetworkReleaseRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
        };
        let (e_res, rel_res) = tokio::join!(
            kind.establish("att-race", &est_req2, &runner2),
            kind.release("att-race", &rel_req, &runner2),
        );
        assert!(e_res.is_ok());
        let released = rel_res.expect("release");
        assert_eq!(runner2.max_in_flight(), 1, "per-guest lock must serialize");

        // Either release ran after establish (0 remaining for att-race) or before establish
        // (1 remaining for att-race), never duplicated or corrupted.
        match kind.lookup("att-race", "emu-guest").await.expect("lookup") {
            NetworkLookupResult::Absent => assert_eq!(released.len(), 1),
            NetworkLookupResult::Established { resources } => {
                assert_eq!(resources.len(), 1);
                assert!(released.is_empty());
                let cleanup = kind
                    .release("att-race", &rel_req, &runner2)
                    .await
                    .expect("cleanup release");
                assert_eq!(cleanup.len(), 1);
            }
            NetworkLookupResult::Released => panic!("unexpected Released state"),
        }
        assert!(matches!(
            kind.lookup("att-race", "emu-guest").await.expect("lookup"),
            NetworkLookupResult::Absent
        ));
    }

    #[tokio::test]
    async fn rejects_non_loopback_hosts_in_establish_and_verify() {
        let kind = MobileBindingKind::new("mob-1", BOOT_ID);
        let runner = MockRunner::default();
        let bad_target = ServiceTarget {
            service: "remote-api".into(),
            host: "10.0.0.5".into(),
            port: 8443,
            protocol: "https".into(),
            dns: "private".into(),
        };

        let est_err = kind
            .establish(
                "att-bad-host",
                &NetworkEstablishRequest {
                    guest: "emu-guest".into(),
                    scope: "default".into(),
                    services: vec![bad_target.clone()],
                    gateway: None,
                },
                &runner,
            )
            .await
            .expect_err("establish must reject non-loopback host");
        assert!(matches!(est_err, sw_compute::ProviderError::Refused(_)));

        let ver_err = kind
            .verify(
                &NetworkVerifyRequest {
                    guest: "emu-guest".into(),
                    scope: "default".into(),
                    services: vec![bad_target],
                },
                &runner,
            )
            .await
            .expect_err("verify must reject non-loopback host");
        assert!(matches!(ver_err, sw_compute::ProviderError::Refused(_)));
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn verify_checks_boot_id_presence_local_port_and_reconciles_relay_port() {
        let seeded_detail = serde_json::to_string(&MobileRouteDetail {
            guest: "emu-guest".into(),
            service: "metro".into(),
            remote_port: 8081,
            local_port: 8081,
            relay_port: Some(40001),
            boot_id: BOOT_ID.into(),
            aborted_streams: None,
            unconfirmed: false,
        })
        .expect("detail json");
        let kind = MobileBindingKind::with_seeded(
            "mob-1",
            BOOT_ID,
            vec![sw_bundle::network_role::OwnedResource {
                id: "emu-guest:8081:40001".into(),
                kind: "adb-reverse".into(),
                owner_attempt: "att-1".into(),
                detail: Some(seeded_detail),
            }],
        );
        let runner = MockRunner::with_replies(vec![
            // liveness with omitted boot_id, mismatched local_port, and healthy rotated relay_port
            ok_json(json!({
                "serial": "emulator-5554",
                "boot_id": BOOT_ID,
                "transport_ok": true,
                "boot_ok": true,
                "routes": [
                    {
                        "remote_port": 8081,
                        "local_port": 8081,
                        "relay_port": 41234,
                        "boot_id": BOOT_ID,
                        "owner": "att-1",
                        "active": true,
                        "status": "ok"
                    },
                    {
                        "remote_port": 8082,
                        "local_port": 8082,
                        "active": true,
                        "status": "ok"
                    },
                    {
                        "remote_port": 8083,
                        "local_port": 9999,
                        "boot_id": BOOT_ID,
                        "active": true,
                        "status": "ok"
                    }
                ]
            })),
            // guest probe for healthy 8081 (probed on 127.0.0.1 even when requested host is localhost)
            ok_json(json!({"ok": true})),
        ]);

        let req = NetworkVerifyRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            services: vec![
                ServiceTarget {
                    service: "metro".into(),
                    host: "localhost".into(),
                    port: 8081,
                    protocol: "http".into(),
                    dns: "private".into(),
                },
                svc("no-boot", 8082, "tcp"),
                svc("bad-local", 8083, "tcp"),
            ],
        };

        let rows = kind.verify(&req, &runner).await.expect("verify");
        assert_eq!(rows.len(), 3);
        assert!(rows[0].holds, "healthy route should hold: {:?}", rows[0]);
        assert!(
            rows[0].evidence.contains("Android reverse binding + relay")
                && rows[0].evidence.contains("sandbox loopback target"),
            "unexpected evidence: {}",
            rows[0].evidence
        );
        assert!(!rows[1].holds, "omitted boot_id must fail closed");
        assert!(rows[1].evidence.contains("omitted boot_id"));
        assert!(!rows[2].holds, "local_port mismatch must fail closed");
        assert!(rows[2].evidence.contains("port mismatch"));

        // Verify guest probe targeted 127.0.0.1:8081.
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].1[4], "127.0.0.1");
        assert_eq!(calls[1].1[5], "8081");

        // Verify relay_port reconciliation updated both id and detail.relay_port.
        match kind.lookup("att-1", "emu-guest").await.expect("lookup") {
            NetworkLookupResult::Established { resources } => {
                assert_eq!(resources.len(), 1);
                assert_eq!(resources[0].id, "emu-guest:8081:41234");
                let detail: MobileRouteDetail =
                    serde_json::from_str(resources[0].detail.as_deref().expect("detail"))
                        .expect("detail json");
                assert_eq!(detail.relay_port, Some(41234));
            }
            other => panic!("expected reconciled resource, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unconfirmed_retry_refused_and_ipv6_and_active_port_mismatch_handled() {
        // 1. IPv6 loopback rejected cleanly (mobile-adb-reverse binds 127.0.0.1 only).
        let kind = MobileBindingKind::new("mob-v6", BOOT_ID);
        let runner = MockRunner::with_replies(vec![]);
        let v6_svc = ServiceTarget {
            service: "metro".into(),
            host: "::1".into(),
            port: 8081,
            protocol: "http".into(),
            dns: "private".into(),
        };
        let err = kind
            .establish(
                "att-v6",
                &NetworkEstablishRequest {
                    guest: "emu-guest".into(),
                    scope: "default".into(),
                    gateway: None,
                    services: vec![v6_svc],
                },
                &runner,
            )
            .await
            .expect_err("ipv6 loopback must be refused");
        assert!(matches!(err, ProviderError::Refused(_)), "got {err:?}");

        // 2. Exit-0 active route with wrong local_port is treated as uncertain, cleaned up,
        //    and if cleanup fails, retained unconfirmed AND blocks silent retry.
        let runner2 = MockRunner::with_replies(vec![
            ok_json(json!({
                "serial": "emulator-5554",
                "boot_id": BOOT_ID,
                "routes": [{
                    "remote_port": 8081,
                    "local_port": 9999,
                    "boot_id": BOOT_ID,
                    "owner": "att-bad",
                    "active": true,
                    "status": "ok"
                }]
            })),
            err_exit(1, "cleanup failed"),
        ]);
        let req = NetworkEstablishRequest {
            guest: "emu-guest".into(),
            scope: "default".into(),
            gateway: None,
            services: vec![svc("metro", 8081, "http")],
        };
        let err = kind
            .establish("att-bad", &req, &runner2)
            .await
            .expect_err("active port mismatch must fail");
        assert!(
            format!("{err}").contains("retained unconfirmed"),
            "expected unconfirmed retention note, got {err}"
        );
        // Retry on the same attempt_key must NOT silently treat the unconfirmed route as ok.
        let retry_err = kind
            .establish("att-bad", &req, &MockRunner::with_replies(vec![]))
            .await
            .expect_err("retry on unconfirmed route must fail");
        assert!(
            format!("{retry_err}").contains("unconfirmed route"),
            "expected unconfirmed retry refusal, got {retry_err}"
        );
    }
}
