//! The `providers` View (`ProviderRow`): this daemon's provider instances with kind,
//! configuration Generation, capability versions, constraints, health, capacity, cost and
//! live economics, plus Wave 1b zero-churn canonical hashing (excluding `observed_at`),
//! quota-change piggyback follow-ups, and untracked/auth alerting.

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::CoreError;
use sw_compute::{
    Constraints, Cost, DataLocality, Economics, HostPressure, Instance, ProviderEconomics,
};
use sw_kernel_types::schedule::UNCHANGED_KEY;
use sw_kernel_types::{Coverage, CoverageStatus, EffectCall, Freshness, ViewPage, ViewRequest};
use sw_verb::{Described, NoArguments, Plain, Provider, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::failure::ComputeFailure;
use crate::placement::Ledger;
use crate::providers_freshness::{
    InstanceSample, ObserveOutput, PriorMachinesSnapshot, reconcile_samples,
};

pub use crate::providers_freshness::{
    ProviderAlert, ProviderFreshnessTracker, QuotaMismatch, canonical_providers_hash, is_auth_error,
};
pub use crate::{PROVIDER_ALERTS_RULE_ID, provider_alerts_rule};

/// An instance's health, as a providers row states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Ok,
    Partial,
    Stale,
    Unavailable,
    Unknown,
    Unchecked,
    Misconfigured,
}

impl Health {
    pub fn as_str(self) -> &'static str {
        match self {
            Health::Ok => "ok",
            Health::Partial => "partial",
            Health::Stale => "stale",
            Health::Unavailable => "unavailable",
            Health::Unknown => "unknown",
            Health::Unchecked => "unchecked",
            Health::Misconfigured => "misconfigured",
        }
    }

    pub fn placeable(self) -> bool {
        matches!(self, Health::Ok | Health::Partial)
    }

    pub fn of(coverage: Option<&Coverage>) -> (Health, Option<String>) {
        let Some(c) = coverage else {
            return (Health::Unknown, Some("No inventory read yet.".into()));
        };
        let health = match (c.status, c.freshness, c.complete) {
            (CoverageStatus::Checked, Freshness::Current, true) => Health::Ok,
            (CoverageStatus::Checked, Freshness::Current, false) => Health::Partial,
            (CoverageStatus::Checked, Freshness::Stale, _) => Health::Stale,
            (CoverageStatus::Checked, Freshness::Unknown, _) => Health::Unknown,
            (CoverageStatus::Unavailable, _, _) => Health::Unavailable,
            (CoverageStatus::Unchecked | CoverageStatus::Unsupported, _, _) => Health::Unchecked,
        };
        (health, c.detail.clone())
    }
}

/// The memory placement may spend on an instance and what admitted placements reserve.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapacity {
    pub memory_mib: u64,
    pub known: bool,
    pub reserved_mib: u64,
    pub generation: u64,
}

fn default_active() -> bool {
    true
}

fn is_active(active: &bool) -> bool {
    *active
}

/// One row of the `providers` View.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRow {
    pub instance: String,
    pub kind: String,
    pub primary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<Constraints>,
    pub health: Health,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub resources: u64,
    pub capacity: ProviderCapacity,
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(openapi): nullable: true, null when unknown
    pub cost: Option<Cost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economics: Option<ProviderEconomics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_locality: Option<DataLocality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pressure: Option<HostPressure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub catalog_only: bool,
    #[serde(default = "default_active", skip_serializing_if = "is_active")]
    pub active: bool,
}

pub(crate) fn configuration(instance: &Instance) -> Option<String> {
    instance.configuration.clone().or_else(|| {
        let text = json!({"instance": instance.id, "kind": instance.kind}).to_string();
        sw_digest::digest::<sw_digest::Payload>(&text)
            .ok()
            .map(|d| d.to_string())
    })
}

/// Derives total capacity in MiB for a non-local cloud provider when `placement.capacity_mib`
/// is unset: `max_available_tier_mib * quotas.active_sandboxes.limit`. Requires an explicit
/// provider-reported `active_sandboxes` slot limit so providers without a stated concurrency
/// bound (such as bare test fixtures) remain `capacity_unknown`.
pub(crate) fn derived_cloud_capacity_mib(economics: Option<&ProviderEconomics>) -> Option<u64> {
    let econ = economics?;
    if econ.billing_model == sw_compute::BillingModel::LocalFree {
        return None;
    }
    let slots = econ.quotas.as_ref()?.active_sandboxes.as_ref()?.limit;
    let max_tier_mib = econ
        .tiers
        .iter()
        .filter(|t| t.available != Some(false))
        .map(|t| t.memory_mib)
        .filter(|&m| m > 0)
        .max()?;
    Some(max_tier_mib.saturating_mul(slots))
}

async fn capacity_of(
    instance: &Instance,
    economics: Option<&ProviderEconomics>,
    host_pressure: Option<&HostPressure>,
) -> Option<u64> {
    if let Some(configured) = instance.placement.capacity_mib {
        return Some(configured);
    }
    if let Some(host) = instance.host.as_ref()
        && let Ok(cap) = host.capacity().await
    {
        return Some(cap.total_mib);
    }
    let is_local_free =
        economics.is_some_and(|e| e.billing_model == sw_compute::BillingModel::LocalFree);
    if is_local_free {
        return host_pressure
            .map(|hp| hp.mem_total_mib)
            .filter(|&mib| mib > 0);
    }
    derived_cloud_capacity_mib(economics)
}

fn is_running_machine_row(row: &Value) -> bool {
    let current = row.get("current").unwrap_or(row);
    current
        .get("observed")
        .and_then(Value::as_str)
        .or_else(|| current.pointer("/fleet/state").and_then(Value::as_str))
        .or_else(|| current.get("state").and_then(Value::as_str))
        == Some("running")
}

fn row_belongs_to_instance(row: &Value, instance_id: &str) -> bool {
    row.get("source").and_then(Value::as_str) == Some(instance_id)
        || row
            .pointer("/current/provider_instance")
            .and_then(Value::as_str)
            == Some(instance_id)
}

fn current_replica(row: &Value) -> bool {
    row.get("reachable").and_then(Value::as_bool) == Some(true)
        && row.get("owner_freshness").and_then(Value::as_str) == Some("current")
        && row.get("freshness").and_then(Value::as_str) == Some("current")
}

fn native_resource_id(row: &Value) -> Option<&str> {
    row.pointer("/current/external_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .or_else(|| resource_id(row))
        .filter(|id| !id.is_empty())
}

fn known_peer_running_by_scope(
    local_provider_scopes: &BTreeMap<&str, &str>,
    local_machines: &[Value],
    peer_machines: &[Value],
    peer_providers: &[Value],
    peer_owned: &BTreeMap<String, String>,
) -> BTreeMap<String, u64> {
    let remote_scopes: BTreeMap<_, _> = peer_providers
        .iter()
        .filter(|row| current_replica(row))
        .filter_map(|row| {
            let owner = row.get("owner")?.as_str()?;
            let instance = row.pointer("/current/instance")?.as_str()?;
            let scope = row.pointer("/current/economics/account_scope")?.as_str()?;
            Some(((owner, instance), scope))
        })
        .collect();
    let mut counted = BTreeSet::new();
    for row in local_machines
        .iter()
        .filter(|row| is_running_machine_row(row))
    {
        if let Some(native) = native_resource_id(row) {
            for (&instance, &scope) in local_provider_scopes {
                if row_belongs_to_instance(row, instance) {
                    counted.insert((scope, native));
                }
            }
        }
    }
    let local_accounts: BTreeSet<_> = local_provider_scopes.values().copied().collect();
    let mut by_scope = BTreeMap::new();
    for row in peer_machines
        .iter()
        .filter(|row| current_replica(row) && is_running_machine_row(row))
    {
        let Some((owner, instance, machine, native)) = (|| {
            Some((
                row.get("owner")?.as_str()?,
                row.pointer("/current/provider_instance")?.as_str()?,
                row.pointer("/current/machine")?.as_str()?,
                native_resource_id(row)?,
            ))
        })() else {
            continue;
        };
        let Some(&scope) = remote_scopes.get(&(owner, instance)) else {
            continue;
        };
        // A shared account can report the same sandbox through multiple daemons or aliases.
        // Require an ownership heartbeat from the row's owner and deduplicate by native ID.
        if local_accounts.contains(scope)
            && [native, machine, resource_id(row).unwrap_or_default()]
                .iter()
                .any(|id| peer_owned.get(*id).is_some_and(|daemon| daemon == owner))
            && counted.insert((scope, native))
        {
            *by_scope.entry(scope.to_owned()).or_insert(0) += 1;
        }
    }
    by_scope
}

fn resource_id(row: &Value) -> Option<&str> {
    row.pointer("/current/resource/id").and_then(Value::as_str)
}

/// `providers.observe.v1`'s handler.
#[derive(Debug)]
pub(crate) struct Observe {
    pub(crate) family: Arc<Family>,
}

async fn join_all<T>(mut futures: Vec<Pin<Box<dyn Future<Output = T> + Send + '_>>>) -> Vec<T> {
    let mut outputs: Vec<Option<T>> = (0..futures.len()).map(|_| None).collect();
    poll_fn(|cx| {
        let mut pending = false;
        for (slot, fut) in outputs.iter_mut().zip(futures.iter_mut()) {
            if slot.is_some() {
                continue;
            }
            match fut.as_mut().poll(cx) {
                Poll::Ready(val) => *slot = Some(val),
                Poll::Pending => pending = true,
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

/// Per-provider timeout bounding each `Economics::observe()` call inside `providers.observe.v1`.
pub(crate) const ECON_OBSERVE_TIMEOUT: Duration = Duration::from_secs(8);

enum EconOutcome {
    Fresh(Box<ProviderEconomics>),
    AuthError(String),
    TransientError(String),
    None,
}

async fn observe_economics(econ: Option<&Arc<dyn Economics>>, timeout: Duration) -> EconOutcome {
    let Some(econ) = econ else {
        return EconOutcome::None;
    };
    match tokio::time::timeout(timeout, econ.observe()).await {
        Ok(Ok(e)) => EconOutcome::Fresh(Box::new(e)),
        Ok(Err(err)) if is_auth_error(&err) => EconOutcome::AuthError(err.to_string()),
        Ok(Err(err)) => EconOutcome::TransientError(err.to_string()),
        Err(_) => EconOutcome::TransientError(format!(
            "economics observation timed out after {}s",
            timeout.as_secs()
        )),
    }
}

fn append_detail(existing: Option<String>, note: String) -> Option<String> {
    match existing {
        Some(prev) if !prev.trim().is_empty() => Some(format!("{prev}; {note}")),
        _ => Some(note),
    }
}

fn resolve_economics(
    freshness: &ProviderFreshnessTracker,
    id: &str,
    outcome: EconOutcome,
) -> (
    Option<ProviderEconomics>,
    Option<String>,
    Option<String>,
    bool,
) {
    match outcome {
        EconOutcome::Fresh(e) => {
            let econ = *e;
            freshness.record_economics(id, econ.clone());
            (Some(econ), None, None, false)
        }
        EconOutcome::AuthError(msg) => (
            None,
            Some(msg.clone()),
            Some(format!("economics degraded (credentials error): {msg}")),
            false,
        ),
        EconOutcome::TransientError(msg) => match freshness.cached_economics(id) {
            Some(cached) => (
                Some(cached),
                None,
                Some(format!("economics stale (using cached): {msg}")),
                true,
            ),
            None => (
                None,
                None,
                Some(format!("economics degraded: {msg}")),
                false,
            ),
        },
        EconOutcome::None => (None, None, None, false),
    }
}

enum MachinesViewRead {
    Page(Box<ViewPage>),
    Absent,
    Failed(String),
}

fn resolve_machines(
    freshness: &ProviderFreshnessTracker,
    id: &str,
    read: &MachinesViewRead,
) -> (Health, Option<String>, bool, u64, u64) {
    match read {
        MachinesViewRead::Page(page) => {
            let coverage = page.coverage.iter().find(|c| c.source == id);
            let (health, detail) = Health::of(coverage);
            let machines_checked = coverage.is_some_and(|c| c.status == CoverageStatus::Checked);
            let (resources, observed_running) = page
                .rows
                .iter()
                .filter(|r| row_belongs_to_instance(r, id))
                .fold((0_u64, 0_u64), |(tot, run), r| {
                    (tot + 1, run + u64::from(is_running_machine_row(r)))
                });
            if coverage.is_some() {
                freshness.record_machines(
                    id,
                    PriorMachinesSnapshot {
                        health,
                        detail: detail.clone(),
                        resources,
                        observed_running,
                    },
                );
            }
            (
                health,
                detail,
                machines_checked,
                resources,
                observed_running,
            )
        }
        MachinesViewRead::Absent => {
            let (health, detail) = Health::of(None);
            (health, detail, false, 0, 0)
        }
        MachinesViewRead::Failed(err) => match freshness.cached_machines(id) {
            Some(prior) => (
                prior.health,
                append_detail(
                    prior.detail,
                    format!("machines view read failed (preserving prior health): {err}"),
                ),
                false,
                prior.resources,
                prior.observed_running,
            ),
            None => (
                Health::Unknown,
                Some(format!("machines view read failed (degraded): {err}")),
                false,
                0,
                0,
            ),
        },
    }
}

impl Observe {
    async fn observe_all(&self) -> Result<ObserveOutput, ComputeFailure> {
        let daemon = self.family.daemon()?;
        let machines = match daemon.view(view(crate::MACHINES_VIEW)).await {
            Ok(page) => MachinesViewRead::Page(Box::new(page)),
            Err(CoreError::Refused(refusal))
                if refusal.reason == sw_kernel_types::reason::SW_VIEW_UNKNOWN =>
            {
                MachinesViewRead::Absent
            }
            Err(err) => MachinesViewRead::Failed(err.to_string()),
        };
        let ledgers = crate::plan::ledgers(daemon).await?;

        // Probe all provider instances concurrently so multi-cloud deployments complete in
        // max(provider latency) instead of sum(provider latencies).
        let futures: Vec<Pin<Box<dyn Future<Output = InstanceSample> + Send + '_>>> = self
            .family
            .instances
            .iter()
            .map(|instance| {
                let machines_ref = &machines;
                let ledgers_ref = &ledgers;
                let freshness = &self.family.freshness;
                Box::pin(async move {
                    let id = instance.id.to_string();
                    let (mut health, mut detail, machines_checked, resources, observed_running) =
                        resolve_machines(freshness, &id, machines_ref);
                    let ledger = ledgers_ref
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| Ledger::empty(&id));
                    let econ_outcome =
                        observe_economics(instance.economics.as_ref(), ECON_OBSERVE_TIMEOUT).await;
                    let (economics, auth_error, econ_note, economics_stale) =
                        resolve_economics(freshness, &id, econ_outcome);
                    if let Some(note) = econ_note {
                        detail = append_detail(detail, note);
                    }
                    if auth_error.is_some() && health == Health::Ok {
                        health = Health::Partial;
                    }
                    let cost = instance.placement.cost.clone().or_else(|| {
                        economics
                            .as_ref()
                            .and_then(|e| e.effective_hourly_cost(None))
                    });
                    let data_locality = DataLocality::merge(
                        instance.placement.data_locality.as_ref(),
                        economics.as_ref().and_then(|e| e.data_locality.as_ref()),
                    );
                    let host_pressure = instance.host_pressure.as_ref().map(|hp| hp.pressure());
                    let total =
                        capacity_of(instance, economics.as_ref(), host_pressure.as_ref()).await;
                    let catalog_only = instance.placement.catalog_only;
                    let active = !catalog_only
                        && !matches!(health, Health::Unavailable | Health::Misconfigured);
                    InstanceSample {
                        id: id.clone(),
                        row: ProviderRow {
                            instance: id,
                            kind: instance.kind.to_string(),
                            primary: self.family.primary.as_ref() == Some(&instance.id),
                            configuration: configuration(instance),
                            capabilities: instance
                                .capabilities
                                .iter()
                                .map(ToString::to_string)
                                .collect(),
                            constraints: Some(instance.constraints.clone()),
                            health,
                            detail,
                            resources,
                            capacity: ProviderCapacity {
                                memory_mib: total.unwrap_or(0),
                                known: total.is_some_and(|t| t > 0),
                                reserved_mib: ledger.reserved_mib,
                                generation: ledger.generation,
                            },
                            cost,
                            economics,
                            data_locality,
                            host_pressure,
                            tags: instance.placement.tags.clone(),
                            catalog_only,
                            active,
                        },
                        observed_running,
                        machines_checked,
                        auth_error,
                        economics_stale,
                    }
                }) as Pin<Box<dyn Future<Output = InstanceSample> + Send + '_>>
            })
            .collect();
        let samples = join_all(futures).await;
        let peer_owned = daemon.peer_owned_resources();
        let mut peer_running = BTreeMap::new();
        if !peer_owned.is_empty()
            && let MachinesViewRead::Page(local_machines) = &machines
        {
            let scopes = samples
                .iter()
                .filter_map(|sample| {
                    let scope = sample.row.economics.as_ref()?.account_scope.as_deref()?;
                    Some((sample.id.as_str(), scope))
                })
                .collect();
            if let Ok(all_machines) = daemon.catalogue_view(view(crate::MACHINES_VIEW)).await
                && let Ok(all_providers) = daemon.catalogue_view(view(crate::PROVIDERS_VIEW)).await
            {
                peer_running = known_peer_running_by_scope(
                    &scopes,
                    &local_machines.rows,
                    &all_machines.rows,
                    &all_providers.rows,
                    &peer_owned,
                );
            }
        }
        Ok(reconcile_samples(
            &self.family.freshness,
            samples,
            peer_running,
        ))
    }
}

pub(crate) fn view(name: &str) -> ViewRequest {
    ViewRequest {
        view: name.into(),
        operation: None,
        budget: sw_kernel_types::Budget::default(),
        offset: 0,
        principal: None,
        delegation: None,
        arguments: BTreeMap::default(),
        context: Default::default(),
    }
}

impl Verb for Observe {
    const NAME: &'static str = "providers.observe.v1";
    type Input = NoArguments;
    type Output = ObserveOutput;
    type Class = RepeatableRead;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read this daemon's provider instances, with their kind, constraints, capability versions, health, capacity and live economics, into the providers View.",
            "Never directly: the daemon reads it on its schedule and after each placement; read sw://views/providers.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ObserveOutput>, ComputeFailure> {
        let output = self.observe_all().await?;
        let healthy = output
            .providers
            .iter()
            .filter(|r| r.health == Health::Ok)
            .count();
        let summary = format!(
            "{healthy} of {} provider instances are healthy.",
            output.providers.len()
        );
        let native =
            json!({ "instances": output.providers.len(), UNCHANGED_KEY: output.unchanged });
        let source = Provider::new(crate::PROVIDERS_SOURCE)
            .map_err(|e| ComputeFailure::Effect(e.to_string()))?;
        Ok(Ran::new(output, native, summary).provider(source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_quota_counts_only_distinct_running_resources_owned_by_current_account_peers() {
        let scopes = BTreeMap::from([("boat", "account-a")]);
        let owned = BTreeMap::from([
            ("boat/overlap".into(), "dmn_peer".into()),
            ("boat/tracked".into(), "dmn_peer".into()),
            ("boat/stale".into(), "dmn_peer".into()),
            ("boat/other".into(), "dmn_other".into()),
        ]);
        let provider = |owner, scope| {
            json!({
                "owner": owner, "reachable": true, "owner_freshness": "current", "freshness": "current",
                "current": {"instance": "boat", "economics": {"account_scope": scope}}
            })
        };
        let running = |owner, name, id, freshness| {
            json!({
                "owner": owner, "reachable": true, "owner_freshness": freshness, "freshness": "current",
                "current": {"provider_instance": "boat", "machine": name, "external_id": id, "observed": "running"}
            })
        };
        let overlap = running("dmn_peer", "boat/overlap", "bx_1", "current");
        let tracked = running("dmn_peer", "boat/tracked", "bx_2", "current");
        let count = known_peer_running_by_scope(
            &scopes,
            std::slice::from_ref(&overlap),
            &[
                overlap.clone(),
                tracked.clone(),
                tracked,
                running("dmn_peer", "boat/rogue", "bx_3", "current"),
                running("dmn_peer", "boat/stale", "bx_4", "stale"),
                running("dmn_other", "boat/other", "bx_5", "current"),
            ],
            &[
                provider("dmn_peer", "account-a"),
                provider("dmn_other", "account-b"),
            ],
            &owned,
        );
        assert_eq!(count, BTreeMap::from([("account-a".into(), 1)]));
    }

    fn coverage(status: CoverageStatus, freshness: Freshness, complete: bool) -> Coverage {
        Coverage {
            source: "local".into(),
            status,
            freshness,
            complete,
            observed_at: None,
            received_at: None,
            detail: None,
        }
    }

    #[test]
    fn health_is_the_instances_coverage_and_only_ok_or_partial_places() {
        let cases = [
            (
                CoverageStatus::Checked,
                Freshness::Current,
                true,
                Health::Ok,
            ),
            (
                CoverageStatus::Checked,
                Freshness::Current,
                false,
                Health::Partial,
            ),
            (
                CoverageStatus::Checked,
                Freshness::Stale,
                true,
                Health::Stale,
            ),
            (
                CoverageStatus::Unavailable,
                Freshness::Stale,
                false,
                Health::Unavailable,
            ),
            (
                CoverageStatus::Unchecked,
                Freshness::Unknown,
                false,
                Health::Unchecked,
            ),
        ];
        for (status, freshness, complete, want) in cases {
            assert_eq!(
                Health::of(Some(&coverage(status, freshness, complete))).0,
                want
            );
        }
        assert_eq!(Health::of(None).0, Health::Unknown);
        for health in [
            Health::Ok,
            Health::Partial,
            Health::Stale,
            Health::Unavailable,
            Health::Unknown,
            Health::Unchecked,
            Health::Misconfigured,
        ] {
            assert_eq!(
                serde_json::to_value(health).expect("serialises"),
                serde_json::Value::String(health.as_str().into())
            );
        }
        assert!(Health::Ok.placeable() && Health::Partial.placeable());
        assert!(!Health::Stale.placeable() && !Health::Unknown.placeable());
    }

    #[tokio::test(start_paused = true)]
    async fn observe_economics_times_out_hung_provider() {
        use sw_compute::ProviderError;
        use sw_kernel_types::EffectFuture;

        struct HungEconomics;
        impl Economics for HungEconomics {
            fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
                Box::pin(std::future::pending())
            }
        }

        let econ: Arc<dyn Economics> = Arc::new(HungEconomics);
        let outcome = observe_economics(Some(&econ), ECON_OBSERVE_TIMEOUT).await;
        match outcome {
            EconOutcome::TransientError(msg) => {
                assert!(
                    msg.contains("timed out") && msg.contains("8s"),
                    "unexpected timeout message: {msg}"
                );
            }
            _ => panic!("expected TransientError on hung econ.observe()"),
        }
    }

    #[test]
    fn stale_economics_cache_preserved_on_transient_error_but_not_auth_error() {
        use sw_compute::{BillingModel, QuotaWindow, Quotas};

        let tracker = ProviderFreshnessTracker::new();
        let mut fresh = ProviderEconomics::local_free(None);
        fresh.billing_model = BillingModel::Payg;
        fresh.account_scope = Some("sha256:scope-1".into());
        fresh.quotas = Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 2,
                limit: 10,
                remaining: Some(8),
                overage_usd_per_unit: None,
            }),
            ..Quotas::default()
        });

        // 1. Fresh observation populates cache.
        let (econ, auth, note, stale) = resolve_economics(
            &tracker,
            "cloud",
            EconOutcome::Fresh(Box::new(fresh.clone())),
        );
        assert_eq!(econ, Some(fresh.clone()));
        assert_eq!(auth, None);
        assert_eq!(note, None);
        assert!(!stale);

        // 2. Transient error preserves cached economics and annotates stale detail.
        let (econ, auth, note, stale) = resolve_economics(
            &tracker,
            "cloud",
            EconOutcome::TransientError("upstream 503".into()),
        );
        assert_eq!(econ, Some(fresh.clone()));
        assert_eq!(auth, None);
        assert!(stale);
        assert!(
            note.as_deref()
                .is_some_and(|s| s.contains("stale") && s.contains("upstream 503")),
            "expected stale diagnostic note, got {note:?}"
        );

        // 3. Stale cached economics does not fire false quota mismatches during reconcile.
        let sample = InstanceSample {
            id: "cloud".into(),
            row: ProviderRow {
                instance: "cloud".into(),
                kind: "cloud".into(),
                primary: false,
                configuration: None,
                capabilities: Vec::new(),
                constraints: None,
                health: Health::Ok,
                detail: note,
                resources: 0,
                capacity: ProviderCapacity::default(),
                cost: None,
                economics: econ,
                data_locality: None,
                host_pressure: None,
                tags: Vec::new(),
                catalog_only: false,
                active: true,
            },
            observed_running: 0,
            machines_checked: true,
            auth_error: None,
            economics_stale: true,
        };
        let out = reconcile_samples(&tracker, vec![sample], BTreeMap::new());
        assert!(
            out.quota_mismatches.is_empty(),
            "stale cached economics must not trigger quota mismatches: {:?}",
            out.quota_mismatches
        );

        // 4. Auth error clears economics and surfaces both auth_error and degraded diagnostic note.
        let (econ, auth, note, stale) = resolve_economics(
            &tracker,
            "cloud",
            EconOutcome::AuthError("401 unauthorized".into()),
        );
        assert_eq!(econ, None);
        assert_eq!(auth.as_deref(), Some("401 unauthorized"));
        assert!(
            note.as_deref()
                .is_some_and(|s| s.contains("degraded") && s.contains("401 unauthorized")),
            "expected degraded credentials note on auth error, got {note:?}"
        );
        assert!(!stale);
    }

    #[test]
    fn is_auth_error_distinguishes_http_auth_statuses_from_incidental_numbers() {
        use sw_compute::ProviderError;
        use sw_kernel_types::Reason;

        let transient = |msg: &str| ProviderError::Failed {
            reason: Reason::new("SW_PROVIDER_TRANSIENT"),
            message: msg.into(),
        };

        for msg in [
            "HTTP 401 Unauthorized: token expired",
            "HTTP/1.1 403",
            "upstream returned 403",
            "status=401",
            "status: 403",
            "401 expired",
            "403: access denied",
            "invalid api key",
            "credentials expired",
        ] {
            assert!(
                is_auth_error(&transient(msg)),
                "expected auth error for {msg:?}"
            );
        }

        for msg in [
            "request timed out after 403ms",
            "connection to sandbox-403 reset by peer",
            "dial tcp 10.0.0.1:8403: connection refused",
            "request id 140199 timed out",
            "read truncated after 403 bytes",
            "http 4030 gateway error",
        ] {
            assert!(
                !is_auth_error(&transient(msg)),
                "transient message casually containing digits must not be classified as auth error: {msg:?}"
            );
        }
    }

    #[test]
    fn machines_view_transient_failure_preserves_prior_health_with_diagnostic_note() {
        use sw_kernel_types::{Budget, Cursor, DaemonId, Epoch, FoldSpec, Omissions, Seq};

        let tracker = ProviderFreshnessTracker::new();
        let now: jiff::Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let healthy_page = ViewPage {
            view: crate::MACHINES_VIEW.into(),
            fold: FoldSpec {
                view: crate::MACHINES_VIEW.into(),
                key: "/machine".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .unwrap(),
            cursor: Cursor {
                authority: DaemonId::from_parts(now, 1),
                epoch: Epoch::FIRST,
                seq: Seq::new(1),
            },
            budget: Budget::default(),
            rows: vec![json!({
                "source": "cloud",
                "current": { "provider_instance": "cloud", "observed": "running" }
            })],
            coverage: vec![Coverage {
                source: "cloud".into(),
                status: CoverageStatus::Checked,
                freshness: Freshness::Current,
                complete: true,
                observed_at: None,
                received_at: None,
                detail: None,
            }],
            omissions: Omissions::default(),
            skipped: Vec::new(),
            scope: None,
            current: None,
            contradictions: Vec::new(),
            evidence: Vec::new(),
            arguments: None,
        };

        // Initial healthy read caches prior machines snapshot.
        let (health, detail, checked, resources, running) = resolve_machines(
            &tracker,
            "cloud",
            &MachinesViewRead::Page(Box::new(healthy_page)),
        );
        assert_eq!(health, Health::Ok);
        assert_eq!(detail, None);
        assert!(checked);
        assert_eq!((resources, running), (1, 1));

        // Transient machines View failure preserves prior Health::Ok and counts instead of zeroing to Unknown.
        let (health, detail, checked, resources, running) = resolve_machines(
            &tracker,
            "cloud",
            &MachinesViewRead::Failed("view store busy".into()),
        );
        assert_eq!(health, Health::Ok);
        assert!(!checked);
        assert_eq!((resources, running), (1, 1));
        assert!(
            detail.as_deref().is_some_and(
                |d| d.contains("preserving prior health") && d.contains("view store busy")
            ),
            "expected degraded diagnostic note, got {detail:?}"
        );

        // Without any prior snapshot, failure reports Health::Unknown with diagnostic note.
        let (health, detail, checked, resources, running) = resolve_machines(
            &tracker,
            "fresh-inst",
            &MachinesViewRead::Failed("view store busy".into()),
        );
        assert_eq!(health, Health::Unknown);
        assert!(!checked);
        assert_eq!((resources, running), (0, 0));
        assert!(
            detail
                .as_deref()
                .is_some_and(|d| d.contains("degraded") && d.contains("view store busy")),
            "expected degraded note, got {detail:?}"
        );
    }

    #[test]
    fn derived_cloud_capacity_uses_available_tiers_and_active_sandbox_quotas() {
        use sw_compute::{BillingModel, EconomicsSource, PriceTier, QuotaWindow, Quotas};

        // None or LocalFree without host pressure remain unknown (None).
        assert_eq!(derived_cloud_capacity_mib(None), None);
        let local_free = ProviderEconomics::local_free(None);
        assert_eq!(derived_cloud_capacity_mib(Some(&local_free)), None);

        // IncludedPool (Boat-style) with tiers (one unavailable) and active_sandboxes quota.
        let boat = ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: None,
            tiers: vec![
                PriceTier {
                    size: "small".into(),
                    vcpu: 2,
                    memory_mib: 4096,
                    running_usd_per_hour: 0.018,
                    stopped_usd_per_day: Some(0.0),
                    available: Some(true),
                    unavailable_reason: None,
                },
                PriceTier {
                    size: "large".into(),
                    vcpu: 8,
                    memory_mib: 16384,
                    running_usd_per_hour: 0.072,
                    stopped_usd_per_day: Some(0.0),
                    available: Some(true),
                    unavailable_reason: None,
                },
                PriceTier {
                    size: "xlarge".into(),
                    vcpu: 16,
                    memory_mib: 32768,
                    running_usd_per_hour: 0.144,
                    stopped_usd_per_day: Some(0.0),
                    available: Some(false),
                    unavailable_reason: Some("plan limit".into()),
                },
            ],
            allowance: None,
            quotas: Some(Quotas {
                active_sandboxes: Some(QuotaWindow {
                    used: 1,
                    limit: 100,
                    remaining: Some(99),
                    overage_usd_per_unit: None,
                }),
                ..Quotas::default()
            }),
            data_locality: None,
            notes: None,
            account_scope: None,
            server_ttl_exempt: false,
        };
        assert_eq!(derived_cloud_capacity_mib(Some(&boat)), Some(16384 * 100));

        // Without an explicit active_sandboxes quota (e.g. bare fake provider), capacity stays unknown.
        let mut without_quota = boat.clone();
        without_quota.billing_model = BillingModel::Payg;
        without_quota.quotas = None;
        assert_eq!(derived_cloud_capacity_mib(Some(&without_quota)), None);

        // Empty tiers still stays unknown even with quotas.
        let mut bare = boat.clone();
        bare.tiers.clear();
        assert_eq!(derived_cloud_capacity_mib(Some(&bare)), None);
    }
}
