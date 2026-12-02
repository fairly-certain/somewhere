//! The `providers` View (`ProviderRow`): this daemon's provider instances with kind,
//! configuration Generation, capability versions, constraints, health, capacity, cost and
//! live economics, plus Wave 1b zero-churn canonical hashing (excluding `observed_at`),
//! quota-change piggyback follow-ups, and untracked/auth alerting.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{Constraints, Cost, DataLocality, HostPressure, Instance, ProviderEconomics};
use sw_kernel_types::schedule::UNCHANGED_KEY;
use sw_kernel_types::{Coverage, CoverageStatus, EffectCall, Freshness, ViewRequest};
use sw_verb::{Described, NoArguments, Plain, Provider, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::failure::ComputeFailure;
use crate::placement::Ledger;
use crate::providers_freshness::{InstanceSample, ObserveOutput, reconcile_samples};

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
    None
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

impl Observe {
    async fn observe_all(&self) -> Result<ObserveOutput, ComputeFailure> {
        let daemon = self.family.daemon()?;
        let machines = daemon.view(view(crate::MACHINES_VIEW)).await.ok();
        let ledgers = crate::plan::ledgers(daemon).await?;

        // Probe all provider instances concurrently so multi-cloud deployments complete in
        // max(provider latency) instead of sum(provider latencies).
        let futures: Vec<Pin<Box<dyn Future<Output = InstanceSample> + Send + '_>>> = self
            .family
            .instances
            .iter()
            .map(|instance| {
                let machines_ref = machines.as_ref();
                let ledgers_ref = &ledgers;
                Box::pin(async move {
                    let id = instance.id.to_string();
                    let coverage =
                        machines_ref.and_then(|page| page.coverage.iter().find(|c| c.source == id));
                    let (health, detail) = Health::of(coverage);
                    let machines_checked =
                        coverage.is_some_and(|c| c.status == CoverageStatus::Checked);
                    let (resources, observed_running) = machines_ref.map_or((0, 0), |page| {
                        page.rows
                            .iter()
                            .filter(|r| row_belongs_to_instance(r, id.as_str()))
                            .fold((0_u64, 0_u64), |(tot, run), r| {
                                (tot + 1, run + u64::from(is_running_machine_row(r)))
                            })
                    });
                    let ledger = ledgers_ref
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| Ledger::empty(&id));
                    let (economics, auth_error) = match &instance.economics {
                        Some(econ) => match econ.observe().await {
                            Ok(e) => (Some(e), None),
                            Err(err) if is_auth_error(&err) => (None, Some(err.to_string())),
                            Err(_) => (None, None),
                        },
                        None => (None, None),
                    };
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
                    }
                }) as Pin<Box<dyn Future<Output = InstanceSample> + Send + '_>>
            })
            .collect();
        let samples = join_all(futures).await;
        Ok(reconcile_samples(&self.family.freshness, samples))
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
}
