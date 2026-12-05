//! `placement.plan.v1` and the plan route: a plan read now from the daemon's Views, the
//! `providers` View for the instances, the `placements` View for their ledgers, the
//! `ownership` and `machines` Views for what owned machines hold, and the `pool` View for the
//! free members a plan prefers ([`crate::placement`] composes it).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_compose::{CoreError, FamilyDaemon as Daemon, PlanFuture, Planner};
use sw_kernel_types::{EffectCall, Refusal};
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator};
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::allowance::active_billing_alerts;
use crate::failure::ComputeFailure;
use crate::output::PlanMade;
use crate::placement::{
    FleetProvider, Ledger, Owned, Plan, PoolMember, compose_fleet_with_alerts, holding, prefer_for,
};
use crate::providers::{Health, ProviderRow, view};
use crate::requirements::{Requirements, unreadable};

/// The free members the `pool` View lists, or none when no pool is served.
async fn free_members(daemon: &Daemon) -> Result<Vec<PoolMember>, ComputeFailure> {
    Ok(rows_of(daemon, POOL_VIEW)
        .await?
        .unwrap_or_default()
        .iter()
        .filter_map(|row| row.get("current"))
        .filter(|row| row["kind"] == "member" && row["state"] == "free")
        .filter_map(|row| {
            Some(PoolMember {
                pool: row["pool"].as_str()?.to_owned(),
                machine: row["machine"].as_str()?.to_owned(),
                instance: row["instance"].as_str()?.to_owned(),
            })
        })
        .collect())
}

/// The pools family's View, which placement reads without depending on the family.
const POOL_VIEW: &str = "pool";

/// Every instance's ledger this daemon's `placements` View holds, by instance.
pub(crate) async fn ledgers(daemon: &Daemon) -> Result<BTreeMap<String, Ledger>, ComputeFailure> {
    let page = daemon
        .view(view(crate::PLACEMENTS_VIEW))
        .await
        .map_err(|e| ComputeFailure::Effect(format!("the placements View: {e}")))?;
    Ok(page
        .rows
        .iter()
        .filter_map(|row| serde_json::from_value::<Ledger>(row.get("current")?.clone()).ok())
        .map(|l| (l.instance.clone(), l))
        .collect())
}

/// A page of `view` on `daemon`, or none when the composition serves no such View.
async fn rows_of(daemon: &Daemon, name: &str) -> Result<Option<Vec<Value>>, ComputeFailure> {
    match daemon.view(view(name)).await {
        Ok(page) => Ok(Some(page.rows)),
        Err(CoreError::Refused(refusal))
            if refusal.reason == sw_kernel_types::reason::SW_VIEW_UNKNOWN =>
        {
            Ok(None)
        }
        Err(e) => Err(ComputeFailure::Effect(format!("the {name} View: {e}"))),
    }
}

/// What owned machines hold on each instance (F43): every resource the `ownership` View
/// lists with an owner, joined to its row in the `machines` View for its instance and size.
pub(crate) async fn owned(daemon: &Daemon) -> Result<BTreeMap<String, Owned>, ComputeFailure> {
    let Some(ledger) = rows_of(daemon, sw_kernel_types::ledger::VIEW).await? else {
        return Ok(BTreeMap::new());
    };
    let machines = rows_of(daemon, "machines").await?.unwrap_or_default();
    Ok(holding(&ledger, &machines))
}

/// Every row of this daemon's `providers` View, in its order.
pub(crate) async fn provider_rows(daemon: &Daemon) -> Result<Vec<ProviderRow>, ComputeFailure> {
    let page = daemon
        .view(view(crate::PROVIDERS_VIEW))
        .await
        .map_err(|e| ComputeFailure::Effect(format!("the providers View: {e}")))?;
    Ok(page
        .rows
        .iter()
        .filter_map(|row| serde_json::from_value(row.get("current")?.clone()).ok())
        .collect())
}

/// Every row of the fleet's `providers` View (this daemon's own instances plus every
/// enrolled peer's replicated instances), preserving each row's owner and reflecting peer
/// reachability/freshness in its health so a partitioned or stale peer is never selected.
pub(crate) async fn fleet_provider_rows(
    daemon: &Daemon,
) -> Result<Vec<FleetProvider>, ComputeFailure> {
    let me = daemon.info().id.to_string();
    let page = daemon
        .catalogue_view(view(crate::PROVIDERS_VIEW))
        .await
        .map_err(|e| ComputeFailure::Effect(format!("the providers View: {e}")))?;
    Ok(page
        .rows
        .iter()
        .filter_map(|row| {
            let mut provider: ProviderRow =
                serde_json::from_value(row.get("current")?.clone()).ok()?;
            let owner = row
                .get("owner")
                .and_then(Value::as_str)
                .map_or_else(|| me.clone(), str::to_owned);
            if owner != me && provider.health.placeable() {
                let revoked = row.get("revoked").and_then(Value::as_bool) == Some(true);
                let reachable = row.get("reachable").and_then(Value::as_bool);
                let freshness = row.get("owner_freshness").and_then(Value::as_str);
                if revoked {
                    provider.health = Health::Unavailable;
                    provider.detail = Some(format!("owner {owner} is revoked"));
                } else if reachable == Some(false) || freshness == Some("unavailable") {
                    provider.health = Health::Unavailable;
                    provider.detail = Some(format!("owner {owner} is unreachable"));
                } else if freshness == Some("stale") {
                    provider.health = Health::Stale;
                    provider.detail = Some(format!("owner {owner}'s heartbeat is stale"));
                }
            }
            Some(FleetProvider {
                owner,
                row: provider,
            })
        })
        .collect())
}

/// Every instance's ledger across the fleet's `placements` View, keyed by `(owner, instance)`,
/// with expired reservations pruned at `daemon.now()`.
pub(crate) async fn fleet_ledgers(
    daemon: &Daemon,
) -> Result<BTreeMap<(String, String), Ledger>, ComputeFailure> {
    let me = daemon.info().id.to_string();
    let now = daemon.now();
    let page = daemon
        .catalogue_view(view(crate::PLACEMENTS_VIEW))
        .await
        .map_err(|e| ComputeFailure::Effect(format!("the placements View: {e}")))?;
    Ok(page
        .rows
        .iter()
        .filter_map(|row| {
            let ledger = serde_json::from_value::<Ledger>(row.get("current")?.clone())
                .ok()?
                .active_at(now);
            let owner = row
                .get("owner")
                .and_then(Value::as_str)
                .map_or_else(|| me.clone(), str::to_owned);
            Some(((owner, ledger.instance.clone()), ledger))
        })
        .collect())
}

/// A plan for `requirements` read now from `daemon`'s catalogue Views (local + replicated peers).
async fn plan_now(family: &Family, daemon: &Daemon, requirements: Value) -> Result<Plan, Refusal> {
    let r = Requirements::read(requirements)?;
    let me = daemon.info().id.to_string();
    let rows = fleet_provider_rows(daemon).await.map_err(Refusal::from)?;
    let ledgers = fleet_ledgers(daemon).await.map_err(Refusal::from)?;
    let owned: BTreeMap<(String, String), Owned> = owned(daemon)
        .await
        .map_err(Refusal::from)?
        .into_iter()
        .map(|(instance, held)| ((me.clone(), instance), held))
        .collect();
    let free = free_members(daemon).await.map_err(Refusal::from)?;
    let alerts = active_billing_alerts(family, daemon).await;
    let plan = compose_fleet_with_alerts(
        r,
        &rows,
        &me,
        &ledgers,
        &owned,
        &alerts,
        daemon.now(),
        family.contract_version,
    )?;
    prefer_for(plan, &me, &free)
}

/// The requirements' arguments, which the plan takes and an apply carries.
const REQUIREMENTS: [(&str, &str); 15] = [
    ("architecture", "amd64 or arm64 (optional)."),
    ("memory_mib", "Memory in MiB (required)."),
    ("persistence", "persistent or ephemeral."),
    ("isolation", "process, container, vm, or microvm."),
    ("capabilities", "Required capability versions."),
    ("providers", "Allowed instance IDs or kinds."),
    ("locality", "local, fleet, or daemon ID."),
    ("budget_per_hour", "Max hourly price."),
    ("residency", "Data-residency zone."),
    ("jurisdiction", "Legal jurisdiction."),
    ("region", "Region slug or prefix."),
    ("tags", "Required snapshot/workload tags."),
    (
        "workload_shape",
        "burst_cpu, interactive, long_build, or fanout.",
    ),
    ("prefer_remote", "Prefer included_pool remote compute."),
    ("allow_payg", "Allow PAYG instances."),
];

/// `placement.plan.v1`'s arguments: the requirements as they arrived, which the plan reads
/// with [`Requirements::read`] only once the daemon is open, as the route does. Its schema is
/// [`Requirements`]'. The decoder is written by hand and accepts anything, so a call before
/// the daemon opens is refused for that whatever its arguments, as it was (tests/failures.json,
/// "plan, unreadable before the daemon"), and requirements that do not read are refused with
/// the route's own refusal.
#[derive(Debug)]
pub(crate) struct PlanArguments(pub(crate) Value);

impl<'de> Deserialize<'de> for PlanArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Value::deserialize(deserializer).map(PlanArguments)
    }
}

impl JsonSchema for PlanArguments {
    fn schema_name() -> Cow<'static, str> {
        Requirements::schema_name()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        Requirements::json_schema(generator)
    }
}

/// The planner `POST /v1/placements/plan` answers through.
#[derive(Debug)]
pub(crate) struct PlanRoute {
    pub(crate) family: Arc<Family>,
}

impl Planner for PlanRoute {
    fn plan<'a>(&'a self, daemon: &'a Daemon, requirements: Value) -> PlanFuture<'a> {
        Box::pin(async move {
            let plan = plan_now(&self.family, daemon, requirements).await?;
            serde_json::to_value(plan).map_err(|e| unreadable(e.to_string()))
        })
    }
}

/// `placement.plan.v1`: the same plan, recorded as the Operation's evidence.
#[derive(Debug)]
pub(crate) struct PlanRead {
    pub(crate) family: Arc<Family>,
}

impl Verb for PlanRead {
    const NAME: &'static str = "placement.plan.v1";
    type Input = PlanArguments;
    type Output = PlanMade;
    type Class = RepeatableRead;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Plan compute placement across instances with cost, quota, and fit reasons; reserves nothing.",
            "Before creating compute, to compare prices, quotas, and fit.",
        )
        .avoid_when("The machine already exists.")
        .prerequisite("providers observed", Some("Read sw://views/providers."))
        .example(json!({"memory_mib": 2048, "architecture": "arm64"}))
        .arguments(&REQUIREMENTS)
    }

    async fn run(
        &self,
        PlanArguments(requirements): PlanArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<PlanMade>, ComputeFailure> {
        let daemon = self.family.daemon()?;
        let plan = plan_now(&self.family, daemon, requirements)
            .await
            .map_err(ComputeFailure::Plan)?;
        let summary = plan.summary();
        let native = json!({"plan_digest": plan.plan_digest});
        Ok(Ran::new(PlanMade::of(plan), native, summary))
    }
}
