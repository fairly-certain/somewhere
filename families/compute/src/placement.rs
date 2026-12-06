//! Placement (core-and-federation.md, "Placement and composition"; the contract's
//! `PlacementPlan`, `PlacementApply` and `PlacementLedger`).
//!
//! A plan judges every instance in the `providers` View against the requirements: each is
//! accepted or rejected with every reason, its price where known, the memory still free and
//! the placement Generation it was read at. A deterministic first fit selects the first
//! accepted candidate, and the plan carries the selection's `placement.apply.v1` arguments
//! with an expiry. A plan reserves nothing.
//!
//! An apply admits the memory at the instance's own daemon, atomically: its exclusive Lease
//! on the instance's placements refuses a second apply or release while one runs, and the
//! handler, under that Lease, refuses a plan that expired before the apply was accepted, an
//! instance this daemon does not own or configure, a configuration that moved, a placement
//! Generation that moved since the plan read it, and requirements the instance no longer
//! meets. Two plans read at the same Generation and applied before they expire therefore
//! never both admit. `placement.release.v1`, the apply's undo, returns the memory.
//!
//! An apply accepted while its plan was fresh may wait past the expiry, on a person's
//! approval or on the placement Lease. Within [`REPLAN_WINDOW`] of its acceptance its effect
//! then re-plans at admission instead of refusing: pinned to the same owner, instance and
//! configuration and to the plan's own requirements, it skips only the placement Generation
//! check and judges the requirements again against the live ledger. The exclusive Lease
//! makes that read atomic, so memory is never admitted twice; a re-planned apply may admit
//! beside another plan read at the same Generation when both still fit, as two fresh plans
//! read one after the other would. A re-plan admits pay-as-you-go only with
//! `allow_payg: true` on an instance the plan read as pay-as-you-go
//! ([`Apply::planned_payg`]), never at a price above the one the plan read
//! ([`Apply::planned_cost`]), never switches instance, and when nothing fits is refused
//! `SW_PLACEMENT_EXPIRED` with the reasons, reserving nothing. Past the window the apply is
//! refused as expired.
//!
//! A placement's lifecycle is a typestate: [`Planned`] (the plan's apply arguments) is
//! admitted into [`Admitted`] or refused as [`Refused`]; an admission is held as [`Held`] in
//! the instance's [`Ledger`], which moves its Generation; a release of a held placement is
//! [`Released`], and of one the ledger does not hold, [`Released::Already`]. An instance's
//! capacity against one ask is [`Standing`].
//!
//! The readings picked where the design is open, as Go picked them:
//!
//! - First-fit order: this daemon's instances in the `providers` View's order. Other
//!   daemons' instances arrive with the catalogue's replicas (R2 commit 18); until then a
//!   plan judges this daemon's instances only.
//! - Capacity is admitted, not allocated: an apply records a reservation in the ledger.
//! - Owned machines reserve their memory (F43): a plan and an apply read the `ownership`
//!   View, and every machine an owner holds on an instance, running, stopped or unknown,
//!   holds the memory the `machines` View states for it, as [`Owned`]. A machine whose size
//!   the View does not state holds nothing and is named as such.
//! - An unknown capacity is rejected (`capacity_unknown`): admission needs a number to be
//!   atomic. A budget rejects an unknown price (`cost_unknown`).
//! - A plan expires two minutes after it was read, judged when its apply was accepted. Its
//!   digest covers what it read and decided, not when.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_kernel_types::Refusal;

pub use crate::admission::{Admitted, Check, Held, Planned, Refused, Released, SpendReservation};
pub use crate::fleet_dedup::deduplicate_fleet_rows;
use crate::fleet_dedup::{account_scope, aggregate_scope_owned, effective_scope_ledger};
pub use crate::placement_types::{
    Apply, Candidate, FleetProvider, Ledger, Owned, Plan, PoolMember, Read, ReasonCode, Rejection,
    Reservation, Standing, Target, holding,
};
use crate::providers::ProviderRow;
use crate::requirements::{Locality, Requirements, unreadable};

/// How long a plan may be applied after it was read, a hypothesis.
pub const PLAN_TTL: SignedDuration = SignedDuration::from_mins(2);

/// How long after its apply was accepted an expired plan is still re-planned at admission, a
/// hypothesis: long enough for a person to answer an approval, short enough that an apply
/// reopened or resumed much later is refused as expired and planned again by its caller.
pub const REPLAN_WINDOW: SignedDuration = SignedDuration::from_hours(1);

/// Whether `row` bills pay-as-you-go: its economics say so, or, with none, it states a
/// cost.
pub fn bills_payg(row: &ProviderRow) -> bool {
    row.economics.as_ref().map_or(row.cost.is_some(), |e| {
        e.billing_model == sw_compute::BillingModel::Payg
    })
}

/// Judges `row`, an instance `owner` owns, against `r`, with the ledger it was read at and
/// what owned machines hold on it. `own` says whether `owner` is this daemon.
pub fn evaluate(
    r: &Requirements,
    row: &ProviderRow,
    owner: &str,
    own: bool,
    ledger: &Ledger,
    owned: &Owned,
) -> Candidate {
    evaluate_with_alerts(r, row, owner, own, ledger, owned, &BTreeSet::new())
}

/// Like [`evaluate`], also rejecting instances or scopes with an active
/// `SW_BILLING_UNMANAGEABLE` alert (`ReasonCode::BillingUnmanageable`).
pub fn evaluate_with_alerts(
    r: &Requirements,
    row: &ProviderRow,
    owner: &str,
    own: bool,
    ledger: &Ledger,
    owned: &Owned,
    billing_alerts: &BTreeSet<String>,
) -> Candidate {
    let mut reasons = Vec::new();
    let mut reject = |code, detail: String| reasons.push(Rejection { code, detail });
    if crate::ranking::has_billing_alert(row, billing_alerts) {
        reject(
            ReasonCode::BillingUnmanageable,
            format!(
                "{} has an active SW_BILLING_UNMANAGEABLE alert",
                row.instance
            ),
        );
    }
    if !row.health.placeable() {
        reject(
            ReasonCode::Unhealthy,
            format!(
                "{} is {}. {}",
                row.instance,
                row.health.as_str(),
                row.detail.as_deref().unwrap_or_default()
            )
            .trim_end()
            .to_owned(),
        );
    }
    match &r.locality {
        Some(Locality::Local) if !own => reject(
            ReasonCode::Locality,
            "the requirements ask for this daemon's instances only".into(),
        ),
        Some(Locality::Daemon(id)) if id.to_string() != owner => reject(
            ReasonCode::Locality,
            format!("the requirements ask for {id}'s instances only"),
        ),
        _ => {}
    }
    if !r.providers.is_empty()
        && !r.providers.iter().any(|p| {
            *p == row.instance || *p == row.kind || *p == format!("{owner}/{}", row.instance)
        })
    {
        reject(
            ReasonCode::ProviderNotAllowed,
            format!(
                "{} is not among the allowed providers {}",
                row.instance,
                r.providers.join(", ")
            ),
        );
    }
    let constraints = row.constraints.as_ref();
    if let Some(arch) = r.architecture
        && !constraints.is_some_and(|c| c.architectures.iter().any(|a| a == arch.as_str()))
    {
        reject(
            ReasonCode::Architecture,
            format!(
                "it runs {}, not {}",
                constraints.map_or("nothing stated".into(), |c| c.architectures.join(" or ")),
                arch.as_str()
            ),
        );
    }
    if let Some(persistence) = r.persistence
        && constraints.is_none_or(|c| c.persistence != persistence)
    {
        reject(
            ReasonCode::Persistence,
            format!("its resources are not {persistence:?}").to_lowercase(),
        );
    }
    if let Some(isolation) = r.isolation
        && constraints.is_none_or(|c| c.isolation < isolation.least())
    {
        reject(
            ReasonCode::Isolation,
            format!(
                "it isolates by {}, weaker than {isolation:?}",
                constraints.map_or("nothing stated".into(), |c| format!("{:?}", c.isolation))
            )
            .to_lowercase(),
        );
    }
    if constraints.is_some_and(|c| c.allocation == sw_compute::Allocation::Enroll) {
        reject(
            ReasonCode::Capability,
            "it only enrols existing machines and cannot allocate new ones".into(),
        );
    }
    for capability in &r.capabilities {
        if !row.capabilities.contains(capability) {
            reject(
                ReasonCode::Capability,
                format!("it does not serve {capability}"),
            );
        }
    }
    if let Some(max) = constraints.and_then(|c| c.max_memory_mib)
        && r.memory_mib > u64::from(max)
    {
        reject(
            ReasonCode::MemoryLimit,
            format!("one resource may have {max} MiB, not {}", r.memory_mib),
        );
    }
    if let Some(tier_max) = row.economics.as_ref().and_then(|econ| {
        econ.tiers
            .iter()
            .filter(|t| t.available != Some(false))
            .map(|t| t.memory_mib)
            .filter(|&m| m > 0)
            .max()
    }) && r.memory_mib > tier_max
    {
        reject(
            ReasonCode::MemoryLimit,
            format!(
                "its configured tier provides {tier_max} MiB per machine, not {}",
                r.memory_mib
            ),
        );
    }
    let standing = Standing::of(row, ledger, owned, r.memory_mib);
    match standing {
        Standing::Unknown => reject(
            ReasonCode::CapacityUnknown,
            "its capacity is unknown, so no admission can be atomic; state placement.capacity_mib for the instance in config.toml".into(),
        ),
        Standing::Short { available, total } if owned.memory_mib > 0 => reject(
            ReasonCode::Capacity,
            format!(
                "{available} MiB of {total} is free, {} asked for; owned machines hold {} MiB ({})",
                r.memory_mib,
                owned.memory_mib,
                owned.machines.join(", ")
            ),
        ),
        Standing::Short { available, total } => reject(
            ReasonCode::Capacity,
            format!("{available} MiB of {total} is free, {} asked for", r.memory_mib),
        ),
        Standing::Fits { .. } => {}
    }
    let effective_cost = row
        .economics
        .as_ref()
        .and_then(|e| e.effective_hourly_cost(Some(r.memory_mib)))
        .or_else(|| row.cost.clone());
    if let Some(econ) = &row.economics {
        // Plan-restricted size (e.g. Boat `xlarge` on the $20/mo plan).
        if econ.tier_for(Some(r.memory_mib)).is_none()
            && let Some(blocked) = econ.unavailable_tier_for(r.memory_mib)
        {
            reject(
                ReasonCode::QuotaExhausted,
                format!(
                    "tier {} ({} MiB) is unavailable on the current plan{}",
                    blocked.size,
                    blocked.memory_mib,
                    blocked
                        .unavailable_reason
                        .as_deref()
                        .map(|why| format!(": {why}"))
                        .unwrap_or_default()
                ),
            );
        }
        if let Some(q) = &econ.quotas {
            if q.can_start == Some(false) {
                reject(
                    ReasonCode::QuotaExhausted,
                    q.start_blocked_reason.clone().unwrap_or_else(|| {
                        "provider reports new starts are currently blocked".into()
                    }),
                );
            }
            if let Some(active) = &q.active_sandboxes
                && active.left() == 0
            {
                reject(
                    ReasonCode::QuotaExhausted,
                    format!(
                        "active sandbox limit reached ({}/{})",
                        active.used, active.limit
                    ),
                );
            }
            let wallet_empty = econ
                .allowance
                .as_ref()
                .and_then(|a| a.wallet_usd)
                .is_some_and(|w| w <= 0.0);
            if wallet_empty {
                for (label, win) in [
                    ("per-minute", q.starts_minute.as_ref()),
                    ("hourly", q.starts_hour.as_ref()),
                    ("daily", q.starts_day.as_ref()),
                ] {
                    if let Some(w) = win
                        && w.left() == 0
                    {
                        reject(
                            ReasonCode::QuotaExhausted,
                            format!(
                                "{label} start quota exhausted ({}/{}) and wallet balance is $0.00",
                                w.used, w.limit
                            ),
                        );
                    }
                }
            }
        }
    }
    if !r.tags.is_empty() {
        let missing = crate::ranking::missing_tags(&row.tags, &r.tags);
        if !missing.is_empty() {
            reject(
                ReasonCode::TagMismatch,
                format!("it lacks required tag(s) {}", missing.join(", ")),
            );
        }
    }
    if r.allow_payg == Some(false) && bills_payg(row) {
        reject(
            ReasonCode::PaygDisallowed,
            format!(
                "{} bills pay-as-you-go (payg) and allow_payg is false",
                row.instance
            ),
        );
    }
    if let Some(budget) = r.budget_per_hour {
        match &effective_cost {
            None => reject(
                ReasonCode::CostUnknown,
                "its price is unknown and the requirements set a budget".into(),
            ),
            Some(cost) if !cost.per_hour.is_finite() || cost.per_hour < 0.0 => reject(
                ReasonCode::CostUnknown,
                "its price is unknown and the requirements set a budget".into(),
            ),
            Some(cost) if cost.per_hour > budget => reject(
                ReasonCode::Budget,
                format!(
                    "it costs {} {} an hour, over the budget of {budget}",
                    cost.per_hour, cost.currency
                ),
            ),
            Some(_) => {}
        }
    }
    let data_locality = row
        .data_locality
        .clone()
        .or_else(|| row.economics.as_ref().and_then(|e| e.data_locality.clone()));
    if let Some(want) = r.residency {
        let want_zone = want.into_residency();
        match data_locality.as_ref().and_then(|d| d.residency) {
            Some(actual) if actual == want_zone => {}
            Some(actual) => reject(
                ReasonCode::Residency,
                format!(
                    "it runs in {} residency, not {}",
                    actual.as_str(),
                    want.as_str()
                ),
            ),
            None => reject(
                ReasonCode::Residency,
                format!("its data residency is unstated, not {}", want.as_str()),
            ),
        }
    }
    if let Some(want) = r.jurisdiction {
        let want_jur = want.into_jurisdiction();
        match data_locality.as_ref().and_then(|d| d.jurisdiction) {
            Some(actual) if actual == want_jur => {}
            Some(actual) => reject(
                ReasonCode::Jurisdiction,
                format!(
                    "it is under {} jurisdiction, not {}",
                    actual.as_str(),
                    want.as_str()
                ),
            ),
            None => reject(
                ReasonCode::Jurisdiction,
                format!("its legal jurisdiction is unstated, not {}", want.as_str()),
            ),
        }
    }
    if let Some(want_region) = r.region.as_deref() {
        let matched = data_locality
            .as_ref()
            .is_some_and(|d| d.matches_region(want_region));
        if !matched {
            let actual = data_locality
                .as_ref()
                .and_then(|d| d.region.as_deref())
                .unwrap_or("unstated");
            reject(
                ReasonCode::Region,
                format!("its region is {actual}, not {want_region}"),
            );
        }
    }
    Candidate {
        owner: owner.to_owned(),
        instance: row.instance.clone(),
        kind: row.kind.clone(),
        accepted: reasons.is_empty(),
        reasons,
        cost: effective_cost.clone(),
        cost_known: effective_cost.is_some(),
        available_mib: standing.available(),
        owned_mib: owned.memory_mib,
        generation: ledger.generation,
        configuration: row.configuration.clone(),
        billing_model: row.economics.as_ref().map(|e| e.billing_model),
        economics_summary: row
            .economics
            .as_ref()
            .map(|e| e.summary(Some(r.memory_mib))),
        data_locality,
    }
}

/// Composes the plan for `r` over `rows`, every instance `owner` owns in View order, with
/// its live `ledgers` and what owned machines hold on each, read at `now`.
pub fn compose(
    r: Requirements,
    rows: &[ProviderRow],
    owner: &str,
    ledgers: &BTreeMap<String, Ledger>,
    owned: &BTreeMap<String, Owned>,
    now: Timestamp,
    contract_version: u32,
) -> Result<Plan, Refusal> {
    let fleet_rows: Vec<FleetProvider> = rows
        .iter()
        .cloned()
        .map(|row| FleetProvider {
            owner: owner.to_owned(),
            row,
        })
        .collect();
    let fleet_ledgers: BTreeMap<(String, String), Ledger> = ledgers
        .iter()
        .map(|(instance, ledger)| ((owner.to_owned(), instance.clone()), ledger.clone()))
        .collect();
    let fleet_owned: BTreeMap<(String, String), Owned> = owned
        .iter()
        .map(|(instance, held)| ((owner.to_owned(), instance.clone()), held.clone()))
        .collect();
    compose_fleet(
        r,
        &fleet_rows,
        owner,
        &fleet_ledgers,
        &fleet_owned,
        now,
        contract_version,
    )
}

/// Composes the plan for `r` over `rows` from across the fleet (this daemon `me` and any
/// enrolled peers replicated through the catalogue), with per-`(owner, instance)` `ledgers`
/// and `owned` memory, read at `now`.
pub fn compose_fleet(
    r: Requirements,
    rows: &[FleetProvider],
    me: &str,
    ledgers: &BTreeMap<(String, String), Ledger>,
    owned: &BTreeMap<(String, String), Owned>,
    now: Timestamp,
    contract_version: u32,
) -> Result<Plan, Refusal> {
    compose_fleet_with_alerts(
        r,
        rows,
        me,
        ledgers,
        owned,
        &BTreeSet::new(),
        now,
        contract_version,
    )
}

/// Like [`compose_fleet`], excluding instances/scopes carrying active
/// `SW_BILLING_UNMANAGEABLE` alerts and applying congestion-, headroom-, and
/// workload-shape-aware ranking.
#[allow(clippy::too_many_arguments)]
pub fn compose_fleet_with_alerts(
    r: Requirements,
    rows: &[FleetProvider],
    me: &str,
    ledgers: &BTreeMap<(String, String), Ledger>,
    owned: &BTreeMap<(String, String), Owned>,
    billing_alerts: &BTreeSet<String>,
    now: Timestamp,
    contract_version: u32,
) -> Result<Plan, Refusal> {
    compose_fleet_with_scope_context(
        r,
        rows,
        rows,
        me,
        ledgers,
        owned,
        billing_alerts,
        now,
        contract_version,
    )
}

/// Like [`compose_fleet_with_alerts`], but evaluates `candidate_rows` while computing shared
/// `account_scope` owned memory and active reservations across the full `scope_rows` fleet view.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compose_fleet_with_scope_context(
    r: Requirements,
    candidate_rows: &[FleetProvider],
    scope_rows: &[FleetProvider],
    me: &str,
    ledgers: &BTreeMap<(String, String), Ledger>,
    owned: &BTreeMap<(String, String), Owned>,
    billing_alerts: &BTreeSet<String>,
    now: Timestamp,
    contract_version: u32,
) -> Result<Plan, Refusal> {
    let empty_owned = Owned::default();
    let scope_owned = aggregate_scope_owned(scope_rows, owned);
    let deduped_rows =
        deduplicate_fleet_rows(candidate_rows, me, r.locality.as_ref(), &r.providers);
    let candidates: Vec<Candidate> = deduped_rows
        .iter()
        .map(|entry| {
            let key = (entry.owner.clone(), entry.row.instance.clone());
            let ledger = effective_scope_ledger(entry, scope_rows, ledgers);
            let held = account_scope(&entry.row)
                .and_then(|scope| scope_owned.get(scope))
                .or_else(|| owned.get(&key))
                .unwrap_or(&empty_owned);
            evaluate_with_alerts(
                &r,
                &entry.row,
                &entry.owner,
                entry.owner == me,
                &ledger,
                held,
                billing_alerts,
            )
        })
        .collect();
    let read: Vec<Read> = candidates
        .iter()
        .map(|c| Read {
            owner: c.owner.clone(),
            instance: c.instance.clone(),
            generation: c.generation,
            configuration: c.configuration.clone(),
        })
        .collect();
    let chosen = crate::ranking::select_candidate(&r, &candidates, &deduped_rows, me);
    let selected = chosen.map(|c| Target {
        owner: c.owner.clone(),
        instance: c.instance.clone(),
    });
    let decided =
        json!({"requirements": r, "candidates": candidates, "selected": selected, "read": read});
    let plan_digest = sw_digest::digest::<sw_digest::Payload>(&decided.to_string())
        .map_err(|e| unreadable(format!("the plan does not digest: {e}")))?
        .to_string();
    let expires = now.checked_add(PLAN_TTL).unwrap_or(now);
    let apply = chosen.map(|c| Apply {
        owner: c.owner.clone(),
        instance: c.instance.clone(),
        memory_mib: r.memory_mib,
        requirements: r.clone(),
        configuration: c.configuration.clone().unwrap_or_default(),
        resource_generation: c.generation,
        plan_digest: plan_digest.clone(),
        expires,
        spend_scope: None,
        lease_minutes: None,
        shards: None,
        planned_cost: c.cost.clone(),
        // As `bills_payg` reads the row: a candidate with no economics carries the row's cost.
        planned_payg: c.billing_model.map_or(c.cost.is_some(), |model| {
            model == sw_compute::BillingModel::Payg
        }),
    });
    Ok(Plan {
        contract_version,
        requirements: r,
        candidates,
        selected,
        read,
        read_at: now,
        expires,
        plan_digest,
        apply,
        pool_member: None,
    })
}

/// `plan` preferring a free pool member over a new machine: the first accepted candidate, in
/// first-fit order, on whose instance a member of `free` stands is selected, and the plan
/// names the member and applies nothing. With none, the plan is as composed. The digest then
/// covers the member too.
pub fn prefer(plan: Plan, free: &[PoolMember]) -> Result<Plan, Refusal> {
    prefer_matching(plan, None, free)
}

/// Like [`prefer`], scoped to candidates owned by `owner` so local pool members never match
/// a same-named instance on another daemon.
pub fn prefer_for(plan: Plan, owner: &str, free: &[PoolMember]) -> Result<Plan, Refusal> {
    prefer_matching(plan, Some(owner), free)
}

fn prefer_matching(
    mut plan: Plan,
    owner: Option<&str>,
    free: &[PoolMember],
) -> Result<Plan, Refusal> {
    let matches_owner = |c: &Candidate| owner.is_none_or(|o| c.owner == o);
    let Some(member) = plan
        .candidates
        .iter()
        .filter(|c| c.accepted && matches_owner(c))
        .find_map(|c| free.iter().find(|m| m.instance == c.instance))
        .cloned()
    else {
        return Ok(plan);
    };
    plan.selected = plan
        .candidates
        .iter()
        .find(|c| c.accepted && matches_owner(c) && c.instance == member.instance)
        .map(|c| Target {
            owner: c.owner.clone(),
            instance: c.instance.clone(),
        });
    let decided = json!({"requirements": plan.requirements, "candidates": plan.candidates, "selected": plan.selected, "read": plan.read, "pool_member": member});
    plan.plan_digest = sw_digest::digest::<sw_digest::Payload>(&decided.to_string())
        .map_err(|e| unreadable(format!("the plan does not digest: {e}")))?
        .to_string();
    plan.apply = None;
    plan.pool_member = Some(member);
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{Health, ProviderCapacity};
    use crate::reason;
    use sw_compute::{Allocation, Constraints, Isolation, Persistence};
    use sw_kernel_types::Code;

    const HERE: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";

    fn row(instance: &str, total: Option<u64>) -> ProviderRow {
        ProviderRow {
            instance: instance.into(),
            kind: "fake".into(),
            primary: false,
            configuration: Some("sha256:00".into()),
            capabilities: vec!["machine.start.v1".into()],
            constraints: Some(Constraints {
                architectures: vec!["arm64".into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: Some(16384),
                allocation: Allocation::Allocate,
                hosts: Vec::new(),
                channel: false,
            }),
            health: Health::Ok,
            detail: None,
            resources: 1,
            capacity: ProviderCapacity {
                memory_mib: total.unwrap_or(0),
                known: total.is_some(),
                reserved_mib: 0,
                generation: 0,
            },
            cost: None,
            economics: None,
            data_locality: None,
            host_pressure: None,
            tags: Vec::new(),
            catalog_only: false,
            active: true,
        }
    }

    fn requirements(memory: u64) -> Requirements {
        Requirements::read(json!({"memory_mib": memory})).expect("requirements")
    }

    fn now() -> Timestamp {
        "2026-11-08T12:00:00Z".parse().expect("an instant")
    }

    #[test]
    fn rejects_enrol_only_providers_even_when_capacity_is_configured() {
        let mut enroll_only = row("fly-demo", Some(65536));
        enroll_only.kind = "fly-machines".into();
        enroll_only.constraints.as_mut().unwrap().allocation = Allocation::Enroll;

        let candidate = evaluate(
            &requirements(512),
            &enroll_only,
            HERE,
            true,
            &Ledger::empty("fly-demo"),
            &Owned::default(),
        );
        assert!(
            !candidate.accepted,
            "enrol-only provider must not be accepted for allocation"
        );
        assert!(
            candidate.reasons.iter().any(|reason| {
                reason.code == ReasonCode::Capability && reason.detail.contains("enrols")
            }),
            "expected enrol-only capability rejection, got {:?}",
            candidate.reasons
        );
    }

    #[test]
    fn economics_prefers_local_free_then_included_pool_then_payg_and_enforces_quotas() {
        use sw_compute::{
            Allowance, BillingModel, EconomicsSource, PriceTier, ProviderEconomics, QuotaWindow,
            Quotas,
        };
        let mut payg = row("gcp", Some(65536));
        payg.economics = Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::Payg,
            source: EconomicsSource::ProviderDefault,
            as_of: Some("2026-11-23".into()),
            observed_at: None,
            tiers: vec![PriceTier {
                size: "e2-standard-2".into(),
                vcpu: 2,
                memory_mib: 8192,
                running_usd_per_hour: 0.0738,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: None,
            account_scope: None,
            server_ttl_exempt: false,
        });

        let mut boat = row("boat", Some(65536));
        boat.constraints.as_mut().unwrap().max_memory_mib = Some(32768);
        boat.economics = Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: None,
            tiers: vec![
                PriceTier {
                    size: "default".into(),
                    vcpu: 4,
                    memory_mib: 8192,
                    running_usd_per_hour: 0.036,
                    stopped_usd_per_day: None,
                    available: Some(true),
                    unavailable_reason: None,
                },
                PriceTier {
                    size: "xlarge".into(),
                    vcpu: 16,
                    memory_mib: 32768,
                    running_usd_per_hour: 0.20,
                    stopped_usd_per_day: None,
                    available: Some(false),
                    unavailable_reason: Some("needs the $100/month plan".into()),
                },
            ],
            allowance: Some(Allowance {
                included_remaining_usd: Some(19.98),
                included_total_usd: Some(20.0),
                wallet_usd: Some(0.0),
                renews_at: None,
            }),
            quotas: Some(Quotas {
                active_sandboxes: Some(QuotaWindow {
                    used: 0,
                    limit: 100,
                    remaining: Some(100),
                    overage_usd_per_unit: None,
                }),
                starts_hour: Some(QuotaWindow {
                    used: 2,
                    limit: 60,
                    remaining: Some(58),
                    overage_usd_per_unit: Some(0.03),
                }),
                can_start: Some(true),
                ..Quotas::default()
            }),
            data_locality: None,
            notes: None,
            account_scope: None,
            server_ttl_exempt: false,
        });

        let mut local = row("firecracker", Some(16384));
        local.economics = Some(ProviderEconomics::local_free(None));

        // Even listed PAYG -> IncludedPool -> LocalFree, cost-aware selection picks firecracker.
        let p = compose(
            requirements(8192),
            &[payg.clone(), boat.clone(), local],
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            1,
        )
        .expect("plan");
        assert_eq!(p.selected.as_ref().unwrap().instance, "firecracker");

        // Without local, boat (included_pool $0.036/h) beats gcp (payg $0.0738/h).
        let p2 = compose(
            requirements(8192),
            &[payg.clone(), boat.clone()],
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            1,
        )
        .expect("plan");
        assert_eq!(p2.selected.as_ref().unwrap().instance, "boat");

        // Asking for 32 GiB rejects boat with QuotaExhausted (xlarge unavailable on $20 plan).
        let blocked = evaluate(
            &requirements(32768),
            &boat,
            HERE,
            true,
            &Ledger::empty("boat"),
            &Owned::default(),
        );
        assert!(!blocked.accepted);
        assert!(
            blocked
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::QuotaExhausted && r.detail.contains("xlarge"))
        );

        // Exhausted hourly starts with $0 wallet rejects boat with QuotaExhausted.
        let mut dry = boat;
        dry.economics
            .as_mut()
            .unwrap()
            .quotas
            .as_mut()
            .unwrap()
            .starts_hour = Some(QuotaWindow {
            used: 60,
            limit: 60,
            remaining: Some(0),
            overage_usd_per_unit: Some(0.03),
        });
        let exhausted = evaluate(
            &requirements(8192),
            &dry,
            HERE,
            true,
            &Ledger::empty("boat"),
            &Owned::default(),
        );
        assert!(!exhausted.accepted);
        assert!(
            exhausted
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::QuotaExhausted && r.detail.contains("wallet"))
        );
    }

    #[test]
    fn a_plan_prefers_a_free_pool_member_on_an_instance_that_fits() {
        let rows = [
            row("small", Some(1024)),
            row("fits", Some(4096)),
            row("pooled", Some(8192)),
        ];
        let plan = || {
            compose(
                requirements(2048),
                &rows,
                HERE,
                &BTreeMap::new(),
                &BTreeMap::new(),
                now(),
                7,
            )
            .expect("a plan")
        };
        let member = |instance: &str| PoolMember {
            pool: "eval".into(),
            machine: format!("fake/eval-{instance}"),
            instance: instance.into(),
        };
        let plain = prefer(plan(), &[]).expect("a plan");
        assert_eq!(plain, plan(), "with no free member the plan is as composed");
        let preferred = prefer(plan(), &[member("small"), member("pooled")]).expect("a plan");
        assert_eq!(
            preferred.pool_member,
            Some(member("pooled")),
            "a member on an instance that does not fit is passed over"
        );
        assert_eq!(
            preferred.selected.map(|t| t.instance).as_deref(),
            Some("pooled")
        );
        assert!(
            preferred.apply.is_none(),
            "a borrowed member admits nothing"
        );
        assert_ne!(preferred.plan_digest, plan().plan_digest);
    }

    #[test]
    fn every_reason_code_is_named_as_the_contract_writes_it() {
        use ReasonCode as R;
        for code in [
            R::Unhealthy,
            R::OwnerUnavailable,
            R::Locality,
            R::ProviderNotAllowed,
            R::Architecture,
            R::Persistence,
            R::Isolation,
            R::Capability,
            R::MemoryLimit,
            R::CapacityUnknown,
            R::Capacity,
            R::CostUnknown,
            R::Budget,
            R::QuotaExhausted,
            R::Residency,
            R::Jurisdiction,
            R::Region,
            R::TagMismatch,
            R::PaygDisallowed,
            R::BillingUnmanageable,
        ] {
            assert_eq!(
                serde_json::to_value(code).expect("serialises"),
                json!(code.as_str())
            );
        }
    }

    #[test]
    fn a_plan_judges_every_instance_with_every_reason_and_selects_the_first_fit() {
        let rows = [
            row("unknown", None),
            {
                let mut sick = row("sick", Some(8192));
                sick.health = Health::Stale;
                sick
            },
            row("small", Some(1024)),
            row("fits", Some(4096)),
            row("also", Some(8192)),
        ];
        let plan = compose(
            requirements(2048),
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        let codes: Vec<Vec<ReasonCode>> = plan
            .candidates
            .iter()
            .map(|c| c.reasons.iter().map(|r| r.code).collect())
            .collect();
        assert_eq!(
            codes,
            [
                vec![ReasonCode::CapacityUnknown],
                vec![ReasonCode::Unhealthy],
                vec![ReasonCode::Capacity],
                vec![],
                vec![],
            ]
        );
        assert_eq!(
            plan.selected.as_ref().map(|t| t.instance.as_str()),
            Some("fits")
        );
        let apply = plan.apply.clone().expect("the selection's apply");
        assert_eq!(apply.resource_generation, 0);
        assert_eq!(apply.expires, now().checked_add(PLAN_TTL).expect("later"));
        assert_eq!(plan.read.len(), 5);
        let again = compose(
            requirements(2048),
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now()
                .checked_add(SignedDuration::from_secs(5))
                .expect("later"),
            7,
        )
        .expect("a plan");
        assert_eq!(
            again.plan_digest, plan.plan_digest,
            "the digest leaves out when"
        );
        let none = compose(
            requirements(65536),
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        assert!(none.selected.is_none() && none.apply.is_none());
        assert_eq!(
            none.summary(),
            "No instance fits: 5 candidates, all rejected."
        );
    }

    #[test]
    fn the_requirements_beyond_memory_each_name_their_reason() {
        let mut r = Requirements::read(json!({
            "memory_mib": 32768, "architecture": "amd64", "persistence": "ephemeral",
            "isolation": "microvm", "capabilities": ["placement.plan.v1"], "providers": ["other"],
            "locality": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0", "budget_per_hour": 1.0
        }))
        .expect("requirements");
        let judged = evaluate(
            &r,
            &row("fits", Some(65536)),
            HERE,
            true,
            &Ledger::empty("fits"),
            &Owned::default(),
        );
        let codes: Vec<ReasonCode> = judged.reasons.iter().map(|x| x.code).collect();
        assert_eq!(
            codes,
            [
                ReasonCode::Locality,
                ReasonCode::ProviderNotAllowed,
                ReasonCode::Architecture,
                ReasonCode::Persistence,
                ReasonCode::Capability,
                ReasonCode::MemoryLimit,
                ReasonCode::CostUnknown,
            ]
        );
        r.isolation = Some(crate::requirements::IsolationAsked::Vm);
        let mut weak = row("weak", Some(65536));
        if let Some(c) = weak.constraints.as_mut() {
            c.isolation = Isolation::Container;
        }
        let judged = evaluate(
            &r,
            &weak,
            HERE,
            true,
            &Ledger::empty("weak"),
            &Owned::default(),
        );
        assert!(
            judged
                .reasons
                .iter()
                .any(|x| x.code == ReasonCode::Isolation)
        );
    }

    fn planned(plan: &Plan) -> Planned {
        Planned(plan.apply.clone().expect("an apply"))
    }

    fn check<'a>(
        row: &'a ProviderRow,
        ledger: &'a Ledger,
        operation: &'a str,
        now: Timestamp,
    ) -> Check<'a> {
        Check {
            now,
            here: HERE,
            row: Some(row),
            configuration: row.configuration.as_deref(),
            ledger,
            owned: Owned::on(&NO_OWNERS, &row.instance),
            operation,
            accepted: None,
        }
    }

    static NO_OWNERS: BTreeMap<String, Owned> = BTreeMap::new();

    /// F43: a machine an owner holds keeps its memory on its instance, stopped or unknown,
    /// so a plan never places new work in it; unaccounted work holds nothing, and a machine
    /// whose size the machines View does not state is named and holds nothing.
    #[test]
    fn owned_machines_hold_their_memory_and_a_plan_sees_it() {
        let ledger = [
            json!({"resource": "test/int-1", "standing": "confirmed", "owner": {"operation": "op_01M6GYS6C0M7YS9YKMV4BFD8MA"}}),
            json!({"resource": "test/int-2", "standing": "unknown", "owner": {"operation": "op_01M6GYS6C0M7YS9YKMV4BFD8MB"}}),
            json!({"resource": "test/int-3", "standing": "unaccounted", "owner": null}),
            json!({"resource": "test/int-4", "standing": "confirmed", "owner": {"operation": "op_01M6GYS6C0M7YS9YKMV4BFD8MC"}}),
        ];
        let machine = |name: &str, memory: Option<u64>| {
            let mut current = json!({"machine": name, "provider_instance": "fits"});
            if let Some(mib) = memory {
                current["memory_mib"] = json!(mib);
            }
            json!({"key": name, "current": current})
        };
        let machines = [
            machine("test/int-1", Some(1024)),
            machine("test/int-2", Some(1024)),
            machine("test/int-3", Some(1024)),
            machine("test/int-4", None),
        ];
        let owned = holding(&ledger, &machines);
        let held = Owned::on(&owned, "fits");
        assert_eq!(held.memory_mib, 2048, "the stopped and the unknown machine");
        assert_eq!(held.machines, ["test/int-1", "test/int-2", "test/int-4"]);
        assert_eq!(held.unsized_machines, ["test/int-4"]);

        let fits = row("fits", Some(4096));
        let plan = compose(
            requirements(3072),
            std::slice::from_ref(&fits),
            HERE,
            &BTreeMap::new(),
            &owned,
            now(),
            7,
        )
        .expect("a plan");
        let candidate = &plan.candidates[0];
        assert!(!candidate.accepted, "4096 less 2048 owned leaves 2048");
        assert_eq!((candidate.available_mib, candidate.owned_mib), (2048, 2048));
        assert!(
            candidate.reasons[0]
                .detail
                .contains("owned machines hold 2048 MiB"),
            "{:?}",
            candidate.reasons
        );
        let plan = compose(
            requirements(2048),
            std::slice::from_ref(&fits),
            HERE,
            &BTreeMap::new(),
            &owned,
            now(),
            7,
        )
        .expect("a plan");
        assert!(plan.candidates[0].accepted);
    }

    #[test]
    fn two_plans_for_one_capacity_never_both_admit() {
        let fits = row("fits", Some(3072));
        let rows = [fits.clone()];
        let first = compose(
            requirements(2048),
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        let second = compose(
            requirements(2048),
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        let ledger = Ledger::empty("fits");
        let admitted = planned(&first)
            .admit(&check(&fits, &ledger, "op_a", now()))
            .expect("the first admits");
        let (held, ledger) = admitted.hold(ledger);
        assert_eq!(held.reservation.memory_mib, 2048);
        assert_eq!((ledger.generation, ledger.reserved_mib), (1, 2048));
        let refused = planned(&second)
            .admit(&check(&fits, &ledger, "op_b", now()))
            .expect_err("the second read Generation 0");
        assert_eq!(refused, Refused::Generation { read: 0, now: 1 });
        assert_eq!(refused.error().code, Code::StaleGeneration);
        // A plan read after the first admission sees the memory taken.
        let ledgers = BTreeMap::from([("fits".to_owned(), ledger.clone())]);
        let third = compose(
            requirements(2048),
            &rows,
            HERE,
            &ledgers,
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        assert!(third.selected.is_none());
        assert_eq!(third.candidates[0].reasons[0].code, ReasonCode::Capacity);
        // Released, the memory is free again and a new plan admits.
        let (released, ledger) = ledger.release("op_a");
        assert!(matches!(released, Released::Freed(_)));
        assert_eq!((ledger.generation, ledger.reserved_mib), (2, 0));
        let (again, unchanged) = ledger.clone().release("op_a");
        assert!(matches!(again, Released::Already { .. }));
        assert_eq!(unchanged, ledger);
        let ledgers = BTreeMap::from([("fits".to_owned(), ledger.clone())]);
        let fourth = compose(
            requirements(2048),
            &rows,
            HERE,
            &ledgers,
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        assert!(
            planned(&fourth)
                .admit(&check(&fits, &ledger, "op_c", now()))
                .is_ok()
        );
    }

    #[test]
    fn an_apply_is_refused_when_expired_elsewhere_moved_or_no_longer_fitting() {
        let fits = row("fits", Some(4096));
        let plan = compose(
            requirements(2048),
            std::slice::from_ref(&fits),
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        let ledger = Ledger::empty("fits");
        let late = now().checked_add(PLAN_TTL).expect("later");
        assert!(matches!(
            planned(&plan).admit(&check(&fits, &ledger, "op", late)),
            Err(Refused::Expired { .. })
        ));
        let mut elsewhere = check(&fits, &ledger, "op", now());
        elsewhere.here = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0";
        assert!(matches!(
            planned(&plan).admit(&elsewhere),
            Err(Refused::NotOwner { .. })
        ));
        let mut gone = check(&fits, &ledger, "op", now());
        gone.row = None;
        assert!(matches!(
            planned(&plan).admit(&gone),
            Err(Refused::NoInstance { .. })
        ));
        let mut moved = check(&fits, &ledger, "op", now());
        moved.configuration = Some("sha256:11");
        assert!(matches!(
            planned(&plan).admit(&moved),
            Err(Refused::Configuration { .. })
        ));
        let mut sick = fits.clone();
        sick.health = Health::Unavailable;
        let refused = planned(&plan)
            .admit(&check(&sick, &ledger, "op", now()))
            .expect_err("unhealthy now");
        assert!(matches!(refused, Refused::Rejected { .. }));
        assert_eq!(refused.error().reason, reason::SW_PLACEMENT_REJECTED);
    }

    /// A plan for `memory` MiB on `row` read at `now()` under `extra` requirements, and the
    /// time past its expiry its waiting apply runs at.
    fn plan_on(row: &ProviderRow, memory: u64, extra: serde_json::Value) -> (Plan, Timestamp) {
        let mut asked = json!({"memory_mib": memory});
        if let (Some(asked), Some(extra)) = (asked.as_object_mut(), extra.as_object()) {
            asked.extend(extra.clone());
        }
        let plan = compose(
            Requirements::read(asked).expect("requirements"),
            std::slice::from_ref(row),
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        let late = now()
            .checked_add(PLAN_TTL)
            .and_then(|t| t.checked_add(SignedDuration::from_mins(3)))
            .expect("later");
        (plan, late)
    }

    /// `check` for an apply accepted at `accepted`.
    fn accepted_check<'a>(
        row: &'a ProviderRow,
        ledger: &'a Ledger,
        operation: &'a str,
        now: Timestamp,
        accepted: Timestamp,
    ) -> Check<'a> {
        Check {
            accepted: Some(accepted),
            ..check(row, ledger, operation, now)
        }
    }

    fn payg_row(instance: &str, per_hour: f64) -> ProviderRow {
        let mut payg = row(instance, Some(8192));
        payg.cost = Some(sw_compute::Cost {
            per_hour,
            currency: "USD".into(),
        });
        payg
    }

    #[test]
    fn an_apply_accepted_before_expiry_is_replanned_when_it_runs_after() {
        let fits = row("fits", Some(4096));
        let (plan, late) = plan_on(&fits, 2048, json!({}));
        let ledger = Ledger::empty("fits");
        let admitted = planned(&plan)
            .admit(&accepted_check(&fits, &ledger, "op", late, now()))
            .expect("re-planned and admitted");
        assert!(admitted.replanned());
        assert_eq!(admitted.expires(), plan.expires);
        let (held, next) = admitted.hold(ledger);
        assert_eq!(held.reservation.memory_mib, 2048);
        assert_eq!((next.generation, next.reserved_mib), (1, 2048));
        // A fresh plan admits without a re-plan.
        let fresh = planned(&plan)
            .admit(&accepted_check(
                &fits,
                &Ledger::empty("fits"),
                "op",
                now(),
                now(),
            ))
            .expect("fresh");
        assert!(!fresh.replanned());
    }

    #[test]
    fn a_replan_reads_the_live_ledger_and_refuses_when_capacity_no_longer_fits() {
        let fits = row("fits", Some(6144));
        let (plan, late) = plan_on(&fits, 2048, json!({}));
        // Another placement was admitted while the apply waited: the Generation moved.
        let (_, moved) = planned(&plan)
            .admit(&check(&fits, &Ledger::empty("fits"), "op_other", now()))
            .expect("the other admits")
            .hold(Ledger::empty("fits"));
        assert_eq!(moved.generation, 1);
        // Fresh, the moved Generation still refuses.
        assert_eq!(
            planned(&plan).admit(&check(&fits, &moved, "op", now())),
            Err(Refused::Generation { read: 0, now: 1 })
        );
        let admitted = planned(&plan)
            .admit(&accepted_check(&fits, &moved, "op", late, now()))
            .expect("4096 MiB still free");
        assert!(admitted.replanned());
        let (_, full) = admitted.hold(moved);
        assert_eq!((full.generation, full.reserved_mib), (2, 4096));
        // A third placement fills the rest; the waiting apply no longer fits.
        let ledgers = BTreeMap::from([("fits".to_owned(), full.clone())]);
        let third = compose(
            requirements(2048),
            std::slice::from_ref(&fits),
            HERE,
            &ledgers,
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        let (_, filled) = planned(&third)
            .admit(&check(&fits, &full, "op_third", now()))
            .expect("the third admits")
            .hold(full);
        assert_eq!((filled.generation, filled.reserved_mib), (3, 6144));
        let refused = planned(&plan)
            .admit(&accepted_check(&fits, &filled, "op_late", late, now()))
            .expect_err("no memory left");
        let Refused::Replan {
            ref instance,
            ref reasons,
            at,
        } = refused
        else {
            panic!("a re-plan refusal, got {refused:?}");
        };
        assert_eq!((instance.as_str(), at), ("fits", plan.expires));
        assert_eq!(reasons[0].code, ReasonCode::Capacity);
        assert_eq!(refused.error().reason, reason::SW_PLACEMENT_EXPIRED);
        assert!(refused.to_string().contains("plan again"), "{refused}");
    }

    #[test]
    fn a_replan_admits_payg_only_with_allow_payg_true_and_within_budget() {
        let payg = payg_row("payg", 0.40);
        let ledger = Ledger::empty("payg");
        let refused_code = |extra: serde_json::Value, row: &ProviderRow| {
            let (plan, late) = plan_on(&payg, 2048, extra);
            planned(&plan)
                .admit(&accepted_check(row, &ledger, "op", late, now()))
                .map(|a| a.replanned())
                .map_err(|refused| {
                    assert_eq!(refused.error().reason, reason::SW_PLACEMENT_EXPIRED);
                    match refused {
                        Refused::Replan { reasons, .. } => {
                            reasons.iter().map(|r| r.code).collect::<Vec<_>>()
                        }
                        other => panic!("a re-plan refusal, got {other:?}"),
                    }
                })
        };
        // Unset allow_payg plans pay-as-you-go fresh, but a re-plan treats it as false.
        assert_eq!(
            refused_code(json!({}), &payg),
            Err(vec![ReasonCode::PaygDisallowed])
        );
        assert_eq!(
            refused_code(json!({"allow_payg": true, "budget_per_hour": 0.5}), &payg),
            Ok(true)
        );
        // The instance went pay-as-you-go while the apply waited.
        let free = row("payg", Some(8192));
        let (plan, late) = plan_on(&free, 2048, json!({"allow_payg": false}));
        let refused = planned(&plan)
            .admit(&accepted_check(&payg, &ledger, "op", late, now()))
            .expect_err("payg disallowed");
        assert!(
            matches!(&refused, Refused::Replan { reasons, .. } if reasons.iter().any(|r| r.code == ReasonCode::PaygDisallowed)),
            "{refused:?}"
        );
        // Its price rose over the budget while the apply waited.
        let dear = payg_row("payg", 0.90);
        assert_eq!(
            refused_code(json!({"allow_payg": true, "budget_per_hour": 0.5}), &dear),
            Err(vec![ReasonCode::Budget])
        );
    }

    #[test]
    fn a_replan_never_pays_more_than_the_plan_read() {
        let ledger = Ledger::empty("payg");
        // What a re-plan answers when the plan read `read` and the instance is `live` now.
        let replan = |extra: serde_json::Value, read: &ProviderRow, live: &ProviderRow| {
            let (plan, late) = plan_on(read, 2048, extra);
            assert_eq!(
                plan.apply.as_ref().and_then(|a| a.planned_cost.clone()),
                read.cost,
                "the apply carries the price the plan read"
            );
            planned(&plan)
                .admit(&accepted_check(live, &ledger, "op", late, now()))
                .map(|a| a.replanned())
                .map_err(|refused| {
                    assert_eq!(refused.error().reason, reason::SW_PLACEMENT_EXPIRED);
                    assert!(refused.to_string().contains("plan again"), "{refused}");
                    match refused {
                        Refused::Replan { reasons, .. } => reasons
                            .into_iter()
                            .map(|r| (r.code, r.detail))
                            .collect::<Vec<_>>(),
                        other => panic!("a re-plan refusal, got {other:?}"),
                    }
                })
        };
        let cheap = payg_row("payg", 0.10);
        let allowed = json!({"allow_payg": true});
        // The same price, and a lower one, are admitted.
        assert_eq!(replan(allowed.clone(), &cheap, &cheap), Ok(true));
        assert_eq!(
            replan(allowed.clone(), &cheap, &payg_row("payg", 0.05)),
            Ok(true)
        );
        // A price that rose while the apply waited is refused with no budget set...
        let refused = replan(allowed.clone(), &cheap, &payg_row("payg", 0.90)).expect_err("dearer");
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].0, ReasonCode::Budget);
        assert!(
            refused[0].1.contains("0.9") && refused[0].1.contains("0.1"),
            "{refused:?}"
        );
        // ...and under a budget looser than the price the plan read.
        let loose = json!({"allow_payg": true, "budget_per_hour": 1.0});
        let refused = replan(loose, &cheap, &payg_row("payg", 0.90)).expect_err("dearer");
        assert_eq!(refused[0].0, ReasonCode::Budget);
        // A price in another currency, or one that is not a number, is refused.
        let mut euros = payg_row("payg", 0.10);
        euros.cost = Some(sw_compute::Cost {
            per_hour: 0.10,
            currency: "EUR".into(),
        });
        let refused = replan(allowed.clone(), &cheap, &euros).expect_err("another currency");
        assert_eq!(refused[0].0, ReasonCode::Budget);
        let refused =
            replan(allowed.clone(), &cheap, &payg_row("payg", f64::NAN)).expect_err("not a number");
        assert_eq!(refused[0].0, ReasonCode::Budget);
        // A price that appeared where the plan read none is refused: nobody saw it.
        let unpriced = row("payg", Some(8192));
        let refused = replan(allowed.clone(), &unpriced, &cheap).expect_err("a price appeared");
        assert_eq!(
            refused.iter().map(|r| r.0).collect::<Vec<_>>(),
            [ReasonCode::PaygDisallowed, ReasonCode::Budget],
            "it turned pay-as-you-go, at a price nobody saw"
        );
        assert!(
            refused[1].1.contains("the plan read no price"),
            "{refused:?}"
        );
        // A price that is not a number where the plan read none is refused too.
        let refused = replan(allowed.clone(), &unpriced, &payg_row("payg", f64::NAN))
            .expect_err("not a number");
        assert!(
            refused.iter().any(|r| r.0 == ReasonCode::Budget),
            "{refused:?}"
        );
        // A fresh plan and apply at the dearer price is still admitted: only a re-plan compares.
        let dear = payg_row("payg", 0.90);
        let (plan, _) = plan_on(&cheap, 2048, allowed);
        assert!(
            planned(&plan)
                .admit(&accepted_check(&dear, &ledger, "op", now(), now()))
                .is_ok_and(|a| !a.replanned())
        );
    }

    #[test]
    fn a_replan_never_moves_onto_payg_billing_the_plan_did_not_show() {
        // The plan read an included pool at 0.036 an hour; the same price bills pay-as-you-go
        // by the time the apply runs, and the requirements allow pay-as-you-go.
        let economics = |billing_model| sw_compute::ProviderEconomics {
            currency: "USD".into(),
            billing_model,
            source: sw_compute::EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers: vec![sw_compute::PriceTier {
                size: "default".into(),
                vcpu: 2,
                memory_mib: 8192,
                running_usd_per_hour: 0.036,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: None,
            account_scope: None,
            server_ttl_exempt: false,
        };
        let mut pool = row("boat", Some(8192));
        pool.economics = Some(economics(sw_compute::BillingModel::IncludedPool));
        let mut payg = pool.clone();
        payg.economics = Some(economics(sw_compute::BillingModel::Payg));
        let ledger = Ledger::empty("boat");
        let (plan, late) = plan_on(&pool, 2048, json!({"allow_payg": true}));
        let apply = plan.apply.as_ref().expect("an apply");
        assert!(!apply.planned_payg);
        assert_eq!(apply.planned_cost.as_ref().map(|c| c.per_hour), Some(0.036));
        // Still an included pool: re-planned. Turned pay-as-you-go at the same price: refused.
        assert!(
            planned(&plan)
                .admit(&accepted_check(&pool, &ledger, "op", late, now()))
                .is_ok_and(|a| a.replanned())
        );
        let refused = planned(&plan)
            .admit(&accepted_check(&payg, &ledger, "op", late, now()))
            .expect_err("billing the plan did not show");
        let Refused::Replan { ref reasons, .. } = refused else {
            panic!("a re-plan refusal, got {refused:?}");
        };
        assert_eq!(
            reasons.iter().map(|r| r.code).collect::<Vec<_>>(),
            [ReasonCode::PaygDisallowed]
        );
        assert!(
            reasons[0].detail.contains("the plan read it as not"),
            "{reasons:?}"
        );
        // A plan that read pay-as-you-go says so, and an apply sent without the member is
        // refused on a pay-as-you-go instance.
        let (paying, late) = plan_on(&payg, 2048, json!({"allow_payg": true}));
        assert!(paying.apply.as_ref().is_some_and(|a| a.planned_payg));
        assert!(
            planned(&paying)
                .admit(&accepted_check(&payg, &ledger, "op", late, now()))
                .is_ok_and(|a| a.replanned())
        );
        let mut bare = paying.apply.clone().expect("an apply");
        bare.planned_payg = false;
        assert!(matches!(
            Planned(bare).admit(&accepted_check(&payg, &ledger, "op", late, now())),
            Err(Refused::Replan { .. })
        ));
    }

    #[test]
    fn a_replan_refuses_an_instance_whose_billing_alert_fired_while_the_apply_waited() {
        let fits = row("fits", Some(4096));
        let (plan, late) = plan_on(&fits, 2048, json!({}));
        let ledger = Ledger::empty("fits");
        let alerts = BTreeSet::from(["fits".to_owned()]);
        let refused = planned(&plan)
            .admit_with_alerts(&accepted_check(&fits, &ledger, "op", late, now()), &alerts)
            .expect_err("a billing alert");
        assert!(
            matches!(&refused, Refused::Replan { reasons, .. }
                if reasons.iter().any(|r| r.code == ReasonCode::BillingUnmanageable)),
            "{refused:?}"
        );
    }

    #[test]
    fn an_apply_that_waited_longer_than_the_replan_window_is_refused_expired() {
        let fits = row("fits", Some(4096));
        let (plan, _) = plan_on(&fits, 2048, json!({}));
        let ledger = Ledger::empty("fits");
        let at = |waited: SignedDuration| now().checked_add(waited).expect("later");
        let just_inside = at(REPLAN_WINDOW - SignedDuration::from_secs(1));
        assert!(
            planned(&plan)
                .admit(&accepted_check(&fits, &ledger, "op", just_inside, now()))
                .is_ok_and(|a| a.replanned())
        );
        // Reopened or resumed at the window's end, a day later, or accepted at the Unix epoch
        // as a call with no acceptance time is: refused as expired, never re-planned.
        for (ran, accepted) in [
            (at(REPLAN_WINDOW), now()),
            (at(SignedDuration::from_hours(72)), now()),
            (at(SignedDuration::from_mins(3)), Timestamp::UNIX_EPOCH),
        ] {
            assert_eq!(
                planned(&plan).admit(&accepted_check(&fits, &ledger, "op", ran, accepted)),
                Err(Refused::Expired { at: plan.expires }),
                "ran {ran}, accepted {accepted}"
            );
        }
    }

    #[test]
    fn an_apply_accepted_after_expiry_or_with_no_acceptance_time_is_refused_expired() {
        let fits = row("fits", Some(4096));
        let (plan, late) = plan_on(&fits, 2048, json!({}));
        let ledger = Ledger::empty("fits");
        for accepted in [None, Some(plan.expires), Some(late)] {
            let check = Check {
                accepted,
                ..check(&fits, &ledger, "op", late)
            };
            let refused = planned(&plan).admit(&check).expect_err("expired");
            assert_eq!(refused, Refused::Expired { at: plan.expires });
            assert_eq!(refused.error().reason, reason::SW_PLACEMENT_EXPIRED);
        }
    }

    #[test]
    fn a_replan_still_refuses_a_moved_configuration_another_owner_or_a_gone_instance() {
        let fits = row("fits", Some(4096));
        let (plan, late) = plan_on(&fits, 2048, json!({}));
        let ledger = Ledger::empty("fits");
        let mut moved = accepted_check(&fits, &ledger, "op", late, now());
        moved.configuration = Some("sha256:11");
        assert_eq!(
            planned(&plan).admit(&moved),
            Err(Refused::Configuration {
                read: "sha256:00".into(),
                now: "sha256:11".into()
            })
        );
        let mut elsewhere = accepted_check(&fits, &ledger, "op", late, now());
        elsewhere.here = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0";
        assert!(matches!(
            planned(&plan).admit(&elsewhere),
            Err(Refused::NotOwner { .. })
        ));
        let mut gone = accepted_check(&fits, &ledger, "op", late, now());
        gone.row = None;
        assert!(matches!(
            planned(&plan).admit(&gone),
            Err(Refused::NoInstance { .. })
        ));
    }

    #[test]
    fn placement_rejects_instance_whose_configured_tier_has_less_memory_than_asked() {
        let mut small_tier = row("boat-small", Some(16384));
        small_tier.economics = Some(sw_compute::ProviderEconomics {
            currency: "USD".into(),
            billing_model: sw_compute::BillingModel::IncludedPool,
            source: sw_compute::EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers: vec![sw_compute::PriceTier {
                size: "small".into(),
                vcpu: 2,
                memory_mib: 4096,
                running_usd_per_hour: 0.018,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: None,
            account_scope: None,
            server_ttl_exempt: false,
        });
        let mut large_tier = row("boat-full", Some(32768));
        large_tier.economics = Some(sw_compute::ProviderEconomics {
            currency: "USD".into(),
            billing_model: sw_compute::BillingModel::IncludedPool,
            source: sw_compute::EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers: vec![sw_compute::PriceTier {
                size: "large".into(),
                vcpu: 4,
                memory_mib: 16384,
                running_usd_per_hour: 0.072,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: None,
            account_scope: None,
            server_ttl_exempt: false,
        });
        let rows = [small_tier, large_tier];
        let plan = compose(
            requirements(16384),
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            7,
        )
        .expect("a plan");
        assert_eq!(
            plan.selected.as_ref().map(|s| s.instance.as_str()),
            Some("boat-full")
        );
        let small = plan
            .candidates
            .iter()
            .find(|c| c.instance == "boat-small")
            .expect("small candidate");
        assert!(!small.accepted);
        assert!(
            small
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::MemoryLimit)
        );
    }

    #[test]
    fn placement_filters_by_residency_jurisdiction_and_region() {
        use sw_compute::{DataJurisdiction, DataLocality, DataResidency};

        let mut local = row("local", Some(16384));
        local.data_locality = Some(DataLocality::local());

        let mut us_cloud = row("us-cloud", Some(16384));
        us_cloud.data_locality = Some(DataLocality {
            region: Some("iad1".into()),
            residency: Some(DataResidency::Us),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        });

        let mut eu_us_entity = row("eu-us-entity", Some(16384));
        eu_us_entity.data_locality = Some(DataLocality {
            region: Some("fra1".into()),
            residency: Some(DataResidency::Eu),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        });

        let mut eu_sov = row("eu-sovereign", Some(16384));
        eu_sov.data_locality = Some(DataLocality {
            region: Some("fr-par-1".into()),
            residency: Some(DataResidency::Eu),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        });

        let unknown = row("unknown-loc", Some(16384));
        let rows = [local, us_cloud, eu_us_entity, eu_sov, unknown];

        // 1. residency = eu accepts both eu-us-entity and eu-sovereign, rejects local/us/unknown.
        let req_eu = Requirements::read(json!({"memory_mib": 2048, "residency": "eu"})).unwrap();
        let plan_eu = compose(
            req_eu,
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            1,
        )
        .unwrap();
        let accepted_eu: Vec<&str> = plan_eu
            .candidates
            .iter()
            .filter(|c| c.accepted)
            .map(|c| c.instance.as_str())
            .collect();
        assert_eq!(accepted_eu, vec!["eu-us-entity", "eu-sovereign"]);
        for inst in ["local", "us-cloud", "unknown-loc"] {
            let c = plan_eu
                .candidates
                .iter()
                .find(|c| c.instance == inst)
                .unwrap();
            assert!(
                c.reasons.iter().any(|r| r.code == ReasonCode::Residency),
                "{inst} missing residency reason"
            );
        }

        // 2. residency = eu + jurisdiction = eu_sovereign accepts only eu-sovereign.
        let req_sov = Requirements::read(json!({
            "memory_mib": 2048,
            "residency": "eu",
            "jurisdiction": "eu_sovereign"
        }))
        .unwrap();
        let plan_sov = compose(
            req_sov,
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            1,
        )
        .unwrap();
        assert_eq!(
            plan_sov.selected.as_ref().map(|s| s.instance.as_str()),
            Some("eu-sovereign")
        );
        let eu_us_cand = plan_sov
            .candidates
            .iter()
            .find(|c| c.instance == "eu-us-entity")
            .unwrap();
        assert!(!eu_us_cand.accepted);
        assert!(
            eu_us_cand
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::Jurisdiction)
        );

        // 3. region = fra matches fra1 via prefix boundary.
        let req_fra = Requirements::read(json!({"memory_mib": 2048, "region": "fra"})).unwrap();
        let plan_fra = compose(
            req_fra,
            &rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            1,
        )
        .unwrap();
        assert_eq!(
            plan_fra.selected.as_ref().map(|s| s.instance.as_str()),
            Some("eu-us-entity")
        );
        let us_cand = plan_fra
            .candidates
            .iter()
            .find(|c| c.instance == "us-cloud")
            .unwrap();
        assert!(us_cand.reasons.iter().any(|r| r.code == ReasonCode::Region));
    }

    #[test]
    fn compose_fleet_selects_remote_eu_sovereign_peer_and_isolates_same_named_ledgers() {
        use sw_compute::{DataJurisdiction, DataLocality, DataResidency};

        const PEER: &str = "dmn_01M8AEV7GJ75BND1FYCVPB6HEZ";

        let mut local_docker = row("docker", Some(8192));
        local_docker.kind = "docker".into();
        local_docker.data_locality = Some(DataLocality::local());
        local_docker.economics = Some(sw_compute::ProviderEconomics::local_free(None));

        let mut peer_docker = row("docker", Some(24576));
        peer_docker.kind = "docker".into();
        peer_docker.data_locality = Some(DataLocality {
            region: Some("fr-par".into()),
            residency: Some(DataResidency::Eu),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        });
        peer_docker.economics = Some(sw_compute::ProviderEconomics::local_free(None));

        let fleet_rows = vec![
            FleetProvider {
                owner: HERE.into(),
                row: local_docker,
            },
            FleetProvider {
                owner: PEER.into(),
                row: peer_docker,
            },
        ];

        // Reserve all 8192 MiB on HERE/docker — must NOT reduce available memory on PEER/docker.
        let mut ledgers = BTreeMap::new();
        let local_ledger = Ledger {
            instance: "docker".into(),
            generation: 1,
            reserved_mib: 8192,
            placements: vec![Reservation::new("op_local", 8192)],
            daily_spend_micro_usd: BTreeMap::new(),
        };
        ledgers.insert((HERE.to_owned(), "docker".to_owned()), local_ledger);

        // 1. locality=fleet + residency=eu + jurisdiction=eu_sovereign selects PEER/docker.
        let req_fleet = Requirements::read(json!({
            "memory_mib": 2048,
            "locality": "fleet",
            "residency": "eu",
            "jurisdiction": "eu_sovereign"
        }))
        .unwrap();
        let plan_fleet = compose_fleet(
            req_fleet,
            &fleet_rows,
            HERE,
            &ledgers,
            &BTreeMap::new(),
            now(),
            1,
        )
        .unwrap();
        let selected = plan_fleet
            .selected
            .as_ref()
            .expect("selects remote EU peer");
        assert_eq!(selected.owner, PEER);
        assert_eq!(selected.instance, "docker");
        let peer_cand = plan_fleet
            .candidates
            .iter()
            .find(|c| c.owner == PEER)
            .unwrap();
        assert_eq!(peer_cand.available_mib, 24576);
        assert_eq!(
            plan_fleet.apply.as_ref().map(|a| a.owner.as_str()),
            Some(PEER)
        );

        // 2. locality=local rejects PEER/docker even when it matches residency & jurisdiction.
        let req_local = Requirements::read(json!({
            "memory_mib": 2048,
            "locality": "local",
            "residency": "eu",
            "jurisdiction": "eu_sovereign"
        }))
        .unwrap();
        let plan_local = compose_fleet(
            req_local,
            &fleet_rows,
            HERE,
            &ledgers,
            &BTreeMap::new(),
            now(),
            1,
        )
        .unwrap();
        assert!(plan_local.selected.is_none());
        let peer_rejected = plan_local
            .candidates
            .iter()
            .find(|c| c.owner == PEER)
            .unwrap();
        assert!(
            peer_rejected
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::Locality)
        );

        // 3. locality=<PEER> selects PEER/docker and rejects HERE/docker with Locality.
        let req_peer = Requirements::read(json!({
            "memory_mib": 2048,
            "locality": PEER
        }))
        .unwrap();
        let plan_peer = compose_fleet(
            req_peer,
            &fleet_rows,
            HERE,
            &ledgers,
            &BTreeMap::new(),
            now(),
            1,
        )
        .unwrap();
        assert_eq!(
            plan_peer.selected.as_ref().map(|s| s.owner.as_str()),
            Some(PEER)
        );
        let local_rejected = plan_peer
            .candidates
            .iter()
            .find(|c| c.owner == HERE)
            .unwrap();
        assert!(
            local_rejected
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::Locality)
        );

        // 4. Local pool member on "docker" must NOT match PEER/docker via prefer_for.
        let free = vec![PoolMember {
            pool: "warm".into(),
            machine: "docker/warm-1".into(),
            instance: "docker".into(),
        }];
        let preferred = prefer_for(plan_peer, HERE, &free).unwrap();
        assert!(preferred.pool_member.is_none());
        assert_eq!(
            preferred.selected.as_ref().map(|s| s.owner.as_str()),
            Some(PEER)
        );
    }

    #[test]
    fn federated_shared_account_deduplicates_across_peers_without_collapsing_local_profiles() {
        use sw_compute::{BillingModel, EconomicsSource, PriceTier, ProviderEconomics};

        const PEER: &str = "dmn_01M8AEV7GJ75BND1FYCVPB6HEZ";

        let boat_row = |instance: &str, mem_mib: u64, per_hour: f64| {
            let mut r = row(instance, Some(16384));
            r.kind = "boat".into();
            r.constraints.as_mut().unwrap().max_memory_mib = Some(mem_mib as u32);
            r.economics = Some(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::IncludedPool,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: None,
                tiers: vec![PriceTier {
                    size: instance.into(),
                    vcpu: 4,
                    memory_mib: mem_mib,
                    running_usd_per_hour: per_hour,
                    stopped_usd_per_day: None,
                    available: Some(true),
                    unavailable_reason: None,
                }],
                allowance: None,
                quotas: None,
                data_locality: None,
                notes: None,
                account_scope: Some("boat:acct-shared".into()),
                server_ttl_exempt: false,
            });
            r
        };

        let fleet_rows = vec![
            FleetProvider {
                owner: HERE.into(),
                row: boat_row("boat", 8192, 0.036),
            },
            FleetProvider {
                owner: PEER.into(),
                row: boat_row("boat", 8192, 0.036),
            },
            FleetProvider {
                owner: HERE.into(),
                row: boat_row("boat-small", 4096, 0.020),
            },
            FleetProvider {
                owner: HERE.into(),
                row: boat_row("boat-large", 16384, 0.072),
            },
        ];

        // Local owns 4096 MiB on (HERE, boat); peer holds an active 2048 MiB reservation on (PEER, boat).
        let mut owned_map = BTreeMap::new();
        owned_map.insert(
            (HERE.to_owned(), "boat".to_owned()),
            Owned {
                memory_mib: 4096,
                machines: vec!["boat/m-local".into()],
                unsized_machines: Vec::new(),
            },
        );
        let mut ledgers = BTreeMap::new();
        ledgers.insert(
            (HERE.to_owned(), "boat".to_owned()),
            Ledger {
                instance: "boat".into(),
                generation: 3,
                reserved_mib: 0,
                placements: Vec::new(),
                daily_spend_micro_usd: BTreeMap::new(),
            },
        );
        ledgers.insert(
            (PEER.to_owned(), "boat".to_owned()),
            Ledger {
                instance: "boat".into(),
                generation: 9,
                reserved_mib: 2048,
                placements: vec![Reservation::new("op_peer_res", 2048)],
                daily_spend_micro_usd: BTreeMap::new(),
            },
        );

        let plan = compose_fleet(
            requirements(4096),
            &fleet_rows,
            HERE,
            &ledgers,
            &owned_map,
            now(),
            1,
        )
        .expect("plan");

        // 1. Cross-daemon duplicate (PEER, boat) is collapsed; (HERE, boat) wins and both local
        //    named profiles boat-small and boat-large remain selectable.
        let instances: Vec<(&str, &str)> = plan
            .candidates
            .iter()
            .map(|c| (c.owner.as_str(), c.instance.as_str()))
            .collect();
        assert_eq!(
            instances,
            vec![(HERE, "boat"), (HERE, "boat-small"), (HERE, "boat-large")],
            "peer mirror of boat must be deduplicated while distinct local profiles remain"
        );

        // 2. Shared account_scope aggregates both local owned (4096 MiB) and peer reservation (2048 MiB),
        //    leaving 16384 - 4096 - 2048 = 10240 MiB while keeping (HERE, boat)'s own generation (3).
        let boat_cand = plan
            .candidates
            .iter()
            .find(|c| c.instance == "boat")
            .expect("boat candidate");
        assert_eq!(boat_cand.owner, HERE);
        assert_eq!(boat_cand.owned_mib, 4096);
        assert_eq!(boat_cand.available_mib, 10240);
        assert_eq!(boat_cand.generation, 3);

        // Both boat-small and boat-large remain accepted and see the shared-account capacity.
        for name in ["boat-small", "boat-large"] {
            let c = plan
                .candidates
                .iter()
                .find(|c| c.instance == name)
                .unwrap_or_else(|| panic!("{name} must remain present"));
            assert!(c.accepted, "{name} should be selectable: {:?}", c.reasons);
            assert_eq!(c.owned_mib, 4096);
            assert_eq!(c.available_mib, 10240);
        }

        // 3. When local (HERE, boat) is Unavailable, healthy (PEER, boat) wins deduplication AND
        //    still reflects the shared account_scope's local owned_mib (4096 MiB).
        let mut unhealthy_rows = fleet_rows.clone();
        unhealthy_rows[0].row.health = Health::Unavailable;
        let failover_plan = compose_fleet(
            requirements(8192),
            &unhealthy_rows,
            HERE,
            &ledgers,
            &owned_map,
            now(),
            1,
        )
        .expect("failover plan");
        let peer_boat = failover_plan
            .candidates
            .iter()
            .find(|c| c.instance == "boat")
            .expect("peer boat candidate");
        assert_eq!(peer_boat.owner, PEER);
        assert_eq!(peer_boat.owned_mib, 4096);
        assert_eq!(peer_boat.available_mib, 10240);
        assert_eq!(peer_boat.generation, 9);
    }

    #[test]
    fn compose_fleet_preserves_peer_explicitly_targeted_by_requirements_providers() {
        use sw_compute::{BillingModel, EconomicsSource, PriceTier, ProviderEconomics};

        const PEER: &str = "dmn_01M8AEV7GJ75BND1FYCVPB6HEZ";

        let make_boat = || {
            let mut r = row("boat", Some(16384));
            r.kind = "boat".into();
            r.economics = Some(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::IncludedPool,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: None,
                tiers: vec![PriceTier {
                    size: "default".into(),
                    vcpu: 4,
                    memory_mib: 8192,
                    running_usd_per_hour: 0.036,
                    stopped_usd_per_day: None,
                    available: Some(true),
                    unavailable_reason: None,
                }],
                allowance: None,
                quotas: None,
                data_locality: None,
                notes: None,
                account_scope: Some("boat:acct-shared".into()),
                server_ttl_exempt: false,
            });
            r
        };

        let fleet_rows = vec![
            FleetProvider {
                owner: HERE.into(),
                row: make_boat(),
            },
            FleetProvider {
                owner: PEER.into(),
                row: make_boat(),
            },
        ];

        let req = Requirements::read(json!({
            "memory_mib": 4096,
            "providers": [format!("{PEER}/boat")]
        }))
        .expect("requirements");

        let plan = compose_fleet(
            req,
            &fleet_rows,
            HERE,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now(),
            1,
        )
        .expect("plan");

        let selected = plan
            .selected
            .as_ref()
            .expect("explicitly targeted peer row must remain selectable");
        assert_eq!(selected.owner, PEER);
        assert_eq!(selected.instance, "boat");
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].owner, PEER);
        assert!(plan.candidates[0].accepted);
    }
}
