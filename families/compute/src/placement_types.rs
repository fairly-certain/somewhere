//! Core placement data types: rejection codes, placement ledger, owned machine
//! reservations, and capacity standing.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_verb::schemars::JsonSchema;

use crate::admission::{Held, Released};
use crate::providers::ProviderRow;
use crate::requirements::Requirements;

/// Why a candidate was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    Unhealthy,
    OwnerUnavailable,
    Locality,
    ProviderNotAllowed,
    Architecture,
    Persistence,
    Isolation,
    Capability,
    MemoryLimit,
    CapacityUnknown,
    Capacity,
    CostUnknown,
    Budget,
    QuotaExhausted,
    Residency,
    Jurisdiction,
    Region,
    TagMismatch,
    PaygDisallowed,
    BillingUnmanageable,
}

impl ReasonCode {
    /// The code a `PlacementReason` writes.
    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::Unhealthy => "unhealthy",
            ReasonCode::OwnerUnavailable => "owner_unavailable",
            ReasonCode::Locality => "locality",
            ReasonCode::ProviderNotAllowed => "provider_not_allowed",
            ReasonCode::Architecture => "architecture",
            ReasonCode::Persistence => "persistence",
            ReasonCode::Isolation => "isolation",
            ReasonCode::Capability => "capability",
            ReasonCode::MemoryLimit => "memory_limit",
            ReasonCode::CapacityUnknown => "capacity_unknown",
            ReasonCode::Capacity => "capacity",
            ReasonCode::CostUnknown => "cost_unknown",
            ReasonCode::Budget => "budget",
            ReasonCode::QuotaExhausted => "quota_exhausted",
            ReasonCode::Residency => "residency",
            ReasonCode::Jurisdiction => "jurisdiction",
            ReasonCode::Region => "region",
            ReasonCode::TagMismatch => "tag_mismatch",
            ReasonCode::PaygDisallowed => "payg_disallowed",
            ReasonCode::BillingUnmanageable => "billing_unmanageable",
        }
    }
}

/// One reason a candidate was rejected, as the contract's `PlacementReason` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejection {
    pub code: ReasonCode,
    pub detail: String,
}

/// One instance's admitted placements: the contract's `PlacementLedger`, a row of the
/// `placements` View. Its Generation moves on every admission and release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub instance: String,
    pub generation: u64,
    pub reserved_mib: u64,
    pub placements: Vec<Reservation>,
    /// Durable per-person UTC-day accumulated PAYG spend in micro-USD keyed by
    /// `daily_spend:<person>:<YYYY-MM-DD>`. Retained across normal placement releases.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub daily_spend_micro_usd: BTreeMap<String, u64>,
}

/// One admitted placement: the apply Operation, its memory, and optional atomic spend/lease
/// reservation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub operation: String,
    pub memory_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl Reservation {
    /// A basic memory-only reservation with no spend scope or expiry metadata.
    pub fn new(operation: impl Into<String>, memory_mib: u64) -> Self {
        Self {
            operation: operation.into(),
            memory_mib,
            spend_scope: None,
            reserved_micro_usd: None,
            shards: None,
            expires_at: None,
        }
    }

    /// Reports whether this reservation's lease has expired at `now`.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }
}

/// What owners hold on one instance (F43): the machines the ownership ledger lists as owned
/// there, and the memory of those whose size the `machines` View states. An owned machine
/// keeps its memory whether it runs, rests or stands unknown, until its owner releases it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owned {
    pub memory_mib: u64,
    pub machines: Vec<String>,
    /// Owned machines whose size the `machines` View does not state: they hold nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsized_machines: Vec<String>,
}

impl Owned {
    /// What owners hold on `instance`, nothing when they hold nothing there.
    pub fn on<'a>(owned: &'a BTreeMap<String, Owned>, instance: &str) -> &'a Owned {
        static NONE: Owned = Owned {
            memory_mib: 0,
            machines: Vec::new(),
            unsized_machines: Vec::new(),
        };
        owned.get(instance).unwrap_or(&NONE)
    }
}

impl Ledger {
    /// An instance with nothing admitted yet, at Generation 0.
    pub fn empty(instance: &str) -> Ledger {
        Ledger {
            instance: instance.to_owned(),
            generation: 0,
            reserved_mib: 0,
            placements: Vec::new(),
            daily_spend_micro_usd: BTreeMap::new(),
        }
    }

    /// The placement the apply Operation `operation` holds, if it holds one.
    pub fn held(&self, operation: &str) -> Option<Held> {
        self.placements
            .iter()
            .find(|p| p.operation == operation)
            .map(|p| Held {
                reservation: p.clone(),
            })
    }

    /// Returns a view of this ledger with expired reservations removed at `now` and
    /// `reserved_mib` recomputed from the remaining active reservations.
    pub fn active_at(&self, now: Timestamp) -> Ledger {
        if !self.placements.iter().any(|p| p.is_expired(now)) {
            return self.clone();
        }
        let placements: Vec<Reservation> = self
            .placements
            .iter()
            .filter(|p| !p.is_expired(now))
            .cloned()
            .collect();
        let reserved_mib = placements.iter().map(|p| p.memory_mib).sum();
        Ledger {
            instance: self.instance.clone(),
            generation: self.generation,
            reserved_mib,
            placements,
            daily_spend_micro_usd: self.daily_spend_micro_usd.clone(),
        }
    }

    /// Releases `operation`'s placement: the next ledger without it, or this one unchanged
    /// when it holds none.
    pub fn release(self, operation: &str) -> (Released, Ledger) {
        match self.held(operation) {
            Some(held) => held.release(self),
            None => (
                Released::Already {
                    operation: operation.to_owned(),
                },
                self,
            ),
        }
    }
}

/// Where an instance's capacity stands against one ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Neither the configuration nor the host states a capacity: no admission can be
    /// atomic.
    Unknown,
    /// The ask fits in what is free.
    Fits { available: u64 },
    /// Less is free than asked.
    Short { available: u64, total: u64 },
}

impl Standing {
    /// The standing of an ask of `asked` MiB on `row` with `ledger` reserved by placements
    /// and `owned` held by owned machines.
    pub fn of(row: &ProviderRow, ledger: &Ledger, owned: &Owned, asked: u64) -> Standing {
        if !row.capacity.known {
            return Standing::Unknown;
        }
        let total = row.capacity.memory_mib;
        let available = total
            .saturating_sub(ledger.reserved_mib)
            .saturating_sub(owned.memory_mib);
        if available >= asked {
            Standing::Fits { available }
        } else {
            Standing::Short { available, total }
        }
    }

    /// The memory still free, 0 when unknown.
    pub fn available(self) -> u64 {
        match self {
            Standing::Unknown => 0,
            Standing::Fits { available } | Standing::Short { available, .. } => available,
        }
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// One instance as a plan judged it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub owner: String,
    pub instance: String,
    pub kind: String,
    pub accepted: bool,
    pub reasons: Vec<Rejection>,
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(openapi): nullable: true, null when unknown
    pub cost: Option<sw_compute::Cost>,
    pub cost_known: bool,
    pub available_mib: u64,
    /// The memory owned machines hold on the instance (F43), beside what placements reserve.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub owned_mib: u64,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_model: Option<sw_compute::BillingModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economics_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_locality: Option<sw_compute::DataLocality>,
}

/// One instance at its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub owner: String,
    pub instance: String,
}

/// One Generation a plan read and pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Read {
    pub owner: String,
    pub instance: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
}

/// `placement.apply.v1`'s arguments: the contract's `PlacementApply`. Its schema is the
/// apply's input, and its Rust name is part of a refusal a client reads ("expected struct
/// Apply with 8 elements", tests/failures.json).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct Apply {
    pub owner: String,
    pub instance: String,
    #[schemars(schema_with = "crate::schema::positive")]
    pub memory_mib: u64,
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub requirements: Requirements,
    pub configuration: String,
    #[schemars(schema_with = "crate::schema::count")]
    pub resource_generation: u64,
    pub plan_digest: String,
    #[schemars(schema_with = "sw_verb::schema::string")]
    pub expires: Timestamp,
    /// Optional atomic spend-accounting scope (for example `spend:alice@host`) serialized under
    /// an exclusive Lease so concurrent applies cannot overspend a shared cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub spend_scope: Option<String>,
    /// Optional lease duration in minutes used for worst-case PAYG spend estimation and
    /// automatic reservation expiry (defaults to `compute_allowance.default_lease_minutes` or 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::positive")]
    pub lease_minutes: Option<u32>,
    /// Optional parallel shard count (defaults to 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::positive")]
    pub shards: Option<u32>,
    /// The selected instance's hourly price as the plan read it, where it was known. An apply
    /// that waits past the plan's expiry is re-planned only at a price no higher than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub planned_cost: Option<sw_compute::Cost>,
    /// Whether the selected instance billed pay-as-you-go when the plan read it. An apply that
    /// waits past the plan's expiry is never re-planned onto pay-as-you-go billing the plan did
    /// not show.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub planned_payg: bool,
}

/// A free member of a pool a plan prefers over a new machine (checkpoints-grants-pools.md,
/// "Phase D3: pools"): the contract's `PlacementPoolMember`. The caller borrows it with
/// `pool.borrow.v1` instead of applying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolMember {
    pub pool: String,
    pub machine: String,
    pub instance: String,
}

/// A placement plan: the contract's `PlacementPlan`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub contract_version: u32,
    pub requirements: Requirements,
    pub candidates: Vec<Candidate>,
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(openapi): nullable: true when nothing fits
    pub selected: Option<Target>,
    pub read: Vec<Read>,
    pub read_at: Timestamp,
    pub expires: Timestamp,
    pub plan_digest: String,
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(openapi): nullable: true when nothing fits
    pub apply: Option<Apply>,
    /// A free pool member on an instance that fits, preferred over a new machine: with one,
    /// `selected` is its instance and `apply` is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_member: Option<PoolMember>,
}

impl Plan {
    /// One sentence for a person.
    pub fn summary(&self) -> String {
        let accepted = self.candidates.iter().filter(|c| c.accepted).count();
        match &self.selected {
            None => format!(
                "No instance fits: {} candidates, all rejected.",
                self.candidates.len()
            ),
            Some(t) => format!(
                "{accepted} of {} candidates fit; first fit {} on {}.",
                self.candidates.len(),
                t.instance,
                t.owner
            ),
        }
    }
}

/// One provider row paired with the daemon that owns it.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetProvider {
    pub owner: String,
    pub row: ProviderRow,
}

/// What owners hold on each instance, from the ownership View's rows and the machines
/// View's. A row with no owner, unaccounted work, holds nothing: nothing owns it.
pub fn holding(ledger: &[Value], machines: &[Value]) -> BTreeMap<String, Owned> {
    let sized: BTreeMap<&str, (&str, Option<u64>)> = machines
        .iter()
        .filter_map(|row| {
            let current = row.get("current")?;
            Some((
                current.get("machine")?.as_str()?,
                (
                    current.get("provider_instance")?.as_str()?,
                    current.get("memory_mib").and_then(Value::as_u64),
                ),
            ))
        })
        .collect();
    let mut owned: BTreeMap<String, Owned> = BTreeMap::new();
    for row in ledger.iter().filter(|r| !r["owner"].is_null()) {
        let Some(resource) = row["resource"].as_str() else {
            continue;
        };
        let Some((instance, memory)) = sized.get(resource) else {
            continue;
        };
        let held = owned.entry((*instance).to_owned()).or_default();
        held.machines.push(resource.to_owned());
        match memory {
            Some(mib) => held.memory_mib += mib,
            None => held.unsized_machines.push(resource.to_owned()),
        }
    }
    owned
}
