//! `placement.apply.v1` and `placement.release.v1`, the admission of a plan's memory at the
//! instance's own daemon and its undo, under an exclusive Lease on the instance's placements
//! ([`crate::placement`] holds the typestate each walks).

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_kernel_types::{EffectCall, Reverse, Undone};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::Family;
use crate::allowance::{
    AllowanceRequest, active_billing_alerts, active_daily_spend, active_sandbox_count,
    active_scope_reservations, enforce_compute_allowance_request, utc_date_string,
};
use crate::failure::ComputeFailure;
use crate::output::Placed;
use crate::placement::{
    Apply, Check, Ledger, Owned, Planned, Refused, Released, Reservation, SpendReservation,
};
use crate::plan::{ledgers, owned, provider_rows};

/// What an apply or a release records: the placement, whether it was released, and the
/// instance's ledger after it, which the `placements` View folds.
fn recorded(
    placement: &Reservation,
    released: bool,
    ledger: &Ledger,
    summary: String,
    replanned: bool,
) -> Ran<Placed> {
    let mut native = json!({"instance": ledger.instance, "generation": ledger.generation});
    if replanned {
        native["replanned"] = json!(true);
    }
    let output = Placed {
        placement: placement.clone(),
        released,
        ledger: ledger.clone(),
    };
    Ran::new(output, native, summary)
}

/// `placement.release.v1`'s arguments. Its Rust fields are optional where the schema
/// requires them: the decoder is written by hand and reads each member as text, as the
/// handler always did, so a release that names no instance or placement, or names one that is
/// not text, is refused with the release's own message, never serde's (tests/failures.json,
/// "release, wrong type"). `deny_unknown_fields` only shapes the schema.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleaseArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) owner: Option<String>,
    #[schemars(with = "String")]
    pub(crate) instance: Option<String>,
    #[schemars(with = "String")]
    pub(crate) placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) spend_scope: Option<String>,
}

impl<'de> Deserialize<'de> for ReleaseArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = Value::deserialize(deserializer)?;
        let text = |name: &str| {
            arguments
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        Ok(ReleaseArguments {
            owner: text("owner"),
            instance: text("instance"),
            placement: text("placement"),
            spend_scope: text("spend_scope"),
        })
    }
}

/// `placement.apply.v1`.
#[derive(Debug)]
pub(crate) struct ApplyWrite {
    pub(crate) family: Arc<Family>,
}

impl Verb for ApplyWrite {
    const NAME: &'static str = "placement.apply.v1";
    type Input = Apply;
    type Output = Placed;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Admit a placement plan atomically on its selected instance.",
            "Send a fresh placement.plan.v1 apply member unchanged.",
        )
        .avoid_when("Plan expired before sending, or selected nothing.")
        .prerequisite("fresh plan", Some("From placement.plan.v1."))
        .example(json!({
            "owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
            "instance": "local",
            "memory_mib": 2048,
            "requirements": {"memory_mib": 2048},
            "configuration": "sha256:9a0b3f4c1d2e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8",
            "resource_generation": 0,
            "plan_digest": "sha256:1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff00",
            "expires": "2026-11-08T12:02:00Z"
        }))
        .arguments(&[
            ("owner", "Owning daemon ID."),
            ("instance", "Selected instance ID."),
            ("memory_mib", "Memory in MiB."),
            ("requirements", "Plan requirements."),
            ("configuration", "Instance configuration Generation."),
            ("resource_generation", "Placement Generation."),
            ("plan_digest", "Plan digest."),
            ("expires", "Plan expiry."),
            ("spend_scope", "Atomic spend scope."),
            ("lease_minutes", "Lease minutes."),
            ("shards", "Reserved shard count."),
            (
                "planned_cost",
                "The instance's hourly price as the plan read it; a re-plan after expiry never pays more.",
            ),
            (
                "planned_payg",
                "Whether the plan read the instance as pay-as-you-go; a re-plan after expiry never moves onto it.",
            ),
        ])
    }

    async fn run(&self, apply: Apply, call: EffectCall<'_>) -> Result<Ran<Placed>, ComputeFailure> {
        let daemon = self.family.daemon()?;
        let now = daemon.now();
        let operation = call.attempt.operation.to_string();
        let ledgers = ledgers(daemon).await?;
        let ledger = ledgers
            .get(&apply.instance)
            .cloned()
            .unwrap_or_else(|| Ledger::empty(&apply.instance));
        // The same apply run again finds its own placement held.
        if let Some(held) = ledger.held(&operation) {
            return Ok(recorded(
                &held.reservation,
                false,
                &ledger,
                format!(
                    "Admitted {} MiB on {}; {} MiB reserved at placement Generation {}.",
                    held.reservation.memory_mib,
                    ledger.instance,
                    ledger.reserved_mib,
                    ledger.generation
                ),
                false,
            ));
        }
        let rows = provider_rows(daemon).await?;
        let instance = self.family.instance(&apply.instance);
        let row = instance.and_then(|_| rows.iter().find(|r| r.instance == apply.instance));
        let active_sandboxes = if call
            .delegation
            .and_then(|d| d.compute_allowance.as_ref())
            .and_then(|a| a.max_concurrent_sandboxes)
            .or_else(|| {
                self.family
                    .default_allowance
                    .as_ref()
                    .and_then(|a| a.max_concurrent_sandboxes)
            })
            .is_some()
        {
            active_sandbox_count(daemon).await
        } else {
            0
        };
        // Never trust caller-supplied spend_scope to split or bypass a person's allowance:
        // always derive the canonical host-wide spend scope from the authenticated principal.
        let _ = &apply.spend_scope;
        let person_id = if let Some(d) = call.delegation {
            d.for_person.to_string()
        } else if let Ok(Some(summary)) = daemon.operation(call.attempt.operation).await {
            summary.principal.to_string()
        } else {
            call.daemon.id.to_string()
        };
        let effective_spend_scope = format!("spend:person:{person_id}");
        let utc_date = utc_date_string(now);
        let daily_bucket_key = format!("daily_spend:{person_id}:{utc_date}");
        let (active_reserved_micro_usd, active_reserved_shards) =
            active_scope_reservations(&ledgers, &effective_spend_scope, &operation, now);
        let view_daily_spend = active_daily_spend(&ledgers, &daily_bucket_key);
        let daily_spend_micro_usd = self.family.daily_spend.combined_spent_excluding(
            &daily_bucket_key,
            view_daily_spend,
            &operation,
        );
        let estimate = enforce_compute_allowance_request(
            call.delegation,
            self.family.default_allowance.as_ref(),
            row,
            instance,
            &AllowanceRequest {
                memory_mib: Some(apply.memory_mib),
                lease_minutes: apply.lease_minutes,
                shards: apply.shards,
                active_sandboxes,
                active_reserved_micro_usd,
                active_reserved_shards,
                daily_spend_micro_usd,
            },
        )?;
        let record_spend = apply.lease_minutes.is_some()
            || apply.shards.is_some()
            || estimate.reserved_micro_usd.is_some()
            || self.family.default_allowance.is_some()
            || call
                .delegation
                .and_then(|d| d.compute_allowance.as_ref())
                .is_some();
        let spend = if record_spend {
            let lease_secs = i64::try_from(estimate.lease_seconds).unwrap_or(i64::MAX);
            SpendReservation {
                spend_scope: Some(effective_spend_scope),
                reserved_micro_usd: estimate.reserved_micro_usd,
                shards: Some(estimate.shards),
                expires_at: now.checked_add(SignedDuration::from_secs(lease_secs)).ok(),
                daily_bucket_key: Some(daily_bucket_key.clone()),
                daily_utc_date: Some(utc_date.clone()),
            }
        } else {
            SpendReservation::default()
        };
        let active_ledger = ledger.active_at(now);
        let configuration = instance.and_then(crate::providers::configuration);
        let here = daemon.info().id.to_string();
        let owned = owned(daemon).await?;
        let alerts = active_billing_alerts(&self.family, daemon).await;
        let check = Check {
            now,
            here: &here,
            row,
            configuration: configuration.as_deref(),
            ledger: &active_ledger,
            owned: Owned::on(&owned, &apply.instance),
            operation: &operation,
            accepted: Some(call.accepted),
        };
        let admitted = Planned(apply).admit_with_alerts(&check, &alerts)?;
        // The day's pay-as-you-go spend is reserved only once the placement is admitted, and
        // nothing awaits between here and the hold: a refusal or a dropped effect leaves no
        // reservation behind.
        let is_payg = row
            .and_then(|r| r.economics.as_ref().map(|e| e.billing_model))
            .or_else(|| {
                (row.is_some_and(|r| r.cost.is_some())
                    || instance.is_some_and(|i| i.placement.cost.is_some()))
                .then_some(sw_compute::BillingModel::Payg)
            })
            == Some(sw_compute::BillingModel::Payg);
        if is_payg
            && let Some(this_micro) = estimate.reserved_micro_usd
            && this_micro > 0
        {
            let max_day_micro = crate::allowance::effective_allowance(
                call.delegation,
                self.family.default_allowance.as_ref(),
            )?
            .and_then(|a| a.max_usd_per_day)
            .map(|cap| crate::allowance::usd_to_micro_usd_cap_checked(cap, "max_usd_per_day"))
            .transpose()?
            .unwrap_or(u64::MAX);
            if let Err(err) = self.family.daily_spend.try_reserve_placement(
                &operation,
                &daily_bucket_key,
                this_micro,
                &utc_date,
                view_daily_spend,
                max_day_micro,
            ) {
                return Err(match err {
                    sw_compute::ReserveError::Exceeded {
                        prior_micro_usd: prior_micro,
                    } => {
                        let prior_usd = (prior_micro as f64) / 1_000_000.0;
                        let total_usd =
                            (prior_micro.saturating_add(this_micro) as f64) / 1_000_000.0;
                        let cap_usd = (max_day_micro as f64) / 1_000_000.0;
                        ComputeFailure::Allowance(format!(
                            "projected UTC-day PAYG spend ${total_usd:.4} (daily_spent=${prior_usd:.4} + run=${:.4}) exceeds max_usd_per_day (${cap_usd:.4})",
                            estimate.estimated_run_usd.unwrap_or(0.0)
                        ))
                    }
                    sw_compute::ReserveError::Persist(msg) => ComputeFailure::Allowance(format!(
                        "failed to persist daily PAYG spend reservation for {operation} on {utc_date}: {msg}; failing closed"
                    )),
                });
            }
        }
        let replanned = admitted.replanned();
        let replan_note = if replanned {
            format!(
                " Re-planned on the same instance: the plan expired at {} while the apply waited.",
                admitted.expires()
            )
        } else {
            String::new()
        };
        let (held, next) = admitted.hold_with_spend(ledger, Some(now), spend);
        Ok(recorded(
            &held.reservation,
            false,
            &next,
            format!(
                "Admitted {} MiB on {}; {} MiB reserved at placement Generation {}.{replan_note}",
                held.reservation.memory_mib, next.instance, next.reserved_mib, next.generation
            ),
            replanned,
        ))
    }
}

/// `placement.release.v1`.
#[derive(Debug)]
pub(crate) struct ReleaseWrite {
    pub(crate) family: Arc<Family>,
}

impl Verb for ReleaseWrite {
    const NAME: &'static str = "placement.release.v1";
    type Input = ReleaseArguments;
    type Output = Placed;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Release an admitted placement on its instance.",
            "Work finished or cancelled; release the placement from sw://views/placements.",
        )
        .avoid_when("Compute still runs; stop it first.")
        .prerequisite("admitted placement", Some("From sw://views/placements."))
        .example(json!({"instance": "local", "placement": "op_01JBQ8M7A4C6E8G0J274N6Q8S0"}))
        .arguments(&[
            ("owner", "Owning daemon ID (default this daemon)."),
            ("instance", "Instance ID."),
            ("placement", "Placement apply Operation ID."),
            ("spend_scope", "Matching spend scope."),
        ])
    }

    async fn run(
        &self,
        args: ReleaseArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Placed>, ComputeFailure> {
        let ReleaseArguments {
            owner,
            instance,
            placement,
            spend_scope,
        } = args;
        let _ = &spend_scope;
        let (Some(instance), Some(placement)) = (instance, placement) else {
            return Err(ComputeFailure::ReleaseUnnamed);
        };
        let daemon = self.family.daemon()?;
        let here = daemon.info().id.to_string();
        if let Some(owner) = owner.filter(|o| *o != here) {
            return Err(Refused::NotOwner { owner, here }.into());
        }
        if self.family.instance(&instance).is_none() {
            return Err(Refused::NoInstance { instance }.into());
        }
        let ledger = ledgers(daemon)
            .await?
            .remove(&instance)
            .unwrap_or_else(|| Ledger::empty(&instance));
        let (released, next) = ledger.release(&placement);
        let (reservation, summary) = match released {
            Released::Freed(r) => {
                let summary = format!(
                    "Released {}'s {} MiB on {}; {} MiB reserved at placement Generation {}.",
                    r.operation, r.memory_mib, next.instance, next.reserved_mib, next.generation
                );
                (r, summary)
            }
            Released::Already { operation } => {
                let summary = format!(
                    "{operation} holds nothing on {}; nothing changed.",
                    next.instance
                );
                (Reservation::new(operation, 0), summary)
            }
        };
        Ok(recorded(&reservation, true, &next, summary, false))
    }
}

/// An apply's undo: the release of the placement it admitted.
pub(crate) fn release_of(undone: &Undone<'_>) -> Result<Reverse, String> {
    if undone.state != sw_kernel_types::TerminalKind::Succeeded {
        return Ok(Reverse::NoEffect(
            "the apply admitted nothing, so there is nothing to release".into(),
        ));
    }
    let member = |name: &str| undone.arguments.get(name).cloned().unwrap_or(Value::Null);
    let mut args = serde_json::Map::new();
    args.insert("owner".into(), member("owner"));
    args.insert("instance".into(), member("instance"));
    args.insert("placement".into(), json!(undone.operation.to_string()));
    if let Some(scope) = undone
        .arguments
        .get("spend_scope")
        .filter(|v| v.is_string())
    {
        args.insert("spend_scope".into(), scope.clone());
    }
    Ok(Reverse::With(Value::Object(args)))
}
