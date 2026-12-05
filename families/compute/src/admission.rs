//! An admission's typestate (the module documentation of [`crate::placement`]): [`Planned`]
//! is admitted into [`Admitted`] or refused as [`Refused`]; an admission is held as [`Held`]
//! in the instance's [`Ledger`], which moves its Generation; a release of a held placement is
//! [`Released`].
//!
//! A plan's freshness is judged when its apply Operation was accepted, not when the apply's
//! effect runs ([`Check::accepted`]). An apply accepted after its plan expired is
//! [`Refused::Expired`], as is one whose effect runs more than
//! [`REPLAN_WINDOW`](crate::placement::REPLAN_WINDOW) after it was accepted. One accepted in
//! time whose effect runs after the expiry and within that window, because it waited on a
//! person's approval or on the instance's placement Lease, is re-planned at admission: pinned
//! to the same owner, instance and configuration and to the plan's own requirements, it is
//! judged again against the live row, ledger, owned machines and billing alerts, without the
//! placement Generation check, as a fresh plan would be. A re-plan never spends more than the
//! plan showed: it admits pay-as-you-go only when the requirements set `allow_payg: true`
//! and the plan read the instance as pay-as-you-go, and refuses a price above the one the plan read, a price in another currency, and a price
//! that appeared or can no longer be read. A re-plan that does not fit is
//! [`Refused::Replan`], which reserves nothing.

use std::collections::BTreeSet;

use jiff::Timestamp;
use sw_kernel_types::EffectError;

use crate::failure::ComputeFailure;
use crate::placement::{
    Apply, Ledger, Owned, REPLAN_WINDOW, ReasonCode, Rejection, Reservation, bills_payg,
    evaluate_with_alerts,
};
use crate::providers::ProviderRow;

/// A placement planned: a plan's apply arguments, not yet admitted.
#[derive(Debug, Clone, PartialEq)]
pub struct Planned(pub Apply);

/// A placement its owner admitted: the memory is free at the Generation the plan read, and
/// the instance still meets the requirements.
#[derive(Debug, Clone, PartialEq)]
pub struct Admitted {
    apply: Apply,
    operation: String,
    replanned: bool,
}

/// A placement the instance's ledger holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub reservation: Reservation,
}

/// A placement released, or one the ledger did not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Released {
    Freed(Reservation),
    Already { operation: String },
}

/// Why an apply was refused, each with the reason a caller acts on
/// ([`crate::failure::ComputeFailure`] gives each its code and reason).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Refused {
    /// The plan expired before its apply Operation was accepted.
    #[error("the plan expired at {at} before its apply was accepted; plan again")]
    Expired { at: Timestamp },
    /// The plan expired while its apply, accepted in time, waited, and the re-plan at
    /// admission on the same instance no longer fits. Nothing is reserved.
    #[error(
        "the plan expired at {at} while its apply waited, and a re-plan on {instance} no longer fits: {}; plan again",
        rejections(reasons)
    )]
    Replan {
        at: Timestamp,
        instance: String,
        reasons: Vec<Rejection>,
    },
    /// Another daemon owns the instance.
    #[error("{owner} owns that instance; this daemon is {here}")]
    NotOwner { owner: String, here: String },
    /// This daemon configures no such instance.
    #[error("no provider instance {instance} is configured here")]
    NoInstance { instance: String },
    /// The instance's configuration moved since the plan read it.
    #[error("the instance's configuration moved from {read} to {now} since the plan; plan again")]
    Configuration { read: String, now: String },
    /// The instance's placements moved since the plan read them.
    #[error(
        "the instance's placements moved to Generation {now} since the plan read {read}; plan again"
    )]
    Generation { read: u64, now: u64 },
    /// The instance no longer meets the requirements.
    #[error("{instance} no longer fits: {}", rejections(reasons))]
    Rejected {
        instance: String,
        reasons: Vec<Rejection>,
    },
}

/// Each rejection as `code: detail`, joined by semicolons.
fn rejections(reasons: &[Rejection]) -> String {
    reasons
        .iter()
        .map(|r| format!("{}: {}", r.code.as_str(), r.detail))
        .collect::<Vec<_>>()
        .join("; ")
}

impl Refused {
    /// The effect's error, with the contract's code.
    pub fn error(&self) -> EffectError {
        ComputeFailure::Refused(self.clone()).into()
    }
}

/// What an owner checks a planned placement against.
#[derive(Debug, Clone)]
pub struct Check<'a> {
    pub now: Timestamp,
    /// This daemon's ID.
    pub here: &'a str,
    /// The instance's providers row and its configuration Generation now, none when this
    /// daemon configures no such instance.
    pub row: Option<&'a ProviderRow>,
    pub configuration: Option<&'a str>,
    pub ledger: &'a Ledger,
    /// What owned machines hold on the instance now.
    pub owned: &'a Owned,
    /// The apply Operation.
    pub operation: &'a str,
    /// When the apply Operation was accepted. An apply accepted before its plan expired is
    /// re-planned when its effect runs after the expiry and within
    /// [`REPLAN_WINDOW`] of its acceptance; none, a time at or after the expiry, or a time
    /// longer ago than the window refuses an expired plan.
    pub accepted: Option<Timestamp>,
}

impl Planned {
    /// Admits the placement or says why not, in the order a caller acts on: the plan's
    /// age, the owner, the instance, its configuration, its placement Generation, then the
    /// requirements against its row and ledger now. An expired plan whose apply was accepted
    /// in time is re-planned (the module documentation): every check but the placement
    /// Generation stays, and pay-as-you-go needs `allow_payg: true`.
    pub fn admit(self, check: &Check<'_>) -> Result<Admitted, Refused> {
        self.admit_with_alerts(check, &BTreeSet::new())
    }

    /// Like [`Planned::admit`], also excluding instances/scopes with active
    /// `SW_BILLING_UNMANAGEABLE` alerts.
    pub fn admit_with_alerts(
        self,
        check: &Check<'_>,
        billing_alerts: &BTreeSet<String>,
    ) -> Result<Admitted, Refused> {
        let apply = self.0;
        let replanned = check.now >= apply.expires;
        if replanned
            && !check.accepted.is_some_and(|at| {
                at < apply.expires && check.now.duration_since(at) < REPLAN_WINDOW
            })
        {
            return Err(Refused::Expired { at: apply.expires });
        }
        if apply.owner != check.here {
            return Err(Refused::NotOwner {
                owner: apply.owner,
                here: check.here.to_owned(),
            });
        }
        let (Some(row), Some(configuration)) = (check.row, check.configuration) else {
            return Err(Refused::NoInstance {
                instance: apply.instance,
            });
        };
        if apply.configuration != configuration {
            return Err(Refused::Configuration {
                read: apply.configuration,
                now: configuration.to_owned(),
            });
        }
        // A re-plan reads the live ledger under the exclusive Lease, as a fresh plan would.
        if !replanned && check.ledger.generation != apply.resource_generation {
            return Err(Refused::Generation {
                read: apply.resource_generation,
                now: check.ledger.generation,
            });
        }
        let mut requirements = apply.requirements.clone();
        requirements.memory_mib = apply.memory_mib;
        let judged = evaluate_with_alerts(
            &requirements,
            row,
            check.here,
            true,
            check.ledger,
            check.owned,
            billing_alerts,
        );
        let mut reasons = judged.reasons;
        // Nobody approved pay-as-you-go spend for a re-plan unless the requirements said so:
        // an unset allow_payg counts as false here (evaluate already rejects an explicit false).
        if replanned && apply.requirements.allow_payg.is_none() && bills_payg(row) {
            reasons.push(Rejection {
                code: ReasonCode::PaygDisallowed,
                detail: format!(
                    "{} bills pay-as-you-go (payg) and a re-plan after the plan expired needs allow_payg: true",
                    row.instance
                ),
            });
        }
        // Nor for billing the plan did not show: an instance that turned pay-as-you-go while
        // the apply waited is refused whatever its price.
        if replanned
            && bills_payg(row)
            && !apply.planned_payg
            && !reasons.iter().any(|r| r.code == ReasonCode::PaygDisallowed)
        {
            reasons.push(Rejection {
                code: ReasonCode::PaygDisallowed,
                detail: format!(
                    "{} bills pay-as-you-go (payg) now, and the plan read it as not",
                    row.instance
                ),
            });
        }
        // A budget the price already broke says so itself.
        if replanned
            && let Some(dearer) = dearer(apply.planned_cost.as_ref(), judged.cost.as_ref())
            && !reasons.iter().any(|r| r.code == dearer.code)
        {
            reasons.push(dearer);
        }
        if !reasons.is_empty() {
            return Err(if replanned {
                Refused::Replan {
                    at: apply.expires,
                    instance: apply.instance,
                    reasons,
                }
            } else {
                Refused::Rejected {
                    instance: apply.instance,
                    reasons,
                }
            });
        }
        Ok(Admitted {
            apply,
            operation: check.operation.to_owned(),
            replanned,
        })
    }
}

/// Why a re-plan may not spend what the instance costs `now` when the plan read `planned`:
/// the price rose, changed currency, can no longer be read, or appeared where the plan read
/// none. None when it costs no more than the plan showed.
fn dearer(planned: Option<&sw_compute::Cost>, now: Option<&sw_compute::Cost>) -> Option<Rejection> {
    let (code, detail) = match (planned, now) {
        (None, None) => return None,
        (Some(planned), None) => (
            ReasonCode::CostUnknown,
            format!(
                "its price can no longer be read; the plan read {} {} an hour",
                planned.per_hour, planned.currency
            ),
        ),
        // Only a price known to be nothing passes: one that is not a number is refused.
        (None, Some(now))
            if !matches!(
                now.per_hour.partial_cmp(&0.0),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            ) =>
        {
            (
                ReasonCode::Budget,
                format!(
                    "it costs {} {} an hour now, and the plan read no price",
                    now.per_hour, now.currency
                ),
            )
        }
        (None, Some(_)) => return None,
        (Some(planned), Some(now)) if planned.currency != now.currency => (
            ReasonCode::Budget,
            format!(
                "it is priced in {} now, and the plan read {} {} an hour",
                now.currency, planned.per_hour, planned.currency
            ),
        ),
        // Only a price known to be no higher passes: one that is not a number is refused.
        (Some(planned), Some(now))
            if !matches!(
                now.per_hour.partial_cmp(&planned.per_hour),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            ) =>
        {
            (
                ReasonCode::Budget,
                format!(
                    "it costs {} {} an hour now, over the {} the plan read",
                    now.per_hour, now.currency, planned.per_hour
                ),
            )
        }
        (Some(_), Some(_)) => return None,
    };
    Some(Rejection { code, detail })
}

/// Optional atomic spend and lease metadata attached to an admitted [`Reservation`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpendReservation {
    pub spend_scope: Option<String>,
    pub reserved_micro_usd: Option<u64>,
    pub shards: Option<u32>,
    pub expires_at: Option<Timestamp>,
    pub daily_bucket_key: Option<String>,
    pub daily_utc_date: Option<String>,
}

impl Admitted {
    /// Whether the plan had expired and the apply was re-planned at admission.
    pub fn replanned(&self) -> bool {
        self.replanned
    }

    /// When the plan this admission came from expired.
    pub fn expires(&self) -> Timestamp {
        self.apply.expires
    }

    /// Holds the admitted memory in the next ledger, moving its Generation.
    pub fn hold(self, ledger: Ledger) -> (Held, Ledger) {
        self.hold_with_spend(ledger, None, SpendReservation::default())
    }

    /// Holds the admitted memory and optional atomic spend/lease metadata in the next ledger,
    /// pruning expired reservations at `now` when supplied and moving its Generation.
    pub fn hold_with_spend(
        self,
        ledger: Ledger,
        now: Option<Timestamp>,
        spend: SpendReservation,
    ) -> (Held, Ledger) {
        let mut next = match now {
            Some(ts) => ledger.active_at(ts),
            None => ledger,
        };
        let reservation = Reservation {
            operation: self.operation,
            memory_mib: self.apply.memory_mib,
            spend_scope: spend.spend_scope,
            reserved_micro_usd: spend.reserved_micro_usd,
            shards: spend.shards,
            expires_at: spend.expires_at,
        };
        if let (Some(bucket_key), Some(utc_date), Some(micro_usd)) = (
            spend.daily_bucket_key,
            spend.daily_utc_date,
            spend.reserved_micro_usd,
        ) && micro_usd > 0
        {
            next.daily_spend_micro_usd
                .retain(|k, _| k.ends_with(&utc_date));
            let entry = next.daily_spend_micro_usd.entry(bucket_key).or_insert(0);
            *entry = entry.saturating_add(micro_usd);
        }
        next.generation += 1;
        next.reserved_mib += reservation.memory_mib;
        next.placements.push(reservation.clone());
        (Held { reservation }, next)
    }
}

impl Held {
    /// Releases the held memory in the next ledger, moving its Generation.
    pub fn release(self, ledger: Ledger) -> (Released, Ledger) {
        let mut next = ledger;
        next.generation += 1;
        next.reserved_mib = next
            .reserved_mib
            .saturating_sub(self.reservation.memory_mib);
        next.placements
            .retain(|p| p.operation != self.reservation.operation);
        (Released::Freed(self.reservation), next)
    }
}
