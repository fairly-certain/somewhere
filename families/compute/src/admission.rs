//! An admission's typestate (the module documentation of [`crate::placement`]): [`Planned`]
//! is admitted into [`Admitted`] or refused as [`Refused`]; an admission is held as [`Held`]
//! in the instance's [`Ledger`], which moves its Generation; a release of a held placement is
//! [`Released`].

use std::collections::BTreeSet;

use jiff::Timestamp;
use sw_kernel_types::EffectError;

use crate::failure::ComputeFailure;
use crate::placement::{Apply, Ledger, Owned, Rejection, Reservation, evaluate_with_alerts};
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
    /// The plan's expiry passed before the owner admitted it.
    #[error("the plan expired at {at} before it was admitted; plan again")]
    Expired { at: Timestamp },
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
}

impl Planned {
    /// Admits the placement or says why not, in the order a caller acts on: the plan's
    /// age, the owner, the instance, its configuration, its placement Generation, then the
    /// requirements against its row and ledger now.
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
        if check.now >= apply.expires {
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
        if check.ledger.generation != apply.resource_generation {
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
        if !judged.accepted {
            return Err(Refused::Rejected {
                instance: apply.instance,
                reasons: judged.reasons,
            });
        }
        Ok(Admitted {
            apply,
            operation: check.operation.to_owned(),
        })
    }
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
