//! The recovery table (ownership design, decisions 2 and 3): what the kernel does with each
//! answer a reconcilable write's lookup gives, read by the class of the provider that gave
//! it. [`Recovery::of`] is the table, written once, and the kernel's step does what the row
//! it returns says. A new disposition or class fails the match here until its row is
//! written.
//!
//! The recovery budget bounds a pending answer, never the restart limit: the first pending
//! answer sets when the budget ends, every later one carries that instant in its receipt,
//! and an answer still pending at it ends the Operation unknown. No observation counts a
//! restart. An authoritative provider's unknown answer and a failed lookup of one are read
//! as pending within the same budget: at its end the unknown answer faults the Operation
//! `SW_PROVIDER_CLASS_BROKEN`, and the failed lookup ends it unknown.

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use crate::class::ProviderClass;
use crate::effect::{
    AbsenceBasis, Disposition, Observation, ProviderRevision, ReadAsPending, Receipt,
};
use crate::error::EffectError;

/// The shortest wait between two observations, so a provider that answers pending with no
/// delay cannot make the kernel ask again at the same instant.
pub const MIN_RETRY: SignedDuration = SignedDuration::from_secs(1);

/// The wait before asking an authoritative provider again after it answered unknown or
/// could not be asked: a runtime daemon restarting takes seconds, not one.
pub const UNANSWERED_RETRY: SignedDuration = SignedDuration::from_secs(10);

/// One row of the recovery table.
#[derive(Debug, Clone, PartialEq)]
pub enum Recovery {
    /// Completed: record the receipt and settle. The effect does not run again.
    Settle { receipt: Receipt },
    /// Pending within the budget: keep every Lease, wait on a `time:` subject at `next` and
    /// observe again. `read_as` names an authoritative provider's answer read as pending.
    ObserveAgain {
        observation: Observation,
        next: Timestamp,
        budget_ends: Timestamp,
        read_as: Option<ReadAsPending>,
    },
    /// Absent, with the revision that proves it: record the absence, and the next step runs
    /// the effect again under the same attempt.
    RunAgain {
        observation: Observation,
        proof: ProviderRevision,
        basis: AbsenceBasis,
    },
    /// The provider cannot say, the observation failed, or the budget ran out: end
    /// `outcome_unknown` with the resource's Leases kept.
    EndUnknown {
        provider: String,
        native: Value,
        why: Unresolved,
    },
    /// An authoritative provider still answered unknown when the budget ran out: its class
    /// is broken. End `faulted` with `SW_PROVIDER_CLASS_BROKEN`, the resource kept,
    /// and the scenario that reached it fails.
    Fault {
        provider: String,
        native: Value,
        ends: Timestamp,
    },
}

/// Why a reconciliation ended unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unresolved {
    /// An evidence-only provider answered that it cannot say.
    ProviderCannotSay,
    /// An evidence-only provider's lookup failed, which is not an answer.
    ObservationFailed,
    /// The provider still answered pending when the recovery budget ran out.
    BudgetSpent { ends: Timestamp },
    /// An authoritative provider could still not be asked when the budget ran out.
    UnreachableThroughBudget { ends: Timestamp },
}

impl Unresolved {
    /// The result's message.
    pub fn message(self) -> String {
        match self {
            Unresolved::ProviderCannotSay => {
                "the provider cannot say whether the effect happened".into()
            }
            Unresolved::ObservationFailed => {
                "the provider could not be asked whether the effect happened".into()
            }
            Unresolved::BudgetSpent { ends } => format!(
                "the provider still answered that the effect was under way when the recovery budget ran out at {ends}"
            ),
            Unresolved::UnreachableThroughBudget { ends } => format!(
                "the provider could still not be asked whether the effect happened when the recovery budget ran out at {ends}"
            ),
        }
    }
}

/// The budget's end and the next observation for an answer read as pending at `now`, or
/// `None` when the budget has run out.
fn within(
    retry: SignedDuration,
    budget: SignedDuration,
    carried: Option<Timestamp>,
    now: Timestamp,
) -> Result<(Timestamp, Timestamp), Timestamp> {
    let ends = carried.unwrap_or_else(|| now.checked_add(budget).unwrap_or(now));
    if now >= ends {
        return Err(ends);
    }
    // The last observation falls at the budget's end, not past it.
    let next = now
        .checked_add(retry.max(MIN_RETRY))
        .unwrap_or(ends)
        .min(ends);
    Ok((next, ends))
}

impl Recovery {
    /// The row for `answer` from a provider of `class`. `provider` names the instance asked,
    /// for a failed lookup; `budget` is the capability's recovery budget; `carried` is when
    /// the budget ends, if an earlier pending answer of this run set it.
    pub fn of(
        answer: Result<Disposition, EffectError>,
        class: &ProviderClass,
        provider: &str,
        budget: SignedDuration,
        carried: Option<Timestamp>,
        now: Timestamp,
    ) -> Recovery {
        let pending = |observation: Observation,
                       retry: SignedDuration,
                       read_as: Option<ReadAsPending>| {
            within(retry, budget, carried, now).map(|(next, budget_ends)| Recovery::ObserveAgain {
                observation,
                next,
                budget_ends,
                read_as,
            })
        };
        match (answer, class) {
            (Ok(Disposition::Completed { outcome, .. }), _) => {
                Recovery::Settle { receipt: outcome }
            }
            (Ok(Disposition::Pending { observation, retry }), _) => {
                let (provider, native) = (observation.provider.clone(), observation.native.clone());
                pending(observation, retry, None).unwrap_or_else(|ends| Recovery::EndUnknown {
                    provider,
                    native,
                    why: Unresolved::BudgetSpent { ends },
                })
            }
            (
                Ok(Disposition::Absent {
                    observation,
                    proof,
                    basis,
                }),
                _,
            ) => Recovery::RunAgain {
                observation,
                proof,
                basis,
            },
            (Ok(Disposition::Unknown { observation }), ProviderClass::EvidenceOnly) => {
                Recovery::EndUnknown {
                    provider: observation.provider,
                    native: observation.native,
                    why: Unresolved::ProviderCannotSay,
                }
            }
            (Ok(Disposition::Unknown { observation }), ProviderClass::Authoritative { .. }) => {
                let (provider, native) = (observation.provider.clone(), observation.native.clone());
                pending(observation, UNANSWERED_RETRY, Some(ReadAsPending::Unknown)).unwrap_or_else(
                    |ends| Recovery::Fault {
                        provider,
                        native,
                        ends,
                    },
                )
            }
            (Err(error), ProviderClass::EvidenceOnly) => Recovery::EndUnknown {
                provider: provider.to_owned(),
                native: json!({"error": error.message}),
                why: Unresolved::ObservationFailed,
            },
            (Err(error), ProviderClass::Authoritative { .. }) => {
                let native = json!({"error": error.message});
                let observation = Observation {
                    provider: provider.to_owned(),
                    native: native.clone(),
                };
                pending(
                    observation,
                    UNANSWERED_RETRY,
                    Some(ReadAsPending::LookupFailed),
                )
                .unwrap_or_else(|ends| Recovery::EndUnknown {
                    provider: provider.to_owned(),
                    native,
                    why: Unresolved::UnreachableThroughBudget { ends },
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::class::Chain;
    use crate::error::Code;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn seen() -> Observation {
        Observation {
            provider: "fake".into(),
            native: json!({"in_progress": true}),
        }
    }

    fn pending(retry: SignedDuration) -> Result<Disposition, EffectError> {
        Ok(Disposition::Pending {
            observation: seen(),
            retry,
        })
    }

    fn failed() -> Result<Disposition, EffectError> {
        Err(EffectError {
            code: Code::Failed,
            reason: crate::reason::SW_EFFECT_FAILED,
            message: "the socket refused".into(),
            chain: Vec::new(),
            retryable: false,
        })
    }

    fn unknown() -> Result<Disposition, EffectError> {
        Ok(Disposition::Unknown {
            observation: seen(),
        })
    }

    fn authoritative() -> ProviderClass {
        ProviderClass::Authoritative {
            chain: Chain::new(["fake"]).unwrap(),
        }
    }

    const BUDGET: SignedDuration = SignedDuration::from_mins(10);
    const EVIDENCE: ProviderClass = ProviderClass::EvidenceOnly;

    #[test]
    fn the_first_pending_answer_starts_the_budget_and_waits_its_retry() {
        let now = at("2026-11-08T10:00:00Z");
        let row = Recovery::of(
            pending(SignedDuration::from_secs(30)),
            &EVIDENCE,
            "fake",
            BUDGET,
            None,
            now,
        );
        assert_eq!(
            row,
            Recovery::ObserveAgain {
                observation: seen(),
                next: at("2026-11-08T10:00:30Z"),
                budget_ends: at("2026-11-08T10:10:00Z"),
                read_as: None,
            }
        );
    }

    #[test]
    fn a_later_pending_answer_keeps_the_budget_it_carries_and_looks_last_at_its_end() {
        let now = at("2026-11-08T10:09:50Z");
        let ends = at("2026-11-08T10:10:00Z");
        let row = Recovery::of(
            pending(SignedDuration::from_mins(1)),
            &EVIDENCE,
            "fake",
            BUDGET,
            Some(ends),
            now,
        );
        assert_eq!(
            row,
            Recovery::ObserveAgain {
                observation: seen(),
                next: ends,
                budget_ends: ends,
                read_as: None,
            }
        );
    }

    #[test]
    fn a_pending_answer_at_the_budgets_end_ends_unknown() {
        let ends = at("2026-11-08T10:10:00Z");
        let row = Recovery::of(
            pending(MIN_RETRY),
            &EVIDENCE,
            "fake",
            BUDGET,
            Some(ends),
            ends,
        );
        assert!(matches!(
            row,
            Recovery::EndUnknown { why: Unresolved::BudgetSpent { ends: e }, .. } if e == ends
        ));
    }

    #[test]
    fn a_pending_answer_with_no_delay_waits_the_shortest_retry() {
        let now = at("2026-11-08T10:00:00Z");
        let row = Recovery::of(
            pending(SignedDuration::ZERO),
            &EVIDENCE,
            "fake",
            BUDGET,
            None,
            now,
        );
        assert!(
            matches!(row, Recovery::ObserveAgain { next, .. } if next == at("2026-11-08T10:00:01Z"))
        );
    }

    #[test]
    fn completed_settles_absent_runs_again_and_unknown_or_a_failed_lookup_ends_unknown() {
        let now = at("2026-11-08T10:00:00Z");
        let receipt = Receipt {
            provider: "fake".into(),
            native: json!({}),
            output: Default::default(),
            summary: String::new(),
            resource_generation: None,
        };
        let completed = Ok(Disposition::Completed {
            outcome: receipt.clone(),
            observation: seen(),
        });
        assert_eq!(
            Recovery::of(completed, &EVIDENCE, "fake", BUDGET, None, now),
            Recovery::Settle { receipt }
        );
        let proof = ProviderRevision::new("fake@3").unwrap();
        let absent = Ok(Disposition::absent(seen(), "fake@3"));
        assert_eq!(
            Recovery::of(absent, &EVIDENCE, "fake", BUDGET, None, now),
            Recovery::RunAgain {
                observation: seen(),
                proof: proof.clone(),
                basis: AbsenceBasis::AttemptRecord,
            }
        );
        let from_state = Ok(Disposition::absent_from_state(seen(), "fake@3"));
        assert!(matches!(
            Recovery::of(from_state, &EVIDENCE, "fake", BUDGET, None, now),
            Recovery::RunAgain {
                basis: AbsenceBasis::ConvergingState,
                ..
            }
        ));
        assert!(matches!(
            Recovery::of(unknown(), &EVIDENCE, "fake", BUDGET, None, now),
            Recovery::EndUnknown {
                why: Unresolved::ProviderCannotSay,
                ..
            }
        ));
        assert!(matches!(
            Recovery::of(failed(), &EVIDENCE, "fake", BUDGET, None, now),
            Recovery::EndUnknown { why: Unresolved::ObservationFailed, ref provider, .. } if provider == "fake"
        ));
    }

    #[test]
    fn an_authoritative_unknown_is_pending_within_the_budget_and_broken_at_its_end() {
        let now = at("2026-11-08T10:00:00Z");
        let row = Recovery::of(unknown(), &authoritative(), "fake", BUDGET, None, now);
        assert_eq!(
            row,
            Recovery::ObserveAgain {
                observation: seen(),
                next: at("2026-11-08T10:00:10Z"),
                budget_ends: at("2026-11-08T10:10:00Z"),
                read_as: Some(ReadAsPending::Unknown),
            }
        );
        let ends = at("2026-11-08T10:10:00Z");
        assert!(matches!(
            Recovery::of(unknown(), &authoritative(), "fake", BUDGET, Some(ends), ends),
            Recovery::Fault { ends: e, .. } if e == ends
        ));
    }

    #[test]
    fn an_authoritative_failed_lookup_is_pending_within_the_budget_and_unknown_at_its_end() {
        let now = at("2026-11-08T10:00:00Z");
        let row = Recovery::of(failed(), &authoritative(), "fake", BUDGET, None, now);
        assert!(matches!(
            row,
            Recovery::ObserveAgain {
                read_as: Some(ReadAsPending::LookupFailed),
                ref observation,
                ..
            } if observation.native == json!({"error": "the socket refused"})
        ));
        let ends = at("2026-11-08T10:10:00Z");
        assert!(matches!(
            Recovery::of(failed(), &authoritative(), "fake", BUDGET, Some(ends), ends),
            Recovery::EndUnknown {
                why: Unresolved::UnreachableThroughBudget { .. },
                ..
            }
        ));
    }

    #[test]
    fn an_empty_revision_proves_no_absence() {
        assert!(ProviderRevision::new("").is_err());
        assert!(ProviderRevision::new("  ").is_err());
        assert_eq!(ProviderRevision::new("fake@3").unwrap().as_str(), "fake@3");
        assert!(matches!(
            Disposition::absent_from_state(seen(), " "),
            Disposition::Unknown { .. }
        ));
    }
}
