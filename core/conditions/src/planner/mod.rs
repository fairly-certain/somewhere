//! Pure, bounded, deterministic planner over conditions and offers
//! (facts-and-offers.md, decisions 6, 7, 8, 9, "The planner").
//!
//! Zero kind or product names appear here: offers are matched strictly by their declared
//! condition types, `carries` bounds, `uses` tags, `owns` / `touches_unowned` lists, and
//! Decision checks on `access.v1` prerequisites.

mod solve;

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{Condition, ConditionRow, DEFAULT_SCOPE, Holds, Offer};
use solve::{EvalBudget, offer_covers_all, satisfy_offer_prereqs};

/// Maximum prerequisite recursion depth (decision 6).
pub const MAX_DEPTH: usize = 4;
/// Maximum candidate evaluations per plan (decision 6).
pub const MAX_CANDIDATES: usize = 64;
/// Maximum verifying reads scheduled by one plan (decision 6).
pub const MAX_VERIFY_READS: usize = 16;

/// Pure policy outcome for a new access relationship (`access:<principal>/<destination>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AccessDecision {
    Allow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_id: Option<String>,
    },
    Ask {
        resource: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        save_pattern: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_id: Option<String>,
    },
    Deny {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_id: Option<String>,
    },
}

/// Pure Decision evaluator consulted for `access.v1` requirements (decision 9).
pub trait AccessChecker {
    fn check(&self, principal: &str, destination: &str, scope: &str) -> AccessDecision;
}

/// Closure-backed [`AccessChecker`] for tests and pure callers.
pub struct FnAccessChecker<F>(pub F);

impl<F> std::fmt::Debug for FnAccessChecker<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FnAccessChecker").finish_non_exhaustive()
    }
}

impl<F> AccessChecker for FnAccessChecker<F>
where
    F: Fn(&str, &str, &str) -> AccessDecision,
{
    fn check(&self, principal: &str, destination: &str, scope: &str) -> AccessDecision {
        (self.0)(principal, destination, scope)
    }
}

/// Requested conditions and hard constraints submitted to the planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    pub subject: String,
    #[serde(default = "crate::model::default_scope")]
    pub scope: String,
    pub requirements: Vec<Condition>,
    /// Tags excluded by `--without <tag>` (decision 7: hard constraint).
    #[serde(default)]
    pub without: Vec<String>,
    /// Optional explicit instance allow-list (`--on <instance>`).
    #[serde(default)]
    pub allowed_instances: Vec<String>,
    /// Ordered preference list of offer names (no numeric score; decision 6).
    #[serde(default)]
    pub preferences: Vec<String>,
}

/// Pure inputs to [`plan`].
pub struct PlanInput<'a> {
    pub request: &'a PlanRequest,
    pub offers: &'a [Offer],
    pub conditions: &'a [ConditionRow],
    pub subject_generations: &'a BTreeMap<String, u64>,
    pub now: Timestamp,
    pub access: &'a dyn AccessChecker,
}

impl std::fmt::Debug for PlanInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanInput")
            .field("request", &self.request)
            .field("offers_len", &self.offers.len())
            .field("conditions_len", &self.conditions.len())
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// Overall planner outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    /// Every requested condition is already satisfied by current checked rows.
    Satisfied,
    /// One deterministic plan was selected.
    Selected,
    /// Two or more unranked valid candidates differ in what they establish or touch.
    Choice,
    /// No valid offer satisfies every unmet requirement.
    Unmet,
    /// Search reached a planner bound (depth, candidates, or verify reads).
    Incomplete,
}

/// Outcome for one evaluated candidate offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    Selected,
    Valid,
    ExcludedByConstraint,
    UnsatisfiedPrerequisite,
    Cycle,
    RequiresExternalAction,
    AccessDenied,
    BoundExceeded,
}

/// One step in a selected or choice plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub offer: String,
    pub instance: String,
    pub establishes: Vec<String>,
    pub owns: Vec<String>,
    pub needs_approval: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asks: Vec<AccessDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decision_ids: Vec<String>,
}

/// An external action required on a shared/unowned resource (decision 8: never selected as a step).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanAction {
    pub offer: String,
    pub unowned_resources: Vec<String>,
    pub detail: String,
}

/// Detailed explain record for one candidate evaluated by the planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCandidate {
    pub offer: String,
    pub instance: String,
    pub state: CandidateState,
    pub reason: String,
    pub steps: Vec<PlanStep>,
    pub needs_approval: bool,
    pub verify_reads: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub condition_rows_read: Vec<String>,
}

/// Deterministic, explainable output of [`plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanResult {
    pub scope: String,
    pub status: PlanStatus,
    pub digest: String,
    pub satisfied: Vec<String>,
    pub unmet: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    pub steps: Vec<PlanStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    pub candidates: Vec<PlanCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<PlanAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
}

/// Computes a pure, bounded, deterministic plan for `input`.
pub fn plan(input: &PlanInput<'_>) -> PlanResult {
    let scope = if input.request.scope.is_empty() {
        DEFAULT_SCOPE.to_owned()
    } else {
        input.request.scope.clone()
    };

    let mut current_rows: BTreeMap<String, &ConditionRow> = BTreeMap::new();
    for row in input.conditions {
        if row.holds != Holds::True {
            continue;
        }
        let subject_gen = row
            .condition
            .arguments
            .get("from")
            .or_else(|| row.condition.arguments.get("machine"))
            .and_then(Value::as_str)
            .and_then(|s| input.subject_generations.get(s).copied());
        if !row.is_current(input.now, subject_gen) {
            continue;
        }
        if let Ok(digest) = row.condition.canonical_digest() {
            current_rows.insert(digest, row);
        }
    }

    let mut req_by_digest: BTreeMap<String, Condition> = BTreeMap::new();
    for req in &input.request.requirements {
        let mut norm = req.clone();
        if norm.scope.is_empty() {
            norm.scope = scope.clone();
        }
        if let Ok(d) = norm.canonical_digest() {
            norm.digest = d.clone();
            req_by_digest.insert(d, norm);
        }
    }

    let mut satisfied = Vec::new();
    let mut unmet = Vec::new();
    for (digest, cond) in &req_by_digest {
        if current_rows.contains_key(digest) {
            satisfied.push(digest.clone());
        } else {
            unmet.push(cond.clone());
        }
    }

    if unmet.is_empty() {
        return finalize_result(PlanResult {
            scope,
            status: PlanStatus::Satisfied,
            digest: String::new(),
            satisfied,
            unmet: Vec::new(),
            selected: None,
            steps: Vec::new(),
            choices: Vec::new(),
            candidates: Vec::new(),
            actions: Vec::new(),
            incomplete_reason: None,
        });
    }

    let mut sorted_offers: Vec<&Offer> = input.offers.iter().collect();
    sorted_offers.sort_by(|a, b| {
        a.offer
            .cmp(&b.offer)
            .then_with(|| a.instance.cmp(&b.instance))
    });

    let without: BTreeSet<&str> = input.request.without.iter().map(String::as_str).collect();
    let allowed: BTreeSet<&str> = input
        .request
        .allowed_instances
        .iter()
        .map(String::as_str)
        .collect();

    let mut budget = EvalBudget::default();
    let mut candidates = Vec::new();
    let mut actions = Vec::new();

    for offer in &sorted_offers {
        if !offer_covers_all(offer, &unmet) {
            continue;
        }
        if !budget.tick_candidate() {
            candidates.push(rejected(
                offer,
                CandidateState::BoundExceeded,
                format!("candidate limit {MAX_CANDIDATES} reached"),
            ));
            continue;
        }
        if let Some(tag) = offer.uses.iter().find(|u| without.contains(u.as_str())) {
            candidates.push(rejected(
                offer,
                CandidateState::ExcludedByConstraint,
                format!("excluded by constraint: uses tag {tag:?}"),
            ));
            continue;
        }
        if !allowed.is_empty() && !allowed.contains(offer.instance.as_str()) {
            candidates.push(rejected(
                offer,
                CandidateState::ExcludedByConstraint,
                format!(
                    "excluded by constraint: instance {:?} not allowed",
                    offer.instance
                ),
            ));
            continue;
        }
        if !offer.touches_unowned.is_empty() {
            let detail = format!(
                "offer {:?} touches unowned resource(s): {}",
                offer.offer,
                offer.touches_unowned.join(", ")
            );
            actions.push(PlanAction {
                offer: offer.offer.clone(),
                unowned_resources: offer.touches_unowned.clone(),
                detail: detail.clone(),
            });
            candidates.push(rejected(
                offer,
                CandidateState::RequiresExternalAction,
                detail,
            ));
            continue;
        }

        let mut active_path: BTreeSet<String> = unmet.iter().map(|u| u.digest.clone()).collect();
        let mut steps = Vec::new();
        let mut rows_read = BTreeSet::new();
        let mut asks = Vec::new();
        let mut decision_ids = Vec::new();

        let prereq_outcome = satisfy_offer_prereqs(
            offer,
            &unmet,
            &scope,
            &sorted_offers,
            &current_rows,
            &without,
            &allowed,
            input.access,
            &mut active_path,
            1,
            &mut budget,
            &mut steps,
            &mut rows_read,
            &mut asks,
            &mut decision_ids,
        );

        let verify_reads = unmet.len();
        if verify_reads > MAX_VERIFY_READS {
            let reason =
                format!("verify reads {verify_reads} exceeds plan bound {MAX_VERIFY_READS}");
            budget.bound_hit = Some(reason.clone());
            candidates.push(PlanCandidate {
                offer: offer.offer.clone(),
                instance: offer.instance.clone(),
                state: CandidateState::BoundExceeded,
                reason,
                steps: Vec::new(),
                needs_approval: false,
                verify_reads,
                condition_rows_read: rows_read.into_iter().collect(),
            });
            continue;
        }

        match prereq_outcome {
            Ok(()) => {
                let needs_approval = !asks.is_empty() || steps.iter().any(|s| s.needs_approval);
                steps.push(PlanStep {
                    offer: offer.offer.clone(),
                    instance: offer.instance.clone(),
                    establishes: unmet.iter().map(|c| c.digest.clone()).collect(),
                    owns: offer.owns.clone(),
                    needs_approval: !asks.is_empty(),
                    asks,
                    decision_ids,
                });
                candidates.push(PlanCandidate {
                    offer: offer.offer.clone(),
                    instance: offer.instance.clone(),
                    state: CandidateState::Valid,
                    reason: "satisfies all unmet conditions".into(),
                    steps,
                    needs_approval,
                    verify_reads,
                    condition_rows_read: rows_read.into_iter().collect(),
                });
            }
            Err((state, reason)) => {
                candidates.push(PlanCandidate {
                    offer: offer.offer.clone(),
                    instance: offer.instance.clone(),
                    state,
                    reason,
                    steps: Vec::new(),
                    needs_approval: false,
                    verify_reads,
                    condition_rows_read: rows_read.into_iter().collect(),
                });
            }
        }
    }

    select_winner(
        scope,
        satisfied,
        unmet.iter().map(|c| c.digest.clone()).collect(),
        candidates,
        actions,
        &input.request.preferences,
        budget.bound_hit,
    )
}

fn rejected(offer: &Offer, state: CandidateState, reason: String) -> PlanCandidate {
    PlanCandidate {
        offer: offer.offer.clone(),
        instance: offer.instance.clone(),
        state,
        reason,
        steps: Vec::new(),
        needs_approval: false,
        verify_reads: 0,
        condition_rows_read: Vec::new(),
    }
}

fn select_winner(
    scope: String,
    satisfied: Vec<String>,
    unmet: Vec<String>,
    mut candidates: Vec<PlanCandidate>,
    actions: Vec<PlanAction>,
    preferences: &[String],
    bound_hit: Option<String>,
) -> PlanResult {
    let pref_rank = |offer_name: &str| preferences.iter().position(|p| p == offer_name);
    let mut valid_indices: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter_map(|(idx, c)| (c.state == CandidateState::Valid).then_some(idx))
        .collect();
    valid_indices.sort_by(|&a, &b| {
        let (Some(ca), Some(cb)) = (candidates.get(a), candidates.get(b)) else {
            return std::cmp::Ordering::Equal;
        };
        pref_rank(&ca.offer)
            .unwrap_or(usize::MAX)
            .cmp(&pref_rank(&cb.offer).unwrap_or(usize::MAX))
            .then_with(|| ca.offer.cmp(&cb.offer))
            .then_with(|| ca.instance.cmp(&cb.instance))
    });

    if valid_indices.is_empty() {
        let status = if bound_hit.is_some() {
            PlanStatus::Incomplete
        } else {
            PlanStatus::Unmet
        };
        return finalize_result(PlanResult {
            scope,
            status,
            digest: String::new(),
            satisfied,
            unmet,
            selected: None,
            steps: Vec::new(),
            choices: Vec::new(),
            candidates,
            actions,
            incomplete_reason: bound_hit,
        });
    }

    let unranked_valid: Vec<usize> = valid_indices
        .iter()
        .copied()
        .filter(|&i| {
            candidates
                .get(i)
                .is_some_and(|c| pref_rank(&c.offer).is_none())
        })
        .collect();
    if let Some(&first_idx) = valid_indices.first()
        && let Some(first_cand) = candidates.get(first_idx)
        && pref_rank(&first_cand.offer).is_none()
        && unranked_valid.len() > 1
    {
        let first_sig = candidate_effect_signature(first_cand);
        let differs = unranked_valid.iter().skip(1).any(|&i| {
            candidates
                .get(i)
                .is_some_and(|c| candidate_effect_signature(c) != first_sig)
        });
        if differs {
            let choices = unranked_valid
                .iter()
                .filter_map(|&i| candidates.get(i).map(|c| c.offer.clone()))
                .collect();
            return finalize_result(PlanResult {
                scope,
                status: PlanStatus::Choice,
                digest: String::new(),
                satisfied,
                unmet,
                selected: None,
                steps: Vec::new(),
                choices,
                candidates,
                actions,
                incomplete_reason: bound_hit,
            });
        }
    }

    if let Some(&winner_idx) = valid_indices.first()
        && let Some(winner) = candidates.get_mut(winner_idx)
    {
        winner.state = CandidateState::Selected;
        let selected = Some(winner.offer.clone());
        let steps = winner.steps.clone();
        return finalize_result(PlanResult {
            scope,
            status: PlanStatus::Selected,
            digest: String::new(),
            satisfied,
            unmet,
            selected,
            steps,
            choices: Vec::new(),
            candidates,
            actions,
            incomplete_reason: bound_hit,
        });
    }

    finalize_result(PlanResult {
        scope,
        status: PlanStatus::Unmet,
        digest: String::new(),
        satisfied,
        unmet,
        selected: None,
        steps: Vec::new(),
        choices: Vec::new(),
        candidates,
        actions,
        incomplete_reason: bound_hit,
    })
}

fn candidate_effect_signature(c: &PlanCandidate) -> Vec<(Vec<String>, Vec<String>)> {
    c.steps
        .iter()
        .map(|s| (s.establishes.clone(), s.owns.clone()))
        .collect()
}

fn finalize_result(mut result: PlanResult) -> PlanResult {
    result.digest.clear();
    if let Ok(encoded) = serde_json::to_string(&result)
        && let Ok(d) = sw_digest::digest::<sw_digest::Payload>(&encoded)
    {
        result.digest = d.to_string();
    }
    result
}
