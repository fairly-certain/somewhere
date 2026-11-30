//! Bounded prerequisite solver and offer-clause matcher for the Track F1 planner.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::catalog::ACCESS_V1;
use crate::model::{Condition, ConditionClause, ConditionRow, Offer};

use super::{AccessChecker, AccessDecision, CandidateState, MAX_CANDIDATES, MAX_DEPTH, PlanStep};

#[derive(Default)]
pub(super) struct EvalBudget {
    pub candidates_checked: usize,
    pub bound_hit: Option<String>,
}

impl EvalBudget {
    pub(super) fn tick_candidate(&mut self) -> bool {
        if self.candidates_checked >= MAX_CANDIDATES {
            if self.bound_hit.is_none() {
                self.bound_hit = Some(format!("candidate limit {MAX_CANDIDATES} reached"));
            }
            return false;
        }
        self.candidates_checked += 1;
        true
    }
}

pub(super) fn offer_covers_all(offer: &Offer, unmet: &[Condition]) -> bool {
    unmet.iter().all(|req| offer_covers_one(offer, req))
}

pub(super) fn offer_covers_one(offer: &Offer, req: &Condition) -> bool {
    let protocol = req.arguments.get("protocol").and_then(Value::as_str);
    let dns = req.arguments.get("dns").and_then(Value::as_str);
    if !offer.carries.covers(protocol, dns) {
        return false;
    }
    offer
        .establishes
        .iter()
        .any(|clause| clause_matches_condition(clause, req))
}

fn clause_matches_condition(clause: &ConditionClause, req: &Condition) -> bool {
    if clause.condition_type != req.condition_type {
        return false;
    }
    for (k, v) in &clause.arguments {
        if v.starts_with('$') {
            if !req.arguments.contains_key(k) {
                return false;
            }
            continue;
        }
        let Some(actual) = req.arguments.get(k).and_then(Value::as_str) else {
            return false;
        };
        if actual != v {
            return false;
        }
    }
    true
}

fn expand_prereq_clause(
    clause: &ConditionClause,
    unmet: &[Condition],
    scope: &str,
) -> Vec<Condition> {
    let mut bindings: Vec<BTreeMap<String, String>> = Vec::new();
    for req in unmet {
        let mut map = BTreeMap::new();
        if let Some(from) = req.arguments.get("from").and_then(Value::as_str) {
            map.insert("$guest".into(), from.to_owned());
        }
        if let Some(machine) = req.arguments.get("machine").and_then(Value::as_str) {
            map.insert("$guest".into(), machine.to_owned());
        }
        if let Some(service) = req.arguments.get("service").and_then(Value::as_str) {
            map.insert("$service".into(), service.to_owned());
        }
        map.insert("$gateway".into(), "default".into());
        bindings.push(map);
    }
    if bindings.is_empty() {
        bindings.push(BTreeMap::new());
    }

    let mut out = BTreeMap::new();
    for vars in bindings {
        let mut args = BTreeMap::new();
        for (k, raw) in &clause.arguments {
            let mut val = raw.clone();
            for (var, replacement) in &vars {
                val = val.replace(var, replacement);
            }
            args.insert(k.clone(), Value::String(val));
        }
        if let Ok(cond) = Condition::new(&clause.condition_type, args, scope) {
            out.insert(cond.digest.clone(), cond);
        }
    }
    out.into_values().collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "pure recursive prerequisite solver passing immutable context and bounded accumulators"
)]
pub(super) fn satisfy_offer_prereqs(
    offer: &Offer,
    unmet: &[Condition],
    scope: &str,
    all_offers: &[&Offer],
    current_rows: &BTreeMap<String, &ConditionRow>,
    without: &BTreeSet<&str>,
    allowed: &BTreeSet<&str>,
    access: &dyn AccessChecker,
    active_path: &mut BTreeSet<String>,
    depth: usize,
    budget: &mut EvalBudget,
    steps: &mut Vec<PlanStep>,
    rows_read: &mut BTreeSet<String>,
    asks: &mut Vec<AccessDecision>,
    decision_ids: &mut Vec<String>,
) -> Result<(), (CandidateState, String)> {
    for clause in &offer.requires {
        let expanded = expand_prereq_clause(clause, unmet, scope);
        for prereq in expanded {
            if prereq.condition_type == ACCESS_V1 {
                let principal = prereq
                    .arguments
                    .get("principal")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let destination = prereq
                    .arguments
                    .get("destination")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match access.check(principal, destination, scope) {
                    AccessDecision::Allow { decision_id } => {
                        if let Some(id) = decision_id {
                            decision_ids.push(id);
                        }
                    }
                    ask @ AccessDecision::Ask { .. } => {
                        if let AccessDecision::Ask {
                            decision_id: Some(id),
                            ..
                        } = &ask
                        {
                            decision_ids.push(id.clone());
                        }
                        asks.push(ask);
                    }
                    AccessDecision::Deny { reason, .. } => {
                        return Err((
                            CandidateState::AccessDenied,
                            format!("access denied for {principal}/{destination}: {reason}"),
                        ));
                    }
                }
                continue;
            }

            if let Some(row) = current_rows.get(&prereq.digest) {
                rows_read.insert(row.condition.digest.clone());
                continue;
            }

            if active_path.contains(&prereq.digest) {
                return Err((
                    CandidateState::Cycle,
                    format!(
                        "cycle detected while satisfying {} ({})",
                        prereq.condition_type, prereq.digest
                    ),
                ));
            }
            if depth >= MAX_DEPTH {
                let msg = format!(
                    "prerequisite depth limit {MAX_DEPTH} reached at {}",
                    prereq.condition_type
                );
                budget.bound_hit = Some(msg.clone());
                return Err((CandidateState::BoundExceeded, msg));
            }

            let mut matched = false;
            let mut saw_cycle = false;
            let mut saw_bound = false;
            for sub in all_offers {
                if !offer_covers_one(sub, &prereq) {
                    continue;
                }
                if !budget.tick_candidate() {
                    saw_bound = true;
                    break;
                }
                if sub.uses.iter().any(|u| without.contains(u.as_str())) {
                    continue;
                }
                if !allowed.is_empty() && !allowed.contains(sub.instance.as_str()) {
                    continue;
                }
                if !sub.touches_unowned.is_empty() {
                    continue;
                }
                active_path.insert(prereq.digest.clone());
                let mut sub_steps = Vec::new();
                let mut sub_asks = Vec::new();
                let mut sub_decisions = Vec::new();
                let res = satisfy_offer_prereqs(
                    sub,
                    std::slice::from_ref(&prereq),
                    scope,
                    all_offers,
                    current_rows,
                    without,
                    allowed,
                    access,
                    active_path,
                    depth + 1,
                    budget,
                    &mut sub_steps,
                    rows_read,
                    &mut sub_asks,
                    &mut sub_decisions,
                );
                active_path.remove(&prereq.digest);
                match res {
                    Ok(()) => {
                        steps.extend(sub_steps);
                        steps.push(PlanStep {
                            offer: sub.offer.clone(),
                            instance: sub.instance.clone(),
                            establishes: vec![prereq.digest.clone()],
                            owns: sub.owns.clone(),
                            needs_approval: !sub_asks.is_empty(),
                            asks: sub_asks,
                            decision_ids: sub_decisions,
                        });
                        matched = true;
                        break;
                    }
                    Err((CandidateState::Cycle, _)) => saw_cycle = true,
                    Err((CandidateState::BoundExceeded, _)) => saw_bound = true,
                    Err(_) => {}
                }
            }
            if !matched {
                if saw_cycle {
                    return Err((
                        CandidateState::Cycle,
                        format!("every path for {} ended in a cycle", prereq.condition_type),
                    ));
                }
                if saw_bound {
                    return Err((
                        CandidateState::BoundExceeded,
                        budget
                            .bound_hit
                            .clone()
                            .unwrap_or_else(|| "planner bound exceeded".into()),
                    ));
                }
                return Err((
                    CandidateState::UnsatisfiedPrerequisite,
                    format!(
                        "unsatisfied prerequisite {} ({})",
                        prereq.condition_type, prereq.digest
                    ),
                ));
            }
        }
    }
    Ok(())
}
