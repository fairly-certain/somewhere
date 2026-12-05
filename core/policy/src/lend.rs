//! Lent approvals (kernel.md, Decision): an approved composite Operation lends its approval
//! to the children its own plan dispatches, so the person who approved the whole is not asked
//! again for each step of it.
//!
//! A lend is data in a rule file, beside the statements. It names one parent capability, the
//! child capabilities it lends to, each exactly, and the facts the parent's own capability
//! must state about its arguments. The kernel names the lender only for a child it dispatched
//! from that parent's plan (`sw_kernel`), so an Intent a client submits under a parent is
//! never lent to.
//!
//! A lend is applied after the join and after the saved approvals, and it can do no more than
//! a saved approval of its layer's rank could: it turns a resource's ask into allow only when
//! no asking statement is final, every asking statement offers `always`, and the ask came
//! from a layer at or below the lend's. It never lowers a deny, and an ask that offers no
//! `always`, such as the one for pay-as-you-go spend, stands whatever is lent. A parent fact
//! the lend names and the parent does not state matches nothing, so a lend fails closed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel_types::id::OperationId;

use crate::saved::{self, Verdict};
use crate::{
    Effect, Layer, LayerName, Patterns, PerResource, TraceCandidate, TraceLayer, TraceRows,
    fact_text, joined,
};

/// One lend of a rule file: the approval of an Operation of `parent` covers the asks of the
/// `children` its plan dispatches, while the parent states every fact in `parent_facts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lend {
    pub id: String,
    /// The parent's capability, exactly: a lend takes no glob.
    pub parent: String,
    /// The child capabilities lent to, each exactly.
    pub children: Vec<String>,
    /// The facts the parent's capability must state, each matching one of its values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parent_facts: BTreeMap<String, Patterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The approved Operation whose plan dispatched the Intent a question is about: its
/// capability, and the facts that capability states about the arguments it runs with now.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Lender {
    pub operation: OperationId,
    pub action: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, Value>,
}

/// Refuses a rule file's lends that are not exact. Only the default, organisation and user
/// layers lend: a lend is judged at its layer's rank, and a workspace file, which a
/// repository may carry, ranks above the owner's own asks, so one there would satisfy them.
/// A ceiling lends nothing. Each lend has an id of its own, and a capability name or a fact
/// value with `*` in it is a glob, which could lend more than the file's reader sees.
pub(crate) fn validate(layer: LayerName, lends: &[Lend]) -> Result<(), String> {
    let lends_approvals = match layer {
        LayerName::Default | LayerName::Organisation | LayerName::User => true,
        LayerName::Workspace | LayerName::Module | LayerName::Saved | LayerName::Ceiling => false,
    };
    if !lends_approvals && !lends.is_empty() {
        return Err(format!("a {layer} layer lends no approval"));
    }
    let mut seen = BTreeSet::new();
    for lend in lends {
        if lend.id.is_empty() {
            return Err("a lend has no id".into());
        }
        if !seen.insert(lend.id.as_str()) {
            return Err(format!("lend {} appears twice", lend.id));
        }
        let exact = |name: &str| !name.is_empty() && !name.contains('*');
        if !exact(&lend.parent) {
            return Err(format!(
                "lend {}: parent names one capability exactly",
                lend.id
            ));
        }
        if lend.children.is_empty() || !lend.children.iter().all(|c| exact(c)) {
            return Err(format!(
                "lend {}: children names each capability exactly, and at least one",
                lend.id
            ));
        }
        let globbed = lend
            .parent_facts
            .values()
            .flat_map(Patterns::globs)
            .any(|v| v.contains('*'));
        if globbed || lend.parent_facts.keys().any(String::is_empty) {
            return Err(format!(
                "lend {}: parent_facts names each fact and its values exactly",
                lend.id
            ));
        }
    }
    Ok(())
}

/// The first key on which `lend` does not cover a question about `action` that `lender`'s
/// plan dispatched.
fn uncovered(lend: &Lend, lender: &Lender, action: &str) -> Option<&'static str> {
    if lend.parent != lender.action {
        return Some("parent");
    }
    if !lend.children.iter().any(|c| c == action) {
        return Some("children");
    }
    let stated = |name: &String, patterns: &Patterns| {
        lender
            .facts
            .get(name)
            .and_then(fact_text)
            .is_some_and(|text| patterns.matches([text.as_str()]))
    };
    if !lend.parent_facts.iter().all(|(n, p)| stated(n, p)) {
        return Some("parent_facts");
    }
    None
}

/// Applies the lends of `layers` for `lender` after the saved approvals: a covering lend
/// turns a resource's remaining ask into allow as a saved approval of the lend's layer
/// would, and its trace row names each lend and why it did or did not satisfy the ask.
pub(crate) fn apply(
    states: &mut [PerResource<'_>],
    layers: &[Layer],
    lender: &Lender,
    multi: bool,
) -> TraceLayer {
    let mut candidates = Vec::new();
    let mut allowed = vec![false; states.len()];
    // With nothing asking there is nothing to lend to, and no lend is judged, as no saved
    // approval is.
    let asking = states
        .iter()
        .any(|s| s.running == Effect::Ask && !s.asks.is_empty());
    for layer in layers.iter().filter(|_| asking) {
        for lend in layer.lends() {
            let mut candidate = TraceCandidate {
                pattern: format!("{} lent by {}", lend.id, lender.action),
                covers: true,
                failed_on: None,
                satisfies: true,
                resources: Vec::new(),
                detail: None,
            };
            for (state, mark_allowed) in states.iter().zip(&mut allowed) {
                if state.running != Effect::Ask || state.asks.is_empty() {
                    continue;
                }
                let verdict = match uncovered(lend, lender, &state.question.action) {
                    Some(key) => Verdict::Uncovered(key),
                    None => saved::judge_asks(layer.name(), state),
                };
                let detail = match verdict {
                    Verdict::Satisfies => {
                        *mark_allowed = true;
                        candidate
                            .resources
                            .extend(state.question.resources.iter().cloned());
                        continue;
                    }
                    Verdict::Uncovered(key) => {
                        candidate.covers = false;
                        candidate.failed_on = candidate.failed_on.or(Some(key));
                        None
                    }
                    Verdict::Final => Some("a final statement asks".to_owned()),
                    Verdict::OnceOnly => {
                        Some("an asking statement offers no always reply".to_owned())
                    }
                    Verdict::Below(above) => Some(format!(
                        "lent by the {} layer, below the {above} layer's ask",
                        layer.name()
                    )),
                };
                candidate.satisfies = false;
                candidate.detail = candidate.detail.or(detail);
            }
            if !multi {
                candidate.resources.clear();
            }
            candidates.push(candidate);
        }
    }
    for (state, is_allowed) in states.iter_mut().zip(allowed) {
        if is_allowed {
            state.running = Effect::Allow;
        }
    }
    TraceLayer {
        layer: LayerName::Saved,
        source: format!("lent:{}", lender.operation),
        generation: None,
        rows: TraceRows::Saved { candidates },
        running_outcome: joined(states),
        note: Some(format!(
            "approval lent by {} {}, the Operation whose plan dispatched this one",
            lender.action, lender.operation
        )),
    }
}
