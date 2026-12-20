//! Cached policy generation digest computation so repeated `evaluate()` calls avoid
//! re-serializing layer metadata and recomputing SHA-256.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use jiff::Timestamp;
use serde_json::Value;
use sw_digest::{Digest, Policy as PolicyKind};

use crate::{DecisionId, Effect, LayerName, ModuleFacts, Policy, Question};

type CacheKey = Vec<(LayerName, String, Digest<PolicyKind>)>;

const MAX_CACHE_ENTRIES: usize = 64;

/// Evaluates only the final [`Effect`] outcome without allocating trace rows, `not_matched`
/// entries, or recomputing the policy generation digest. Used by previews and Discover.
pub fn evaluate_effect(
    question: &Question,
    modules: &[ModuleFacts],
    policy: &Policy,
    now: Timestamp,
) -> Effect {
    crate::evaluate_inner(
        question,
        modules,
        policy,
        None,
        DecisionId::from_parts(now, 0),
        now,
        false,
    )
    .outcome
}

pub(super) fn push_layer(trace: &mut crate::Trace, enabled: bool, layer: crate::TraceLayer) {
    if enabled {
        trace.layers.push(layer);
    }
}

pub(super) fn push_module_layer(
    trace: &mut crate::Trace,
    enabled: bool,
    module: &ModuleFacts,
    names: &[String],
    running_outcome: Effect,
) {
    if !enabled {
        return;
    }
    let note = (!names.is_empty()).then(|| {
        format!(
            "facts supplied twice with different values: {}",
            names.join(", ")
        )
    });
    trace.layers.push(crate::TraceLayer {
        layer: LayerName::Module,
        source: module.source.clone(),
        generation: None,
        rows: crate::TraceRows::Module {
            facts_supplied: module.facts.clone(),
            matched: Vec::new(),
        },
        running_outcome,
        note,
    });
}

pub(super) fn generation(question: &Question, policy: &Policy) -> Digest<PolicyKind> {
    static CACHE: OnceLock<Mutex<BTreeMap<CacheKey, Digest<PolicyKind>>>> = OnceLock::new();
    let mut files: Vec<(LayerName, &str, Digest<PolicyKind>)> = policy
        .layers
        .iter()
        .map(|l| (l.name(), l.source(), l.generation()))
        .collect();
    files.sort_by_key(|(name, _, _)| name.rank());
    if let Some(ceiling) = question
        .delegation
        .as_ref()
        .and_then(|d| policy.ceilings.get(&d.ceiling))
    {
        files.push((LayerName::Ceiling, ceiling.source(), ceiling.generation()));
    }
    files.push((
        LayerName::Saved,
        policy.saved.source(),
        policy.saved.generation(),
    ));
    let key: CacheKey = files
        .iter()
        .map(|(layer, source, generation)| (*layer, (*source).to_owned(), *generation))
        .collect();
    let cache = CACHE.get_or_init(Default::default);
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(&key)
    {
        return *hit;
    }
    let rows: Vec<Value> = files
        .iter()
        .map(|(layer, source, generation)| {
            serde_json::json!({
                "layer": layer,
                "source": source,
                "generation": generation.to_string(),
            })
        })
        .collect();
    let digest = sw_digest::digest::<PolicyKind>(&Value::Array(rows).to_string())
        .unwrap_or_else(|_| policy.saved.generation());
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, digest);
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Effect, Layer, Saved, SavedPattern, evaluate, evaluate_effect};
    use sw_kernel_types::context::ContextId;
    use sw_kernel_types::id::DecisionId;
    use sw_kernel_types::principal::Principal;

    #[test]
    fn evaluate_effect_matches_evaluate_and_caches_generation() {
        let layer = Layer::parse(
            "user",
            "layer: user\nversion: 1\nstatements:\n  - {id: allow-read, when: {action: 'a.read.v1'}, effect: allow}\n",
        )
        .expect("layer");
        let saved = Saved::new("approvals", Vec::<SavedPattern>::new()).expect("saved");
        let evaluator: Digest<sw_digest::Fold> =
            sw_digest::digest(r#"{"eval":"test"}"#).expect("fold");
        let policy = Policy {
            layers: vec![layer],
            ceilings: BTreeMap::new(),
            saved,
            evaluator,
        };
        let now: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
        let principal: Principal = "alice@mac".parse().expect("principal");
        let allow_q = Question {
            principal: principal.clone(),
            delegation: None,
            action: "a.read.v1".into(),
            effect_class: None,
            resources: vec!["r1".into()],
            destination: None,
            facts: BTreeMap::new(),
            intent: None,
            context: ContextId::default(),
        };
        let deny_q = Question {
            action: "a.write.v1".into(),
            ..allow_q.clone()
        };
        let id = DecisionId::from_parts(now, 1);
        let d1 = evaluate(&allow_q, &[], &policy, id, now);
        let d2 = evaluate(&allow_q, &[], &policy, id, now);
        assert_eq!(d1.generation, d2.generation);
        assert_eq!(d1.outcome, Effect::Allow);
        assert_eq!(evaluate_effect(&allow_q, &[], &policy, now), Effect::Allow);
        assert_eq!(evaluate_effect(&deny_q, &[], &policy, now), Effect::Deny);
    }
}
