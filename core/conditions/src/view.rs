//! The `conditions` View declaration and claim-to-condition projection
//! (facts-and-offers.md, decision 4).

use std::collections::BTreeMap;

use serde_json::Value;
use sw_claims::{ClaimObject, ClaimRow, Writer};
use sw_kernel_types::{CapabilityName, FoldSpec, ViewDecl};

use crate::catalog::{condition_digest, is_condition_type};
use crate::model::{Condition, ConditionObserver, ConditionRow, DEFAULT_SCOPE, Holds};

/// Name of the checked-conditions View.
pub const CONDITIONS_VIEW: &str = "conditions";

/// Returns the `conditions` View declaration (keyed-latest dynamic feed keyed by condition digest).
pub fn conditions_view(reader_capability: CapabilityName) -> ViewDecl {
    ViewDecl {
        fold: FoldSpec {
            view: CONDITIONS_VIEW.into(),
            key: "/condition/digest".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: reader_capability,
        rows: "/conditions".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    }
}

/// Projects live condition-typed [`ClaimRow`]s from the `claims` View into [`ConditionRow`]s.
/// Non-condition claim rows and retracted claims are ignored.
pub fn project_condition_rows(claims: &[ClaimRow]) -> Vec<ConditionRow> {
    let mut by_digest: BTreeMap<String, ConditionRow> = BTreeMap::new();
    for claim in claims {
        if !claim.is_live() || !is_condition_type(&claim.claim_type) {
            continue;
        }
        let holds = match &claim.object {
            ClaimObject::Value { value } => match value.as_str() {
                Some("true") => Holds::True,
                Some("false") => Holds::False,
                _ => Holds::Unknown,
            },
            ClaimObject::Subject { .. } | ClaimObject::Reference(_) => continue,
        };
        let args: BTreeMap<String, Value> = claim
            .arguments
            .as_ref()
            .and_then(Value::as_object)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        let Ok(digest) = condition_digest(&claim.claim_type, &args, DEFAULT_SCOPE) else {
            continue;
        };
        let (kind, instance) = match &claim.writer {
            Writer::Observer { capability, bundle } => (
                bundle.clone().unwrap_or_else(|| "builtin".into()),
                capability.clone(),
            ),
            Writer::Principal { principal } => ("principal".into(), principal.clone()),
        };
        let row = ConditionRow {
            scope: DEFAULT_SCOPE.into(),
            condition: Condition {
                condition_type: claim.claim_type.clone(),
                arguments: args,
                digest: digest.clone(),
                scope: DEFAULT_SCOPE.into(),
            },
            holds,
            observer: ConditionObserver {
                daemon: claim.resource.clone(),
                operation: claim.key.clone(),
                kind,
                instance,
            },
            observed_generation: claim.resource_generation.unwrap_or(0),
            at: claim.observed_at,
            stale_at: claim.stale_at,
            evidence: Vec::new(),
            access: None,
        };
        let replace = by_digest
            .get(&digest)
            .is_none_or(|existing| row.at >= existing.at);
        if replace {
            by_digest.insert(digest, row);
        }
    }
    by_digest.into_values().collect()
}
