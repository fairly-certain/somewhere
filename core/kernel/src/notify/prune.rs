//! Deterministic retention pruning for notification folds and rowless source coverage.

use std::collections::BTreeSet;

use jiff::Timestamp;
use serde_json::Value;

use super::{CompiledRule, OPERATIONS_SOURCE, RuleSource};
use crate::fold::KeyedLatest;

/// Maximum rowless per-operation coverage sources retained in a notification fold before
/// older empty/superseded sources are retired.
pub(super) const MAX_NOTIFICATION_EMPTY_SOURCES: usize = 64;

fn is_terminal_operation_state(row: &Value) -> bool {
    matches!(
        row.pointer("/value/state").and_then(Value::as_str),
        Some("succeeded" | "failed" | "cancelled" | "faulted" | "outcome_unknown")
    )
}

fn expired_sources_in_fold(
    rules: &[CompiledRule],
    fold: &KeyedLatest<String, Value>,
    at: Timestamp,
) -> Option<BTreeSet<String>> {
    let is_expired = |row: &crate::fold::Latest<Value>| {
        let Some(rule_id) = row.current.get("rule").and_then(Value::as_str) else {
            return false;
        };
        let Some(compiled) = rules.iter().find(|c| c.rule.id == rule_id) else {
            return false;
        };
        if compiled.rule.source == RuleSource::Operations
            && !is_terminal_operation_state(&row.current)
        {
            return false;
        }
        compiled
            .rule
            .retain
            .is_some_and(|limit| at.duration_since(row.observed_at) > limit)
    };
    let mut retired_sources = BTreeSet::new();
    let mut has_expired_rows = false;
    for (_, row) in fold.values() {
        if is_expired(row) {
            has_expired_rows = true;
            retired_sources.insert(row.source.clone());
        }
    }
    // Also retire older rowless capability-read sources (`op_...`) once coverage grows beyond
    // `MAX_NOTIFICATION_EMPTY_SOURCES` (or exceeds the longest configured `retain`), while
    // `retire_where` keeps every source that still backs a live row and keeps `OPERATIONS_SOURCE`.
    let max_retain = rules.iter().filter_map(|c| c.rule.retain).max();
    let coverage = fold.coverage(at);
    let non_ops: Vec<_> = coverage
        .iter()
        .filter(|c| c.source != OPERATIONS_SOURCE)
        .collect();
    let excess = non_ops.len().saturating_sub(MAX_NOTIFICATION_EMPTY_SOURCES);
    for (idx, entry) in non_ops.iter().enumerate() {
        let aged_out = max_retain.is_some_and(|limit| {
            entry
                .observed_at
                .is_some_and(|obs| at.duration_since(obs) > limit)
        });
        if idx < excess || aged_out {
            retired_sources.insert(entry.source.clone());
        }
    }
    if !has_expired_rows && retired_sources.is_empty() {
        return None;
    }
    Some(retired_sources)
}

pub(super) fn has_expired_in_fold(
    rules: &[CompiledRule],
    fold: &KeyedLatest<String, Value>,
    at: Timestamp,
) -> bool {
    expired_sources_in_fold(rules, fold, at).is_some()
}

pub(super) fn prune_expired_in_fold(
    rules: &[CompiledRule],
    fold: &mut KeyedLatest<String, Value>,
    at: Timestamp,
) -> usize {
    let Some(retired_sources) = expired_sources_in_fold(rules, fold, at) else {
        return 0;
    };
    let is_expired = |row: &crate::fold::Latest<Value>| {
        let Some(rule_id) = row.current.get("rule").and_then(Value::as_str) else {
            return false;
        };
        let Some(compiled) = rules.iter().find(|c| c.rule.id == rule_id) else {
            return false;
        };
        if compiled.rule.source == RuleSource::Operations
            && !is_terminal_operation_state(&row.current)
        {
            return false;
        }
        compiled
            .rule
            .retain
            .is_some_and(|limit| at.duration_since(row.observed_at) > limit)
    };
    fold.retire_where(
        |_, row| is_expired(row),
        |src| retired_sources.contains(src),
    )
}
