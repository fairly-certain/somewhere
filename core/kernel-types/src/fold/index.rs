//! Derived secondary index for `subject=` View queries on [`KeyedLatest`].

use std::collections::BTreeMap;
use std::sync::OnceLock;

use jiff::Timestamp;
use serde_json::Value;

use super::page::{
    Budget, CachedSize, LatestRow, ViewPage, cut, freshness_len_delta, is_meta_view_arg,
    row_matches_filter,
};
use super::{FoldSpec, Freshness, KeyedLatest, Latest};
use crate::cursor::Cursor;

/// Derived secondary index mapping lowercased `subject` / key terms to matching row keys
/// (already sorted in `seen` order) so `subject=` View queries run in O(log S + K) instead of
/// scanning every row in the fold. Excluded from serialization and equality; invalidated on
/// every mutation.
#[derive(Debug)]
pub(crate) struct SubjectIndexCache<K>(OnceLock<BTreeMap<String, Vec<K>>>);

impl<K> Default for SubjectIndexCache<K> {
    fn default() -> Self {
        Self(OnceLock::new())
    }
}

impl<K> Clone for SubjectIndexCache<K> {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl<K> SubjectIndexCache<K> {
    pub(crate) fn clear(&mut self) {
        let _ = self.0.take();
    }

    pub(crate) fn get_or_init_with(
        &self,
        init: impl FnOnce() -> BTreeMap<String, Vec<K>>,
    ) -> &BTreeMap<String, Vec<K>> {
        self.0.get_or_init(init)
    }
}

fn collect_scalar_term(value: &Value, push: &mut impl FnMut(String)) {
    match value {
        Value::String(s) => push(s.clone()),
        Value::Number(n) => push(n.to_string()),
        Value::Bool(b) => push(b.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => {}
    }
}

fn collect_field_terms(val: &Value, field: &str, push: &mut impl FnMut(String)) {
    let Some(obj) = val.as_object() else {
        return;
    };
    if let Some(found) = obj.get(field) {
        collect_scalar_term(found, push);
    }
    if let Some(nested) = obj.get("row").and_then(Value::as_object)
        && let Some(found) = nested.get(field)
    {
        collect_scalar_term(found, push);
    }
}

/// Builds the lowercased `subject` / key index in `seen` order from `rows`.
pub(crate) fn build_subject_index(
    rows: &BTreeMap<String, Latest<Value>>,
) -> BTreeMap<String, Vec<String>> {
    let mut ordered: Vec<(&String, &Latest<Value>)> = rows.iter().collect();
    ordered.sort_by_key(|(_, row)| row.seen);
    let mut idx: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, row) in ordered {
        let mut terms: Vec<String> = Vec::with_capacity(4);
        let mut push_term = |term: String| {
            let lower = term.to_ascii_lowercase();
            if !lower.is_empty() && !terms.contains(&lower) {
                terms.push(lower);
            }
        };
        push_term(key.clone());
        if let Some((_, bare)) = key.rsplit_once('/') {
            push_term(bare.to_owned());
        }
        collect_field_terms(&row.current, "subject", &mut push_term);
        for term in terms {
            idx.entry(term).or_default().push(key.clone());
        }
    }
    idx
}

impl KeyedLatest<String, Value> {
    pub(super) fn subject_index(&self) -> &BTreeMap<String, Vec<String>> {
        self.subject_index
            .get_or_init_with(|| build_subject_index(&self.rows))
    }

    // Only colliding inventory IDs need separate storage slots. The prefix is
    // reserved even when a provider's opaque ID happens to start with it.
    fn scoped_slots(&self) -> impl Iterator<Item = (&String, &Latest<Value>)> {
        use std::ops::Bound::{Included, Unbounded};
        self.rows
            .range::<str, _>((Included("::"), Unbounded))
            .take_while(|(k, _)| k.starts_with("::"))
    }

    /// Keep a machine's storage slot and write fence stable after a sibling vanishes.
    /// Instance IDs cannot contain ':'. Other Views use their declared key unchanged.
    pub fn scope_row_key(&self, spec: &FoldSpec, key: &mut String, row: &Value) {
        if spec.view != "machines" || spec.key != "/resource/id" {
            return;
        }
        let Some(instance) = row.get("provider_instance").and_then(Value::as_str) else {
            return;
        };
        let owner = self.get(key).map(|r| {
            r.current
                .get("provider_instance")
                .and_then(Value::as_str)
                .unwrap_or(&r.source)
        });
        if !key.starts_with("::")
            && (owner == Some(instance)
                || (owner.is_none() && self.scoped_slots().next().is_none()))
        {
            return;
        }
        let scoped = format!("::{instance}::{key}");
        if owner.is_some() || key.starts_with("::") || self.get(&scoped).is_some() {
            *key = scoped;
        }
    }

    fn latest_row<'a>(
        &'a self,
        inventory: bool,
        key: &'a str,
        row: &'a Latest<Value>,
        now: Timestamp,
    ) -> (LatestRow<'a>, &'a CachedSize) {
        // A storage slot is never a public resource ID. The source distinguishes
        // equal keys from different instances in pages and filtered lookups.
        let key = if inventory && key.starts_with("::") {
            row.current
                .pointer("/resource/id")
                .and_then(Value::as_str)
                .unwrap_or(key)
        } else {
            key
        };
        let effective_observed = self
            .verified_at
            .get(&row.source)
            .copied()
            .map_or(row.observed_at, |ver| row.observed_at.max(ver));
        let freshness = self.freshness(Some(effective_observed), now);
        (
            LatestRow {
                key,
                source: &row.source,
                current: &row.current,
                previous: row.previous.as_ref(),
                changes: row.changes,
                runs: row.runs,
                observed_at: row.observed_at,
                received_at: row.received_at,
                freshness,
                evidence: row.evidence.as_ref(),
            },
            &row.cached_size,
        )
    }

    /// The fold at `cursor` under `budget`, from `offset` rows into its order.
    pub fn view(
        &self,
        spec: &FoldSpec,
        cursor: Cursor,
        budget: Budget,
        offset: usize,
        now: Timestamp,
    ) -> Result<ViewPage, sw_digest::CanonicalError> {
        self.view_filtered(spec, cursor, budget, offset, &BTreeMap::new(), now)
    }

    /// The fold at `cursor` under `budget`, applying `arguments` filters before cutting to the
    /// budget so targeted lookups (`key=`, `subject=`, `machine=`) are never paginated out.
    pub fn view_filtered(
        &self,
        spec: &FoldSpec,
        cursor: Cursor,
        budget: Budget,
        offset: usize,
        arguments: &BTreeMap<String, String>,
        now: Timestamp,
    ) -> Result<ViewPage, sw_digest::CanonicalError> {
        let fold = spec.digest()?;
        let inventory = spec.view == "machines" && spec.key == "/resource/id";
        let active_filters: Vec<(&str, &str)> = arguments
            .iter()
            .filter(|(k, v)| !is_meta_view_arg(k) && !v.is_empty())
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let matches_all = |row: &LatestRow<'_>| {
            active_filters
                .iter()
                .all(|(k, v)| row_matches_filter(row, k, v))
        };
        let rows: Vec<(LatestRow<'_>, &CachedSize)> =
            if let Some((_, expected_key)) = active_filters.iter().find(|(k, _)| *k == "key") {
                // Keep direct key lookups logarithmic. Only inspect the reserved
                // collision range for a machine key, never the entire fleet.
                let direct = self
                    .rows
                    .get_key_value(*expected_key)
                    .filter(|(k, _)| !inventory || !k.starts_with("::"));
                direct
                    .into_iter()
                    .chain(inventory.then(|| self.scoped_slots()).into_iter().flatten())
                    .map(|(k, row)| self.latest_row(inventory, k, row, now))
                    .filter(|(row, _)| matches_all(row))
                    .collect()
            } else if let Some((_, expected_subject)) =
                active_filters.iter().find(|(k, _)| *k == "subject")
            {
                self.subject_index()
                    .get(&expected_subject.to_ascii_lowercase())
                    .map(|keys| {
                        keys.iter()
                            .filter_map(|k| self.rows.get_key_value(k))
                            .map(|(k, row)| self.latest_row(inventory, k, row, now))
                            .filter(|(row, _)| matches_all(row))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                self.rows(now)
                    .into_iter()
                    .map(|(key, row, _)| self.latest_row(inventory, key, row, now))
                    .filter(|(row, _)| matches_all(row))
                    .collect()
            };
        let page = cut(
            &rows,
            |(row, cached)| {
                let base = cached.get().unwrap_or_else(|| {
                    let computed = row.canonical_size_at(Freshness::Current);
                    cached.set(computed);
                    computed
                });
                base.saturating_add_signed(freshness_len_delta(row.freshness))
            },
            |(row, _)| row.unknown(),
            budget,
            cursor,
            offset,
        );
        Ok(ViewPage {
            view: spec.view.clone(),
            fold,
            cursor,
            budget,
            rows: page
                .kept
                .iter()
                .filter_map(|&i| {
                    rows.get(i)
                        .and_then(|(row, _)| serde_json::to_value(row).ok())
                })
                .collect(),
            coverage: self.coverage(now),
            omissions: page.omissions,
            skipped: self.skipped.clone(),
            scope: None,
            current: None,
            contradictions: Vec::new(),
            evidence: Vec::new(),
            arguments: None,
        })
    }
}
