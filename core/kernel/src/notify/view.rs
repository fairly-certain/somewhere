//! `notifications` View rendering and `PacketQuery` projection.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Map, Value, json};

use super::{ORDER_ARG, Order, Router, VIEW, expand};
use crate::context::ContextId;
use crate::cursor::Cursor;
use crate::error::{Code, Refusal};
use crate::fold::{Budget, CoverageStatus, KeyedLatest, SourceRead, Spec, ViewPage, cut};
use crate::reason;

impl Router {
    /// The View at `cursor` under `budget` for `context`: one row per subject, in `order`
    /// (`oldest` first by default, or `newest` first when requested via `order=newest`).
    pub(crate) fn view_in_context(
        &self,
        cursor: Cursor,
        budget: Budget,
        offset: usize,
        arguments: &BTreeMap<String, String>,
        context: &ContextId,
        now: Timestamp,
    ) -> Result<ViewPage, Refusal> {
        let order = Order::parse("notifications", arguments)?;
        let fold_digest = self
            .digest()
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
        let empty;
        let active_fold = match self.fold_for(context) {
            Some(f) => f,
            None => {
                empty = KeyedLatest::new(self.fold.spec());
                &empty
            }
        };
        let mut ordered: Vec<(Timestamp, usize, Value)> = Vec::new();
        for (seen_rank, (subject, latest, _)) in active_fold.rows(now).into_iter().enumerate() {
            let Some(rule) = latest
                .current
                .get("rule")
                .and_then(Value::as_str)
                .and_then(|id| self.rules.iter().find(|c| c.rule.id == id))
            else {
                continue;
            };
            if let Some(retain) = rule.rule.retain
                && now.duration_since(latest.observed_at) > retain
            {
                continue;
            }
            let value = |v: &Value| {
                v.get("value")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default()
            };
            let current = value(&latest.current);
            let previous = latest.previous.as_ref().map(value);
            let alert = rule.rule.alert_when.alerts(previous.as_ref(), &current);
            let shown = |fields: &Map<String, Value>, at: Option<Timestamp>| {
                let mut out = fields.clone();
                if let Some(at) = at {
                    out.insert("observed_at".into(), json!(at));
                }
                Value::Object(out)
            };
            let mut row = Map::new();
            row.insert("rule".into(), json!(rule.rule.id));
            row.insert("subject".into(), json!(subject));
            row.insert(
                "previous".into(),
                previous.as_ref().map_or(Value::Null, |p| shown(p, None)),
            );
            row.insert("current".into(), shown(&current, Some(latest.observed_at)));
            row.insert("changes".into(), json!(latest.changes));
            row.insert("alert".into(), json!(alert));
            if alert {
                row.insert("alerted_at".into(), json!(latest.changed_at));
                if let Some(message) = &rule.rule.message {
                    row.insert("message".into(), json!(message(&current)));
                }
                let refetch = match &rule.rule.refetch {
                    Some(r) => {
                        let arguments: Map<String, Value> = r
                            .arguments
                            .iter()
                            .map(|(k, v)| {
                                let v = v
                                    .as_str()
                                    .and_then(|t| expand(t, &current))
                                    .map_or_else(|| v.clone(), Value::String);
                                (k.clone(), v)
                            })
                            .collect();
                        json!({"view": r.view, "arguments": arguments})
                    }
                    None => json!({"view": "operation", "arguments": {"operation": latest.source}}),
                };
                row.insert("refetch".into(), refetch);
            } else {
                row.insert(
                    "reason".into(),
                    json!(if previous.is_none() {
                        "first fold"
                    } else {
                        "alert_when does not hold"
                    }),
                );
            }
            ordered.push((latest.changed_at, seen_rank, Value::Object(row)));
        }
        match order {
            Order::Oldest => {}
            Order::Newest => {
                ordered.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            }
        }
        let rows: Vec<Value> = ordered.into_iter().map(|(_, _, row)| row).collect();
        let size = crate::fold::canonical_value_len;
        let page = cut(&rows, size, |_| false, budget, cursor, offset);
        let echoed = arguments
            .contains_key(ORDER_ARG)
            .then(|| json!({ ORDER_ARG: order.as_str() }));
        Ok(ViewPage {
            view: VIEW.into(),
            fold: fold_digest,
            cursor,
            budget,
            rows: page
                .kept
                .iter()
                .filter_map(|&i| rows.get(i).cloned())
                .collect(),
            coverage: active_fold.coverage(now),
            omissions: page.omissions,
            skipped: active_fold.skipped().to_vec(),
            scope: None,
            current: None,
            contradictions: Vec::new(),
            evidence: Vec::new(),
            arguments: echoed,
        })
    }

    /// Evaluates the `notifications` View for `context` with an unbounded budget and folds the
    /// resulting rows into a temporary `KeyedLatest` so compiled `Packet`s declaring
    /// `notify::VIEW` read live and persisted notifications scoped to `context`.
    pub(crate) fn packet_held_in_context(
        &self,
        cursor: Cursor,
        context: &ContextId,
        now: Timestamp,
    ) -> Result<(KeyedLatest<String, Value>, Vec<crate::fold::Coverage>), Refusal> {
        let page =
            self.view_in_context(cursor, Budget::default(), 0, &BTreeMap::new(), context, now)?;
        let rows: Vec<(String, Value)> = page
            .rows
            .into_iter()
            .enumerate()
            .map(|(i, row)| {
                let key = row
                    .get("subject")
                    .and_then(Value::as_str)
                    .map_or_else(|| i.to_string(), str::to_owned);
                (key, row)
            })
            .collect();
        let mut fold = KeyedLatest::new(Spec {
            replace: true,
            stale: None,
            unavailable: None,
        });
        fold.apply(SourceRead {
            source: VIEW.into(),
            observed_at: now,
            received_at: now,
            status: CoverageStatus::Checked,
            complete: true,
            rows,
            detail: None,
            evidence: None,
        });
        Ok((fold, page.coverage))
    }
}

/// Projects a folded notifications snapshot into a `HeldView` for `PacketQuery`.
pub(crate) fn held_view<'a>(
    fold: &'a KeyedLatest<String, Value>,
    coverage: &[crate::fold::Coverage],
    now: Timestamp,
) -> crate::packet::HeldView<'a> {
    let rows = fold
        .rows(now)
        .into_iter()
        .map(|(key, latest, freshness)| crate::packet::HeldRow {
            key,
            latest,
            freshness,
        })
        .collect();
    crate::packet::HeldView {
        rows,
        coverage: coverage.to_vec(),
        by_index: BTreeMap::new(),
    }
}
