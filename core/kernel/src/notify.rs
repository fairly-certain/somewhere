//! Notifications (capabilities.md, "Observations and notifications"; fixtures decision 27):
//! declared rules over reads, folded once per subject through one router. A rule names its
//! source, a subject template, where its rows sit in a read and a predicate over the
//! subject's previous and current value. Every rule's reads go through the one
//! [`Router`] into one keyed-latest fold keyed by subject, which is the `notifications`
//! View: a subject keeps only its latest value and so its latest alert, and the first fold
//! of a subject has no previous value, so it never alerts.
//!
//! A rule's predicate is a typed conjunction of [`Clause`]s, built in code and printed as
//! the `alert_when` text the wire shows; nothing parses it. The fold keeps of each row
//! only the fields the predicate, the subject and the rule's `keep` and `show` read, so a
//! change to any other field is not a change of the subject.
//!
//! A rule's source is a recurring read's capability, whose every published result is one
//! read of the Operation's rows, or the person's own Operations, read at their acceptance
//! and their settlement, so a settlement has a previous value and may alert. A restart
//! folds the same reads from the log again, so it alerts nothing again: an alert's time is
//! when the value that alerts was first received.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Fold};

use crate::context::ContextId;
use crate::cursor::Cursor;
use crate::entry::{Admitted, Body, Entry, ResultRecorded};
use crate::error::{Code, Refusal};
use crate::fold::{Budget, CoverageStatus, KeyedLatest, SourceRead, Spec, ViewPage, cut};
use crate::principal::{CapabilityName, Principal};
use crate::reason;
use crate::state::{Reply, TerminalKind};

pub use sw_kernel_types::notify::{
    Clause, Message, NotificationRule, Predicate, Refetch, RuleError, RuleSource, Side, VIEW, text,
};

/// The fields a `{field}` template names.
fn template_fields(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        out.push(rest[start + 1..start + end].to_owned());
        rest = &rest[start + end + 1..];
    }
    out
}

/// `template` with each `{field}` replaced by the row's value, or none when a field is
/// missing or empty.
pub(crate) fn expand(template: &str, row: &Map<String, Value>) -> Option<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let end = rest[start..].find('}')?;
        out.push_str(&rest[..start]);
        let value = row
            .get(&rest[start + 1..start + end])
            .filter(|v| !v.is_null())?;
        let value = text(value);
        if value.is_empty() {
            return None;
        }
        out.push_str(&value);
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// The kinds of principal the operation-settled rule reads.
fn principal_kind(principal: &Principal, delegated: bool) -> &'static str {
    match principal {
        Principal::Person(_) if !delegated => "person",
        Principal::Person(_) | Principal::Agent { .. } => "agent",
        Principal::Daemon(_) => "daemon",
    }
}

/// How a person's root write ended, as the operation-settled rule reads it: the person's
/// own rejection of its ask, the person's own cancel, or its run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedBy {
    Rejection,
    Cancel,
    Run,
}

impl EndedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            EndedBy::Rejection => "rejection",
            EndedBy::Cancel => "cancel",
            EndedBy::Run => "run",
        }
    }
}

/// The source the operation-settled rule's rows are covered by.
pub const OPERATIONS_SOURCE: &str = "operations";

/// Maximum number of notification rows retained in memory alongside per-rule TTLs (F202).
pub const MAX_NOTIFICATION_ROWS: usize = 1_024;

/// The optional ordering argument on the `notifications` and `operations` Views.
pub(crate) const ORDER_ARG: &str = "order";

/// The row order of a `notifications` or `operations` View read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Order {
    /// First seen first, the default for backwards compatibility.
    #[default]
    Oldest,
    /// Most recently changed or alerted first, breaking ties by reverse first-seen order.
    Newest,
}

impl Order {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Order::Oldest => "oldest",
            Order::Newest => "newest",
        }
    }

    /// The order `arguments` ask of `view`.
    pub(crate) fn parse(view: &str, arguments: &BTreeMap<String, String>) -> Result<Self, Refusal> {
        let Some(raw) = arguments.get(ORDER_ARG) else {
            return Ok(Order::Oldest);
        };
        match raw.as_str() {
            "oldest" => Ok(Order::Oldest),
            "newest" => Ok(Order::Newest),
            other => Err(Refusal::new(
                Code::Failed,
                reason::SW_ARGUMENTS_INVALID,
                format!("{view} order must be \"oldest\" or \"newest\", not {other:?}"),
            )
            .with_hint(format!(
                "Read sw://views/{view}?order=newest or sw://views/{view}?order=oldest."
            ))),
        }
    }
}

/// The one router: every rule's reads folded into per-Context keyed-latest folds by subject.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Router {
    rules: Vec<CompiledRule>,
    pub(crate) fold: KeyedLatest<String, Value>,
    pub(crate) contexts: BTreeMap<ContextId, KeyedLatest<String, Value>>,
}

impl Router {
    pub(crate) fn rules(&self) -> impl Iterator<Item = &NotificationRule> {
        self.rules.iter().map(|c| &c.rule)
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    rule: NotificationRule,
    fields: Vec<String>,
}

impl PartialEq for CompiledRule {
    fn eq(&self, other: &Self) -> bool {
        self.rule.id == other.rule.id
    }
}

impl Router {
    /// The router over `rules`, whose IDs are distinct.
    pub(crate) fn new(rules: Vec<NotificationRule>) -> Result<Router, RuleError> {
        let mut seen = BTreeSet::new();
        let mut compiled = Vec::new();
        for rule in rules {
            if rule.id.is_empty() || !seen.insert(rule.id.clone()) {
                return Err(RuleError::Duplicate(rule.id));
            }
            let keyed = template_fields(&rule.key);
            if keyed.is_empty() {
                return Err(RuleError::Key {
                    id: rule.id,
                    key: rule.key,
                });
            }
            let mut fields = BTreeSet::new();
            for clause in &rule.alert_when.0 {
                clause.fields(&mut fields);
            }
            fields.extend(keyed);
            fields.extend(rule.keep.iter().cloned());
            fields.extend(rule.show.iter().cloned());
            compiled.push(CompiledRule {
                rule,
                fields: fields.into_iter().collect(),
            });
        }
        Ok(Router {
            rules: compiled,
            // A checked, complete read is the whole of its source: a subject it no longer
            // returns, such as a pipeline past the source's window, leaves the View.
            fold: KeyedLatest::new(Spec {
                replace: true,
                stale: None,
                unavailable: None,
            }),
            contexts: BTreeMap::new(),
        })
    }

    pub(crate) fn fold_for(&self, context: &ContextId) -> Option<&KeyedLatest<String, Value>> {
        if context.is_default() {
            Some(&self.fold)
        } else {
            self.contexts.get(context)
        }
    }

    pub(crate) fn fold_mut(&mut self, context: &ContextId) -> &mut KeyedLatest<String, Value> {
        if context.is_default() {
            &mut self.fold
        } else {
            let spec = self.fold.spec();
            self.contexts
                .entry(context.clone())
                .or_insert_with(|| KeyedLatest::new(spec))
        }
    }

    /// The View's Generation: the digest of every rule's ID, source, key, predicate and retention.
    pub(crate) fn digest(&self) -> Result<Digest<Fold>, sw_digest::CanonicalError> {
        self.digest_with_retain(true)
    }

    /// Pre-Wave-6C digest (omitting `retain`), accepted once when migrating an existing
    /// unpruned `notifications` snapshot forward without a full-log startup replay.
    pub(crate) fn legacy_digest(&self) -> Result<Digest<Fold>, sw_digest::CanonicalError> {
        self.digest_with_retain(false)
    }

    fn digest_with_retain(
        &self,
        include_retain: bool,
    ) -> Result<Digest<Fold>, sw_digest::CanonicalError> {
        let rules: Vec<Value> = self
            .rules
            .iter()
            .map(|c| {
                let mut obj = json!({
                    "id": c.rule.id,
                    "source": match &c.rule.source {
                        RuleSource::Capability(name) => name.as_str().to_owned(),
                        RuleSource::Operations => OPERATIONS_SOURCE.to_owned(),
                    },
                    "key": c.rule.key,
                    "rows": c.rule.rows,
                    "alert_when": c.rule.alert_when.to_string(),
                    "keep": c.rule.keep,
                    "show": c.rule.show,
                });
                if include_retain
                    && let Some(retain) = c.rule.retain
                    && let Some(map) = obj.as_object_mut()
                {
                    map.insert("retain".into(), json!(retain.to_string()));
                }
                obj
            })
            .collect();
        sw_digest::digest::<Fold>(&json!({"view": VIEW, "rules": rules}).to_string())
    }

    /// Signature of per-rule `retain` TTLs so runtime rule updates detect when retention
    /// policy changed and refold durable notification state from the log.
    pub(crate) fn retain_signature(&self) -> BTreeMap<&str, Option<jiff::SignedDuration>> {
        self.rules
            .iter()
            .map(|c| (c.rule.id.as_str(), c.rule.retain))
            .collect()
    }

    /// The value the fold keeps of one row under `rule`: its subject, and the fields the
    /// rule reads.
    fn value(rule: &CompiledRule, row: &Value) -> Option<(String, Value)> {
        let members = row.as_object()?;
        let subject = expand(&rule.rule.key, members)?;
        let kept: Map<String, Value> = rule
            .fields
            .iter()
            .filter_map(|f| Some((f.clone(), members.get(f)?.clone())))
            .collect();
        Some((subject, json!({"rule": rule.rule.id, "value": kept})))
    }

    /// Whether pruning at `at` would remove any expired rows or rowless source coverage.
    pub(crate) fn has_expired(&self, at: Timestamp) -> bool {
        let rules = &self.rules;
        has_expired_in_fold(rules, &self.fold, at)
            || self
                .contexts
                .values()
                .any(|fold| has_expired_in_fold(rules, fold, at))
    }

    /// Retires rows whose matching rule specifies `retain` and whose age at `at` exceeds
    /// that limit (preserving non-terminal `RuleSource::Operations` rows until settlement),
    /// and bounds rowless source coverage entries across both the default fold and every
    /// non-default context partition. Live notification rows keep their `previous` values
    /// intact so diff alerts remain valid.
    pub(crate) fn prune_expired(&mut self, at: Timestamp) -> usize {
        let rules = &self.rules;
        let mut removed = prune_expired_in_fold(rules, &mut self.fold, at);
        for fold in self.contexts.values_mut() {
            removed += prune_expired_in_fold(rules, fold, at);
        }
        removed
    }

    /// Folds one published result of `capability`'s Operation `operation` into the rules
    /// that read it, strictly partitioned by `context`.
    pub(crate) fn result_in_context(
        &mut self,
        operation: crate::id::OperationId,
        context: &ContextId,
        capability: &CapabilityName,
        result: &ResultRecorded,
        rows: &dyn Fn(&str) -> Vec<Value>,
        at: Timestamp,
    ) {
        let source = operation.to_string();
        let mut reads = Vec::new();
        for compiled in &self.rules {
            let RuleSource::Capability(name) = &compiled.rule.source else {
                continue;
            };
            if name != capability {
                continue;
            }
            let mut read = SourceRead {
                source: source.clone(),
                observed_at: at,
                received_at: at,
                status: CoverageStatus::Unavailable,
                complete: false,
                rows: Vec::new(),
                detail: result.error.as_ref().map(|e| e.message.clone()),
                evidence: None,
            };
            if result.state == TerminalKind::Succeeded {
                let values: Option<Vec<(String, Value)>> = rows(&compiled.rule.rows)
                    .iter()
                    .map(|row| Router::value(compiled, row))
                    .collect();
                match values {
                    Some(values) => {
                        read.status = CoverageStatus::Checked;
                        read.complete = true;
                        read.rows = values;
                        read.detail = None;
                    }
                    None => {
                        read.detail = Some(format!(
                            "rule {} cannot read a row: a row has no {}",
                            compiled.rule.id, compiled.rule.key
                        ));
                    }
                }
            }
            reads.push(read);
        }
        if !reads.is_empty() {
            self.prune_expired(at);
            let fold = self.fold_mut(context);
            for read in reads {
                fold.apply(read);
                fold.retain_newest(MAX_NOTIFICATION_ROWS);
            }
        }
    }

    /// Folds a person's root write at its acceptance or its settlement into the rules over
    /// Operations, strictly partitioned by `context`.
    pub(crate) fn operation_in_context(
        &mut self,
        context: &ContextId,
        journal: &[Entry],
        entry: &Entry,
    ) {
        if !self
            .rules
            .iter()
            .any(|c| c.rule.source == RuleSource::Operations)
        {
            return;
        }
        let Some(row) = operation_row(journal, entry) else {
            return;
        };
        let mut values = Vec::new();
        for compiled in &self.rules {
            if compiled.rule.source != RuleSource::Operations {
                continue;
            }
            if let Some(value) = Router::value(compiled, &row) {
                values.push(value);
            }
        }
        if !values.is_empty() {
            self.prune_expired(entry.at);
            let fold = self.fold_mut(context);
            for value in values {
                // One Operation is never the whole source: a read of it updates its row and
                // leaves every other subject.
                fold.apply(SourceRead {
                    source: OPERATIONS_SOURCE.into(),
                    observed_at: entry.at,
                    received_at: entry.at,
                    status: CoverageStatus::Checked,
                    complete: false,
                    rows: vec![value],
                    detail: None,
                    evidence: None,
                });
                fold.retain_newest(MAX_NOTIFICATION_ROWS);
            }
        }
    }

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

/// A person's root write as the operation-settled rule observes it at `entry`, its
/// acceptance (the intent entry) or its settlement: its ID, capability, state, effect
/// class, principal kind, the machine its arguments name and, once settled, its summary,
/// how it ended and how long it ran from when it could run. The daemon's own Operations,
/// an agent's, children, recurring reads and the kernel's capabilities are not read.
fn operation_row(journal: &[Entry], entry: &Entry) -> Option<Value> {
    let settled = match &entry.body {
        Body::Intent(_) => false,
        Body::Settled(_) => true,
        Body::Accepted(_)
        | Body::Admitted(_)
        | Body::EffectBegun(_)
        | Body::Receipt(_)
        | Body::Result(_)
        | Body::Published(_)
        | Body::Note(_)
        | Body::Resnapshot(_) => return None,
    };
    let (Some(first), Some(second)) = (journal.first(), journal.get(1)) else {
        return None;
    };
    let (Body::Accepted(accepted), Body::Intent(intent)) = (&first.body, &second.body) else {
        return None;
    };
    let kind = principal_kind(&accepted.principal, accepted.delegation.is_some());
    if kind != "person"
        || accepted.capability.as_str().starts_with("kernel.")
        || intent.parent.is_some()
        || intent.schedule.is_some()
    {
        return None;
    }
    let mut row = Map::new();
    row.insert("id".into(), json!(entry.operation.to_string()));
    row.insert("capability".into(), json!(accepted.capability.as_str()));
    row.insert("state".into(), json!("accepted"));
    row.insert("effect".into(), json!(intent.effect.as_str()));
    row.insert("principal_kind".into(), json!(kind));
    if let Some(machine) = intent.arguments.get("machine").and_then(Value::as_str) {
        row.insert("machine".into(), json!(machine));
    }
    if settled {
        let mut began = first.at;
        let mut cancelled = false;
        let mut result = None;
        for e in journal {
            match &e.body {
                Body::Admitted(admitted) => match admitted {
                    Admitted::Answer { reply, .. } => match reply {
                        Some(Reply::Once | Reply::Always) => began = e.at,
                        Some(Reply::Reject) | None => {}
                    },
                    Admitted::Cancel { .. } => cancelled = true,
                    Admitted::Steer { .. }
                    | Admitted::Queue { .. }
                    | Admitted::Undo { .. }
                    | Admitted::Abandon { .. }
                    | Admitted::GiveWay { .. }
                    | Admitted::Event { .. }
                    | Admitted::Wait { .. }
                    | Admitted::Progress { .. }
                    | Admitted::Child { .. }
                    | Admitted::Acquire { .. }
                    | Admitted::Resolve { .. }
                    | Admitted::Reopen { .. }
                    | Admitted::Establish { .. }
                    | Admitted::Repin { .. }
                    | Admitted::Resume { .. }
                    | Admitted::NextRead { .. }
                    | Admitted::Trigger { .. }
                    | Admitted::Read { .. }
                    | Admitted::Register { .. }
                    | Admitted::Step { .. }
                    | Admitted::Proxied { .. } => {}
                },
                Body::Result(r) => result = Some(r),
                Body::Accepted(_)
                | Body::Intent(_)
                | Body::EffectBegun(_)
                | Body::Receipt(_)
                | Body::Published(_)
                | Body::Settled(_)
                | Body::Note(_)
                | Body::Resnapshot(_) => {}
            }
        }
        let result = result?;
        row.insert("state".into(), json!(result.state));
        let summary = if result.summary.is_empty() {
            result.error.as_ref().map(|e| e.message.clone())
        } else {
            Some(result.summary.clone())
        };
        if let Some(summary) = summary {
            row.insert("summary".into(), json!(summary));
        }
        let ended = match result.error.as_ref() {
            Some(e) if e.reason == crate::reason::SW_DECISION_REJECTED => EndedBy::Rejection,
            _ if cancelled && result.state == TerminalKind::Cancelled => EndedBy::Cancel,
            _ => EndedBy::Run,
        };
        row.insert("ended_by".into(), json!(ended.as_str()));
        row.insert(
            "duration_seconds".into(),
            json!(entry.at.duration_since(began).as_secs().max(0)),
        );
    }
    Some(Value::Object(row))
}

/// Maximum rowless per-operation coverage sources retained in a notification fold before
/// older empty/superseded sources are retired.
const MAX_NOTIFICATION_EMPTY_SOURCES: usize = 64;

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

fn has_expired_in_fold(
    rules: &[CompiledRule],
    fold: &KeyedLatest<String, Value>,
    at: Timestamp,
) -> bool {
    expired_sources_in_fold(rules, fold, at).is_some()
}

fn prune_expired_in_fold(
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

#[cfg(test)]
mod tests;
