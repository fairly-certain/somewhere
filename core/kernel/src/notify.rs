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
use crate::entry::{Entry, ResultRecorded};
use crate::error::{Code, Refusal};
use crate::fold::{CoverageStatus, KeyedLatest, SourceRead, Spec};
use crate::principal::CapabilityName;
use crate::reason;
use crate::state::TerminalKind;

pub use sw_kernel_types::notify::{
    Clause, Message, NotificationRule, Predicate, Refetch, RuleError, RuleSource, Side, VIEW, text,
};

mod operations;
mod prune;
mod view;

use operations::operation_row;
#[cfg(test)]
use prune::MAX_NOTIFICATION_EMPTY_SOURCES;
use prune::{has_expired_in_fold, prune_expired_in_fold};
pub(crate) use view::held_view;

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
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_compaction;
#[cfg(test)]
mod tests_operations;
#[cfg(test)]
mod tests_prune;
