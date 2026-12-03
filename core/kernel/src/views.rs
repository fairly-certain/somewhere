//! The Views a kernel serves by name, the arguments each cannot be read without, and the
//! refusal of a name that is none of them. That refusal is the one an agent meets most
//! (notes/2026-11-08-next-action-audit.md): it names the View that holds what the agent
//! asked for when the name is a common guess, the nearest names otherwise, every View, and
//! the arguments the Views that need any take.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::context::ContextId;
use crate::cursor::Seq;
use crate::error::{Code, Refusal};
use crate::fold::KeyedLatest;
use crate::kernel::{Core, ViewDecl};
use crate::packet::ViewArgument;
use crate::reason;

/// Views whose folded rows belong to the producing Operation's `ContextId` and must never
/// leak or overwrite across contexts. Host/QA/machine/provider infrastructure Views stay
/// host-scoped.
pub(crate) fn is_context_partitioned(view: &str) -> bool {
    matches!(view, "conditions" | "access" | "claims" | "plans")
}

/// One keyed-latest View's state: its declaration, its default/host-scoped fold, and (for
/// context-partitioned Views) one isolated fold per non-default [`ContextId`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FoldedView {
    pub(crate) decl: ViewDecl,
    /// Owning bundle ID for bundle-registered `FoldSpec` Views (`None` for host/built-in Views).
    pub(crate) bundle: Option<String>,
    pub(crate) default: KeyedLatest<String, Value>,
    pub(crate) contexts: BTreeMap<ContextId, KeyedLatest<String, Value>>,
}

impl FoldedView {
    pub(crate) fn new(decl: ViewDecl) -> Self {
        Self::new_for_bundle(decl, None)
    }

    pub(crate) fn new_for_bundle(decl: ViewDecl, bundle: Option<String>) -> Self {
        let default = KeyedLatest::new(decl.fold.spec());
        Self {
            decl,
            bundle,
            default,
            contexts: BTreeMap::new(),
        }
    }

    pub(crate) fn is_partitioned(&self) -> bool {
        self.decl.is_context_partitioned() || is_context_partitioned(&self.decl.fold.view)
    }

    pub(crate) fn for_context(&self, context: &ContextId) -> Option<&KeyedLatest<String, Value>> {
        if !self.is_partitioned() || context.is_default() {
            Some(&self.default)
        } else {
            self.contexts.get(context)
        }
    }

    pub(crate) fn for_context_mut(
        &mut self,
        context: &ContextId,
    ) -> &mut KeyedLatest<String, Value> {
        if !self.is_partitioned() || context.is_default() {
            &mut self.default
        } else {
            let spec = self.decl.fold.spec();
            self.contexts
                .entry(context.clone())
                .or_insert_with(|| KeyedLatest::new(spec))
        }
    }

    pub(crate) fn skip(&mut self, seq: Seq) {
        self.default.skip(seq);
        for latest in self.contexts.values_mut() {
            latest.skip(seq);
        }
    }
}

/// The keyed-latest Views a kernel folds, by name.
pub(crate) type Views = BTreeMap<String, FoldedView>;

/// The Views every kernel serves, beside those it folds and its packets. The
/// `notifications` View is served when the composition declares a rule and `modules` when
/// it runs bundles; a View the composition serves beside the kernel, as the transport
/// serves `daemon`, is named in [`KernelConfig::served_beside`](crate::KernelConfig).
pub const BUILTIN_VIEWS: &[&str] = &[
    "operation",
    "operations",
    "decisions",
    "generations",
    crate::describe::VIEW,
    crate::resume::VIEW,
    crate::evidence::VIEW,
    "export",
    crate::ledger::VIEW,
];

/// The kernel's own Views that take arguments, and their forms.
const BUILTIN_ARGUMENTS: &[(&str, &[(&str, &str)])] = &[
    ("operation", &[("operation", "<op_ID>")]),
    (
        "operations",
        &[
            ("after_seq", "<optional journal seq>"),
            ("states", "<optional comma-separated states>"),
            ("limit", "<optional 1..=512>"),
        ],
    ),
    (crate::resume::VIEW, &[("operation", "<op_ID>")]),
    (
        "export",
        &[("operation", "<op_ID>"), ("format", "atif or otlp-json")],
    ),
    (
        crate::evidence::VIEW,
        &[("ref", "<ev_ID>, or sw://evidence/<ev_ID>")],
    ),
];

/// Names agents asked for in the 2026-11-08 baselines that are not Views, with the kernel
/// View that holds what they wanted and why.
const GUESSES: &[(&[&str], &str, &str)] = &[
    (
        &[
            "notes", "note", "journal", "events", "log", "logs", "history", "tasks", "task",
            "result", "results", "trace",
        ],
        "operation",
        "An Operation's notes, journal and result are in its operation View",
    ),
    (
        &["ops", "running", "in-flight", "inflight", "work"],
        "generations",
        "The Operations in flight are in the generations View; one Operation is in sw://views/operation?operation=<op_ID>",
    ),
    (
        &[
            "views",
            "resources",
            "tools",
            "capabilities",
            "capability",
            "describe",
            "catalogue",
            "catalog",
        ],
        crate::describe::VIEW,
        "The capabilities are in the registry View, which takes terms= to search them",
    ),
    (
        &[
            "leases",
            "owners",
            "owner",
            "ledger",
            "unknown",
            "unknowns",
            "obligations",
            "unaccounted",
            "recovery",
        ],
        crate::ledger::VIEW,
        "What the daemon owns, what stands unknown and what is unaccounted is in the ownership View",
    ),
    (
        &["asks", "approvals", "pending", "questions"],
        "decisions",
        "The asks that wait on a person are in the decisions View",
    ),
];

/// The name of every View a read of `core` reaches: the ones it folds, its packets, its
/// built-in Views and those the composition serves beside it, in name order.
pub(crate) fn names(core: &Core) -> Vec<String> {
    let mut names: Vec<String> = core
        .views
        .keys()
        .cloned()
        .chain(core.config.packets.iter().map(|p| p.0.name().to_owned()))
        .chain(BUILTIN_VIEWS.iter().map(|v| (*v).to_owned()))
        .chain(core.config.served_beside.iter().cloned())
        .chain(
            core.router
                .is_some()
                .then(|| crate::notify::VIEW.to_owned()),
        )
        .chain(core.modules.enabled.then(|| crate::bundle::VIEW.to_owned()))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The arguments of every View that cannot be read without some, in name order.
pub(crate) fn arguments(core: &Core) -> Vec<(String, Vec<ViewArgument>)> {
    let mut out: Vec<(String, Vec<ViewArgument>)> = BUILTIN_ARGUMENTS
        .iter()
        .map(|(view, args)| {
            let args = args
                .iter()
                .map(|(name, form)| ViewArgument::new(*name, *form))
                .collect();
            ((*view).to_owned(), args)
        })
        .chain(core.config.packets.iter().filter_map(|p| {
            let args = p.0.arguments();
            (!args.is_empty()).then(|| (p.0.name().to_owned(), args))
        }))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// `?name=form&…` for a View's arguments, as a read names them.
fn query(args: &[ViewArgument]) -> String {
    args.iter()
        .enumerate()
        .map(|(i, a)| format!("{}{}={}", if i == 0 { '?' } else { '&' }, a.name, a.form))
        .collect()
}

/// The edit distance between two names, for the nearest guess.
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let Some((first, rest)) = row.split_first_mut() else {
            return 0;
        };
        let mut previous = *first;
        *first = i + 1;
        let mut left = *first;
        for (cell, cb) in rest.iter_mut().zip(b.iter()) {
            let substitute = previous + usize::from(ca != *cb);
            previous = *cell;
            *cell = substitute.min(left + 1).min(*cell + 1);
            left = *cell;
        }
    }
    row.last().copied().unwrap_or(0)
}

/// The Views nearest `asked`: one that contains it or that it contains, or one at most two
/// edits away; at most three, nearest first.
fn nearest<'a>(asked: &str, names: &'a [String]) -> Vec<&'a String> {
    let mut near: Vec<(usize, &String)> = names
        .iter()
        .filter_map(|n| {
            let contains = asked.len() >= 4 && (n.contains(asked) || asked.contains(n.as_str()));
            let d = distance(asked, n);
            (contains || d <= 2).then_some((d, n))
        })
        .collect();
    near.sort();
    near.into_iter().take(3).map(|(_, n)| n).collect()
}

/// The refusal of a read of `asked`, which names no View `core` serves.
pub(crate) fn unknown(core: &Core, asked: &str) -> Refusal {
    let names = names(core);
    let arguments = arguments(core);
    let with_arguments = |view: &str| {
        let args = arguments
            .iter()
            .find(|(v, _)| v == view)
            .map_or_else(String::new, |(_, a)| query(a));
        format!("sw://views/{view}{args}")
    };
    let lower = asked.to_ascii_lowercase();
    let guess = GUESSES
        .iter()
        .find(|(said, view, _)| said.contains(&lower.as_str()) && names.iter().any(|n| n == view));
    let lead = match guess {
        Some((_, view, why)) => format!("{why}: read {}. ", with_arguments(view)),
        None => match nearest(&lower, &names).as_slice() {
            [] => String::new(),
            near => format!(
                "Read {} instead. ",
                near.iter()
                    .map(|n| with_arguments(n))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        },
    };
    let taking: Vec<String> = arguments
        .iter()
        .map(|(view, args)| {
            let forms: Vec<String> = args
                .iter()
                .map(|a| format!("{}={}", a.name, a.form))
                .collect();
            format!("{view} takes {}", forms.join(" and "))
        })
        .collect();
    Refusal::new(
        Code::Failed,
        reason::SW_VIEW_UNKNOWN,
        format!("no View is named {asked}"),
    )
    .with_hint(format!(
        "{lead}The Views are {}; {}.",
        names.join(", "),
        taking.join("; ")
    ))
}

/// The `effect_begun` entry the result now being folded ran from: the newest in `journal`.
pub(crate) fn began(journal: &[crate::entry::Entry]) -> Option<crate::cursor::Seq> {
    journal.iter().rev().find_map(|e| {
        if let crate::entry::Body::EffectBegun(_) = e.body {
            Some(e.seq)
        } else {
            None
        }
    })
}

/// Reconciles `resources`'s liveness flags against the live rows currently held across
/// every resource-declaring View, clearing `live` on any resource no longer live in any
/// View (e.g. after `ViewUpdate::whole` or a complete replacing read removes its row).
pub(crate) fn reconcile_live_resources(
    views: &crate::kernel::Views,
    resources: &mut crate::resource::Resources,
) {
    let mut live = std::collections::BTreeSet::new();
    for folded in views.values() {
        let Some(named) = &folded.decl.resources else {
            continue;
        };
        for (_, row) in folded.default.values() {
            let Some(name) = row
                .current
                .pointer(&named.name)
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let is_live = row
                .current
                .pointer(&named.state)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|state| !named.at_rest.iter().any(|r| r == state));
            if is_live {
                live.insert(name);
            }
        }
    }
    resources.reconcile_live(&live);
}

/// Applies queued in-memory source verifications after a transaction commits.
pub(crate) fn apply_verified(
    core: &mut Core,
    verified: Vec<(
        crate::principal::CapabilityName,
        serde_json::Value,
        String,
        jiff::Timestamp,
        crate::context::ContextId,
    )>,
) {
    for (cap, args, receipt_source, at, context) in verified {
        for folded in core.views.values_mut() {
            let feeds_view = folded.decl.capability == cap
                || folded
                    .decl
                    .updates
                    .iter()
                    .any(|update| update.capability == cap);
            if !feeds_view {
                continue;
            }
            let source = folded
                .decl
                .source
                .as_ref()
                .and_then(|pointer| args.pointer(pointer))
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| receipt_source.clone(), str::to_owned);
            folded.for_context_mut(&context).verify_source(&source, at);
        }
    }
}

/// Recurring Operations feeding `view` that should be triggered because `max_age` is 0 or
/// the View's coverage is older than `max_age` (or unchecked).
pub(crate) fn refresh_targets(
    core: &Core,
    view: &str,
    max_age: jiff::SignedDuration,
    now: jiff::Timestamp,
) -> Vec<crate::id::OperationId> {
    let Some(folded) = core.views.get(view) else {
        return Vec::new();
    };
    let coverage = folded.default.coverage(now);
    let needs_refresh = max_age <= jiff::SignedDuration::ZERO
        || coverage.is_empty()
        || coverage.iter().any(|c| {
            c.status != crate::fold::CoverageStatus::Checked
                || c.observed_at
                    .is_none_or(|obs| now.duration_since(obs) > max_age)
        });
    if !needs_refresh {
        return Vec::new();
    }
    core.records
        .values()
        .filter(|r| {
            let feeds_view = r.capability == folded.decl.capability
                || folded
                    .decl
                    .updates
                    .iter()
                    .any(|update| update.capability == r.capability);
            feeds_view && crate::schedule::recurs(r)
        })
        .map(|r| r.id)
        .collect()
}

impl crate::Kernel {
    /// Records a clock gap together with the wall-clock instant it was observed.
    pub fn clock_moved_at(&mut self, gap: crate::awake::ClockGap, now: jiff::Timestamp) {
        self.core
            .gaps
            .record_at(self.core.retention.last_seq, now, gap);
    }

    /// The most recently reported clock gap in this epoch, if any.
    pub fn last_clock_gap(&self) -> Option<crate::awake::ClockGap> {
        self.core.gaps.last()
    }

    /// Every timestamped clock gap observed at or after `since`, in the order reported.
    pub fn clock_gaps_since(&self, since: jiff::Timestamp) -> Vec<crate::awake::RecordedClockGap> {
        self.core.gaps.since_time(since)
    }

    /// Recurring Operations feeding `view` that should be triggered because `max_age` is 0
    /// or the View's coverage is older than `max_age`.
    pub fn view_refresh_targets(
        &self,
        view: &str,
        max_age: jiff::SignedDuration,
        now: jiff::Timestamp,
    ) -> Vec<crate::id::OperationId> {
        refresh_targets(&self.core, view, max_age, now)
    }
}

/// Why a recurring read that is due does not read: the store's volume is below its floor,
/// which holds every due read and records nothing about it (F54). `Held::None` when it is
/// not a held read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    None,
    BelowFloor,
}

impl Held {
    fn of(core: &Core, record: &crate::operation::Operation) -> Held {
        let due = crate::schedule::ReadAt::of(record) == Some(crate::schedule::ReadAt::Due);
        if due && !core.headroom.admits() && !core.running.contains_key(&record.id) {
            Held::BelowFloor
        } else {
            Held::None
        }
    }
}

/// Computes the displayed `(state, waiting)` pair for `record`, reflecting `store:headroom`
/// holding when a due recurring read is paused below the store's floor (F54).
pub(crate) fn operation_state_and_waiting(
    core: &Core,
    record: &crate::operation::Operation,
) -> (&'static str, Option<serde_json::Value>) {
    match Held::of(core, record) {
        Held::BelowFloor => (
            "waiting",
            Some(serde_json::json!({
                "on": "event",
                "subjects": [{
                    "subject": "store:headroom",
                    "satisfied": false,
                    "purpose": "SW_STORE_HEADROOM: the store's volume is below its floor, so this due read holds and reads once there is room. sw readiness daemon names the free space and the floor.",
                }],
                "policy": "any",
                "until": null,
            })),
        ),
        Held::None => (
            record.state.as_str(),
            record.waiting.as_ref().map(|w| serde_json::json!({
                "subjects": w.subjects.iter().map(|s| serde_json::json!({"subject": s.subject.to_string(), "satisfied": s.satisfied})).collect::<Vec<_>>(),
                "policy": w.policy,
                "until": w.until,
            })),
        ),
    }
}

/// Builds the paged built-in `operations` View in `request.context`, filtered by optional
/// `after_seq`, `states`, and `limit`, excluding internal lifetime/compaction/owner Operations,
/// sorted by `(last_seq, operation_id)` ascending, with `scan_seq`/`scan_cursor`/`has_more`.
pub(crate) fn operations_page(
    core: &Core,
    request: &crate::kernel::ViewRequest,
) -> Result<crate::fold::ViewPage, Refusal> {
    crate::views_operations::operations_page(core, request)
}

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn evidence_row_canonical_len(row: &crate::evidence::EvidenceRow) -> usize {
    serde_json::to_string(row)
        .ok()
        .and_then(|t| sw_digest::canonical_len(&t).ok())
        .unwrap_or(usize::MAX / 2)
}

fn find_deepest_selector(selector: &str, value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            let (largest_key, _) = map
                .iter()
                .max_by_key(|(_, v)| crate::fold::canonical_value_len(v))?;
            Some(format!(
                "{selector}/{}",
                escape_json_pointer_token(largest_key)
            ))
        }
        Value::Array(items) if !items.is_empty() => Some(format!("{selector}/0")),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            (!selector.is_empty()).then(|| selector.to_owned())
        }
    }
}

fn truncate_string_with_notice(text: &str, ptr: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let half = (max_bytes / 2).max(32);
    let mut head_end = half.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(half);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if tail_start <= head_end {
        return text.to_owned();
    }
    let omitted = tail_start - head_end;
    let head = text.get(..head_end).unwrap_or_default();
    let tail = text.get(tail_start..).unwrap_or_default();
    let sel_hint = if ptr.is_empty() {
        String::new()
    } else {
        format!(" — read selector {ptr} for chunked output")
    };
    format!("{head}\n... [truncated; {omitted} bytes omitted{sel_hint}] ...\n{tail}")
}

fn compact_evidence_value(
    value: &Value,
    ptr: &str,
    max_str_bytes: usize,
    max_array_items: usize,
) -> Value {
    match value {
        Value::String(s) if s.len() > max_str_bytes => {
            Value::String(truncate_string_with_notice(s, ptr, max_str_bytes))
        }
        Value::Array(items) => {
            let mut out: Vec<Value> = items
                .iter()
                .take(max_array_items)
                .enumerate()
                .map(|(i, item)| {
                    compact_evidence_value(
                        item,
                        &format!("{ptr}/{i}"),
                        max_str_bytes,
                        max_array_items,
                    )
                })
                .collect();
            if items.len() > max_array_items {
                out.push(serde_json::json!({
                    "truncated": true,
                    "omitted_items": items.len() - max_array_items,
                    "selector": ptr,
                }));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let child_ptr = format!("{ptr}/{}", escape_json_pointer_token(k));
                out.insert(
                    k.clone(),
                    compact_evidence_value(v, &child_ptr, max_str_bytes, max_array_items),
                );
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => value.clone(),
    }
}

/// Bounds an oversized inline `EvidenceRow` to stay within `budget_bytes`, returning
/// `Some((omitted_bytes, suggested_selector))` when truncation occurred.
pub(crate) fn bound_evidence_row(
    row: &mut crate::evidence::EvidenceRow,
    budget_bytes: usize,
) -> Option<(usize, Option<String>)> {
    let raw_len = evidence_row_canonical_len(row);
    if raw_len <= budget_bytes {
        return None;
    }
    let original = row.value.take()?;
    let hint_selector = find_deepest_selector(&row.selector, &original);
    let pass1_str = (budget_bytes / 4).clamp(128, 1024);
    row.value = Some(compact_evidence_value(
        &original,
        &row.selector,
        pass1_str,
        8,
    ));
    if evidence_row_canonical_len(row) > budget_bytes {
        row.value = Some(compact_evidence_value(&original, &row.selector, 128, 3));
    }
    if evidence_row_canonical_len(row) > budget_bytes {
        let hint = match &hint_selector {
            Some(sel) if sel != &row.selector => format!(
                "Value exceeds the {budget_bytes}-byte inline budget; read narrower selector {sel}."
            ),
            _ => format!(
                "Value exceeds the {budget_bytes}-byte inline budget; read a narrower selector."
            ),
        };
        row.value = Some(serde_json::json!({
            "truncated": true,
            "original_bytes": raw_len,
            "omitted_bytes": raw_len,
            "hint": hint,
        }));
    }
    let final_len = evidence_row_canonical_len(row);
    Some((raw_len.saturating_sub(final_len), hint_selector))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nearest_names_are_contained_or_a_few_edits_away() {
        let names: Vec<String> = [
            "machines",
            "qa-namespaces",
            "namespace",
            "providers",
            "registry",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(nearest("machine", &names), [&names[0]]);
        assert_eq!(nearest("qa-namespace", &names), [&names[1], &names[2]]);
        assert_eq!(nearest("namespaces", &names), [&names[2], &names[1]]);
        assert!(nearest("stack", &names).is_empty());
        assert_eq!(distance("provider", "providers"), 1);
    }

    #[test]
    fn bound_evidence_row_caps_oversized_step_objects_and_leaves_small_rows_alone() {
        let mut small = crate::evidence::EvidenceRow {
            selector: "/steps/0".into(),
            value: Some(serde_json::json!({"argv": ["echo", "hi"], "stdout": "hi\n"})),
            offset: None,
            text: None,
        };
        assert!(bound_evidence_row(&mut small, 8192).is_none());

        let huge_stdout = format!(
            "HEAD_START\n{}\nTAIL_END\n",
            "0123456789abcdef0123456789abcdef\n".repeat(4200)
        );
        assert!(huge_stdout.len() > 130_000);
        let mut huge = crate::evidence::EvidenceRow {
            selector: "/steps/0".into(),
            value: Some(serde_json::json!({
                "argv": ["cargo", "test"],
                "exit_code": 0,
                "stdout": huge_stdout,
                "stderr": "",
            })),
            offset: None,
            text: None,
        };
        let (omitted, hint) = bound_evidence_row(&mut huge, 8192).expect("must truncate");
        assert!(omitted > 120_000, "omitted={omitted}");
        assert_eq!(hint.as_deref(), Some("/steps/0/stdout"));
        let serialized = serde_json::to_string(&huge).unwrap();
        assert!(
            serialized.len() <= 8192,
            "capped row must fit budget, got {}",
            serialized.len()
        );
        assert!(serialized.contains("HEAD_START"), "{serialized}");
        assert!(serialized.contains("TAIL_END"), "{serialized}");
        assert!(serialized.contains("truncated"), "{serialized}");
        assert!(serialized.contains("/steps/0/stdout"), "{serialized}");
    }
}
