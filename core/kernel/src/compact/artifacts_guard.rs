//! Eligibility, ancestor-chain, lease, undoability, dynamic-view, and typed-journal guards
//! for settled-artifact retention pruning and offline store reclamation.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sw_store::{Full, StoreError, Txn};

use crate::entry::{Admitted, Body, Entry, ResultRecorded};
use crate::id::{EvidenceId, LeaseId, OperationId};
use crate::kernel::Core;
use crate::lease::LeaseTable;
use crate::log::LogReader;
use crate::operation::{Operation, fold_each};
use crate::registry::{CapabilityDecl, Registry};
use crate::state::Retention;

/// View-derived protection rules collected once per pruning pass.
pub(super) struct ViewProtections<'a> {
    pub(super) caps: BTreeSet<&'a str>,
    /// `Some(pointers)` when at least one registered `ViewDecl` declares a `DynamicFeed`,
    /// holding deduplicated RFC 6901 `rows` and `subjects` pointers.
    pub(super) dynamic: Option<Vec<String>>,
}

pub(super) fn view_protections<'a>(
    views: impl IntoIterator<Item = &'a crate::ViewDecl>,
) -> ViewProtections<'a> {
    let mut caps: BTreeSet<&'a str> = BTreeSet::new();
    let mut dynamic_pointers: Vec<String> = Vec::new();
    let mut dynamic_present = false;
    for decl in views {
        caps.insert(decl.capability.as_str());
        for update in &decl.updates {
            caps.insert(update.capability.as_str());
        }
        if let Some(dynamic) = &decl.dynamic {
            dynamic_present = true;
            for cap in &dynamic.principal_capabilities {
                caps.insert(cap.as_str());
            }
            if !dynamic.rows.is_empty() && !dynamic_pointers.contains(&dynamic.rows) {
                dynamic_pointers.push(dynamic.rows.clone());
            }
            if let Some(subjects) = &dynamic.subjects
                && !subjects.is_empty()
                && !dynamic_pointers.contains(subjects)
            {
                dynamic_pointers.push(subjects.clone());
            }
        }
    }
    ViewProtections {
        caps,
        dynamic: dynamic_present.then_some(dynamic_pointers),
    }
}

/// Active lease holders and IDs loaded once per pruning pass.
pub(super) struct ActiveLeases {
    pub(super) holders: BTreeSet<OperationId>,
    pub(super) ids: BTreeSet<LeaseId>,
}

impl ActiveLeases {
    pub(super) fn from_core(core: &Core) -> Self {
        let mut holders = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for lease in core.leases.all() {
            holders.insert(lease.holder);
            ids.insert(lease.id);
        }
        Self { holders, ids }
    }

    pub(super) fn from_store(tx: &Txn<'_, Full>) -> Result<Self, StoreError> {
        let table = LeaseTable::load(tx)?;
        let mut holders = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for lease in table.all() {
            holders.insert(lease.holder);
            ids.insert(lease.id);
        }
        Ok(Self { holders, ids })
    }

    fn touches_core(&self, core: &Core, op_id: OperationId) -> bool {
        if self.holders.contains(&op_id) {
            return true;
        }
        self.ids.iter().any(|lease_id| {
            core.borrowed_by
                .get(lease_id)
                .is_some_and(|borrowers| borrowers.contains(&op_id))
        })
    }

    fn touches_record(&self, op_id: OperationId, record: &Operation) -> bool {
        self.holders.contains(&op_id)
            || record
                .borrowed_leases
                .iter()
                .any(|id| self.ids.contains(id))
    }
}

/// Cached folded ancestor summary (`None` = missing/corrupt/unfoldable).
#[derive(Clone, Copy)]
pub(super) struct AncestorInfo {
    settled_clean: bool,
    undoable_or_unknown: bool,
    parent: Option<OperationId>,
    owner: Option<OperationId>,
    borrows_active_lease: bool,
}

fn load_and_fold_entries(
    tx: &Txn<'_, Full>,
    op_id: OperationId,
) -> Option<(Operation, Vec<Entry>)> {
    let entries = LogReader::operation_entries_conn(tx, op_id)?;
    let (record, _) = fold_each(&entries, |_, _| {}).ok()?;
    Some((record, entries))
}

fn load_ancestor_info(
    tx: &Txn<'_, Full>,
    op_id: OperationId,
    leases: &ActiveLeases,
    decl_for: &impl Fn(&Operation) -> Option<std::sync::Arc<CapabilityDecl>>,
    cache: &mut BTreeMap<OperationId, Option<AncestorInfo>>,
) -> Option<AncestorInfo> {
    if let Some(&cached) = cache.get(&op_id) {
        return cached;
    }
    let info = load_and_fold_entries(tx, op_id).map(|(anc, _)| {
        let decl = decl_for(&anc);
        AncestorInfo {
            settled_clean: anc.settled() && !anc.effect_open && !anc.awaiting,
            undoable_or_unknown: is_undoable_or_unknown(decl.as_deref(), &anc),
            parent: anc.parent,
            owner: anc.owner,
            borrows_active_lease: anc.borrowed_leases.iter().any(|id| leases.ids.contains(id)),
        }
    });
    cache.insert(op_id, info);
    info
}

fn is_undoable_or_unknown(decl: Option<&CapabilityDecl>, record: &Operation) -> bool {
    match decl {
        None => true,
        Some(d) => d.compensation.is_some() && record.compensation.is_none(),
    }
}

fn op_in_flight_in_core(core: &Core, op_id: OperationId) -> bool {
    core.unreadable.contains_key(&op_id)
        || core.running.contains_key(&op_id)
        || core.interrupted.contains(&op_id)
        || core.unanswered.contains(&op_id)
        || core.pending_conclusions.contains_key(&op_id)
}

fn ancestors_are_settled_online(
    core: &Core,
    tx: &Txn<'_, Full>,
    record: &Operation,
    leases: &ActiveLeases,
    cache: &mut BTreeMap<OperationId, Option<AncestorInfo>>,
) -> bool {
    let mut visited: BTreeSet<OperationId> = BTreeSet::new();
    visited.insert(record.id);
    let mut stack: Vec<OperationId> = Vec::new();
    if let Some(parent) = record.parent {
        stack.push(parent);
    }
    if let Some(owner) = record.owner {
        stack.push(owner);
    }
    while let Some(anc_id) = stack.pop() {
        if !visited.insert(anc_id) {
            continue;
        }
        if op_in_flight_in_core(core, anc_id) || leases.touches_core(core, anc_id) {
            return false;
        }
        if let Some(anc) = core.records.get(&anc_id) {
            let decl = core.decl_for(anc);
            if !anc.settled()
                || anc.effect_open
                || anc.awaiting
                || is_undoable_or_unknown(decl.as_deref(), anc)
            {
                return false;
            }
            if leases.touches_record(anc_id, anc) {
                return false;
            }
            if let Some(parent) = anc.parent {
                stack.push(parent);
            }
            if let Some(owner) = anc.owner {
                stack.push(owner);
            }
        } else {
            let Some(info) = load_ancestor_info(tx, anc_id, leases, &|r| core.decl_for(r), cache)
            else {
                return false;
            };
            if !info.settled_clean || info.undoable_or_unknown || info.borrows_active_lease {
                return false;
            }
            if let Some(parent) = info.parent {
                stack.push(parent);
            }
            if let Some(owner) = info.owner {
                stack.push(owner);
            }
        }
    }
    true
}

fn ancestors_are_settled_offline(
    tx: &Txn<'_, Full>,
    record: &Operation,
    registry: &Registry,
    leases: &ActiveLeases,
    cache: &mut BTreeMap<OperationId, Option<AncestorInfo>>,
) -> bool {
    let mut visited: BTreeSet<OperationId> = BTreeSet::new();
    visited.insert(record.id);
    let mut stack: Vec<OperationId> = Vec::new();
    if let Some(parent) = record.parent {
        stack.push(parent);
    }
    if let Some(owner) = record.owner {
        stack.push(owner);
    }
    while let Some(anc_id) = stack.pop() {
        if !visited.insert(anc_id) {
            continue;
        }
        if leases.holders.contains(&anc_id) {
            return false;
        }
        let Some(info) = load_ancestor_info(
            tx,
            anc_id,
            leases,
            &|r| registry.get(&r.capability).cloned(),
            cache,
        ) else {
            return false;
        };
        if !info.settled_clean || info.undoable_or_unknown || info.borrows_active_lease {
            return false;
        }
        if let Some(parent) = info.parent {
            stack.push(parent);
        }
        if let Some(owner) = info.owner {
            stack.push(owner);
        }
    }
    true
}

fn journal_results_allow_prune(
    tx: &Txn<'_, Full>,
    entries: &[Entry],
    protections: &ViewProtections<'_>,
    keeps_evidence: bool,
) -> bool {
    for entry in entries {
        match &entry.body {
            Body::Result(res) => {
                if result_protects_artifacts(tx, res, protections, keeps_evidence) {
                    return false;
                }
            }
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::EffectBegun(_)
            | Body::Receipt(_)
            | Body::Settled(_)
            | Body::Published(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => {}
        }
    }
    true
}

pub(super) fn online_operation_is_prunable(
    core: &Core,
    tx: &Txn<'_, Full>,
    op_id: OperationId,
    protections: &ViewProtections<'_>,
    leases: &ActiveLeases,
    ancestor_cache: &mut BTreeMap<OperationId, Option<AncestorInfo>>,
) -> Result<bool, StoreError> {
    if op_in_flight_in_core(core, op_id) || leases.touches_core(core, op_id) {
        return Ok(false);
    }

    if let Some(rec) = core.records.get(&op_id) {
        if core.is_pinned_settled(rec)
            || rec.retention != Retention::Full
            || rec.effect_open
            || rec.awaiting
            || !rec.state.is_settled()
            || leases.touches_record(op_id, rec)
            || protections.caps.contains(rec.capability.as_str())
        {
            return Ok(false);
        }
        let decl = core.decl_for(rec);
        if is_undoable_or_unknown(decl.as_deref(), rec) {
            return Ok(false);
        }
        if !ancestors_are_settled_online(core, tx, rec, leases, ancestor_cache) {
            return Ok(false);
        }
        let keeps_evidence = decl.as_deref().is_some_and(|d| d.evidence);
        if let Some(journal) = core.journals.get(&op_id) {
            return Ok(journal_results_allow_prune(
                tx,
                journal,
                protections,
                keeps_evidence,
            ));
        }
        let Some(entries) = LogReader::operation_entries_conn(tx, op_id) else {
            return Ok(false);
        };
        return Ok(journal_results_allow_prune(
            tx,
            &entries,
            protections,
            keeps_evidence,
        ));
    }

    // Evicted from core.records: decode and fold full typed journal from SQLite.
    let Some((rec, entries)) = load_and_fold_entries(tx, op_id) else {
        return Ok(false);
    };
    if rec.retention != Retention::Full
        || rec.effect_open
        || rec.awaiting
        || !rec.state.is_settled()
        || leases.touches_record(op_id, &rec)
        || protections.caps.contains(rec.capability.as_str())
    {
        return Ok(false);
    }
    let decl = core.decl_for(&rec);
    if is_undoable_or_unknown(decl.as_deref(), &rec) {
        return Ok(false);
    }
    if !ancestors_are_settled_online(core, tx, &rec, leases, ancestor_cache) {
        return Ok(false);
    }
    let keeps_evidence = decl.as_deref().is_some_and(|d| d.evidence);
    Ok(journal_results_allow_prune(
        tx,
        &entries,
        protections,
        keeps_evidence,
    ))
}

pub(super) fn offline_operation_is_prunable(
    tx: &Txn<'_, Full>,
    op_id: OperationId,
    registry: &Registry,
    protections: &ViewProtections<'_>,
    leases: &ActiveLeases,
    ancestor_cache: &mut BTreeMap<OperationId, Option<AncestorInfo>>,
) -> Result<bool, StoreError> {
    if leases.holders.contains(&op_id) {
        return Ok(false);
    }
    let Some((rec, entries)) = load_and_fold_entries(tx, op_id) else {
        return Ok(false);
    };
    if rec.retention != Retention::Full
        || rec.effect_open
        || rec.awaiting
        || !rec.state.is_settled()
        || leases.touches_record(op_id, &rec)
        || protections.caps.contains(rec.capability.as_str())
    {
        return Ok(false);
    }
    let decl = registry.get(&rec.capability).map(std::sync::Arc::as_ref);
    if is_undoable_or_unknown(decl, &rec) {
        return Ok(false);
    }
    if !ancestors_are_settled_offline(tx, &rec, registry, leases, ancestor_cache) {
        return Ok(false);
    }
    let keeps_evidence = decl.is_some_and(|d| d.evidence);
    Ok(journal_results_allow_prune(
        tx,
        &entries,
        protections,
        keeps_evidence,
    ))
}

pub(super) fn workspace_snapshot_refs_from_store(
    tx: &Txn<'_, Full>,
) -> Result<Result<BTreeSet<EvidenceId>, String>, StoreError> {
    let mut stmt = tx
        .prepare("SELECT body FROM entries WHERE kind = 'admitted' AND instr(body, '\"step\"') > 0")
        .map_err(StoreError::from)?;
    let mut rows = stmt.query([]).map_err(StoreError::from)?;
    let mut refs = BTreeSet::new();
    while let Some(row) = rows.next().map_err(StoreError::from)? {
        let body: String = row.get(0).map_err(StoreError::from)?;
        let val = match serde_json::from_str::<Value>(&body) {
            Ok(v) => v,
            Err(err) => {
                return Ok(Err(format!(
                    "corrupt admitted entry containing \"step\": {err}"
                )));
            }
        };
        if val.get("intent").and_then(Value::as_str) != Some("step") {
            continue;
        }
        match serde_json::from_value::<Admitted>(val) {
            Ok(Admitted::Step {
                snapshot: Some(snap),
                ..
            }) => {
                refs.insert(snap.reference);
            }
            Ok(
                Admitted::Step { snapshot: None, .. }
                | Admitted::Steer { .. }
                | Admitted::Queue { .. }
                | Admitted::Cancel { .. }
                | Admitted::GiveWay { .. }
                | Admitted::Answer { .. }
                | Admitted::Undo { .. }
                | Admitted::Abandon { .. }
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
                | Admitted::Proxied { .. },
            ) => {}
            Err(err) => {
                return Ok(Err(format!("corrupt workspace step entry: {err}")));
            }
        }
    }
    Ok(Ok(refs))
}

fn result_protects_artifacts(
    tx: &Txn<'_, Full>,
    res: &ResultRecorded,
    protections: &ViewProtections<'_>,
    keeps_evidence: bool,
) -> bool {
    if res.output_artifact.is_some()
        || res
            .output
            .get("output_artifact")
            .is_some_and(|v| !v.is_null())
        || res
            .output
            .get("_output_artifact")
            .is_some_and(|v| !v.is_null())
    {
        return true;
    }
    let Some(dynamic_pointers) = protections.dynamic.as_deref() else {
        return false;
    };
    if keeps_evidence || (res.output.is_empty() && !res.artifacts.is_empty()) {
        return true;
    }
    if dynamic_pointers
        .iter()
        .any(|ptr| pointer_present_in_map(&res.output, ptr))
    {
        return true;
    }
    if !res.artifacts.is_empty() {
        return retained_artifacts_hold_dynamic_pointer(tx, res, dynamic_pointers);
    }
    false
}

/// Checks SQLite-side whether any retained artifact referenced by `res.artifacts` carries a
/// non-null value at any pointer in `dynamic_pointers`, without loading `artifacts.body` into
/// Rust memory. Fails closed (returns `true`) on root/unconvertible pointers or SQL errors.
fn retained_artifacts_hold_dynamic_pointer(
    tx: &Txn<'_, Full>,
    res: &ResultRecorded,
    dynamic_pointers: &[String],
) -> bool {
    let Some(json_paths) = dynamic_pointers
        .iter()
        .map(|ptr| rfc6901_to_sqlite_path(ptr))
        .collect::<Option<Vec<_>>>()
    else {
        return true;
    };
    let Ok(mut stmt) = tx.prepare_cached(
        "SELECT CASE
           WHEN json_valid(CAST(body AS TEXT))
            AND json_type(CAST(body AS TEXT), ?2) IS NOT NULL
            AND json_type(CAST(body AS TEXT), ?2) != 'null'
           THEN 1 ELSE 0
         END
         FROM artifacts WHERE ref = ?1",
    ) else {
        return true;
    };
    for art in &res.artifacts {
        let art_ref = art.reference.to_string();
        for json_path in &json_paths {
            match stmt.query_row(rusqlite::params![&art_ref, json_path], |row| {
                row.get::<_, i64>(0)
            }) {
                Ok(0) | Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Ok(_) | Err(_) => return true,
            }
        }
    }
    false
}

fn unescape_rfc6901_token(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

pub(in crate::compact) fn rfc6901_to_sqlite_path(pointer: &str) -> Option<String> {
    let rest = pointer.strip_prefix('/')?;
    let mut path = String::from("$");
    for raw in rest.split('/') {
        let token = unescape_rfc6901_token(raw)?;
        if token.bytes().any(|b| b < 0x20) {
            return None;
        }
        // Fail closed on array-index tokens since SQLite `$."0"` only matches object keys.
        if token == "0"
            || (!token.is_empty()
                && token.bytes().all(|b| b.is_ascii_digit())
                && !token.starts_with('0'))
        {
            return None;
        }
        path.push_str(".\"");
        for ch in token.chars() {
            match ch {
                '\\' => path.push_str("\\\\"),
                '"' => path.push_str("\\\""),
                _ => path.push(ch),
            }
        }
        path.push('"');
    }
    Some(path)
}

fn pointer_present_in_map(map: &serde_json::Map<String, Value>, pointer: &str) -> bool {
    let Some(rest) = pointer.strip_prefix('/') else {
        return false;
    };
    let (head, tail) = match rest.split_once('/') {
        Some((h, t)) => (h, Some(t)),
        None => (rest, None),
    };
    let key = head.replace("~1", "/").replace("~0", "~");
    let Some(val) = map.get(&key) else {
        return false;
    };
    match tail {
        None => !val.is_null(),
        Some(t) => {
            let sub = format!("/{t}");
            val.pointer(&sub).is_some_and(|v| !v.is_null())
        }
    }
}
