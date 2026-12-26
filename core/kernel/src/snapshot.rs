//! View snapshots (kernel.md, View; Operation: compaction). A keyed-latest View counts
//! every read it folded, and a notification's previous value and alert time come from the
//! reads before the newest. Compaction deletes those reads, so whenever it deletes anything
//! it writes every View's fold, the router's included, to the `views` table in its own
//! transaction, with the position of the newest entry the fold holds. Opening the store, and
//! the check that rebuilds the Views from the log, start each View from its snapshot and
//! fold only the entries after that position, so a View rebuilt from a compacted log equals
//! the View before the compaction. A snapshot of a fold this build no longer has, by digest,
//! is passed over and that View folds from what the log still holds.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_store::{Full, StoreError, Txn};

use crate::context::ContextId;
use crate::cursor::Seq;
use crate::fold::{KeyedLatest, Latest};
use crate::kernel::{Abort, Core, Views};
use crate::notify::Router;

/// One View's snapshot as its row stores it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    fold: String,
    through: Seq,
    state: KeyedLatest<String, Value>,
}

fn encode(e: serde_json::Error) -> StoreError {
    StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

fn put(tx: &mut Txn<'_, Full>, name: &str, row: &Row) -> Result<(), StoreError> {
    let body = serde_json::to_string(row).map_err(encode)?;
    tx.execute(
        "INSERT INTO views (name, body) VALUES (?1, ?2)
         ON CONFLICT (name) DO UPDATE SET body = excluded.body",
        (name, body),
    )?;
    Ok(())
}

const PARTITIONED_SNAPSHOT_SALT: &str = ":ctx-v1";

fn snapshot_fold_digest(base: String, partitioned: bool) -> String {
    if partitioned {
        format!("{base}{PARTITIONED_SNAPSHOT_SALT}")
    } else {
        base
    }
}

/// Writes one keyed-latest View's fold (including per-Context partitions) as it holds every
/// entry through `through`.
pub(crate) fn save_view(
    core: &Core,
    tx: &mut Txn<'_, Full>,
    name: &str,
    through: Seq,
) -> Result<(), Abort> {
    let Some(folded) = core.views.get(name) else {
        return Ok(());
    };
    let digest = |e: sw_digest::CanonicalError| crate::kernel::malformed(e.to_string());
    let base = folded.decl.fold.digest().map_err(digest)?.to_string();
    let fold = snapshot_fold_digest(base, folded.is_partitioned());
    put(
        tx,
        name,
        &Row {
            fold: fold.clone(),
            through,
            state: folded.default.clone(),
        },
    )?;
    for (ctx, latest) in &folded.contexts {
        put(
            tx,
            &format!("{name}@ctx:{}", ctx.as_str()),
            &Row {
                fold: fold.clone(),
                through,
                state: latest.clone(),
            },
        )?;
    }
    Ok(())
}

/// Writes `router`'s fold (including per-Context partitions) as it holds every entry
/// through `through`.
pub(crate) fn save_notifications_for(
    router: &Router,
    tx: &mut Txn<'_, Full>,
    through: Seq,
) -> Result<(), Abort> {
    let digest = |e: sw_digest::CanonicalError| crate::kernel::malformed(e.to_string());
    let base = router.digest().map_err(digest)?.to_string();
    let fold = snapshot_fold_digest(base, true);
    put(
        tx,
        crate::notify::VIEW,
        &Row {
            fold: fold.clone(),
            through,
            state: router.fold.clone(),
        },
    )?;
    for (ctx, latest) in &router.contexts {
        put(
            tx,
            &format!("{}@ctx:{}", crate::notify::VIEW, ctx.as_str()),
            &Row {
                fold: fold.clone(),
                through,
                state: latest.clone(),
            },
        )?;
    }
    Ok(())
}

/// Writes the notification router's fold (including per-Context partitions) as it holds
/// every entry through `through`.
pub(crate) fn save_notifications(
    core: &Core,
    tx: &mut Txn<'_, Full>,
    through: Seq,
) -> Result<(), Abort> {
    if let Some(router) = &core.router {
        save_notifications_for(router, tx, through)?;
    }
    Ok(())
}

/// Writes every View's fold and the provided notification `router` (including per-Context
/// partitions) as they hold every entry through `through`.
pub(crate) fn save_with_router(
    core: &Core,
    tx: &mut Txn<'_, Full>,
    through: Seq,
    router: Option<&Router>,
) -> Result<(), Abort> {
    let names: Vec<String> = core.views.keys().cloned().collect();
    for name in &names {
        save_view(core, tx, name, through)?;
    }
    if let Some(router) = router {
        save_notifications_for(router, tx, through)?;
    }
    Ok(())
}

/// Writes every View's fold (including per-Context partitions) as it holds every entry
/// through `through`.
#[cfg(test)]
pub(crate) fn save(core: &Core, tx: &mut Txn<'_, Full>, through: Seq) -> Result<(), Abort> {
    save_with_router(core, tx, through, core.router.as_ref())
}

/// Whether SQLite `entries` records any compaction (`resnapshot`) at or before `through`.
fn has_compaction_through(
    connection: &rusqlite::Connection,
    through: Seq,
) -> Result<bool, StoreError> {
    let mut stmt = connection
        .prepare("SELECT EXISTS(SELECT 1 FROM entries WHERE kind = 'resnapshot' AND seq <= ?1)")?;
    let exists: bool = stmt.query_row([crate::log::int(through.get())], |r| r.get(0))?;
    Ok(exists)
}

/// Maps every operation ID's `Accepted` entry (never deleted by compaction) to `(capability, ContextId)`.
fn accepted_operations(
    connection: &rusqlite::Connection,
) -> Result<BTreeMap<String, (String, ContextId)>, StoreError> {
    let mut stmt =
        connection.prepare("SELECT operation, body FROM entries WHERE kind = 'accepted'")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (op_id, body) = row?;
        let parsed = serde_json::from_str::<Value>(&body).ok();
        let cap = parsed
            .as_ref()
            .and_then(|v| v.get("capability").and_then(Value::as_str))
            .unwrap_or_default()
            .to_owned();
        let ctx = parsed
            .as_ref()
            .and_then(|v| v.get("context").and_then(Value::as_str))
            .and_then(|s| s.parse::<ContextId>().ok())
            .unwrap_or_default();
        out.insert(op_id, (cap, ctx));
    }
    Ok(out)
}

fn extract_rows(output: &Value, pointer: &str) -> Option<Vec<Value>> {
    match output.pointer(pointer) {
        Some(Value::Array(items)) => Some(items.clone()),
        Some(item @ Value::Object(_)) => Some(vec![item.clone()]),
        _ => None,
    }
}

fn read_artifact_json(connection: &rusqlite::Connection, reference: &str) -> Option<Value> {
    let mut stmt = connection
        .prepare_cached("SELECT body FROM artifacts WHERE ref = ?1")
        .ok()?;
    let body: Vec<u8> = stmt
        .query_row([reference], |r| r.get(0))
        .optional()
        .ok()??;
    serde_json::from_slice::<Value>(&body).ok()
}

fn result_rows(
    connection: &rusqlite::Connection,
    res: &crate::entry::ResultRecorded,
    pointer: &str,
) -> Option<Vec<Value>> {
    if let Some(art_ref) = res.output.get("_output_artifact").and_then(|v| {
        v.as_str()
            .or_else(|| v.get("artifact").and_then(Value::as_str))
    }) && let Some(hydrated) = read_artifact_json(connection, art_ref)
        && let Some(items) = extract_rows(&hydrated, pointer)
    {
        return Some(items);
    }
    let from_artifacts = || {
        res.artifacts.iter().rev().find_map(|artifact| {
            let hydrated = read_artifact_json(connection, &artifact.reference.to_string())?;
            extract_rows(&hydrated, pointer)
        })
    };
    if res.output.is_empty()
        && !res.artifacts.is_empty()
        && let Some(items) = from_artifacts()
    {
        return Some(items);
    }
    let inline = Value::Object(res.output.clone());
    if let Some(items) = extract_rows(&inline, pointer) {
        return Some(items);
    }
    from_artifacts()
}

/// Maps row keys produced by surviving `result` entries (kept whole for the newest run of
/// compacted `latest_only` operations) to their latest owning [`ContextId`], and also returns
/// the set of keys written by more than one distinct context.
fn view_key_contexts(
    connection: &rusqlite::Connection,
    op_infos: &BTreeMap<String, (String, ContextId)>,
    decl: &crate::kernel::ViewDecl,
    through: Seq,
) -> Result<(BTreeMap<String, ContextId>, BTreeSet<String>), StoreError> {
    let mut out = BTreeMap::new();
    let mut seen: BTreeMap<String, BTreeSet<ContextId>> = BTreeMap::new();
    let mut stmt = connection.prepare(
        "SELECT operation, body FROM entries WHERE kind = 'result' AND seq <= ?1 ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([crate::log::int(through.get())], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (op_id, body) = row?;
        let Some((cap, ctx)) = op_infos.get(&op_id) else {
            continue;
        };
        let rows_ptr = if cap == decl.capability.as_str() {
            decl.rows.as_str()
        } else if let Some(upd) = decl.updates.iter().find(|u| u.capability.as_str() == cap) {
            upd.rows.as_str()
        } else {
            continue;
        };
        let Ok(res) = serde_json::from_str::<crate::entry::ResultRecorded>(&body) else {
            continue;
        };
        let Some(items) = result_rows(connection, &res, rows_ptr) else {
            continue;
        };
        for item in &items {
            if let Some(key_val) = item.pointer(&decl.fold.key) {
                let key = match key_val {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
                };
                if let Some(k) = key {
                    seen.entry(k.clone()).or_default().insert(ctx.clone());
                    out.insert(k, ctx.clone());
                }
            }
        }
    }
    let multi_ctx: BTreeSet<String> = seen
        .into_iter()
        .filter_map(|(k, ctxs)| (ctxs.len() > 1).then_some(k))
        .collect();
    Ok((out, multi_ctx))
}

/// Maps notification subject keys produced by surviving `result` entries through `through`
/// to their latest owning [`ContextId`] and the set of keys written by more than one context.
fn router_key_contexts(
    connection: &rusqlite::Connection,
    op_infos: &BTreeMap<String, (String, ContextId)>,
    router: &Router,
    through: Seq,
) -> Result<(BTreeMap<String, ContextId>, BTreeSet<String>), StoreError> {
    let mut out = BTreeMap::new();
    let mut seen: BTreeMap<String, BTreeSet<ContextId>> = BTreeMap::new();
    let mut stmt = connection.prepare(
        "SELECT operation, body FROM entries WHERE kind = 'result' AND seq <= ?1 ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([crate::log::int(through.get())], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (op_id, body) = row?;
        let Some((cap, ctx)) = op_infos.get(&op_id) else {
            continue;
        };
        let Ok(res) = serde_json::from_str::<crate::entry::ResultRecorded>(&body) else {
            continue;
        };
        for rule in router.rules() {
            let crate::notify::RuleSource::Capability(rule_cap) = &rule.source else {
                continue;
            };
            if rule_cap.as_str() != cap {
                continue;
            }
            let Some(items) = result_rows(connection, &res, &rule.rows) else {
                continue;
            };
            for item in &items {
                if let Some(obj) = item.as_object()
                    && let Some(key) = crate::notify::expand(&rule.key, obj)
                {
                    seen.entry(key.clone()).or_default().insert(ctx.clone());
                    out.insert(key, ctx.clone());
                }
            }
        }
    }
    let multi_ctx: BTreeSet<String> = seen
        .into_iter()
        .filter_map(|(k, ctxs)| (ctxs.len() > 1).then_some(k))
        .collect();
    Ok((out, multi_ctx))
}

fn operation_at_seq(connection: &rusqlite::Connection, seq: Seq) -> Option<String> {
    let mut stmt = connection
        .prepare_cached("SELECT operation FROM entries WHERE seq = ?1")
        .ok()?;
    stmt.query_row([crate::log::int(seq.get())], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
}

/// Infers the owning [`ContextId`] of a legacy unpartitioned snapshot row from its evidence
/// operation, explicit `"context"` fields, surviving result rows, or default (for pre-Wave-1 rows).
fn row_context(
    connection: &rusqlite::Connection,
    op_infos: &BTreeMap<String, (String, ContextId)>,
    key_contexts: Option<&BTreeMap<String, ContextId>>,
    row_key: &str,
    row: &Latest<Value>,
) -> ContextId {
    if let Some(ev) = &row.evidence
        && let Some((_, ctx)) = op_infos.get(&ev.operation.to_string())
    {
        return ctx.clone();
    }
    if let Some(ctx) = row
        .current
        .get("context")
        .or_else(|| row.current.pointer("/object/value/context"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<ContextId>().ok())
    {
        return ctx;
    }
    if let Some(op_id) = row.source.split('|').next()
        && let Some((_, ctx)) = op_infos.get(op_id)
    {
        return ctx.clone();
    }
    if let Some(seq) = row.written_seq()
        && let Some(op_id) = operation_at_seq(connection, seq)
        && let Some((_, ctx)) = op_infos.get(&op_id)
    {
        return ctx.clone();
    }
    if let Some(ctx) = key_contexts.and_then(|m| m.get(row_key)) {
        return ctx.clone();
    }
    ContextId::default()
}

/// Whether the loaded `notifications` snapshot already used the canonical digest or was
/// accepted from the pre-Wave-6C legacy digest and needs rewriting on open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotificationDigest {
    Current,
    Legacy,
}

/// Outcome of loading persisted View and notification snapshots.
pub(crate) struct Loaded {
    pub(crate) through: BTreeMap<String, Seq>,
    pub(crate) notifications_digest: NotificationDigest,
}

/// The snapshots a store holds, by View name, each restored into its fold (and any per-Context
/// partitions) when its digest is this build's. When a partitioned View or router sees a legacy
/// unsalted snapshot (`fold == base`) with no `@ctx:` rows, it skips the snapshot if the log is
/// uncompacted (replaying the intact log into isolated partitions) and migrates/partitions the
/// snapshot in place if compaction already deleted older entries through `row.through`.
pub(crate) fn load(
    connection: &rusqlite::Connection,
    views: &mut Views,
    router: Option<&mut Router>,
) -> Result<Loaded, StoreError> {
    let mut statement = connection.prepare("SELECT name, body FROM views")?;
    let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut stored = BTreeMap::new();
    for row in rows {
        let (name, body) = row?;
        // A row this build cannot read is passed over, as a fold it no longer has is.
        if let Ok(row) = serde_json::from_str::<Row>(&body) {
            stored.insert(name, row);
        }
    }
    let mut op_infos_cache: Option<BTreeMap<String, (String, ContextId)>> = None;
    let mut through = BTreeMap::new();
    let mut notifications_digest = NotificationDigest::Current;
    for (name, folded) in views.iter_mut() {
        let Ok(base) = folded.decl.fold.digest().map(|d| d.to_string()) else {
            continue;
        };
        let expected = snapshot_fold_digest(base.clone(), folded.is_partitioned());
        let prefix = format!("{name}@ctx:");
        if let Some(row) = stored.remove(name) {
            if row.fold == expected {
                folded.default = row.state;
                crate::claims_fold::migrate_legacy_observer_stamps(
                    &folded.decl,
                    &mut folded.default,
                );
                crate::claims_fold::rebuild_view_index(&folded.decl, &mut folded.default);
                through.insert(name.clone(), row.through);
            } else if folded.is_partitioned()
                && row.fold == base
                && has_compaction_through(connection, row.through)?
            {
                let op_infos = match &mut op_infos_cache {
                    Some(map) => map,
                    slot @ None => slot.insert(accepted_operations(connection)?),
                };
                let (key_ctxs, multi_ctx_keys) =
                    view_key_contexts(connection, op_infos, &folded.decl, row.through)?;
                let partitioned =
                    row.state
                        .into_partitioned(ContextId::default(), &multi_ctx_keys, |k, r| {
                            row_context(connection, op_infos, Some(&key_ctxs), k, r)
                        });
                for (ctx, mut state) in partitioned {
                    crate::claims_fold::migrate_legacy_observer_stamps(&folded.decl, &mut state);
                    crate::claims_fold::rebuild_view_index(&folded.decl, &mut state);
                    if ctx.is_default() {
                        folded.default = state;
                    } else {
                        folded.contexts.insert(ctx, state);
                    }
                }
                through.insert(name.clone(), row.through);
            }
        }
        if folded.is_partitioned() {
            let matching: Vec<String> = stored
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for key in matching {
                if let Some(row) = stored.remove(&key)
                    && (row.fold == expected
                        || (row.fold == base && has_compaction_through(connection, row.through)?))
                    && let Some(ctx_str) = key.strip_prefix(&prefix)
                    && let Ok(ctx) = ctx_str.parse::<ContextId>()
                    && !ctx.is_default()
                {
                    let mut state = row.state;
                    crate::claims_fold::migrate_legacy_observer_stamps(&folded.decl, &mut state);
                    crate::claims_fold::rebuild_view_index(&folded.decl, &mut state);
                    folded.contexts.insert(ctx, state);
                    through.entry(name.clone()).or_insert(row.through);
                }
            }
        }
    }
    if let Some(router) = router
        && let Ok(base) = router.digest().map(|d| d.to_string())
    {
        let expected = snapshot_fold_digest(base.clone(), true);
        let legacy_base = router.legacy_digest().ok().map(|d| d.to_string());
        let legacy_expected = legacy_base
            .as_ref()
            .map(|b| snapshot_fold_digest(b.clone(), true));
        let matches_expected =
            |fold: &str| fold == expected || legacy_expected.as_deref() == Some(fold);
        let matches_unpartitioned_base =
            |fold: &str| fold == base || legacy_base.as_deref() == Some(fold);
        let prefix = format!("{}@ctx:", crate::notify::VIEW);
        if let Some(row) = stored.remove(crate::notify::VIEW) {
            if matches_expected(&row.fold) {
                if row.fold != expected {
                    notifications_digest = NotificationDigest::Legacy;
                }
                router.fold = row.state;
                through.insert(crate::notify::VIEW.to_owned(), row.through);
            } else if matches_unpartitioned_base(&row.fold)
                && has_compaction_through(connection, row.through)?
            {
                if row.fold != base {
                    notifications_digest = NotificationDigest::Legacy;
                }
                let op_infos = match &mut op_infos_cache {
                    Some(map) => map,
                    slot @ None => slot.insert(accepted_operations(connection)?),
                };
                let (key_ctxs, multi_ctx_keys) =
                    router_key_contexts(connection, op_infos, router, row.through)?;
                let partitioned =
                    row.state
                        .into_partitioned(ContextId::default(), &multi_ctx_keys, |k, r| {
                            row_context(connection, op_infos, Some(&key_ctxs), k, r)
                        });
                for (ctx, state) in partitioned {
                    if ctx.is_default() {
                        router.fold = state;
                    } else {
                        router.contexts.insert(ctx, state);
                    }
                }
                through.insert(crate::notify::VIEW.to_owned(), row.through);
            }
        }
        let matching: Vec<String> = stored
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for key in matching {
            if let Some(row) = stored.remove(&key)
                && (matches_expected(&row.fold)
                    || (matches_unpartitioned_base(&row.fold)
                        && has_compaction_through(connection, row.through)?))
                && let Some(ctx_str) = key.strip_prefix(&prefix)
                && let Ok(ctx) = ctx_str.parse::<ContextId>()
                && !ctx.is_default()
            {
                if row.fold != expected && row.fold != base {
                    notifications_digest = NotificationDigest::Legacy;
                }
                router.contexts.insert(ctx, row.state);
                through
                    .entry(crate::notify::VIEW.to_owned())
                    .or_insert(row.through);
            }
        }
    }
    Ok(Loaded {
        through,
        notifications_digest,
    })
}
