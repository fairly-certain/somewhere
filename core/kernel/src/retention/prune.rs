//! Effect-class-bounded `intent_keys` upgrade and compaction pruning (Bug #12).
//!
//! Existing stores created before `effect_class` gain the column and partial expiry index
//! idempotently on open, with `NULL` rows backfilled from `entries`. During
//! `kernel.log.compact.v1`, expired rows (`expires_at IS NOT NULL AND expires_at <= ?now`)
//! are pruned ONLY for `repeatable_read`, `idempotent_write`, and `reconcilable_write`
//! when their corresponding Operation is settled.
//!
//! HARD INVARIANT: `non_replayable` rows (and `NULL` rows) are NEVER pruned from
//! `intent_keys`, regardless of `expires_at`.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use rusqlite::OptionalExtension;
use sw_store::{Full, Store, StoreError, Txn};

use crate::entry::{EntryKind, IntentRecorded};
use crate::id::OperationId;
use crate::kernel::{Abort, Core};
use crate::state::EffectClass;

/// Partial index accelerating expired-key discovery during compaction.
pub(super) const INTENT_KEYS_EXPIRES_INDEX: &str = "intent_keys_expires_at";
pub(super) const INTENT_KEYS_EXPIRES_INDEX_DDL: &str = "CREATE INDEX IF NOT EXISTS intent_keys_expires_at ON intent_keys (expires_at) WHERE expires_at IS NOT NULL;";

/// Ensures an existing `intent_keys` table has the `effect_class` column (backfilled from
/// `entries` where `NULL`) and the `intent_keys_expires_at` partial index.
pub(super) fn ensure_intent_keys_effect_class(store: &mut Store) -> Result<(), StoreError> {
    let (has_column, has_index, has_null_class) = store.with_reader(|conn| {
        let mut has_column = false;
        {
            let mut stmt = conn.prepare("PRAGMA table_info(intent_keys)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for name in rows {
                if name? == "effect_class" {
                    has_column = true;
                    break;
                }
            }
        }
        let has_index: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
            [INTENT_KEYS_EXPIRES_INDEX],
            |row| row.get(0),
        )?;
        let has_null_class: bool = if has_column {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM intent_keys WHERE effect_class IS NULL)",
                [],
                |row| row.get(0),
            )?
        } else {
            false
        };
        Ok((has_column, has_index, has_null_class))
    })?;
    if has_column && has_index && !has_null_class {
        return Ok(());
    }
    store.full(|tx| {
        if !has_column {
            tx.execute_batch("ALTER TABLE intent_keys ADD COLUMN effect_class TEXT;")?;
            backfill_missing_effect_classes(tx)?;
        } else if has_null_class {
            backfill_missing_effect_classes(tx)?;
        }
        if !has_index {
            tx.execute_batch(INTENT_KEYS_EXPIRES_INDEX_DDL)?;
        }
        Ok(())
    })
}

/// Backfills `intent_keys.effect_class` for any row where it is `NULL` by reading the
/// Operation's `intent` entry from `entries`.
fn backfill_missing_effect_classes(tx: &mut Txn<'_, Full>) -> Result<(), StoreError> {
    let ops: Vec<String> = {
        let mut stmt =
            tx.prepare("SELECT DISTINCT operation FROM intent_keys WHERE effect_class IS NULL")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    if ops.is_empty() {
        return Ok(());
    }
    let mut classes: BTreeMap<String, &'static str> = BTreeMap::new();
    {
        let mut lookup = tx.prepare_cached(
            "SELECT body FROM entries WHERE operation = ?1 AND kind = ?2 ORDER BY seq LIMIT 1",
        )?;
        for op in &ops {
            let body: Option<String> = lookup
                .query_row((op, EntryKind::Intent.as_str()), |row| row.get(0))
                .optional()?;
            if let Some(raw) = body
                && let Ok(intent) = serde_json::from_str::<IntentRecorded>(&raw)
            {
                classes.insert(op.clone(), intent.effect.as_str());
            }
        }
    }
    let mut update = tx.prepare_cached(
        "UPDATE intent_keys SET effect_class = ?1 WHERE operation = ?2 AND effect_class IS NULL",
    )?;
    for (op, class) in classes {
        update.execute((class, op))?;
    }
    Ok(())
}

/// Deletes expired, settled `intent_keys` rows for prunable effect classes
/// (`repeatable_read`, `idempotent_write`, `reconcilable_write`).
///
/// `non_replayable` and `NULL` rows are never selected or deleted. Returns the number of
/// rows pruned and records their `OperationId`s in `core.pending_pruned_keys` so the
/// in-memory key index stays in sync on commit (and untouched on rollback).
pub(crate) fn prune_expired_intent_keys(
    core: &Core,
    tx: &Txn<'_, Full>,
    now: Timestamp,
) -> Result<(usize, Vec<OperationId>), Abort> {
    // Upper bound with 1s slack keeps SQLite on `intent_keys_expires_at` while exact
    // `Timestamp` comparison runs in Rust below (safe across fractional precision).
    let upper = now.checked_add(SignedDuration::from_secs(1)).unwrap_or(now);
    let upper_str = crate::entry::print_at(upper);
    let candidates: Vec<(String, String, String, String)> = {
        let mut stmt = tx.prepare_cached(
            "SELECT scope, key, operation, expires_at
             FROM intent_keys
             WHERE expires_at IS NOT NULL
               AND expires_at <= ?1
               AND effect_class IN (?2, ?3, ?4)",
        )?;
        let rows = stmt.query_map(
            (
                upper_str,
                EffectClass::RepeatableRead.as_str(),
                EffectClass::IdempotentWrite.as_str(),
                EffectClass::ReconcilableWrite.as_str(),
            ),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    if candidates.is_empty() {
        return Ok((0, Vec::new()));
    }
    let mut is_settled_sql = tx.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM entries WHERE operation = ?1 AND kind = 'settled')",
    )?;
    let mut delete_sql = tx.prepare_cached(
        "DELETE FROM intent_keys
         WHERE scope = ?1
           AND key = ?2
           AND operation = ?3
           AND effect_class IN (?4, ?5, ?6)",
    )?;
    let mut pruned = 0usize;
    let mut pruned_ops = Vec::new();
    for (scope_str, key_str, op_str, expires_raw) in candidates {
        let Ok(expires_at) = expires_raw.parse::<Timestamp>() else {
            continue;
        };
        if expires_at > now {
            continue;
        }
        let Ok(op_id) = op_str.parse::<OperationId>() else {
            continue;
        };
        if core.unreadable.contains_key(&op_id) {
            continue;
        }
        let settled = if let Some(record) = core.records.get(&op_id) {
            record.settled()
        } else {
            is_settled_sql.query_row([&op_str], |row| row.get::<_, bool>(0))?
        };
        if !settled {
            continue;
        }
        let deleted = delete_sql.execute((
            &scope_str,
            &key_str,
            &op_str,
            EffectClass::RepeatableRead.as_str(),
            EffectClass::IdempotentWrite.as_str(),
            EffectClass::ReconcilableWrite.as_str(),
        ))?;
        if deleted > 0 {
            pruned += deleted;
            pruned_ops.push(op_id);
        }
    }
    Ok((pruned, pruned_ops))
}

#[cfg(test)]
#[path = "prune_tests.rs"]
mod tests;
