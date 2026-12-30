//! SQLite write and artifact garbage-collection helpers for [`crate::store::Replicas`].

use sw_kernel::{Entry, OperationId, Seq};
use sw_store::{Normal, StoreError, Txn};

use crate::replica::Replica;
use crate::store::StoredRow;

fn encode(e: serde_json::Error) -> StoreError {
    StoreError::Statement(rusqlite_error(e))
}

fn rusqlite_error(e: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
}

pub(super) fn gc_orphan_blobs(tx: &mut Txn<'_, Normal>) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM artifact_blobs WHERE digest NOT IN (SELECT DISTINCT digest FROM artifact_refs)",
        [],
    )?;
    Ok(())
}

fn delete_tombstoned_artifact_refs(
    tx: &mut Txn<'_, Normal>,
    origin: &str,
    operation: OperationId,
    tombstone: &sw_contract::Tombstone,
) -> Result<bool, StoreError> {
    let op_str = operation.to_string();
    let from = crate::wire::i64_of(tombstone.from.get());
    let through = crate::wire::i64_of(tombstone.through.get());
    let mut seqs = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT DISTINCT seq FROM artifact_refs
             WHERE origin = ?1 AND operation = ?2 AND seq >= ?3 AND seq <= ?4",
        )?;
        let rows = stmt.query_map((origin, &op_str, from, through), |r| r.get::<_, i64>(0))?;
        for row in rows {
            let seq = row?;
            if u64::try_from(seq)
                .is_ok_and(|s| crate::wire::tombstone_deleted(tombstone, Seq::new(s)))
            {
                seqs.push(seq);
            }
        }
    }
    let mut removed = false;
    for seq in seqs {
        let count = tx.execute(
            "DELETE FROM artifact_refs WHERE origin = ?1 AND operation = ?2 AND seq = ?3",
            (origin, &op_str, seq),
        )?;
        removed |= count > 0;
    }
    Ok(removed)
}

pub(super) fn write_delta(
    tx: &mut Txn<'_, Normal>,
    delta: &crate::replica::SaveDelta,
) -> Result<(), StoreError> {
    let origin = delta.origin.as_str();
    if delta.reset {
        tx.execute("DELETE FROM views WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM journals WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM proxied WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM artifact_refs WHERE origin = ?1", [origin])?;
    }
    for (operation, entries) in &delta.proxied {
        match entries {
            None => {
                tx.execute(
                    "DELETE FROM proxied WHERE origin = ?1 AND operation = ?2",
                    (origin, operation.to_string()),
                )?;
            }
            Some(entries) => {
                tx.execute(
                    "INSERT INTO proxied (origin, operation, body) VALUES (?1, ?2, ?3)
                     ON CONFLICT (origin, operation) DO UPDATE SET body = excluded.body",
                    (
                        origin,
                        operation.to_string(),
                        serde_json::to_string(
                            &entries
                                .iter()
                                .cloned()
                                .map(StoredRow)
                                .collect::<Vec<_>>(),
                        )
                        .map_err(encode)?,
                    ),
                )?;
            }
        }
    }
    tx.execute(
        "INSERT INTO origins (origin, body) VALUES (?1, ?2)
         ON CONFLICT (origin) DO UPDATE SET body = excluded.body",
        (
            origin,
            serde_json::to_string(&delta.stored).map_err(encode)?,
        ),
    )?;
    if let Some(states) = &delta.views {
        for state in states {
            tx.execute(
                "INSERT INTO views (origin, view, body) VALUES (?1, ?2, ?3)
                 ON CONFLICT (origin, view) DO UPDATE SET body = excluded.body",
                (
                    origin,
                    state.view.as_str(),
                    serde_json::to_string(state).map_err(encode)?,
                ),
            )?;
        }
    }
    for (operation, entries) in &delta.journals {
        if entries.is_empty() {
            tx.execute(
                "DELETE FROM journals WHERE origin = ?1 AND operation = ?2",
                (origin, operation.to_string()),
            )?;
            continue;
        }
        tx.execute(
            "INSERT INTO journals (origin, operation, body) VALUES (?1, ?2, ?3)
             ON CONFLICT (origin, operation) DO UPDATE SET body = excluded.body",
            (
                origin,
                operation.to_string(),
                serde_json::to_string(
                    &entries
                        .iter()
                        .cloned()
                        .map(StoredRow)
                        .collect::<Vec<_>>(),
                )
                .map_err(encode)?,
            ),
        )?;
    }
    for (digest, body) in &delta.artifact_blobs {
        let bytes = serde_json::to_vec(body).map_err(encode)?;
        tx.execute(
            "INSERT OR IGNORE INTO artifact_blobs (digest, body) VALUES (?1, ?2)",
            (digest.as_str(), bytes.as_slice()),
        )?;
    }
    for (operation, seq, reference, digest) in &delta.artifact_refs {
        let seq_i64 = i64::try_from(seq.get()).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT OR REPLACE INTO artifact_refs (origin, operation, seq, ref, digest)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (
                origin,
                operation.to_string(),
                seq_i64,
                reference.as_str(),
                digest.as_str(),
            ),
        )?;
    }
    let mut needs_gc = delta.reset;
    for (operation, tombstone) in &delta.artifact_tombstones {
        needs_gc |= delete_tombstoned_artifact_refs(tx, origin, *operation, tombstone)?;
    }
    for operation in &delta.dropped_artifact_ops {
        let count = tx.execute(
            "DELETE FROM artifact_refs WHERE origin = ?1 AND operation = ?2",
            (origin, operation.to_string()),
        )?;
        needs_gc |= count > 0;
    }
    if needs_gc {
        gc_orphan_blobs(tx)?;
    }
    Ok(())
}

pub(super) fn write(tx: &mut Txn<'_, Normal>, replica: &Replica) -> Result<(), StoreError> {
    let origin = replica.origin.as_str();
    let dirty = &replica.dirty;
    if dirty.reset {
        tx.execute("DELETE FROM views WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM journals WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM proxied WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM artifact_refs WHERE origin = ?1", [origin])?;
    }
    let proxied: Vec<(OperationId, Option<&[Entry]>)> = if dirty.reset {
        replica
            .proxied()
            .all()
            .map(|(id, j)| (*id, Some(j)))
            .collect()
    } else {
        dirty
            .proxied
            .iter()
            .map(|id| (*id, replica.proxied().journal(*id)))
            .collect()
    };
    for (operation, entries) in proxied {
        match entries {
            None => {
                tx.execute(
                    "DELETE FROM proxied WHERE origin = ?1 AND operation = ?2",
                    (origin, operation.to_string()),
                )?;
            }
            Some(entries) => {
                tx.execute(
                    "INSERT INTO proxied (origin, operation, body) VALUES (?1, ?2, ?3)
                     ON CONFLICT (origin, operation) DO UPDATE SET body = excluded.body",
                    (
                        origin,
                        operation.to_string(),
                        serde_json::to_string(
                            &entries
                                .iter()
                                .cloned()
                                .map(StoredRow)
                                .collect::<Vec<_>>(),
                        )
                        .map_err(encode)?,
                    ),
                )?;
            }
        }
    }
    tx.execute(
        "INSERT INTO origins (origin, body) VALUES (?1, ?2)
         ON CONFLICT (origin) DO UPDATE SET body = excluded.body",
        (
            origin,
            serde_json::to_string(&replica.stored()).map_err(encode)?,
        ),
    )?;
    if dirty.reset {
        for state in replica.fold().states() {
            tx.execute(
                "INSERT INTO views (origin, view, body) VALUES (?1, ?2, ?3)
                 ON CONFLICT (origin, view) DO UPDATE SET body = excluded.body",
                (
                    origin,
                    state.view.as_str(),
                    serde_json::to_string(&state).map_err(encode)?,
                ),
            )?;
        }
    } else if !dirty.views.is_empty() {
        for name in &dirty.views {
            if let Some(state) = replica.fold().state(name) {
                tx.execute(
                    "INSERT INTO views (origin, view, body) VALUES (?1, ?2, ?3)
                     ON CONFLICT (origin, view) DO UPDATE SET body = excluded.body",
                    (
                        origin,
                        state.view.as_str(),
                        serde_json::to_string(&state).map_err(encode)?,
                    ),
                )?;
            }
        }
    }
    let journals: Vec<(OperationId, &[Entry])> = if dirty.reset {
        replica.fold().journals().map(|(id, j)| (*id, j)).collect()
    } else {
        dirty
            .journals
            .iter()
            .map(|id| (*id, replica.fold().journal(*id)))
            .collect()
    };
    for (operation, entries) in journals {
        if entries.is_empty() {
            tx.execute(
                "DELETE FROM journals WHERE origin = ?1 AND operation = ?2",
                (origin, operation.to_string()),
            )?;
            continue;
        }
        tx.execute(
            "INSERT INTO journals (origin, operation, body) VALUES (?1, ?2, ?3)
             ON CONFLICT (origin, operation) DO UPDATE SET body = excluded.body",
            (
                origin,
                operation.to_string(),
                serde_json::to_string(
                    &entries
                        .iter()
                        .cloned()
                        .map(StoredRow)
                        .collect::<Vec<_>>(),
                )
                .map_err(encode)?,
            ),
        )?;
    }
    if dirty.reset {
        for (digest, body) in replica.artifacts().blobs() {
            let bytes = serde_json::to_vec(body).map_err(encode)?;
            tx.execute(
                "INSERT OR IGNORE INTO artifact_blobs (digest, body) VALUES (?1, ?2)",
                (digest, bytes.as_slice()),
            )?;
        }
        for (operation, seq, reference, digest) in replica.artifacts().refs() {
            let seq_i64 = i64::try_from(seq.get()).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT OR REPLACE INTO artifact_refs (origin, operation, seq, ref, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (origin, operation.to_string(), seq_i64, reference, digest),
            )?;
        }
        gc_orphan_blobs(tx)?;
    } else {
        for digest in &dirty.artifact_blobs {
            if let Some(body) = replica.artifacts().blob(digest) {
                let bytes = serde_json::to_vec(body).map_err(encode)?;
                tx.execute(
                    "INSERT OR IGNORE INTO artifact_blobs (digest, body) VALUES (?1, ?2)",
                    (digest.as_str(), bytes.as_slice()),
                )?;
            }
        }
        for (operation, seq, reference, digest) in &dirty.artifact_refs {
            let seq_i64 = i64::try_from(seq.get()).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT OR REPLACE INTO artifact_refs (origin, operation, seq, ref, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (
                    origin,
                    operation.to_string(),
                    seq_i64,
                    reference.as_str(),
                    digest.as_str(),
                ),
            )?;
        }
        let mut needs_gc = false;
        for (operation, tombstone) in &dirty.artifact_tombstones {
            needs_gc |= delete_tombstoned_artifact_refs(tx, origin, *operation, tombstone)?;
        }
        for operation in &dirty.dropped_artifact_ops {
            let count = tx.execute(
                "DELETE FROM artifact_refs WHERE origin = ?1 AND operation = ?2",
                (origin, operation.to_string()),
            )?;
            needs_gc |= count > 0;
        }
        if needs_gc {
            gc_orphan_blobs(tx)?;
        }
    }
    Ok(())
}
