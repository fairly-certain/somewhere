//! The replicas' store: what this daemon replicated from each authority, so a restart
//! shows every authority's last-known rows with their age before it hears from any of them.
//! It is its own SQLite file beside the daemon's store, `swd.replicas.db`, written only by
//! the sync task in `synchronous=NORMAL` transactions: a replica is rebuilt from its
//! authority when lost, it never shares a transaction with the log, and keeping its writes
//! off the kernel's one writer keeps the step loop free of them. A cache from another schema
//! is cleanly removed with its SQLite sidecars and rebuilt from its authorities' snapshots.
//!
//! Each authority is one `origins` row with its position, epoch, Generations and newest
//! heartbeat, one `views` row per catalogue View it holds, and one `journals` row per open
//! Operation, and a write rewrites only what the page changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sw_kernel::replica::{ReplicaFold, ViewState};
use sw_kernel::{Entry, OperationId, Seq};
use sw_store::{Catalogue, Normal, RecordType, Store, StoreError, Txn};

use crate::replica::{Replica, ReplicaArtifacts, Stored};

const ORIGINS: RecordType = RecordType {
    name: "origins",
    ddl: "CREATE TABLE origins (origin TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(
        r#"{"title": "replica", "type": "object", "required": ["epoch", "generations"], "properties": {"epoch": {}, "seq": {}, "build": {}, "generations": {}, "heartbeat_at": {}, "contact": {}}}"#,
    ),
};

const VIEWS: RecordType = RecordType {
    name: "views",
    ddl: "CREATE TABLE views (
    origin TEXT NOT NULL,
    view TEXT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (origin, view)
) STRICT;",
    body_schema: Some(
        r#"{"title": "view state", "type": "object", "required": ["view", "fold", "state"], "properties": {"view": {}, "fold": {}, "state": {}}}"#,
    ),
};

const JOURNALS: RecordType = RecordType {
    name: "journals",
    ddl: "CREATE TABLE journals (
    origin TEXT NOT NULL,
    operation TEXT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (origin, operation)
) STRICT;",
    body_schema: Some(
        r#"{"title": "journal", "description": "An open Operation's entries in log order.", "type": "array"}"#,
    ),
};

const PROXIED: RecordType = RecordType {
    name: "proxied",
    ddl: "CREATE TABLE proxied (
    origin TEXT NOT NULL,
    operation TEXT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (origin, operation)
) STRICT;",
    body_schema: Some(
        r#"{"title": "proxied journal", "description": "The entries of an Operation this daemon carried to the authority, in log order.", "type": "array"}"#,
    ),
};

const ARTIFACT_BLOBS: RecordType = RecordType {
    name: "artifact_blobs",
    ddl: "CREATE TABLE artifact_blobs (
    digest TEXT PRIMARY KEY,
    body BLOB NOT NULL
) STRICT;",
    body_schema: None,
};

const ARTIFACT_REFS: RecordType = RecordType {
    name: "artifact_refs",
    ddl: "CREATE TABLE artifact_refs (
    origin TEXT NOT NULL,
    operation TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ref TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (origin, operation, seq, ref)
) STRICT;
CREATE INDEX artifact_refs_digest ON artifact_refs (digest);",
    body_schema: None,
};

const RECORDS: &[RecordType] = &[
    ORIGINS,
    VIEWS,
    JOURNALS,
    PROXIED,
    ARTIFACT_BLOBS,
    ARTIFACT_REFS,
];

/// On-disk storage statistics for content-addressed replica artifacts (F28).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreArtifactStats {
    pub blobs: usize,
    pub refs: usize,
    pub blob_bytes: usize,
    pub page_count: u64,
    pub freelist_count: u64,
}

const ADDITIONS: &[sw_store::Addition] = &[
    sw_store::Addition {
        record: "origins",
        path: "/properties",
        member: "cursor_epoch",
    },
    sw_store::Addition {
        record: "origins",
        path: "/properties",
        member: "high_water_seq",
    },
];

/// The replicas' store catalogue.
pub const CATALOGUE: Catalogue = Catalogue::with_history(
    RECORDS,
    sw_store::History {
        additions: ADDITIONS,
        retired: &[],
    },
);

/// The replicas' store beside the daemon's, `swd.replicas.db` for `swd.db`.
pub fn path_beside(store: &Path) -> std::path::PathBuf {
    store.with_extension("replicas.db")
}

fn encode(e: serde_json::Error) -> StoreError {
    StoreError::Statement(rusqlite_error(e))
}

fn rusqlite_error(e: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
}

/// Number of replica store writes between passive WAL checkpoints when no view or reset wrote.
const WAL_CHECKPOINT_EVERY: u32 = 8;

/// Maximum freelist pages reclaimed per maintenance pass on `swd.replicas.db`.
const RECLAIM_PAGES: u32 = 256;

/// The replicas' store.
#[derive(Debug)]
pub struct Replicas {
    store: Store,
    writes_since_checkpoint: u32,
}

impl Replicas {
    /// Opens the store at `path`, creating it, or cleanly rebuilding a stale cache from
    /// another schema without leaving `.unreadable-*` or `-shm`/`-wal` debris.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let (store, opening) = Store::open_rebuildable_with_cache(path, &CATALOGUE, 1024, 512)?;
        if opening == sw_store::CacheOpening::Rebuilt {
            tracing::info!(
                path = %path.display(),
                "federation.replicas: rebuilt stale replica cache for current schema; each authority will be snapshotted again"
            );
        }
        Ok(Self {
            store,
            writes_since_checkpoint: 0,
        })
    }

    /// Every replica the store holds, each with empty folds of `empty`'s Views restored
    /// from its rows.
    pub fn load(&mut self, empty: &ReplicaFold) -> Result<Vec<Replica>, StoreError> {
        self.store.normal(|tx| {
            let mut origins: BTreeMap<String, Stored> = BTreeMap::new();
            {
                let mut statement = tx.prepare("SELECT origin, body FROM origins")?;
                let rows = statement
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                for row in rows {
                    let (origin, body) = row?;
                    if let Ok(stored) = serde_json::from_str::<Stored>(&body) {
                        origins.insert(origin, stored);
                    }
                }
            }
            let expected_views: BTreeSet<String> =
                empty.states().into_iter().map(|s| s.view).collect();
            let mut out = Vec::new();
            for (origin, stored) in origins {
                let mut fold = empty.emptied();
                let mut restored_views = BTreeSet::new();
                {
                    let mut statement = tx.prepare("SELECT body FROM views WHERE origin = ?1")?;
                    let rows = statement.query_map([&origin], |r| r.get::<_, String>(0))?;
                    for body in rows {
                        if let Ok(state) = serde_json::from_str::<ViewState>(&body?) {
                            let name = state.view.clone();
                            if fold.restore(state) == sw_kernel::replica::Restored::Restored {
                                restored_views.insert(name);
                            }
                        }
                    }
                }
                {
                    let mut statement =
                        tx.prepare("SELECT body FROM journals WHERE origin = ?1")?;
                    let rows = statement.query_map([&origin], |r| r.get::<_, String>(0))?;
                    for body in rows {
                        if let Ok(entries) = serde_json::from_str::<Vec<crate::wire::Row>>(&body?) {
                            for crate::wire::Row(entry) in entries {
                                fold.hold(entry);
                            }
                        }
                    }
                }
                let mut proxied = crate::replica::Proxied::default();
                {
                    let mut statement =
                        tx.prepare("SELECT operation, body FROM proxied WHERE origin = ?1")?;
                    let rows = statement.query_map([&origin], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })?;
                    for row in rows {
                        let (operation, body) = row?;
                        if let (Ok(operation), Ok(entries)) = (
                            operation.parse::<OperationId>(),
                            serde_json::from_str::<Vec<crate::wire::Row>>(&body),
                        ) {
                            proxied.restore(
                                operation,
                                entries.into_iter().map(|crate::wire::Row(e)| e).collect(),
                            );
                        }
                    }
                }
                let mut artifacts = ReplicaArtifacts::default();
                {
                    let mut blobs: BTreeMap<String, serde_json::Value> = BTreeMap::new();
                    let mut refs: Vec<(OperationId, Seq, String, String)> = Vec::new();
                    let mut statement = tx.prepare(
                        "SELECT r.operation, r.seq, r.ref, r.digest, b.body
                         FROM artifact_refs r
                         LEFT JOIN artifact_blobs b ON b.digest = r.digest
                         WHERE r.origin = ?1",
                    )?;
                    let rows = statement.query_map([&origin], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<Vec<u8>>>(4)?,
                        ))
                    })?;
                    for row in rows {
                        let (op_str, seq_i64, ref_str, digest, body) = row?;
                        if let (Ok(op), Ok(seq_u64)) =
                            (op_str.parse::<OperationId>(), u64::try_from(seq_i64))
                        {
                            if let Some(bytes) = body
                                && !blobs.contains_key(&digest)
                                && let Ok(value) = serde_json::from_slice(&bytes)
                            {
                                blobs.insert(digest.clone(), value);
                            }
                            refs.push((op, Seq::new(seq_u64), ref_str, digest));
                        }
                    }
                    artifacts.restore(blobs, refs);
                }
                let mut replica =
                    Replica::restored_with_artifacts(&origin, stored, fold, proxied, artifacts);
                // If this build replicates additional catalogue Views that the persisted store
                // did not carry yet (e.g. providers/placements after an upgrade), keep showing
                // the restored rows and take a fresh snapshot on the next exchange.
                if expected_views.iter().any(|v| !restored_views.contains(v)) {
                    replica.resnapshot();
                }
                out.push(replica);
            }
            Ok(out)
        })
    }

    /// Writes what changed of `replica` since it was last written.
    pub fn save(&mut self, replica: &Replica) -> Result<(), StoreError> {
        let should_reclaim = replica.dirty.reset
            || !replica.dirty.views.is_empty()
            || !replica.dirty.artifact_tombstones.is_empty()
            || !replica.dirty.dropped_artifact_ops.is_empty();
        let should_checkpoint = replica.dirty.reset || !replica.dirty.views.is_empty();
        self.store.normal(|tx| write(tx, replica))?;
        self.after_write(should_reclaim, should_checkpoint);
        Ok(())
    }

    /// Writes a pre-extracted [`crate::replica::SaveDelta`] without requiring a full
    /// `Replica` clone.
    pub fn save_delta(&mut self, delta: &crate::replica::SaveDelta) -> Result<(), StoreError> {
        let should_reclaim = delta.reset
            || delta.views.is_some()
            || !delta.artifact_tombstones.is_empty()
            || !delta.dropped_artifact_ops.is_empty();
        let should_checkpoint = delta.reset || delta.views.is_some();
        self.store.normal(|tx| write_delta(tx, delta))?;
        self.after_write(should_reclaim, should_checkpoint);
        Ok(())
    }

    /// Forgets everything replicated from `origin`, garbage-collecting unreferenced artifact blobs.
    pub fn drop_origin(&mut self, origin: &str) -> Result<(), StoreError> {
        self.store.normal(|tx| {
            for table in ["origins", "views", "journals", "proxied", "artifact_refs"] {
                tx.execute(&format!("DELETE FROM {table} WHERE origin = ?1"), [origin])?;
            }
            gc_orphan_blobs(tx)?;
            Ok(())
        })?;
        self.after_write(true, true);
        Ok(())
    }

    fn after_write(&mut self, should_reclaim: bool, should_checkpoint: bool) {
        if should_reclaim && let Err(error) = self.store.reclaim_pages(RECLAIM_PAGES) {
            tracing::warn!(%error, "federation.replicas: reclaim_pages failed");
        }
        self.writes_since_checkpoint = self.writes_since_checkpoint.saturating_add(1);
        if should_checkpoint || self.writes_since_checkpoint >= WAL_CHECKPOINT_EVERY {
            match self.store.checkpoint_passive() {
                Ok(()) => self.writes_since_checkpoint = 0,
                Err(error) => {
                    tracing::warn!(%error, "federation.replicas: checkpoint_passive failed");
                }
            }
        }
    }

    /// Reads content-addressed artifact and SQLite page statistics from `swd.replicas.db` (F28).
    pub fn artifact_stats(&mut self) -> Result<StoreArtifactStats, StoreError> {
        self.store.normal(|tx| {
            let (blobs, blob_bytes): (i64, i64) = tx.query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)), 0) FROM artifact_blobs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let refs: i64 = tx.query_row("SELECT COUNT(*) FROM artifact_refs", [], |r| r.get(0))?;
            let page_count: i64 = tx.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let freelist_count: i64 = tx.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
            Ok(StoreArtifactStats {
                blobs: usize::try_from(blobs).unwrap_or_default(),
                refs: usize::try_from(refs).unwrap_or_default(),
                blob_bytes: usize::try_from(blob_bytes).unwrap_or_default(),
                page_count: u64::try_from(page_count).unwrap_or_default(),
                freelist_count: u64::try_from(freelist_count).unwrap_or_default(),
            })
        })
    }
}

fn gc_orphan_blobs(tx: &mut Txn<'_, Normal>) -> Result<(), StoreError> {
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
    tombstone: &crate::wire::Tombstone,
) -> Result<bool, StoreError> {
    let op_str = operation.to_string();
    let from = i64::try_from(tombstone.from).unwrap_or(i64::MAX);
    let through = i64::try_from(tombstone.through).unwrap_or(i64::MAX);
    let mut seqs = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT DISTINCT seq FROM artifact_refs
             WHERE origin = ?1 AND operation = ?2 AND seq >= ?3 AND seq <= ?4",
        )?;
        let rows = stmt.query_map((origin, &op_str, from, through), |r| r.get::<_, i64>(0))?;
        for row in rows {
            let seq = row?;
            if u64::try_from(seq).is_ok_and(|s| tombstone.deleted(Seq::new(s))) {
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

fn write_delta(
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
                                .map(crate::wire::Row)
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
                        .map(crate::wire::Row)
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

fn write(tx: &mut Txn<'_, Normal>, replica: &Replica) -> Result<(), StoreError> {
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
                                .map(crate::wire::Row)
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
                        .map(crate::wire::Row)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_stale_schema_replica_cache_rebuilds_cleanly_without_unreadable_debris() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.replicas.db");

        // Simulate a pre-F28 swd.replicas.db with only the original 4 tables and leftover sidecars.
        const OLD_RECORDS: &[RecordType] = &[ORIGINS, VIEWS, JOURNALS, PROXIED];
        const OLD_CATALOGUE: Catalogue = Catalogue::new(OLD_RECORDS);
        {
            let (_old, opening) = Store::open(&path, &OLD_CATALOGUE).unwrap();
            assert_eq!(opening, sw_store::Opening::Created);
        }
        std::fs::write(dir.path().join("swd.replicas.db-wal"), b"old-wal").unwrap();
        std::fs::write(dir.path().join("swd.replicas.db-shm"), b"old-shm").unwrap();

        let mut replicas = Replicas::open(&path).expect("rebuilt replica cache opens");
        let stats = replicas
            .artifact_stats()
            .expect("new artifact tables exist after rebuild");
        assert_eq!(stats.blobs, 0);
        assert_eq!(stats.refs, 0);
        drop(replicas);

        let files: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !files.iter().any(|name| name.contains(".unreadable-")),
            "expected no .unreadable-* debris when rebuilding swd.replicas.db, found: {files:?}"
        );
    }

    #[test]
    fn legacy_origins_db_upgrades_in_place_without_wiping_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.replicas.db");

        // Create a pre-addition swd.replicas.db with the exact baseline schema and a legacy row.
        const BASELINE: Catalogue = Catalogue::new(RECORDS);
        {
            let (mut old, opening) = Store::open(&path, &BASELINE).unwrap();
            assert_eq!(opening, sw_store::Opening::Created);
            old.normal(|tx| {
                tx.execute(
                    "INSERT INTO origins (origin, body) VALUES (?1, ?2)",
                    (
                        "dmn_01M8Q3HAEDKPJBW74TDR9J5YK8",
                        r#"{"epoch":126,"seq":2123005,"build":"swd dev","generations":{"boat/ml-lab-base":5},"heartbeat_at":"2026-12-13T17:49:37.94Z","contact":"2026-12-13T17:49:43.082949Z"}"#,
                    ),
                )?;
                Ok(())
            })
            .unwrap();
        }

        // Opening with CATALOGUE (History additions) must preserve the DB and migrate the cursor.
        let mut replicas = Replicas::open(&path).expect("kept store opens cleanly");
        let empty = ReplicaFold::new(std::iter::empty());
        let loaded = replicas.load(&empty).expect("load legacy origins");
        assert_eq!(loaded.len(), 1);
        let r = &loaded[0];
        assert_eq!(r.origin, "dmn_01M8Q3HAEDKPJBW74TDR9J5YK8");
        assert_eq!(r.epoch(), 126);
        assert_eq!(r.high_water_seq(), 2_123_005);
        assert_eq!(
            r.ask(),
            crate::replica::Ask::Snapshot {
                seq: None,
                offset: 0
            }
        );
    }

    #[test]
    fn baseline_record_digests_stay_pinned_so_additions_never_wipe_replicas() {
        // Pin the cut baseline digest of `origins`. Adding optional fields to `Stored` MUST use
        // `ADDITIONS` (`Catalogue::with_history`), never edit `ORIGINS.body_schema`, otherwise
        // `Store::open_rebuildable` treats existing user `swd.replicas.db` files as incompatible
        // and wipes them.
        let origins_digest = ORIGINS.digest().expect("origins digest").to_string();
        assert_eq!(
            origins_digest,
            "sha256:ade3d306e7955b95c72b6c8cba0ad304e5985d746e9d8e0b5d46ca223236c400",
            "ORIGINS baseline schema digest moved; add new optional fields via ADDITIONS in Catalogue::with_history instead of editing ORIGINS.body_schema"
        );
        for record in RECORDS {
            assert!(record.digest().is_ok(), "record {} digest", record.name);
        }
    }
}
