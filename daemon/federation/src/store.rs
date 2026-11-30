//! The replicas' store: what this daemon replicated from each authority, so a restart
//! shows every authority's last-known rows with their age before it hears from any of them.
//! It is its own SQLite file beside the daemon's store, `swd.replicas.db`, written only by
//! the sync task in `synchronous=NORMAL` transactions: a replica is rebuilt from its
//! authority when lost, it never shares a transaction with the log, and keeping its writes
//! off the kernel's one writer keeps the step loop free of them. A store this build cannot
//! read is renamed aside and the catalogue starts again from its authorities' snapshots.
//!
//! Each authority is one `origins` row with its position, epoch, Generations and newest
//! heartbeat, one `views` row per catalogue View it holds, and one `journals` row per open
//! Operation, and a write rewrites only what the page changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sw_kernel::replica::{ReplicaFold, ViewState};
use sw_kernel::{Entry, OperationId};
use sw_store::{Catalogue, Normal, RecordType, Store, StoreError, Txn};

use crate::replica::{Replica, Stored};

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

const RECORDS: &[RecordType] = &[ORIGINS, VIEWS, JOURNALS, PROXIED];

/// The replicas' store catalogue.
pub const CATALOGUE: Catalogue = Catalogue::new(RECORDS);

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

/// The replicas' store.
#[derive(Debug)]
pub struct Replicas {
    store: Store,
}

impl Replicas {
    /// Opens the store at `path`, creating it, or replacing one this build cannot read.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let (store, opening) = Store::open(path, &CATALOGUE)?;
        if let sw_store::Opening::Replaced { aside } = &opening {
            tracing::warn!(aside = %aside.display(), "federation.replicas: a store of another build was renamed aside; each authority is snapshotted again");
        }
        Ok(Self { store })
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
                let mut replica = Replica::restored(&origin, stored, fold, proxied);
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
        self.store.normal(|tx| write(tx, replica))
    }

    /// Writes a pre-extracted [`crate::replica::SaveDelta`] without requiring a full
    /// `Replica` clone.
    pub fn save_delta(&mut self, delta: &crate::replica::SaveDelta) -> Result<(), StoreError> {
        self.store.normal(|tx| write_delta(tx, delta))
    }

    /// Forgets everything replicated from `origin`.
    pub fn drop_origin(&mut self, origin: &str) -> Result<(), StoreError> {
        self.store.normal(|tx| {
            for table in ["origins", "views", "journals", "proxied"] {
                tx.execute(&format!("DELETE FROM {table} WHERE origin = ?1"), [origin])?;
            }
            Ok(())
        })
    }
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
    Ok(())
}

fn write(tx: &mut Txn<'_, Normal>, replica: &Replica) -> Result<(), StoreError> {
    let origin = replica.origin.as_str();
    let dirty = &replica.dirty;
    if dirty.reset {
        tx.execute("DELETE FROM views WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM journals WHERE origin = ?1", [origin])?;
        tx.execute("DELETE FROM proxied WHERE origin = ?1", [origin])?;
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
    if dirty.reset || dirty.views {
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
    Ok(())
}
