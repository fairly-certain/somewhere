//! Pre-open store inspection and recovery: reading what a database holds without taking a
//! write lock, rolling back a hot rollback journal, and renaming an unreadable store aside.

use std::path::{Path, PathBuf};

use rusqlite::OpenFlags;

use crate::{
    APPLICATION_ID, Catalogue, StoreError, catalogue, durable, history, lock, open_connection,
    sibling,
};

/// What a store file holds for a build with one catalogue, read before the writer opens it:
/// what [`crate::Store::open`] would do with it, which the install check reports without
/// changing anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contents {
    /// This build's catalogue: the store opens as it is.
    Ours,
    /// Nothing: no file, an empty file, or a database with no tables and no application ID.
    /// The store is created.
    Empty,
    /// A Forge store this build cannot read, such as one from before the cut or the Go
    /// daemon's, or a file that is not a database. The store is renamed aside and created
    /// empty.
    Unreadable,
    /// This build's shapes with an earlier list of its optional additions: the store is kept.
    Kept,
    /// A shape this build retired: the store is opened and its old rows are converted on read.
    Converted,
    /// A store a newer build wrote: it knows an addition or a retired shape this build does
    /// not. The store is refused and left as it is.
    Newer,
}

/// Whether [`recover_journal`] found a hot rollback journal beside a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Journal {
    /// No journal, or an empty one: nothing to roll back.
    Clean,
    /// A hot journal, rolled back.
    RolledBack,
}

/// Rolls back a hot rollback journal beside the store at `path` under the store's lock, as
/// [`crate::Store::open`] does, for a caller that judges the store before it opens it: a
/// restore and the install check (F163). The rollback is the one SQLite makes on any writer's
/// first read, so no committed state changes. Without a hot journal it takes no lock and
/// touches nothing. While a daemon holds the store it is refused [`StoreError::Locked`]; that
/// daemon's open has already rolled any journal back.
pub fn recover_journal(path: &Path) -> Result<Journal, StoreError> {
    let hot = path.exists()
        && std::fs::metadata(sibling(path, "-journal")).is_ok_and(|meta| meta.len() > 0);
    if !hot {
        return Ok(Journal::Clean);
    }
    let _lock = lock(path)?;
    roll_back_hot_journal(path)?;
    Ok(Journal::RolledBack)
}

/// Rolls back a hot rollback journal beside the store at `path`, as SQLite does on a writer's
/// first read (F162). The store is in WAL mode once open, but a placed checkpoint export's
/// snapshot is in rollback mode until its first open changes that, and a power loss during the
/// change leaves a hot journal. [`contents`] reads through a read-only connection, which cannot
/// roll a journal back and fails, so without this a store with a hot journal was judged
/// unreadable and renamed aside. The caller holds the store's lock.
pub(crate) fn roll_back_hot_journal(path: &Path) -> Result<(), StoreError> {
    let journal = sibling(path, "-journal");
    match std::fs::metadata(&journal) {
        Ok(meta) if meta.len() > 0 => {}
        _ => return Ok(()),
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = open_connection(path, flags)?;
    // Any read finds the journal hot and rolls it back before it answers.
    connection
        .query_row("PRAGMA schema_version", [], |row| row.get::<_, i64>(0))
        .map_err(|e| StoreError::sqlite(path, e))?;
    Ok(())
}

/// What the file at `path` holds for `catalogue`, read through a read-only connection with no
/// lock, so it changes nothing. A SQLite file with another application's ID is refused.
pub fn contents(path: &Path, catalogue: &Catalogue) -> Result<Contents, StoreError> {
    let conn = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Contents::Empty),
        Err(e) => return Err(StoreError::io(path, e)),
        Ok(meta) if meta.len() == 0 => return Ok(Contents::Empty),
        Ok(_) => match open_connection(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(c) => c,
            Err(_) => return Ok(Contents::Unreadable),
        },
    };
    let Ok(application_id) =
        conn.pragma_query_value(None, "application_id", |r| r.get::<_, i32>(0))
    else {
        return Ok(Contents::Unreadable);
    };
    let Ok(tables) = catalogue::tables(&conn) else {
        return Ok(Contents::Unreadable);
    };
    match application_id {
        APPLICATION_ID => {}
        0 if tables.is_empty() => return Ok(Contents::Empty),
        0 => return Ok(Contents::Unreadable),
        other => {
            return Err(StoreError::Foreign {
                path: path.to_path_buf(),
                application_id: other,
            });
        }
    }
    let Ok(recorded) = catalogue::recorded(&conn) else {
        return Ok(Contents::Unreadable);
    };
    let Some(standings) = catalogue.standings(&tables, &recorded)? else {
        return Ok(Contents::Unreadable);
    };
    use history::Standing;
    let any = |f: fn(&Standing) -> bool| standings.iter().any(|(_, s)| f(s));
    Ok(if any(|s| *s == Standing::Newer) {
        Contents::Newer
    } else if any(|s| *s == Standing::Foreign) {
        Contents::Unreadable
    } else if any(|s| matches!(s, Standing::Retired { .. })) {
        Contents::Converted
    } else if any(|s| *s == Standing::Earlier) {
        Contents::Kept
    } else {
        Contents::Ours
    })
}

/// Renames the database (and any non-empty WAL) to `<name>.unreadable-<UTC time>`, never over
/// an earlier one, removes transient `-shm` / empty `-wal` / `-journal` sidecars so no
/// orphaned sidecar debris remains, and returns the database's new path.
pub(crate) fn rename_aside(path: &Path) -> Result<PathBuf, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(time): the stamp on a store renamed aside comes from the wall clock"
    )]
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let mut suffix = format!(".unreadable-{stamp}");
    let mut attempt = 1;
    while sibling(path, &suffix).exists() {
        attempt += 1;
        suffix = format!(".unreadable-{stamp}.{attempt}");
    }
    let aside = sibling(path, &suffix);
    // Each rename is synced into the folder before the next, so a power loss never leaves a
    // new store's name over a store that was not yet aside.
    let wal = sibling(path, "-wal");
    if wal.exists() {
        if std::fs::metadata(&wal).is_ok_and(|meta| meta.len() > 0) {
            durable::rename(&wal, &sibling(&aside, "-wal"))?;
        } else {
            durable::remove(&wal)?;
        }
    }
    // `-shm` is a transient SQLite WAL index regenerated from `-wal` on open; removing it
    // avoids leaving an orphaned `<aside>-shm` or stale `<path>-shm` behind.
    durable::remove(&sibling(path, "-shm"))?;
    durable::remove(&sibling(path, "-journal"))?;
    durable::rename(path, &aside)?;
    Ok(aside)
}
