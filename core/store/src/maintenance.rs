//! Catalogue creation, history recording, additive auxiliary indexes, and bounded
//! incremental page reclamation on [`Store`].

use std::io;
use std::path::Path;

use rusqlite::OpenFlags;

use crate::{
    APPLICATION_ID, Catalogue, Contents, DEFAULT_READER_CACHE_KIB, DEFAULT_WRITER_CACHE_KIB,
    Durability as _, Full, Store, StoreError, Txn, catalogue, history,
};

/// Outcome of migrating a store to `auto_vacuum = INCREMENTAL` or draining all free pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimReport {
    pub auto_vacuum_before: i64,
    pub auto_vacuum_after: i64,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub freed_pages: u64,
}

fn store_disk_bytes(path: &Path) -> u64 {
    let wal = crate::sibling(path, "-wal");
    let main_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let wal_bytes = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    main_bytes.saturating_add(wal_bytes)
}

impl Store {
    /// Current on-disk footprint of the database file plus its `-wal` sidecar, in bytes.
    pub fn disk_bytes(&self) -> u64 {
        store_disk_bytes(&self.path)
    }

    /// The rows of `record` a retired shape wrote: each retired digest with the last row ID
    /// of that shape. A reader converts a row whose ID is at most that boundary from that
    /// shape. Empty when no shape of `record` was retired.
    pub fn retired_rows(&self, record: &str) -> Result<Vec<(String, i64)>, StoreError> {
        let prefix = format!("rows:{record}:");
        let mut statement = self
            .writer
            .prepare("SELECT key, value FROM meta WHERE key LIKE ?1 ORDER BY key")
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        let rows = statement
            .query_map([format!("{prefix}%")], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| StoreError::sqlite(&self.path, e))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        Ok(rows
            .into_iter()
            .filter_map(|(key, value)| {
                Some((key.strip_prefix(&prefix)?.to_owned(), value.parse().ok()?))
            })
            .collect())
    }

    fn ensure_full_synchronous(&mut self) -> Result<(), StoreError> {
        #[cfg(feature = "faults")]
        let synchronous = crate::faults::synchronous(&self.path, Full::SYNCHRONOUS);
        #[cfg(not(feature = "faults"))]
        let synchronous = Full::SYNCHRONOUS;
        if self.synchronous != synchronous {
            self.writer
                .pragma_update(None, "synchronous", synchronous)
                .map_err(|e| StoreError::sqlite(&self.path, e))?;
            self.synchronous = synchronous;
        }
        Ok(())
    }

    fn drain_incremental_vacuum(&mut self, max_pages: Option<u32>) -> Result<(), StoreError> {
        let pragma = match max_pages {
            Some(limit) => format!("PRAGMA incremental_vacuum({limit})"),
            None => "PRAGMA incremental_vacuum".to_owned(),
        };
        let mut stmt = self
            .writer
            .prepare(&pragma)
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        while rows
            .next()
            .map_err(|e| StoreError::sqlite(&self.path, e))?
            .is_some()
        {}
        Ok(())
    }

    /// Reclaims up to `max_pages` free pages when the store uses `auto_vacuum = INCREMENTAL`
    /// (`2`), then runs a non-blocking passive WAL checkpoint so freed pages truncate from
    /// the database file on disk without blocking readers or writers (finding F206).
    /// Returns the number of freelist pages reclaimed (`0` when `auto_vacuum != 2` or no
    /// pages are free).
    pub fn reclaim_pages(&mut self, max_pages: u32) -> Result<u64, StoreError> {
        if max_pages == 0 {
            return Ok(0);
        }
        let auto_vacuum: i64 = self
            .writer
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        if auto_vacuum != 2 {
            return Ok(0);
        }
        let free_before: i64 = self
            .writer
            .pragma_query_value(None, "freelist_count", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        if free_before <= 0 {
            return Ok(0);
        }
        self.ensure_full_synchronous()?;
        self.drain_incremental_vacuum(Some(max_pages))?;
        let free_after: i64 = self
            .writer
            .pragma_query_value(None, "freelist_count", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        let reclaimed = u64::try_from(free_before.saturating_sub(free_after)).unwrap_or(0);
        if reclaimed > 0 {
            // Passive checkpoint is best effort; a busy reader simply leaves WAL pages for later.
            drop(
                self.writer
                    .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(())),
            );
        }
        Ok(reclaimed)
    }

    /// Opens an existing store at `path` under its exclusive advisory lock without ever
    /// creating a new database file or renaming an unreadable one aside. Refuses missing,
    /// empty, unreadable, foreign, newer, or locked stores. Does not rewrite `meta`.
    pub fn open_existing(path: &Path, catalogue: &Catalogue) -> Result<Self, StoreError> {
        let lock = crate::lock(path)?;
        match std::fs::metadata(path) {
            Err(e) => return Err(StoreError::io(path, e)),
            Ok(meta) if meta.len() == 0 => {
                return Err(StoreError::io(
                    path,
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "store is empty; refusing to initialize during existing-only open",
                    ),
                ));
            }
            Ok(_) => {}
        }
        crate::roll_back_hot_journal(path)?;
        match crate::contents(path, catalogue)? {
            Contents::Ours | Contents::Kept | Contents::Converted => {}
            Contents::Empty => {
                return Err(StoreError::io(
                    path,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "store is empty; refusing to initialize during existing-only open",
                    ),
                ));
            }
            Contents::Unreadable => {
                return Err(StoreError::io(
                    path,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "store is unreadable; refusing to rename it aside during existing-only open",
                    ),
                ));
            }
            Contents::Newer => {
                return Err(StoreError::Newer {
                    path: path.to_path_buf(),
                });
            }
        }
        Self::open_writer_with_flags(
            path,
            lock,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            false,
            DEFAULT_WRITER_CACHE_KIB,
            DEFAULT_READER_CACHE_KIB,
        )
    }

    fn checkpoint_truncate(&mut self, check_busy: bool) -> Result<(), StoreError> {
        let busy: i64 = self
            .writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        if check_busy && busy != 0 {
            return Err(StoreError::sqlite(
                &self.path,
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    Some(format!(
                        "PRAGMA wal_checkpoint(TRUNCATE) blocked by an active reader (busy={busy})"
                    )),
                ),
            ));
        }
        Ok(())
    }

    /// Migrates a legacy store (`auto_vacuum != 2`) to `auto_vacuum = INCREMENTAL` (`2`) via
    /// checkpoint + `VACUUM` + checkpoint, or drains all freelist pages when already in
    /// incremental mode. `freed_pages` reports `page_count_before.saturating_sub(page_count_after)`.
    pub fn enable_incremental_vacuum(&mut self) -> Result<ReclaimReport, StoreError> {
        // Release our own cached read-only handle so VACUUM never fails with SQLITE_BUSY/LOCKED.
        *self.reader_conn.borrow_mut() = None;
        let bytes_before = store_disk_bytes(&self.path);
        let auto_vacuum_before: i64 = self
            .writer
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        let page_count_before: i64 = self
            .writer
            .pragma_query_value(None, "page_count", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        self.ensure_full_synchronous()?;
        if auto_vacuum_before != 2 {
            self.checkpoint_truncate(false)?;
            self.writer
                .pragma_update(None, "auto_vacuum", "INCREMENTAL")
                .map_err(|e| StoreError::sqlite(&self.path, e))?;
            self.writer
                .execute_batch("VACUUM;")
                .map_err(|e| StoreError::sqlite(&self.path, e))?;
            self.checkpoint_truncate(true)?;
        } else {
            self.drain_incremental_vacuum(None)?;
            self.checkpoint_truncate(true)?;
        }
        let auto_vacuum_after: i64 = self
            .writer
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        if auto_vacuum_after != 2 {
            return Err(StoreError::sqlite(
                &self.path,
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(format!(
                        "expected auto_vacuum = INCREMENTAL (2) after reclaim, got {auto_vacuum_after}"
                    )),
                ),
            ));
        }
        let page_count_after: i64 = self
            .writer
            .pragma_query_value(None, "page_count", |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        let bytes_after = store_disk_bytes(&self.path);
        let freed_pages =
            u64::try_from(page_count_before.saturating_sub(page_count_after)).unwrap_or(0);
        Ok(ReclaimReport {
            auto_vacuum_before,
            auto_vacuum_after,
            bytes_before,
            bytes_after,
            freed_pages,
        })
    }

    /// Runs a non-blocking passive WAL checkpoint so committed frames flush back into the
    /// main database file and WAL space can be reused without stalling readers or writers.
    pub fn checkpoint_passive(&mut self) -> Result<(), StoreError> {
        self.writer
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
            .map_err(|e| StoreError::sqlite(&self.path, e))
    }

    /// Ensures an additive auxiliary index table `name` exists and is registered in `meta`,
    /// running `ddl` and `populate` in one `Txn<Full>` the first time. Existing stores gain
    /// derived indexes without breaking the catalogue cut. Returns `true` when created.
    pub fn ensure_auxiliary(
        &mut self,
        name: &'static str,
        ddl: &str,
        populate: impl FnOnce(&mut Txn<'_, Full>) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        if name == "meta" || name.starts_with("sqlite_") {
            return Err(StoreError::Reserved { record: name });
        }
        let key = format!("{}{name}", catalogue::AUXILIARY_PREFIX);
        let already: bool = self
            .writer
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM meta WHERE key = ?1)",
                [&key],
                |row| row.get(0),
            )
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        if already {
            return Ok(false);
        }
        let path = self.path.clone();
        self.full(|tx| {
            tx.execute_batch(ddl)
                .map_err(|e| StoreError::sqlite(&path, e))?;
            populate(tx)?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                (&key, "1"),
            )
            .map_err(|e| StoreError::sqlite(&path, e))?;
            Ok(())
        })?;
        Ok(true)
    }

    /// Records in `meta`, in one `Txn<Full>`, the build's history over a store it keeps or
    /// converts: the build's additions, and for a retired shape the build's digest, the
    /// retired digest and the last row that shape wrote. No row of a record type changes.
    pub(crate) fn record_history(&mut self, catalogue: &Catalogue) -> Result<(), StoreError> {
        let digests = catalogue.digests()?;
        let path = self.path.clone();
        let history = *catalogue.history();
        self.full(|tx| {
            let meta = catalogue::recorded(tx).map_err(|e| StoreError::sqlite(&path, e))?;
            for (record, digest) in catalogue.records().iter().zip(&digests) {
                let recorded = history::Recorded::of(&meta, record.name);
                let set = |key: String, value: String| {
                    tx.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                        (key, value),
                    )
                    .map(|_| ())
                    .map_err(|e| StoreError::sqlite(&path, e))
                };
                let additions = history.additions_of(record.name);
                if additions != recorded.additions {
                    set(
                        format!("additions:{}", record.name),
                        serde_json::to_string(&additions).unwrap_or_default(),
                    )?;
                }
                let ours = digest.to_string();
                if let Some(old) = recorded.digest.filter(|d| *d != ours) {
                    let last: i64 = tx
                        .query_row(
                            &format!("SELECT COALESCE(MAX(rowid), 0) FROM \"{}\"", record.name),
                            [],
                            |row| row.get(0),
                        )
                        .map_err(|e| StoreError::sqlite(&path, e))?;
                    let mut retired = recorded.retired.clone();
                    retired.push(old.clone());
                    set(
                        format!("retired:{}", record.name),
                        serde_json::to_string(&retired).unwrap_or_default(),
                    )?;
                    set(format!("rows:{}:{old}", record.name), last.to_string())?;
                    set(catalogue::meta_key(record.name), ours)?;
                }
            }
            Ok(())
        })
    }

    /// Creates every table of an empty store in one `Txn<Full>`, with the digests in `meta`
    /// and the Forge application ID.
    pub(crate) fn create(&mut self, catalogue: &Catalogue) -> Result<(), StoreError> {
        let digests = catalogue.digests()?;
        let path = self.path.clone();
        self.full(|tx| {
            tx.pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(|e| StoreError::sqlite(&path, e))?;
            tx.execute_batch(catalogue::META_DDL)
                .map_err(|e| StoreError::sqlite(&path, e))?;
            for (record, digest) in catalogue.records().iter().zip(&digests) {
                tx.execute_batch(record.ddl)
                    .map_err(|e| StoreError::sqlite(&path, e))?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                    (catalogue::meta_key(record.name), digest.to_string()),
                )
                .map_err(|e| StoreError::sqlite(&path, e))?;
                let additions = catalogue.history().additions_of(record.name);
                if !additions.is_empty() {
                    tx.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                        (
                            format!("additions:{}", record.name),
                            serde_json::to_string(&additions).unwrap_or_default(),
                        ),
                    )
                    .map_err(|e| StoreError::sqlite(&path, e))?;
                }
            }
            Ok(())
        })
    }
}
