//! The SQLite layer the daemon and the client core share (rust-workspace.md, "The store").
//! It knows no kernel table: each user hands [`Store::open`] a [`Catalogue`] of record types.
//!
//! - **One writer and an advisory lock.** [`Store::open`] takes an exclusive lock on the
//!   file beside the database, `<name>.lock`, and holds it while the [`Store`] lives, so a
//!   second process on the same store fails with [`StoreError::Locked`]. The lock never
//!   touches SQLite's own locks. The writer connection is in WAL mode.
//! - **Typed durability.** A transaction is a [`Txn<Full>`] or a [`Txn<Normal>`]. Work that
//!   must survive power loss, such as an acceptance or a client's persist-before-send, takes
//!   `&mut Txn<'_, Full>`, so the compiler refuses it a `synchronous=NORMAL` transaction:
//!
//!   ```compile_fail
//!   use sw_store::{Full, Normal, Store, StoreError, Txn};
//!   fn accept(tx: &mut Txn<'_, Full>) -> Result<(), StoreError> { Ok(()) }
//!   fn cache(store: &mut Store) -> Result<(), StoreError> {
//!       store.normal(|tx| accept(tx))
//!   }
//!   ```
//!
//! - **Schema digests, history from the cut, no migrations.** Each table is a [`RecordType`],
//!   and its digest is a `Digest<Schema>` over its DDL and body schema as the cut wrote them.
//!   An empty store gets every table in one `Txn<Full>` and records each digest in `meta`. A
//!   store of this build's shapes opens as it is. One of an earlier list of this build's
//!   optional additions is kept, and one of a shape this build retired is converted on read
//!   ([`History`]). A store a newer build wrote is refused and left as it is
//!   ([`StoreError::Newer`]). Any other store, such as one from before the cut, is unreadable
//!   as a whole and is renamed aside as `<name>.unreadable-<UTC time>`, with its WAL files, and
//!   a new empty store takes its place. No row is ever rewritten. A SQLite file with another
//!   application's ID is refused and left untouched.
//! - **Disk headroom.** A store a [`Gauge`] watches reads the free space on its volume
//!   against a floor, and [`Store::admit`] refuses new work below it with
//!   [`StoreError::Headroom`], before the WAL can no longer checkpoint ([`Headroom`]).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod catalogue;
pub mod durable;
mod error;
#[cfg(feature = "faults")]
pub mod faults;
mod headroom;
mod history;

use std::fs::{File, OpenOptions};
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

pub use catalogue::{ARTIFACTS, Catalogue, RecordType};
pub use error::StoreError;
pub use headroom::{Gauge, Headroom, Volume};
pub use history::{Addition, Breaking, History, Retired, check, schema};

/// The `application_id` every Somewhere store carries, "SWDB", so a foreign SQLite file is
/// refused before anything in it is read.
pub const APPLICATION_ID: i32 = 0x5357_4442;

/// How long a connection waits on SQLite's own lock before it reports busy.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

mod sealed {
    pub trait Sealed {}
}

/// A transaction's durability: the `synchronous` setting its commit runs under.
pub trait Durability: sealed::Sealed {
    /// The `PRAGMA synchronous` value.
    const SYNCHRONOUS: &'static str;
}

/// `synchronous=FULL`: the commit survives power loss. Acceptances, the log, Leases and a
/// client's persist-before-send.
#[derive(Debug)]
pub enum Full {}

/// `synchronous=NORMAL`: the commit survives a killed process. Replicas and View caches.
#[derive(Debug)]
pub enum Normal {}

impl sealed::Sealed for Full {}
impl sealed::Sealed for Normal {}

impl Durability for Full {
    const SYNCHRONOUS: &'static str = "FULL";
}

impl Durability for Normal {
    const SYNCHRONOUS: &'static str = "NORMAL";
}

/// One write transaction of a given durability. It derefs to the `rusqlite` transaction, so
/// a user runs its own SQL; it commits when the closure that holds it returns `Ok`, and
/// rolls back otherwise.
#[derive(Debug)]
pub struct Txn<'c, D: Durability> {
    tx: rusqlite::Transaction<'c>,
    durability: PhantomData<D>,
}

impl<'c, D: Durability> Deref for Txn<'c, D> {
    type Target = rusqlite::Transaction<'c>;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

/// A read-only connection: `query_only`, so a write through it fails.
#[derive(Debug)]
pub struct Reader {
    connection: Connection,
}

impl Deref for Reader {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.connection
    }
}

/// What opening a store found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// The store held this build's catalogue.
    Existing,
    /// No store was there, or it was empty: every table was created.
    Created,
    /// The store was unreadable to this build and was renamed aside to `aside`; a new,
    /// empty store took its place.
    Replaced { aside: PathBuf },
    /// The store held this build's shapes with an earlier list of its optional additions.
    /// It is kept: its rows lack the newer members, and `meta` now names the build's list.
    Kept,
    /// The store held a shape this build retired. It is opened, `meta` names which rows
    /// predate the change ([`Store::retired_rows`]), and the build's reader converts them
    /// on read. No row is rewritten.
    Converted,
}

/// What opening a rebuildable cache store found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheOpening {
    /// The cache held this build's catalogue.
    Existing,
    /// No cache was there, or it was empty: every table was created.
    Created,
    /// The cache held an incompatible schema or unreadable bytes and was removed along
    /// with its `-wal`, `-shm` and `-journal` sidecars; a fresh empty cache took its place.
    Rebuilt,
    /// The cache held this build's shapes with an earlier list of its optional additions.
    Kept,
    /// The cache held a shape this build retired.
    Converted,
}

/// One store: its writer connection and the advisory lock it holds.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    writer: Connection,
    /// The current `synchronous` setting, so a transaction changes it only when it differs.
    synchronous: &'static str,
    /// What measures the store's volume, when anything does.
    gauge: Option<Gauge>,
    /// Held for the store's life; dropping it releases the lock.
    _lock: File,
}

impl Store {
    /// Opens the store at `path` with `catalogue`, creating it when it is missing or empty,
    /// and renaming it aside when this build cannot read it.
    pub fn open(path: &Path, catalogue: &Catalogue) -> Result<(Self, Opening), StoreError> {
        let lock = lock(path)?;
        roll_back_hot_journal(path)?;
        let opening = match contents(path, catalogue)? {
            Contents::Ours => Opening::Existing,
            Contents::Kept => Opening::Kept,
            Contents::Converted => Opening::Converted,
            Contents::Empty => Opening::Created,
            Contents::Unreadable => Opening::Replaced {
                aside: rename_aside(path)?,
            },
            // A newer build wrote it: it is left exactly as it is (the downgrade rule).
            Contents::Newer => {
                return Err(StoreError::Newer {
                    path: path.to_path_buf(),
                });
            }
        };
        let mut store = Self::open_writer(path, lock)?;
        match opening {
            Opening::Existing => {}
            Opening::Kept | Opening::Converted => store.record_history(catalogue)?,
            Opening::Created | Opening::Replaced { .. } => store.create(catalogue)?,
        }
        // The store's names in its folder, a new database and its WAL or a store renamed aside,
        // are on the disk before the first commit anyone is answered for. The bundled SQLite's
        // unix VFS syncs the folder on its first sync of the WAL it opens, which already covers
        // this; the store does not rely on a VFS detail it does not own.
        durable::sync_folder(durable::folder_of(path))?;
        Ok((store, opening))
    }

    /// Opens a rebuildable cache store (such as `swd.replicas.db`) at `path` with `catalogue`.
    /// Unlike [`Store::open`], an incompatible schema or unreadable cache is cleanly removed
    /// along with its `-wal`, `-shm` and `-journal` sidecars and recreated empty rather than
    /// leaving `.unreadable-*` debris behind. A SQLite database with a foreign application ID
    /// is still refused untouched.
    pub fn open_rebuildable(
        path: &Path,
        catalogue: &Catalogue,
    ) -> Result<(Self, CacheOpening), StoreError> {
        let lock = lock(path)?;
        let opening = match roll_back_hot_journal(path) {
            Ok(()) => match contents(path, catalogue)? {
                Contents::Ours => CacheOpening::Existing,
                Contents::Kept => CacheOpening::Kept,
                Contents::Converted => CacheOpening::Converted,
                Contents::Empty => CacheOpening::Created,
                Contents::Unreadable | Contents::Newer => {
                    durable::remove_with_sidecars(path)?;
                    CacheOpening::Rebuilt
                }
            },
            Err(err) if err.is_sqlite() => {
                if let Some(application_id) = durable::foreign_sqlite_header(path, APPLICATION_ID) {
                    return Err(StoreError::Foreign {
                        path: path.to_path_buf(),
                        application_id,
                    });
                }
                durable::remove_with_sidecars(path)?;
                CacheOpening::Rebuilt
            }
            Err(err) => return Err(err),
        };
        let mut store = Self::open_writer(path, lock)?;
        match opening {
            CacheOpening::Existing => {}
            CacheOpening::Kept | CacheOpening::Converted => store.record_history(catalogue)?,
            CacheOpening::Created | CacheOpening::Rebuilt => store.create(catalogue)?,
        }
        durable::sync_folder(durable::folder_of(path))?;
        Ok((store, opening))
    }

    fn open_writer(path: &Path, lock: File) -> Result<Self, StoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): the store opens its writer connection"
        )]
        let writer = Connection::open(path).map_err(|e| StoreError::sqlite(path, e))?;
        writer
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| StoreError::sqlite(path, e))?;
        writer
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| StoreError::sqlite(path, e))?;
        // Every sync the writer asks for is SQLITE_SYNC_FULL: F_FULLFSYNC on the Mac, which
        // asks the drive to flush its cache, and the same fdatasync as before on Linux. A
        // `Full` commit syncs the WAL with it; a `Normal` commit syncs nothing, as before; a
        // checkpoint, of either, syncs the WAL and the database with it, so
        // checkpoint_fullfsync would add nothing (finding F79; durability/storage-loss.md).
        // The pragma takes effect outside a transaction, so it is set here, before the first.
        writer
            .pragma_update(None, "fullfsync", true)
            .map_err(|e| StoreError::sqlite(path, e))?;
        Ok(Self {
            path: path.to_path_buf(),
            writer,
            synchronous: "",
            gauge: None,
            _lock: lock,
        })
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

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Runs `f` in a `synchronous=FULL` transaction.
    pub fn full<T>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, Full>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.run(f)
    }

    /// Runs `f` in a `synchronous=NORMAL` transaction.
    pub fn normal<T>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, Normal>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.run(f)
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

    /// A new read-only connection to the store.
    pub fn reader(&self) -> Result<Reader, StoreError> {
        Reader::inspect(&self.path)
    }

    /// Measures the store's volume with `gauge` from now on.
    pub fn watch(&mut self, gauge: Gauge) {
        self.gauge = Some(gauge);
    }

    /// Where the store's volume stands against its floor now.
    pub fn headroom(&self) -> Headroom {
        Headroom::read(self.gauge.as_ref(), &self.path)
    }

    /// Admits new work, or refuses it with [`StoreError::Headroom`] while the volume is
    /// below its floor. Work already accepted writes without asking, so it settles into
    /// the room the floor kept.
    pub fn admit(&self) -> Result<Headroom, StoreError> {
        match self.headroom() {
            Headroom::Low { free, floor } => Err(StoreError::Headroom {
                path: self.path.clone(),
                free,
                floor,
            }),
            headroom @ (Headroom::Unwatched | Headroom::Clear { .. } | Headroom::Unread { .. }) => {
                Ok(headroom)
            }
        }
    }
}

impl Reader {
    /// A read-only connection to the store at `path` without its advisory lock, for an
    /// inspection beside the daemon that holds it, such as the install check. It writes
    /// nothing and creates nothing: a missing store is an error.
    pub fn inspect(path: &Path) -> Result<Reader, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI;
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): the store opens a read-only inspection"
        )]
        let connection =
            Connection::open_with_flags(path, flags).map_err(|e| StoreError::sqlite(path, e))?;
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| StoreError::sqlite(path, e))?;
        connection
            .pragma_update(None, "query_only", true)
            .map_err(|e| StoreError::sqlite(path, e))?;
        Ok(Reader { connection })
    }

    /// A consistent copy of the store this reader reads, written to `dest` (finding F61). It
    /// opens a read-only connection of its own beside the writer and runs `VACUUM INTO`, which
    /// copies the database as one read transaction sees it: every committed transaction, none
    /// in flight, and never a torn page, in WAL mode and without blocking the one writer. The
    /// copy is written beside `dest`, synced and renamed into place, so `dest` is either whole
    /// or absent. It answers the copy's size in bytes. `dest` must not exist yet.
    pub fn snapshot_into(&self, dest: &Path) -> Result<u64, StoreError> {
        let path = self
            .connection
            .path()
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| StoreError::io(dest, std::io::Error::other("the store has no file")))?;
        if dest.exists() {
            return Err(StoreError::io(
                dest,
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
        let partial = dest.with_extension("partial");
        let _ = std::fs::remove_file(&partial);
        // query_only refuses VACUUM INTO, which writes only the new file; read-only mode
        // keeps the source untouched.
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): the store opens the snapshot it wrote"
        )]
        let connection =
            Connection::open_with_flags(&path, flags).map_err(|e| StoreError::sqlite(&path, e))?;
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| StoreError::sqlite(&path, e))?;
        let target = partial.to_string_lossy().into_owned();
        connection
            .execute("VACUUM INTO ?1", [target])
            .map_err(|e| StoreError::sqlite(&path, e))?;
        drop(connection);
        // The copy's syncs and its rename go through the durable writes, so the power-loss
        // model hears of them as it hears of the store's own files.
        let size = durable::sync(&partial)?;
        durable::rename(&partial, dest)?;
        Ok(size)
    }
}

impl Store {
    fn run<D: Durability, T>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, D>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        // synchronous applies to the connection's next commits; it is set before BEGIN.
        #[cfg(feature = "faults")]
        let synchronous = faults::synchronous(&self.path, D::SYNCHRONOUS);
        #[cfg(not(feature = "faults"))]
        let synchronous = D::SYNCHRONOUS;
        if self.synchronous != synchronous {
            self.writer
                .pragma_update(None, "synchronous", synchronous)
                .map_err(|e| StoreError::sqlite(&self.path, e))?;
            self.synchronous = synchronous;
        }
        let tx = self
            .writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        let mut txn = Txn {
            tx,
            durability: PhantomData,
        };
        let out = f(&mut txn)?;
        txn.tx
            .commit()
            .map_err(|e| StoreError::sqlite(&self.path, e))?;
        #[cfg(feature = "faults")]
        faults::slow_commit(synchronous);
        Ok(out)
    }

    /// Records in `meta`, in one `Txn<Full>`, the build's history over a store it keeps or
    /// converts: the build's additions, and for a retired shape the build's digest, the
    /// retired digest and the last row that shape wrote. No row of a record type changes.
    fn record_history(&mut self, catalogue: &Catalogue) -> Result<(), StoreError> {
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
    fn create(&mut self, catalogue: &Catalogue) -> Result<(), StoreError> {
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

/// What a store file holds for a build with one catalogue, read before the writer opens it:
/// what [`Store::open`] would do with it, which the install check reports without changing
/// anything.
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

/// `<name>.lock` beside the database, locked exclusively.
fn lock(path: &Path) -> Result<File, StoreError> {
    let lock_path = sibling(path, ".lock");
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): the store's lock file beside its database"
    )]
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| StoreError::io(&lock_path, e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(StoreError::Locked { lock: lock_path }),
        Err(std::fs::TryLockError::Error(e)) => Err(StoreError::io(&lock_path, e)),
    }
}

/// `path` with `suffix` added to its file name.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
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
/// [`Store::open`] does, for a caller that judges the store before it opens it: a restore and
/// the install check (F163). The rollback is the one SQLite makes on any writer's first read,
/// so no committed state changes. Without a hot journal it takes no lock and touches nothing.
/// While a daemon holds the store it is refused [`StoreError::Locked`]; that daemon's open has
/// already rolled any journal back.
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
fn roll_back_hot_journal(path: &Path) -> Result<(), StoreError> {
    let journal = sibling(path, "-journal");
    match std::fs::metadata(&journal) {
        Ok(meta) if meta.len() > 0 => {}
        _ => return Ok(()),
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): the store opens a database to roll back its hot journal"
    )]
    let connection =
        Connection::open_with_flags(path, flags).map_err(|e| StoreError::sqlite(path, e))?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| StoreError::sqlite(path, e))?;
    // Any read finds the journal hot and rolls it back before it answers.
    connection
        .query_row("PRAGMA schema_version", [], |row| row.get::<_, i64>(0))
        .map_err(|e| StoreError::sqlite(path, e))?;
    Ok(())
}

/// What the file at `path` holds for `catalogue`, read through a read-only connection with no
/// lock, so it changes nothing. A SQLite file with another application's ID is refused.
pub fn contents(path: &Path, catalogue: &Catalogue) -> Result<Contents, StoreError> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Contents::Empty),
        Err(e) => return Err(StoreError::io(path, e)),
        Ok(meta) if meta.len() == 0 => return Ok(Contents::Empty),
        Ok(_) => {}
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): the store opens a database to read its contents"
    )]
    let Ok(connection) = Connection::open_with_flags(path, flags) else {
        return Ok(Contents::Unreadable);
    };
    let Ok(application_id) =
        connection.pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))
    else {
        return Ok(Contents::Unreadable);
    };
    let Ok(tables) = catalogue::tables(&connection) else {
        return Ok(Contents::Unreadable);
    };
    match application_id {
        APPLICATION_ID => {}
        // A store from before the application ID, or a fresh database.
        0 if tables.is_empty() => return Ok(Contents::Empty),
        0 => return Ok(Contents::Unreadable),
        other => {
            return Err(StoreError::Foreign {
                path: path.to_path_buf(),
                application_id: other,
            });
        }
    }
    let Ok(recorded) = catalogue::recorded(&connection) else {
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
fn rename_aside(path: &Path) -> Result<PathBuf, StoreError> {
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
