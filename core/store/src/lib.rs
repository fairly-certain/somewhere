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
mod maintenance;
mod rebuild;

use std::cell::RefCell;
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
pub use maintenance::ReclaimReport;

/// The `application_id` every Somewhere store carries, "SWDB", so a foreign SQLite file is
/// refused before anything in it is read.
pub const APPLICATION_ID: i32 = 0x5357_4442;

/// How long a connection waits on SQLite's own lock before it reports busy.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-connection SQLite page cache size for writer connections, in KiB.
pub const DEFAULT_WRITER_CACHE_KIB: u32 = 2048;

/// Default per-connection SQLite page cache size for reader connections, in KiB.
pub const DEFAULT_READER_CACHE_KIB: u32 = 1024;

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

/// Exclusive advisory lock on `<name>.lock`. Unlocks explicitly on drop so a sibling thread's
/// `fork`->`execve` window (holding a transient duplicate FD of the same open file description)
/// never delays lock release after `Store` drops.
#[derive(Debug)]
struct StoreLock(File);

impl Drop for StoreLock {
    fn drop(&mut self) {
        // Best effort: closing `self.0` immediately afterwards releases the advisory lock too.
        drop(self.0.unlock());
    }
}

/// One store: its writer connection and the advisory lock it holds.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    /// Persistent read-only connection for in-process reads, avoiding per-call open/close
    /// and preserving `prepare_cached` statement reuse. Declared BEFORE `writer` so it closes
    /// first and never blocks SQLite's clean WAL auto-checkpoint when `writer` drops.
    reader_conn: RefCell<Option<Connection>>,
    writer: Connection,
    /// The current `synchronous` setting, so a transaction changes it only when it differs.
    synchronous: &'static str,
    /// Per-connection SQLite page cache size for read-only connections on this store, in KiB.
    reader_cache_kib: u32,
    /// What measures the store's volume, when anything does.
    gauge: Option<Gauge>,
    /// Held for the store's life; declared last so connections close before the lock unlocks.
    _lock: StoreLock,
}

impl Store {
    /// Opens the store at `path` with `catalogue`, creating it when it is missing or empty,
    /// and renaming it aside when this build cannot read it.
    pub fn open(path: &Path, catalogue: &Catalogue) -> Result<(Self, Opening), StoreError> {
        Self::open_with_cache(
            path,
            catalogue,
            DEFAULT_WRITER_CACHE_KIB,
            DEFAULT_READER_CACHE_KIB,
        )
    }

    /// Opens the store at `path` with `catalogue` and explicit per-connection SQLite page
    /// cache budgets in KiB for the writer and read-only connections.
    pub fn open_with_cache(
        path: &Path,
        catalogue: &Catalogue,
        writer_cache_kib: u32,
        reader_cache_kib: u32,
    ) -> Result<(Self, Opening), StoreError> {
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
        let creating = matches!(opening, Opening::Created | Opening::Replaced { .. });
        let mut store =
            Self::open_writer_with_cache(path, lock, creating, writer_cache_kib, reader_cache_kib)?;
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
        Self::open_rebuildable_with_cache(
            path,
            catalogue,
            DEFAULT_WRITER_CACHE_KIB,
            DEFAULT_READER_CACHE_KIB,
        )
    }

    /// Opens a rebuildable cache store at `path` with `catalogue` and explicit per-connection
    /// SQLite page cache budgets in KiB for the writer and read-only connections.
    pub fn open_rebuildable_with_cache(
        path: &Path,
        catalogue: &Catalogue,
        writer_cache_kib: u32,
        reader_cache_kib: u32,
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
        let creating = matches!(opening, CacheOpening::Created | CacheOpening::Rebuilt);
        let mut store =
            Self::open_writer_with_cache(path, lock, creating, writer_cache_kib, reader_cache_kib)?;
        match opening {
            CacheOpening::Existing => {}
            CacheOpening::Kept | CacheOpening::Converted => store.record_history(catalogue)?,
            CacheOpening::Created | CacheOpening::Rebuilt => store.create(catalogue)?,
        }
        durable::sync_folder(durable::folder_of(path))?;
        Ok((store, opening))
    }

    fn open_writer(path: &Path, lock: StoreLock, creating: bool) -> Result<Self, StoreError> {
        Self::open_writer_with_cache(
            path,
            lock,
            creating,
            DEFAULT_WRITER_CACHE_KIB,
            DEFAULT_READER_CACHE_KIB,
        )
    }

    fn open_writer_with_cache(
        path: &Path,
        lock: StoreLock,
        creating: bool,
        writer_cache_kib: u32,
        reader_cache_kib: u32,
    ) -> Result<Self, StoreError> {
        let flags = if creating {
            OpenFlags::default()
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };
        Self::open_writer_with_flags(
            path,
            lock,
            flags,
            creating,
            writer_cache_kib,
            reader_cache_kib,
        )
    }

    pub(crate) fn open_writer_with_flags(
        path: &Path,
        lock: StoreLock,
        flags: OpenFlags,
        creating: bool,
        writer_cache_kib: u32,
        reader_cache_kib: u32,
    ) -> Result<Self, StoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): the store opens its writer connection"
        )]
        let writer =
            Connection::open_with_flags(path, flags).map_err(|e| StoreError::sqlite(path, e))?;
        writer
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| StoreError::sqlite(path, e))?;
        if creating {
            // Enable incremental auto-vacuum before WAL or DDL writes page 1 on a new store,
            // so bounded incremental_vacuum passes after log compaction can return freed pages
            // to the OS without blocking writers with a full VACUUM (finding F206).
            writer
                .pragma_update(None, "auto_vacuum", "INCREMENTAL")
                .map_err(|e| StoreError::sqlite(path, e))?;
            let mode: i64 = writer
                .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
                .map_err(|e| StoreError::sqlite(path, e))?;
            if mode != 2 {
                writer
                    .execute_batch("VACUUM;")
                    .map_err(|e| StoreError::sqlite(path, e))?;
            }
        }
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
        writer
            .pragma_update(None, "temp_store", "DEFAULT")
            .map_err(|e| StoreError::sqlite(path, e))?;
        writer
            .pragma_update(None, "cache_size", -i64::from(writer_cache_kib))
            .map_err(|e| StoreError::sqlite(path, e))?;
        Ok(Self {
            path: path.to_path_buf(),
            writer,
            synchronous: "",
            reader_cache_kib,
            gauge: None,
            reader_conn: RefCell::new(None),
            _lock: lock,
        })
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

    /// A new read-only connection to the store.
    pub fn reader(&self) -> Result<Reader, StoreError> {
        Ok(Reader {
            connection: open_readonly(&self.path, self.reader_cache_kib)?,
        })
    }

    /// Runs `f` against this store's persistent read-only connection (opened lazily on first
    /// use), avoiding per-call `Connection::open_with_flags` and keeping `prepare_cached`
    /// statements warm. Falls back to a transient read-only connection on re-entrant calls.
    pub fn with_reader<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if let Ok(mut slot) = self.reader_conn.try_borrow_mut() {
            if slot.is_none() {
                *slot = Some(open_readonly(&self.path, self.reader_cache_kib)?);
            }
            if let Some(conn) = slot.as_ref() {
                return f(conn);
            }
        }
        let transient = open_readonly(&self.path, self.reader_cache_kib)?;
        f(&transient)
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

fn open_readonly(path: &Path, cache_kib: u32) -> Result<Connection, StoreError> {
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
    connection
        .pragma_update(None, "temp_store", "DEFAULT")
        .map_err(|e| StoreError::sqlite(path, e))?;
    connection
        .pragma_update(None, "cache_size", -i64::from(cache_kib))
        .map_err(|e| StoreError::sqlite(path, e))?;
    Ok(connection)
}

impl Reader {
    /// A read-only connection to the store at `path` without its advisory lock, for an
    /// inspection beside the daemon that holds it, such as the install check. It writes
    /// nothing and creates nothing: a missing store is an error.
    pub fn inspect(path: &Path) -> Result<Reader, StoreError> {
        Ok(Reader {
            connection: open_readonly(path, DEFAULT_READER_CACHE_KIB)?,
        })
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
        if let Err(e) = std::fs::remove_file(&partial)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(StoreError::io(&partial, e));
        }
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
fn lock(path: &Path) -> Result<StoreLock, StoreError> {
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
        Ok(()) => Ok(StoreLock(file)),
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

#[cfg(test)]
mod lock_tests {
    use super::*;

    #[test]
    fn store_lock_unlocks_on_drop_even_if_duplicate_fd_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("test.db");
        let guard = lock(&db).expect("initial lock");
        let dup = guard.0.try_clone().expect("duplicate fd");
        assert!(matches!(lock(&db), Err(StoreError::Locked { .. })));
        drop(guard);
        let relocked = lock(&db).expect("lock released despite duplicate fd");
        drop(relocked);
        drop(dup);
    }

    #[test]
    fn store_applies_configured_cache_size_and_default_temp_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let catalogue = Catalogue::new(&[]);

        // Default budgets: 2048 KiB writer / 1024 KiB reader, temp_store = DEFAULT (0).
        let default_db = dir.path().join("default.db");
        let (default_store, _) = Store::open(&default_db, &catalogue).expect("open default");
        let writer_cache: i64 = default_store
            .writer
            .pragma_query_value(None, "cache_size", |r| r.get(0))
            .expect("writer cache_size");
        let writer_temp: i64 = default_store
            .writer
            .pragma_query_value(None, "temp_store", |r| r.get(0))
            .expect("writer temp_store");
        assert_eq!(writer_cache, -i64::from(DEFAULT_WRITER_CACHE_KIB));
        assert_eq!(writer_temp, 0);
        default_store
            .with_reader(|conn| {
                let reader_cache: i64 =
                    conn.pragma_query_value(None, "cache_size", |r| r.get(0))?;
                let reader_temp: i64 = conn.pragma_query_value(None, "temp_store", |r| r.get(0))?;
                assert_eq!(reader_cache, -i64::from(DEFAULT_READER_CACHE_KIB));
                assert_eq!(reader_temp, 0);
                Ok(())
            })
            .expect("default reader pragmas");

        // Explicit tight budgets on open_with_cache.
        let tight_db = dir.path().join("tight.db");
        let (tight_store, _) =
            Store::open_with_cache(&tight_db, &catalogue, 256, 128).expect("open tight");
        let tight_writer_cache: i64 = tight_store
            .writer
            .pragma_query_value(None, "cache_size", |r| r.get(0))
            .expect("tight writer cache_size");
        assert_eq!(tight_writer_cache, -256);
        let tight_reader = tight_store.reader().expect("tight reader");
        let tight_reader_cache: i64 = tight_reader
            .pragma_query_value(None, "cache_size", |r| r.get(0))
            .expect("tight reader cache_size");
        assert_eq!(tight_reader_cache, -128);
        tight_store
            .with_reader(|conn| {
                let cache: i64 = conn.pragma_query_value(None, "cache_size", |r| r.get(0))?;
                assert_eq!(cache, -128);
                Ok(())
            })
            .expect("tight with_reader cache_size");

        // Explicit budgets on open_rebuildable_with_cache.
        let rebuildable_db = dir.path().join("rebuildable.db");
        let (rebuildable_store, _) =
            Store::open_rebuildable_with_cache(&rebuildable_db, &catalogue, 1024, 512)
                .expect("open rebuildable");
        let reb_writer_cache: i64 = rebuildable_store
            .writer
            .pragma_query_value(None, "cache_size", |r| r.get(0))
            .expect("rebuildable writer cache_size");
        assert_eq!(reb_writer_cache, -1024);
        let reb_reader_cache: i64 = rebuildable_store
            .reader()
            .expect("rebuildable reader")
            .pragma_query_value(None, "cache_size", |r| r.get(0))
            .expect("rebuildable reader cache_size");
        assert_eq!(reb_reader_cache, -512);
    }

    #[test]
    fn open_writer_with_flags_without_create_fails_cantopen_on_missing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("vanished.db");
        let guard = lock(&missing).expect("lock");
        let err = Store::open_writer_with_flags(
            &missing,
            guard,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            false,
            DEFAULT_WRITER_CACHE_KIB,
            DEFAULT_READER_CACHE_KIB,
        )
        .unwrap_err();
        assert!(!missing.exists(), "must not create missing database file");
        match err {
            StoreError::Sqlite { source, .. } => {
                assert_eq!(
                    source.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::CannotOpen),
                    "expected SQLITE_CANTOPEN, got {source:?}"
                );
            }
            other => panic!("expected StoreError::Sqlite(CannotOpen), got {other:?}"),
        }
    }
}
