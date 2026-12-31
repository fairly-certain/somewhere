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
pub mod guarded;
mod headroom;
mod history;
mod inspect;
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
pub use guarded::{Guarded, GuardedError};
pub use headroom::{Gauge, Headroom, Volume};
pub use history::{Addition, Breaking, History, Retired, check, schema};
pub use inspect::{Contents, Journal, contents, recover_journal};
use inspect::{rename_aside, roll_back_hot_journal};
pub use maintenance::ReclaimReport;

/// The `application_id` every Somewhere store carries, "SWDB", so a foreign SQLite file is
/// refused before anything in it is read.
pub const APPLICATION_ID: i32 = 0x5357_4442;

/// Compares two byte slices without short-circuiting on their contents.
///
/// Unequal lengths return early; equal-length inputs are folded with a constant-time XOR
/// loop, with no unsafe code.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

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

enum OpenPolicy {
    Standard,
    Rebuildable,
}

enum Resolved {
    Existing,
    Created,
    Kept,
    Converted,
    Replaced(PathBuf),
    Rebuilt,
}

fn set_pragma<V: rusqlite::types::ToSql>(
    conn: &Connection,
    path: &Path,
    name: &str,
    value: V,
) -> Result<(), StoreError> {
    conn.pragma_update(None, name, value)
        .map_err(|e| StoreError::sqlite(path, e))
}

fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): the store opens its SQLite connection"
    )]
    let conn = Connection::open_with_flags(path, flags).map_err(|e| StoreError::sqlite(path, e))?;
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| StoreError::sqlite(path, e))?;
    Ok(conn)
}

fn open_configured(
    path: &Path,
    flags: OpenFlags,
    cache_kib: u32,
) -> Result<Connection, StoreError> {
    let conn = open_connection(path, flags)?;
    set_pragma(&conn, path, "temp_store", "DEFAULT")?;
    set_pragma(&conn, path, "cache_size", -i64::from(cache_kib))?;
    Ok(conn)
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
        let (store, opening) = Self::open_with_policy(
            path,
            catalogue,
            OpenPolicy::Standard,
            writer_cache_kib,
            reader_cache_kib,
        )?;
        let opening = match opening {
            Resolved::Existing => Opening::Existing,
            Resolved::Kept => Opening::Kept,
            Resolved::Converted => Opening::Converted,
            Resolved::Replaced(aside) => Opening::Replaced { aside },
            Resolved::Created | Resolved::Rebuilt => Opening::Created,
        };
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
        let (store, opening) = Self::open_with_policy(
            path,
            catalogue,
            OpenPolicy::Rebuildable,
            writer_cache_kib,
            reader_cache_kib,
        )?;
        let opening = match opening {
            Resolved::Existing => CacheOpening::Existing,
            Resolved::Created => CacheOpening::Created,
            Resolved::Kept => CacheOpening::Kept,
            Resolved::Converted => CacheOpening::Converted,
            Resolved::Rebuilt | Resolved::Replaced(_) => CacheOpening::Rebuilt,
        };
        Ok((store, opening))
    }

    fn open_with_policy(
        path: &Path,
        catalogue: &Catalogue,
        policy: OpenPolicy,
        writer_cache_kib: u32,
        reader_cache_kib: u32,
    ) -> Result<(Self, Resolved), StoreError> {
        let lock = lock(path)?;
        let opening = match (policy, roll_back_hot_journal(path)) {
            (OpenPolicy::Standard, Err(err)) | (OpenPolicy::Rebuildable, Err(err))
                if !err.is_sqlite() =>
            {
                return Err(err);
            }
            (OpenPolicy::Standard, Err(err)) => return Err(err),
            (OpenPolicy::Rebuildable, Err(_)) => {
                if let Some(application_id) = durable::foreign_sqlite_header(path, APPLICATION_ID) {
                    return Err(StoreError::Foreign {
                        path: path.to_path_buf(),
                        application_id,
                    });
                }
                durable::remove_with_sidecars(path)?;
                Resolved::Rebuilt
            }
            (policy, Ok(())) => match (policy, contents(path, catalogue)?) {
                (_, Contents::Ours) => Resolved::Existing,
                (_, Contents::Kept) => Resolved::Kept,
                (_, Contents::Converted) => Resolved::Converted,
                (_, Contents::Empty) => Resolved::Created,
                (OpenPolicy::Standard, Contents::Unreadable) => {
                    Resolved::Replaced(rename_aside(path)?)
                }
                // A newer build wrote it: leave it exactly as it is (the downgrade rule).
                (OpenPolicy::Standard, Contents::Newer) => {
                    return Err(StoreError::Newer {
                        path: path.to_path_buf(),
                    });
                }
                (OpenPolicy::Rebuildable, Contents::Unreadable | Contents::Newer) => {
                    durable::remove_with_sidecars(path)?;
                    Resolved::Rebuilt
                }
            },
        };
        let creating = matches!(
            opening,
            Resolved::Created | Resolved::Replaced(_) | Resolved::Rebuilt
        );
        let mut store =
            Self::open_writer_with_cache(path, lock, creating, writer_cache_kib, reader_cache_kib)?;
        match opening {
            Resolved::Existing => {}
            Resolved::Kept | Resolved::Converted => store.record_history(catalogue)?,
            Resolved::Created | Resolved::Replaced(_) | Resolved::Rebuilt => {
                store.create(catalogue)?
            }
        }
        // The store's names in its folder are durable before the first commit is answered.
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
        let writer = open_configured(path, flags, writer_cache_kib)?;
        if creating {
            // Enable incremental auto-vacuum before WAL or DDL writes page 1 (F206).
            set_pragma(&writer, path, "auto_vacuum", "INCREMENTAL")?;
            let mode: i64 = writer
                .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
                .map_err(|e| StoreError::sqlite(path, e))?;
            if mode != 2 {
                writer
                    .execute_batch("VACUUM;")
                    .map_err(|e| StoreError::sqlite(path, e))?;
            }
        }
        set_pragma(&writer, path, "journal_mode", "WAL")?;
        // F79: SQLITE_SYNC_FULL maps to F_FULLFSYNC on Mac and fdatasync on Linux.
        set_pragma(&writer, path, "fullfsync", true)?;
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
    let connection = open_configured(path, flags, cache_kib)?;
    set_pragma(&connection, path, "query_only", true)?;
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
        let connection = open_connection(&path, flags)?;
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

/// Outcome of a typed transactional closure that can abort with a caller-supplied error `E`
/// without smuggling it through a fabricated SQLite error.
#[derive(Debug)]
pub enum RunError<E> {
    /// The closure returned its own typed abort error and the transaction was rolled back.
    Aborted(E),
    /// A SQLite or store error occurred before, during, or when committing the transaction.
    Store(StoreError),
}

impl<E> From<StoreError> for RunError<E> {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl Store {
    /// Runs `f` in a `synchronous=FULL` transaction that may abort with a caller-typed error `E`.
    pub fn try_full<T, E>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, Full>) -> Result<T, RunError<E>>,
    ) -> Result<T, RunError<E>> {
        self.try_run(f)
    }

    /// Runs `f` in a `synchronous=NORMAL` transaction that may abort with a caller-typed error `E`.
    pub fn try_normal<T, E>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, Normal>) -> Result<T, RunError<E>>,
    ) -> Result<T, RunError<E>> {
        self.try_run(f)
    }

    fn run<D: Durability, T>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, D>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        match self.try_run::<D, T, std::convert::Infallible>(|tx| f(tx).map_err(RunError::Store)) {
            Ok(out) => Ok(out),
            Err(RunError::Store(err)) => Err(err),
            Err(RunError::Aborted(never)) => match never {},
        }
    }

    fn try_run<D: Durability, T, E>(
        &mut self,
        f: impl FnOnce(&mut Txn<'_, D>) -> Result<T, RunError<E>>,
    ) -> Result<T, RunError<E>> {
        // synchronous applies to the connection's next commits; it is set before BEGIN.
        #[cfg(feature = "faults")]
        let synchronous = faults::synchronous(&self.path, D::SYNCHRONOUS);
        #[cfg(not(feature = "faults"))]
        let synchronous = D::SYNCHRONOUS;
        if self.synchronous != synchronous {
            set_pragma(&self.writer, &self.path, "synchronous", synchronous)?;
            self.synchronous = synchronous;
        }
        let tx = self
            .writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RunError::Store(StoreError::sqlite(&self.path, e)))?;
        let mut txn = Txn {
            tx,
            durability: PhantomData,
        };
        let out = f(&mut txn)?;
        txn.tx
            .commit()
            .map_err(|e| RunError::Store(StoreError::sqlite(&self.path, e)))?;
        #[cfg(feature = "faults")]
        faults::slow_commit(synchronous);
        Ok(out)
    }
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

#[cfg(test)]
mod constant_time_eq_tests {
    use super::constant_time_eq;

    #[test]
    fn matches_only_equal_bytes() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"tokeN"));
        assert!(!constant_time_eq(b"token", b"token!"));
        assert!(!constant_time_eq(b"", b"x"));
    }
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
