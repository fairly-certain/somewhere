//! `RegistryStore`: schema-72 SQLite ownership, flock, WAL reader pool, and snapshots.

use std::fmt;
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use sw_compute::Clock;
use sw_machined_core::fs as core_fs;

use crate::error::{StoreError, StoreResult, is_hex_id};
use crate::retirement_guards::install_generation_retirement_guards;

/// Exact schema version created and opened by this build (`registryVersion` in Go).
pub const REGISTRY_SCHEMA_VERSION: u32 = 72;

/// Number of read-only WAL connections kept open for concurrent observational queries.
pub const READER_POOL_SIZE: usize = 4;

/// Embedded schema-72 DDL copied 1:1 from `runtime/internal/machined/registry_schema.sql`.
pub const REGISTRY_SCHEMA_SQL: &str = include_str!("../assets/registry_schema.sql");

/// Runtime-free SQLite schema-72 registry store for `sw-machined`.
///
/// Holds an exclusive non-blocking `flock` on `<state_dir>/runtime.lock` for its
/// entire lifetime (dropped only after writer and reader SQLite connections close),
/// a single writer connection, and a pool of read-only WAL connections so concurrent
/// readers never block behind writer transactions.
pub struct RegistryStore {
    state_dir: PathBuf,
    db_path: PathBuf,
    clock: Arc<dyn Clock>,
    registry_id: String,
    writer: Option<Mutex<Connection>>,
    readers: Vec<Mutex<Connection>>,
    reader_rr: AtomicUsize,
    // Declared last so it drops after all SQLite handles close.
    lock_file: Option<File>,
}

impl fmt::Debug for RegistryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryStore")
            .field("state_dir", &self.state_dir)
            .field("db_path", &self.db_path)
            .field("registry_id", &self.registry_id)
            .field("read_only", &self.writer.is_none())
            .field("readers", &self.readers.len())
            .finish()
    }
}

impl Drop for RegistryStore {
    fn drop(&mut self) {
        self.readers.clear();
        self.writer.take();
        // lock_file drops after writer and readers are closed.
        let _ = self.lock_file.take();
    }
}

/// Opens a SQLite connection directly. This is the single `home(files)` exception in
/// `sw-machined-store`: `runtime.db` is opened under exclusive `flock` ownership.
#[expect(
    clippy::disallowed_methods,
    reason = "home(files): sw-machined-store opens runtime.db directly under exclusive flock"
)]
fn open_sqlite(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(path, flags)
}

fn validate_clean_abs_dir(requested: &Path) -> StoreResult<PathBuf> {
    let text = requested.to_str().ok_or_else(|| {
        StoreError::invalid(
            "invalid-state-dir",
            "runtime state directory must be valid UTF-8",
        )
    })?;
    if !requested.is_absolute() || text.ends_with('/') && text.len() > 1 {
        return Err(StoreError::invalid(
            "invalid-state-dir",
            "runtime state directory must be a clean absolute path",
        ));
    }
    for comp in requested.components() {
        if matches!(comp, Component::CurDir | Component::ParentDir) {
            return Err(StoreError::invalid(
                "invalid-state-dir",
                "runtime state directory must be a clean absolute path",
            ));
        }
    }
    Ok(requested.to_path_buf())
}

fn lock_guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn configure_reader(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=5000;")?;
    Ok(())
}

fn configure_writer(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;",
    )?;
    Ok(())
}

fn check_schema_version(conn: &Connection) -> StoreResult<i64> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let max = i64::from(REGISTRY_SCHEMA_VERSION);
    if version < 0 || version > max {
        return Err(StoreError::Schema(format!(
            "unsupported runtime registry schema {version}, this build supports {REGISTRY_SCHEMA_VERSION}"
        )));
    }
    if version != 0 && version < max {
        return Err(StoreError::Schema(format!(
            "runtime registry schema {version} is older than schema {REGISTRY_SCHEMA_VERSION}, the oldest this build opens; it does not upgrade older registries"
        )));
    }
    Ok(version)
}

fn initialise_registry(conn: &mut Connection) -> StoreResult<()> {
    let version = check_schema_version(conn)?;
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;
    if version == i64::from(REGISTRY_SCHEMA_VERSION) {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(REGISTRY_SCHEMA_SQL)?;
    install_generation_retirement_guards(&tx)?;
    tx.execute_batch(&format!("PRAGMA user_version={REGISTRY_SCHEMA_VERSION};"))?;
    tx.commit()?;
    Ok(())
}

fn read_registry_identity(conn: &Connection) -> StoreResult<String> {
    let id: String = conn.query_row(
        "SELECT id FROM registry_identity WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    if !is_hex_id(&id) {
        return Err(StoreError::Schema(format!(
            "registry_identity must be 32 lowercase hex characters, got {id:?}"
        )));
    }
    Ok(id)
}

fn open_reader_pool(db_path: &Path) -> StoreResult<Vec<Mutex<Connection>>> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut readers = Vec::with_capacity(READER_POOL_SIZE);
    for _ in 0..READER_POOL_SIZE {
        let conn = open_sqlite(db_path, flags)?;
        configure_reader(&conn)?;
        readers.push(Mutex::new(conn));
    }
    Ok(readers)
}

impl RegistryStore {
    /// Opens or initializes `<state_dir>/runtime.db` under an exclusive `flock`.
    pub fn open(state_dir: &Path, clock: Arc<dyn Clock>) -> StoreResult<Self> {
        let dir = validate_clean_abs_dir(state_dir)?;
        core_fs::ensure_dir(&dir, 0o700)?;
        let euid = rustix::process::geteuid().as_raw();
        core_fs::check_private_dir(&dir, 0o700, Some(euid))?;

        let lock_path = dir.join("runtime.lock");
        let lock_file = core_fs::open_lock_file(&lock_path, 0o600, 0o700)?;
        if !core_fs::flock_exclusive(&lock_file, true)? {
            return Err(StoreError::Locked(lock_path.display().to_string()));
        }

        let db_path = dir.join("runtime.db");
        // Ensure private 0600 non-symlink file exists before SQLite opens it.
        let db_file = core_fs::open_private_file(&db_path, 0o600, true, false)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = db_file
                .metadata()
                .map_err(|err| {
                    StoreError::Core(sw_machined_core::CoreError::io(
                        format!("stat {}", db_path.display()),
                        err,
                    ))
                })?
                .permissions();
            perms.set_mode(0o600);
            db_file.set_permissions(perms).map_err(|err| {
                StoreError::Core(sw_machined_core::CoreError::io(
                    format!("chmod {}", db_path.display()),
                    err,
                ))
            })?;
        }
        drop(db_file);

        let writer_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut writer = open_sqlite(&db_path, writer_flags)?;
        configure_writer(&writer)?;
        initialise_registry(&mut writer)?;
        let registry_id = read_registry_identity(&writer)?;
        let readers = open_reader_pool(&db_path)?;

        Ok(Self {
            state_dir: dir,
            db_path,
            clock,
            registry_id,
            writer: Some(Mutex::new(writer)),
            readers,
            reader_rr: AtomicUsize::new(0),
            lock_file: Some(lock_file),
        })
    }

    /// Opens an existing schema-72 SQLite file strictly read-only without acquiring
    /// `runtime.lock` or modifying the database (useful for live snapshot inspection/tests).
    pub fn open_read_only_snapshot(db_path: &Path, clock: Arc<dyn Clock>) -> StoreResult<Self> {
        let dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let readers = open_reader_pool(db_path)?;
        let (version, registry_id) = {
            let conn = lock_guard(&readers[0]);
            let version = check_schema_version(&conn)?;
            if version != i64::from(REGISTRY_SCHEMA_VERSION) {
                return Err(StoreError::Schema(format!(
                    "read-only snapshot requires schema {REGISTRY_SCHEMA_VERSION}, found {version}"
                )));
            }
            let id = read_registry_identity(&conn)?;
            (version, id)
        };
        let _ = version;
        Ok(Self {
            state_dir: dir,
            db_path: db_path.to_path_buf(),
            clock,
            registry_id,
            writer: None,
            readers,
            reader_rr: AtomicUsize::new(0),
            lock_file: None,
        })
    }

    /// Returns the immutable 32-hex `registry_identity.id` value.
    pub fn registry_identity(&self) -> &str {
        &self.registry_id
    }

    /// Returns the state directory owning `runtime.db`.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Returns the path to `runtime.db`.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the store's injected clock.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Returns true if this handle was opened read-only without a writer connection.
    pub fn is_read_only(&self) -> bool {
        self.writer.is_none()
    }

    /// Runs a read-only closure on one connection from the WAL reader pool.
    pub fn with_reader<T>(&self, f: impl FnOnce(&Connection) -> StoreResult<T>) -> StoreResult<T> {
        let idx = self.reader_rr.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        let conn = lock_guard(&self.readers[idx]);
        f(&conn)
    }

    /// Runs a closure with exclusive access to the writer connection (no explicit transaction).
    pub fn with_writer<T>(&self, f: impl FnOnce(&Connection) -> StoreResult<T>) -> StoreResult<T> {
        let writer = self
            .writer
            .as_ref()
            .ok_or_else(|| StoreError::invalid("read-only-store", "registry store is read-only"))?;
        let conn = lock_guard(writer);
        f(&conn)
    }

    /// Runs a closure inside an `IMMEDIATE` write transaction, committing on `Ok`.
    pub fn with_write_tx<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let writer = self
            .writer
            .as_ref()
            .ok_or_else(|| StoreError::invalid("read-only-store", "registry store is read-only"))?;
        let mut conn = lock_guard(writer);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Runs a read-only closure inside a `DEFERRED` snapshot transaction on a reader connection.
    pub fn with_read_tx<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let idx = self.reader_rr.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        let mut conn = lock_guard(&self.readers[idx]);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }
}
