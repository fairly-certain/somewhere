//! The client's SQLite file, given by the host: persisted Intents, the View cache and the
//! negotiated daemon. A root Intent is written, with its authority, epoch and payload
//! digest, in a `synchronous=FULL` transaction before its request is sent, so it survives a
//! killed app. A draft is a row in state `draft`: it is never sent by reconciliation, and
//! it becomes an Intent only when the host submits it. The file opens through `forge-store`,
//! which holds its advisory lock while the core lives and types each write's durability.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sw_store::{Catalogue, Contents, Opening, RecordType};

use crate::error::{CoreError, Result};

/// Returned when an Intent's JSON arguments exceed [`PersistedArguments::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "persisted intent arguments are {bytes} bytes, exceeding the {max}-byte limit; transfer large payloads through machine.transfer.v1"
)]
pub struct OversizeArguments {
    pub bytes: usize,
    pub max: usize,
}

impl From<OversizeArguments> for CoreError {
    fn from(e: OversizeArguments) -> Self {
        CoreError::Invalid {
            detail: e.to_string(),
        }
    }
}

/// Bounded JSON arguments permitted in the client's `synchronous=FULL` SQLite Intent log.
///
/// A `sw` verb's arguments fit comfortably within [`Self::MAX`]; file archives belong on
/// `machine.transfer.v1`, never inside SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PersistedArguments(String);

impl PersistedArguments {
    /// Maximum encoded byte length the client store will persist (16 KiB).
    pub const MAX: usize = 16 * 1024;

    /// Validates that `text` fits within [`Self::MAX`] bytes.
    pub fn check(text: &str) -> std::result::Result<(), OversizeArguments> {
        let bytes = text.len();
        if bytes > Self::MAX {
            return Err(OversizeArguments {
                bytes,
                max: Self::MAX,
            });
        }
        Ok(())
    }

    /// Wraps `text` if it fits within [`Self::MAX`] bytes.
    pub fn new(text: String) -> std::result::Result<Self, OversizeArguments> {
        Self::check(&text)?;
        Ok(Self(text))
    }

    /// Returns the underlying JSON argument text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Unwraps the underlying JSON argument text.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for PersistedArguments {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for PersistedArguments {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PersistedArguments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<PersistedArguments> for String {
    fn from(value: PersistedArguments) -> Self {
        value.0
    }
}

impl TryFrom<String> for PersistedArguments {
    type Error = OversizeArguments;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Where one persisted Intent stands, as the UI distinguishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum IntentState {
    /// Saved, never sent: not submitted. Reconciliation never sends it.
    Draft,
    /// Persisted and sent, and no answer heard: outcome unknown until reconciled by key at
    /// its authority.
    Sent,
    /// The authority answered with the Operation it names.
    Accepted,
    /// The authority cannot say by key whether it ran: its receipt expired or its epoch
    /// changed. Never resent; reconciliation of the Operation, not the Intent, settles it.
    Unknown,
    /// Its Operation reached a terminal state, or, for a cancel, the journal confirmed it.
    Settled,
    /// The authority refused it, or holds no such key within the receipt's life and epoch:
    /// nothing ran.
    Refused,
}

impl IntentState {
    pub fn as_str(self) -> &'static str {
        match self {
            IntentState::Draft => "draft",
            IntentState::Sent => "sent",
            IntentState::Accepted => "accepted",
            IntentState::Unknown => "unknown",
            IntentState::Settled => "settled",
            IntentState::Refused => "refused",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "draft" => IntentState::Draft,
            "sent" => IntentState::Sent,
            "accepted" => IntentState::Accepted,
            "unknown" => IntentState::Unknown,
            "settled" => IntentState::Settled,
            "refused" => IntentState::Refused,
            _ => return None,
        })
    }
}

/// One persisted Intent. `parent` is empty for a root Intent and names the Operation for a
/// cancel or an answer. `arguments` is the JSON the payload digest covers.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IntentRecord {
    pub key: String,
    pub parent: Option<String>,
    pub capability: String,
    pub authority: String,
    pub epoch: Option<i64>,
    pub payload_digest: String,
    pub schema: String,
    pub arguments: String,
    pub state: IntentState,
    pub operation: Option<String>,
    pub created_ms: i64,
    pub sent_ms: Option<i64>,
    pub expires_ms: Option<i64>,
    /// The last thing the authority or the core said about it, for the UI.
    pub detail: Option<String>,
}

/// One cached View page.
#[derive(Debug, Clone)]
pub struct CachedView {
    pub body: String,
    pub fetched_ms: i64,
}

/// The daemon this client last negotiated with on its socket.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DaemonInfo {
    /// The daemon ID: the authority Intents are persisted with.
    pub id: String,
    /// The installation epoch, from the daemon View's row; absent before its first heartbeat.
    pub epoch: Option<i64>,
    /// The contract version the daemon View was written in.
    pub contract: u32,
    /// The daemon's build, to compare with the host's own.
    pub build: Option<String>,
    pub api_min: Option<u32>,
    pub api_max: Option<u32>,
    pub negotiated_ms: i64,
}

/// The client store's catalogue (rust-workspace.md, "The store"): opened through
/// `forge-store`, so it carries the Forge application ID and each table's digest. A store
/// this build cannot read, such as one an older core wrote, is renamed aside and a new one
/// takes its place, which the client core plan leaves as the default.
pub const CATALOGUE: Catalogue = Catalogue::new(&[INTENTS, VIEWS, DAEMON]);

const INTENTS: RecordType = RecordType {
    name: "intents",
    ddl: "CREATE TABLE intents (
    parent TEXT NOT NULL DEFAULT '',
    key TEXT NOT NULL,
    capability TEXT NOT NULL,
    authority TEXT NOT NULL DEFAULT '',
    epoch INTEGER,
    payload_digest TEXT NOT NULL,
    schema_digest TEXT NOT NULL DEFAULT '',
    arguments TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('draft', 'sent', 'accepted', 'unknown', 'settled', 'refused')),
    created_ms INTEGER NOT NULL,
    sent_ms INTEGER,
    expires_ms INTEGER,
    operation TEXT,
    detail TEXT,
    PRIMARY KEY (parent, key)
) STRICT;",
    body_schema: Some(r#"{"title": "arguments", "description": "The Intent's arguments: the JSON object its payload digest covers.", "type": "object"}"#),
};

const VIEWS: RecordType = RecordType {
    name: "views",
    ddl: "CREATE TABLE views (
    name TEXT NOT NULL,
    page TEXT NOT NULL,
    cursor TEXT,
    fold TEXT,
    body TEXT NOT NULL,
    fetched_ms INTEGER NOT NULL,
    PRIMARY KEY (name, page)
) STRICT;",
    body_schema: Some(
        r#"{"title": "body", "description": "One View page as the daemon answered it: the contract's View.", "type": "object"}"#,
    ),
};

const DAEMON: RecordType = RecordType {
    name: "daemon",
    ddl: "CREATE TABLE daemon (
    socket TEXT PRIMARY KEY,
    id TEXT NOT NULL,
    epoch INTEGER,
    contract INTEGER NOT NULL,
    build TEXT,
    api_min INTEGER,
    api_max INTEGER,
    negotiated_ms INTEGER NOT NULL
) STRICT;",
    body_schema: None,
};

/// The client's store: one read-only connection and one writer connection, both in WAL
/// mode so concurrent `sw` processes can share the file without a process-lifetime lock.
#[derive(Debug)]
pub struct Store {
    // Drop the read-only connection before the writer so SQLite sees no other
    // connection attached to the WAL when the writer closes and auto-checkpoints.
    reader: Connection,
    writer: Connection,
    synchronous: &'static str,
    path: PathBuf,
}

const BUSY_TIMEOUT: Duration = Duration::from_secs(10);
const INIT_LOCK_RETRY: Duration = Duration::from_millis(25);
const INIT_LOCK_ATTEMPTS: u32 = 400;
const WRITER_CACHE_KIB: u32 = 2048;
const READER_CACHE_KIB: u32 = 1024;

fn sqlite_error(path: &Path, e: rusqlite::Error) -> CoreError {
    let locked = matches!(
        e.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    );
    let reason = if locked { " (SW_STORE_LOCKED)" } else { "" };
    CoreError::Store {
        detail: format!("{}: {}{reason}", path.display(), e),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "debt(time): client store init lock backoff"
)]
fn sleep_init_retry() {
    std::thread::sleep(INIT_LOCK_RETRY);
}

#[expect(
    clippy::disallowed_methods,
    reason = "home(files): client store SQLite connections"
)]
fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, flags).map_err(|e| sqlite_error(path, e))?;
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| sqlite_error(path, e))?;
    Ok(conn)
}

fn set_pragma<V: rusqlite::types::ToSql>(
    conn: &Connection,
    path: &Path,
    name: &str,
    value: V,
) -> Result<()> {
    conn.pragma_update(None, name, value)
        .map_err(|e| sqlite_error(path, e))
}

fn open_writer(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = open_connection(path, flags)?;
    set_pragma(&conn, path, "temp_store", "DEFAULT")?;
    set_pragma(&conn, path, "cache_size", -i64::from(WRITER_CACHE_KIB))?;
    set_pragma(&conn, path, "journal_mode", "WAL")?;
    set_pragma(&conn, path, "fullfsync", true)?;
    Ok(conn)
}

fn open_reader(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let conn = open_connection(path, flags)?;
    set_pragma(&conn, path, "temp_store", "DEFAULT")?;
    set_pragma(&conn, path, "cache_size", -i64::from(READER_CACHE_KIB))?;
    set_pragma(&conn, path, "query_only", true)?;
    Ok(conn)
}

/// Validates an existing store without taking its writer lock or rebuilding it underneath
/// live WAL handles. Only a new database or one from an older schema goes through
/// `sw-store`'s schema initialisation under its file lock; the returned store is dropped as
/// soon as the long-lived WAL connections are open, releasing the lock before any request or
/// stream runs.
fn open_initialized(path: &Path) -> Result<Option<sw_store::Store>> {
    match sw_store::contents(path, &CATALOGUE) {
        Ok(Contents::Ours) => return Ok(None),
        Ok(_) => {}
        Err(error) => return Err(error.into()),
    }
    let mut attempt = 0;
    loop {
        match sw_store::Store::open(path, &CATALOGUE) {
            Ok((store, opening)) => {
                if let Opening::Replaced { aside } = &opening {
                    tracing::warn!(
                        aside = %aside.display(),
                        "the client store was unreadable to this core; it was renamed aside and a new one created"
                    );
                }
                return Ok(Some(store));
            }
            Err(sw_store::StoreError::Locked { .. }) if attempt < INIT_LOCK_ATTEMPTS => {
                attempt += 1;
                sleep_init_retry();
            }
            Err(error) => return Err(error.into()),
        }
    }
}

const COLUMNS: &str = "parent, key, capability, authority, epoch, payload_digest, schema_digest, arguments, state, created_ms, sent_ms, expires_ms, operation, detail";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IntentRecord> {
    let parent: String = r.get(0)?;
    let state: String = r.get(8)?;
    Ok(IntentRecord {
        parent: (!parent.is_empty()).then_some(parent),
        key: r.get(1)?,
        capability: r.get(2)?,
        authority: r.get(3)?,
        epoch: r.get(4)?,
        payload_digest: r.get(5)?,
        schema: r.get(6)?,
        arguments: r.get(7)?,
        state: IntentState::parse(&state).unwrap_or(IntentState::Unknown),
        created_ms: r.get(9)?,
        sent_ms: r.get(10)?,
        expires_ms: r.get(11)?,
        operation: r.get(12)?,
        detail: r.get(13)?,
    })
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let init = open_initialized(path)?;
        let writer = open_writer(path)?;
        let reader = open_reader(path)?;
        drop(init);
        Ok(Self {
            reader,
            writer,
            synchronous: "",
            path: path.to_path_buf(),
        })
    }

    fn transact<T>(
        &mut self,
        synchronous: &'static str,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T> {
        if self.synchronous != synchronous {
            set_pragma(&self.writer, &self.path, "synchronous", synchronous)?;
            self.synchronous = synchronous;
        }
        let tx = self
            .writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| sqlite_error(&self.path, e))?;
        let out = f(&tx).map_err(|e| sqlite_error(&self.path, e))?;
        tx.commit().map_err(|e| sqlite_error(&self.path, e))?;
        Ok(out)
    }

    /// Writes a new Intent row, or updates an existing row under the same key when its
    /// capability and payload digest match. It is the persist before a send, so it commits at
    /// `synchronous=FULL`. Rejects arguments exceeding [`PersistedArguments::MAX`] before
    /// opening a write transaction.
    pub fn put(&mut self, r: &IntentRecord) -> Result<()> {
        PersistedArguments::check(&r.arguments)?;
        let parent = r.parent.as_deref().unwrap_or_default();
        let conflict = self.transact("FULL", |tx| {
            let args = params![
                parent,
                r.key,
                r.capability,
                r.authority,
                r.epoch,
                r.payload_digest,
                r.schema,
                r.arguments,
                r.state.as_str(),
                r.created_ms,
                r.sent_ms,
                r.expires_ms,
                r.operation,
                r.detail,
            ];
            let inserted = tx.execute(
                &format!("INSERT OR IGNORE INTO intents ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"),
                args,
            )?;
            if inserted > 0 {
                return Ok(None);
            }
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT capability, payload_digest FROM intents WHERE parent = ?1 AND key = ?2",
                    params![parent, r.key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((capability, digest)) = existing else {
                return Ok(None);
            };
            if capability != r.capability || digest != r.payload_digest {
                return Ok(Some(capability));
            }
            tx.execute(
                "UPDATE intents SET capability = ?3, authority = ?4, epoch = ?5, payload_digest = ?6, schema_digest = ?7, arguments = ?8, state = ?9, created_ms = ?10, sent_ms = ?11, expires_ms = ?12, operation = ?13, detail = ?14 WHERE parent = ?1 AND key = ?2",
                args,
            )?;
            Ok(None)
        })?;
        if let Some(capability) = conflict {
            return Err(CoreError::KeyReused {
                key: r.key.clone(),
                capability,
            });
        }
        Ok(())
    }

    pub fn get(&self, parent: Option<&str>, key: &str) -> Result<Option<IntentRecord>> {
        self.reader
            .query_row(
                &format!("SELECT {COLUMNS} FROM intents WHERE parent = ?1 AND key = ?2"),
                params![parent.unwrap_or_default(), key],
                row,
            )
            .optional()
            .map_err(|e| sqlite_error(&self.path, e))
    }

    /// Every Intent, oldest first.
    pub fn all(&self) -> Result<Vec<IntentRecord>> {
        let mut statement = self
            .reader
            .prepare(&format!(
                "SELECT {COLUMNS} FROM intents ORDER BY created_ms, rowid"
            ))
            .map_err(|e| sqlite_error(&self.path, e))?;
        let rows = statement
            .query_map([], row)
            .map_err(|e| sqlite_error(&self.path, e))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| sqlite_error(&self.path, e))?;
        Ok(rows)
    }

    /// Every Intent in state, oldest first.
    pub fn in_state(&self, state: IntentState) -> Result<Vec<IntentRecord>> {
        Ok(self
            .all()?
            .into_iter()
            .filter(|r| r.state == state)
            .collect())
    }

    pub fn set_state(
        &mut self,
        parent: Option<&str>,
        key: &str,
        state: IntentState,
        operation: Option<&str>,
        detail: Option<&str>,
    ) -> Result<()> {
        let changed = self.transact("FULL", |tx| {
            tx.execute(
                "UPDATE intents SET state = ?3, operation = COALESCE(?4, operation), detail = ?5 WHERE parent = ?1 AND key = ?2",
                params![parent.unwrap_or_default(), key, state.as_str(), operation, detail],
            )
        })?;
        if changed == 0 {
            return Err(CoreError::UnknownIntent {
                key: key.to_string(),
            });
        }
        Ok(())
    }

    pub fn delete_draft(&mut self, key: &str) -> Result<bool> {
        let deleted = self.transact("FULL", |tx| {
            tx.execute(
                "DELETE FROM intents WHERE parent = '' AND key = ?1 AND state = 'draft'",
                params![key],
            )
        })?;
        Ok(deleted > 0)
    }

    /// Caches a View page. A cache survives a killed app, not power loss.
    ///
    /// A continuation is keyed by the log position its first page was read at, so a newer first page
    /// makes every earlier continuation unreachable. They go with it: a client that polls a View
    /// longer than one page would otherwise keep every version of its later pages for ever.
    pub fn cache_view(
        &mut self,
        name: &str,
        page: &str,
        cursor: Option<&str>,
        fold: Option<&str>,
        body: &str,
        now: i64,
    ) -> Result<()> {
        self.transact("NORMAL", |tx| {
            if page.is_empty() {
                tx.execute(
                    "DELETE FROM views WHERE name = ?1 AND page <> ''",
                    params![name],
                )?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO views (name, page, cursor, fold, body, fetched_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![name, page, cursor, fold, body, now],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn cached_view(&self, name: &str, page: &str) -> Result<Option<CachedView>> {
        self.reader
            .query_row(
                "SELECT body, fetched_ms FROM views WHERE name = ?1 AND page = ?2",
                params![name, page],
                |r| {
                    Ok(CachedView {
                        body: r.get(0)?,
                        fetched_ms: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| sqlite_error(&self.path, e))
    }

    /// Drops a View's cached pages, when its fold Generation changed.
    pub fn forget_view(&mut self, name: &str) -> Result<()> {
        self.transact("NORMAL", |tx| {
            tx.execute("DELETE FROM views WHERE name = ?1", params![name])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn cached_fold(&self, name: &str) -> Result<Option<String>> {
        self.reader
            .query_row(
                "SELECT fold FROM views WHERE name = ?1 AND page = '' AND fold IS NOT NULL",
                params![name],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| sqlite_error(&self.path, e))
    }

    /// Remembers the daemon negotiated on a socket: a cache, at `synchronous=NORMAL`.
    pub fn put_daemon(&mut self, socket: &str, d: &DaemonInfo) -> Result<()> {
        self.transact("NORMAL", |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO daemon (socket, id, epoch, contract, build, api_min, api_max, negotiated_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![socket, d.id, d.epoch, d.contract, d.build, d.api_min, d.api_max, d.negotiated_ms],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn daemon(&self, socket: &str) -> Result<Option<DaemonInfo>> {
        self.reader
            .query_row(
                "SELECT id, epoch, contract, build, api_min, api_max, negotiated_ms FROM daemon WHERE socket = ?1",
                params![socket],
                |r| {
                    Ok(DaemonInfo {
                        id: r.get(0)?,
                        epoch: r.get(1)?,
                        contract: r.get(2)?,
                        build: r.get(3)?,
                        api_min: r.get(4)?,
                        api_max: r.get(5)?,
                        negotiated_ms: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| sqlite_error(&self.path, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("client.db")).unwrap();
        (dir, store)
    }

    fn record(key: &str, state: IntentState) -> IntentRecord {
        IntentRecord {
            key: key.into(),
            parent: None,
            capability: "machine.start.v1".into(),
            authority: "dmn_A".into(),
            epoch: Some(1),
            payload_digest: "sha256:x".into(),
            schema: "sha256:s".into(),
            arguments: "{}".into(),
            state,
            operation: None,
            created_ms: 1,
            sent_ms: None,
            expires_ms: None,
            detail: None,
        }
    }

    #[test]
    fn intents_survive_reopening_and_drafts_stay_drafts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.put(&record("a", IntentState::Sent)).unwrap();
            store.put(&record("d", IntentState::Draft)).unwrap();
            store
                .set_state(None, "a", IntentState::Accepted, Some("op_1"), None)
                .unwrap();
        }
        let mut store = Store::open(&path).unwrap();
        let a = store.get(None, "a").unwrap().unwrap();
        assert_eq!(
            (a.state, a.operation.as_deref()),
            (IntentState::Accepted, Some("op_1"))
        );
        assert_eq!(store.in_state(IntentState::Draft).unwrap().len(), 1);
        assert!(store.delete_draft("d").unwrap());
        assert!(
            !store.delete_draft("a").unwrap(),
            "only a draft is discarded"
        );
    }

    #[test]
    fn the_view_cache_keeps_pages_and_forgets_a_view() {
        let (_dir, mut store) = temp();
        store
            .cache_view(
                "machines",
                "",
                Some("c1"),
                Some("sha256:f"),
                "{\"rows\":[]}",
                10,
            )
            .unwrap();
        store
            .cache_view(
                "machines",
                "c1+1",
                Some("c1"),
                Some("sha256:f"),
                "{\"rows\":[1]}",
                11,
            )
            .unwrap();
        assert_eq!(
            store
                .cached_view("machines", "")
                .unwrap()
                .unwrap()
                .fetched_ms,
            10
        );
        assert_eq!(
            store.cached_fold("machines").unwrap().as_deref(),
            Some("sha256:f")
        );
        store.forget_view("machines").unwrap();
        assert!(store.cached_view("machines", "c1+1").unwrap().is_none());
    }

    #[test]
    fn polling_a_long_view_keeps_only_its_latest_pages() {
        let (_dir, mut store) = temp();
        for position in 0..50 {
            let cursor = format!("c{position}");
            for page in ["", &format!("{cursor}+1"), &format!("{cursor}+2")] {
                store
                    .cache_view("providers", page, Some(&cursor), None, "{}", position)
                    .unwrap();
            }
        }
        let kept: i64 = store
            .reader
            .query_row("SELECT COUNT(*) FROM views", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, 3);
        assert!(store.cached_view("providers", "c49+2").unwrap().is_some());
    }

    #[test]
    fn an_overgrown_store_sheds_its_cache_and_keeps_its_intents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.put(&record("a", IntentState::Sent)).unwrap();
            store.put(&record("d", IntentState::Draft)).unwrap();
            let body = "x".repeat(4096);
            for n in 0..200 {
                store
                    .cache_view("machines", &format!("p{n}"), None, None, &body, n)
                    .unwrap();
            }
        }
        let before = std::fs::metadata(&path).unwrap().len();
        let was = sw_store::Store::rebuild_without(&path, &CATALOGUE, &["views"], 1024).unwrap();
        assert_eq!(was, Some(before));
        assert!(std::fs::metadata(&path).unwrap().len() < before / 4);
        assert!(!dir.path().join("client.db-wal").exists());

        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.get(None, "a").unwrap().unwrap().state,
            IntentState::Sent
        );
        assert_eq!(
            store.get(None, "d").unwrap().unwrap().state,
            IntentState::Draft
        );
        assert!(store.cached_view("machines", "p1").unwrap().is_none());
    }

    #[test]
    fn concurrent_handles_share_the_store_without_locking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.db");
        let mut first = Store::open(&path).unwrap();
        let mut second = Store::open(&path).unwrap();
        first.put(&record("a", IntentState::Sent)).unwrap();
        assert_eq!(
            second.get(None, "a").unwrap().unwrap().state,
            IntentState::Sent
        );
        second.put(&record("b", IntentState::Sent)).unwrap();
        assert_eq!(
            first.get(None, "b").unwrap().unwrap().state,
            IntentState::Sent
        );

        let handles: Vec<Store> = (0..4).map(|_| Store::open(&path).unwrap()).collect();
        std::thread::scope(|scope| {
            for (worker, mut store) in handles.into_iter().enumerate() {
                scope.spawn(move || {
                    for n in 0..10 {
                        let key = format!("worker-{worker}-{n}");
                        store.put(&record(&key, IntentState::Sent)).unwrap();
                        assert!(store.get(None, &key).unwrap().is_some());
                    }
                });
            }
        });
        let check = Store::open(&path).unwrap();
        assert_eq!(check.all().unwrap().len(), 42);
    }

    #[test]
    fn concurrent_put_with_same_key_and_different_payloads_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.db");
        let mut first = Store::open(&path).unwrap();
        let mut second = Store::open(&path).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let mut one = record("same", IntentState::Sent);
        one.payload_digest = "sha256:one".into();
        let mut two = record("same", IntentState::Sent);
        two.payload_digest = "sha256:two".into();
        let results = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                first.put(&one)
            });
            let b = scope.spawn(|| {
                barrier.wait();
                second.put(&two)
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        let winner = match results {
            (Ok(()), Err(CoreError::KeyReused { key, .. })) if key == "same" => "sha256:one",
            (Err(CoreError::KeyReused { key, .. }), Ok(())) if key == "same" => "sha256:two",
            other => panic!("expected exactly one key conflict, got {other:?}"),
        };
        let stored = Store::open(&path)
            .unwrap()
            .get(None, "same")
            .unwrap()
            .unwrap();
        assert_eq!(stored.payload_digest, winner);
    }

    #[test]
    fn unknown_rows_are_refused() {
        let (_dir, mut store) = temp();
        assert!(matches!(
            store.set_state(None, "nope", IntentState::Accepted, None, None),
            Err(CoreError::UnknownIntent { .. })
        ));
    }

    #[test]
    fn a_store_an_older_core_wrote_is_renamed_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.db");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE IF NOT EXISTS intents (key TEXT PRIMARY KEY) STRICT;")
            .unwrap();
        let mut store = Store::open(&path).unwrap();
        store.put(&record("a", IntentState::Sent)).unwrap();
        let aside = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".unreadable-")
            })
            .count();
        assert_eq!(aside, 1);
    }

    #[test]
    fn dropping_store_checkpoints_and_removes_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.put(&record("a", IntentState::Sent)).unwrap();
        }
        let wal = dir.path().join("client.db-wal");
        assert!(
            !wal.exists(),
            "closing the client store must checkpoint and remove the WAL file"
        );
    }

    #[test]
    fn persisted_arguments_rejects_oversize_and_roundtrips_within_limit() {
        let exact = "a".repeat(PersistedArguments::MAX);
        let ok = PersistedArguments::new(exact.clone()).expect("exact limit allowed");
        assert_eq!(ok.as_str(), exact);
        assert_eq!(ok.as_ref(), exact.as_str());
        assert_eq!(&*ok, exact.as_str());
        assert_eq!(ok.to_string(), exact);

        let over = "a".repeat(PersistedArguments::MAX + 1);
        let err = PersistedArguments::new(over.clone()).expect_err("oversize rejected");
        assert_eq!(
            err,
            OversizeArguments {
                bytes: PersistedArguments::MAX + 1,
                max: PersistedArguments::MAX,
            }
        );

        let json = serde_json::to_string(&ok).expect("serialize");
        let back: PersistedArguments = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, ok);

        let over_json = serde_json::to_string(&over).expect("serialize over");
        assert!(serde_json::from_str::<PersistedArguments>(&over_json).is_err());
    }

    #[test]
    fn store_put_rejects_oversize_arguments() {
        let (_dir, mut store) = temp();
        let mut r = record("big", IntentState::Sent);
        r.arguments = format!("{{\"b\":\"{}\"}}", "x".repeat(PersistedArguments::MAX));
        let err = store.put(&r).expect_err("oversize must fail before write");
        assert!(
            matches!(&err, CoreError::Invalid { detail } if detail.contains("exceeding")),
            "unexpected error: {err:?}"
        );
        assert!(store.get(None, "big").unwrap().is_none());
    }
}
