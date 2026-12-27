//! `swd.seat-grants.db`: the target-local seat access grants, single-use pairing tokens and
//! the emergency lockdown flag, in their own SQLite file (`0600`, WAL, `synchronous=FULL`
//! transactions through `sw_store`), never replicated over federation.
//!
//! Every authorization reads the table as it is now, so a revocation refuses the very next
//! request. A grant used within its sliding lease renews it (Locked Decision 1), so a
//! `standing_unattended` controller connects with no click on the host.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use rusqlite::{OptionalExtension, params};
use sw_kernel::{Code, EffectError};
use sw_store::{Catalogue, RecordType, Store, StoreError};
use sw_transport::seat_wire::SeatCapabilities;
use tokio::sync::Notify;

use super::seat_model::{ANY_SEAT, PrincipalKind, SW_SEAT_STORE, SeatAccessGrant};
use crate::serve::devices_agent::{ViewedScreenLink, fail};

#[path = "seat_store_grants.rs"]
mod grants;
#[path = "seat_store_requests.rs"]
mod requests;
#[path = "seat_store_screens.rs"]
mod screens;

pub(crate) use grants::PairTerms;
use grants::has_active_grant_in;
pub(crate) use requests::{ACCESS_REQUEST_DEFAULT_TTL_S, AccessRequestOutcome, SeatAccessRequest};
#[cfg(test)]
pub(crate) use requests::{
    MAX_PENDING_ACCESS_REQUESTS, MAX_PENDING_ACCESS_REQUESTS_PER_PEER, SW_SEAT_ACCESS_REQUEST_LIMIT,
};

fn screen_cleanup_key(link: &ViewedScreenLink) -> String {
    format!(
        "screen-cleanup:{}:{}/{}",
        link.daemon.len(),
        link.daemon,
        link.session_id
    )
}

const SEAT_GRANTS: RecordType = RecordType {
    name: "seat_grants",
    ddl: "CREATE TABLE seat_grants (
    grant_id TEXT PRIMARY KEY,
    principal_kind TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    principal_spki_b64 TEXT,
    label TEXT NOT NULL,
    target_seat TEXT NOT NULL,
    capabilities TEXT NOT NULL,
    presence TEXT NOT NULL,
    context_kind TEXT NOT NULL,
    created_at_unix_s INTEGER NOT NULL,
    last_authenticated_unix_s INTEGER NOT NULL,
    inactivity_ttl_s INTEGER NOT NULL,
    hard_expires_at_unix_s INTEGER,
    revoked_at_unix_s INTEGER
) STRICT;
CREATE INDEX seat_grants_principal ON seat_grants (principal_kind, principal_id);",
    body_schema: None,
};

const SEAT_PAIR_TOKENS: RecordType = RecordType {
    name: "seat_pair_tokens",
    ddl: "CREATE TABLE seat_pair_tokens (
    token_hash TEXT PRIMARY KEY,
    target_seat TEXT NOT NULL,
    capabilities TEXT NOT NULL,
    presence TEXT NOT NULL,
    context_kind TEXT NOT NULL,
    created_at_unix_s INTEGER NOT NULL,
    expires_at_unix_s INTEGER NOT NULL,
    consumed_at_unix_s INTEGER
) STRICT;",
    body_schema: None,
};

const SEAT_STATE: RecordType = RecordType {
    name: "seat_state",
    ddl: "CREATE TABLE seat_state (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;",
    body_schema: None,
};

/// The seat grants store's catalogue.
pub(crate) const CATALOGUE: Catalogue =
    Catalogue::new(&[SEAT_GRANTS, SEAT_PAIR_TOKENS, SEAT_STATE]);

const COLUMNS: &str = "grant_id, principal_kind, principal_id, principal_spki_b64, label, target_seat, capabilities, presence, context_kind, created_at_unix_s, last_authenticated_unix_s, inactivity_ttl_s, hard_expires_at_unix_s, revoked_at_unix_s";
const LOCKED_DOWN: &str = "locked_down";
const LEGACY_IMPORTED: &str = "legacy_device_grants_imported";

/// The seat grants store; with no file it holds nothing and admits no one (fail closed).
pub(crate) struct SeatGrantStore {
    store: Option<Mutex<Store>>,
    path: PathBuf,
    locked_down: AtomicBool,
    hosted_count: AtomicUsize,
    hosted_unknown: AtomicBool,
    host_recovery_notify: Notify,
}

impl std::fmt::Debug for SeatGrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeatGrantStore")
            .field("path", &self.path)
            .field("open", &self.store.is_some())
            .finish_non_exhaustive()
    }
}

fn store_error(e: impl std::fmt::Display) -> EffectError {
    fail(
        Code::Failed,
        SW_SEAT_STORE,
        format!("the seat grants store: {e}"),
    )
}

fn corrupt(column: &str, e: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        format!("{column}: {e}").into(),
    )
}

/// Owner-only permissions on the store and its sidecars.
fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let p = PathBuf::from(p);
        if p.exists()
            && let Err(error) = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
        {
            tracing::warn!(%error, path = %p.display(), "seat grants: could not restrict permissions");
        }
    }
}

impl SeatGrantStore {
    /// Opens `path`, importing `legacy_grants` (`device_grants.json`) once as daemon grants so
    /// an existing explicit grant keeps working. A store that cannot open admits no one.
    pub(crate) fn open(path: &Path, legacy_grants: &Path, now: i64) -> Self {
        let store = match Store::open_with_cache(path, &CATALOGUE, 256, 256) {
            Ok((mut store, _)) => match requests::ensure_tables(&mut store) {
                Ok(()) => Some(Mutex::new(store)),
                Err(error) => {
                    tracing::error!(%error, path = %path.display(), "seat grants: could not initialize auxiliary seat tables; every seat access is refused");
                    None
                }
            },
            Err(error) => {
                tracing::error!(%error, path = %path.display(), "seat grants: the store does not open; every seat access is refused");
                None
            }
        };
        restrict(path);
        let this = Self {
            store,
            path: path.to_path_buf(),
            locked_down: AtomicBool::new(false),
            hosted_count: AtomicUsize::new(0),
            hosted_unknown: AtomicBool::new(true),
            host_recovery_notify: Notify::new(),
        };
        // Initialise lockdown through the writer so a reader-open hiccup can never fail open.
        let locked = match this.with(|tx| {
            tx.query_row(
                "SELECT value FROM seat_state WHERE key = ?1",
                [LOCKED_DOWN],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(store_error)
        }) {
            Ok(Some(v)) => v == "1",
            Ok(None) => false,
            Err(error) => {
                tracing::error!(error = %error.message, "seat grants: could not read lockdown state on open; failing closed");
                true
            }
        };
        this.locked_down.store(locked, Ordering::SeqCst);
        if let Err(error) = this.import_legacy(legacy_grants, now) {
            tracing::warn!(error = %error.message, "seat grants: device_grants.json was not imported");
        }
        if let Err(error) = this.upgrade_cleanups(now) {
            tracing::warn!(error = %error.message, "seat.screen: cleanup upgrade failed");
        }
        // Populate hosted_count (or keep hosted_unknown = true on read failure, fail-closed).
        if let Err(error) = this.hosted() {
            tracing::warn!(error = %error.message, "seat.screen: could not inspect hosted sessions on open");
        }
        restrict(path);
        this
    }

    fn set_hosted_count(&self, count: usize) {
        self.hosted_count.store(count, Ordering::SeqCst);
        self.hosted_unknown.store(false, Ordering::SeqCst);
    }

    pub(crate) fn has_hosted(&self) -> bool {
        self.store.is_none()
            || self.hosted_unknown.load(Ordering::SeqCst)
            || self.hosted_count.load(Ordering::SeqCst) > 0
    }

    pub(crate) fn host_recovery_notify(&self) -> &Notify {
        &self.host_recovery_notify
    }

    fn with_post<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EffectError>,
        post: impl FnOnce(&Result<T, EffectError>),
    ) -> Result<T, EffectError> {
        let Some(store) = &self.store else {
            let err = Err(store_error("not open"));
            post(&err);
            return err;
        };
        let mut store = store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failure = None;
        let out = store.full(|tx| match f(tx) {
            Ok(out) => Ok(Some(out)),
            Err(e) => {
                failure = Some(e);
                Err(StoreError::Statement(rusqlite::Error::QueryReturnedNoRows))
            }
        });
        let result = match (out, failure) {
            (_, Some(refusal)) => Err(refusal),
            (Ok(Some(out)), None) => Ok(out),
            (Ok(None), None) => Err(store_error("no answer")),
            (Err(e), None) => Err(store_error(e)),
        };
        post(&result);
        result
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EffectError>,
    ) -> Result<T, EffectError> {
        self.with_post(f, |_| {})
    }

    fn with_reader_post<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, EffectError>,
        post: impl FnOnce(&Result<T, EffectError>),
    ) -> Result<T, EffectError> {
        let Some(store) = &self.store else {
            let err = Err(store_error("not open"));
            post(&err);
            return err;
        };
        let store = store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failure = None;
        let out = store.with_reader(|conn| match f(conn) {
            Ok(out) => Ok(Some(out)),
            Err(e) => {
                failure = Some(e);
                Err(StoreError::Statement(rusqlite::Error::QueryReturnedNoRows))
            }
        });
        let result = match (out, failure) {
            (_, Some(refusal)) => Err(refusal),
            (Ok(Some(out)), None) => Ok(out),
            (Ok(None), None) => Err(store_error("no answer")),
            (Err(e), None) => Err(store_error(e)),
        };
        post(&result);
        result
    }

    fn with_reader<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, EffectError>,
    ) -> Result<T, EffectError> {
        self.with_reader_post(f, |_| {})
    }

    fn state(&self, key: &str) -> Result<Option<String>, EffectError> {
        self.with_reader(|conn| {
            let mut stmt = conn
                .prepare_cached("SELECT value FROM seat_state WHERE key = ?1")
                .map_err(store_error)?;
            stmt.query_row([key], |r| r.get(0))
                .optional()
                .map_err(store_error)
        })
    }

    fn set_state(&self, key: &str, value: &str) -> Result<(), EffectError> {
        self.with(|tx| {
            tx.execute(
                "INSERT INTO seat_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map(drop)
            .map_err(store_error)
        })
    }

    fn import_legacy(&self, legacy: &Path, now: i64) -> Result<(), EffectError> {
        if self.state(LEGACY_IMPORTED)?.is_some() {
            return Ok(());
        }
        let daemons: Vec<String> = std::fs::read_to_string(legacy)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        for daemon in daemons.iter().map(|d| d.trim()).filter(|d| !d.is_empty()) {
            let grant = SeatAccessGrant {
                grant_id: super::seat_model::new_grant_id(),
                principal_kind: PrincipalKind::Daemon,
                principal_id: daemon.to_owned(),
                principal_spki_b64: None,
                label: "imported from device_grants.json".into(),
                target_seat: ANY_SEAT.into(),
                // View and input only: an implicit import never carries diagnostics_stress or
                // the clipboard; the operator grants those explicitly.
                capabilities: SeatCapabilities::VIEW_AND_INPUT,
                presence: "standing_unattended".into(),
                context_kind: "personal".into(),
                created_at_unix_s: now,
                last_authenticated_unix_s: now,
                inactivity_ttl_s: super::seat_model::PERSONAL_INACTIVITY_TTL_S,
                hard_expires_at_unix_s: None,
                revoked_at_unix_s: None,
            };
            let _ = self.upsert(grant)?;
        }
        self.set_state(LEGACY_IMPORTED, &now.to_string())
    }

    pub(crate) fn is_locked_down(&self) -> bool {
        self.locked_down.load(Ordering::SeqCst)
    }

    /// Persists the lockdown flag before answering.
    pub(crate) fn set_locked_down(&self, locked: bool) -> Result<(), EffectError> {
        self.with_post(
            |tx| {
                tx.execute(
                    "INSERT INTO seat_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![LOCKED_DOWN, if locked { "1" } else { "0" }],
                )
                .map(drop)
                .map_err(store_error)
            },
            |result| {
                if result.is_ok() {
                    self.locked_down.store(locked, Ordering::SeqCst);
                }
            },
        )?;
        if locked {
            self.host_recovery_notify.notify_one();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::seat_model::HOST_SEAT;
    use super::*;
    use crate::serve::devices_agent::HostedScreenLink;

    fn sample_host(session_id: &str, generation: u64) -> HostedScreenLink {
        HostedScreenLink {
            daemon: "dmn_viewer".into(),
            node: "node-viewer".into(),
            session_id: session_id.into(),
            viewer_node_id: "cc".into(),
            owner_client_device_id: None,
            controller_key_id: None,
            generation,
            pending: false,
            seat: Some("host".into()),
            allow_input: Some(true),
        }
    }

    fn sample_viewed(session_id: &str) -> ViewedScreenLink {
        ViewedScreenLink {
            daemon: "dmn_host".into(),
            node: "node-host".into(),
            session_id: session_id.into(),
            owner_client_device_id: None,
            agent_owned: true,
            generation: 1,
        }
    }

    fn sample_grant(now: i64) -> SeatAccessGrant {
        SeatAccessGrant {
            grant_id: "g_reader_test".into(),
            principal_kind: PrincipalKind::Device,
            principal_id: "p256:reader-test".into(),
            principal_spki_b64: Some("spki-b64".into()),
            label: "reader test".into(),
            target_seat: HOST_SEAT.into(),
            capabilities: SeatCapabilities::VIEW_AND_INPUT,
            presence: "standing_unattended".into(),
            context_kind: "personal".into(),
            created_at_unix_s: now,
            last_authenticated_unix_s: now,
            inactivity_ttl_s: super::super::seat_model::PERSONAL_INACTIVITY_TTL_S,
            hard_expires_at_unix_s: None,
            revoked_at_unix_s: None,
        }
    }

    #[test]
    fn read_only_queries_bypass_write_transactions_and_sqlite_writer_lock() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("swd.seat-grants.db");
        let legacy = dir.path().join("device_grants.json");
        let now = 1_700_000_000;
        let store = SeatGrantStore::open(&db_path, &legacy, now);

        let host = sample_host("screen-1", 1);
        let viewed = sample_viewed("screen-v1");
        store.save_hosted(&host).unwrap();
        let _ = store.record_cleanup(&viewed, now, None).unwrap();
        let _ = store.upsert(sample_grant(now)).unwrap();

        // Hold SQLite's single writer lock on a separate connection. Any SeatGrantStore
        // method that still used Store::full / BEGIN IMMEDIATE would block and fail BUSY.
        let writer = rusqlite::Connection::open(&db_path).unwrap();
        writer
            .busy_timeout(std::time::Duration::from_millis(50))
            .unwrap();
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap();

        assert_eq!(store.hosted().unwrap().len(), 1);
        assert!(store.cleanup_due(&viewed, now).unwrap());
        assert_eq!(store.pending_screen_cleanups().unwrap().len(), 1);
        assert!(store.has_screen_cleanup(&viewed.session_id).unwrap());
        assert_eq!(store.cleanup_status(now).unwrap().len(), 1);
        assert_eq!(store.list().unwrap().len(), 1);
        assert!(store.state(LOCKED_DOWN).unwrap().is_none());
        assert!(
            store
                .authorize(
                    PrincipalKind::Device,
                    "p256:reader-test",
                    HOST_SEAT,
                    now,
                    false
                )
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .has_any_active_device_grant("p256:reader-test", now)
                .unwrap()
        );
        assert_eq!(
            store.spki_for("p256:reader-test").as_deref(),
            Some("spki-b64")
        );

        writer.execute_batch("ROLLBACK;").unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn has_hosted_and_notify_track_lifecycle_and_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("swd.seat-grants.db");
        let legacy = dir.path().join("device_grants.json");
        let now = 1_700_000_000;

        // Closed store fails closed: has_hosted() is true and reads return errors.
        let closed = SeatGrantStore {
            store: None,
            path: db_path.clone(),
            locked_down: AtomicBool::new(false),
            hosted_count: AtomicUsize::new(0),
            hosted_unknown: AtomicBool::new(false),
            host_recovery_notify: Notify::new(),
        };
        assert!(closed.has_hosted());
        assert!(closed.hosted().is_err());
        assert!(closed.cleanup_due(&sample_viewed("x"), now).is_err());

        let store = SeatGrantStore::open(&db_path, &legacy, now);
        assert!(!store.has_hosted());
        assert_eq!(store.hosted_count.load(Ordering::SeqCst), 0);
        assert!(!store.hosted_unknown.load(Ordering::SeqCst));

        // save_hosted increments count and notifies.
        store.save_hosted(&sample_host("screen-a", 1)).unwrap();
        assert!(store.has_hosted());
        assert_eq!(store.hosted_count.load(Ordering::SeqCst), 1);
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            store.host_recovery_notify().notified(),
        )
        .await
        .expect("save_hosted notifies");

        // Replacing the same session_id keeps hosted_count exact (1, not 2).
        store.save_hosted(&sample_host("screen-a", 2)).unwrap();
        assert_eq!(store.hosted_count.load(Ordering::SeqCst), 1);
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            store.host_recovery_notify().notified(),
        )
        .await
        .expect("replace save_hosted notifies");

        // A second distinct session raises count to 2.
        store.save_hosted(&sample_host("screen-b", 3)).unwrap();
        assert_eq!(store.hosted_count.load(Ordering::SeqCst), 2);
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            store.host_recovery_notify().notified(),
        )
        .await
        .expect("second save_hosted notifies");

        // Clearing epoch 2 leaves 1; clearing epoch 3 leaves 0.
        store.clear_hosted(2).unwrap();
        assert!(store.has_hosted());
        assert_eq!(store.hosted_count.load(Ordering::SeqCst), 1);
        store.clear_hosted(3).unwrap();
        assert!(!store.has_hosted());
        assert_eq!(store.hosted_count.load(Ordering::SeqCst), 0);

        // set_locked_down(true) notifies; set_locked_down(false) does not spuriously notify.
        store.set_locked_down(true).unwrap();
        assert!(store.is_locked_down());
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            store.host_recovery_notify().notified(),
        )
        .await
        .expect("set_locked_down(true) notifies");

        store.set_locked_down(false).unwrap();
        assert!(!store.is_locked_down());
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(30),
                store.host_recovery_notify().notified(),
            )
            .await
            .is_err(),
            "set_locked_down(false) must not notify"
        );

        // hosted() self-heals hosted_unknown back to the exact committed count.
        store.hosted_unknown.store(true, Ordering::SeqCst);
        assert!(store.has_hosted());
        assert!(store.hosted().unwrap().is_empty());
        assert!(!store.hosted_unknown.load(Ordering::SeqCst));
        assert!(!store.has_hosted());

        // Malformed row does not falsely mark has_hosted true, and clear_unknown_host removes it.
        drop(store);
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO seat_state (key, value) VALUES ('hosted-screen:bad', '{')",
            [],
        )
        .unwrap();
        drop(conn);

        let reopened = SeatGrantStore::open(&db_path, &legacy, now);
        assert!(!reopened.has_hosted());
        assert_eq!(reopened.hosted_count.load(Ordering::SeqCst), 0);
        reopened.clear_unknown_host().unwrap();
        assert!(!reopened.has_hosted());
        assert_eq!(reopened.hosted_count.load(Ordering::SeqCst), 0);
    }
}
