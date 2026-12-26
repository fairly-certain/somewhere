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
use sha2::{Digest as _, Sha256};
use sw_kernel::{Code, EffectError};
use sw_store::{Catalogue, RecordType, Store, StoreError};
use sw_transport::seat_crypto;
use sw_transport::seat_wire::SeatCapabilities;
use tokio::sync::Notify;

use super::seat_model::{
    ANY_SEAT, HOST_SEAT, PrincipalKind, SW_SEAT_PAIR_TOKEN, SW_SEAT_STORE, SeatAccessGrant,
};
use crate::serve::devices_agent::{ViewedScreenLink, fail};

#[path = "seat_store_requests.rs"]
mod requests;
#[path = "seat_store_screens.rs"]
mod screens;

pub(crate) use requests::{ACCESS_REQUEST_DEFAULT_TTL_S, AccessRequestOutcome, SeatAccessRequest};
#[cfg(test)]
pub(crate) use requests::{
    MAX_PENDING_ACCESS_REQUESTS, MAX_PENDING_ACCESS_REQUESTS_PER_PEER, SW_SEAT_ACCESS_REQUEST_LIMIT,
};
use requests::{caps_json, parse_persisted_capabilities};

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

/// What a redeemed pairing token grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PairTerms {
    pub(crate) target_seat: String,
    pub(crate) capabilities: SeatCapabilities,
    pub(crate) presence: String,
    pub(crate) context_kind: String,
}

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

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SeatAccessGrant> {
    let kind: String = row.get(1)?;
    let caps: String = row.get(6)?;
    Ok(SeatAccessGrant {
        grant_id: row.get(0)?,
        principal_kind: PrincipalKind::parse(&kind)
            .map_err(|e| corrupt("principal_kind", e.message))?,
        principal_id: row.get(2)?,
        principal_spki_b64: row.get(3)?,
        label: row.get(4)?,
        target_seat: row.get(5)?,
        capabilities: parse_persisted_capabilities(&caps)
            .map_err(|e| corrupt("capabilities", e))?,
        presence: row.get(7)?,
        context_kind: row.get(8)?,
        created_at_unix_s: row.get(9)?,
        last_authenticated_unix_s: row.get(10)?,
        inactivity_ttl_s: row.get(11)?,
        hard_expires_at_unix_s: row.get(12)?,
        revoked_at_unix_s: row.get(13)?,
    })
}

fn token_hash(token: &str) -> String {
    seat_crypto::hex(&Sha256::digest(
        token.trim().to_ascii_lowercase().as_bytes(),
    ))
}

fn insert_fresh_grant(
    tx: &rusqlite::Transaction<'_>,
    grant: &SeatAccessGrant,
    caps: &str,
) -> Result<String, EffectError> {
    let collides: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM seat_grants WHERE grant_id = ?1",
            [&grant.grant_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(store_error)?;
    let grant_id = if collides.is_some() {
        super::seat_model::new_grant_id()
    } else {
        grant.grant_id.clone()
    };
    tx.execute(
        &format!(
            "INSERT INTO seat_grants ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL)"
        ),
        params![
            grant_id,
            grant.principal_kind.as_str(),
            grant.principal_id,
            grant.principal_spki_b64,
            grant.label,
            grant.target_seat,
            caps,
            grant.presence,
            grant.context_kind,
            grant.created_at_unix_s,
            grant.last_authenticated_unix_s,
            grant.inactivity_ttl_s,
            grant.hard_expires_at_unix_s,
        ],
    )
    .map_err(store_error)?;
    Ok(grant_id)
}

/// [`SeatGrantStore::upsert`] inside a transaction already open.
///
/// Updates an existing unrevoked grant for `(principal_kind, principal_id, target_seat)` in place,
/// preserving its stored `principal_spki_b64` when the incoming update passes `None`. Never
/// updates a revoked row: if no unrevoked row exists (or the row was revoked concurrently),
/// inserts a fresh active row with a new `grant_id`. For `PrincipalKind::Device` grants covering
/// `HOST_SEAT`, atomically clears any pending `seat_access_requests` row; when
/// `clear_pending_op_id` is `Some(op_id)`, atomically deletes that exact `seat_pending_enrolments`
/// marker in the same transaction, then re-reads and returns the persisted row.
fn upsert_in(
    tx: &rusqlite::Transaction<'_>,
    grant: SeatAccessGrant,
    clear_pending_op_id: Option<&str>,
) -> Result<SeatAccessGrant, EffectError> {
    let caps = caps_json(&grant.capabilities)?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT grant_id FROM seat_grants WHERE principal_kind = ?1 AND principal_id = ?2 AND target_seat = ?3 AND revoked_at_unix_s IS NULL",
            params![
                grant.principal_kind.as_str(),
                grant.principal_id,
                grant.target_seat
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(store_error)?;
    let persisted_id = if let Some(existing_id) = existing {
        let changed = tx
            .execute(
                "UPDATE seat_grants
                 SET principal_spki_b64 = COALESCE(?2, principal_spki_b64),
                     label = ?3,
                     capabilities = ?4,
                     presence = ?5,
                     context_kind = ?6,
                     last_authenticated_unix_s = ?7,
                     inactivity_ttl_s = ?8,
                     hard_expires_at_unix_s = ?9
                 WHERE grant_id = ?1 AND revoked_at_unix_s IS NULL",
                params![
                    existing_id,
                    grant.principal_spki_b64,
                    grant.label,
                    caps,
                    grant.presence,
                    grant.context_kind,
                    grant.last_authenticated_unix_s,
                    grant.inactivity_ttl_s,
                    grant.hard_expires_at_unix_s,
                ],
            )
            .map_err(store_error)?;
        if changed == 1 {
            existing_id
        } else {
            insert_fresh_grant(tx, &grant, &caps)?
        }
    } else {
        insert_fresh_grant(tx, &grant, &caps)?
    };
    if grant.principal_kind == PrincipalKind::Device && grant.covers(HOST_SEAT) {
        let _ = requests::delete_access_request_in(tx, &grant.principal_id)?;
    }
    if let Some(op_id) = clear_pending_op_id {
        let _ = requests::delete_pending_enrolment_in(tx, op_id)?;
    }
    tx.query_row(
        &format!("SELECT {COLUMNS} FROM seat_grants WHERE grant_id = ?1"),
        [&persisted_id],
        read_row,
    )
    .map_err(store_error)
}

fn select_active_grant(
    conn: &rusqlite::Connection,
    kind: PrincipalKind,
    principal_id: &str,
    seat: &str,
    now: i64,
) -> Result<Option<SeatAccessGrant>, EffectError> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM seat_grants WHERE principal_kind = ?1 AND principal_id = ?2 AND revoked_at_unix_s IS NULL"
        ))
        .map_err(store_error)?;
    let mut grants = stmt
        .query_map(params![kind.as_str(), principal_id], read_row)
        .map_err(store_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(store_error)?;
    grants.retain(|g| g.is_active(now) && g.covers(seat));
    grants.sort_by_key(|g| g.target_seat == ANY_SEAT);
    Ok(grants.into_iter().next())
}

/// Whether `principal_id` holds an active grant covering `seat` at `now` within `tx`.
pub(super) fn has_active_grant_in(
    tx: &rusqlite::Transaction<'_>,
    kind: PrincipalKind,
    principal_id: &str,
    seat: &str,
    now: i64,
) -> Result<bool, EffectError> {
    let mut stmt = tx
        .prepare(&format!(
            "SELECT {COLUMNS} FROM seat_grants WHERE principal_kind = ?1 AND principal_id = ?2 AND revoked_at_unix_s IS NULL"
        ))
        .map_err(store_error)?;
    let grants = stmt
        .query_map(params![kind.as_str(), principal_id], read_row)
        .map_err(store_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(store_error)?;
    Ok(grants.iter().any(|g| g.is_active(now) && g.covers(seat)))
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

    /// Every grant, revoked ones included, newest first.
    pub(crate) fn list(&self) -> Result<Vec<SeatAccessGrant>, EffectError> {
        self.with_reader(|conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {COLUMNS} FROM seat_grants ORDER BY created_at_unix_s DESC, grant_id"
                ))
                .map_err(store_error)?;
            let rows = stmt.query_map([], read_row).map_err(store_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
        })
    }

    /// Inserts `grant`, or updates the principal's unrevoked grant for the same seat in place.
    pub(crate) fn upsert(&self, grant: SeatAccessGrant) -> Result<SeatAccessGrant, EffectError> {
        self.upsert_grant_clearing_pending_op(grant, None)
    }

    /// Inserts or updates `grant` and atomically clears `clear_pending_op_id` from
    /// `seat_pending_enrolments` in the same SQLite transaction.
    pub(crate) fn upsert_grant_clearing_pending_op(
        &self,
        grant: SeatAccessGrant,
        clear_pending_op_id: Option<&str>,
    ) -> Result<SeatAccessGrant, EffectError> {
        self.with(|tx| upsert_in(tx, grant, clear_pending_op_id))
    }

    /// Revokes one grant by ID, or every unrevoked grant of a principal; answers those revoked.
    /// Atomically removes any pending `seat_access_requests` for revoked `device` grants
    /// covering `HOST_SEAT`.
    pub(crate) fn revoke(
        &self,
        grant_id: Option<&str>,
        principal_id: Option<&str>,
        now: i64,
    ) -> Result<Vec<SeatAccessGrant>, EffectError> {
        self.with(|tx| {
            let (clause, value) = match (grant_id, principal_id) {
                (Some(id), _) => ("grant_id = ?1", id),
                (None, Some(p)) => ("principal_id = ?1", p),
                (None, None) => {
                    return Err(super::seat_model::args("name grant_id or principal_id"));
                }
            };
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM seat_grants WHERE {clause} AND revoked_at_unix_s IS NULL"
                ))
                .map_err(store_error)?;
            let hits = stmt
                .query_map([value], read_row)
                .map_err(store_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(store_error)?;
            tx.execute(
                &format!("UPDATE seat_grants SET revoked_at_unix_s = ?2 WHERE {clause} AND revoked_at_unix_s IS NULL"),
                params![value, now],
            )
            .map_err(store_error)?;
            for grant in &hits {
                if grant.principal_kind == PrincipalKind::Device && grant.covers(HOST_SEAT) {
                    let _ = requests::delete_access_request_in(tx, &grant.principal_id)?;
                }
            }
            Ok(hits
                .into_iter()
                .map(|mut g| {
                    g.revoked_at_unix_s = Some(now);
                    g
                })
                .collect())
        })
    }

    /// Revokes every unrevoked `standing_unattended` grant (lockdown): clearing the lockdown
    /// later never resurrects unattended access. Answers how many it revoked.
    pub(crate) fn revoke_unattended(&self, now: i64) -> Result<usize, EffectError> {
        self.with(|tx| {
            tx.execute(
                "UPDATE seat_grants SET revoked_at_unix_s = ?1 WHERE presence = 'standing_unattended' AND revoked_at_unix_s IS NULL",
                [now],
            )
            .map_err(store_error)
        })
    }

    /// The principal's active grant covering `seat` (an exact seat before `*`), renewed to
    /// `now` when `renew`; `None` when it holds none.
    pub(crate) fn authorize(
        &self,
        kind: PrincipalKind,
        principal_id: &str,
        seat: &str,
        now: i64,
        renew: bool,
    ) -> Result<Option<SeatAccessGrant>, EffectError> {
        if !renew {
            return self
                .with_reader(|conn| select_active_grant(conn, kind, principal_id, seat, now));
        }
        self.with(|tx| {
            let Some(mut grant) = select_active_grant(tx, kind, principal_id, seat, now)? else {
                return Ok(None);
            };
            if now > grant.last_authenticated_unix_s {
                tx.execute(
                    "UPDATE seat_grants SET last_authenticated_unix_s = ?2 WHERE grant_id = ?1",
                    params![grant.grant_id, now],
                )
                .map_err(store_error)?;
                grant.last_authenticated_unix_s = now;
            }
            Ok(Some(grant))
        })
    }

    /// Whether `principal_id` holds ANY active `PrincipalKind::Device` grant across any seat
    /// at `now`.
    pub(crate) fn has_any_active_device_grant(
        &self,
        principal_id: &str,
        now: i64,
    ) -> Result<bool, EffectError> {
        self.with_reader(|conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {COLUMNS} FROM seat_grants WHERE principal_kind = ?1 AND principal_id = ?2 AND revoked_at_unix_s IS NULL"
                ))
                .map_err(store_error)?;
            let grants = stmt
                .query_map(params![PrincipalKind::Device.as_str(), principal_id], read_row)
                .map_err(store_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(store_error)?;
            Ok(grants.iter().any(|g| g.is_active(now)))
        })
    }

    /// The SPKI recorded for the device `key_id` on any unrevoked grant.
    pub(crate) fn spki_for(&self, key_id: &str) -> Option<String> {
        self.with_reader(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT principal_spki_b64 FROM seat_grants WHERE principal_kind = 'device' AND principal_id = ?1 AND principal_spki_b64 IS NOT NULL AND revoked_at_unix_s IS NULL LIMIT 1",
                )
                .map_err(store_error)?;
            stmt.query_row([key_id], |r| r.get(0))
                .optional()
                .map_err(store_error)
        })
        .ok()
        .flatten()
    }

    /// Records a single-use pairing token by its SHA-256 only.
    pub(crate) fn add_pair_token(
        &self,
        token: &str,
        terms: &PairTerms,
        now: i64,
        expires_at: i64,
    ) -> Result<(), EffectError> {
        let caps = caps_json(&terms.capabilities)?;
        self.with(|tx| {
            tx.execute("DELETE FROM seat_pair_tokens WHERE expires_at_unix_s < ?1", [now])
                .map_err(store_error)?;
            tx.execute(
                "INSERT INTO seat_pair_tokens (token_hash, target_seat, capabilities, presence, context_kind, created_at_unix_s, expires_at_unix_s) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![token_hash(token), terms.target_seat, caps, terms.presence, terms.context_kind, now, expires_at],
            )
            .map(drop)
            .map_err(store_error)
        })
    }

    /// Consumes `token` and inserts the grant `make` builds from its terms, atomically: a
    /// token redeems once, and a grant that fails to write leaves the token unspent.
    pub(crate) fn redeem_pair_token(
        &self,
        token: &str,
        now: i64,
        make: impl FnOnce(PairTerms) -> SeatAccessGrant,
    ) -> Result<SeatAccessGrant, EffectError> {
        let hash = token_hash(token);
        let refused = || {
            fail(
                Code::DecisionDenied,
                SW_SEAT_PAIR_TOKEN,
                "the pairing token is unknown, expired or already redeemed",
            )
        };
        let grant = self.with(|tx| {
            let row = tx
                .query_row(
                    "SELECT target_seat, capabilities, presence, context_kind FROM seat_pair_tokens WHERE token_hash = ?1 AND consumed_at_unix_s IS NULL AND expires_at_unix_s >= ?2",
                    params![hash, now],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
                )
                .optional()
                .map_err(store_error)?
                .ok_or_else(refused)?;
            let changed = tx
                .execute(
                    "UPDATE seat_pair_tokens SET consumed_at_unix_s = ?2 WHERE token_hash = ?1 AND consumed_at_unix_s IS NULL",
                    params![hash, now],
                )
                .map_err(store_error)?;
            if changed != 1 {
                return Err(refused());
            }
            let terms = PairTerms {
                target_seat: row.0,
                capabilities: parse_persisted_capabilities(&row.1).map_err(store_error)?,
                presence: row.2,
                context_kind: row.3,
            };
            upsert_in(tx, make(terms), None)
        })?;
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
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
