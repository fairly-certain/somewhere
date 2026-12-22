//! Persistent pending seat access requests (`seat_access_requests`) and durable pending
//! `ClientDevices` enrolments (`seat_pending_enrolments`) in `swd.seat-grants.db`, never
//! replicated over federation.
//!
//! A federated peer may submit a pending request on behalf of a hardware controller, which
//! stays strictly pending until the local host owner explicitly approves it on the local
//! socket (`POST /v1/devices/seat/grant`) or dismisses it.

use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use sw_kernel::{Code, EffectError};
use sw_store::{Store, StoreError};

use super::super::seat_model::{HOST_SEAT, PrincipalKind};
use super::{SeatGrantStore, has_active_grant_in, store_error};
use crate::serve::devices_agent::fail;
use sw_transport::seat_wire::SeatCapabilities;

/// Parses persisted `capabilities` JSON, upgrading pre-mic/camera legacy interactive rows
/// (`{"view":true,"input":true}` without `"mic"`/`"camera"` keys) to `mic: true, camera: true`
/// while preserving explicit `false` flags and keeping view-only legacy grants `false`.
pub(super) fn parse_persisted_capabilities(
    raw: &str,
) -> Result<SeatCapabilities, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let has_mic = value.as_object().is_some_and(|m| m.contains_key("mic"));
    let has_camera = value.as_object().is_some_and(|m| m.contains_key("camera"));
    let mut caps: SeatCapabilities = serde_json::from_value(value)?;
    if caps.input {
        if !has_mic {
            caps.mic = true;
        }
        if !has_camera {
            caps.camera = true;
        }
    }
    Ok(caps)
}

/// Always persists explicit `mic` and `camera` booleans so explicit `false` is never mistaken
/// for a pre-upgrade legacy row omitting those keys.
pub(super) fn caps_json(caps: &SeatCapabilities) -> Result<String, EffectError> {
    serde_json::to_string(&serde_json::json!({
        "view": caps.view,
        "input": caps.input,
        "clipboard_read": caps.clipboard_read,
        "clipboard_write": caps.clipboard_write,
        "mic": caps.mic,
        "camera": caps.camera,
        "diagnostics_stress": caps.diagnostics_stress,
    }))
    .map_err(store_error)
}

/// Default pending access request lifetime: 24 hours.
pub(crate) const ACCESS_REQUEST_DEFAULT_TTL_S: i64 = 24 * 3600;
/// Maximum number of distinct unexpired pending access requests stored on one host.
pub(crate) const MAX_PENDING_ACCESS_REQUESTS: usize = 32;
/// Maximum number of pending access requests originating from a single peer daemon.
pub(crate) const MAX_PENDING_ACCESS_REQUESTS_PER_PEER: usize = 8;
/// Reason returned when the pending access request table is full.
pub(crate) const SW_SEAT_ACCESS_REQUEST_LIMIT: &str = "SW_SEAT_ACCESS_REQUEST_LIMIT";

const SEAT_ACCESS_REQUESTS_TABLE: &str = "seat_access_requests";
const SEAT_ACCESS_REQUESTS_DDL: &str = "CREATE TABLE IF NOT EXISTS seat_access_requests (
    controller_key_id TEXT PRIMARY KEY,
    controller_spki_b64 TEXT NOT NULL,
    label TEXT NOT NULL,
    requested_by_daemon TEXT NOT NULL,
    requested_by_label TEXT NOT NULL,
    requested_at_unix_s INTEGER NOT NULL,
    expires_at_unix_s INTEGER NOT NULL,
    controller_signed INTEGER NOT NULL DEFAULT 0
) STRICT;";

const SEAT_PENDING_ENROLMENTS_TABLE: &str = "seat_pending_enrolments";
const SEAT_PENDING_ENROLMENTS_DDL: &str = "CREATE TABLE IF NOT EXISTS seat_pending_enrolments (
    op_id TEXT PRIMARY KEY,
    device_key TEXT NOT NULL,
    device_id TEXT,
    created_at_unix_s INTEGER NOT NULL
) STRICT;";

const REQUEST_COLUMNS: &str = "controller_key_id, controller_spki_b64, label, requested_by_daemon, requested_by_label, requested_at_unix_s, expires_at_unix_s, controller_signed";

/// One pending seat access request waiting for local host approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SeatAccessRequest {
    pub(crate) controller_key_id: String,
    pub(crate) controller_spki_b64: String,
    pub(crate) label: String,
    pub(crate) requested_by_daemon: String,
    pub(crate) requested_by_label: String,
    pub(crate) requested_at_unix_s: i64,
    pub(crate) expires_at_unix_s: i64,
    pub(crate) controller_signed: bool,
    pub(crate) verification_code: String,
}

/// Outcome of atomically recording a pending access request only when ungranted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccessRequestOutcome {
    AlreadyGranted,
    Pending {
        expires_at_unix_s: i64,
        controller_signed: bool,
    },
}

/// One durable pending `ClientDevices` enrolment marker awaiting grant commit or cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingEnrolment {
    pub(crate) op_id: String,
    pub(crate) device_key: String,
    pub(crate) device_id: Option<String>,
    pub(crate) created_at_unix_s: i64,
}

fn read_request_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SeatAccessRequest> {
    let controller_spki_b64: String = row.get(1)?;
    let verification_code =
        sw_transport::seat_crypto::controller_short_code(&controller_spki_b64).unwrap_or_default();
    Ok(SeatAccessRequest {
        controller_key_id: row.get(0)?,
        controller_spki_b64,
        label: row.get(2)?,
        requested_by_daemon: row.get(3)?,
        requested_by_label: row.get(4)?,
        requested_at_unix_s: row.get(5)?,
        expires_at_unix_s: row.get(6)?,
        controller_signed: row.get::<_, i64>(7)? != 0,
        verification_code,
    })
}

fn read_pending_enrolment_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PendingEnrolment> {
    Ok(PendingEnrolment {
        op_id: row.get(0)?,
        device_key: row.get(1)?,
        device_id: row.get(2)?,
        created_at_unix_s: row.get(3)?,
    })
}

/// Ensures the additive `seat_access_requests` and `seat_pending_enrolments` auxiliary tables
/// exist without disturbing existing `swd.seat-grants.db` catalogues or grants.
pub(super) fn ensure_tables(store: &mut Store) -> Result<(), StoreError> {
    let req_created =
        store.ensure_auxiliary(SEAT_ACCESS_REQUESTS_TABLE, SEAT_ACCESS_REQUESTS_DDL, |_| {
            Ok(())
        })?;
    if !req_created {
        store.full(|tx| {
            let mut stmt = tx
                .prepare("PRAGMA table_info(seat_access_requests)")
                .map_err(StoreError::Statement)?;
            let cols = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(StoreError::Statement)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::Statement)?;
            drop(stmt);
            if !cols.iter().any(|c| c == "controller_signed") {
                tx.execute(
                    "ALTER TABLE seat_access_requests ADD COLUMN controller_signed INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(StoreError::Statement)?;
            }
            Ok(())
        })?;
    }
    let created = store.ensure_auxiliary(
        SEAT_PENDING_ENROLMENTS_TABLE,
        SEAT_PENDING_ENROLMENTS_DDL,
        |_| Ok(()),
    )?;
    if !created {
        // Upgrade any pre-op_id dev DB table cleanly in one transaction.
        store.full(|tx| {
            let mut stmt = tx
                .prepare("PRAGMA table_info(seat_pending_enrolments)")
                .map_err(StoreError::Statement)?;
            let cols = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(StoreError::Statement)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::Statement)?;
            drop(stmt);
            if !cols.iter().any(|c| c == "op_id") {
                tx.execute_batch(
                    "CREATE TABLE seat_pending_enrolments_v2 (
                         op_id TEXT PRIMARY KEY,
                         device_key TEXT NOT NULL,
                         device_id TEXT,
                         created_at_unix_s INTEGER NOT NULL
                     ) STRICT;
                     INSERT INTO seat_pending_enrolments_v2 (op_id, device_key, device_id, created_at_unix_s)
                     SELECT 'enr_legacy_' || device_key, device_key, device_id, created_at_unix_s
                     FROM seat_pending_enrolments;
                     DROP TABLE seat_pending_enrolments;
                     ALTER TABLE seat_pending_enrolments_v2 RENAME TO seat_pending_enrolments;",
                )
                .map_err(StoreError::Statement)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Removes a pending access request inside an existing SQLite transaction.
pub(super) fn delete_access_request_in(
    tx: &Transaction<'_>,
    controller_key_id: &str,
) -> Result<bool, EffectError> {
    let changed = tx
        .execute(
            "DELETE FROM seat_access_requests WHERE controller_key_id = ?1",
            [controller_key_id],
        )
        .map_err(store_error)?;
    Ok(changed > 0)
}

/// Removes a pending enrolment marker by its operation ID inside an existing SQLite transaction.
pub(super) fn delete_pending_enrolment_in(
    tx: &Transaction<'_>,
    op_id: &str,
) -> Result<bool, EffectError> {
    let changed = tx
        .execute(
            "DELETE FROM seat_pending_enrolments WHERE op_id = ?1",
            [op_id],
        )
        .map_err(store_error)?;
    Ok(changed > 0)
}

fn upsert_access_request_in(
    tx: &Transaction<'_>,
    req: SeatAccessRequest,
    now: i64,
) -> Result<SeatAccessRequest, EffectError> {
    tx.execute(
        "DELETE FROM seat_access_requests WHERE expires_at_unix_s < ?1",
        [now],
    )
    .map_err(store_error)?;
    let existing: Option<(String, i64)> = tx
        .query_row(
            "SELECT requested_by_daemon, controller_signed FROM seat_access_requests WHERE controller_key_id = ?1",
            [&req.controller_key_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(store_error)?;
    if let Some((_, existing_signed)) = &existing
        && *existing_signed != 0
        && !req.controller_signed
    {
        return tx
            .query_row(
                &format!("SELECT {REQUEST_COLUMNS} FROM seat_access_requests WHERE controller_key_id = ?1"),
                [&req.controller_key_id],
                read_request_row,
            )
            .map_err(store_error);
    }
    let existing_peer = existing.map(|(peer, _)| peer);
    if existing_peer.is_none() {
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM seat_access_requests", [], |r| {
                r.get(0)
            })
            .map_err(store_error)?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PENDING_ACCESS_REQUESTS {
            return Err(fail(
                Code::Failed,
                SW_SEAT_ACCESS_REQUEST_LIMIT,
                format!(
                    "pending seat access request limit ({MAX_PENDING_ACCESS_REQUESTS}) reached; approve or dismiss existing requests first"
                ),
            ));
        }
    }
    if existing_peer.as_deref() != Some(req.requested_by_daemon.as_str()) {
        let peer_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM seat_access_requests WHERE requested_by_daemon = ?1",
                [&req.requested_by_daemon],
                |r| r.get(0),
            )
            .map_err(store_error)?;
        if usize::try_from(peer_count).unwrap_or(usize::MAX) >= MAX_PENDING_ACCESS_REQUESTS_PER_PEER
        {
            return Err(fail(
                Code::Failed,
                SW_SEAT_ACCESS_REQUEST_LIMIT,
                format!(
                    "pending seat access request limit per peer ({MAX_PENDING_ACCESS_REQUESTS_PER_PEER}) reached for {}; approve or dismiss existing requests first",
                    req.requested_by_daemon
                ),
            ));
        }
    }
    tx.execute(
        &format!(
            "INSERT INTO seat_access_requests ({REQUEST_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(controller_key_id) DO UPDATE SET
               controller_spki_b64 = excluded.controller_spki_b64,
               label = excluded.label,
               requested_by_daemon = excluded.requested_by_daemon,
               requested_by_label = excluded.requested_by_label,
               requested_at_unix_s = excluded.requested_at_unix_s,
               expires_at_unix_s = excluded.expires_at_unix_s,
               controller_signed = excluded.controller_signed"
        ),
        params![
            req.controller_key_id,
            req.controller_spki_b64,
            req.label,
            req.requested_by_daemon,
            req.requested_by_label,
            req.requested_at_unix_s,
            req.expires_at_unix_s,
            i64::from(req.controller_signed),
        ],
    )
    .map_err(store_error)?;
    Ok(req)
}

impl SeatGrantStore {
    /// Atomically checks for an active `PrincipalKind::Device` grant covering `HOST_SEAT`
    /// and, if none exists, records or refreshes the pending access request in ONE SQLite
    /// transaction. Prevents a racing `seat_grant` approval from leaving a pending row behind.
    pub(crate) fn record_access_request_if_ungranted(
        &self,
        req: SeatAccessRequest,
        now: i64,
    ) -> Result<AccessRequestOutcome, EffectError> {
        self.with(|tx| {
            if has_active_grant_in(
                tx,
                PrincipalKind::Device,
                &req.controller_key_id,
                HOST_SEAT,
                now,
            )? {
                let _ = delete_access_request_in(tx, &req.controller_key_id)?;
                return Ok(AccessRequestOutcome::AlreadyGranted);
            }
            let saved = upsert_access_request_in(tx, req, now)?;
            Ok(AccessRequestOutcome::Pending {
                expires_at_unix_s: saved.expires_at_unix_s,
                controller_signed: saved.controller_signed,
            })
        })
    }

    /// Records or refreshes a pending seat access request after pruning expired rows.
    /// Rejects new distinct controllers once [`MAX_PENDING_ACCESS_REQUESTS`] unexpired
    /// requests are already pending.
    #[cfg(test)]
    pub(crate) fn upsert_access_request(
        &self,
        req: SeatAccessRequest,
        now: i64,
    ) -> Result<SeatAccessRequest, EffectError> {
        self.with(|tx| upsert_access_request_in(tx, req, now))
    }

    /// Lists unexpired pending seat access requests (newest first), pruning expired rows.
    pub(crate) fn list_access_requests(
        &self,
        now: i64,
    ) -> Result<Vec<SeatAccessRequest>, EffectError> {
        self.with(|tx| {
            tx.execute(
                "DELETE FROM seat_access_requests WHERE expires_at_unix_s < ?1",
                [now],
            )
            .map_err(store_error)?;
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT {REQUEST_COLUMNS} FROM seat_access_requests WHERE expires_at_unix_s >= ?1 ORDER BY requested_at_unix_s DESC, controller_key_id ASC"
                ))
                .map_err(store_error)?;
            let rows = stmt
                .query_map([now], read_request_row)
                .map_err(store_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
        })
    }

    /// Removes the pending access request for `controller_key_id`. Answers whether a row existed.
    pub(crate) fn dismiss_access_request(
        &self,
        controller_key_id: &str,
    ) -> Result<bool, EffectError> {
        self.with(|tx| delete_access_request_in(tx, controller_key_id))
    }

    /// Persists a durable pending-enrolment marker keyed by `op_id` before enrolling
    /// `device_key` in `ClientDevices`.
    pub(crate) fn record_pending_enrolment(
        &self,
        op_id: &str,
        device_key: &str,
        now: i64,
    ) -> Result<(), EffectError> {
        self.with(|tx| {
            tx.execute(
                "INSERT INTO seat_pending_enrolments (op_id, device_key, device_id, created_at_unix_s)
                 VALUES (?1, ?2, NULL, ?3)",
                params![op_id, device_key, now],
            )
            .map(drop)
            .map_err(store_error)
        })
    }

    /// Records the enrolled `device_id` on an existing pending-enrolment marker.
    pub(crate) fn set_pending_enrolment_device_id(
        &self,
        op_id: &str,
        device_id: &str,
    ) -> Result<(), EffectError> {
        self.with(|tx| {
            let changed = tx
                .execute(
                    "UPDATE seat_pending_enrolments SET device_id = ?2 WHERE op_id = ?1",
                    params![op_id, device_id],
                )
                .map_err(store_error)?;
            if changed != 1 {
                return Err(store_error(format!(
                    "pending enrolment marker {op_id} disappeared before recording {device_id}"
                )));
            }
            Ok(())
        })
    }

    /// Removes the pending-enrolment marker for `op_id`.
    pub(crate) fn delete_pending_enrolment(&self, op_id: &str) -> Result<bool, EffectError> {
        self.with(|tx| delete_pending_enrolment_in(tx, op_id))
    }

    /// Lists all pending-enrolment markers, oldest first.
    pub(crate) fn list_pending_enrolments(&self) -> Result<Vec<PendingEnrolment>, EffectError> {
        self.with(|tx| {
            let mut stmt = tx
                .prepare(
                    "SELECT op_id, device_key, device_id, created_at_unix_s FROM seat_pending_enrolments ORDER BY created_at_unix_s ASC, op_id ASC",
                )
                .map_err(store_error)?;
            let rows = stmt
                .query_map([], read_pending_enrolment_row)
                .map_err(store_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
        })
    }

    /// Fast check for whether any pending-enrolment reconciliation work exists.
    pub(crate) fn has_pending_enrolments(&self) -> Result<bool, EffectError> {
        self.with(|tx| {
            let hit: Option<i64> = tx
                .query_row("SELECT 1 FROM seat_pending_enrolments LIMIT 1", [], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(store_error)?;
            Ok(hit.is_some())
        })
    }

    /// Fast check for whether any pending-enrolment marker exists for `device_key`.
    pub(crate) fn has_pending_enrolments_for_key(
        &self,
        device_key: &str,
    ) -> Result<bool, EffectError> {
        self.with(|tx| {
            let hit: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM seat_pending_enrolments WHERE device_key = ?1 LIMIT 1",
                    [device_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_error)?;
            Ok(hit.is_some())
        })
    }
}
