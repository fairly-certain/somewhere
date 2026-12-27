//! Seat access grant CRUD, authorization lookups, and single-use pairing tokens in
//! `swd.seat-grants.db`.

use rusqlite::{OptionalExtension, params};
use sha2::{Digest as _, Sha256};
use sw_kernel::{Code, EffectError};
use sw_transport::seat_crypto;
use sw_transport::seat_wire::SeatCapabilities;

use super::super::seat_model::{
    ANY_SEAT, HOST_SEAT, PrincipalKind, SW_SEAT_PAIR_TOKEN, SeatAccessGrant,
};
use super::requests::{
    caps_json, delete_access_request_in, delete_pending_enrolment_in, parse_persisted_capabilities,
};
use super::{COLUMNS, SeatGrantStore, corrupt, store_error};
use crate::serve::devices_agent::fail;

/// What a redeemed pairing token grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PairTerms {
    pub(crate) target_seat: String,
    pub(crate) capabilities: SeatCapabilities,
    pub(crate) presence: String,
    pub(crate) context_kind: String,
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
        super::super::seat_model::new_grant_id()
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
        let _ = delete_access_request_in(tx, &grant.principal_id)?;
    }
    if let Some(op_id) = clear_pending_op_id {
        let _ = delete_pending_enrolment_in(tx, op_id)?;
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

impl SeatGrantStore {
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
                    return Err(super::super::seat_model::args("name grant_id or principal_id"));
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
                    let _ = delete_access_request_in(tx, &grant.principal_id)?;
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
