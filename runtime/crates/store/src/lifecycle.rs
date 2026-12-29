//! Launch attempts, paged launch history cursor, suspensions, memory captures, and resumes.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_machined_core::protocol::MAX_MESSAGE_SIZE;
use sw_machined_core::wire::{LaunchAttempt, LaunchPage, ResumeRecord, SuspensionRecord};

use crate::db::RegistryStore;
use crate::error::{StoreError, StoreResult, decode_json, encode_json, is_hex_id, optional_row};

/// Default page size for `GET /v1/launches/page` (`launchHistoryPageItems` in Go).
pub const LAUNCH_HISTORY_PAGE_ITEMS: usize = 64;

const LAUNCH_HISTORY_ENVELOPE_BYTES: usize = 512;

/// Extra relational foreign-key columns attached to `launch_attempts`.
#[derive(Debug, Clone, Default)]
pub struct LaunchBindings {
    pub root_id: Option<String>,
    pub network_lease_id: Option<String>,
    pub storage_layout_id: Option<String>,
    pub storage_layout_sha256: Option<String>,
}

/// Cursor payload for `GET /v1/launches/page`, matching Go `launchHistoryCursor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchHistoryCursor {
    pub after: String,
    pub through: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine: String,
}

/// Encodes a [`LaunchHistoryCursor`] as unpadded base64url JSON.
pub fn encode_launch_history_cursor(cursor: &LaunchHistoryCursor) -> StoreResult<String> {
    let raw = serde_json::to_vec(cursor)?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

/// Decodes and validates a base64url [`LaunchHistoryCursor`].
pub fn decode_launch_history_cursor(value: &str) -> StoreResult<LaunchHistoryCursor> {
    if value.is_empty() {
        return Ok(LaunchHistoryCursor::default());
    }
    if value.len() > 256 {
        return Err(StoreError::invalid(
            "invalid-launch-history-cursor",
            "launch-history cursor exceeds 256 bytes",
        ));
    }
    let raw = URL_SAFE_NO_PAD.decode(value).map_err(|_| {
        StoreError::invalid(
            "invalid-launch-history-cursor",
            "launch-history cursor is not valid base64url",
        )
    })?;
    let cursor: LaunchHistoryCursor = serde_json::from_slice(&raw).map_err(|_| {
        StoreError::invalid(
            "invalid-launch-history-cursor",
            "launch-history cursor JSON is invalid",
        )
    })?;
    if !is_hex_id(&cursor.after)
        || cursor.through <= 0
        || (!cursor.machine.is_empty() && !is_hex_id(&cursor.machine))
    {
        return Err(StoreError::invalid(
            "invalid-launch-history-cursor",
            "launch-history cursor fields are invalid",
        ));
    }
    Ok(cursor)
}

impl RegistryStore {
    /// Creates a `launch_attempts` row idempotently on `(actor_uid, request_id)`.
    /// Returns `(attempt, already_present)`.
    pub fn create_launch_attempt(
        &self,
        attempt: &LaunchAttempt,
        bindings: &LaunchBindings,
    ) -> StoreResult<(LaunchAttempt, bool)> {
        let record = encode_json(attempt)?;
        self.with_write_tx(|tx| {
            let existing: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT record FROM launch_attempts WHERE actor_uid=?1 AND request_id=?2",
                    params![attempt.actor_uid, attempt.request_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(raw) = existing {
                let prev: LaunchAttempt = decode_json(&raw)?;
                if prev.machine_id != attempt.machine_id {
                    return Err(StoreError::conflict(
                        "launch-request-conflict",
                        "request_id already used for another machine",
                    ));
                }
                return Ok((prev, true));
            }
            tx.execute(
                "INSERT INTO launch_attempts(id, machine_id, root_id, actor_uid, request_id, stage, record, \
                 network_lease_id, storage_layout_id, storage_layout_sha256) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    attempt.id,
                    attempt.machine_id,
                    bindings.root_id,
                    attempt.actor_uid,
                    attempt.request_id,
                    attempt.stage,
                    record,
                    bindings.network_lease_id,
                    bindings.storage_layout_id,
                    bindings.storage_layout_sha256,
                ],
            )?;
            Ok((attempt.clone(), false))
        })
    }

    /// Updates a `launch_attempts` row's stage, record, and optional bindings.
    pub fn update_launch_attempt(
        &self,
        attempt: &LaunchAttempt,
        bindings: Option<&LaunchBindings>,
    ) -> StoreResult<bool> {
        let record = encode_json(attempt)?;
        self.with_write_tx(|tx| {
            let updated = if let Some(b) = bindings {
                tx.execute(
                    "UPDATE launch_attempts SET stage=?1, record=?2, root_id=?3, network_lease_id=?4, \
                     storage_layout_id=?5, storage_layout_sha256=?6 WHERE id=?7",
                    params![
                        attempt.stage,
                        record,
                        b.root_id,
                        b.network_lease_id,
                        b.storage_layout_id,
                        b.storage_layout_sha256,
                        attempt.id,
                    ],
                )?
            } else {
                tx.execute(
                    "UPDATE launch_attempts SET stage=?1, record=?2 WHERE id=?3",
                    params![attempt.stage, record, attempt.id],
                )?
            };
            Ok(updated > 0)
        })
    }

    /// Fetches one `launch_attempts` record by ID.
    pub fn get_launch_attempt(&self, id: &str) -> StoreResult<Option<LaunchAttempt>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM launch_attempts WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Fetches one `launch_attempts` record by `(actor_uid, request_id)`.
    pub fn get_launch_attempt_by_request(
        &self,
        actor_uid: u32,
        request_id: &str,
    ) -> StoreResult<Option<LaunchAttempt>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM launch_attempts WHERE actor_uid=?1 AND request_id=?2",
                params![actor_uid, request_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `launch_attempts` ordered by ID.
    pub fn list_launches(&self, machine_id: Option<&str>) -> StoreResult<Vec<LaunchAttempt>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            if let Some(mid) = machine_id {
                let mut stmt = conn.prepare_cached(
                    "SELECT record FROM launch_attempts WHERE machine_id=?1 ORDER BY id",
                )?;
                let rows = stmt.query_map([mid], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            } else {
                let mut stmt =
                    conn.prepare_cached("SELECT record FROM launch_attempts ORDER BY id")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            }
            Ok(out)
        })
    }

    /// Lists all non-terminal (`stage NOT IN ('stopped','exited','failed')`) launches.
    pub fn list_unfinished_launches(&self) -> StoreResult<Vec<LaunchAttempt>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT record FROM launch_attempts \
                 WHERE stage NOT IN ('stopped','exited','failed') ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Returns the most recently inserted launch attempt for `machine_id`.
    pub fn latest_launch_for_machine(
        &self,
        machine_id: &str,
    ) -> StoreResult<Option<LaunchAttempt>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM launch_attempts WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Reads one fenced page of launch history matching Go `readLaunchHistory`.
    pub fn launches_page(
        &self,
        cursor_value: &str,
        machine_filter: Option<&str>,
        maximum: usize,
    ) -> StoreResult<LaunchPage> {
        let machine = machine_filter.unwrap_or("");
        if !machine.is_empty() && !is_hex_id(machine) {
            return Err(StoreError::invalid(
                "invalid-launch-history-machine",
                "machine must be one 32-character lowercase hexadecimal machine ID",
            ));
        }
        let mut cursor = decode_launch_history_cursor(cursor_value)?;
        if !cursor_value.is_empty() && cursor.machine != machine {
            return Err(StoreError::invalid(
                "invalid-launch-history-cursor",
                "launch-history cursor belongs to a different machine filter",
            ));
        }
        self.with_read_tx(|tx| {
            if cursor_value.is_empty() {
                let mut max_stmt =
                    tx.prepare_cached("SELECT COALESCE(MAX(rowid), 0) FROM launch_attempts")?;
                cursor.through = max_stmt.query_row([], |r| r.get(0))?;
            }
            let limit: i64 = if maximum > 0 {
                i64::try_from(maximum.saturating_add(1)).unwrap_or(-1)
            } else {
                -1
            };
            let mut stmt = tx.prepare_cached(
                "SELECT record FROM launch_attempts \
                 WHERE rowid<=?1 AND id>?2 AND (?3='' OR machine_id=?3) \
                 ORDER BY id LIMIT ?4",
            )?;
            let rows = stmt
                .query_map(params![cursor.through, cursor.after, machine, limit], |r| {
                    r.get::<_, Vec<u8>>(0)
                })?;
            let mut attempts: Vec<LaunchAttempt> = Vec::new();
            let mut next = None;
            let mut used = LAUNCH_HISTORY_ENVELOPE_BYTES;
            for row in rows {
                let raw = row?;
                let attempt: LaunchAttempt = decode_json(&raw)?;
                if (maximum > 0 && attempts.len() == maximum)
                    || raw.len().saturating_add(used).saturating_add(1) > MAX_MESSAGE_SIZE
                {
                    if attempts.is_empty() {
                        return Err(StoreError::invalid(
                            "launch-history-record-too-large",
                            "one launch record exceeds the bounded history response",
                        ));
                    }
                    let last_id = attempts[attempts.len() - 1].id.clone();
                    next = Some(encode_launch_history_cursor(&LaunchHistoryCursor {
                        after: last_id,
                        through: cursor.through,
                        machine: machine.to_owned(),
                    })?);
                    break;
                }
                used = used.saturating_add(raw.len()).saturating_add(1);
                attempts.push(attempt);
            }
            Ok(LaunchPage {
                attempts,
                through: cursor.through,
                next,
            })
        })
    }

    /// Inserts or updates a `machine_suspensions` record and optional allocation state.
    pub fn upsert_suspension(
        &self,
        suspension: &SuspensionRecord,
        allocation_state: Option<&str>,
    ) -> StoreResult<()> {
        let record = encode_json(suspension)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_suspensions(id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    suspension.id,
                    suspension.machine.id,
                    suspension.actor_uid,
                    suspension.request_id,
                    suspension.stage,
                    record,
                ],
            )?;
            if let Some(state) = allocation_state {
                tx.execute(
                    "INSERT INTO machine_suspension_allocations(machine_id, suspension_id, state) \
                     VALUES(?1, ?2, ?3) \
                     ON CONFLICT(machine_id) DO UPDATE SET suspension_id=excluded.suspension_id, state=excluded.state",
                    params![suspension.machine.id, suspension.id, state],
                )?;
            }
            Ok(())
        })
    }

    /// Fetches a `machine_suspensions` record by ID.
    pub fn get_suspension(&self, id: &str) -> StoreResult<Option<SuspensionRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_suspensions WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `memory_captures` row.
    pub fn upsert_memory_capture(
        &self,
        id: &str,
        suspension_id: &str,
        machine_id: &str,
        stage: &str,
        record: &Value,
    ) -> StoreResult<()> {
        let bytes = encode_json(record)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO memory_captures(id, suspension_id, machine_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![id, suspension_id, machine_id, stage, bytes],
            )?;
            Ok(())
        })
    }

    /// Reads one `memory_captures` record by ID.
    pub fn get_memory_capture(&self, id: &str) -> StoreResult<Option<Value>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM memory_captures WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts a `saved_generations` record pairing a checkpoint or disk generation with a memory capture.
    pub fn insert_saved_generation(
        &self,
        id: &str,
        machine_id: &str,
        checkpoint_id: Option<&str>,
        disk_generation_id: Option<&str>,
        capture_id: &str,
        record: &Value,
    ) -> StoreResult<()> {
        let bytes = encode_json(record)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO saved_generations(id, machine_id, checkpoint_id, disk_generation_id, capture_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, machine_id, checkpoint_id, disk_generation_id, capture_id, bytes],
            )?;
            Ok(())
        })
    }

    /// Reads one `saved_generations` record by ID.
    pub fn get_saved_generation(&self, id: &str) -> StoreResult<Option<Value>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM saved_generations WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_resumes` record.
    pub fn upsert_resume(&self, resume: &ResumeRecord) -> StoreResult<()> {
        let record = encode_json(resume)?;
        let clock_req = i64::from(resume.clock_required);
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_resumes(id, machine_id, generation_id, attempt_id, actor_uid, request_id, stage, record, clock_required) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record, clock_required=excluded.clock_required",
                params![
                    resume.id,
                    resume.machine_id,
                    resume.generation_id,
                    resume.attempt_id,
                    resume.actor_uid,
                    resume.request_id,
                    resume.stage,
                    record,
                    clock_req,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_resumes` record by ID.
    pub fn get_resume(&self, id: &str) -> StoreResult<Option<ResumeRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_resumes WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Stores a `machine_resume_authorities` entry.
    pub fn put_resume_authority(
        &self,
        generation_id: &str,
        resume_id: &str,
        attempt_id: &str,
        process: &Value,
    ) -> StoreResult<()> {
        let bytes = encode_json(process)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_resume_authorities(generation_id, resume_id, attempt_id, process) \
                 VALUES(?1, ?2, ?3, ?4)",
                params![generation_id, resume_id, attempt_id, bytes],
            )?;
            Ok(())
        })
    }

    /// Reads a `machine_resume_authorities` process value by `generation_id`.
    pub fn get_resume_authority(&self, generation_id: &str) -> StoreResult<Option<Value>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT process FROM machine_resume_authorities WHERE generation_id=?1",
                [generation_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }
}
