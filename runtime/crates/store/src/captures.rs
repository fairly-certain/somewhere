//! Machine captures and in-place capture restores (`machine_captures`, `capture_restores`).

use rusqlite::params;
use sw_machined_core::wire::{CaptureRestore, MachineCapture};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, encode_json, optional_row};

impl RegistryStore {
    /// Inserts or updates a `machine_captures` record.
    pub fn upsert_machine_capture(&self, capture: &MachineCapture) -> StoreResult<()> {
        let record = encode_json(capture)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_captures(id, machine_id, actor_uid, request_id, name, generation_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(id) DO UPDATE SET generation_id=excluded.generation_id, stage=excluded.stage, record=excluded.record",
                params![
                    capture.id,
                    capture.machine_id,
                    capture.actor_uid,
                    capture.request_id,
                    capture.name,
                    capture.generation_id,
                    capture.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_captures` record by ID.
    pub fn get_machine_capture(&self, id: &str) -> StoreResult<Option<MachineCapture>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_captures WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Fetches a `machine_captures` record by `(actor_uid, request_id)`.
    pub fn get_machine_capture_by_request(
        &self,
        actor_uid: u32,
        request_id: &str,
    ) -> StoreResult<Option<MachineCapture>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_captures WHERE actor_uid=?1 AND request_id=?2",
                params![actor_uid, request_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists `machine_captures`, optionally filtered by `actor_uid` or `machine_id`.
    pub fn list_machine_captures(
        &self,
        actor_uid: Option<u32>,
        machine_id: Option<&str>,
    ) -> StoreResult<Vec<MachineCapture>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            match (actor_uid, machine_id) {
                (Some(uid), Some(mid)) => {
                    let mut stmt = conn.prepare(
                        "SELECT record FROM machine_captures WHERE actor_uid=?1 AND machine_id=?2 ORDER BY rowid",
                    )?;
                    let rows = stmt.query_map(params![uid, mid], |r| r.get::<_, Vec<u8>>(0))?;
                    for row in rows {
                        out.push(decode_json(&row?)?);
                    }
                }
                (Some(uid), None) => {
                    let mut stmt = conn.prepare(
                        "SELECT record FROM machine_captures WHERE actor_uid=?1 ORDER BY rowid",
                    )?;
                    let rows = stmt.query_map([uid], |r| r.get::<_, Vec<u8>>(0))?;
                    for row in rows {
                        out.push(decode_json(&row?)?);
                    }
                }
                (None, Some(mid)) => {
                    let mut stmt = conn.prepare(
                        "SELECT record FROM machine_captures WHERE machine_id=?1 ORDER BY rowid",
                    )?;
                    let rows = stmt.query_map([mid], |r| r.get::<_, Vec<u8>>(0))?;
                    for row in rows {
                        out.push(decode_json(&row?)?);
                    }
                }
                (None, None) => {
                    let mut stmt =
                        conn.prepare("SELECT record FROM machine_captures ORDER BY rowid")?;
                    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                    for row in rows {
                        out.push(decode_json(&row?)?);
                    }
                }
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `capture_restores` record.
    pub fn upsert_capture_restore(&self, restore: &CaptureRestore) -> StoreResult<()> {
        let record = encode_json(restore)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO capture_restores(id, capture_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    restore.id,
                    restore.capture_id,
                    restore.machine_id,
                    restore.actor_uid,
                    restore.request_id,
                    restore.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `capture_restores` record by ID.
    pub fn get_capture_restore(&self, id: &str) -> StoreResult<Option<CaptureRestore>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM capture_restores WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists `capture_restores`, optionally filtered by `actor_uid`.
    pub fn list_capture_restores(
        &self,
        actor_uid: Option<u32>,
    ) -> StoreResult<Vec<CaptureRestore>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            if let Some(uid) = actor_uid {
                let mut stmt = conn.prepare(
                    "SELECT record FROM capture_restores WHERE actor_uid=?1 ORDER BY rowid",
                )?;
                let rows = stmt.query_map([uid], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            } else {
                let mut stmt =
                    conn.prepare("SELECT record FROM capture_restores ORDER BY rowid")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            }
            Ok(out)
        })
    }
}
