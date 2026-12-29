//! Machine destruction reservations, staged cleanups, state retirements, and machine retirements.

use rusqlite::params;
use serde_json::Value;
use sw_machined_core::wire::{CleanupRecord, DestructionReservationRecord, MachineRetirement};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, encode_json, optional_row};

impl RegistryStore {
    /// Inserts or updates a `machine_destruction_reservations` record.
    pub fn upsert_destruction_reservation(
        &self,
        res: &DestructionReservationRecord,
    ) -> StoreResult<()> {
        let record = encode_json(res)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_destruction_reservations(id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    res.id,
                    res.machine.id,
                    res.actor_uid,
                    res.request_id,
                    res.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_destruction_reservations` record by ID.
    pub fn get_destruction_reservation(
        &self,
        id: &str,
    ) -> StoreResult<Option<DestructionReservationRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_destruction_reservations WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_process_retirements` record.
    pub fn upsert_process_retirement(
        &self,
        rec: &CleanupRecord,
        reservation_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(rec)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_process_retirements(id, reservation_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    rec.id,
                    reservation_id,
                    rec.machine_id,
                    rec.actor_uid,
                    rec.request_id,
                    rec.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_process_retirements` record for `machine_id`.
    pub fn get_process_retirement(&self, machine_id: &str) -> StoreResult<Option<CleanupRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_process_retirements WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_file_cleanups` record.
    pub fn upsert_file_cleanup(&self, rec: &CleanupRecord, retirement_id: &str) -> StoreResult<()> {
        let record = encode_json(rec)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_file_cleanups(id, retirement_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    rec.id,
                    retirement_id,
                    rec.machine_id,
                    rec.actor_uid,
                    rec.request_id,
                    rec.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_file_cleanups` record for `machine_id`.
    pub fn get_file_cleanup(&self, machine_id: &str) -> StoreResult<Option<CleanupRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_file_cleanups WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_network_cleanups` record.
    pub fn upsert_network_cleanup(
        &self,
        rec: &CleanupRecord,
        file_cleanup_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(rec)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_network_cleanups(id, file_cleanup_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    rec.id,
                    file_cleanup_id,
                    rec.machine_id,
                    rec.actor_uid,
                    rec.request_id,
                    rec.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_network_cleanups` record for `machine_id`.
    pub fn get_network_cleanup(&self, machine_id: &str) -> StoreResult<Option<CleanupRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_network_cleanups WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_storage_cleanups` record.
    pub fn upsert_storage_cleanup(
        &self,
        rec: &CleanupRecord,
        network_cleanup_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(rec)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_storage_cleanups(id, network_cleanup_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    rec.id,
                    network_cleanup_id,
                    rec.machine_id,
                    rec.actor_uid,
                    rec.request_id,
                    rec.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_storage_cleanups` record for `machine_id`.
    pub fn get_storage_cleanup(&self, machine_id: &str) -> StoreResult<Option<CleanupRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_storage_cleanups WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_account_cleanups` record.
    pub fn upsert_account_cleanup(
        &self,
        rec: &CleanupRecord,
        storage_cleanup_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(rec)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_account_cleanups(id, storage_cleanup_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    rec.id,
                    storage_cleanup_id,
                    rec.machine_id,
                    rec.actor_uid,
                    rec.request_id,
                    rec.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_account_cleanups` record for `machine_id`.
    pub fn get_account_cleanup(&self, machine_id: &str) -> StoreResult<Option<CleanupRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_account_cleanups WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_memory_cleanups` record.
    pub fn upsert_memory_cleanup(
        &self,
        rec: &CleanupRecord,
        retirement_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(rec)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_memory_cleanups(id, retirement_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    rec.id,
                    retirement_id,
                    rec.machine_id,
                    rec.actor_uid,
                    rec.request_id,
                    rec.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_memory_cleanups` record for `machine_id`.
    pub fn get_memory_cleanup(&self, machine_id: &str) -> StoreResult<Option<CleanupRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_memory_cleanups WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `machine_state_retirements` record.
    pub fn upsert_state_retirement(
        &self,
        reservation_id: &str,
        machine_id: &str,
        suspension_id: &str,
        stage: &str,
        record: &Value,
    ) -> StoreResult<()> {
        let bytes = encode_json(record)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_state_retirements(reservation_id, machine_id, suspension_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(reservation_id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![reservation_id, machine_id, suspension_id, stage, bytes],
            )?;
            Ok(())
        })
    }

    /// Reads one `machine_state_retirements` record for `machine_id`.
    pub fn get_state_retirement(&self, machine_id: &str) -> StoreResult<Option<Value>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_state_retirements WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts a `machine_retirements` record completing destruction.
    pub fn insert_machine_retirement(&self, retirement: &MachineRetirement) -> StoreResult<()> {
        let record = encode_json(retirement)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_retirements(id, account_cleanup_id, machine_id, actor_uid, request_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    retirement.id,
                    retirement.account_cleanup_id,
                    retirement.machine.id,
                    retirement.actor_uid,
                    retirement.request_id,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads a `machine_retirements` record for `machine_id`.
    pub fn get_machine_retirement(
        &self,
        machine_id: &str,
    ) -> StoreResult<Option<MachineRetirement>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM machine_retirements WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `machine_retirements` ordered by ID.
    pub fn list_machine_retirements(&self) -> StoreResult<Vec<MachineRetirement>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM machine_retirements ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Returns true if `machine_id` has a committed `machine_retirements` row.
    pub fn is_machine_retired(&self, machine_id: &str) -> StoreResult<bool> {
        self.with_reader(|conn| {
            let retired: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM machine_retirements WHERE machine_id=?1)",
                [machine_id],
                |r| r.get(0),
            )?;
            Ok(retired != 0)
        })
    }
}
