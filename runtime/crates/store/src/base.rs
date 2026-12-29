//! Builder storage, seal reservations/preparations/captures, and base generation candidates.

use rusqlite::params;
use serde_json::Value;
use sw_machined_core::wire::{
    BaseGenerationRecord, BuilderSealCaptureRecord, BuilderSealPreparationRecord,
    BuilderSealReservationRecord, BuilderStorageRecord, StorageLayoutMemberRecord,
};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, encode_json, optional_row};

impl RegistryStore {
    /// Inserts or updates a `builder_storage` record and inserts its members.
    pub fn upsert_builder_storage(
        &self,
        builder: &BuilderStorageRecord,
        layout_id: &str,
        request_sha: &str,
        members: &[StorageLayoutMemberRecord],
    ) -> StoreResult<()> {
        let record = encode_json(builder)?;
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE builder_storage SET stage=?1, record=?2 WHERE id=?3",
                params![builder.stage, record, builder.id],
            )?;
            if updated == 0 {
                tx.execute(
                    "INSERT INTO builder_storage(id, machine_id, store_id, layout_id, actor_uid, request_id, request_sha, stage, record) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        builder.id,
                        builder.machine.id,
                        builder.store_id,
                        layout_id,
                        builder.actor_uid,
                        builder.request_id,
                        request_sha,
                        builder.stage,
                        record,
                    ],
                )?;
            }
            for m in members {
                tx.execute(
                    "INSERT INTO builder_storage_members(builder_id, position, volume_id, volume_key, capacity_bytes, filesystem_uuid) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(builder_id, position) DO NOTHING",
                    params![
                        builder.id,
                        m.position,
                        m.volume_id,
                        m.volume_key,
                        m.capacity_bytes,
                        m.filesystem_uuid,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Reads one `builder_storage` record by ID.
    pub fn get_builder_storage(&self, id: &str) -> StoreResult<Option<BuilderStorageRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM builder_storage WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Reads `builder_storage` members ordered by `position`.
    pub fn list_builder_storage_members(
        &self,
        builder_id: &str,
    ) -> StoreResult<Vec<StorageLayoutMemberRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT position, volume_id, volume_key, capacity_bytes, filesystem_uuid \
                 FROM builder_storage_members WHERE builder_id=?1 ORDER BY position",
            )?;
            let rows = stmt.query_map([builder_id], |r| {
                Ok(StorageLayoutMemberRecord {
                    position: r.get(0)?,
                    volume_id: r.get(1)?,
                    volume_key: r.get(2)?,
                    capacity_bytes: r.get(3)?,
                    filesystem_uuid: r.get(4)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `builder_seal_reservations` record.
    pub fn upsert_builder_seal_reservation(
        &self,
        res: &BuilderSealReservationRecord,
    ) -> StoreResult<()> {
        let record = encode_json(res)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO builder_seal_reservations(id, machine_id, root_id, attempt_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    res.id,
                    res.machine.id,
                    res.root.id,
                    res.attempt_id,
                    res.actor_uid,
                    res.request_id,
                    res.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Inserts a `builder_seal_storage` record binding a seal reservation to a builder layout.
    pub fn insert_builder_seal_storage(
        &self,
        reservation_id: &str,
        builder_id: &str,
        layout_id: &str,
        record: &Value,
    ) -> StoreResult<()> {
        let bytes = encode_json(record)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO builder_seal_storage(reservation_id, builder_id, layout_id, record) \
                 VALUES(?1, ?2, ?3, ?4)",
                params![reservation_id, builder_id, layout_id, bytes],
            )?;
            Ok(())
        })
    }

    /// Inserts or updates a `builder_seal_preparations` record.
    pub fn upsert_builder_seal_preparation(
        &self,
        prep: &BuilderSealPreparationRecord,
    ) -> StoreResult<()> {
        let record = encode_json(prep)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO builder_seal_preparations(reservation_id, stage, record) \
                 VALUES(?1, ?2, ?3) \
                 ON CONFLICT(reservation_id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![prep.reservation_id, prep.stage, record],
            )?;
            Ok(())
        })
    }

    /// Inserts or updates a `builder_seal_captures` record.
    ///
    /// Uses UPDATE-then-INSERT so SQLite `BEFORE INSERT` triggers do not reject
    /// state transitions of an existing capture after its disk generation becomes `ready`.
    pub fn upsert_builder_seal_capture(
        &self,
        capture: &BuilderSealCaptureRecord,
        disk_generation_id: Option<&str>,
    ) -> StoreResult<()> {
        let record = encode_json(capture)?;
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE builder_seal_captures SET stage=?1, record=?2 WHERE reservation_id=?3",
                params![capture.stage, record, capture.reservation_id],
            )?;
            if updated == 0 {
                tx.execute(
                    "INSERT INTO builder_seal_captures(reservation_id, checkpoint_id, disk_generation_id, stage, record) \
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![
                        capture.reservation_id,
                        capture.checkpoint_id,
                        disk_generation_id,
                        capture.stage,
                        record,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Reads one `builder_seal_captures` record by `reservation_id`.
    pub fn get_builder_seal_capture(
        &self,
        reservation_id: &str,
    ) -> StoreResult<Option<BuilderSealCaptureRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM builder_seal_captures WHERE reservation_id=?1",
                [reservation_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts a `base_generations` candidate record.
    pub fn insert_base_generation(&self, generation: &BaseGenerationRecord) -> StoreResult<()> {
        let record = encode_json(generation)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO base_generations(id, capture_id, checkpoint_id, disk_generation_id, actor_uid, request_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    generation.id,
                    generation.capture_id,
                    generation.checkpoint_id,
                    generation.disk_generation_id,
                    generation.actor_uid,
                    generation.request_id,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `base_generations` record by ID.
    pub fn get_base_generation(&self, id: &str) -> StoreResult<Option<BaseGenerationRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM base_generations WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `base_generations` ordered by ID.
    pub fn list_base_generations(&self) -> StoreResult<Vec<BaseGenerationRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM base_generations ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }
}
