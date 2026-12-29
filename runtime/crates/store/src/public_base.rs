//! Public base builds, files, runs, pins, and public base data records.

use rusqlite::params;
use sw_machined_core::wire::{PublicBaseBuildRecord, PublicBaseDataRecord};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, encode_json, optional_row};

/// One file row in `public_base_build_files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBaseBuildFileRow {
    pub build_id: String,
    pub position: i32,
    pub name: String,
    pub sha256: String,
    pub bytes: i64,
    pub attempt_id: Option<String>,
    pub guest_boot_id: Option<String>,
    pub checked_at: Option<String>,
}

impl RegistryStore {
    /// Inserts or updates a `public_base_builds` record.
    pub fn upsert_public_base_build(
        &self,
        build: &PublicBaseBuildRecord,
        machine_id: &str,
        inputs_sha256: &str,
    ) -> StoreResult<()> {
        let record = encode_json(build)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO public_base_builds(id, builder_id, machine_id, layout_id, actor_uid, request_id, inputs_sha256, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    build.id,
                    build.builder_id,
                    machine_id,
                    build.layout_id,
                    build.actor_uid,
                    build.request_id,
                    inputs_sha256,
                    build.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `public_base_builds` record by ID.
    pub fn get_public_base_build(&self, id: &str) -> StoreResult<Option<PublicBaseBuildRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM public_base_builds WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `public_base_builds` ordered by ID.
    pub fn list_public_base_builds(&self) -> StoreResult<Vec<PublicBaseBuildRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM public_base_builds ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Inserts a `public_base_build_files` row.
    pub fn insert_public_base_build_file(&self, file: &PublicBaseBuildFileRow) -> StoreResult<()> {
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO public_base_build_files(build_id, position, name, sha256, bytes, attempt_id, guest_boot_id, checked_at) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    file.build_id,
                    file.position,
                    file.name,
                    file.sha256,
                    file.bytes,
                    file.attempt_id,
                    file.guest_boot_id,
                    file.checked_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Records a `public_base_build_runs` execution boot.
    pub fn insert_public_base_build_run(
        &self,
        build_id: &str,
        attempt_id: &str,
        guest_boot_id: &str,
        created_at: &str,
    ) -> StoreResult<()> {
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO public_base_build_runs(build_id, attempt_id, guest_boot_id, created_at) \
                 VALUES(?1, ?2, ?3, ?4)",
                params![build_id, attempt_id, guest_boot_id, created_at],
            )?;
            Ok(())
        })
    }

    /// Records a `public_base_build_pins` row.
    pub fn insert_public_base_build_pin(
        &self,
        build_id: &str,
        attempt_id: &str,
        guest_boot_id: &str,
        checked_at: &str,
    ) -> StoreResult<()> {
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO public_base_build_pins(build_id, attempt_id, guest_boot_id, checked_at) \
                 VALUES(?1, ?2, ?3, ?4)",
                params![build_id, attempt_id, guest_boot_id, checked_at],
            )?;
            Ok(())
        })
    }

    /// Inserts or updates a `public_base_data` record.
    pub fn upsert_public_base_data(
        &self,
        data: &PublicBaseDataRecord,
        inputs_sha256: &str,
    ) -> StoreResult<()> {
        let record = encode_json(data)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO public_base_data(id, build_id, actor_uid, request_id, inputs_sha256, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    data.id,
                    data.build_id,
                    data.actor_uid,
                    data.request_id,
                    inputs_sha256,
                    data.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads one `public_base_data` record by ID.
    pub fn get_public_base_data(&self, id: &str) -> StoreResult<Option<PublicBaseDataRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM public_base_data WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Records a `public_base_data_runs` execution boot.
    pub fn insert_public_base_data_run(
        &self,
        data_id: &str,
        attempt_id: &str,
        guest_boot_id: &str,
        created_at: &str,
    ) -> StoreResult<()> {
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO public_base_data_runs(data_id, attempt_id, guest_boot_id, created_at) \
                 VALUES(?1, ?2, ?3, ?4)",
                params![data_id, attempt_id, guest_boot_id, created_at],
            )?;
            Ok(())
        })
    }
}
