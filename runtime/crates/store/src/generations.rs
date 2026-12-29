//! Disk generations, members, retirements, clones, and liveness queries.

use rusqlite::params;
use sw_machined_core::wire::{
    DiskGenerationLiveness, DiskGenerationRecord, GenerationClone, GenerationRetirementRecord,
    VolumeCloneOriginRecord,
};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, encode_json, optional_row};

/// One member row in `disk_generation_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskGenerationMemberRow {
    pub id: String,
    pub generation_id: String,
    pub machine_id: String,
    pub layout_id: String,
    pub position: i32,
    pub snapshot_guid: Option<String>,
}

/// One member row in `generation_clone_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationCloneMemberRow {
    pub clone_id: String,
    pub position: i32,
    pub destination_id: String,
    pub source_snapshot_id: String,
    pub origin: VolumeCloneOriginRecord,
}

impl RegistryStore {
    /// Inserts or updates a `disk_generations` record and writes any new members.
    pub fn upsert_disk_generation(
        &self,
        generation: &DiskGenerationRecord,
        members: &[DiskGenerationMemberRow],
    ) -> StoreResult<()> {
        let record = encode_json(generation)?;
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE disk_generations SET stage=?1, record=?2 WHERE id=?3",
                params![generation.stage, record, generation.id],
            )?;
            if updated == 0 {
                tx.execute(
                    "INSERT INTO disk_generations(id, machine_id, layout_id, actor_uid, request_id, stage, record, owner_suspension_id, owner_seal_id) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        generation.id,
                        generation.machine.id,
                        generation.layout.id,
                        generation.actor_uid,
                        generation.request_id,
                        generation.stage,
                        record,
                        generation.suspension_id,
                        generation.seal_id,
                    ],
                )?;
            }
            for m in members {
                tx.execute(
                    "INSERT INTO disk_generation_members(id, generation_id, machine_id, layout_id, position, snapshot_guid) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(id) DO UPDATE SET snapshot_guid=excluded.snapshot_guid",
                    params![
                        m.id,
                        m.generation_id,
                        m.machine_id,
                        m.layout_id,
                        m.position,
                        m.snapshot_guid,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Reads one `disk_generations` record by ID.
    pub fn get_disk_generation(&self, id: &str) -> StoreResult<Option<DiskGenerationRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM disk_generations WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists `disk_generations`, optionally filtered by `machine_id`.
    pub fn list_disk_generations(
        &self,
        machine_id: Option<&str>,
    ) -> StoreResult<Vec<DiskGenerationRecord>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            if let Some(mid) = machine_id {
                let mut stmt = conn.prepare(
                    "SELECT record FROM disk_generations WHERE machine_id=?1 ORDER BY id",
                )?;
                let rows = stmt.query_map([mid], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            } else {
                let mut stmt = conn.prepare("SELECT record FROM disk_generations ORDER BY id")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            }
            Ok(out)
        })
    }

    /// Lists member rows of a `disk_generations` entry ordered by `position`.
    pub fn list_disk_generation_members(
        &self,
        generation_id: &str,
    ) -> StoreResult<Vec<DiskGenerationMemberRow>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, generation_id, machine_id, layout_id, position, snapshot_guid \
                 FROM disk_generation_members WHERE generation_id=?1 ORDER BY position",
            )?;
            let rows = stmt.query_map([generation_id], |r| {
                Ok(DiskGenerationMemberRow {
                    id: r.get(0)?,
                    generation_id: r.get(1)?,
                    machine_id: r.get(2)?,
                    layout_id: r.get(3)?,
                    position: r.get(4)?,
                    snapshot_guid: r.get(5)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `disk_generation_retirements` record.
    pub fn upsert_generation_retirement(
        &self,
        retirement: &GenerationRetirementRecord,
        generation_id: &str,
        machine_id: &str,
        request_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(retirement)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO disk_generation_retirements(id, generation_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    retirement.id,
                    generation_id,
                    machine_id,
                    retirement.actor_uid,
                    request_id,
                    retirement.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches a `disk_generation_retirements` record by ID.
    pub fn get_generation_retirement(
        &self,
        id: &str,
    ) -> StoreResult<Option<GenerationRetirementRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM disk_generation_retirements WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `disk_generation_retirements` ordered by ID.
    pub fn list_generation_retirements(&self) -> StoreResult<Vec<GenerationRetirementRecord>> {
        self.with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT record FROM disk_generation_retirements ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `generation_clones` record and inserts any clone members.
    pub fn upsert_generation_clone(
        &self,
        clone: &GenerationClone,
        request_id: &str,
        members: &[GenerationCloneMemberRow],
    ) -> StoreResult<()> {
        let record = encode_json(clone)?;
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE generation_clones SET stage=?1, record=?2 WHERE id=?3",
                params![clone.stage, record, clone.id],
            )?;
            if updated == 0 {
                tx.execute(
                    "INSERT INTO generation_clones(id, generation_id, machine_id, actor_uid, request_id, stage, record, candidate_id, publication_id) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        clone.id,
                        clone.source.id,
                        clone.machine.id,
                        clone.actor_uid,
                        request_id,
                        clone.stage,
                        record,
                        clone.candidate_id,
                        clone.publication_id,
                    ],
                )?;
            }
            for m in members {
                let origin = encode_json(&m.origin)?;
                tx.execute(
                    "INSERT INTO generation_clone_members(clone_id, position, destination_id, source_snapshot_id, origin) \
                     VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT(clone_id, position) DO NOTHING",
                    params![
                        m.clone_id,
                        m.position,
                        m.destination_id,
                        m.source_snapshot_id,
                        origin,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Reads one `generation_clones` record by ID.
    pub fn get_generation_clone(&self, id: &str) -> StoreResult<Option<GenerationClone>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM generation_clones WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `generation_clones` ordered by ID.
    pub fn list_generation_clones(&self) -> StoreResult<Vec<GenerationClone>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM generation_clones ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Queries the registry-level liveness summary for one `disk_generation`.
    ///
    /// Physical ZFS snapshot presence is verified by the driver layer; this query
    /// reports stage, active retirement, and publication binding from SQLite.
    pub fn disk_generation_liveness(
        &self,
        generation_id: &str,
    ) -> StoreResult<Option<DiskGenerationLiveness>> {
        self.with_reader(|conn| {
            let row: Option<(String, String)> = optional_row(conn.query_row(
                "SELECT machine_id, stage FROM disk_generations WHERE id=?1",
                [generation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ))?;
            let Some((machine_id, stage)) = row else {
                return Ok(None);
            };
            let retirement: Option<String> = optional_row(conn.query_row(
                "SELECT stage FROM disk_generation_retirements WHERE generation_id=?1 AND stage<>'cancelled'",
                [generation_id],
                |r| r.get(0),
            ))?;
            let publication_id: Option<String> = optional_row(conn.query_row(
                "SELECT p.id FROM application_base_publications p \
                 JOIN base_generations b ON b.id=p.candidate_id \
                 WHERE b.disk_generation_id=?1 ORDER BY p.id DESC LIMIT 1",
                [generation_id],
                |r| r.get(0),
            ))?;
            let live = stage == "ready" && retirement.as_deref() != Some("ready");
            Ok(Some(DiskGenerationLiveness {
                generation_id: generation_id.to_owned(),
                machine_id: Some(machine_id),
                stage,
                retirement,
                publication_id,
                live,
                missing: Vec::new(),
            }))
        })
    }
}
