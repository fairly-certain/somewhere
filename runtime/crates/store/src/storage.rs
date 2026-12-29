//! Storage pool, image templates, root disks, data volumes, layouts, heads, checkpoints, and restores.

use rusqlite::params;
use sw_machined_core::wire::{
    DataVolumeRecord, ImageTemplateRecord, RootCheckpointRecord, RootDiskRecord, RootRestoreRecord,
    StorageLayoutRecord, StoragePoolRecord,
};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, encode_json, optional_row};

/// One member row for `storage_layout_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutMemberRow {
    pub position: i32,
    pub root_id: Option<String>,
    pub data_id: Option<String>,
    pub store_id: String,
    pub guid: String,
    pub capacity_bytes: i64,
    pub volume_key: String,
}

impl RegistryStore {
    /// Reads the singleton `storage_pool` record, if initialized.
    pub fn get_storage_pool(&self) -> StoreResult<Option<StoragePoolRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM storage_pool WHERE singleton=1",
                [],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates the singleton `storage_pool` record.
    pub fn upsert_storage_pool(&self, pool: &StoragePoolRecord) -> StoreResult<()> {
        let record = encode_json(pool)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO storage_pool(singleton, store_id, record) VALUES(1, ?1, ?2) \
                 ON CONFLICT(singleton) DO UPDATE SET record=excluded.record",
                params![pool.id, record],
            )?;
            Ok(())
        })
    }

    /// Inserts or updates an `image_templates` record.
    pub fn upsert_image_template(&self, template: &ImageTemplateRecord) -> StoreResult<()> {
        let record = encode_json(template)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO image_templates(id, pool_id, image_kind, image_digest, record) \
                 VALUES(?1, ?2, 'image', ?3, ?4) \
                 ON CONFLICT(id) DO UPDATE SET record=excluded.record",
                params![
                    template.id,
                    template.store_id,
                    template.image_sha256,
                    record
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches an `image_templates` record by `(pool_id, image_digest)`.
    pub fn get_image_template_by_digest(
        &self,
        pool_id: &str,
        image_digest: &str,
    ) -> StoreResult<Option<ImageTemplateRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM image_templates WHERE pool_id=?1 AND image_digest=?2",
                params![pool_id, image_digest],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `image_templates` ordered by ID.
    pub fn list_image_templates(&self) -> StoreResult<Vec<ImageTemplateRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM image_templates ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `root_disks` record.
    pub fn upsert_root_disk(&self, disk: &RootDiskRecord) -> StoreResult<()> {
        let record = encode_json(disk)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO root_disks(id, machine_id, template_id, record, generation_id) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(id) DO UPDATE SET record=excluded.record, generation_id=excluded.generation_id",
                params![disk.id, disk.machine_id, disk.template_id, record, disk.generation_id],
            )?;
            Ok(())
        })
    }

    /// Fetches a machine's `root_disks` record by `machine_id`.
    pub fn get_root_disk_for_machine(
        &self,
        machine_id: &str,
    ) -> StoreResult<Option<RootDiskRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM root_disks WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Fetches a `root_disks` record by disk ID.
    pub fn get_root_disk(&self, id: &str) -> StoreResult<Option<RootDiskRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM root_disks WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `root_disks` ordered by `machine_id`.
    pub fn list_root_disks(&self) -> StoreResult<Vec<RootDiskRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM root_disks ORDER BY machine_id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `data_volumes` record.
    pub fn upsert_data_volume(&self, volume: &DataVolumeRecord) -> StoreResult<()> {
        let record = encode_json(volume)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO data_volumes(id, machine_id, store_id, volume_key, capacity_bytes, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    volume.id,
                    volume.machine_id,
                    volume.store_id,
                    volume.key,
                    volume.capacity_bytes,
                    volume.actor_uid,
                    volume.request_id,
                    volume.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches a `data_volumes` record by ID.
    pub fn get_data_volume(&self, id: &str) -> StoreResult<Option<DataVolumeRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM data_volumes WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists `data_volumes`, optionally filtered by `machine_id`.
    pub fn list_data_volumes(
        &self,
        machine_id: Option<&str>,
    ) -> StoreResult<Vec<DataVolumeRecord>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            if let Some(mid) = machine_id {
                let mut stmt = conn.prepare(
                    "SELECT record FROM data_volumes WHERE machine_id=?1 ORDER BY volume_key, id",
                )?;
                let rows = stmt.query_map([mid], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT record FROM data_volumes ORDER BY machine_id, volume_key, id",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            }
            Ok(out)
        })
    }

    /// Publishes a `storage_layouts` record with its members and advances `machine_storage_heads`.
    pub fn publish_storage_layout(
        &self,
        layout: &StorageLayoutRecord,
        members: &[LayoutMemberRow],
    ) -> StoreResult<()> {
        let record = encode_json(layout)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO storage_layouts(id, machine_id, previous_layout_id, actor_uid, request_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    layout.id,
                    layout.machine_id,
                    layout.previous_layout_id,
                    layout.actor_uid,
                    layout.request_id,
                    record,
                ],
            )?;
            for m in members {
                tx.execute(
                    "INSERT INTO storage_layout_members(layout_id, machine_id, position, root_id, data_id, store_id, guid, capacity_bytes, volume_key) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        layout.id,
                        layout.machine_id,
                        m.position,
                        m.root_id,
                        m.data_id,
                        m.store_id,
                        m.guid,
                        m.capacity_bytes,
                        m.volume_key,
                    ],
                )?;
            }
            tx.execute(
                "INSERT INTO machine_storage_heads(machine_id, layout_id) VALUES(?1, ?2) \
                 ON CONFLICT(machine_id) DO UPDATE SET layout_id=excluded.layout_id",
                params![layout.machine_id, layout.id],
            )?;
            Ok(())
        })
    }

    /// Reads one `storage_layouts` record by ID.
    pub fn get_storage_layout(&self, id: &str) -> StoreResult<Option<StorageLayoutRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM storage_layouts WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Reads the current `storage_layouts` head for `machine_id`.
    pub fn get_machine_storage_head(
        &self,
        machine_id: &str,
    ) -> StoreResult<Option<StorageLayoutRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT l.record FROM machine_storage_heads h \
                 JOIN storage_layouts l ON l.id=h.layout_id WHERE h.machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `storage_layout_members` for a layout ordered by `position`.
    pub fn list_layout_members(&self, layout_id: &str) -> StoreResult<Vec<LayoutMemberRow>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT position, root_id, data_id, store_id, guid, capacity_bytes, volume_key \
                 FROM storage_layout_members WHERE layout_id=?1 ORDER BY position",
            )?;
            let rows = stmt.query_map([layout_id], |r| {
                Ok(LayoutMemberRow {
                    position: r.get(0)?,
                    root_id: r.get(1)?,
                    data_id: r.get(2)?,
                    store_id: r.get(3)?,
                    guid: r.get(4)?,
                    capacity_bytes: r.get(5)?,
                    volume_key: r.get(6)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Lists `storage_layouts`, optionally filtered by `machine_id`.
    pub fn list_storage_layouts(
        &self,
        machine_id: Option<&str>,
    ) -> StoreResult<Vec<StorageLayoutRecord>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            if let Some(mid) = machine_id {
                let mut stmt = conn.prepare(
                    "SELECT record FROM storage_layouts WHERE machine_id=?1 ORDER BY id",
                )?;
                let rows = stmt.query_map([mid], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            } else {
                let mut stmt =
                    conn.prepare("SELECT record FROM storage_layouts ORDER BY machine_id, id")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `root_checkpoints` record.
    pub fn upsert_root_checkpoint(&self, cp: &RootCheckpointRecord) -> StoreResult<()> {
        let record = encode_json(cp)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO root_checkpoints(id, machine_id, root_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    cp.id,
                    cp.machine.id,
                    cp.root.id,
                    cp.actor_uid,
                    cp.request_id,
                    cp.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches a `root_checkpoints` record by ID.
    pub fn get_root_checkpoint(&self, id: &str) -> StoreResult<Option<RootCheckpointRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM root_checkpoints WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists `root_checkpoints` for a machine ordered by ID.
    pub fn list_root_checkpoints(
        &self,
        machine_id: Option<&str>,
    ) -> StoreResult<Vec<RootCheckpointRecord>> {
        self.with_reader(|conn| {
            let mut out = Vec::new();
            if let Some(mid) = machine_id {
                let mut stmt = conn.prepare(
                    "SELECT record FROM root_checkpoints WHERE machine_id=?1 ORDER BY id",
                )?;
                let rows = stmt.query_map([mid], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            } else {
                let mut stmt = conn.prepare("SELECT record FROM root_checkpoints ORDER BY id")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    out.push(decode_json(&row?)?);
                }
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `root_restores` record.
    pub fn upsert_root_restore(&self, restore: &RootRestoreRecord) -> StoreResult<()> {
        let record = encode_json(restore)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO root_restores(id, machine_id, root_id, source_checkpoint_id, preservation_checkpoint_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    restore.id,
                    restore.machine.id,
                    restore.root.id,
                    restore.source.id,
                    restore.preservation_checkpoint_id,
                    restore.actor_uid,
                    restore.request_id,
                    restore.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches a `root_restores` record by ID.
    pub fn get_root_restore(&self, id: &str) -> StoreResult<Option<RootRestoreRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM root_restores WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `root_restores` ordered by ID.
    pub fn list_root_restores(&self) -> StoreResult<Vec<RootRestoreRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT record FROM root_restores ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }
}
