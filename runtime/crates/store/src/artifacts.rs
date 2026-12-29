//! CRUD and startup recovery for `artifacts` and `artifact_imports`.

use rusqlite::{OptionalExtension as _, params};
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{ArtifactDescription, ArtifactImportRecord, ArtifactRecord};

use crate::db::RegistryStore;
use crate::error::{
    StoreError, StoreResult, decode_json, encode_json, format_timestamp, is_hex_id, is_sha256_hex,
    optional_row, parse_timestamp,
};

fn validate_artifact_description(desc: &ArtifactDescription) -> StoreResult<()> {
    if !matches!(desc.kind.as_str(), "image" | "kernel" | "vmm") {
        return Err(StoreError::invalid(
            "invalid-artifact-kind",
            format!("unsupported artifact kind {:?}", desc.kind),
        ));
    }
    if !is_sha256_hex(&desc.manifest_sha256) {
        return Err(StoreError::invalid(
            "invalid-artifact-digest",
            "artifact manifest_sha256 must be 64 lowercase hex characters",
        ));
    }
    Ok(())
}

fn scan_artifact_row(
    payload: Vec<u8>,
    imported_at: String,
    actor_uid: u32,
) -> StoreResult<ArtifactRecord> {
    let description: ArtifactDescription = decode_json(&payload)?;
    Ok(ArtifactRecord {
        description,
        imported_at: parse_timestamp(&imported_at)?,
        actor_uid,
        validation: "offline-verified".to_owned(),
        boot_tested: false,
    })
}

fn scan_import_row(
    id: String,
    payload: Vec<u8>,
    stage: String,
    actor_uid: u32,
    created_at: String,
    updated_at: String,
    error_code: String,
) -> StoreResult<ArtifactImportRecord> {
    Ok(ArtifactImportRecord {
        id,
        description: decode_json(&payload)?,
        stage,
        actor_uid,
        created_at: parse_timestamp(&created_at)?,
        updated_at: parse_timestamp(&updated_at)?,
        error_code: (!error_code.is_empty()).then_some(error_code),
    })
}

impl RegistryStore {
    /// Lists all committed artifacts ordered by `(kind, digest)`.
    pub fn list_artifacts(&self) -> StoreResult<Vec<ArtifactRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT description, imported_at, actor_uid FROM artifacts ORDER BY kind, digest",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, u32>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (payload, imported_at, actor_uid) = row?;
                out.push(scan_artifact_row(payload, imported_at, actor_uid)?);
            }
            Ok(out)
        })
    }

    /// Fetches a single artifact by `(kind, digest)`.
    pub fn get_artifact(&self, kind: &str, digest: &str) -> StoreResult<Option<ArtifactRecord>> {
        self.with_reader(|conn| {
            let row = optional_row(conn.query_row(
                "SELECT description, imported_at, actor_uid FROM artifacts WHERE kind=?1 AND digest=?2",
                params![kind, digest],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, u32>(2)?)),
            ))?;
            row.map(|(payload, imported_at, actor_uid)| {
                scan_artifact_row(payload, imported_at, actor_uid)
            })
            .transpose()
        })
    }

    /// Inserts an artifact directly (idempotent on `(kind, digest)`).
    pub fn upsert_artifact(
        &self,
        description: &ArtifactDescription,
        actor_uid: u32,
    ) -> StoreResult<ArtifactRecord> {
        validate_artifact_description(description)?;
        let payload = encode_json(description)?;
        let now = self.clock().now();
        let stamp = format_timestamp(now);
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO artifacts(kind, digest, description, imported_at, actor_uid) \
                 VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT(kind, digest) DO NOTHING",
                params![
                    description.kind,
                    description.manifest_sha256,
                    payload,
                    stamp,
                    actor_uid
                ],
            )?;
            let (raw, imported_at, uid): (Vec<u8>, String, u32) = tx.query_row(
                "SELECT description, imported_at, actor_uid FROM artifacts WHERE kind=?1 AND digest=?2",
                params![description.kind, description.manifest_sha256],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            scan_artifact_row(raw, imported_at, uid)
        })
    }

    /// Lists all artifact import journal rows ordered by `(created_at, id)`.
    pub fn list_artifact_imports(&self) -> StoreResult<Vec<ArtifactImportRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, description, stage, actor_uid, created_at, updated_at, error_code \
                 FROM artifact_imports ORDER BY created_at, id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, u32>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, payload, stage, uid, created, updated, err_code) = row?;
                out.push(scan_import_row(
                    id, payload, stage, uid, created, updated, err_code,
                )?);
            }
            Ok(out)
        })
    }

    /// Fetches one artifact import record by ID.
    pub fn get_artifact_import(&self, id: &str) -> StoreResult<Option<ArtifactImportRecord>> {
        self.with_reader(|conn| {
            let row = optional_row(conn.query_row(
                "SELECT id, description, stage, actor_uid, created_at, updated_at, error_code \
                 FROM artifact_imports WHERE id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            ))?;
            row.map(|(id, payload, stage, uid, created, updated, err_code)| {
                scan_import_row(id, payload, stage, uid, created, updated, err_code)
            })
            .transpose()
        })
    }

    /// Starts a new artifact import in stage `receiving`.
    pub fn begin_artifact_import(
        &self,
        id: Option<&str>,
        description: &ArtifactDescription,
        actor_uid: u32,
    ) -> StoreResult<ArtifactImportRecord> {
        validate_artifact_description(description)?;
        let import_id = match id {
            Some(v) if is_hex_id(v) => v.to_owned(),
            Some(_) => {
                return Err(StoreError::invalid(
                    "invalid-import-id",
                    "artifact import ID must be 32 lowercase hex characters",
                ));
            }
            None => random_hex_id(),
        };
        let payload = encode_json(description)?;
        let now = self.clock().now();
        let stamp = format_timestamp(now);
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO artifact_imports(id, kind, digest, description, stage, actor_uid, created_at, updated_at, error_code) \
                 VALUES(?1, ?2, ?3, ?4, 'receiving', ?5, ?6, ?6, '')",
                params![
                    import_id,
                    description.kind,
                    description.manifest_sha256,
                    payload,
                    actor_uid,
                    stamp
                ],
            )?;
            Ok(ArtifactImportRecord {
                id: import_id,
                description: description.clone(),
                stage: "receiving".to_owned(),
                actor_uid,
                created_at: now,
                updated_at: now,
                error_code: None,
            })
        })
    }

    /// Advances an artifact import from `receiving` to `verified`.
    pub fn advance_artifact_import(
        &self,
        id: &str,
        stage: &str,
    ) -> StoreResult<ArtifactImportRecord> {
        if !matches!(stage, "verified" | "complete" | "failed") {
            return Err(StoreError::invalid(
                "invalid-import-stage",
                format!("cannot advance artifact import to stage {stage:?}"),
            ));
        }
        let now = format_timestamp(self.clock().now());
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE artifact_imports SET stage=?1, updated_at=?2 WHERE id=?3 AND stage='receiving'",
                params![stage, now, id],
            )?;
            if updated == 0 {
                return Err(StoreError::conflict(
                    "artifact-import-stage-conflict",
                    format!("artifact import {id} is not in stage 'receiving'"),
                ));
            }
            let (raw, st, uid, created, updated_at, err_code): (Vec<u8>, String, u32, String, String, String) =
                tx.query_row(
                    "SELECT description, stage, actor_uid, created_at, updated_at, error_code \
                     FROM artifact_imports WHERE id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )?;
            scan_import_row(id.to_owned(), raw, st, uid, created, updated_at, err_code)
        })
    }

    /// Commits a `verified` artifact import into `artifacts` and marks the import `complete`.
    pub fn complete_artifact_import(&self, id: &str) -> StoreResult<ArtifactRecord> {
        let now = format_timestamp(self.clock().now());
        self.with_write_tx(|tx| {
            let row = tx
                .query_row(
                    "SELECT kind, digest, description, actor_uid FROM artifact_imports WHERE id=?1 AND stage='verified'",
                    [id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, u32>(3)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(|| {
                    StoreError::conflict(
                        "artifact-import-not-verified",
                        format!("artifact import {id} is not in stage 'verified'"),
                    )
                })?;
            let (kind, digest, payload, actor_uid) = row;
            tx.execute(
                "INSERT INTO artifacts(kind, digest, description, imported_at, actor_uid) \
                 VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT(kind, digest) DO NOTHING",
                params![kind, digest, payload, now, actor_uid],
            )?;
            tx.execute(
                "UPDATE artifact_imports SET stage='complete', updated_at=?1 WHERE id=?2",
                params![now, id],
            )?;
            let (raw, imported_at, uid): (Vec<u8>, String, u32) = tx.query_row(
                "SELECT description, imported_at, actor_uid FROM artifacts WHERE kind=?1 AND digest=?2",
                params![kind, digest],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            scan_artifact_row(raw, imported_at, uid)
        })
    }

    /// Marks any non-complete artifact import as `failed` with `error_code`.
    pub fn fail_artifact_import(&self, id: &str, error_code: &str) -> StoreResult<bool> {
        let now = format_timestamp(self.clock().now());
        self.with_write_tx(|tx| {
            let rows = tx.execute(
                "UPDATE artifact_imports SET stage='failed', error_code=?1, updated_at=?2 \
                 WHERE id=?3 AND stage!='complete'",
                params![error_code, now, id],
            )?;
            Ok(rows > 0)
        })
    }

    /// Recovers interrupted `receiving` imports on startup by marking them `failed`
    /// with `interrupted-upload`. Returns IDs of imports transitioned plus any still
    /// in `verified` stage needing filesystem verification by the caller.
    pub fn recover_artifact_imports(
        &self,
    ) -> StoreResult<(Vec<String>, Vec<ArtifactImportRecord>)> {
        let now = format_timestamp(self.clock().now());
        self.with_write_tx(|tx| {
            let mut stmt = tx.prepare(
                "SELECT id, description, stage, actor_uid, created_at, updated_at, error_code \
                 FROM artifact_imports WHERE stage IN ('receiving','verified') ORDER BY created_at, id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;
            let mut failed_ids = Vec::new();
            let mut verified = Vec::new();
            for row in rows {
                let (id, payload, stage, uid, created, updated, err_code) = row?;
                if stage == "receiving" {
                    failed_ids.push(id);
                } else {
                    verified.push(scan_import_row(
                        id, payload, stage, uid, created, updated, err_code,
                    )?);
                }
            }
            drop(stmt);
            for id in &failed_ids {
                tx.execute(
                    "UPDATE artifact_imports SET stage='failed', error_code='interrupted-upload', updated_at=?1 \
                     WHERE id=?2 AND stage='receiving'",
                    params![now, id],
                )?;
            }
            Ok((failed_ids, verified))
        })
    }
}
