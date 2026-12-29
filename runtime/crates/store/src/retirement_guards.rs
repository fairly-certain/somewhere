//! Dynamic generation-retirement guard triggers and reference checks.
//!
//! Mirrors `runtime/internal/machined/generation_retirement_schema.go` 1:1.

use std::collections::BTreeSet;

use rusqlite::{Connection, Transaction};
use sw_machined_core::fs::sha256_hex;

use crate::db::RegistryStore;
use crate::error::{StoreError, StoreResult, optional_row};

/// One foreign-key consumer of `disk_generations` or `disk_generation_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationConsumer {
    pub table: String,
    pub column: String,
    pub member: bool,
}

impl GenerationConsumer {
    fn predicate(&self, prefix: &str) -> String {
        let col = format!("{prefix}{}", quote_ident(&self.column));
        if self.member {
            format!("{col} IN (SELECT id FROM disk_generation_members WHERE generation_id=?1)")
        } else {
            format!("{col}=?1")
        }
    }
}

fn quote_ident(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

/// Discovers every foreign-key consumer of `disk_generations` or `disk_generation_members`.
pub fn generation_consumers(conn: &Connection) -> StoreResult<Vec<GenerationConsumer>> {
    let mut stmt = conn.prepare(
        r#"SELECT DISTINCT s.name, f."from",
 CASE WHEN f."table"='disk_generation_members' AND (f."to"='id' OR f."to"='') THEN 1 ELSE 0 END
 FROM sqlite_schema s JOIN pragma_foreign_key_list(s.name) f
 WHERE s.type='table' AND s.name NOT IN ('disk_generation_members','disk_generation_retirements')
 AND ((f."table"='disk_generations' AND (f."to"='id' OR f."to"=''))
 OR (f."table"='disk_generation_members' AND f."to" IN ('id','generation_id','')))
 ORDER BY 1,2,3"#,
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(GenerationConsumer {
            table: row.get(0)?,
            column: row.get(1)?,
            member: row.get::<_, i64>(2)? != 0,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Installs `BEFORE INSERT` and `BEFORE UPDATE` triggers named
/// `generation_retirement_<24hex>_INSERT/UPDATE` for every discovered consumer.
pub fn install_generation_retirement_guards(tx: &Transaction<'_>) -> StoreResult<()> {
    let items = generation_consumers(tx)?;
    for c in items {
        let mut key = format!("{}\0{}", c.table, c.column);
        if c.member {
            key.push_str("\0member");
        }
        let digest = sha256_hex(key.as_bytes());
        let name = format!("generation_retirement_{}", &digest[..24]);
        let col_ident = quote_ident(&c.column);
        let condition = if c.member {
            format!(
                "EXISTS(SELECT 1 FROM disk_generation_retirements r JOIN disk_generation_members m ON m.generation_id=r.generation_id WHERE r.stage<>'cancelled' AND m.id=NEW.{col_ident})"
            )
        } else {
            format!(
                "EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW.{col_ident})"
            )
        };
        let table_ident = quote_ident(&c.table);
        for op in ["INSERT", "UPDATE"] {
            let (clause, when) = if op == "UPDATE" {
                (
                    format!("UPDATE OF {col_ident}"),
                    format!("NEW.{col_ident} IS NOT OLD.{col_ident} AND {condition}"),
                )
            } else {
                ("INSERT".to_owned(), condition.clone())
            };
            let trigger_ident = quote_ident(&format!("{name}_{op}"));
            let sql = format!(
                "CREATE TRIGGER IF NOT EXISTS {trigger_ident} BEFORE {clause} ON {table_ident} WHEN {when} BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;"
            );
            tx.execute_batch(&sql)?;
        }
    }
    Ok(())
}

/// Checks whether any unretired clone, uncleaned export, or unknown FK consumer still
/// references `generation_id`.
pub fn check_generation_retirement_references(
    conn: &Connection,
    generation_id: &str,
) -> StoreResult<()> {
    let items = generation_consumers(conn)?;
    let mut exports = BTreeSet::new();
    let mut clones = BTreeSet::new();

    for c in items {
        let id_col = match (c.table.as_str(), c.column.as_str()) {
            ("portable_exports", "disk_generation_id") | ("generation_clones", "generation_id") => {
                Some("id")
            }
            ("portable_export_volumes", "generation_id" | "checkpoint_id") => Some("export_id"),
            ("generation_clone_members", "source_snapshot_id") => Some("clone_id"),
            _ => None,
        };
        let table_ident = quote_ident(&c.table);
        let pred = c.predicate("");
        let Some(owner_col) = id_col else {
            let retained: i64 = conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table_ident} WHERE {pred})"),
                [generation_id],
                |row| row.get(0),
            )?;
            if retained != 0 {
                return Err(StoreError::GenerationRetained(generation_id.to_owned()));
            }
            continue;
        };

        let owner_ident = quote_ident(owner_col);
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT {owner_ident} FROM {table_ident} WHERE {pred}"
        ))?;
        let owner_rows = stmt.query_map([generation_id], |row| row.get::<_, String>(0))?;
        let mut owners = Vec::new();
        for owner in owner_rows {
            owners.push(owner?);
        }

        for owner in owners {
            if c.table == "portable_exports" || c.table == "portable_export_volumes" {
                if exports.contains(&owner) {
                    continue;
                }
                let row: Option<(String, Option<String>, i64)> = optional_row(conn.query_row(
                    "SELECT e.stage, e.disk_generation_id, \
                     (SELECT count(*) FROM portable_export_volumes v WHERE v.export_id=e.id AND (v.cleaned<>1 OR v.generation_id<>e.disk_generation_id)) \
                     FROM portable_exports e WHERE e.id=?1",
                    [&owner],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                ))?;
                let Some((stage, gen_col, uncleaned)) = row else {
                    return Err(StoreError::GenerationRetained(generation_id.to_owned()));
                };
                if gen_col.as_deref() != Some(generation_id) || stage != "ready" || uncleaned != 0 {
                    return Err(StoreError::GenerationRetained(generation_id.to_owned()));
                }
                exports.insert(owner);
            } else {
                if clones.contains(&owner) {
                    continue;
                }
                let row: Option<(String, String)> = optional_row(conn.query_row(
                    "SELECT generation_id, machine_id FROM generation_clones WHERE id=?1",
                    [&owner],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                ))?;
                let Some((gen_id, machine_id)) = row else {
                    return Err(StoreError::GenerationRetained(generation_id.to_owned()));
                };
                if gen_id != generation_id {
                    return Err(StoreError::GenerationRetained(generation_id.to_owned()));
                }
                let retired: i64 = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM machine_retirements WHERE machine_id=?1)",
                    [&machine_id],
                    |r| r.get(0),
                )?;
                if retired == 0 {
                    return Err(StoreError::GenerationRetained(generation_id.to_owned()));
                }
                clones.insert(owner);
            }
        }
    }
    Ok(())
}

impl RegistryStore {
    /// Checks whether any unretired clones, uncleaned exports, or other FK consumers
    /// still retain `generation_id`.
    pub fn check_generation_retirement_references(&self, generation_id: &str) -> StoreResult<()> {
        self.with_reader(|conn| check_generation_retirement_references(conn, generation_id))
    }
}
