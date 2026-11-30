//! The record catalogue: each table a store holds, with the digest that says whether a
//! store was written by this build.

use std::collections::BTreeMap;

use rusqlite::Connection;
use sw_digest::{Digest, Schema};

use crate::StoreError;

/// The table every store holds beside its catalogue: each record type's digest.
pub(crate) const META_DDL: &str =
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;";

/// Prefix of `meta` keys registering additive auxiliary index tables derived from the
/// canonical catalogue tables (F202).
pub(crate) const AUXILIARY_PREFIX: &str = "auxiliary:";

/// One table: its name, the DDL that creates it, and the JSON Schema of the JSON values it
/// stores, if any. Its digest covers all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordType {
    pub name: &'static str,
    /// `CREATE TABLE` and any `CREATE INDEX` for this table. Tables are created only on an
    /// empty store, so there is no `IF NOT EXISTS`.
    pub ddl: &'static str,
    /// The JSON Schema of the table's JSON column, as JSON text.
    pub body_schema: Option<&'static str>,
}

impl RecordType {
    /// `Digest<Schema>` over the canonical JSON of the name, the DDL and the body schema.
    pub fn digest(&self) -> Result<Digest<Schema>, StoreError> {
        let body = match self.body_schema {
            Some(schema) => {
                sw_digest::canonicalize(schema).map_err(|source| StoreError::Catalogue {
                    record: self.name,
                    source,
                })?
            }
            None => "null".into(),
        };
        let text = format!(
            r#"{{"name":{},"ddl":{},"body_schema":{body}}}"#,
            json_string(self.name),
            json_string(self.ddl),
        );
        sw_digest::digest::<Schema>(&text).map_err(|source| StoreError::Catalogue {
            record: self.name,
            source,
        })
    }
}

/// A JSON string literal.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The tables one kind of store holds, with the history the build declares beside the cut's
/// baseline (crate::history). `meta` is the store's own and is never listed.
#[derive(Debug, Clone, Copy)]
pub struct Catalogue {
    records: &'static [RecordType],
    history: crate::History,
}

impl Catalogue {
    /// A catalogue of distinct, non-reserved table names, with no history.
    pub const fn new(records: &'static [RecordType]) -> Self {
        Self {
            records,
            history: crate::History::NONE,
        }
    }

    /// A catalogue with the additions and retired shapes the build declares since its cut.
    pub const fn with_history(records: &'static [RecordType], history: crate::History) -> Self {
        Self { records, history }
    }

    pub fn records(&self) -> &'static [RecordType] {
        self.records
    }

    pub fn history(&self) -> &crate::History {
        &self.history
    }

    /// Each record type's digest, in catalogue order. A duplicate or reserved name is a
    /// catalogue error.
    pub(crate) fn digests(&self) -> Result<Vec<Digest<Schema>>, StoreError> {
        let mut seen = std::collections::BTreeSet::new();
        for record in self.records {
            if record.name == "meta" || record.name.starts_with("sqlite_") {
                return Err(StoreError::Reserved {
                    record: record.name,
                });
            }
            if !seen.insert(record.name) {
                return Err(StoreError::Duplicate {
                    record: record.name,
                });
            }
        }
        self.records.iter().map(RecordType::digest).collect()
    }

    /// How each of a store's record types stands against this catalogue, from its tables
    /// and its `meta`: `None` when the store's tables are not this catalogue's.
    pub(crate) fn standings(
        &self,
        tables: &[String],
        meta: &BTreeMap<String, String>,
    ) -> Result<Option<Vec<(RecordType, crate::history::Standing)>>, StoreError> {
        let digests = self.digests()?;
        let mut expected: Vec<&str> = self.records.iter().map(|r| r.name).collect();
        expected.push("meta");
        expected.sort_unstable();
        let mut found: Vec<&str> = tables
            .iter()
            .map(String::as_str)
            .filter(|name| {
                expected.binary_search(name).is_ok()
                    || !meta.contains_key(&format!("{AUXILIARY_PREFIX}{name}"))
            })
            .collect();
        found.sort_unstable();
        let schemas = meta.keys().filter(|k| k.starts_with("schema:")).count();
        if expected != found || schemas != self.records.len() {
            return Ok(None);
        }
        Ok(Some(
            self.records
                .iter()
                .zip(&digests)
                .map(|(record, digest)| {
                    let recorded = crate::history::Recorded::of(meta, record.name);
                    let standing =
                        crate::history::Standing::of(record, digest, &self.history, &recorded);
                    (*record, standing)
                })
                .collect(),
        ))
    }
}

/// The `meta` key that holds a record type's digest.
pub(crate) fn meta_key(name: &str) -> String {
    format!("schema:{name}")
}

/// The store's tables, SQLite's own excluded.
pub(crate) fn tables(connection: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
    )?;
    statement
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()
}

/// Everything a store recorded in `meta`, by key: each record type's digest, and the
/// additions and retired shapes it was opened with.
pub(crate) fn recorded(connection: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut statement = connection.prepare("SELECT key, value FROM meta")?;
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

/// The artifacts table a daemon store holds: retained bodies by reference, owned by the
/// Operation that produced them, with the lineage review finding 10 asks for from the first
/// store. `derived_from` is null for an artifact read from its source, and otherwise names
/// the source instance, the object and the digest of the access context the read was
/// decided under, so revoking that access can invalidate every artifact derived from it.
pub const ARTIFACTS: RecordType = RecordType {
    name: "artifacts",
    ddl: "CREATE TABLE artifacts (
    ref TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    content TEXT NOT NULL,
    format TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    body BLOB NOT NULL,
    retained_at TEXT NOT NULL,
    owner TEXT NOT NULL,
    derived_from TEXT,
    UNIQUE (operation, content)
) STRICT;
CREATE INDEX artifacts_derived_from ON artifacts (derived_from) WHERE derived_from IS NOT NULL;",
    body_schema: Some(
        r#"{
  "title": "derived_from",
  "description": "The source an artifact was derived from; null for one read from its source.",
  "type": ["object", "null"],
  "required": ["instance", "object", "access"],
  "additionalProperties": false,
  "properties": {
    "instance": { "type": "string", "description": "The source provider or extension instance." },
    "object": { "type": "string", "description": "The object read from that instance." },
    "access": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$", "description": "The digest of the access context the read was decided under." }
  }
}"#,
    ),
};
