//! The kernel's record catalogue (rust-workspace.md, "The store"): each table a daemon
//! store holds, with its DDL and the schema of its JSON column. The entries table's schema
//! lists every kind's payload members, so its digest is the entries Generation: a build
//! that adds or removes a member reads another build's store as unreadable as a whole.
//! The catalogue's digests are generated into `testdata/record-catalogue.json`. That file
//! is the cut's baseline (finding F81, "keep history from the cut"): a test fails when a
//! record type leaves it, unless the change is an optional addition the build's
//! [`HISTORY`] declares, or a retired shape with its tested reader. Rewriting the file
//! starts a new cut, which sets every installed store aside.

use sw_store::{ARTIFACTS, Catalogue, RecordType};

/// The log: one row per entry, in this authority's order. `epoch` is the epoch that
/// appended it, so a row is a whole cursor.
pub(crate) const ENTRIES: RecordType = RecordType {
    name: "entries",
    ddl: "CREATE TABLE entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    operation TEXT NOT NULL,
    kind TEXT NOT NULL,
    at TEXT NOT NULL,
    body TEXT NOT NULL
) STRICT;
CREATE INDEX entries_operation ON entries (operation, seq);",
    body_schema: Some(PAYLOADS),
};

/// The publication outbox: every appended entry in the order replication and subscribers
/// read it, written in the same transaction as the entry.
pub(crate) const OUTBOX: RecordType = RecordType {
    name: "outbox",
    ddl: "CREATE TABLE outbox (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    seq INTEGER NOT NULL UNIQUE REFERENCES entries (seq)
) STRICT;",
    body_schema: None,
};

/// The Lease table: one row per held Lease, its fences as plain numbers.
pub(crate) const LEASES: RecordType = RecordType {
    name: "leases",
    ddl: "CREATE TABLE leases (id TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(
        r#"{
  "title": "lease",
  "type": "object",
  "additionalProperties": false,
  "required": ["id", "resource", "holder", "mode", "acquired_at", "expires", "fence", "fenced", "under", "waiting"],
  "properties": {
    "id": {}, "resource": { "required": ["kind", "id", "generation"] }, "holder": {},
    "mode": { "enum": ["exclusive_write", "compatible_read", "owner", "busy"] },
    "acquired_at": {}, "expires": {}, "fence": { "type": "integer", "minimum": 1 },
    "fenced": { "type": "boolean" }, "under": {}, "waiting": {}, "ttl_seconds": { "type": "integer" }
  }
}"#,
    ),
};

/// The last fence each resource took, which only increases, kept after its Lease is
/// released.
pub(crate) const FENCES: RecordType = RecordType {
    name: "fences",
    ddl: "CREATE TABLE fences (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    fence INTEGER NOT NULL,
    PRIMARY KEY (kind, id)
) STRICT;",
    body_schema: None,
};

/// The token buckets, one row per key, refilled on read.
pub(crate) const BUCKETS: RecordType = RecordType {
    name: "buckets",
    ddl: "CREATE TABLE buckets (key TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(
        r#"{
  "title": "bucket",
  "type": "object",
  "additionalProperties": false,
  "required": ["capacity", "refill", "tokens", "at"],
  "properties": { "capacity": {}, "refill": { "required": ["tokens_per_hour"] }, "tokens": {}, "at": {} }
}"#,
    ),
};

/// The daemon's epochs: each process lifetime of this authority and its lifetime
/// Operation.
pub(crate) const EPOCHS: RecordType = RecordType {
    name: "epochs",
    ddl: "CREATE TABLE epochs (
    epoch INTEGER PRIMARY KEY,
    daemon TEXT NOT NULL,
    began_at TEXT NOT NULL,
    lifetime TEXT NOT NULL
) STRICT;",
    body_schema: None,
};

/// The Decisions an accepted Operation pinned, each with its trace.
pub(crate) const DECISIONS: RecordType = RecordType {
    name: "decisions",
    ddl: "CREATE TABLE decisions (
    id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    generation TEXT NOT NULL,
    body TEXT NOT NULL
) STRICT;",
    body_schema: Some(
        r#"{ "title": "decision trace", "description": "The trace the evaluator returned, in the shape of fixtures/decision-trace.json.", "type": "object" }"#,
    ),
};

/// Each keyed-latest View's fold as the last compaction that deleted entries left it, and
/// the newest entry it holds (crate::snapshot): a View rebuilt from a compacted log starts
/// from it.
pub(crate) const VIEWS: RecordType = RecordType {
    name: "views",
    ddl: "CREATE TABLE views (name TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(
        r#"{
  "title": "view snapshot",
  "type": "object",
  "additionalProperties": false,
  "required": ["fold", "through", "state"],
  "properties": { "fold": {}, "through": {}, "state": {} }
}"#,
    ),
};

/// Every table of a daemon store, in creation order.
pub(crate) const RECORDS: &[RecordType] = &[
    ENTRIES, OUTBOX, ARTIFACTS, LEASES, FENCES, BUCKETS, EPOCHS, DECISIONS, VIEWS,
];

/// What the build declares since the cut: each optional member added to a record type, and
/// each retired shape with its reader (sw_store::History).
pub const HISTORY: sw_store::History = sw_store::History {
    additions: &[
        sw_store::Addition {
            record: "entries",
            path: "/$defs/accepted/properties",
            member: "context",
        },
        sw_store::Addition {
            record: "entries",
            path: "/$defs/accepted/properties",
            member: "cause_cursor",
        },
        sw_store::Addition {
            record: "entries",
            path: "/$defs/accepted/properties",
            member: "hops",
        },
        sw_store::Addition {
            record: "entries",
            path: "/$defs/accepted/properties",
            member: "borrowed_leases",
        },
        sw_store::Addition {
            record: "entries",
            path: "/$defs/admitted/properties",
            member: "borrowed_leases",
        },
        sw_store::Addition {
            record: "entries",
            path: "/$defs/result/properties",
            member: "diagnostic_artifact",
        },
        sw_store::Addition {
            record: "entries",
            path: "/$defs/result/properties",
            member: "output_artifact",
        },
    ],
    retired: &[],
};

/// The daemon store's catalogue.
pub const CATALOGUE: Catalogue = Catalogue::with_history(RECORDS, HISTORY);

/// Each kind's payload members: the JSON Schema of the entries table's `body` column.
const PAYLOADS: &str = r#"{
  "title": "body",
  "description": "An entry's payload members by kind; the header is the row's columns. A result's members beyond these are the capability's output.",
  "$defs": {
    "accepted": { "type": "object", "additionalProperties": false, "required": ["decision", "principal", "key", "capability", "payload_digest"],
      "properties": { "decision": {}, "pinned": {}, "principal": {}, "delegation": {}, "key": {}, "capability": {}, "payload_digest": {} } },
    "intent": { "type": "object", "additionalProperties": false, "required": ["effect", "arguments", "parent"],
      "properties": { "effect": {}, "arguments": {}, "parent": {}, "expires": {}, "leases": {}, "restart_limit": {}, "retention": {}, "background": {}, "schedule": {}, "owner": {} } },
    "admitted": { "type": "object", "additionalProperties": false, "required": ["intent"],
      "properties": { "intent": { "enum": ["cancel", "steer", "queue", "answer", "undo", "abandon", "give-way", "event", "wait", "progress", "child", "acquire", "repin", "resume", "next-read", "trigger", "read", "register", "step", "proxied", "resolve", "establish", "reopen"] },
        "key": {}, "arguments": {}, "applied": {}, "subject": {}, "reply": {}, "pinned": {}, "leases": {}, "compensation": {}, "consequence": {},
        "failed": {}, "subjects": {}, "policy": {}, "until": {}, "ask": {}, "interaction": {}, "deadline": {}, "purpose": {}, "stage": {}, "completed": {}, "total": {}, "child": {}, "epoch": {}, "restart": {}, "at": {}, "cause": {}, "delayed_seconds": {},
        "view": {}, "arguments_digest": {}, "bytes": {}, "cursor": {}, "run": {}, "manifest": {},
        "workspace": {}, "generation": {}, "touched": {}, "touched_count": {}, "snapshot": {}, "proxied": {},
        "owner": {}, "resolution": { "enum": ["release_with_absence", "observe_again", "retry_under_original_attempt"] }, "evidence": {}, "author": {}, "operation": {} } },
    "effect_begun": { "type": "object", "additionalProperties": false, "required": ["provider", "worker", "restart"],
      "properties": { "provider": {}, "worker": {}, "restart": {} } },
    "receipt": { "type": "object", "additionalProperties": false, "required": ["provider", "native"],
      "properties": { "provider": {}, "native": {}, "disposition": { "enum": ["completed", "pending", "absent", "unknown"] },
        "observation": { "type": "object", "additionalProperties": false, "required": ["restart", "fence"],
          "properties": { "restart": {}, "fence": {}, "revision": {}, "budget_ends": {},
            "basis": { "enum": ["attempt_record", "converging_state"] }, "read_as_pending": { "enum": ["unknown", "lookup_failed"] } } } } },
    "result": { "type": "object", "additionalProperties": true, "required": ["state", "artifacts"],
      "properties": { "state": {}, "summary": {}, "artifacts": {}, "error": {}, "last_entry": {},
        "sealed": { "type": "object", "additionalProperties": false, "required": ["resource", "boundary", "capture"],
          "properties": { "resource": {}, "boundary": {}, "capture": {} } } } },
    "published": { "type": "object", "additionalProperties": false, "required": ["views"],
      "properties": { "views": {} } },
    "settled": { "type": "object", "additionalProperties": false, "required": ["leases_released"],
      "properties": { "leases_released": {}, "resource_generation": {} } },
    "note": { "type": "object", "additionalProperties": false, "required": ["by", "text"],
      "properties": { "by": {}, "text": {}, "key": {}, "revision": {} } },
    "resnapshot": { "type": "object", "additionalProperties": false, "required": ["restarts"],
      "properties": { "replaced": {}, "retained": {}, "restarts": {} } }
  }
}"#;

/// The catalogue as `testdata/record-catalogue.json` holds it: each record type's name and
/// digest, in catalogue order.
pub fn catalogue_json() -> Result<String, sw_store::StoreError> {
    let mut rows = Vec::new();
    for record in CATALOGUE.records() {
        rows.push(serde_json::json!({
            "name": record.name,
            "digest": record.digest()?.to_string(),
        }));
    }
    let mut text = serde_json::to_string_pretty(&rows).unwrap_or_default();
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::EntryKind;
    use serde_json::Value;

    const COMMITTED: &str = "testdata/record-catalogue.json";

    /// The cut's baseline, each record's name and digest, from the committed file.
    fn baseline() -> Vec<(String, String)> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(COMMITTED);
        let rows: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
                .unwrap_or_default();
        rows.iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap_or_default().to_owned(),
                    r["digest"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    /// The build keeps the cut's baseline (F81): every record type is the cut's shape, and
    /// every change since is an optional addition or a retired shape the build reads. A new
    /// cut, which sets installed stores aside, rewrites the baseline with
    /// `SOMEWHERE_UPDATE_CATALOGUE=1 cargo test -p forge-kernel catalogue`.
    #[test]
    fn the_build_keeps_the_cuts_baseline() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(COMMITTED);
        if std::env::var_os("SOMEWHERE_UPDATE_CATALOGUE").is_some() {
            std::fs::write(&path, catalogue_json().unwrap()).unwrap();
        }
        if let Err(breaking) = sw_store::check(RECORDS, &HISTORY, &baseline()) {
            panic!("the build breaks the cut's baseline in {COMMITTED}: {breaking}");
        }
    }

    /// A record type with `schema` in place of the entries table's body schema.
    fn entries_with(schema: String) -> Vec<RecordType> {
        let leaked: &'static str = Box::leak(schema.into_boxed_str());
        RECORDS
            .iter()
            .map(|r| {
                if r.name == "entries" {
                    RecordType {
                        body_schema: Some(leaked),
                        ..*r
                    }
                } else {
                    *r
                }
            })
            .collect()
    }

    /// The planted bugs the build's own check must refuse (F81): a required member added to
    /// the intent entry, and a member renamed, each break the cut's baseline; the same member
    /// added as an optional addition keeps it.
    #[test]
    fn a_required_or_renamed_member_breaks_the_baseline_and_an_optional_addition_keeps_it() {
        let required = PAYLOADS.replacen(
            r#""required": ["effect", "arguments", "parent"]"#,
            r#""required": ["effect", "arguments", "parent", "colour"]"#,
            1,
        );
        assert_ne!(required, PAYLOADS);
        assert!(matches!(
            sw_store::check(&entries_with(required), &HISTORY, &baseline()),
            Err(sw_store::Breaking::Changed { record, .. }) if record == "entries"
        ));
        let renamed = PAYLOADS.replacen(
            r#""schedule": {}, "owner": {}"#,
            r#""schedule": {}, "steward": {}"#,
            1,
        );
        assert_ne!(renamed, PAYLOADS);
        assert!(matches!(
            sw_store::check(&entries_with(renamed), &HISTORY, &baseline()),
            Err(sw_store::Breaking::Changed { record, .. }) if record == "entries"
        ));
        let colour = sw_store::History {
            additions: &[sw_store::Addition {
                record: "entries",
                path: "/$defs/intent/properties",
                member: "colour",
            }],
            retired: &[],
        };
        assert_eq!(sw_store::check(RECORDS, &colour, &baseline()), Ok(()));
        let owner_again = sw_store::History {
            additions: &[sw_store::Addition {
                record: "entries",
                path: "/$defs/intent/properties",
                member: "owner",
            }],
            retired: &[],
        };
        assert!(matches!(
            sw_store::check(RECORDS, &owner_again, &baseline()),
            Err(sw_store::Breaking::NotOptional { .. })
        ));
    }

    /// Every member a payload of each kind writes is listed in the entries schema, so a new
    /// member changes the entries Generation.
    #[test]
    fn the_entries_schema_lists_every_member_each_kind_writes() {
        let schema: Value = sw_store::schema(&ENTRIES, &HISTORY).unwrap();
        for (kind, members) in crate::entry::tests_support::full_payloads() {
            let listed = &schema["$defs"][kind.as_str()]["properties"];
            assert!(listed.is_object(), "{kind} has no schema");
            for name in members {
                assert!(
                    listed.get(&name).is_some(),
                    "{kind} writes {name}, which the entries schema does not list"
                );
            }
        }
        let defs = schema["$defs"].as_object().unwrap();
        assert_eq!(defs.len(), EntryKind::ALL.len());
    }
}
