//! A store's history from the cut (finding F81, the owner's rule "keep history from the
//! cut"). From the M6 cut on, an added optional member keeps a store, a retired record shape
//! needs one tested reader, and no store is rewritten in place.
//!
//! - **The baseline.** A record type's digest is over its name, its DDL and its body schema
//!   as the cut wrote them, exactly as before the rule. A build changes that baseline only
//!   by retiring the shape, never by editing it.
//! - **An addition.** An optional member added after the cut is an [`Addition`] beside the
//!   baseline, not an edit of it, so the digest does not move. A row written before it lacks
//!   the member, and its reader takes the member's default. A store records the additions it
//!   was opened with under `additions:<record>`.
//! - **A retired shape.** When a shape must change incompatibly, the build names the shape it
//!   no longer writes as [`Retired`], and keeps one reader that converts it on read. Opening a
//!   store of the retired shape records which rows predate the change under
//!   `retired:<record>`, and never rewrites a row.
//! - **The downgrade rule.** A store that knows something this build does not, an addition
//!   past this build's or a shape this build would have to retire, is a newer store. It is
//!   refused with [`crate::StoreError::Newer`] and left exactly as it is: never set aside,
//!   never misread.

use std::collections::BTreeMap;

use serde_json::Value;
use sw_digest::{Digest, Schema};

use crate::catalogue::RecordType;

/// An optional member added to a record type's body after the cut: `member` in the
/// properties object at `path`, a JSON pointer into the body schema as the cut wrote it.
/// The member must not be required there, and must be new.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addition {
    pub record: &'static str,
    pub path: &'static str,
    pub member: &'static str,
}

impl Addition {
    /// How a store records it: `<path>#<member>`.
    pub fn name(&self) -> String {
        format!("{}#{}", self.path, self.member)
    }
}

/// A record shape this build no longer writes and reads through one reader: the record and
/// the digest of the retired shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retired {
    pub record: &'static str,
    pub digest: &'static str,
}

/// What a build declares beside its catalogue's baseline, in the order it added them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct History {
    pub additions: &'static [Addition],
    pub retired: &'static [Retired],
}

impl History {
    /// No history: the catalogue is its baseline.
    pub const NONE: History = History {
        additions: &[],
        retired: &[],
    };

    /// The names of the additions to `record`, in order.
    pub(crate) fn additions_of(&self, record: &str) -> Vec<String> {
        self.additions
            .iter()
            .filter(|a| a.record == record)
            .map(Addition::name)
            .collect()
    }

    /// Whether the build reads `record` of the retired shape `digest`.
    pub(crate) fn retires(&self, record: &str, digest: &str) -> bool {
        self.retired
            .iter()
            .any(|r| r.record == record && r.digest == digest)
    }
}

/// How one record type of a store stands against the build. The transitions a build's
/// opening makes are in [`Standing::opened`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The store holds the build's shape with the build's additions.
    Same,
    /// The store holds the build's shape with an earlier list of its additions: it is kept,
    /// and the rows written before the newer additions lack them.
    Earlier,
    /// The store holds a shape the build retired: it is opened, and the rows of the retired
    /// shape are read through the build's reader.
    Retired { digest: String },
    /// The store knows an addition or a retirement the build does not: a newer build wrote
    /// it.
    Newer,
    /// A shape the build neither writes nor reads: a store from before the cut.
    Foreign,
}

/// What a store recorded for one record type.
#[derive(Debug, Clone, Default)]
pub(crate) struct Recorded {
    pub(crate) digest: Option<String>,
    pub(crate) additions: Vec<String>,
    pub(crate) retired: Vec<String>,
}

impl Recorded {
    /// The record's keys from a store's `meta`.
    pub(crate) fn of(meta: &BTreeMap<String, String>, record: &str) -> Recorded {
        let list = |key: String| -> Vec<String> {
            meta.get(&key)
                .and_then(|v| serde_json::from_str::<Vec<String>>(v).ok())
                .unwrap_or_default()
        };
        Recorded {
            digest: meta.get(&format!("schema:{record}")).cloned(),
            additions: list(format!("additions:{record}")),
            retired: list(format!("retired:{record}")),
        }
    }
}

impl Standing {
    /// Where `record`, whose baseline digest is `digest`, stands against what a store
    /// recorded for it.
    pub(crate) fn of(
        record: &RecordType,
        digest: &Digest<Schema>,
        history: &History,
        recorded: &Recorded,
    ) -> Standing {
        let ours = digest.to_string();
        // A store that retired this build's shape was written by a newer build.
        if recorded.retired.contains(&ours) {
            return Standing::Newer;
        }
        match recorded.digest.as_deref() {
            Some(d) if d == ours => {
                let built = history.additions_of(record.name);
                if recorded.additions == built {
                    Standing::Same
                } else if built.starts_with(&recorded.additions) {
                    Standing::Earlier
                } else {
                    Standing::Newer
                }
            }
            Some(d) if history.retires(record.name, d) => Standing::Retired {
                digest: d.to_owned(),
            },
            _ => Standing::Foreign,
        }
    }
}

/// Why a build's history breaks its baseline: the build's own check refuses it before any
/// store is opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Breaking {
    /// A record type's shape differs from the cut's and the build declares no reader of it.
    #[error(
        "record type {record} is not the cut's shape {baseline}: add the member as an optional addition, or retire the shape with a tested reader"
    )]
    Changed { record: String, baseline: String },
    /// A record type the cut held is gone, or one is new without a cut.
    #[error("record type {record} is not in both the cut and the build")]
    Tables { record: String },
    /// An addition names no properties object of the cut's body schema.
    #[error("addition {addition} names no properties object in {record}'s body schema")]
    NoPlace { record: String, addition: String },
    /// An addition is a member the cut already lists, or one a sibling `required` names.
    #[error("addition {addition} to {record} is not a new optional member")]
    NotOptional { record: String, addition: String },
}

/// Checks `records` and `history` against the cut's `baseline` (each record's name and
/// digest, in order): every shape is the cut's or retires it, and every addition is a new
/// optional member of a properties object the cut wrote.
pub fn check(
    records: &[RecordType],
    history: &History,
    baseline: &[(String, String)],
) -> Result<(), Breaking> {
    let built: Vec<&str> = records.iter().map(|r| r.name).collect();
    let cut: Vec<&str> = baseline.iter().map(|(n, _)| n.as_str()).collect();
    let unmatched = built
        .iter()
        .find(|n| !cut.contains(n))
        .or_else(|| cut.iter().find(|n| !built.contains(n)));
    if let Some(name) = unmatched {
        return Err(Breaking::Tables {
            record: (*name).to_owned(),
        });
    }
    for (name, digest) in baseline {
        let Some(record) = records.iter().find(|r| r.name == name) else {
            continue;
        };
        let ours = record.digest().map(|d| d.to_string()).unwrap_or_default();
        if &ours != digest && !history.retires(name, digest) {
            return Err(Breaking::Changed {
                record: name.clone(),
                baseline: digest.clone(),
            });
        }
    }
    for addition in history.additions {
        let place = |reason: fn(String, String) -> Breaking| {
            Err(reason(addition.record.to_owned(), addition.name()))
        };
        let Some(record) = records.iter().find(|r| r.name == addition.record) else {
            return place(|record, addition| Breaking::NoPlace { record, addition });
        };
        let schema: Value = record
            .body_schema
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let Some(properties) = schema.pointer(addition.path).and_then(Value::as_object) else {
            return place(|record, addition| Breaking::NoPlace { record, addition });
        };
        let parent = addition
            .path
            .rsplit_once('/')
            .map_or("", |(parent, _)| parent);
        let required = schema
            .pointer(&format!("{parent}/required"))
            .and_then(Value::as_array)
            .is_some_and(|r| r.iter().any(|m| m == addition.member));
        if properties.contains_key(addition.member) || required {
            return place(|record, addition| Breaking::NotOptional { record, addition });
        }
    }
    Ok(())
}

/// `record`'s body schema with `history`'s additions in place: the schema the build writes,
/// for a reader that checks a row against every member it may hold.
pub fn schema(record: &RecordType, history: &History) -> Option<Value> {
    let mut schema: Value = serde_json::from_str(record.body_schema?).ok()?;
    for addition in history.additions.iter().filter(|a| a.record == record.name) {
        if let Some(properties) = schema
            .pointer_mut(addition.path)
            .and_then(Value::as_object_mut)
        {
            properties.insert(
                addition.member.to_owned(),
                Value::Object(Default::default()),
            );
        }
    }
    Some(schema)
}
