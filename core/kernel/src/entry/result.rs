//! Collision-safe serialization and legacy recovery for [`ResultRecorded`].
//!
//! `ResultRecorded` flattens capability output members beside its own envelope fields
//! (`state`, `summary`, `artifacts`, `error`, `last_entry`, `sealed`) so non-colliding
//! output stays flat on the wire and in the journal. Any output key that collides with
//! those envelope fields (or with the stash key `_output` itself) is stored under `_output`
//! and merged back into `output` on deserialize so envelope fields can never be clobbered.

use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::{ArtifactRef, EntryRef, ResultError, ResultRecorded};
use crate::state::TerminalKind;

/// Reserved JSON key holding `ResultRecorded.output` entries whose names collide with
/// `ResultRecorded`'s own envelope fields (or with this key itself).
const RESERVED_OUTPUT_KEY: &str = "_output";

fn is_reserved_key(key: &str) -> bool {
    matches!(
        key,
        "state"
            | "summary"
            | "artifacts"
            | "error"
            | "last_entry"
            | "sealed"
            | "output_artifact"
            | "diagnostic_artifact"
            | RESERVED_OUTPUT_KEY
    )
}

impl Serialize for ResultRecorded {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut reserved = Map::new();
        let mut non_reserved_count = 0usize;
        for (key, value) in &self.output {
            if is_reserved_key(key) {
                reserved.insert(key.clone(), value.clone());
            } else {
                non_reserved_count += 1;
            }
        }
        let field_count = 2
            + usize::from(!self.summary.is_empty())
            + usize::from(self.error.is_some())
            + usize::from(self.last_entry.is_some())
            + usize::from(self.sealed.is_some())
            + usize::from(self.output_artifact.is_some())
            + usize::from(self.diagnostic_artifact.is_some())
            + non_reserved_count
            + usize::from(!reserved.is_empty());

        let mut map = serializer.serialize_map(Some(field_count))?;
        map.serialize_entry("state", &self.state)?;
        if !self.summary.is_empty() {
            map.serialize_entry("summary", &self.summary)?;
        }
        map.serialize_entry("artifacts", &self.artifacts)?;
        if let Some(error) = &self.error {
            map.serialize_entry("error", error)?;
        }
        if let Some(last_entry) = &self.last_entry {
            map.serialize_entry("last_entry", last_entry)?;
        }
        if let Some(sealed) = &self.sealed {
            map.serialize_entry("sealed", sealed)?;
        }
        if let Some(output_artifact) = &self.output_artifact {
            map.serialize_entry("output_artifact", output_artifact)?;
        }
        if let Some(diagnostic_artifact) = &self.diagnostic_artifact {
            map.serialize_entry("diagnostic_artifact", diagnostic_artifact)?;
        }
        for (key, value) in &self.output {
            if !is_reserved_key(key) {
                map.serialize_entry(key, value)?;
            }
        }
        if !reserved.is_empty() {
            map.serialize_entry(RESERVED_OUTPUT_KEY, &reserved)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for ResultRecorded {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut members = Map::<String, Value>::deserialize(deserializer)?;

        let error: Option<ResultError> = match members.remove("error") {
            None | Some(Value::Null) => None,
            Some(value) => Some(serde_json::from_value(value).map_err(serde::de::Error::custom)?),
        };

        let (artifacts, has_artifacts) = match members.remove("artifacts") {
            None => (Vec::new(), false),
            Some(value) => (
                serde_json::from_value::<Vec<ArtifactRef>>(value)
                    .map_err(serde::de::Error::custom)?,
                true,
            ),
        };

        let state_value = members
            .remove("state")
            .ok_or_else(|| serde::de::Error::missing_field("state"))?;
        let (state, clobbered_state) =
            match serde_json::from_value::<TerminalKind>(state_value.clone()) {
                Ok(state) => (state, None),
                Err(err) => {
                    // Earlier builds derived `#[serde(flatten)]` on `output`, so a
                    // succeeding capability returning `"state"` overwrote
                    // `TerminalKind::Succeeded` while still writing `"artifacts"` and
                    // leaving `"error"` absent/null. Recover those rows without hiding
                    // genuinely malformed or failing unknown-state entries.
                    if error.is_none() && has_artifacts {
                        (TerminalKind::Succeeded, Some(state_value))
                    } else {
                        return Err(serde::de::Error::custom(err));
                    }
                }
            };

        let summary: String = match members.remove("summary") {
            None => String::new(),
            Some(value) => serde_json::from_value(value).map_err(serde::de::Error::custom)?,
        };

        let last_entry: Option<EntryRef> = match members.remove("last_entry") {
            None | Some(Value::Null) => None,
            Some(value) => Some(serde_json::from_value(value).map_err(serde::de::Error::custom)?),
        };

        let sealed: Option<crate::checkpoint::Seal> = match members.remove("sealed") {
            None | Some(Value::Null) => None,
            Some(value) => Some(serde_json::from_value(value).map_err(serde::de::Error::custom)?),
        };

        let mut output_artifact: Option<crate::id::EvidenceId> = None;
        let mut diagnostic_artifact: Option<crate::id::EvidenceId> = None;
        if !members.is_empty()
            && !members.contains_key(RESERVED_OUTPUT_KEY)
            && members.iter().all(|(k, v)| {
                matches!(k.as_str(), "output_artifact" | "diagnostic_artifact")
                    && v.as_str()
                        .and_then(|s| s.parse::<crate::id::EvidenceId>().ok())
                        .is_some_and(|ev_id| artifacts.iter().any(|a| a.reference == ev_id))
            })
        {
            if let Some(value) = members.remove("output_artifact") {
                output_artifact = value.as_str().and_then(|s| s.parse().ok());
            }
            if let Some(value) = members.remove("diagnostic_artifact") {
                diagnostic_artifact = value.as_str().and_then(|s| s.parse().ok());
            }
        }

        if let Some(stashed) = members.remove(RESERVED_OUTPUT_KEY) {
            match stashed {
                Value::Object(entries) => {
                    for (key, value) in entries {
                        members.insert(key, value);
                    }
                }
                other @ (Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_)) => {
                    members.insert(RESERVED_OUTPUT_KEY.to_owned(), other);
                }
            }
        }

        if let Some(state_value) = clobbered_state {
            members.entry("state".to_owned()).or_insert(state_value);
        }

        Ok(ResultRecorded {
            state,
            summary,
            artifacts,
            error,
            last_entry,
            sealed,
            output_artifact,
            diagnostic_artifact,
            output: members,
        })
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::{Map, Value, json};

    use super::*;
    use crate::cursor::Seq;
    use crate::entry::{Body, Entry, EntryKind};
    use crate::error::Code;
    use crate::id::OperationId;
    use crate::reason::{self, Persistence};

    fn sample_entry(body: ResultRecorded) -> Entry {
        Entry {
            seq: Seq::new(1_331_573),
            operation: "op_01JBQ8M7A4C6E8G0J274N6Q8S0"
                .parse::<OperationId>()
                .unwrap(),
            at: "2026-11-26T12:00:00.000Z".parse::<Timestamp>().unwrap(),
            body: Body::Result(body),
        }
    }

    #[test]
    fn colliding_output_keys_round_trip_without_clobbering_envelope() {
        let mut output = Map::new();
        output.insert("state".into(), json!("not checked"));
        output.insert("summary".into(), json!("capability summary"));
        output.insert("artifacts".into(), json!(["not-an-artifact-ref"]));
        output.insert("error".into(), json!("not-a-result-error"));
        output.insert("last_entry".into(), json!(42));
        output.insert("sealed".into(), json!(true));
        output.insert("diagnostic_artifact".into(), json!("not-an-evidence-id"));
        output.insert("generation_id".into(), json!("gen-2026-11"));
        output.insert("source_kind".into(), json!("public"));

        let result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "Base gen-2026-11: not checked.".into(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: output.clone(),
        };

        // Direct serde_json round-trip keeps envelope intact and stashes colliding keys.
        let serialized = serde_json::to_value(&result).unwrap();
        assert_eq!(serialized["state"], "succeeded");
        assert_eq!(serialized["summary"], "Base gen-2026-11: not checked.");
        assert_eq!(serialized["artifacts"], json!([]));
        assert_eq!(serialized["generation_id"], "gen-2026-11");
        assert_eq!(serialized["source_kind"], "public");
        assert_eq!(serialized[RESERVED_OUTPUT_KEY]["state"], "not checked");
        assert_eq!(
            serialized[RESERVED_OUTPUT_KEY]["summary"],
            "capability summary"
        );

        let decoded: ResultRecorded = serde_json::from_value(serialized).unwrap();
        assert_eq!(decoded, result);
        assert_eq!(decoded.state, TerminalKind::Succeeded);
        assert_eq!(decoded.output.get("state"), Some(&json!("not checked")));
        assert_eq!(
            decoded.output.get("summary"),
            Some(&json!("capability summary"))
        );
        assert!(!decoded.output.contains_key(RESERVED_OUTPUT_KEY));

        // Entry::to_row / Entry::from_row and Entry::to_json / Entry::from_json round-trip.
        let entry = sample_entry(result.clone());
        let row = entry.to_row().unwrap();
        assert_eq!(row["payload"]["state"], "succeeded");
        let from_row = Entry::from_row(row).unwrap();
        assert_eq!(from_row, entry);

        let flat = entry.to_json().unwrap();
        assert_eq!(flat["state"], "succeeded");
        let from_flat = Entry::from_json(flat).unwrap();
        assert_eq!(from_flat, entry);

        // Reserved key `_output` inside capability output also round-trips cleanly.
        let mut with_stash_key = Map::new();
        with_stash_key.insert("state".into(), json!("not checked"));
        with_stash_key.insert(RESERVED_OUTPUT_KEY.into(), json!({"nested": 1}));
        let nested_result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: String::new(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: with_stash_key,
        };
        let nested_back: ResultRecorded =
            serde_json::from_value(serde_json::to_value(&nested_result).unwrap()).unwrap();
        assert_eq!(nested_back, nested_result);

        // Failed results with colliding output keys also preserve both envelope and output.
        let failed = ResultRecorded {
            state: TerminalKind::Failed,
            summary: "failed".into(),
            artifacts: vec![],
            error: Some(ResultError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "boom".into(),
                chain: vec![],
                persistence: Persistence::Transient,
            }),
            last_entry: Some(EntryRef {
                seq: Seq::new(12),
                kind: EntryKind::EffectBegun,
            }),
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::from_iter([("state".into(), json!("not checked"))]),
        };
        let failed_entry = sample_entry(failed);
        let failed_back = Entry::from_row(failed_entry.to_row().unwrap()).unwrap();
        assert_eq!(failed_back, failed_entry);
    }

    #[test]
    fn non_colliding_output_omits_reserved_stash_key() {
        let result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "int-9313 is running.".into(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::from_iter([(
                "machine".into(),
                json!({"changed": true, "state": "running"}),
            )]),
        };
        let value = serde_json::to_value(&result).unwrap();
        assert!(value.get(RESERVED_OUTPUT_KEY).is_none());
        assert_eq!(
            value,
            json!({
                "state": "succeeded",
                "summary": "int-9313 is running.",
                "artifacts": [],
                "machine": {"changed": true, "state": "running"},
            })
        );
    }

    #[test]
    fn legacy_clobbered_base_status_row_recovers_as_succeeded() {
        let legacy_payload = json!({
            "artifacts": [],
            "generation_id": "2026-11-26-abc123",
            "generations": [
                {"generation_id": "2026-11-26-abc123", "active": true}
            ],
            "operation_id": "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
            "refresh_outcome": "completed",
            "source_kind": "public",
            "state": "not checked",
            "summary": "Base 2026-11-26-abc123: not checked."
        });

        let row = json!({
            "seq": 1_331_573,
            "operation": "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
            "kind": "result",
            "at": "2026-11-26T12:00:00.000Z",
            "payload": legacy_payload,
        });

        let entry = Entry::from_row(row).unwrap();
        let Body::Result(result) = &entry.body else {
            panic!("expected Body::Result, got {:?}", entry.body);
        };
        assert_eq!(result.state, TerminalKind::Succeeded);
        assert_eq!(result.summary, "Base 2026-11-26-abc123: not checked.");
        assert!(result.artifacts.is_empty());
        assert!(result.error.is_none());
        assert_eq!(result.output.get("state"), Some(&json!("not checked")));
        assert_eq!(
            result.output.get("generation_id"),
            Some(&json!("2026-11-26-abc123"))
        );
        assert_eq!(
            result.output.get("refresh_outcome"),
            Some(&json!("completed"))
        );
        assert_eq!(result.output.get("source_kind"), Some(&json!("public")));
        assert!(!result.output.contains_key(RESERVED_OUTPUT_KEY));

        // Also recovers when `"error": null` is explicitly present.
        let mut with_null_error = legacy_payload.clone();
        with_null_error
            .as_object_mut()
            .unwrap()
            .insert("error".into(), Value::Null);
        let decoded: ResultRecorded = serde_json::from_value(with_null_error).unwrap();
        assert_eq!(decoded.state, TerminalKind::Succeeded);
        assert_eq!(decoded.output.get("state"), Some(&json!("not checked")));
    }

    #[test]
    fn truly_invalid_result_rows_stay_unreadable() {
        let make_row = |payload: Value| {
            json!({
                "seq": 1_331_574,
                "operation": "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
                "kind": "result",
                "at": "2026-11-26T12:00:00.000Z",
                "payload": payload,
            })
        };

        // Missing `state` entirely.
        let missing_state = Entry::from_row(make_row(json!({
            "artifacts": [],
            "summary": "no state"
        })))
        .unwrap_err();
        assert_eq!(missing_state.reason, reason::SW_ENTRY_UNKNOWN);

        // Invalid `state` without `artifacts`.
        let missing_artifacts = Entry::from_row(make_row(json!({
            "state": "not checked",
            "summary": "no artifacts"
        })))
        .unwrap_err();
        assert_eq!(missing_artifacts.reason, reason::SW_ENTRY_UNKNOWN);

        // Invalid `state` with `error` present (could be a future unknown failure TerminalKind).
        let with_error = Entry::from_row(make_row(json!({
            "state": "timed_out",
            "artifacts": [],
            "error": {
                "code": "failed",
                "reason": "SW_EFFECT_FAILED",
                "message": "failed"
            }
        })))
        .unwrap_err();
        assert_eq!(with_error.reason, reason::SW_ENTRY_UNKNOWN);
    }

    #[test]
    fn sqlite_log_reads_legacy_clobbered_and_new_colliding_results() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let (mut store, _) = sw_store::Store::open(&path, &crate::CATALOGUE).unwrap();
        let daemon = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let at: Timestamp = "2026-11-26T12:00:00.000Z".parse().unwrap();
        let mut writer = crate::log::LogWriter::new(daemon, crate::Epoch::FIRST);

        let new_result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "Base g2: not checked.".into(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::from_iter([
                ("state".into(), json!("not checked")),
                ("generation_id".into(), json!("g2")),
            ]),
        };
        let new_entry =
            crate::entry::NewEntry::new(op, at, Body::Result(new_result.clone())).unwrap();
        let legacy_body = json!({
            "artifacts": [],
            "generation_id": "g1",
            "generations": [],
            "operation_id": op.to_string(),
            "refresh_outcome": "completed",
            "source_kind": "public",
            "state": "not checked",
            "summary": "Base g1: not checked."
        })
        .to_string();

        store
            .full(|tx| {
                tx.execute(
                    "INSERT INTO entries (epoch, operation, kind, at, body) VALUES (1, ?1, 'result', ?2, ?3)",
                    (op.to_string(), "2026-11-26T12:00:00.000Z", legacy_body),
                )?;
                writer.append(tx, &[new_entry])?;
                Ok(())
            })
            .unwrap();

        let reader = crate::log::LogReader::new(store.reader().unwrap(), daemon);
        let rows = reader.after(Seq::ZERO, 10).unwrap();
        assert_eq!(rows.len(), 2);

        let legacy_entry = rows[0].entry.as_ref().unwrap();
        let Body::Result(legacy_res) = &legacy_entry.body else {
            panic!("expected Body::Result");
        };
        assert_eq!(legacy_res.state, TerminalKind::Succeeded);
        assert_eq!(legacy_res.output.get("state"), Some(&json!("not checked")));

        let fresh_entry = rows[1].entry.as_ref().unwrap();
        let Body::Result(fresh_res) = &fresh_entry.body else {
            panic!("expected Body::Result");
        };
        assert_eq!(fresh_res, &new_result);
    }

    #[test]
    fn pre_r6_top_level_diagnostic_artifact_user_key_deserializes_losslessly() {
        // Pre-R6 journals could write `"diagnostic_artifact"` directly at top-level as a
        // normal capability output field (e.g. an integer or arbitrary string not in `artifacts`).
        let pre_r6_raw = json!({
            "state": "succeeded",
            "summary": "ok",
            "artifacts": [],
            "diagnostic_artifact": 42
        });
        let decoded: ResultRecorded =
            serde_json::from_value(pre_r6_raw).expect("pre-R6 row must deserialize");
        assert_eq!(decoded.state, TerminalKind::Succeeded);
        assert_eq!(decoded.diagnostic_artifact, None);
        assert_eq!(decoded.output.get("diagnostic_artifact"), Some(&json!(42)));

        // Re-serializing in R6+ stashes the user key under `_output` and round-trips cleanly.
        let re_encoded = serde_json::to_value(&decoded).expect("serialize");
        assert_eq!(re_encoded[RESERVED_OUTPUT_KEY]["diagnostic_artifact"], 42);
        let round_tripped: ResultRecorded = serde_json::from_value(re_encoded).expect("round-trip");
        assert_eq!(round_tripped, decoded);

        // An R6+ `bounded_result_entry` writes `diagnostic_artifact` referencing an artifact in
        // `artifacts` with empty `output` -> decodes structurally as `Some(ev_id)`.
        let ev_id: crate::id::EvidenceId = "ev_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let diag_res = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "truncated".into(),
            artifacts: vec![ArtifactRef {
                reference: ev_id,
                content: sw_digest::digest("{}").unwrap(),
                bytes: 2,
            }],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: Some(ev_id),
            output: Map::new(),
        };
        let encoded_diag = serde_json::to_value(&diag_res).expect("serialize diag");
        assert_eq!(encoded_diag["diagnostic_artifact"], ev_id.to_string());
        let decoded_diag: ResultRecorded =
            serde_json::from_value(encoded_diag).expect("decode diag");
        assert_eq!(decoded_diag.diagnostic_artifact, Some(ev_id));
        assert!(decoded_diag.output.is_empty());

        // Pre-R6 result whose sole user output field is `"diagnostic_artifact": null` must
        // preserve `output["diagnostic_artifact"] == Value::Null` losslessly.
        let pre_r6_null = json!({
            "state": "succeeded",
            "summary": "ok",
            "artifacts": [],
            "diagnostic_artifact": null
        });
        let decoded_null: ResultRecorded =
            serde_json::from_value(pre_r6_null).expect("pre-R6 null row must deserialize");
        assert_eq!(decoded_null.diagnostic_artifact, None);
        assert_eq!(decoded_null.output_artifact, None);
        assert_eq!(
            decoded_null.output.get("diagnostic_artifact"),
            Some(&Value::Null)
        );
    }
}
