//! Operation records and the Operation Intents: cancel, answer (fixtures decision 17),
//! undo, migrate, abandon and trigger, and give-way to the daemon's lifetime Operation.
//! Each is persisted under its Operation before it is sent, as a root Intent is. A cancel
//! is keyed `cancel-<client>`, so a repeated cancel from one client is one Intent; it stays
//! requested (`accepted`) until the Operation's record or journal shows the Operation ended,
//! and only then is it `settled`. An answer is keyed by its attempt, as decision 9 says.
//! An answer that carries a one-time code is persisted without it: the code goes once in
//! the request body and the store keeps only that it was sent. Undo, migrate and abandon
//! are keyed by the Operation as `forge operation` keys them, so the app and the CLI name
//! the same Intent. A trigger is keyed fresh each time, as `forge --refresh` keys it: each
//! asks for one more read.

use crate::core::{
    CancelStatus, Inner, OperationRecord, Outcome, ReconcileReason, Submission, operation_record,
};
use crate::error::{CoreError, Result};
use crate::http::escape;
use crate::store::{IntentRecord, IntentState};
use serde_json::Value;
use sw_digest::{Payload, digest};

pub const CANCEL: &str = sw_names::KERNEL_OPERATION_CANCEL_V1;
pub const ANSWER: &str = sw_names::KERNEL_OPERATION_ANSWER_V1;
pub const GIVE_WAY: &str = sw_names::KERNEL_OPERATION_GIVE_WAY_V1;
pub const UNDO: &str = sw_names::KERNEL_OPERATION_UNDO_V1;
// ast-grep-ignore: no-capability-literal-rust -- home(names): kernel.operation.migrate.v1 is no registry row and no Operation Intent: the kernel's generations View offers it, so forge-names has no constant
pub const MIGRATE: &str = "kernel.operation.migrate.v1";
pub const ABANDON: &str = sw_names::KERNEL_OPERATION_ABANDON_V1;
pub const TRIGGER: &str = sw_names::KERNEL_OPERATION_TRIGGER_V1;

/// What the store keeps of an answer's one-time code.
const CODE_NOT_KEPT: &str = "(sent once, not kept)";

/// Default bounded server-side output hydration limit (4 MiB) requested on Operation GETs.
/// Stays comfortably inside `http::MAX_BODY` (8 MiB) while collapsing spilled-output reads
/// into one round-trip.
pub const DEFAULT_HYDRATE_MAX_BYTES: usize = 4 * 1024 * 1024;

impl Inner {
    /// One Operation record, requesting bounded server-side output hydration up to
    /// [`DEFAULT_HYDRATE_MAX_BYTES`] (4 MiB). A terminal one settles the Intents that name it.
    pub fn operation(&self, id: &str) -> Result<OperationRecord> {
        self.operation_with_hydrate(id, Some(DEFAULT_HYDRATE_MAX_BYTES))
    }

    /// One Operation record as stored in the journal (omits `?hydrate_max_bytes`, keeping raw
    /// `output_artifact` pointers intact).
    pub fn operation_raw(&self, id: &str) -> Result<OperationRecord> {
        self.operation_with_hydrate(id, None)
    }

    /// One Operation record with an optional server-side output hydration limit.
    pub fn operation_with_hydrate(
        &self,
        id: &str,
        hydrate_max_bytes: Option<usize>,
    ) -> Result<OperationRecord> {
        let target = match hydrate_max_bytes {
            Some(max_bytes) => {
                format!(
                    "/v1/operations/{}?hydrate_max_bytes={max_bytes}",
                    escape(id)
                )
            }
            None => format!("/v1/operations/{}", escape(id)),
        };
        let extra_owned = self.context_headers();
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (response, doc) = self
            .session
            .json_with_headers("GET", &target, None, &extra_refs)?;
        self.answered();
        let mut op = operation_record(String::from_utf8_lossy(&response.body).into_owned())?;
        if let Some(max_bytes) = hydrate_max_bytes.filter(|&n| n > 0)
            && op.terminal
        {
            self.hydrate_output_artifact(&mut op, doc, max_bytes);
        }
        self.note_operation(&op);
        Ok(op)
    }

    /// Persists and sends an Intent under an Operation. `kept` is what the store keeps of
    /// the arguments when it is not all of them; the request body carries `arguments`.
    fn operation_intent(
        &self,
        operation: &str,
        capability: &str,
        key: &str,
        arguments: &str,
        kept: Option<&str>,
    ) -> Result<Submission> {
        let value: serde_json::Value =
            serde_json::from_str(arguments).map_err(|e| CoreError::Invalid {
                detail: format!("the arguments are not JSON: {e}"),
            })?;
        if !value.is_object() {
            return Err(CoreError::Invalid {
                detail: "the arguments are a JSON object".into(),
            });
        }
        let payload = digest::<Payload>(arguments)?.to_string();
        // Bound first: a guard in the if-let scrutinee would hold the store through send.
        let existing = self.store().get(Some(operation), key)?;
        if let Some(existing) = existing {
            if existing.payload_digest != payload || existing.capability != capability {
                return Err(CoreError::KeyReused {
                    key: key.to_string(),
                    capability: existing.capability,
                });
            }
            if existing.state != IntentState::Draft {
                let now = self.now();
                let daemon = self.session.negotiate(now)?;
                if daemon.id != existing.authority {
                    return Ok(Submission {
                        intent: existing,
                        outcome: Outcome::ReconciliationRequired,
                        new_operation: false,
                        reason: Some(ReconcileReason::OtherAuthority),
                        operation: None,
                        refusal: None,
                    });
                }
                return Ok(self.send_with(existing, false, kept.map(|_| arguments)));
            }
        }
        let now = self.now();
        let daemon = self.session.daemon(now)?;
        let schema = self.schema_in(&daemon, capability, &value)?;
        let record = IntentRecord {
            key: key.to_string(),
            parent: Some(operation.to_string()),
            capability: capability.to_string(),
            authority: daemon.id.clone(),
            epoch: daemon.epoch,
            payload_digest: payload,
            schema,
            arguments: kept.unwrap_or(arguments).to_string(),
            state: IntentState::Sent,
            operation: Some(operation.to_string()),
            created_ms: now,
            sent_ms: Some(now),
            expires_ms: Some(now.saturating_add(self.cfg.receipt_ttl_ms as i64)),
            detail: None,
        };
        self.store().put(&record)?;
        Ok(self.send_with(record, true, kept.map(|_| arguments)))
    }

    /// Requests a cancel. The Intent stays `accepted` while the cancel is requested.
    pub fn cancel(&self, operation: &str) -> Result<CancelStatus> {
        let key = format!("cancel-{}", self.cfg.client);
        let submission = self.operation_intent(operation, CANCEL, &key, "{}", None)?;
        let mut intent = submission.intent;
        let mut op = submission.operation;
        if intent.state == IntentState::Settled {
            // The Operation was already terminal: that is what confirms the cancel.
        } else if let Some(record) = op.as_ref().filter(|o| o.terminal) {
            self.note_operation(record);
        } else if submission.outcome == Outcome::Accepted {
            // Confirmed only by the Operation's own record or journal, never by the 202.
            if let Ok(now) = self.operation(operation) {
                op = Some(now);
            }
        }
        if let Some(stored) = self.store().get(Some(operation), &key)? {
            intent = stored;
        }
        Ok(CancelStatus {
            intent,
            outcome: submission.outcome,
            operation: op,
            refusal: submission.refusal,
        })
    }

    /// Asks the daemon on the socket to give way, as `forge daemon install` does after it
    /// repoints the build symlink: the Intent goes to the daemon's lifetime Operation, which
    /// is the daemon's ID, and the daemon admits it from its own user only. The next
    /// connection starts the build the symlink names.
    pub fn give_way(&self) -> Result<Submission> {
        let daemon = self.session.negotiate(self.now())?;
        self.remember_daemon(&daemon);
        let key = format!("give-way-{}", self.new_key());
        let arguments = serde_json::json!({ "daemon": daemon.id }).to_string();
        self.operation_intent(&daemon.id, GIVE_WAY, &key, &arguments, None)
    }

    /// Answers the interaction a waiting Operation asked, for one attempt.
    pub fn answer(&self, operation: &str, attempt: &str, arguments: &str) -> Result<Submission> {
        if !crate::core::valid_key(attempt) {
            return Err(CoreError::Invalid {
                detail: format!("{attempt:?} is not an attempt"),
            });
        }
        let value: serde_json::Value =
            serde_json::from_str(arguments).map_err(|e| CoreError::Invalid {
                detail: format!("the arguments are not JSON: {e}"),
            })?;
        // A code goes once, in the body; the store keeps the answer without it.
        let kept = value.get("code").map(|_| {
            let mut kept = value.clone();
            kept["code"] = CODE_NOT_KEPT.into();
            kept.to_string()
        });
        self.operation_intent(operation, ANSWER, attempt, arguments, kept.as_deref())
    }

    /// Asks the daemon to reverse a settled Operation through the compensation its
    /// capability declares. The answer is the reverse Operation, or `no-compensation`.
    pub fn undo(&self, operation: &str) -> Result<Submission> {
        let arguments = serde_json::json!({ "operation": operation }).to_string();
        self.operation_intent(
            operation,
            UNDO,
            &format!("undo-{operation}"),
            &arguments,
            None,
        )
    }

    /// Moves an Operation in flight to the Generation `to` names, a JSON object such as
    /// `{"registry": 28}`, through its capability's checked-in migration step.
    pub fn migrate(&self, operation: &str, to: &str) -> Result<Submission> {
        let target: serde_json::Value =
            serde_json::from_str(to).map_err(|e| CoreError::Invalid {
                detail: format!("the target Generation is not JSON: {e}"),
            })?;
        if !target.is_object() {
            return Err(CoreError::Invalid {
                detail: "the target Generation is a JSON object".into(),
            });
        }
        let key = match target.get("registry").and_then(serde_json::Value::as_i64) {
            Some(registry) => format!("migrate-{operation}-{registry}"),
            None => {
                let digest = digest::<Payload>(to)?.to_string();
                let hex = digest.trim_start_matches("sha256:");
                format!("migrate-{operation}-{}", &hex[..hex.len().min(12)])
            }
        };
        let arguments = serde_json::json!({ "to": target }).to_string();
        self.operation_intent(operation, MIGRATE, &key, &arguments, None)
    }

    /// Fails an Operation in flight, recording what abandoning it leaves behind.
    pub fn abandon(&self, operation: &str, consequence: &str) -> Result<Submission> {
        if consequence.trim().is_empty() {
            return Err(CoreError::Invalid {
                detail: "an abandon records its consequence".into(),
            });
        }
        let arguments = serde_json::json!({ "consequence": consequence }).to_string();
        self.operation_intent(
            operation,
            ABANDON,
            &format!("abandon-{operation}"),
            &arguments,
            None,
        )
    }

    /// Asks a recurring Operation, such as an observation a View folds, to run its next
    /// read now. The daemon still charges the read to its source's budget.
    pub fn trigger(&self, operation: &str) -> Result<Submission> {
        let key = format!("trigger-{}", self.new_key());
        self.operation_intent(operation, TRIGGER, &key, "{}", None)
    }
}

/// Extracted interaction details from a waiting [`OperationRecord`] JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionPrompt {
    /// Attempt key to pass to `core.answer(op_id, attempt, ...)`.
    pub attempt: String,
    /// Interaction kind (`confirm`, `browser_sign_in`, `code_entry`, `mfa`, `input`, `select`, or `""` for decision ask).
    pub kind: String,
    /// Human-readable purpose message.
    pub purpose: String,
    /// True when the input should be treated as secret.
    pub secret: bool,
}

/// Extracts an open interaction/decision prompt from a waiting [`OperationRecord`].
pub fn extract_interaction_prompt(op: &OperationRecord) -> Option<InteractionPrompt> {
    if op.state != "waiting" {
        return None;
    }
    let val: Value = serde_json::from_str(&op.body).ok()?;
    let attempt = val
        .get("waiting")
        .and_then(|w| w.get("subjects"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(|s| s.get("subject").and_then(Value::as_str))
                .find_map(|s| s.strip_prefix("attempt:").and_then(|r| r.split('/').nth(1)))
        })
        .unwrap_or("")
        .to_owned();
    let interaction = val.get("interaction").filter(|v| !v.is_null());
    if attempt.is_empty() && interaction.is_none() {
        return None;
    }
    let kind = interaction
        .and_then(|i| i.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let purpose = interaction
        .and_then(|i| i.get("purpose"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let secret = interaction
        .and_then(|i| i.get("secret_path"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty() && s != "none");
    Some(InteractionPrompt {
        attempt,
        kind,
        purpose,
        secret,
    })
}

#[cfg(test)]
mod tests {
    use crate::core::default_config;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn operation_requests_bounded_hydration_and_raw_omits_query() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sw.sock");
        let store = dir.path().join("store.db");
        let listener = UnixListener::bind(&sock).unwrap();

        let sample_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-operation-start-settled.json"
        );
        let sample_raw = std::fs::read_to_string(sample_path).unwrap();
        let sample: serde_json::Value = serde_json::from_str(&sample_raw).unwrap();
        let op_id = sample["id"].as_str().unwrap().to_string();

        let seen_targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_targets);
        let sample_clone = sample.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).unwrap();
                    if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                        break;
                    }
                }
                seen_clone.lock().unwrap().push(target.clone());

                if target.starts_with("/v1/views/evidence") {
                    let body =
                        r#"{"code":"failed","reason":"SW_EVIDENCE_UNKNOWN","message":"not found"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                    continue;
                }

                let mut body_val = sample_clone.clone();
                if target.contains("hydrate_max_bytes=4194304") {
                    body_val["result"] = serde_json::json!({
                        "summary": "done",
                        "stdout": "inline-server-hydrated"
                    });
                } else {
                    body_val["result"] = serde_json::json!({
                        "summary": "done",
                        "output_artifact": "ev_raw_1",
                        "artifacts": [{"reference": "ev_raw_1"}]
                    });
                }
                let body = body_val.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let cfg = default_config(
            sock.to_string_lossy().into_owned(),
            store.to_string_lossy().into_owned(),
            "test-client".into(),
        );
        let core = crate::Core::new(cfg).unwrap();

        let hydrated = core.operation(op_id.clone()).unwrap();
        let hydrated_json: serde_json::Value = serde_json::from_str(&hydrated.body).unwrap();
        assert_eq!(hydrated_json["result"]["stdout"], "inline-server-hydrated");
        assert!(hydrated_json["result"].get("output_artifact").is_none());

        let raw = core.operation_raw(op_id.clone()).unwrap();
        let raw_json: serde_json::Value = serde_json::from_str(&raw.body).unwrap();
        assert_eq!(raw_json["result"]["output_artifact"], "ev_raw_1");

        let custom = core
            .inner
            .operation_with_hydrate(&op_id, Some(65_536))
            .unwrap();
        let custom_json: serde_json::Value = serde_json::from_str(&custom.body).unwrap();
        assert_eq!(custom_json["result"]["output_artifact"], "ev_raw_1");

        server.join().unwrap();

        let targets = seen_targets.lock().unwrap();
        assert_eq!(targets.len(), 4);
        assert_eq!(
            targets[..3],
            [
                format!("/v1/operations/{op_id}?hydrate_max_bytes=4194304"),
                format!("/v1/operations/{op_id}"),
                format!("/v1/operations/{op_id}?hydrate_max_bytes=65536"),
            ]
        );
        assert!(targets[3].starts_with("/v1/views/evidence?"));
    }

    #[test]
    fn operation_falls_back_to_evidence_and_relocates_envelope_keys() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sw.sock");
        let store = dir.path().join("store.db");
        let listener = UnixListener::bind(&sock).unwrap();

        let sample_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-operation-start-settled.json"
        );
        let sample_raw = std::fs::read_to_string(sample_path).unwrap();
        let sample: serde_json::Value = serde_json::from_str(&sample_raw).unwrap();
        let op_id = sample["id"].as_str().unwrap().to_string();

        let full_stdout = format!("{}{}", "X".repeat(5000), "Y".repeat(5000));
        let full_stdout_srv = full_stdout.clone();
        let sample_clone = sample.clone();

        // Sequence of 6 requests:
        // 1. GET /v1/operations/{id}?hydrate_max_bytes=4194304 -> spilled output_artifact
        // 2. GET /v1/views/evidence?...&selector=%2F -> partial preview of /stdout + colliding /state
        // 3. GET /v1/views/evidence?...&selector=%2Fstdout -> chunk 1 + continuation
        // 4. GET /v1/views/evidence?...&selector=%2Fstdout&cursor=p2 -> chunk 2
        // 5. GET /v1/views/evidence?...&selector=%2Fstate -> full /state string
        // 6. GET /v1/operations/{id} (operation_raw) -> leaves output_artifact untouched with 0 evidence reads
        let server = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).unwrap();
                    if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                        break;
                    }
                }

                let body_val = if target.starts_with("/v1/operations/") {
                    let mut b = sample_clone.clone();
                    b["result"] = serde_json::json!({
                        "summary": "spilled >4MiB",
                        "output_artifact": "ev_big_rust_1",
                        "artifacts": [{"reference": "ev_big_rust_1"}]
                    });
                    b
                } else if target.contains("selector=%2Fstdout") && target.contains("cursor=p2") {
                    serde_json::json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_r:1:13",
                        "rows": [{"selector": "/stdout", "offset": 5000, "text": &full_stdout_srv[5000..]}]
                    })
                } else if target.contains("selector=%2Fstdout") {
                    serde_json::json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_r:1:12",
                        "rows": [{"selector": "/stdout", "offset": 0, "text": &full_stdout_srv[..5000]}],
                        "omissions": {
                            "continuation": "p2",
                            "detail": "Parts of ev_big_rust_1 past the budget; read on from the continuation."
                        }
                    })
                } else if target.contains("selector=%2Fstate") {
                    serde_json::json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_r:1:14",
                        "rows": [{"selector": "/state", "value": "running"}]
                    })
                } else {
                    serde_json::json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_r:1:11",
                        "coverage": [{"source": "evidence", "complete": false}],
                        "omissions": {
                            "bytes": 2000,
                            "detail": "Inline evidence exceeded the 8192-byte budget (2000 bytes omitted)"
                        },
                        "rows": [
                            {"selector": "/status", "value": 0},
                            {"selector": "/stdout", "value": "X...[truncated]...Y"},
                            {"selector": "/state", "value": "running"}
                        ]
                    })
                };

                let body = body_val.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let cfg = default_config(
            sock.to_string_lossy().into_owned(),
            store.to_string_lossy().into_owned(),
            "test-client".into(),
        );
        let core = crate::Core::new(cfg).unwrap();

        let hydrated = core.operation(op_id.clone()).unwrap();
        let json: serde_json::Value = serde_json::from_str(&hydrated.body).unwrap();
        assert_eq!(json["result"]["status"], 0);
        assert_eq!(json["result"]["stdout"], full_stdout);
        assert_eq!(json["result"]["summary"], "spilled >4MiB");
        assert!(json["result"].get("output_artifact").is_none());
        assert_eq!(json["result"]["_output"]["state"], "running");

        let raw = core.operation_raw(op_id).unwrap();
        let raw_json: serde_json::Value = serde_json::from_str(&raw.body).unwrap();
        assert_eq!(raw_json["result"]["output_artifact"], "ev_big_rust_1");
        assert!(raw_json["result"].get("stdout").is_none());

        server.join().unwrap();
    }
}
