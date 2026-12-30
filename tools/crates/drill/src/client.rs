//! Unix-socket client for reading the daemon and managing the drill's due wait.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::Duration;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_client_core::http::{HttpError, escape, request, stream};
use sw_client_core::operations::CANCEL;
use sw_client_core::session::CONTRACT_VERSION;
use sw_client_core::sse::Parser as SseParser;

use crate::DrillError;
use crate::sha256::sha256_digest;
use crate::types::{
    Entry, Identity, Load, Pending, Position, Read, Step, WAIT_CAPABILITY, WAIT_KEY, parse_cursor,
    settled,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const JOURNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const OPERATION_IDLE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Client speaking HTTP/1.1 over the daemon's Unix socket.
#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
    /// Intent key of the drill's own due wait for this run.
    pub key: String,
}

impl Client {
    /// Creates a client targeting `socket` with default key [`WAIT_KEY`].
    pub fn dial(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            key: WAIT_KEY.to_owned(),
        }
    }

    fn do_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Option<T>), DrillError> {
        let encoded = match body {
            Some(v) => Some(
                serde_json::to_vec(v)
                    .map_err(|e| DrillError::Message(format!("marshal request: {e}")))?,
            ),
            None => None,
        };
        let resp = request(
            &self.socket,
            method,
            path,
            encoded.as_deref(),
            REQUEST_TIMEOUT,
        )
        .map_err(|e| DrillError::Message(format!("{method} {path}: {e}")))?;
        let status = resp.status;
        if status >= 300 {
            let text = String::from_utf8_lossy(&resp.body);
            return Err(DrillError::HttpStatus {
                status,
                message: format!("{method} {path}: {status} {}", text.trim()),
            });
        }
        let parsed = serde_json::from_slice::<T>(&resp.body)
            .map_err(|e| DrillError::Message(format!("{method} {path}: {e}")))?;
        Ok((status, Some(parsed)))
    }

    fn do_send(&self, method: &str, path: &str, body: &Value) -> Result<(), DrillError> {
        let encoded = serde_json::to_vec(body)
            .map_err(|e| DrillError::Message(format!("marshal request: {e}")))?;
        let resp = request(&self.socket, method, path, Some(&encoded), REQUEST_TIMEOUT)
            .map_err(|e| DrillError::Message(format!("{method} {path}: {e}")))?;
        if resp.status >= 300 {
            let text = String::from_utf8_lossy(&resp.body);
            return Err(DrillError::HttpStatus {
                status: resp.status,
                message: format!("{method} {path}: {} {}", resp.status, text.trim()),
            });
        }
        Ok(())
    }

    /// Reads the daemon View's single row (identity, heartbeat clock, cursor, client load).
    pub fn daemon(&self) -> Result<(Identity, Timestamp, String, Load), DrillError> {
        let (_, page) = self.do_json::<ViewPage>("GET", "/v1/daemon", None)?;
        let page = page.ok_or_else(|| DrillError::Message("empty daemon View".to_owned()))?;
        if page.rows.len() != 1 {
            return Err(DrillError::Message(format!(
                "the daemon View has {} rows, not one: its first heartbeat has not been read",
                page.rows.len()
            )));
        }
        let row: DaemonRow = serde_json::from_value(page.rows[0].clone())
            .map_err(|e| DrillError::Message(format!("decode daemon row: {e}")))?;
        let id = Identity {
            id: row.current.daemon,
            epoch: row.current.epoch,
            build: row.current.build,
            log: row.current.log,
        };
        let load = Load {
            streams: i64::try_from(row.load.streams.len()).unwrap_or(0),
            exchanges: row.load.exchanges,
            detached: row.load.detached,
        };
        Ok((id, row.observed_at, page.cursor, load))
    }

    /// Reads one Operation, returning `Ok(None)` when it is not a recurring read.
    pub fn read(&self, id: &str) -> Result<Option<Read>, DrillError> {
        let path = format!("/v1/operations/{}", escape(id));
        let (_, op) = self.do_json::<OperationRow>("GET", &path, None)?;
        Ok(op.and_then(|o| o.into_read()))
    }

    /// Looks up the drill's own due wait by `self.key`.
    pub fn mine(&self) -> Result<Option<Read>, DrillError> {
        let path = format!("/v1/intents/{}", escape(&self.key));
        match self.do_json::<OperationRow>("GET", &path, None) {
            Ok((_, Some(op))) => {
                let is_settled = settled(&op.state);
                let Some(mut read) = op.into_read() else {
                    return Ok(None);
                };
                read.mine = true;
                if is_settled { Ok(None) } else { Ok(Some(read)) }
            }
            Ok((_, None)) => Ok(None),
            Err(DrillError::HttpStatus { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn schema_in(&self, capability: &str) -> Result<String, DrillError> {
        let path = format!("/v1/views/registry?capability={}", escape(capability));
        let (_, page) = self.do_json::<ViewPage>("GET", &path, None)?;
        let Some(page) = page else {
            return Err(DrillError::Message(format!(
                "the registry lists no {capability}"
            )));
        };
        for raw in page.rows {
            if let Ok(row) = serde_json::from_value::<RegistryRow>(raw)
                && row.capability == capability
            {
                return Ok(row.schema_in);
            }
        }
        Err(DrillError::Message(format!(
            "the registry lists no {capability}"
        )))
    }

    /// Submits the drill's due wait (`WAIT_CAPABILITY`) under `self.key`.
    pub fn submit(&self, daemon: &str) -> Result<(), DrillError> {
        let schema = self.schema_in(WAIT_CAPABILITY)?;
        let arguments = json!({ "subject": "daemon" });
        let canonical = r#"{"subject":"daemon"}"#;
        let digest = sha256_digest(canonical.as_bytes());
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "key": self.key,
            "capability": WAIT_CAPABILITY,
            "schema": schema,
            "authority": daemon,
            "arguments": arguments,
            "payload_digest": digest,
        });
        self.do_send("POST", "/v1/intents", &body)
    }

    /// Cancels the drill's due wait Operation `id`.
    pub fn cancel(&self, daemon: &str, id: &str) -> Result<(), DrillError> {
        let schema = self
            .schema_in(CANCEL)
            .unwrap_or_else(|_| cancel_schema_digest());
        let digest = sha256_digest(b"{}");
        let body = json!({
            "contract_version": CONTRACT_VERSION,
            "capability": CANCEL,
            "key": format!("cancel-{id}"),
            "arguments": {},
            "authority": daemon,
            "payload_digest": digest,
            "schema": schema,
        });
        let path = format!("/v1/operations/{}/intents", escape(id));
        self.do_send("POST", &path, &body)
    }

    /// Reads pending ownership lookups a provider has not answered.
    pub fn pending(&self) -> Result<Vec<Pending>, DrillError> {
        let (_, page) = self.do_json::<ViewPage>("GET", "/v1/views/ownership", None)?;
        let Some(page) = page else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for raw in page.rows {
            let Ok(row) = serde_json::from_value::<OwnershipRow>(raw) else {
                continue;
            };
            for w in row.in_flight {
                if let (Some(since), Some(budget_ends)) = (w.since, w.budget_ends) {
                    out.push(Pending {
                        operation: w.operation,
                        resource: row.resource.clone(),
                        since,
                        budget_ends,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Reads the daemon's readiness checklist.
    pub fn readiness(&self) -> Result<Vec<Step>, DrillError> {
        let (_, page) =
            self.do_json::<ViewPage>("GET", "/v1/views/readiness?subject=daemon", None)?;
        let Some(page) = page else {
            return Ok(Vec::new());
        };
        let mut steps = Vec::with_capacity(page.rows.len());
        for raw in page.rows {
            if let Ok(step) = serde_json::from_value::<Step>(raw) {
                steps.push(step);
            }
        }
        Ok(steps)
    }

    /// Reads one Operation's full journal from its SSE stream until `: keep-alive`, EOF, or idle.
    pub fn operation_journal(&self, id: &str) -> Result<Vec<Entry>, DrillError> {
        let path = format!("/v1/operations/{}/events", escape(id));
        let mut streaming = stream(&self.socket, &path, REQUEST_TIMEOUT, OPERATION_IDLE_TIMEOUT)
            .map_err(|e| map_http_error(&path, e))?;
        if streaming.status != 200 {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut streaming.body, &mut text);
            return Err(DrillError::HttpStatus {
                status: streaming.status,
                message: format!("GET {path}: {} {}", streaming.status, text.trim()),
            });
        }
        let mut entries = Vec::new();
        let mut parser = SseParser::default();
        let mut line = String::new();
        loop {
            line.clear();
            match streaming.body.read_line(&mut line) {
                Ok(0) => return Ok(entries),
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.starts_with(": keep-alive") {
                        return Ok(entries);
                    }
                    if let Some(frame) = parser.line(trimmed)
                        && let Some(id_str) = frame.id.as_deref()
                        && let Some((_, e)) = decode_sse_entry(id_str, &frame.data)
                    {
                        entries.push(e);
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(entries);
                }
                Err(e) => return Err(DrillError::Message(format!("GET {path}: {e}"))),
            }
        }
    }

    /// Reads the full journals of `ids`, sorted stably in log sequence order.
    pub fn journals(&self, ids: &[String]) -> Result<Vec<Entry>, DrillError> {
        let mut all = Vec::new();
        for id in ids {
            let entries = self.operation_journal(id)?;
            all.extend(entries);
        }
        all.sort_by_key(|e| e.seq);
        Ok(all)
    }

    /// Reads `/v1/events?after=<after>` until an entry reaches or passes `until`.
    pub fn journal(&self, after: &str, until: &str) -> Result<Vec<Entry>, DrillError> {
        let end = parse_cursor(until)?;
        let start = parse_cursor(after)?;
        if start.seq >= end.seq {
            return Ok(Vec::new());
        }
        let path = format!("/v1/events?after={}", escape(after));
        let mut streaming = stream(&self.socket, &path, REQUEST_TIMEOUT, JOURNAL_IDLE_TIMEOUT)
            .map_err(|e| map_http_error(&path, e))?;
        if streaming.status != 200 {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut streaming.body, &mut text);
            return Err(DrillError::HttpStatus {
                status: streaming.status,
                message: format!("GET {path}: {} {}", streaming.status, text.trim()),
            });
        }
        let mut entries = Vec::new();
        let mut parser = SseParser::default();
        let mut line = String::new();
        loop {
            line.clear();
            match streaming.body.read_line(&mut line) {
                Ok(0) => {
                    return Err(DrillError::Message(format!(
                        "the journal stream ended at {} entries before reaching {until}",
                        entries.len()
                    )));
                }
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if let Some(frame) = parser.line(trimmed) {
                        if frame.event == "resnapshot" {
                            return Err(DrillError::NotRetained);
                        }
                        if let Some(id_str) = frame.id.as_deref()
                            && let Some((at, e)) = decode_sse_entry(id_str, &frame.data)
                        {
                            let done = at.seq >= end.seq;
                            entries.push(e);
                            if done {
                                return Ok(entries);
                            }
                        }
                    }
                }
                Err(e) => return Err(DrillError::Message(format!("GET {path}: {e}"))),
            }
        }
    }
}

fn cancel_schema_digest() -> String {
    let canonical = format!(
        r#"{{"$id":"sw:{CANCEL}/in","$schema":"https://json-schema.org/draft/2020-12/schema","capability":"{CANCEL}","properties":{{}},"required":[],"type":"object"}}"#
    );
    sha256_digest(canonical.as_bytes())
}

fn map_http_error(path: &str, err: HttpError) -> DrillError {
    DrillError::Message(format!("GET {path}: {err}"))
}

#[derive(Deserialize)]
struct SseEntry {
    #[serde(default)]
    epoch: i64,
    #[serde(default)]
    seq: i64,
    kind: String,
    #[serde(default)]
    intent: String,
    operation: String,
    at: Timestamp,
    #[serde(default)]
    state: String,
}

pub(crate) fn decode_sse_entry(id_str: &str, data: &str) -> Option<(Position, Entry)> {
    let at = parse_cursor(id_str).ok()?;
    let raw: SseEntry = serde_json::from_str(data).ok()?;
    let _ = (raw.epoch, raw.seq);
    let entry = Entry {
        epoch: at.epoch,
        seq: at.seq,
        kind: raw.kind,
        intent: raw.intent,
        operation: raw.operation,
        at: raw.at,
        state: raw.state,
    };
    Some((at, entry))
}

#[derive(Deserialize)]
struct ViewPage {
    #[serde(default)]
    cursor: String,
    #[serde(default)]
    rows: Vec<Value>,
}

#[derive(Deserialize)]
struct DaemonRow {
    current: DaemonCurrent,
    observed_at: Timestamp,
    load: DaemonLoad,
}

#[derive(Deserialize)]
struct DaemonCurrent {
    daemon: String,
    epoch: i64,
    build: String,
    log: String,
}

#[derive(Deserialize)]
struct DaemonLoad {
    #[serde(default)]
    streams: Vec<Value>,
    #[serde(default)]
    exchanges: i64,
    #[serde(default)]
    detached: i64,
}

#[derive(Deserialize)]
struct OperationRow {
    id: String,
    capability: String,
    state: String,
    #[serde(default)]
    restarts: i64,
    intent: OperationIntent,
    retained: Option<OperationRetained>,
    schedule: Option<OperationSchedule>,
}

impl OperationRow {
    fn into_read(self) -> Option<Read> {
        let sched = self.schedule?;
        Some(Read {
            id: self.id,
            capability: self.capability,
            key: self.intent.key,
            principal: self.intent.principal,
            state: self.state,
            interval_seconds: sched.interval_seconds,
            jitter_seconds: sched.jitter_seconds,
            while_failing_seconds: sched.while_failing_seconds,
            next_at: sched.next_at,
            runs: self.retained.map_or(0, |r| r.runs),
            restarts: self.restarts,
            mine: false,
        })
    }
}

#[derive(Deserialize)]
struct OperationIntent {
    #[serde(default)]
    key: String,
    #[serde(default)]
    principal: String,
}

#[derive(Deserialize)]
struct OperationRetained {
    #[serde(default)]
    runs: i64,
}

#[derive(Deserialize)]
struct OperationSchedule {
    #[serde(default)]
    interval_seconds: i64,
    #[serde(default)]
    jitter_seconds: i64,
    #[serde(default)]
    while_failing_seconds: i64,
    next_at: Option<Timestamp>,
}

#[derive(Deserialize)]
struct RegistryRow {
    capability: String,
    schema_in: String,
}

#[derive(Deserialize)]
struct OwnershipRow {
    resource: String,
    #[serde(default)]
    in_flight: Vec<InFlightRow>,
}

#[derive(Deserialize)]
struct InFlightRow {
    operation: String,
    since: Option<Timestamp>,
    budget_ends: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::decode_sse_entry;
    use crate::types::{Entry, Observation};

    #[test]
    fn sse_decoder_defaults_epoch_and_seq_while_persisted_entry_is_strict() {
        let raw = r#"{"kind":"result","operation":"op_123","at":"2026-11-11T09:00:00Z"}"#;
        let (pos, entry) = decode_sse_entry("dmn_A:3:42", raw).expect("decode SSE");
        assert_eq!(pos.epoch, 3);
        assert_eq!(pos.seq, 42);
        assert_eq!(entry.epoch, 3);
        assert_eq!(entry.seq, 42);
        assert_eq!(entry.kind, "result");
        assert_eq!(entry.operation, "op_123");

        assert!(
            decode_sse_entry(
                "dmn_A:3:42",
                r#"{"operation":"op_123","at":"2026-11-11T09:00:00Z"}"#
            )
            .is_none()
        );
        assert!(
            decode_sse_entry(
                "dmn_A:3:42",
                r#"{"kind":"result","at":"2026-11-11T09:00:00Z"}"#
            )
            .is_none()
        );

        for bad in [
            r#"{"kind":"result","operation":"op_123","at":"2026-11-11T09:00:00Z"}"#,
            r#"{"epoch":3,"kind":"result","operation":"op_123","at":"2026-11-11T09:00:00Z"}"#,
            r#"{"epoch":3,"seq":42,"operation":"op_123","at":"2026-11-11T09:00:00Z"}"#,
            r#"{"epoch":3,"seq":42,"kind":"result","at":"2026-11-11T09:00:00Z"}"#,
        ] {
            assert!(
                serde_json::from_str::<Entry>(bad).is_err(),
                "persisted Entry accepted incomplete JSON: {bad}"
            );
        }

        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../internal/drill/testdata/mac-restart-2026-11-12.json");
        let raw_obs = fs::read(&path).expect("read mac-restart fixture");
        for field in ["kind", "operation"] {
            let mut value: serde_json::Value =
                serde_json::from_slice(&raw_obs).expect("parse fixture JSON");
            let entry = value["journal"][0].as_object_mut().expect("journal[0]");
            entry.remove(field);
            assert!(
                serde_json::from_value::<Observation>(value).is_err(),
                "Observation accepted journal entry missing {field}"
            );
        }
    }
}
