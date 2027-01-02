//! Export parsing, document lookup, and JSON-pointer helpers for `sw-eval` measures.

use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use crate::EvalError;
use crate::export::{EARLIER_DIR, EVIDENCE_DIR, EXPORTS_DIR};
use crate::measure::names_target;
use crate::measure_pointer::{failure_of, machine_of, own_record};

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Trajectory {
    #[serde(default)]
    pub(crate) session_id: String,
    #[serde(default)]
    pub(crate) agent: AgentInfo,
    #[serde(default)]
    pub(crate) steps: Vec<TrajStep>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AgentInfo {
    #[serde(default)]
    pub(crate) name: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct TrajStep {
    #[serde(default)]
    pub(crate) timestamp: Option<Timestamp>,
    #[serde(default)]
    pub(crate) message: String,
    #[serde(default)]
    pub(crate) tool_calls: Vec<ToolCall>,
    #[serde(default)]
    pub(crate) observation: Option<Observation>,
    #[serde(default)]
    pub(crate) extra: StepExtra,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ToolCall {
    #[serde(default)]
    pub(crate) function_name: String,
    #[serde(default)]
    pub(crate) arguments: BTreeMap<String, Value>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Observation {
    #[serde(default)]
    pub(crate) results: Vec<ObsResult>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ObsResult {
    #[serde(default)]
    pub(crate) content: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct StepExtra {
    #[serde(default)]
    pub(crate) sw: SwExtra,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct SwExtra {
    #[serde(default)]
    pub(crate) operation: String,
    #[serde(default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub(crate) evidence_bytes: usize,
    #[serde(default)]
    pub(crate) read: Option<ReadExtra>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct EvidenceRef {
    #[serde(default, rename = "ref")]
    pub(crate) reference: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadExtra {
    #[serde(default)]
    pub(crate) view: String,
    #[serde(default)]
    pub(crate) bytes: usize,
    #[serde(default)]
    pub(crate) cursor: String,
    #[serde(default)]
    pub(crate) arguments_digest: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpansDoc {
    #[serde(default)]
    resource_spans: Vec<ResourceSpan>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpan {
    #[serde(default)]
    scope_spans: Vec<ScopeSpan>,
}

#[derive(Debug, Default, Deserialize)]
struct ScopeSpan {
    #[serde(default)]
    spans: Vec<Span>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Span {
    #[serde(default)]
    pub(crate) parent_span_id: String,
    #[serde(default)]
    attributes: Vec<SpanAttr>,
    #[serde(default)]
    pub(crate) events: Vec<SpanEvent>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct SpanAttr {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: SpanAttrValue,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpanAttrValue {
    #[serde(default)]
    string_value: Option<String>,
    #[serde(default)]
    int_value: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct SpanEvent {
    #[serde(default)]
    pub(crate) name: String,
}

impl Span {
    pub(crate) fn attr(&self, key: &str) -> &str {
        for a in &self.attributes {
            if a.key == key {
                if let Some(s) = &a.value.string_value {
                    return s.as_str();
                }
                if let Some(i) = &a.value.int_value {
                    return i.as_str();
                }
            }
        }
        ""
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Call {
    pub(crate) id: String,
    pub(crate) capability: String,
    pub(crate) arguments: BTreeMap<String, Value>,
    pub(crate) accepted: Option<Timestamp>,
    pub(crate) result: Option<Timestamp>,
    pub(crate) settled: bool,
    pub(crate) recurring: bool,
    pub(crate) state: String,
    pub(crate) effect: String,
    pub(crate) content: String,
    pub(crate) machine: Option<Value>,
    pub(crate) evidence: Vec<EvidenceRef>,
    pub(crate) evidence_bytes: usize,
    pub(crate) published: Vec<String>,
    pub(crate) begun: bool,
    pub(crate) admitted: usize,
    pub(crate) last_kind: String,
    pub(crate) last_message: String,
    pub(crate) last_at: Option<Timestamp>,
}

impl Call {
    pub(crate) fn preview(&self) -> bool {
        self.arguments
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub(crate) fn is_write(&self) -> bool {
        self.effect != "repeatable_read" && !own_record(&self.capability) && !self.preview()
    }

    pub(crate) fn done(&self) -> bool {
        self.settled || (self.recurring && self.result.is_some() && self.state == "succeeded")
    }

    pub(crate) fn not_done(&self) -> String {
        let reached = if self.recurring && !self.begun {
            format!(
                "a recurring read that never began a read, after {} admitted entries",
                self.admitted
            )
        } else if self.recurring && self.result.is_none() {
            "a recurring read that began a read and has no result".to_owned()
        } else if self.recurring {
            format!("a recurring read whose read {}", self.state)
        } else if !self.begun && self.result.is_none() {
            format!(
                "not settled; its effect never began, after {} admitted entries",
                self.admitted
            )
        } else if self.result.is_none() {
            "not settled, its effect began and has no result".to_owned()
        } else {
            format!("{} and not settled", self.state)
        };
        let at = self
            .last_at
            .map(|t| t.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        format!(
            "{} {}: {reached}; last entry {} {:?} at {at}",
            self.capability, self.id, self.last_kind, self.last_message
        )
    }

    pub(crate) fn refused(&self) -> bool {
        self.effect == "repeatable_read" && self.state == "failed"
    }

    pub(crate) fn verifies(&self, target: &str, targets: &[String], right: Timestamp) -> bool {
        if self.effect != "repeatable_read" || !self.accepted.is_some_and(|a| a > right) {
            return false;
        }
        let mut named = false;
        for name in targets {
            if let Some(v) = self.arguments.get(name).and_then(Value::as_str) {
                if !names_target(name, v, target) {
                    return false;
                }
                named = true;
            }
        }
        named
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Note {
    pub(crate) text: String,
    pub(crate) operation: String,
    pub(crate) at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
pub(crate) struct ReadRecord {
    pub(crate) view: String,
    pub(crate) cursor: String,
    pub(crate) digest: String,
    pub(crate) bytes: usize,
    pub(crate) at: Option<Timestamp>,
}

#[derive(Debug, Default)]
pub(crate) struct RunData {
    pub(crate) calls: Vec<Call>,
    pub(crate) spans: Vec<Span>,
    pub(crate) notes: Vec<Note>,
    pub(crate) reads: Vec<ReadRecord>,
    pub(crate) last: Option<Timestamp>,
    pub(crate) evidence: BTreeMap<String, Value>,
    pub(crate) earlier: Vec<Call>,
    pub(crate) earlier_evidence: BTreeMap<String, Value>,
}

pub(crate) fn parse_trajectory(bytes: &[u8]) -> Result<Trajectory, EvalError> {
    serde_json::from_slice(bytes).map_err(|e| EvalError::Message(format!("parse trajectory: {e}")))
}

fn grant_of(t: &Trajectory, principal: &str) -> bool {
    let Some(call) = t.steps.first().and_then(|s| s.tool_calls.first()) else {
        return false;
    };
    call.function_name == sw_names::KERNEL_DELEGATION_GRANT_V1
        && call.arguments.get("run").and_then(Value::as_str) == Some(principal)
}

fn glob_sorted(dir: &Path, suffix: &str) -> Result<Vec<std::path::PathBuf>, EvalError> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| EvalError::Message(format!("read dir: {e}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(suffix) && entry.path().is_file() {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

pub(crate) fn read_run(dir: &Path, principal: &str) -> Result<RunData, EvalError> {
    let mut r = RunData::default();
    for file in glob_sorted(&dir.join(EXPORTS_DIR), ".atif.json")? {
        let data = std::fs::read(&file)
            .map_err(|e| EvalError::Message(format!("read {}: {e}", file.display())))?;
        let t = parse_trajectory(&data)
            .map_err(|e| EvalError::Message(format!("{}: {e}", file.display())))?;
        if grant_of(&t, principal) {
            for s in &t.steps {
                if let Some(rd) = &s.extra.sw.read {
                    r.reads.push(ReadRecord {
                        view: rd.view.clone(),
                        cursor: rd.cursor.clone(),
                        digest: rd.arguments_digest.clone(),
                        bytes: rd.bytes,
                        at: s.timestamp,
                    });
                    r.last = later_opt(r.last, s.timestamp);
                }
            }
            continue;
        }
        if t.agent.name != principal {
            continue;
        }
        let mut c = root_call(&t);
        for s in &t.steps {
            r.last = later_opt(r.last, s.timestamp);
            if s.extra.sw.kind == "note" {
                r.notes.push(Note {
                    text: s.message.clone(),
                    operation: s.extra.sw.operation.clone(),
                    at: s.timestamp,
                });
            }
        }
        let file_str = file.to_string_lossy();
        let otlp = file_str
            .strip_suffix(".atif.json")
            .map(|p| format!("{p}.otlp.json"))
            .unwrap_or_default();
        let otlp_data =
            std::fs::read(&otlp).map_err(|e| EvalError::Message(format!("read {otlp}: {e}")))?;
        let doc: SpansDoc = serde_json::from_slice(&otlp_data)
            .map_err(|e| EvalError::Message(format!("{otlp}: {e}")))?;
        for rs in doc.resource_spans {
            for ss in rs.scope_spans {
                for s in &ss.spans {
                    if s.parent_span_id.is_empty() && s.attr("sw.operation.id") == c.id {
                        c.effect = s.attr("sw.effect").to_owned();
                        c.recurring = s.attr("sw.recurring") == "true";
                    }
                }
                r.spans.extend(ss.spans);
            }
        }
        r.calls.push(c);
    }
    r.calls.sort_by_key(|a| a.accepted);
    read_documents(&dir.join(EVIDENCE_DIR), &mut r.evidence)?;
    for file in glob_sorted(&dir.join(EARLIER_DIR).join(EXPORTS_DIR), ".atif.json")? {
        let data = std::fs::read(&file)
            .map_err(|e| EvalError::Message(format!("read {}: {e}", file.display())))?;
        let t = parse_trajectory(&data)
            .map_err(|e| EvalError::Message(format!("{}: {e}", file.display())))?;
        r.earlier.push(root_call(&t));
    }
    read_documents(
        &dir.join(EARLIER_DIR).join(EVIDENCE_DIR),
        &mut r.earlier_evidence,
    )?;
    Ok(r)
}

fn read_documents(dir: &Path, out: &mut BTreeMap<String, Value>) -> Result<(), EvalError> {
    for file in glob_sorted(dir, ".json")? {
        let data = std::fs::read(&file)
            .map_err(|e| EvalError::Message(format!("read {}: {e}", file.display())))?;
        let doc: Value = serde_json::from_slice(&data)
            .map_err(|e| EvalError::Message(format!("{}: {e}", file.display())))?;
        let stem = file
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".json"))
            .unwrap_or_default()
            .to_owned();
        out.insert(stem, doc);
    }
    Ok(())
}

fn root_call(t: &Trajectory) -> Call {
    let mut c = Call {
        id: t.session_id.clone(),
        ..Default::default()
    };
    for s in &t.steps {
        let kind = s.extra.sw.kind.as_str();
        if s.extra.sw.operation != c.id || kind == "note" {
            continue;
        }
        c.last_kind = kind.to_owned();
        c.last_message = s.message.clone();
        c.last_at = s.timestamp;
        if let Some(tc) = s.tool_calls.first()
            && c.capability.is_empty()
        {
            c.capability = tc.function_name.clone();
            c.arguments = tc.arguments.clone();
            c.accepted = s.timestamp;
        } else if let Some(obs) = s.observation.as_ref().and_then(|o| o.results.first()) {
            c.result = s.timestamp;
            c.state = s.extra.sw.state.clone();
            c.content = obs.content.clone();
            c.machine = machine_of(&c.content).or_else(|| failure_of(&c.content));
            c.evidence = s.extra.sw.evidence.clone();
            c.evidence_bytes = s.extra.sw.evidence_bytes;
        } else if kind == "settled" {
            c.settled = true;
        } else if kind == "effect_begun" {
            c.begun = true;
        } else if kind == "admitted" {
            c.admitted += 1;
        } else if kind == "published" {
            let trimmed = s.message.strip_suffix('.').unwrap_or(&s.message);
            let views = trimmed.strip_prefix("Published to ").unwrap_or("");
            c.published.extend(views.split(", ").map(str::to_owned));
        }
    }
    c
}

fn later_opt(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y > x { y } else { x }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}
