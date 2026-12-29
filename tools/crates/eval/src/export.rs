//! Export collection from `swd` Views and copying of earlier runs on the same store.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value};
use sw_client_core::http;
use sw_tools_core::atomic::{ensure_dir, write_atomic};

use crate::EvalError;
use crate::measure::parse_trajectory;
use crate::world::query_escape;

/// Record JSON filename.
pub const RECORD_FILE: &str = "record.json";
/// Rescored JSON filename.
pub const RESCORED_FILE: &str = "rescored.json";
/// Hook report JSON filename.
pub const HOOK_REPORT_FILE: &str = "hook-report.json";
/// Exports subdirectory.
pub const EXPORTS_DIR: &str = "exports";
/// Evidence subdirectory.
pub const EVIDENCE_DIR: &str = "evidence";
/// Earlier runs subdirectory.
pub const EARLIER_DIR: &str = "earlier";

const FORMAT_ATIF: &str = "atif";
const FORMAT_OTLP_JSON: &str = "otlp-json";

/// Reads JSON from `swd`'s local HTTP API over a Unix socket.
pub trait DaemonClient {
    /// Performs `GET <path>` and decodes the JSON response body.
    fn get_json(&self, path: &str) -> Result<Value, EvalError>;
}

/// [`DaemonClient`] backed by `sw_client_core::http` over a Unix socket.
#[derive(Debug, Clone)]
pub struct HttpDaemon {
    /// Path to `swd`'s Unix domain socket.
    pub socket: PathBuf,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl HttpDaemon {
    /// Creates a new client for `socket` with a 30-second timeout.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            timeout: Duration::from_secs(30),
        }
    }
}

impl DaemonClient for HttpDaemon {
    fn get_json(&self, path: &str) -> Result<Value, EvalError> {
        let resp = http::request_with_headers(&self.socket, "GET", path, None, &[], self.timeout)
            .map_err(|e| EvalError::Message(format!("GET {path}: {e}")))?;
        if resp.status != 200 {
            let body = String::from_utf8_lossy(&resp.body[..resp.body.len().min(4096)]);
            return Err(EvalError::Message(format!(
                "GET {path}: {} {body}",
                resp.status
            )));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| EvalError::Message(format!("GET {path}: decode JSON: {e}")))
    }
}

#[derive(Deserialize)]
struct ViewPage {
    #[serde(default)]
    rows: Vec<Value>,
    #[serde(default)]
    omissions: Omissions,
}

#[derive(Default, Deserialize)]
struct Omissions {
    #[serde(default)]
    continuation: Option<String>,
}

#[derive(Deserialize)]
struct EvidenceRow {
    #[serde(default)]
    selector: String,
    #[serde(default)]
    value: Value,
    #[serde(default)]
    text: Option<String>,
}

/// Exports each root Operation tree (ATIF + OTLP JSON) and all referenced evidence into `dir`.
pub fn collect(daemon: &dyn DaemonClient, roots: &[String], dir: &Path) -> Result<(), EvalError> {
    ensure_dir(&dir.join(EXPORTS_DIR), 0o700)?;
    ensure_dir(&dir.join(EVIDENCE_DIR), 0o700)?;
    let mut refs = BTreeSet::new();
    for (i, root) in roots.iter().enumerate() {
        for format in [FORMAT_ATIF, FORMAT_OTLP_JSON] {
            let path = format!(
                "/v1/views/export?operation={}&format={format}&bytes=1048576",
                query_escape(root)
            );
            let page_val = daemon.get_json(&path)?;
            let page: ViewPage = serde_json::from_value(page_val)
                .map_err(|e| EvalError::Message(format!("export view page: {e}")))?;
            if page.rows.len() != 1 {
                return Err(EvalError::Message(format!(
                    "the {format} export of {root} has {} rows",
                    page.rows.len()
                )));
            }
            let doc = page.rows[0]
                .get("document")
                .ok_or_else(|| EvalError::Message("export row missing document".to_owned()))?;
            let bytes = serde_json::to_vec(doc)
                .map_err(|e| EvalError::Message(format!("encode export document: {e}")))?;
            let out_path = dir.join(EXPORTS_DIR).join(export_name(i, root, format));
            write_atomic(&out_path, &bytes, 0o600, 0o700)?;
            if format == FORMAT_ATIF {
                let traj = parse_trajectory(&bytes)?;
                for step in traj.steps {
                    for ev in step.extra.sw.evidence {
                        refs.insert(ev.reference);
                    }
                }
            }
        }
    }
    for ref_id in refs {
        let doc = read_evidence(daemon, &ref_id)?;
        let bytes = serde_json::to_vec(&doc)
            .map_err(|e| EvalError::Message(format!("encode evidence {ref_id}: {e}")))?;
        write_atomic(
            &dir.join(EVIDENCE_DIR).join(format!("{ref_id}.json")),
            &bytes,
            0o600,
            0o700,
        )?;
    }
    Ok(())
}

/// Copies trajectories and evidence from prior runs on the same store into `dir/earlier/`.
pub fn collect_earlier(earlier: &[PathBuf], dir: &Path) -> Result<(), EvalError> {
    for (i, from) in earlier.iter().enumerate() {
        for (sub, suffix) in [(EXPORTS_DIR, ".atif.json"), (EVIDENCE_DIR, ".json")] {
            let src_dir = from.join(sub);
            let dst_dir = dir.join(EARLIER_DIR).join(sub);
            ensure_dir(&dst_dir, 0o700)?;
            let Ok(entries) = std::fs::read_dir(&src_dir) else {
                continue;
            };
            let mut files = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| EvalError::Message(format!("read dir: {e}")))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(suffix) && entry.path().is_file() {
                    files.push((name, entry.path()));
                }
            }
            files.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, path) in files {
                let data = std::fs::read(&path)
                    .map_err(|e| EvalError::Message(format!("read {}: {e}", path.display())))?;
                let dest_name = if sub == EXPORTS_DIR {
                    format!("{}-{name}", i + 1)
                } else {
                    name
                };
                write_atomic(&dst_dir.join(dest_name), &data, 0o600, 0o700)?;
            }
        }
    }
    Ok(())
}

fn export_name(i: usize, root: &str, format: &str) -> String {
    let ext = if format == FORMAT_ATIF {
        ".atif.json"
    } else {
        ".otlp.json"
    };
    format!("{:02}-{root}{ext}", i + 1)
}

fn read_evidence(daemon: &dyn DaemonClient, ref_id: &str) -> Result<Value, EvalError> {
    let mut rows = Vec::new();
    let mut cursor = String::new();
    loop {
        let mut path = format!("/v1/views/evidence?ref={}&rows=1000", query_escape(ref_id));
        if !cursor.is_empty() {
            path.push_str("&cursor=");
            path.push_str(&query_escape(&cursor));
        }
        let page_val = daemon.get_json(&path)?;
        let page: ViewPage = serde_json::from_value(page_val)
            .map_err(|e| EvalError::Message(format!("evidence page: {e}")))?;
        for raw in page.rows {
            let row: EvidenceRow = serde_json::from_value(raw)
                .map_err(|e| EvalError::Message(format!("evidence row: {e}")))?;
            rows.push(row);
        }
        let Some(next) = page.omissions.continuation else {
            break;
        };
        if next == cursor {
            return Err(EvalError::Message(format!(
                "the evidence View of {ref_id} did not advance past {cursor}"
            )));
        }
        cursor = next;
    }
    Ok(assemble(rows))
}

fn assemble(rows: Vec<EvidenceRow>) -> Value {
    if rows.is_empty() {
        return Value::Null;
    }
    if rows[0].text.is_some() {
        let mut out = String::new();
        for r in rows {
            if let Some(t) = r.text {
                out.push_str(&t);
            }
        }
        return Value::String(out);
    }
    let is_array = rows
        .iter()
        .enumerate()
        .all(|(i, r)| r.selector.ends_with(&format!("/{i}")));
    if is_array {
        return Value::Array(rows.into_iter().map(|r| r.value).collect());
    }
    let mut obj = Map::new();
    for r in rows {
        let name = r
            .selector
            .rsplit_once('/')
            .map_or(r.selector.as_str(), |(_, tail)| tail);
        let key = name.replace("~1", "/").replace("~0", "~");
        obj.insert(key, r.value);
    }
    Value::Object(obj)
}
