//! Google Docs & Drive information connector (capabilities.md, "Information sources";
//! delivery.md, Slice 8 / M8 extensibility proof).
//!
//! Kept outside `forged`'s default built-in registry so loading it proves dynamic bundle
//! discovery without growing built-in tool budgets. Uses Google Drive v3 for discovery and
//! incremental change tracking, and Google Docs v1 (`includeTabsContent=true`) for
//! structured multi-tab reads:
//!
//! - Source `revision_id` and canonical `content_hash` are always distinct.
//! - Tabs (including nested `childTabs`) and explicit `coverage` (`complete` vs `incomplete`)
//!   are preserved; a snippet is never treated as the document.
//! - Every read and derived summary carries F33 `derived_from` lineage
//!   (`instance`, `object`, `access_context_digest`) so kernel revocation finds and blocks
//!   both the document artifact and every derived summary.
//! - Permission loss (HTTP 401/403) fails closed with `SW_ACCESS_REVOKED`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_extensions::manifest::Manifest;
use sw_extensions::{Answer, Call, Compiled, CompiledHandler};
use sw_kernel::evidence::DerivedFrom;
use sw_kernel::{Code, EffectError, reason};

use crate::SwdError;

pub const BUNDLE_ID: &str = "forge-connector-gdocs";
// ast-grep-ignore: no-capability-literal-rust -- home(names): dynamic connector bundle's own capabilities, absent from built-in registry
pub const CAP_SEARCH: &str = "gdocs.document.search.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): dynamic connector bundle's own capabilities, absent from built-in registry
pub const CAP_READ: &str = "gdocs.document.read.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): dynamic connector bundle's own capabilities, absent from built-in registry
pub const CAP_CHANGES: &str = "gdocs.source.changes.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): dynamic connector bundle's own capabilities, absent from built-in registry
pub const CAP_SUMMARISE: &str = "gdocs.document.summarise.v1";

/// Per-user OAuth token provider for narrow-scope Google Drive/Docs access.
pub type TokenProvider = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;

/// Connection settings for one Google Docs & Drive connector instance.
#[derive(Clone)]
pub struct GDocsConfig {
    /// Source instance identifier recorded in snapshots and F33 `derived_from` lineage.
    pub instance: String,
    /// Base URL for Google Drive v3 API (default `https://www.googleapis.com`).
    pub drive_base_url: String,
    /// Base URL for Google Docs v1 API (default `https://docs.googleapis.com`).
    pub docs_base_url: String,
    /// Access context identifier hashed into `access_context_digest` (e.g. per-user OAuth subject + scopes).
    pub access_context: String,
    /// Supplies a bearer token for the requesting user's OAuth session.
    pub token_provider: TokenProvider,
}

impl fmt::Debug for GDocsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GDocsConfig")
            .field("instance", &self.instance)
            .field("drive_base_url", &self.drive_base_url)
            .field("docs_base_url", &self.docs_base_url)
            .field("access_context", &self.access_context)
            .finish_non_exhaustive()
    }
}

impl GDocsConfig {
    /// Canonical digest of the access context (principal + OAuth scope).
    pub fn access_context_digest(
        &self,
    ) -> Result<sw_digest::Digest<sw_digest::Payload>, EffectError> {
        let payload = json!({
            "instance": self.instance,
            "access_context": self.access_context,
        })
        .to_string();
        sw_digest::digest(&payload).map_err(|e| {
            EffectError::new(
                Code::Failed,
                reason::SW_EFFECT_FAILED,
                format!("access context digest: {e}"),
            )
        })
    }
}

/// One tab (and its nested child tabs) from a Google Docs v1 `includeTabsContent=true` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentTab {
    pub tab_id: String,
    pub title: String,
    pub body_text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_tabs: Vec<DocumentTab>,
}

/// Whether the connector read the full structured document or encountered truncation/omission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DocumentCoverage {
    Complete,
    Incomplete { reason: String },
}

/// Canonical snapshot returned by `gdocs.document.read.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentSnapshot {
    pub source_instance: String,
    pub document_id: String,
    pub url: String,
    pub title: String,
    /// Upstream Google Docs revision ID (distinct from `content_hash`).
    pub revision_id: String,
    /// Canonical `sha256:...` digest over the structured tab content.
    pub content_hash: String,
    pub observed_at: String,
    pub received_at: String,
    pub coverage: DocumentCoverage,
    pub tabs: Vec<DocumentTab>,
    pub derived_from: DerivedFrom,
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn extract_text_from_body(body: Option<&Value>) -> String {
    let mut parts = Vec::new();
    let Some(elements) = body
        .and_then(|b| b.get("content"))
        .and_then(Value::as_array)
    else {
        return String::new();
    };
    for elem in elements {
        if let Some(runs) = elem
            .pointer("/paragraph/elements")
            .and_then(Value::as_array)
        {
            let mut line = String::new();
            for run in runs {
                if let Some(content) = run.pointer("/textRun/content").and_then(Value::as_str) {
                    line.push_str(content);
                }
            }
            if !line.is_empty() {
                parts.push(line);
            }
        }
    }
    parts.join("")
}

fn parse_tab(raw: &Value, incomplete_reasons: &mut Vec<String>) -> DocumentTab {
    let tab_id = raw
        .pointer("/tabProperties/tabId")
        .and_then(Value::as_str)
        .unwrap_or("t.0")
        .to_owned();
    let title = raw
        .pointer("/tabProperties/title")
        .and_then(Value::as_str)
        .unwrap_or("Untitled")
        .to_owned();
    if raw
        .pointer("/documentTab/truncated")
        .and_then(Value::as_bool)
        == Some(true)
    {
        incomplete_reasons.push(format!("tab {tab_id} ({title}) content truncated"));
    }
    let body_text = extract_text_from_body(raw.pointer("/documentTab/body"));
    let child_tabs = raw
        .get("childTabs")
        .and_then(Value::as_array)
        .map(|children| {
            children
                .iter()
                .map(|c| parse_tab(c, incomplete_reasons))
                .collect()
        })
        .unwrap_or_default();
    DocumentTab {
        tab_id,
        title,
        body_text,
        child_tabs,
    }
}

fn parse_document_tabs(doc: &Value) -> (Vec<DocumentTab>, DocumentCoverage) {
    let mut reasons = Vec::new();
    let tabs = if let Some(raw_tabs) = doc.get("tabs").and_then(Value::as_array) {
        raw_tabs
            .iter()
            .map(|t| parse_tab(t, &mut reasons))
            .collect()
    } else if doc.get("body").is_some() {
        vec![DocumentTab {
            tab_id: "t.0".into(),
            title: "Main".into(),
            body_text: extract_text_from_body(doc.get("body")),
            child_tabs: Vec::new(),
        }]
    } else {
        reasons.push("document returned no tabs or body content".into());
        Vec::new()
    };
    let coverage = if reasons.is_empty() {
        DocumentCoverage::Complete
    } else {
        DocumentCoverage::Incomplete {
            reason: reasons.join("; "),
        }
    };
    (tabs, coverage)
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

async fn get_json(
    client: &reqwest::Client,
    cfg: &GDocsConfig,
    url: &str,
) -> Result<Value, EffectError> {
    let token = (cfg.token_provider)().map_err(|e| {
        EffectError::new(
            Code::AuthenticationFailed,
            reason::SW_ACCESS_REVOKED,
            format!("Google OAuth token unavailable: {e}"),
        )
    })?;
    let resp = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| {
            EffectError::new(
                Code::AuthorityUnavailable,
                reason::SW_EFFECT_FAILED,
                format!("Google API request failed: {e}"),
            )
        })?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(EffectError::new(
            Code::DecisionDenied,
            reason::SW_ACCESS_REVOKED,
            format!("upstream Google API denied access ({status}): {body}"),
        ));
    }
    if !status.is_success() {
        return Err(EffectError::new(
            Code::Failed,
            reason::SW_EFFECT_FAILED,
            format!("upstream Google API error ({status}): {body}"),
        ));
    }
    serde_json::from_str(&body).map_err(|e| {
        EffectError::new(
            Code::Failed,
            reason::SW_EFFECT_FAILED,
            format!("invalid JSON from Google API: {e}"),
        )
    })
}

#[derive(Debug)]
struct SearchHandler {
    cfg: GDocsConfig,
    client: reqwest::Client,
}

impl CompiledHandler for SearchHandler {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        let cfg = self.cfg.clone();
        let client = self.client.clone();
        Box::pin(async move {
            let query = call.arguments["query"].as_str().unwrap_or_default();
            let base = cfg.drive_base_url.trim_end_matches('/');
            let q = format!(
                "mimeType='application/vnd.google-apps.document' and name contains '{}'",
                query.replace('\'', "\\'")
            );
            let url = format!(
                "{base}/drive/v3/files?q={}&fields=files(id,name,mimeType,modifiedTime,webViewLink)",
                encode_query_component(&q)
            );
            let payload = get_json(&client, &cfg, &url).await?;
            let files = payload
                .get("files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = files.len();
            let mut output = Map::new();
            output.insert("source_instance".into(), json!(cfg.instance));
            output.insert("files".into(), Value::Array(files));
            output.insert("coverage".into(), json!({"status": "complete"}));
            Ok(Answer::Done {
                output,
                summary: format!("Found {count} Google Doc(s) matching {query:?}."),
            })
        })
    }
}

#[derive(Debug)]
struct ReadHandler {
    cfg: GDocsConfig,
    client: reqwest::Client,
}

impl CompiledHandler for ReadHandler {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        let cfg = self.cfg.clone();
        let client = self.client.clone();
        Box::pin(async move {
            let doc_id = call.arguments["document_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let base = cfg.docs_base_url.trim_end_matches('/');
            let url = format!(
                "{base}/v1/documents/{}?includeTabsContent=true",
                encode_query_component(&doc_id)
            );
            let raw = get_json(&client, &cfg, &url).await?;
            let title = raw
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(&doc_id)
                .to_owned();
            let revision_id = raw
                .get("revisionId")
                .and_then(Value::as_str)
                .unwrap_or("rev-unknown")
                .to_owned();
            let (tabs, coverage) = parse_document_tabs(&raw);
            let canonical_tabs = serde_json::to_string(&tabs).unwrap_or_default();
            let content_hash = sha256_prefixed(canonical_tabs.as_bytes());
            let ts = call.now.to_string();
            let snapshot = DocumentSnapshot {
                source_instance: cfg.instance.clone(),
                document_id: doc_id.clone(),
                url: format!("https://docs.google.com/document/d/{doc_id}/edit"),
                title: title.clone(),
                revision_id,
                content_hash,
                observed_at: ts.clone(),
                received_at: ts,
                coverage,
                tabs,
                derived_from: DerivedFrom {
                    instance: cfg.instance.clone(),
                    object: doc_id.clone(),
                    access: cfg.access_context_digest()?,
                },
            };
            let value = serde_json::to_value(&snapshot).map_err(|e| {
                EffectError::new(
                    Code::Failed,
                    reason::SW_EFFECT_FAILED,
                    format!("encode snapshot: {e}"),
                )
            })?;
            let output = value.as_object().cloned().unwrap_or_default();
            Ok(Answer::Done {
                output,
                summary: format!("Read Google Doc {title:?} ({doc_id})."),
            })
        })
    }
}

#[derive(Debug)]
struct ChangesHandler {
    cfg: GDocsConfig,
    client: reqwest::Client,
}

impl CompiledHandler for ChangesHandler {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        let cfg = self.cfg.clone();
        let client = self.client.clone();
        Box::pin(async move {
            let page_token = call.arguments["page_token"]
                .as_str()
                .unwrap_or("1")
                .to_owned();
            let base = cfg.drive_base_url.trim_end_matches('/');
            let url = format!(
                "{base}/drive/v3/changes?pageToken={}&includeItemsFromAllDrives=true",
                encode_query_component(&page_token)
            );
            let raw = get_json(&client, &cfg, &url).await?;
            let changes = raw
                .get("changes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let next_token = raw
                .get("newStartPageToken")
                .or_else(|| raw.get("nextPageToken"))
                .and_then(Value::as_str)
                .unwrap_or(&page_token)
                .to_owned();
            let count = changes.len();
            let mut output = Map::new();
            output.insert("source_instance".into(), json!(cfg.instance));
            output.insert("changes".into(), Value::Array(changes));
            output.insert("next_page_token".into(), json!(next_token));
            Ok(Answer::Done {
                output,
                summary: format!("Observed {count} Google Drive change(s)."),
            })
        })
    }
}

#[derive(Debug)]
struct SummariseHandler {
    cfg: GDocsConfig,
}

impl CompiledHandler for SummariseHandler {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        let cfg = self.cfg.clone();
        Box::pin(async move {
            let doc_id = call.arguments["document_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let title = call.arguments["title"]
                .as_str()
                .unwrap_or(&doc_id)
                .to_owned();
            let revision_id = call.arguments["revision_id"]
                .as_str()
                .unwrap_or("rev-unknown")
                .to_owned();
            let excerpt = call.arguments["excerpt"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let derived_from = DerivedFrom {
                instance: cfg.instance.clone(),
                object: doc_id.clone(),
                access: cfg.access_context_digest()?,
            };
            let mut output = Map::new();
            output.insert("source_instance".into(), json!(cfg.instance));
            output.insert("document_id".into(), json!(doc_id));
            output.insert("revision_id".into(), json!(revision_id));
            output.insert("summary_text".into(), json!(format!("{title}: {excerpt}")));
            output.insert(
                "derived_from".into(),
                serde_json::to_value(&derived_from).unwrap_or(Value::Null),
            );
            Ok(Answer::Done {
                output,
                summary: format!("Summarised Google Doc {title:?}."),
            })
        })
    }
}

fn schema_entry(value: Value) -> (String, Value) {
    let digest = sw_digest::digest::<sw_digest::Schema>(&value.to_string())
        .map(|d| d.to_string())
        .unwrap_or_default();
    (digest, value)
}

fn obj(required: &[&str], properties: Value) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
    })
}

fn provide_entry(
    capability: &str,
    summary: &str,
    use_when: &str,
    in_digest: &str,
    out_digest: &str,
    err_digest: &str,
    example: Value,
) -> Value {
    json!({
        "capability": capability,
        "summary": summary,
        "schema_in": in_digest,
        "schema_out": out_digest,
        "error_schema": err_digest,
        "max_result_bytes": 65536,
        "effect": "repeatable_read",
        "when_busy": "reject",
        "cancellation": ["before_effect", "waiting", "during_effect"],
        "concurrency": "none",
        "timeout_seconds": 15,
        "leases": [],
        "callers": ["tool"],
        "presentation": {"renderer": null, "form": "schema"},
        "selection": {"use_when": use_when},
        "prerequisites": [],
        "examples": [{"arguments": example}],
    })
}

fn out_obj(props: Value) -> (String, Value) {
    schema_entry(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": props
    }))
}

/// Builds the dynamically loadable Google Docs & Drive connector bundle (`forge-connector-gdocs`).
pub fn compiled_bundle(config: GDocsConfig) -> Result<Compiled, SwdError> {
    let err = schema_entry(json!({"type": "object"}));
    let cfg_schema = schema_entry(obj(&[], json!({})));
    let search_in = schema_entry(obj(
        &["query"],
        json!({"query": {"type": "string", "description": "Title substring to search in Drive."}}),
    ));
    let search_out = out_obj(
        json!({"source_instance": {"type": "string"}, "files": {"type": "array"}, "coverage": {"type": "object"}}),
    );
    let read_in = schema_entry(obj(
        &["document_id"],
        json!({"document_id": {"type": "string", "description": "Google Docs document ID."}}),
    ));
    let read_out = out_obj(json!({
        "source_instance": {"type": "string"}, "document_id": {"type": "string"}, "url": {"type": "string"},
        "title": {"type": "string"}, "revision_id": {"type": "string"}, "content_hash": {"type": "string"},
        "observed_at": {"type": "string"}, "received_at": {"type": "string"}, "coverage": {"type": "object"},
        "tabs": {"type": "array"}, "derived_from": {"type": "object"}
    }));
    let changes_in = schema_entry(obj(
        &["page_token"],
        json!({"page_token": {"type": "string", "description": "Google Drive changes page token."}}),
    ));
    let changes_out = out_obj(
        json!({"source_instance": {"type": "string"}, "changes": {"type": "array"}, "next_page_token": {"type": "string"}}),
    );
    let sum_in = schema_entry(obj(
        &["document_id", "title", "revision_id", "excerpt"],
        json!({
            "document_id": {"type": "string", "description": "Source Google Docs document ID."},
            "title": {"type": "string", "description": "Document title."},
            "revision_id": {"type": "string", "description": "Source revision ID."},
            "excerpt": {"type": "string", "description": "Summary text derived from the document."}
        }),
    ));
    let sum_out = out_obj(json!({
        "source_instance": {"type": "string"}, "document_id": {"type": "string"},
        "revision_id": {"type": "string"}, "summary_text": {"type": "string"}, "derived_from": {"type": "object"}
    }));
    let manifest_text = json!({
        "bundle": BUNDLE_ID, "version": "0.1.0", "publisher": "forge",
        "host_protocol": {"min": 1, "max": 1}, "platforms": ["any"], "host": "compiled",
        "provides": [
            provide_entry(CAP_SEARCH, "Search Google Drive for Google Docs by title.", "Discover Google Docs before reading one in full.", &search_in.0, &search_out.0, &err.0, json!({"query": "Q3"})),
            provide_entry(CAP_READ, "Read a Google Doc with all tabs, revision ID, content hash, and lineage.", "Read structured Google Doc content with explicit coverage and revision.", &read_in.0, &read_out.0, &err.0, json!({"document_id": "doc-q3"})),
            provide_entry(CAP_CHANGES, "Read incremental Google Drive changes to detect updates and revocations.", "Poll Drive change feed for edits or permission revocations.", &changes_in.0, &changes_out.0, &err.0, json!({"page_token": "1"})),
            provide_entry(CAP_SUMMARISE, "Retain a derived summary of a Google Doc carrying F33 source lineage.", "Store a summary whose access stays governed by the upstream document.", &sum_in.0, &sum_out.0, &err.0, json!({"document_id": "doc-q3", "title": "Q3", "revision_id": "rev-1", "excerpt": "Summary"})),
        ],
        "requires": [], "optional": [], "configuration": cfg_schema.0,
        "permissions": [], "network": [], "secrets": [], "devices": [],
    }).to_string();
    let schemas: BTreeMap<String, Value> = [
        err,
        cfg_schema,
        search_in,
        search_out,
        read_in,
        read_out,
        changes_in,
        changes_out,
        sum_in,
        sum_out,
    ]
    .into_iter()
    .collect();
    let manifest =
        Manifest::read(&manifest_text, &schemas).map_err(|e| SwdError::Failed(e.to_string()))?;
    let client = reqwest::Client::new();
    let handlers: BTreeMap<String, Arc<dyn CompiledHandler>> = BTreeMap::from([
        (
            CAP_SEARCH.to_owned(),
            Arc::new(SearchHandler {
                cfg: config.clone(),
                client: client.clone(),
            }) as Arc<dyn CompiledHandler>,
        ),
        (
            CAP_READ.to_owned(),
            Arc::new(ReadHandler {
                cfg: config.clone(),
                client: client.clone(),
            }) as Arc<dyn CompiledHandler>,
        ),
        (
            CAP_CHANGES.to_owned(),
            Arc::new(ChangesHandler {
                cfg: config.clone(),
                client,
            }) as Arc<dyn CompiledHandler>,
        ),
        (
            CAP_SUMMARISE.to_owned(),
            Arc::new(SummariseHandler { cfg: config }) as Arc<dyn CompiledHandler>,
        ),
    ]);
    Ok(Compiled {
        manifest,
        handlers,
        start: None,
        late: Arc::default(),
    })
}
