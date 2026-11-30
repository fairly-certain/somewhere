//! S3's vocabulary (rust-r2.md, commit 13): a daemon's information sources, each reporting
//! the services of one namespace under one meaning, the fake `namespace.observe.v1` that
//! reads one of them and keeps its whole document as evidence, the `set_source` and
//! `fail_source` faults, and the `namespace` View as the kernel's compiled fold over the
//! reads, which a client reads as the agent's packet (view-evidence-packet.json).
//!
//! - The reads fold into `namespace-reads`, keyed by source and service. A checked,
//!   complete read is the whole of its source; a partial read updates the rows it returned
//!   and says how far it got; a failed read is its source unavailable with every row it had
//!   kept. A row is stale ten minutes after its read.
//! - The packet keeps one row per service, field and meaning, each with its source,
//!   freshness and evidence; it reports a contradiction with cause unknown whenever the
//!   meanings disagree, since nothing here settles a cause, and the kernel never cuts a
//!   contradicted or unknown row.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Fold};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Completeness, Coverage, CoverageStatus, Effect, EffectCall,
    EffectError, EffectFuture, Execute, FoldSpec, Freshness, Observed, Packed, Packet, PacketQuery,
    PacketRow, Receipt, Refusal, Said, SchemaDoc, ViewDecl,
};

use crate::capabilities::CapabilityError;

/// The fake read, the packet a client reads and the fold under it.
pub const OBSERVE: &str = "namespace.observe.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const VIEW: &str = "namespace";
pub const READS: &str = "namespace-reads";

/// The meanings a source reports, in the order a packet lists them.
pub const MEANINGS: [&str; 3] = ["intended", "last_deployed", "running"];

/// How old a read may be before its rows are stale.
const STALE_SECONDS: u64 = 600;

/// One information source as the setup and `set_source` describe it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpec {
    pub name: String,
    pub meaning: String,
    pub complete: bool,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}

/// One service as a source reports it. A status of UNKNOWN is a probe that could not tell.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub service: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

/// `fail_source`: every read of the source fails with the error until it is set again.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailSpec {
    pub source: String,
    pub error: String,
}

/// Where a source stands: answering with what it reports, or failing every read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Reports,
    Fails(String),
}

/// The daemon's sources in the order first set, outliving its restarts.
#[derive(Debug, Clone, Default)]
pub struct Namespaces {
    sources: Arc<Mutex<Vec<(SourceSpec, Answer)>>>,
}

impl Namespaces {
    /// Adds a source or replaces what it reports, ending any failure.
    pub fn set(&self, spec: &SourceSpec) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        match sources.iter_mut().find(|(s, _)| s.name == spec.name) {
            Some(slot) => *slot = (spec.clone(), Answer::Reports),
            None => sources.push((spec.clone(), Answer::Reports)),
        }
    }

    /// Makes every read of a source fail.
    pub fn fail(&self, spec: &FailSpec) -> Result<(), String> {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, answer) = sources
            .iter_mut()
            .find(|(s, _)| s.name == spec.source)
            .ok_or_else(|| format!("no source {}", spec.source))?;
        *answer = Answer::Fails(spec.error.clone());
        Ok(())
    }

    /// Each source's name and meaning, in order.
    fn meanings(&self) -> Vec<(String, String)> {
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(s, _)| (s.name.clone(), s.meaning.clone()))
            .collect()
    }

    fn read(&self, name: &str) -> Option<(SourceSpec, Answer)> {
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(s, _)| s.name == name)
            .cloned()
    }
}

/// The fake read of one source.
#[derive(Debug)]
struct Read {
    sources: Namespaces,
}

impl Execute for Read {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let answer = (|| {
            let name = call
                .arguments
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| failed("a namespace read names its source"))?;
            let (source, answer) = self
                .sources
                .read(name)
                .ok_or_else(|| failed(&format!("no source {name}")))?;
            if let Answer::Fails(error) = answer {
                return Err(failed(&error));
            }
            let services: Vec<Value> = source
                .services
                .iter()
                .map(|s| {
                    let mut row = json!({
                        "key": format!("{}|{}", source.name, s.service),
                        "source": source.name,
                        "meaning": source.meaning,
                        "service": s.service,
                    });
                    if let Some(members) = row.as_object_mut() {
                        if let Some(version) = &s.version {
                            members.insert("version".into(), json!(version));
                        }
                        if let Some(status) = &s.status {
                            members.insert("status".into(), json!(status));
                        }
                    }
                    row
                })
                .collect();
            let mut output = Map::new();
            output.insert("source".into(), json!(source.name));
            output.insert("meaning".into(), json!(source.meaning));
            output.insert("complete".into(), json!(source.complete));
            output.insert("detail".into(), json!(source.detail));
            output.insert("services".into(), Value::Array(services.clone()));
            Ok(Receipt {
                // The read's source is its coverage's source in the View.
                provider: source.name.clone(),
                native: json!({"services": services.len()}),
                output,
                summary: format!("{} reported {} services.", source.name, services.len()),
                resource_generation: None,
            })
        })();
        Box::pin(async move { answer })
    }
}

fn failed(message: &str) -> EffectError {
    EffectError {
        code: sw_kernel::Code::Failed,
        reason: sw_kernel::Reason::new("SW_SOURCE_FAILED"),
        message: message.to_owned(),
        chain: Vec::new(),
        retryable: false,
    }
}

/// `namespace.observe.v1` over `sources`, which keeps its evidence.
pub(crate) fn capability(
    provider: &str,
    sources: &Namespaces,
) -> Result<CapabilityDecl, CapabilityError> {
    let input = SchemaDoc::parse(
        r#"{"type":"object","required":["source"],"additionalProperties":false,"properties":{"source":{"type":"string"}}}"#,
    )?;
    let output =
        SchemaDoc::parse(r#"{"type":"object","properties":{"services":{"type":"array"}}}"#)?;
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(OBSERVE)?,
        input,
        output,
        Effect::RepeatableRead(Arc::new(Read {
            sources: sources.clone(),
        })),
        provider,
    );
    decl.evidence = true;
    decl.publishes = vec![READS.into(), "operation".into()];
    Ok(decl)
}

/// The fold under the packet.
pub(crate) fn reads() -> Result<ViewDecl, CapabilityError> {
    let mut decl = ViewDecl::new(
        FoldSpec {
            view: READS.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(STALE_SECONDS),
            unavailable_seconds: None,
        },
        CapabilityName::new(OBSERVE)?,
        "/services",
    );
    decl.source = Some("/source".into());
    decl.completeness = Some(Completeness {
        complete: "/complete".into(),
        detail: "/detail".into(),
    });
    Ok(decl)
}

/// The namespace packet.
#[derive(Debug)]
pub(crate) struct NamespacePacket {
    sources: Namespaces,
    reads: Vec<String>,
    fold: Digest<Fold>,
}

impl NamespacePacket {
    pub(crate) fn new(sources: &Namespaces) -> Result<Self, CapabilityError> {
        let fold =
            sw_digest::digest::<Fold>(&json!({"view": VIEW, "fold": "fake.v1"}).to_string())?;
        Ok(Self {
            sources: sources.clone(),
            reads: vec![READS.into()],
            fold,
        })
    }
}

/// One packet row before it is written: a service's version under one meaning from one
/// source.
struct Row {
    service: String,
    meaning: String,
    source: String,
    said: Said,
    value: Value,
}

impl Packet for NamespacePacket {
    fn name(&self) -> &str {
        VIEW
    }

    fn reads(&self) -> &[String] {
        &self.reads
    }

    fn fold(&self) -> Digest<Fold> {
        self.fold
    }

    fn build(&self, query: &PacketQuery<'_>) -> Result<Packed, Refusal> {
        let Some(held) = query.view(READS) else {
            return Ok(Packed::default());
        };
        let coverage: BTreeMap<&str, &Coverage> = held
            .coverage
            .iter()
            .map(|c| (c.source.as_str(), c))
            .collect();
        let mut by_source: BTreeMap<(&str, &str), &sw_kernel::HeldRow<'_>> = BTreeMap::new();
        let mut services = BTreeSet::new();
        for row in &held.rows {
            let current = &row.latest.current;
            let (Some(source), Some(service)) = (
                current.get("source").and_then(Value::as_str),
                current.get("service").and_then(Value::as_str),
            ) else {
                continue;
            };
            by_source.insert((source, service), row);
            services.insert(service);
        }
        let meanings = self.sources.meanings();
        let mut rows = Vec::new();
        let mut contradictions = Vec::new();
        let mut contradicted = BTreeSet::new();
        for service in services {
            let mut group = Vec::new();
            for meaning in MEANINGS {
                for (source, _) in meanings.iter().filter(|(_, m)| m == meaning) {
                    group.push(row(
                        service,
                        meaning,
                        source,
                        by_source.get(&(source.as_str(), service)).copied(),
                        coverage.get(source.as_str()).copied(),
                    ));
                }
            }
            let observed: Vec<Observed> = group
                .iter()
                .map(|r| Observed {
                    meaning: r.meaning.clone(),
                    said: r.said.clone(),
                    describe: describe(r),
                })
                .collect();
            if let Some(c) = sw_kernel::evidence::contradiction(
                &format!("services.{service}.version"),
                &observed,
            ) {
                contradictions.push(c);
                contradicted.insert(service.to_owned());
            }
            rows.extend(group);
        }
        let rank = |r: &Row| {
            if contradicted.contains(&r.service) {
                0
            } else if r.value.get("value").is_none_or(Value::is_null) {
                1
            } else {
                2
            }
        };
        rows.sort_by_key(&rank);
        let rows = rows
            .into_iter()
            .map(|r| {
                let pinned = rank(&r) < 2;
                let evidence = r
                    .value
                    .get("evidence")
                    .and_then(|e| serde_json::from_value(e.clone()).ok());
                PacketRow {
                    row: r.value,
                    pinned,
                    evidence,
                }
            })
            .collect();
        Ok(Packed {
            rows,
            contradictions,
            coverage: held.coverage.clone(),
            arguments: Map::new(),
            cut: Some(
                "Rows whose sources agree, cut to fit the budget. Rows with a conflict or an unknown value come first and are never cut.".into(),
            ),
        })
    }
}

/// One service's version under one meaning from one source: its value with its read's
/// times, freshness and evidence, or null with why.
fn row(
    service: &str,
    meaning: &str,
    source: &str,
    held: Option<&sw_kernel::HeldRow<'_>>,
    coverage: Option<&Coverage>,
) -> Row {
    let freshness = coverage.map_or(Freshness::Unknown, |c| c.freshness);
    let mut out = json!({
        "service": service,
        "field": "version",
        "meaning": meaning,
        "source": source,
        "value": null,
        "freshness": freshness,
    });
    let mut said = Said::Nothing;
    let Some(members) = out.as_object_mut() else {
        return Row {
            service: service.into(),
            meaning: meaning.into(),
            source: source.into(),
            said,
            value: Value::Null,
        };
    };
    match held {
        None => {
            let status = coverage.map_or(CoverageStatus::Unchecked, |c| c.status);
            let complete = coverage.is_some_and(|c| c.complete);
            let detail = coverage.and_then(|c| c.detail.clone()).unwrap_or_default();
            let text = match (status, complete) {
                (CoverageStatus::Checked, false) => {
                    format!("Not in the partial read of {source}: {detail}")
                }
                (CoverageStatus::Checked, true) => {
                    format!("No {meaning} value in a complete read of {source}.")
                }
                (other, _) => format!("Not read: {source} is {}. {detail}", status_name(other)),
            };
            members.insert("detail".into(), json!(text));
        }
        Some(held) => {
            let current = &held.latest.current;
            members.insert("observed_at".into(), json!(held.latest.observed_at));
            members.insert("received_at".into(), json!(held.latest.received_at));
            members.insert("freshness".into(), json!(held.freshness));
            let link = |below: &str| held.latest.evidence.as_ref().map(|e| e.below(below));
            match (
                current.get("status").and_then(Value::as_str),
                current.get("version").and_then(Value::as_str),
            ) {
                (Some("UNKNOWN"), _) => {
                    said = Said::Unknown;
                    members.insert("ambiguous".into(), json!(["not_deployed", "not_answering"]));
                    members.insert("detail".into(), json!("The service reported UNKNOWN."));
                    if let Some(e) = link("/status") {
                        members.insert("evidence".into(), json!(e));
                    }
                }
                (_, Some(version)) => {
                    said = Said::Value(json!(version));
                    members.insert("value".into(), json!(version));
                    if let Some(e) = link("/version") {
                        members.insert("evidence".into(), json!(e));
                    }
                }
                _ => {
                    members.insert(
                        "detail".into(),
                        json!(format!("{source} reported no version.")),
                    );
                }
            }
        }
    }
    Row {
        service: service.into(),
        meaning: meaning.into(),
        source: source.into(),
        said,
        value: out,
    }
}

fn status_name(status: CoverageStatus) -> &'static str {
    match status {
        CoverageStatus::Checked => "checked",
        CoverageStatus::Unchecked => "unchecked",
        CoverageStatus::Unsupported => "unsupported",
        CoverageStatus::Unavailable => "unavailable",
    }
}

/// How a contradiction's detail names one row.
fn describe(row: &Row) -> String {
    match &row.said {
        Said::Value(value) => format!(
            "{} {} from {}, observed {}",
            row.meaning,
            value.as_str().unwrap_or_default(),
            row.source,
            row.value
                .get("observed_at")
                .and_then(Value::as_str)
                .unwrap_or("at an unknown time")
        ),
        Said::Unknown => format!("{} from {} reported UNKNOWN", row.meaning, row.source),
        Said::Nothing => String::new(),
    }
}

impl crate::world::World {
    /// The parts of a View expectation S3 brings: each row's `selects`, the coverage, the
    /// contradictions, the fields with none, the omissions and `evidence_resolves`.
    pub(crate) fn expect_packet(
        &mut self,
        index: usize,
        want: &crate::install::ViewExpect,
        page: &sw_kernel::ViewPage,
    ) -> Vec<String> {
        let mut problems = Vec::new();
        let name = &want.name;
        for rows in &want.rows {
            let Some(selects) = &rows.selects else {
                continue;
            };
            let selected: Vec<Value> = page
                .rows
                .iter()
                .filter(|row| {
                    rows.matching
                        .iter()
                        .all(|(p, v)| crate::install::member_is(row, p, v))
                })
                .cloned()
                .collect();
            for row in selected {
                match self.evidence_value(index, &row) {
                    Ok(got) if &got == selects => {}
                    Ok(got) => problems.push(format!(
                        "{name}: the row where {:?} selects {got}, want {selects}",
                        rows.matching
                    )),
                    Err(e) => {
                        problems.push(format!("{name}: the row where {:?}: {e}", rows.matching));
                    }
                }
            }
        }
        for (source, expect) in &want.coverage {
            let Some(c) = page.coverage.iter().find(|c| &c.source == source) else {
                problems.push(format!("{name}: no coverage of {source}"));
                continue;
            };
            let detail = c.detail.as_deref().unwrap_or_default();
            if expect.status.is_some_and(|s| s != c.status)
                || expect.freshness.is_some_and(|f| f != c.freshness)
                || expect.complete.is_some_and(|b| b != c.complete)
                || expect
                    .detail
                    .as_ref()
                    .is_some_and(|d| !detail.contains(d.as_str()))
            {
                problems.push(format!(
                    "{name}: coverage of {source} is {c:?}; want {expect:?}"
                ));
            }
        }
        for expect in &want.contradictions {
            let Some(c) = page.contradictions.iter().find(|c| c.field == expect.field) else {
                problems.push(format!("{name}: no contradiction of {}", expect.field));
                continue;
            };
            let detail = c.detail.as_deref().unwrap_or_default();
            if expect.cause.as_ref().is_some_and(|cause| cause != &c.cause)
                || expect.values.as_ref().is_some_and(|v| v != &c.values)
                || expect
                    .detail
                    .as_ref()
                    .is_some_and(|d| !detail.contains(d.as_str()))
            {
                problems.push(format!(
                    "{name}: contradiction of {} is {c:?}; want {expect:?}",
                    expect.field
                ));
            }
        }
        for field in &want.no_contradiction {
            if page.contradictions.iter().any(|c| &c.field == field) {
                problems.push(format!("{name}: {field} is contradicted"));
            }
        }
        if let Some(expect) = &want.omissions {
            if expect.rows.is_some_and(|r| r != page.omissions.rows) {
                problems.push(format!(
                    "{name}: {} rows omitted, want {:?}",
                    page.omissions.rows, expect.rows
                ));
            }
            if expect
                .continuation
                .is_some_and(|c| c != page.omissions.continuation.is_some())
            {
                problems.push(format!(
                    "{name}: continuation {:?}, want {:?}",
                    page.omissions.continuation, expect.continuation
                ));
            }
        }
        if want.evidence_resolves {
            let mut read = 0;
            for (i, row) in page.rows.iter().enumerate() {
                if row.get("evidence").is_none() {
                    continue;
                }
                read += 1;
                match (self.evidence_value(index, row), row.get("value")) {
                    (Err(e), _) => problems.push(format!("{name}: row {i}: {e}")),
                    (Ok(got), Some(value)) if !value.is_null() && &got != value => problems.push(
                        format!("{name}: row {i} is {value} and its evidence selects {got}"),
                    ),
                    _ => {}
                }
            }
            if read == 0 {
                problems.push(format!("{name}: no row carries evidence"));
            }
        }
        problems
    }

    /// A row's evidence read through the `evidence` View as the setup's first principal, a
    /// fresh Decision: the value at its selector, once the page binds the Operation and
    /// content the row names.
    fn evidence_value(&mut self, index: usize, row: &Value) -> Result<Value, String> {
        let link: sw_kernel::EvidenceRef = row
            .get("evidence")
            .cloned()
            .ok_or("no evidence reference")
            .and_then(|e| serde_json::from_value(e).map_err(|_| "an unreadable reference"))?;
        let principal = self
            .scenario
            .setup
            .principals
            .first()
            .and_then(|p| p.parse::<sw_kernel::Principal>().ok());
        let now = self.now;
        let kernel = self.nodes[index]
            .kernel
            .as_mut()
            .ok_or("the daemon is not running")?;
        let mut arguments = BTreeMap::new();
        arguments.insert("ref".to_owned(), link.reference.to_string());
        arguments.insert("selector".to_owned(), link.selector.clone());
        let page = kernel
            .read(
                sw_kernel::ViewRequest {
                    view: sw_kernel::evidence::VIEW.into(),
                    principal,
                    arguments,
                    ..sw_kernel::ViewRequest::default()
                },
                now,
            )
            .map_err(|e| e.to_string())?;
        let bound = page
            .evidence
            .first()
            .is_some_and(|e| e.operation == link.operation && e.content == link.content);
        if page.evidence.len() != 1 || !bound {
            return Err(format!(
                "evidence {} does not bind the Operation and content the row names",
                link.reference
            ));
        }
        match page.rows.as_slice() {
            [part] => Ok(part.get("value").cloned().unwrap_or(Value::Null)),
            parts => Err(format!(
                "evidence {} at {} reads {} parts, not one value",
                link.reference,
                link.selector,
                parts.len()
            )),
        }
    }
}
