//! S6's vocabulary (rust-r2.md, commit 22): the fake provider's test bundles, the `bundle`
//! step that loads, withholds and unloads one, the `intent` step a client with no type
//! sends from a descriptor, and the expectations S6 adds: Discover's rows with their
//! bundle, example, renderer and schema, an Operation's own Decision, the subjects it waits
//! on and why, and the bundle Generation it pinned.
//!
//! The readings picked where the file is open:
//!
//! - A `bundle` step is the daemon's own lifecycle Operation, as the daemon runs its own
//!   module lifecycle: `load` is `kernel.module.start.v1` naming the Generation's digest,
//!   `withhold` is `drain` and `unload` is `uninstall`. A change the kernel refuses at
//!   admission is the step's refusal; Go's runner changed its registry directly.
//! - The bundles stand in for Go's compiled test bundles. `ext-connector` provides
//!   `ext.http.probe.v1` and `ext.http.probe.v2` (another input schema, the `probe-card`
//!   renderer) and requires `ext.transport.fetch.v1`; `0.2.0` provides the same two. A probe
//!   fetches for two minutes from its acceptance, through the transport: before each run it
//!   is handed the requirements that are not ready, and pauses on the first one's
//!   `capability:<id>:ready` and a poll a minute on, with the reason as the wait's purpose.
//! - An `intent` with `schema_of` presents the named capability's input schema as its
//!   precondition, as a client holding that schema does.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::bundle::{self, Bundle, BundleSource, Host, ModuleHandlers, Offered};
use sw_kernel::{
    Await, CapabilityDecl, CapabilityName, Checked, Code, Effect, EffectCall, EffectError,
    EffectFuture, Execute, GenerationValue, Intent, IntentKey, Interacted, InteractionReply,
    Precondition, Principal, Receipt, SchemaDoc, Subject, WaitSubject, reason,
};

use crate::world::{World, WorldError, action};

/// The test bundles by `id@version`.
pub const TRANSPORT: &str = "ext-transport@0.1.0";
pub const LOOKALIKE: &str = "ext-lookalike@0.1.0";
pub const CONNECTOR: &str = "ext-connector@0.1.0";
pub const CONNECTOR_NEXT: &str = "ext-connector@0.2.0";
pub const COLLIDER: &str = "ext-collider@0.1.0";

// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
const FETCH: &str = "ext.transport.fetch.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
const PROBE: &str = "ext.http.probe.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
const PROBE_NEXT: &str = "ext.http.probe.v2";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
const PROBES: &str = "ext.http.probes.v1";

/// How long a probe fetches, from its acceptance, and how often a paused one looks again.
const FETCH_TIME: SignedDuration = SignedDuration::from_mins(2);
const POLL: SignedDuration = SignedDuration::from_mins(1);

const PROBE_INPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["url"],"additionalProperties":false,"properties":{"url":{"type":"string"},"expect_status":{"type":"integer","minimum":100,"maximum":599}}}"#;
const PROBE_NEXT_INPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["target"],"additionalProperties":false,"properties":{"target":{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}},"expect_status":{"type":"integer"}}}"#;
const ANY_INPUT: &str = r#"{"type":"object"}"#;
const OUTPUT: &str = r#"{"type":"object"}"#;

/// `bundle`: one change to one test bundle at one daemon.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSpec {
    pub id: String,
    pub load: Option<String>,
    pub withhold: Option<String>,
    pub unload: Option<String>,
}

/// `intent`: a root Intent a client sends from a descriptor, optionally presenting the
/// input schema of another capability it holds.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSpec {
    pub principal: String,
    pub key: String,
    pub capability: String,
    pub schema_of: Option<String>,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// One row of Discover a step expects: its bundle, whether it has an example, the renderer
/// it names and the capability whose input schema it differs from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRow {
    pub capability: String,
    pub bundle: Option<String>,
    pub example: Option<bool>,
    pub renderer: Option<String>,
    pub schema_differs_from: Option<String>,
}

/// The fake provider's test bundles over the world's clock: what they offer and the
/// lifecycle handlers that run them.
#[derive(Debug, Clone)]
pub struct TestBundles {
    clock: Arc<dyn Clock>,
}

fn decl_error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl TestBundles {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock }
    }

    /// A test bundle's digest: its manifest's identity as the fake writes it.
    pub fn digest(reference: &str) -> Option<sw_digest::Digest<sw_digest::Bundle>> {
        let (id, version) = reference.split_once('@')?;
        sw_digest::digest(
            &json!({"bundle": id, "version": version, "publisher": "fake"}).to_string(),
        )
        .ok()
    }

    fn built(&self, reference: &str) -> Result<Bundle, String> {
        let (id, version) = reference
            .split_once('@')
            .ok_or_else(|| format!("{reference} is not id@version"))?;
        let digest = Self::digest(reference).ok_or_else(|| format!("{reference}'s digest"))?;
        let probe = |name: &str, input: &str| -> Result<CapabilityDecl, String> {
            let mut decl = CapabilityDecl::new(
                CapabilityName::new(name).map_err(decl_error)?,
                SchemaDoc::parse(input).map_err(decl_error)?,
                SchemaDoc::parse(OUTPUT).map_err(decl_error)?,
                Effect::RepeatableRead(Arc::new(Probe {
                    clock: self.clock.clone(),
                    bundle: reference.to_owned(),
                })),
                id,
            );
            decl.describe.summary =
                format!("Fetch one permitted URL through the transport ({reference}).");
            decl.describe.example =
                Some(json!({"url": "https://envstatus.example/health", "expect_status": 200}));
            if name == PROBE_NEXT {
                decl.describe.example =
                    Some(json!({"target": {"url": "https://envstatus.example/health"}}));
            }
            Ok(decl)
        };
        let plain = |name: &str, summary: &str| -> Result<CapabilityDecl, String> {
            let mut decl = CapabilityDecl::new(
                CapabilityName::new(name).map_err(decl_error)?,
                SchemaDoc::parse(ANY_INPUT).map_err(decl_error)?,
                SchemaDoc::parse(OUTPUT).map_err(decl_error)?,
                Effect::RepeatableRead(Arc::new(Answers {
                    summary: summary.to_owned(),
                })),
                id,
            );
            decl.describe.summary = summary.to_owned();
            Ok(decl)
        };
        let fetch = CapabilityName::new(FETCH).map_err(decl_error)?;
        let (decls, requires, renderers) = match reference {
            TRANSPORT => (
                vec![plain(FETCH, "Fetch a URL for another bundle.")?],
                Vec::new(),
                BTreeMap::new(),
            ),
            LOOKALIKE => (
                vec![plain(PROBES, "Probe several URLs at once.")?],
                Vec::new(),
                BTreeMap::new(),
            ),
            CONNECTOR | CONNECTOR_NEXT => (
                vec![
                    probe(PROBE, PROBE_INPUT)?,
                    probe(PROBE_NEXT, PROBE_NEXT_INPUT)?,
                ],
                vec![fetch],
                BTreeMap::from([(
                    CapabilityName::new(PROBE_NEXT).map_err(decl_error)?,
                    "probe-card".to_owned(),
                )]),
            ),
            COLLIDER => (
                vec![plain(
                    sw_names::MACHINE_START_V1,
                    "Start a machine another way.",
                )?],
                Vec::new(),
                BTreeMap::new(),
            ),
            other => return Err(format!("the fake provider has no bundle {other}")),
        };
        Ok(Bundle {
            id: id.to_owned(),
            version: version.to_owned(),
            digest,
            host: Host::Compiled,
            requires,
            holds: false,
            renderers,
            decls,
        })
    }

    /// The lifecycle handlers: each answers the module's row; the fake holds nothing.
    pub fn handlers(&self) -> ModuleHandlers {
        ModuleHandlers {
            start: Arc::new(Lifecycle("ready")),
            drain: Arc::new(Lifecycle("draining")),
            stop: Arc::new(Lifecycle("stopped")),
            uninstall: Arc::new(Lifecycle("declared")),
        }
    }
}

const ALL: [&str; 5] = [TRANSPORT, LOOKALIKE, CONNECTOR, CONNECTOR_NEXT, COLLIDER];

impl BundleSource for TestBundles {
    fn offered(&self) -> Vec<Offered> {
        ALL.iter()
            .filter_map(|reference| {
                let (id, version) = reference.split_once('@')?;
                Some(Offered {
                    id: id.to_owned(),
                    version: version.to_owned(),
                    digest: Self::digest(reference)?,
                })
            })
            .collect()
    }

    fn bundle(&self, digest: &sw_digest::Digest<sw_digest::Bundle>) -> Option<Bundle> {
        ALL.iter()
            .find(|r| Self::digest(r).as_ref() == Some(digest))
            .and_then(|r| self.built(r).ok())
    }
}

/// A lifecycle handler of the fake: the row names the bundle, the digest a start names and
/// the state the change leaves.
#[derive(Debug)]
struct Lifecycle(&'static str);

impl Execute for Lifecycle {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                reason::SW_EFFECT_FAILED,
                "the fake's lifecycle answers through interact",
            ))
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let mut module = Map::new();
        for name in ["bundle", "digest"] {
            if let Some(value) = call.arguments.get(name) {
                module.insert(name.into(), value.clone());
            }
        }
        module.insert("state".into(), json!(self.0));
        let mut output = Map::new();
        output.insert("module".into(), Value::Object(module));
        let summary = format!(
            "{} is {}.",
            call.arguments["bundle"].as_str().unwrap_or_default(),
            self.0
        );
        Box::pin(async move { Ok(Interacted::Checked(Checked { output, summary })) })
    }
}

/// A capability that answers at once.
#[derive(Debug)]
struct Answers {
    summary: String,
}

impl Execute for Answers {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                reason::SW_EFFECT_FAILED,
                "unused",
            ))
        })
    }

    fn interact<'a>(
        &'a self,
        _: EffectCall<'a>,
        _: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let summary = self.summary.clone();
        Box::pin(async move {
            Ok(Interacted::Checked(Checked {
                output: Map::new(),
                summary,
            }))
        })
    }
}

/// A probe: paused while its transport is not ready, then two minutes of fetching from its
/// acceptance.
#[derive(Debug)]
struct Probe {
    clock: Arc<dyn Clock>,
    bundle: String,
}

impl Execute for Probe {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                reason::SW_EFFECT_FAILED,
                "unused",
            ))
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let now = self.clock.now();
        let answer = (|| {
            if let Some(missing) = call.missing.first() {
                let on = bundle::ready_subject(missing).map_err(|e| {
                    EffectError::new(Code::Failed, reason::SW_EFFECT_FAILED, e.to_string())
                })?;
                return Ok(Interacted::Await(Await {
                    on,
                    until: now.checked_add(POLL).unwrap_or(now),
                    purpose: Some(format!("requires {missing}, which is not ready")),
                }));
            }
            let done = call
                .accepted
                .checked_add(FETCH_TIME)
                .unwrap_or(call.accepted);
            if now < done {
                let on = format!("work:{}:done", call.attempt.operation)
                    .parse::<WaitSubject>()
                    .map_err(|e| {
                        EffectError::new(Code::Failed, reason::SW_EFFECT_FAILED, e.to_string())
                    })?;
                return Ok(Interacted::Await(Await {
                    on,
                    until: done,
                    purpose: Some("fetching through the transport".into()),
                }));
            }
            let mut output = Map::new();
            output.insert("status".into(), json!(200));
            output.insert("matched".into(), json!(true));
            output.insert("bundle".into(), json!(self.bundle));
            Ok(Interacted::Checked(Checked {
                output,
                summary: format!(
                    "{} answered 200.",
                    call.arguments["url"].as_str().unwrap_or("the target")
                ),
            }))
        })();
        Box::pin(async move { answer })
    }
}

impl World {
    /// `bundle`: the daemon's own lifecycle Operation for one test bundle; a refusal is the
    /// step's. The daemons then run.
    pub(crate) fn bundle(&mut self, spec: &BundleSpec) -> Result<(), WorldError> {
        let (capability, reference) = match (&spec.load, &spec.withhold, &spec.unload) {
            (Some(r), None, None) => (bundle::START, r),
            (None, Some(r), None) => (bundle::DRAIN, r),
            (None, None, Some(r)) => (bundle::UNINSTALL, r),
            _ => {
                return Err(action(
                    "a bundle step loads, withholds or unloads one bundle",
                ));
            }
        };
        let index = self.node(&spec.id)?;
        let (id, _) = reference
            .split_once('@')
            .ok_or_else(|| action(format!("{reference} is not id@version")))?;
        let mut arguments = json!({"bundle": id});
        if capability == bundle::START {
            let digest = TestBundles::digest(reference)
                .ok_or_else(|| action(format!("no test bundle {reference}")))?;
            arguments["digest"] = json!(digest.to_string());
        }
        let daemon = self.nodes[index]
            .id
            .ok_or_else(|| action(format!("{} is down", spec.id)))?;
        self.bundle_changes += 1;
        let intent = Intent {
            principal: Principal::Daemon(daemon),
            delegation: None,
            parent: None,
            key: IntentKey::new(format!(
                "bundle-{}-{}",
                self.bundle_changes,
                reference.replace('@', "-")
            ))
            .map_err(|e| action(e.to_string()))?,
            capability: CapabilityName::new(capability).map_err(|e| action(e.to_string()))?,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let mut answer = self.send(index, &intent)?;
        if answer.is_none() {
            // A kill or a power cut lost the answer: the daemon is restarted and the
            // lifecycle Intent sent again by its key.
            self.run()?;
            answer = self.send(index, &intent)?;
        }
        self.answered_with(answer);
        self.run()
    }

    /// `intent`: a root Intent from a client that has no type for the capability, built
    /// from its descriptor. A refusal is the step's.
    pub(crate) fn intent(&mut self, spec: &IntentSpec) -> Result<(), WorldError> {
        let principal: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        let index = self.authority(&spec.arguments)?;
        let mut preconditions = Vec::new();
        if let Some(other) = &spec.schema_of {
            let schema = self.nodes[index]
                .kernel
                .as_ref()
                .and_then(|k| k.input_schema(&CapabilityName::new(other.clone()).ok()?))
                .ok_or_else(|| action(format!("no capability {other} to take a schema from")))?;
            preconditions.push(Precondition::Equals(
                Subject::SchemaIn,
                GenerationValue::Content(schema.to_string()),
            ));
        }
        let intent = Intent {
            principal,
            delegation: None,
            parent: None,
            key: IntentKey::new(spec.key.clone()).map_err(|e| action(e.to_string()))?,
            capability: CapabilityName::new(spec.capability.clone())
                .map_err(|e| action(format!("capability {}: {e}", spec.capability)))?,
            arguments: Value::Object(spec.arguments.clone()),
            expires: None,
            preconditions,
            context: Default::default(),
        };
        if let Some(generation) = self.nodes[index]
            .kernel
            .as_ref()
            .map(sw_kernel::Kernel::registry_generation)
        {
            self.at_submit.entry(spec.key.clone()).or_insert(generation);
        }
        let mut answer = self.send(index, &intent)?;
        if answer.is_none() {
            self.run()?;
            answer = self.send(index, &intent)?;
        }
        self.answered_with(answer);
        self.run()
    }

    /// The rows of Discover a step names, against `found`.
    pub(crate) fn expect_rows(found: &[Value], rows: &[DiscoverRow]) -> Vec<String> {
        let mut problems = Vec::new();
        let row_of = |capability: &str| {
            found
                .iter()
                .find(|r| r["capability"].as_str() == Some(capability))
        };
        for want in rows {
            let Some(row) = row_of(&want.capability) else {
                problems.push(format!("Discover has no row {}", want.capability));
                continue;
            };
            if let Some(bundle) = &want.bundle
                && row["bundle"].as_str() != Some(bundle.as_str())
            {
                problems.push(format!(
                    "{}'s bundle is {}, want {bundle}",
                    want.capability, row["bundle"]
                ));
            }
            if let Some(example) = want.example
                && row["example"].is_object() != example
            {
                problems.push(format!(
                    "{}'s example is {}",
                    want.capability, row["example"]
                ));
            }
            if let Some(renderer) = &want.renderer
                && row
                    .pointer("/presentation/renderer")
                    .and_then(Value::as_str)
                    != Some(renderer.as_str())
            {
                problems.push(format!(
                    "{}'s presentation is {}, want {renderer}",
                    want.capability, row["presentation"]
                ));
            }
            if let Some(other) = &want.schema_differs_from {
                match row_of(other) {
                    Some(o) if o["schema_in"] != row["schema_in"] => {}
                    _ => problems.push(format!(
                        "{}'s input schema does not differ from {other}'s",
                        want.capability
                    )),
                }
            }
        }
        problems
    }
}
