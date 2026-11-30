//! The registry View, Discover and Describe (agents.md, "The agent's six calls";
//! capabilities.md, "Registration and discovery"): one row per capability the reader may
//! see, each a `CapabilityDescriptor` with its summary, selection guidance, prerequisites
//! and one bounded example, which the MCP export and the generated skills read. A row grants
//! no right to invoke; its `availability.decision` is a preview of the Decision, and a
//! ranked read leaves out what the preview denies.
//!
//! What the reader may see: every shared capability and the kernel's Operation Intents, and
//! a delegated run's own capabilities to that run alone while its grant holds. Another
//! principal sees neither their names nor a count: the scope names one registry for it.
//!
//! The readings picked where the plan is open:
//!
//! - A read is ranked when its reader is a delegated run or it names terms. Ranked, a row the
//!   preview denies is left out, and rows are ordered by how well they match the terms: 100
//!   for a term equal to the capability's name, one for each term equal to a segment of the
//!   name or a word of the summary. Otherwise rows are in name order.
//! - The preview asks the reader's question about the target when one is named, else about
//!   the resources a run's capability always reads, else about nothing.
//! - What an argument means is the descriptor's own, `arguments`: the MCP export writes it
//!   into the tool's input schema, so the registered schema and its digest stay the
//!   capability's.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Fold, Schema};

use crate::error::{Code, Refusal};
use crate::fold::{Budget, Coverage, CoverageStatus, Freshness, ViewPage, cut};
use crate::id::Id;
use crate::kernel::{Core, ViewRequest};
use crate::policy::{Effect, Question};
use crate::principal::{CapabilityName, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, SchemaDoc};
use crate::state::{EffectClass, WhenBusy};

/// The registry View's name.
pub const VIEW: &str = "registry";

pub use sw_kernel_types::describe::{
    CALLABLE, CliHint, Describe, NEVER_DIRECTLY, Origin, Prerequisite, arguments,
};

/// One kernel Operation Intent: its name, its input members and the ones it requires as Go's
/// `kernel.KernelSchema` writes them, and its description.
struct OperationIntent {
    capability: &'static str,
    properties: &'static str,
    required: &'static str,
    summary: &'static str,
    use_when: &'static str,
    avoid_when: &'static str,
    example: &'static str,
    arguments: &'static [(&'static str, &'static str)],
}

/// The Operation Intents this daemon delivers. Each takes the Operation it is for as the
/// route's, or the MCP tool's `operation` argument.
const OPERATION_INTENTS: &[OperationIntent] = &[
    OperationIntent {
        capability: crate::intent::CANCEL,
        properties: "{}",
        required: "[]",
        summary: "Cancel an Operation: a running effect finishes, and nothing further starts.",
        use_when: "An Operation you started should stop; it stops at its next safe point.",
        avoid_when: "It has settled: undo a settled one instead.",
        example: "{}",
        arguments: &[],
    },
    OperationIntent {
        capability: crate::intent::STEER,
        properties: r#"{"arguments":{"type":"object","minProperties":1,"additionalProperties":true}}"#,
        required: r#"["arguments"]"#,
        summary: "Change a running Operation's arguments at its next safe boundary.",
        use_when: "Its capability declares when_busy steer, such as a provision that must continue offline.",
        avoid_when: "The change is to what it acts on: cancel it and start another.",
        example: r#"{"arguments":{"offline":true}}"#,
        arguments: &[(
            "arguments",
            "The argument members to replace, such as {\"offline\": true}; a null member removes one.",
        )],
    },
    OperationIntent {
        capability: crate::intent::QUEUE,
        properties: r#"{"arguments":{"type":"object","minProperties":1,"additionalProperties":true}}"#,
        required: r#"["arguments"]"#,
        summary: "Queue argument changes for when the Operation is next idle.",
        use_when: "Its capability declares when_busy steer or queue, and the change may wait for the step running now.",
        avoid_when: "The change must reach the step running now: nothing can.",
        example: r#"{"arguments":{"offline":true}}"#,
        arguments: &[(
            "arguments",
            "The argument members to replace once the Operation is idle.",
        )],
    },
    OperationIntent {
        capability: crate::intent::ANSWER,
        properties: r#"{"reply":{"type":"string","enum":["once","always","reject"]},"code":{"type":"string","minLength":1,"maxLength":512}}"#,
        required: "[]",
        summary: "Answer an Operation's open ask: once, always or reject.",
        use_when: "An ask addressed to you waits in the decisions View; send it keyed by its answer key.",
        avoid_when: "The ask was raised under your own delegation: the person it acts for answers it.",
        example: r#"{"reply":"once"}"#,
        arguments: &[
            (
                "reply",
                "once allows this Intent, always also saves the approval, reject refuses it.",
            ),
            (
                "code",
                "An interaction's one-time code, sent once and never recorded; an ask takes a reply instead.",
            ),
        ],
    },
    OperationIntent {
        capability: crate::intent::UNDO,
        properties: r#"{"operation":{"type":"string"}}"#,
        required: "[]",
        summary: "Undo a settled Operation through the capability that compensates it.",
        use_when: "A settled Operation whose capability declares a compensation should be reversed.",
        avoid_when: "Nothing compensates it: the refusal names the effect that remains.",
        example: "{}",
        arguments: &[],
    },
    OperationIntent {
        capability: crate::intent::ABANDON,
        properties: r#"{"consequence":{"type":"string","minLength":1}}"#,
        required: r#"["consequence"]"#,
        summary: "Abandon an Operation in flight, stating what is left behind.",
        use_when: "An Operation in flight pins code that must go and cannot finish.",
        avoid_when: "It can still finish or be cancelled.",
        example: r#"{"consequence":"int-9313 stays half provisioned; delete it by hand."}"#,
        arguments: &[(
            "consequence",
            "What the abandoned Operation leaves behind, in one sentence a person can act on.",
        )],
    },
    OperationIntent {
        capability: crate::intent::GIVE_WAY,
        properties: r#"{"daemon":{"type":"string"}}"#,
        required: r#"["daemon"]"#,
        summary: "Make the daemon's lifetime give way: it stops admitting, finishes its phases and exits.",
        use_when: "The daemon's owner installs a new build: sw daemon install sends it.",
        avoid_when: "Anyone but the daemon's owner: it is refused.",
        example: r#"{"daemon":"dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9"}"#,
        arguments: &[("daemon", "The daemon's ID, as the daemon View names it.")],
    },
    OperationIntent {
        capability: crate::intent::TRIGGER,
        properties: "{}",
        required: "[]",
        summary: "Schedule a recurring Operation's next read now; the read decides what changed.",
        use_when: "The daemon's owner wants a recurring observation to read now.",
        avoid_when: "Anyone but the daemon's owner: a current read of a View asks for it instead.",
        example: "{}",
        arguments: &[],
    },
    OperationIntent {
        capability: NOTE,
        properties: r#"{"text":{"type":"string","minLength":1,"maxLength":2048},"revision":{"type":"integer","minimum":0}}"#,
        required: r#"["text","revision"]"#,
        summary: "Add your note to an Operation: your conclusion, shown apart and never authoritative.",
        use_when: "You record a conclusion on an Operation you ran, naming the op_ IDs and evidence it rests on.",
        avoid_when: "You mean to record a fact: notes are never authoritative.",
        example: r#"{"text":"int-9313 did not start: its disk image is busy. Result: op_01JBQ8M7A4C6E8G0J274N6Q8S0.","revision":0}"#,
        arguments: &[
            (
                "text",
                "The note, up to 2,048 bytes; name by ID every Operation and evidence it rests on.",
            ),
            (
                "revision",
                "How many notes the Operation already has, 0 for its first; a stale count is refused.",
            ),
        ],
    },
    OperationIntent {
        capability: crate::restore::ESTABLISH,
        properties: r#"{"evidence":{"type":"string","minLength":1}}"#,
        required: r#"["evidence"]"#,
        summary: "Establish a restored daemon's exclusive ownership, so it may write again.",
        use_when: "A daemon restored from a copy of another's store refuses writes, and the person has stopped the daemon it was copied from.",
        avoid_when: "The daemon it was copied from may still run: two owners would act on one machine.",
        example: r#"{"evidence":"The original host is powered off and its tailnet node is removed."}"#,
        arguments: &[(
            "evidence",
            "How the daemon the store was copied from was stopped or decommissioned and its access revoked.",
        )],
    },
    OperationIntent {
        capability: crate::owner::RESOLVE,
        properties: r#"{"resolution":{"type":"string","enum":["observe_again","retry_under_original_attempt","release_with_absence"]},"evidence":{"type":"string","minLength":1,"maxLength":2048},"unknown":{"type":"string"}}"#,
        required: r#"["resolution","evidence"]"#,
        summary: "Resolve an Operation that ended unknown: on its resource's owner, ask its provider again, run it again under its own attempt, or release the resource as gone; on an unknown no owner holds, release the Lease it kept.",
        use_when: "The ownership View lists the resource unknown and the person names the evidence; send it where the row's next action does: to the owner the row names, or to the unknown Operation itself when the row names no owner.",
        avoid_when: "Nothing stands unknown, or you have no evidence: there is no force-success, and a write sent again under a new key would be a second effect.",
        example: r#"{"resolution":"observe_again","evidence":"The runtime daemon answers again after its restart.","unknown":"op_01JBQ8M7A4C6E8G0J274N6Q8S0"}"#,
        arguments: &[
            (
                "resolution",
                "observe_again asks the provider about the unknown Operation's own attempt; retry_under_original_attempt runs its effect again under that attempt; release_with_absence releases the resource as gone.",
            ),
            (
                "evidence",
                "What the resolution rests on, such as the runtime's listing; recorded with its author on the Operation it is delivered to.",
            ),
            (
                "unknown",
                "The op_ ID of the unknown Operation, as the ownership View's unknowns name it; the latest when omitted.",
            ),
        ],
    },
];

/// The note an agent adds to an Operation.
pub const NOTE: &str = "kernel.operation.note.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it

/// An Operation Intent's input schema document, as `kernel.KernelSchema` builds it.
fn operation_intent_schema(intent: &OperationIntent) -> Result<SchemaDoc, String> {
    let properties: Value = serde_json::from_str(intent.properties).map_err(|e| e.to_string())?;
    let required: Value = serde_json::from_str(intent.required).map_err(|e| e.to_string())?;
    let document = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("sw:{}/in", intent.capability),
        "capability": intent.capability,
        "type": "object",
        "properties": properties,
        "required": required,
    });
    SchemaDoc::parse(&document.to_string()).map_err(|e| e.to_string())
}

/// The kernel's schema document with `digest`, among the Operation Intents'.
pub fn kernel_schema_by_digest(digest: &str) -> Option<Value> {
    OPERATION_INTENTS
        .iter()
        .filter_map(|intent| operation_intent_schema(intent).ok())
        .find(|doc| doc.digest().to_string() == digest)
        .map(|doc| doc.value().clone())
}

/// An Operation Intent's input schema digest.
pub fn operation_intent_digest(capability: &str) -> Option<Digest<Schema>> {
    OPERATION_INTENTS
        .iter()
        .find(|i| i.capability == capability)
        .and_then(|i| operation_intent_schema(i).ok())
        .map(|doc| doc.digest())
}

/// What Discover is asked: who reads, under which delegation, and the filters.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Query {
    pub terms: Vec<String>,
    pub domain: Option<String>,
    pub target: Option<String>,
    pub capability: Option<String>,
    /// Leave out the capabilities the daemon runs itself ([`Describe::daemon_run`]).
    pub callable: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a query filter
}

impl Query {
    fn of(request: &ViewRequest) -> Query {
        let get = |name: &str| {
            request
                .arguments
                .get(name)
                .filter(|v| !v.trim().is_empty())
                .cloned()
        };
        Query {
            terms: get("terms")
                .map(|t| {
                    t.to_lowercase()
                        .split(|c: char| c == ',' || c.is_whitespace())
                        .filter(|w| !w.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            domain: get("domain"),
            target: get("target"),
            capability: get("capability"),
            callable: get(CALLABLE).is_some_and(|v| v == "true"),
        }
    }
}

/// One row before it is written: what it describes.
struct Described<'a> {
    capability: String,
    class: EffectClass,
    when_busy: WhenBusy,
    restart_limit: u8,
    schema_in: Digest<Schema>,
    schema_out: Digest<Schema>,
    instance: Option<&'a str>,
    compensates: Option<&'a str>,
    describe: Describe,
    fixed: &'a [String],
    run: Option<(&'a Principal, u64)>,
    leases: &'a [crate::registry::LeaseDecl],
    /// A loaded bundle's capability: its bundle as `id@version`, its digest, its host and
    /// the renderer it names.
    bundle: Option<Module>,
    /// An untrusted bundle's capability: the bundle and its signer.
    origin: Option<&'a Origin>,
}

/// What a row of a loaded bundle's capability names of its bundle.
struct Module {
    reference: String,
    digest: String,
    host: crate::bundle::Host,
    renderer: Option<String>,
}

impl Described<'_> {
    fn summary(&self) -> String {
        if self.describe.summary.is_empty() {
            match self.instance {
                Some(instance) => format!("{} on the {instance} instance.", self.capability),
                None => format!("{}.", self.capability),
            }
        } else {
            self.describe.summary.clone()
        }
    }

    /// How well the row matches the terms.
    fn rank(&self, terms: &[String]) -> usize {
        let summary = self.summary().to_lowercase();
        let words: Vec<&str> = self
            .capability
            .split('.')
            .chain(
                summary
                    .split(|c: char| !c.is_alphanumeric() && c != '-')
                    .filter(|w| !w.is_empty()),
            )
            .collect();
        terms
            .iter()
            .map(|term| {
                if *term == self.capability {
                    100
                } else {
                    usize::from(words.contains(&term.as_str()))
                }
            })
            .sum()
    }

    fn row(&self, generation: u64, decision: Option<Effect>) -> Value {
        let mut selection = Map::new();
        if let Some(text) = &self.describe.use_when {
            selection.insert("use_when".into(), json!(text));
        }
        if let Some(text) = &self.describe.avoid_when {
            selection.insert("avoid_when".into(), json!(text));
        }
        let prerequisites: Vec<Value> = self
            .describe
            .prerequisites
            .iter()
            .map(|p| {
                let mut out = Map::new();
                out.insert("name".into(), json!(p.name));
                out.insert("holds".into(), json!(true));
                if let Some(detail) = &p.detail {
                    out.insert("detail".into(), json!(detail));
                }
                Value::Object(out)
            })
            .collect();
        let decision = decision
            .filter(|d| matches!(d, Effect::Allow | Effect::Ask))
            .map(|d| d.to_string());
        let mut row = json!({
            "capability": self.capability,
            "summary": self.summary(),
            "visibility": if self.run.is_some() { "run" } else { "shared" },
            "generation": match self.run {
                Some((_, run)) => json!({"run_registry": run}),
                None => json!({"registry": generation}),
            },
            "host": if self.run.is_some() { "subprocess" } else { "compiled" },
            "effect": self.class,
            "when_busy": self.when_busy,
            "restart_limit": self.restart_limit,
            "schema_in": self.schema_in.to_string(),
            "schema_out": self.schema_out.to_string(),
            "max_result_bytes": 4096,
            "instance": self.instance,
            "compensates": self.compensates,
            "selection": selection,
            "prerequisites": prerequisites,
            "example": self.describe.example.as_ref().map(|a| json!({"arguments": a})),
            "availability": {"supported": true, "available": true, "decision": decision},
        });
        // A row lists its Leases in full when one names what it holds or waits, as the
        // workspace capabilities' do; the others keep their rows as they were.
        if let Some(map) = row.as_object_mut() {
            if self.leases.iter().any(|l| !l.names.is_empty() || l.waits) {
                map.insert(
                    "leases".into(),
                    json!(self.leases.iter().map(|l| l.kind).collect::<Vec<_>>()),
                );
                map.insert(
                    "lease_declarations".into(),
                    json!(
                        self.leases
                            .iter()
                            .map(crate::registry::LeaseDecl::row)
                            .collect::<Vec<_>>()
                    ),
                );
            }
            if let Some(module) = &self.bundle {
                map.insert("bundle".into(), json!(module.reference));
                map.insert("bundle_digest".into(), json!(module.digest));
                map.insert("host".into(), json!(module.host.as_str()));
                map.insert(
                    "presentation".into(),
                    json!({"renderer": module.renderer, "form": "schema"}),
                );
            }
            if let Some(origin) = self.origin {
                map.insert(
                    "origin".into(),
                    json!({"bundle": origin.bundle, "signer": origin.signer}),
                );
            }
            if let Some(cli) = &self.describe.cli {
                map.insert("cli".into(), json!(cli));
            }
            if let Some((run, _)) = self.run {
                map.insert("unknown_effects".into(), json!(true));
                map.insert("bundle".into(), Value::Null);
                map.insert("expires_with".into(), json!(run.to_string()));
            }
        }
        row
    }
}

fn described<'a>(decl: &'a CapabilityDecl, run: Option<(&'a Principal, u64)>) -> Described<'a> {
    Described {
        capability: decl.name.to_string(),
        class: decl.class(),
        when_busy: decl.when_busy,
        restart_limit: decl.restart_limit.get(),
        schema_in: decl.input.digest(),
        schema_out: decl.output.digest(),
        instance: (run.is_none() && decl.provider != "kernel").then_some(decl.provider.as_str()),
        compensates: decl.compensates().map(CapabilityName::as_str),
        describe: decl.describe.clone(),
        fixed: &decl.fixed_resources,
        run,
        leases: &decl.leases,
        bundle: None,
        origin: decl.origin.as_ref(),
    }
}

/// The Operation Intents as rows to describe.
fn intents() -> Result<Vec<(SchemaDoc, &'static OperationIntent)>, Refusal> {
    OPERATION_INTENTS
        .iter()
        .map(|intent| {
            operation_intent_schema(intent)
                .map(|schema| (schema, intent))
                .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e))
        })
        .collect()
}

/// The kernel's Operation Intents as Discover lists them: each one's name, input schema and
/// description, for the registry `swd --print-registry` prints and the generated skills
/// read.
pub fn operation_intents() -> Result<Vec<(&'static str, SchemaDoc, Describe)>, Refusal> {
    Ok(intents()?
        .into_iter()
        .map(|(schema, intent)| (intent.capability, schema, intent_describe(intent)))
        .collect())
}

/// The descriptor of one capability as the reader sees it, for the MCP export's tools and
/// Describe: its row's members and what each argument means.
pub(crate) fn describe_of(core: &Core, principal: &Principal, name: &str) -> Option<Describe> {
    let capability = CapabilityName::new(name).ok()?;
    if let Some(decl) = core
        .registry
        .get(&capability)
        .cloned()
        .or_else(|| core.modules.current(&capability))
    {
        return Some(decl.describe.clone());
    }
    if let Some((decl, _)) = crate::delegation::run_decl(core, principal, &capability) {
        return Some(decl.describe.clone());
    }
    OPERATION_INTENTS
        .iter()
        .find(|i| i.capability == name)
        .map(intent_describe)
}

fn intent_describe(intent: &OperationIntent) -> Describe {
    Describe {
        summary: intent.summary.into(),
        use_when: Some(intent.use_when.into()),
        avoid_when: Some(intent.avoid_when.into()),
        example: serde_json::from_str(intent.example).ok(),
        arguments: arguments(intent.arguments),
        ..Describe::default()
    }
}

/// The preview of the reader's Decision on a capability: what the policy would decide, which
/// grants nothing.
fn preview(
    core: &Core,
    request: &ViewRequest,
    query: &Query,
    d: &Described<'_>,
    now: Timestamp,
) -> Effect {
    let principal = request
        .principal
        .clone()
        .unwrap_or(Principal::Daemon(core.daemon));
    let resources = match &query.target {
        Some(target) => vec![target.clone()],
        None => d.fixed.to_vec(),
    };
    let question = Question {
        principal,
        delegation: request.delegation.clone(),
        action: d.capability.clone(),
        effect_class: Some(d.class),
        resources,
        destination: None,
        facts: BTreeMap::default(),
        intent: None,
        context: request.context.clone(),
    };
    // A preview is never recorded, so its ID is the instant's alone.
    let id = Id::from_parts(now, 0);
    crate::policy::evaluate(&question, &[], &core.policy, id, now).outcome
}

/// The registry View as `request`'s reader sees it: Discover, or Describe when it names one
/// capability, which is refused `unknown-capability` when the reader cannot see it.
pub(crate) fn page(
    core: &Core,
    request: &ViewRequest,
    now: Timestamp,
) -> Result<ViewPage, Refusal> {
    let query = Query::of(request);
    let principal = request.principal.clone();
    let ranked = request.delegation.is_some() || !query.terms.is_empty();
    let generation = core.registry_generation();
    let run = principal
        .as_ref()
        .and_then(|p| core.runs.get(p).map(|r| (p, r)));
    let schemas = intents()?;
    let mut candidates: Vec<Described<'_>> = core
        .registry
        .decls()
        .map(|decl| described(decl, None))
        .collect();
    candidates.extend(schemas.iter().map(|(schema, intent)| Described {
        capability: intent.capability.to_owned(),
        class: EffectClass::IdempotentWrite,
        when_busy: WhenBusy::Reject,
        restart_limit: 1,
        schema_in: schema.digest(),
        schema_out: schema.digest(),
        instance: None,
        compensates: None,
        describe: intent_describe(intent),
        fixed: &[],
        run: None,
        leases: &[],
        bundle: None,
        origin: None,
    }));
    let modules = core.modules.listed();
    candidates.extend(modules.iter().map(|listed| Described {
        bundle: Some(Module {
            reference: listed.reference.clone(),
            digest: listed.digest.to_string(),
            host: listed.host,
            renderer: listed.renderer.clone(),
        }),
        ..described(&listed.decl, None)
    }));
    if let Some((principal, registry)) = run {
        candidates.extend(
            registry
                .decls
                .values()
                .map(|decl| described(decl, Some((principal, registry.generation)))),
        );
    }
    let mut found: Vec<(usize, Value)> = Vec::new();
    for d in &candidates {
        if query
            .capability
            .as_deref()
            .is_some_and(|c| c != d.capability)
            || query
                .domain
                .as_deref()
                .is_some_and(|domain| !d.capability.starts_with(&format!("{domain}.")))
        {
            continue;
        }
        if query.callable && query.capability.is_none() && d.describe.daemon_run() {
            continue;
        }
        let score = d.rank(&query.terms);
        if query.capability.is_none() && !query.terms.is_empty() && score == 0 {
            continue;
        }
        let decision = preview(core, request, &query, d, now);
        if decision == Effect::Deny && ranked && query.capability.is_none() {
            continue;
        }
        found.push((score, d.row(generation, Some(decision))));
    }
    if let Some(capability) = &query.capability
        && found.is_empty()
    {
        return Err(Refusal::new(
            Code::UnknownCapability,
            reason::SW_CAPABILITY_UNKNOWN,
            format!(
                "no capability {capability} is visible to {}",
                principal.map_or_else(|| core.daemon.to_string(), |p| p.to_string())
            ),
        )
        .with_hint("Read the registry View for the capabilities that are."));
    }
    found.sort_by(|a, b| {
        b.0.cmp(&a.0).then_with(|| {
            a.1.get("capability")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .cmp(
                    b.1.get("capability")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                )
        })
    });
    let rows: Vec<Value> = found.into_iter().map(|(_, row)| row).collect();
    // The registry's cursor is its Generation, as Go's is: it moves only when the registry
    // does, so a reader that pages through it never finds it moved under it.
    let at = crate::cursor::Cursor {
        authority: core.daemon,
        epoch: core.epoch,
        seq: crate::cursor::Seq::new(generation),
    };
    let budget = Budget {
        rows: request.budget.rows,
        bytes: Some(request.budget.bytes.map_or(8 << 10, |b| b.min(8 << 10))),
    };
    let size = |row: &Value| sw_digest::canonical_len(&row.to_string()).unwrap_or(usize::MAX / 2);
    let kept = cut(&rows, size, |_| false, budget, at, request.offset);
    let fold: Digest<Fold> = sw_digest::digest(
        &json!({"view": VIEW, "fold": "kernel.v2", "registry": generation}).to_string(),
    )
    .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let mut registries = vec![json!({"registry": generation})];
    let mut coverage = vec![Coverage {
        source: VIEW.into(),
        status: CoverageStatus::Checked,
        freshness: Freshness::Current,
        complete: true,
        observed_at: Some(now),
        received_at: None,
        detail: None,
    }];
    if let Some((principal, registry)) = run {
        registries.push(json!({"run_registry": registry.generation, "run": principal.to_string()}));
        coverage.push(Coverage {
            source: format!("run_registry:{principal}"),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: Some(now),
            received_at: None,
            detail: None,
        });
    }
    let mut scope = json!({
        "principal": request.principal.as_ref().map_or_else(|| core.daemon.to_string(), ToString::to_string),
        "registries": registries,
    });
    if let Some(delegation) = &request.delegation
        && let Some(map) = scope.as_object_mut()
    {
        map.insert("delegation".into(), json!(delegation));
    }
    let mut arguments = Map::new();
    for (name, value) in [
        ("terms", request.arguments.get("terms")),
        ("domain", query.domain.as_ref()),
        ("target", query.target.as_ref()),
        ("capability", query.capability.as_ref()),
        ("callable", request.arguments.get(CALLABLE)),
    ] {
        if let Some(value) = value {
            arguments.insert(name.into(), json!(value));
        }
    }
    Ok(ViewPage {
        view: VIEW.into(),
        fold,
        cursor: at,
        budget,
        rows: kept
            .kept
            .iter()
            .filter_map(|&i| rows.get(i).cloned())
            .collect(),
        coverage,
        omissions: kept.omissions,
        skipped: Vec::new(),
        scope: Some(scope),
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: (!arguments.is_empty()).then_some(Value::Object(arguments)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_guidance_that_begins_never_directly_is_the_daemons_own() {
        let said = |w: &str| Describe {
            use_when: Some(w.into()),
            ..Describe::default()
        };
        assert!(said("Never directly: machine.revert.v1 dispatches it.").daemon_run());
        assert!(!said("Before a revert, never directly after one.").daemon_run());
        assert!(!Describe::default().daemon_run());
    }

    #[test]
    fn the_operation_intent_schemas_digest_as_go_writes_them() {
        // The digests Go's kernel.KernelSchema gives on 7 November 2026, so a client that
        // negotiated with the Go daemon names the same schema here.
        let go = [
            (
                "kernel.operation.cancel.v1",
                "sha256:c02141ee6c24f37e16ed1794d8d086b495bbb2b2ee23e900da6f2882139e6f89",
            ),
            (
                "kernel.operation.steer.v1",
                "sha256:c21ce9c64b4cd9ff0de960d74c5e6b6a2a022f3fcc21d64bb41cd59b9f645847",
            ),
            (
                "kernel.operation.queue.v1",
                "sha256:fe2366d0bee876e11a255e3566e4701b4e6f27c3fceb17196a6954407d538602",
            ),
            (
                "kernel.operation.answer.v1",
                "sha256:b5bccc12ec03bc1d4a36954d16c68341a81b0574414090108dae2062ddd578b1",
            ),
            (
                "kernel.operation.undo.v1",
                "sha256:cffd62b644d03e332e4330b32622a8c22732281716d7e4e5300c1d815be97165",
            ),
            (
                "kernel.operation.abandon.v1",
                "sha256:cd5213be72960fc316d7f8ff5d8f87b295e9bf9376a554dc86627546a3c9dcf5",
            ),
            (
                "kernel.operation.give-way.v1",
                "sha256:72c8645139efff54dcf890310979bcc6aee1bfe3f33dbeca0546f27902068a8f",
            ),
            (
                "kernel.operation.trigger.v1",
                "sha256:7b66a58749e773322d02c9c1556aad23d77a036b69d0e21e2a20b59d84defdd3",
            ),
        ];
        for (capability, digest) in go {
            assert_eq!(
                operation_intent_digest(capability)
                    .map(|d| d.to_string())
                    .as_deref(),
                Some(digest),
                "{capability}"
            );
            let value = kernel_schema_by_digest(digest).unwrap();
            assert_eq!(value["$id"], format!("sw:{capability}/in"));
        }
    }

    #[test]
    fn every_operation_intent_has_an_example_and_its_arguments_described() {
        for intent in OPERATION_INTENTS {
            let described = intent_describe(intent);
            assert!(described.example.is_some(), "{}", intent.capability);
            let schema = operation_intent_schema(intent).unwrap();
            for name in schema.value()["properties"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|n| *n != "operation")
            {
                assert!(
                    described.arguments.contains_key(name),
                    "{}: {name}",
                    intent.capability
                );
            }
        }
    }
}
