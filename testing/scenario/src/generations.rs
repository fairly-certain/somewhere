//! S14's vocabulary (rust-r2.md, commit 10; scenario-s14.yaml): a build that registers
//! another version of a capability, the install check of a build that drops or adds one,
//! an abandon with its consequence, what an Operation pinned, and the `generations` View.
//!
//! `change.workflow.v1` is a composite that holds the workflow Lease on its workspace and
//! dispatches one `change.review.v1` child, keyed `review`, that waits on a person's
//! confirmation; once the review is answered the workflow's own effect, a fake write the
//! truth ledger records, finishes it. `change.workflow.v1@next` is the next build's
//! version: its input schema also requires a reviewer, and its own effect fails an
//! Operation whose arguments name none, so an old checkpoint run through it would show.
//!
//! Readings where the Rust daemon differs from the Go runner's:
//!
//! - A registration is a build. The Rust registry is frozen when the daemon opens, so
//!   `register` is the next build's start over the same store: the install check of that
//!   build first, which refuses it while Operations in flight pin code it lacks, and when it
//!   passes the daemon restarts at its next epoch with the registration in place. The
//!   kernel refuses the same build again when it opens the store.
//! - A registration's registry Generation is one above the build it replaces, so
//!   `registry: at_submit` names the Generation of the build that accepted the Operation.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Schema};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Checked, ChildSpec, Code, Composite, Dispatched, Effect,
    EffectCall, EffectError, EffectFuture, Execute, IntentKey, Interacted, InteractionKind,
    InteractionReply, InteractionRequest, LeaseDecl, Mode, Operation, OperationIntent, Place,
    Principal, Receipt, ResourceKind, SchemaDoc, SecretPath, WaitPolicy, reason,
};

use crate::install::OperationsExpect;
use crate::load::IntentOutcome;
use crate::steer::SuiteError;
use crate::world::{World, WorldError, action};

/// The fake review and workflow.
pub const REVIEW: &str = "change.review.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const WORKFLOW: &str = "change.workflow.v1";
/// The next build's workflow, a registration by name.
pub const WORKFLOW_NEXT: &str = "change.workflow.v1@next";

/// How long a review's request stays open: Go's fake gives a month.
const REVIEW_EXPIRY: SignedDuration = SignedDuration::from_hours(30 * 24);

const REVIEW_INPUT: &str = r#"{"type":"object","required":["workspace"],"additionalProperties":false,"properties":{"workspace":{"type":"string"}}}"#;
const WORKFLOW_INPUT: &str = r#"{"type":"object","required":["workspace"],"additionalProperties":false,"properties":{"workspace":{"type":"string"}}}"#;
const WORKFLOW_NEXT_INPUT: &str = r#"{"type":"object","required":["workspace","reviewer"],"additionalProperties":false,"properties":{"workspace":{"type":"string"},"reviewer":{"type":"string"}}}"#;
const OUTPUT: &str = r#"{"type":"object"}"#;

/// The capability a registration replaces: the name before its `@`.
pub(crate) fn replaces(registration: &str) -> &str {
    registration
        .split_once('@')
        .map_or(registration, |(name, _)| name)
}

/// A person reviews a change: the review waits on their confirmation, and succeeds once
/// they answer.
struct Review;

impl Execute for Review {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "a review runs only as an interaction".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }

    fn interact<'a>(
        &'a self,
        _call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        Box::pin(async move {
            if latest.is_some_and(|reply| reply.answered) {
                return Ok(Interacted::Checked(Checked {
                    output: Map::new(),
                    summary: "Reviewed.".into(),
                }));
            }
            Ok(Interacted::Ask(InteractionRequest {
                kind: InteractionKind::Confirm,
                subject: "review".into(),
                account: None,
                purpose: "A person reviews the change.".into(),
                place: Place::App,
                consumer: None,
                secret_path: SecretPath::None,
                request: None,
                expiry: REVIEW_EXPIRY,
                check: None,
            }))
        })
    }
}

/// The workflow's own effect: the next build's refuses arguments that name no reviewer,
/// then both write through the fake, which its truth ledger records.
struct Finish {
    own: Arc<dyn Execute>,
    needs_reviewer: bool,
}

impl Execute for Finish {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        if self.needs_reviewer && call.arguments.get("reviewer").is_none() {
            return Box::pin(async {
                Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_EFFECT_FAILED,
                    message:
                        "the next build's handler ran an Operation whose arguments name no reviewer"
                            .into(),
                    chain: Vec::new(),
                    retryable: false,
                })
            });
        }
        self.own.execute(call)
    }
}

/// The S14 capability or registration `name` on the daemon's `provider`, or none for any
/// other name. `own` is the workflow's own effect, a fake write recorded in the provider's
/// truth ledger.
pub(crate) fn capability(
    name: &str,
    provider: &str,
    own: Arc<dyn Execute>,
) -> Result<Option<CapabilityDecl>, SuiteError> {
    match name {
        REVIEW => Ok(Some(CapabilityDecl::new(
            CapabilityName::new(REVIEW)?,
            SchemaDoc::parse(REVIEW_INPUT)?,
            SchemaDoc::parse(OUTPUT)?,
            Effect::IdempotentWrite(Arc::new(Review)),
            provider,
        ))),
        WORKFLOW | WORKFLOW_NEXT => {
            let next = name == WORKFLOW_NEXT;
            let mut workflow = CapabilityDecl::new(
                CapabilityName::new(WORKFLOW)?,
                SchemaDoc::parse(if next {
                    WORKFLOW_NEXT_INPUT
                } else {
                    WORKFLOW_INPUT
                })?,
                SchemaDoc::parse(OUTPUT)?,
                Effect::IdempotentWrite(Arc::new(Finish {
                    own,
                    needs_reviewer: next,
                })),
                provider,
            );
            workflow.leases = vec![LeaseDecl::member(
                ResourceKind::Workflow,
                Mode::Owner,
                "/workspace",
                SignedDuration::from_hours(24),
            )];
            workflow.resource = Some("/workspace".into());
            let review = CapabilityName::new(REVIEW)?;
            let key = IntentKey::new("review")?;
            workflow.composite = Some(Composite {
                plan: Arc::new(move |arguments: &Value, _: &[Dispatched]| {
                    let workspace = arguments.get("workspace").cloned().unwrap_or(Value::Null);
                    vec![ChildSpec {
                        key: Some(key.clone()),
                        capability: review.clone(),
                        arguments: json!({"workspace": workspace}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }]
                    .into()
                }),
                policy: WaitPolicy::FailFast,
                cleanup: None,
            });
            Ok(Some(workflow))
        }
        _ => Ok(None),
    }
}

/// The input schema a capability or registration declares, by name.
fn schema_of(name: &str) -> Option<Digest<Schema>> {
    let text = match name {
        REVIEW => REVIEW_INPUT,
        WORKFLOW => WORKFLOW_INPUT,
        WORKFLOW_NEXT => WORKFLOW_NEXT_INPUT,
        _ => return None,
    };
    SchemaDoc::parse(text).ok().map(|s| s.digest())
}

/// `register`: daemon `id`'s next build, with the registration `capability`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterSpec {
    pub id: String,
    pub capability: String,
}

/// `abandon`: the Operation keyed `key`, abandoned by `principal` with its consequence.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonSpec {
    pub key: String,
    pub principal: String,
    pub consequence: String,
}

/// What an Operation pinned: the input schema a capability or registration declares, and
/// the registry Generation, `at_submit` for the one its submission was accepted under.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedExpect {
    pub schema: Option<String>,
    pub registry: Option<String>,
    /// The bundle Generation, by the test bundle's `id@version` (S6).
    pub bundle: Option<String>,
}

/// The `generations` expectation: exactly these rows for `principal`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationsExpect {
    pub principal: String,
    pub rows: Vec<GenerationRowExpect>,
}

/// One row: its capability, the keys of the Operations it lists, the schema it pinned and
/// whether this build's handler reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRowExpect {
    pub capability: String,
    pub keys: Vec<String>,
    pub schema: Option<String>,
    pub handler_retained: Option<bool>,
}

impl World {
    /// `register`: the build with the registration in place is checked against the
    /// daemon's store as `forge daemon install` checks it; refused, it never starts and the
    /// refusal is the step's; passed, the daemon restarts as it at its next epoch.
    pub(crate) fn register(&mut self, spec: &RegisterSpec) -> Result<(), WorldError> {
        let index = self.node(&spec.id)?;
        if schema_of(&spec.capability).is_none() {
            return Err(action(format!(
                "the runner has no registration {}",
                spec.capability
            )));
        }
        let mut add = self.nodes[index].registrations.clone();
        add.push(spec.capability.clone());
        let build = crate::capabilities::Build {
            drop: Vec::new(),
            add: add.clone(),
        };
        if !self.install_check(index, &build)? {
            return Ok(());
        }
        self.nodes[index].registrations = add;
        self.restart(index)?;
        self.answered = Some(IntentOutcome::New);
        self.run()
    }

    /// `abandon`: delivered by its principal under the key `abandon-<key>`; a refusal is
    /// the step's, and an admitted abandon its acceptance.
    pub(crate) fn abandon(&mut self, spec: &AbandonSpec) -> Result<(), WorldError> {
        let (index, record) = self.one(&spec.key)?;
        let by: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        let intent = OperationIntent::Abandon {
            key: IntentKey::new(format!("abandon-{}", spec.key))
                .map_err(|e| action(e.to_string()))?,
            consequence: spec.consequence.clone(),
        };
        match self.deliver(index, record.id, intent, &by)? {
            Some(Ok(_)) => self.answered = Some(IntentOutcome::New),
            Some(Err(refusal)) => self.refusals.push(refusal),
            None => {}
        }
        self.run()
    }

    /// Records the registry Generation a root key was submitted under.
    pub(crate) fn note_submitted(&mut self, key: &str) {
        let Some(&(index, id)) = self.by_key(key).first() else {
            return;
        };
        let pinned = self.nodes[index]
            .kernel
            .as_ref()
            .and_then(|k| k.operation(id))
            .and_then(|r| r.pinned.registry);
        let generation = 1 + u64::try_from(self.nodes[index].registrations.len()).unwrap_or(0);
        self.at_submit
            .entry(key.to_owned())
            .or_insert(pinned.unwrap_or(generation));
    }

    /// The problems with `record`, named `label`, against `want`.
    pub(crate) fn record_problems(
        &self,
        label: &str,
        record: &Operation,
        want: &OperationsExpect,
        problems: &mut Vec<String>,
    ) {
        if let Some(state) = want.state
            && record.state.as_str() != state.as_str()
        {
            problems.push(format!(
                "{label} is {}, want {state}",
                record.state.as_str()
            ));
        }
        if let Some(restarts) = want.restarts
            && record.restarts.get() != restarts
        {
            problems.push(format!(
                "{label} restarted {} times, want {restarts}",
                record.restarts.get()
            ));
        }
        let error = record.result.as_ref().and_then(|r| r.error.as_ref());
        if let Some(reason) = &want.reason
            && error.map(|e| e.reason.as_str()) != Some(reason.as_str())
        {
            problems.push(format!(
                "{label} failed with {:?}, want {reason}",
                error.map(|e| e.reason.as_str())
            ));
        }
        if let Some(message) = &want.message
            && error.map(|e| e.message.as_str()) != Some(message.as_str())
        {
            problems.push(format!(
                "{label}'s error says {:?}, want {message:?}",
                error.map(|e| e.message.as_str())
            ));
        }
        if let Some(leases) = want.leases {
            let held = self.leases_of(label, record);
            if held != leases {
                problems.push(format!(
                    "{label} and its children hold {held} Leases, want {leases}"
                ));
            }
        }
        if let Some(own) = want.own_decision
            && record.decisions.is_empty() == own
        {
            problems.push(format!(
                "{label} has {} Decisions of its own, want {}",
                record.decisions.len(),
                if own { "one" } else { "none" }
            ));
        }
        if let Some(subjects) = &want.waiting_on {
            let got: Vec<String> = record
                .waiting
                .as_ref()
                .map(|w| w.subjects.iter().map(|s| s.subject.to_string()).collect())
                .unwrap_or_default();
            let fits = got.len() == subjects.len()
                && got
                    .iter()
                    .zip(subjects)
                    .all(|(g, w)| g.starts_with(w.as_str()));
            if !fits {
                problems.push(format!("{label} waits on {got:?}, want {subjects:?}"));
            }
        }
        if let Some(text) = &want.purpose_contains {
            let purpose = record.waiting.as_ref().and_then(|w| w.purpose.clone());
            if !purpose
                .as_deref()
                .is_some_and(|p| p.contains(text.as_str()))
            {
                problems.push(format!("{label}'s wait is for {purpose:?}, want {text:?}"));
            }
        }
        if let Some(pinned) = &want.pinned {
            if let Some(bundle) = &pinned.bundle
                && record.pinned.bundle != crate::bundles::TestBundles::digest(bundle)
            {
                problems.push(format!(
                    "{label} pinned bundle {:?}, want {bundle}",
                    record.pinned.bundle.map(|d| d.to_string())
                ));
            }
            if let Some(schema) = &pinned.schema
                && record.pinned.schema_in != schema_of(schema)
            {
                problems.push(format!(
                    "{label} pinned schema {:?}, want {schema}'s",
                    record.pinned.schema_in.map(|d| d.to_string())
                ));
            }
            match pinned.registry.as_deref() {
                None => {}
                Some("at_submit") => {
                    let root = label.split('/').next().unwrap_or(label);
                    let want = self.at_submit.get(root).copied();
                    if want.is_none() || record.pinned.registry != want {
                        problems.push(format!(
                            "{label} pinned registry {:?}, want {want:?}, the Generation at its submission",
                            record.pinned.registry
                        ));
                    }
                }
                Some(other) => problems.push(format!(
                    "{label}: registry {other} is not a form the runner reads"
                )),
            }
        }
    }

    /// The Leases `record` and its children hold now.
    fn leases_of(&self, label: &str, record: &Operation) -> usize {
        let kernel = self
            .by_key(label.split('/').next().unwrap_or(label))
            .first()
            .and_then(|(index, _)| self.nodes[*index].kernel.as_ref());
        let children = record
            .children
            .iter()
            .filter_map(|c| c.id)
            .filter_map(|id| kernel.and_then(|k| k.operation(id)))
            .map(|c| c.leases.len())
            .sum::<usize>();
        record.leases.len() + children
    }

    /// The `generations` expectation, read at the scenario's one daemon as `principal`.
    pub(crate) fn expect_generations(&self, want: &GenerationsExpect) -> Result<(), String> {
        let [node] = self.nodes.as_slice() else {
            return Err("generations: the expectation reads a scenario of one daemon".into());
        };
        let kernel = node
            .kernel
            .as_ref()
            .ok_or_else(|| format!("{} is not running", node.alias))?;
        let principal: Principal = want.principal.parse().map_err(|e| format!("{e}"))?;
        let page = kernel
            .view(
                sw_kernel::ViewRequest {
                    view: "generations".into(),
                    operation: None,
                    budget: sw_kernel::Budget::default(),
                    offset: 0,
                    principal: Some(principal),
                    delegation: None,
                    arguments: Default::default(),
                    context: Default::default(),
                },
                self.now,
            )
            .map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        if page.rows.len() != want.rows.len() {
            problems.push(format!(
                "generations for {}: {} rows, want {}",
                want.principal,
                page.rows.len(),
                want.rows.len()
            ));
        }
        for row in &want.rows {
            let Some(got) = page.rows.iter().find(|r| {
                r.get("capability").and_then(Value::as_str) == Some(row.capability.as_str())
            }) else {
                problems.push(format!("generations: no row for {}", row.capability));
                continue;
            };
            let mut keys: Vec<String> = got
                .get("operations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|o| o.get("id").and_then(Value::as_str))
                .filter_map(|id| id.parse().ok())
                .filter_map(|id| kernel.operation(id))
                .map(|r| r.key.to_string())
                .collect();
            keys.sort();
            let mut wanted = row.keys.clone();
            wanted.sort();
            if keys != wanted {
                problems.push(format!(
                    "generations row {} lists {keys:?}, want {wanted:?}",
                    row.capability
                ));
            }
            if let Some(schema) = &row.schema {
                let pinned = got.get("schema_in").and_then(Value::as_str);
                let wanted = schema_of(schema).map(|d| d.to_string());
                if pinned != wanted.as_deref() {
                    problems.push(format!(
                        "generations row {} pins schema {pinned:?}, want {schema}'s",
                        row.capability
                    ));
                }
            }
            if let Some(retained) = row.handler_retained
                && got.get("handler_retained").and_then(Value::as_bool) != Some(retained)
            {
                problems.push(format!(
                    "generations row {} handler_retained {:?}, want {retained}",
                    row.capability,
                    got.get("handler_retained")
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}
