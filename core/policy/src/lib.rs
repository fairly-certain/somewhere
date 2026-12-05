//! The Decision lattice (kernel.md, Decision; fixtures decisions 19 and 30). Statement
//! effects form `none < allow < ask < deny`, and the outcome is the join of every matching
//! statement across every layer: the type's order is the lattice, so an allow can never
//! lower an ask or a deny and reordering layers cannot change the outcome. A final `none`
//! is a deny. Layer order matters for two things only: the trace, and which ask a saved
//! approval may satisfy. Saved approvals are patterns applied after the join. A question
//! outside the delegation's ceiling joins `deny` before any layer is read.
//!
//! [`evaluate`] is one pure function over the question, the modules' facts and the rule
//! files. Its trace is the shape of `fixtures/decision-trace.json`.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod lend;
mod rules;
mod saved;

use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_digest::{Digest, Fold, Policy as PolicyKind};

pub use lend::{Lend, Lender};
pub use rules::{
    AskRule, LOGIN_PREFIX, Layer, LayerName, OnExpiry, Patterns, PolicyError, Saved, SavedContext,
    SavedPattern, Selector, Statement,
};

use sw_kernel_types::context::ContextId;
use sw_kernel_types::id::{DecisionId, OperationId};
use sw_kernel_types::principal::{Delegation, IntentKey, Principal};
use sw_kernel_types::state::{EffectClass, Reply};
use sw_kernel_types::wire;

/// A statement's effect and a layer's outcome, in lattice order.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    #[default]
    None,
    Allow,
    Ask,
    Deny,
}

impl Effect {
    /// The lattice's join.
    pub fn join(self, other: Effect) -> Effect {
        self.max(other)
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Effect::None => "none",
            Effect::Allow => "allow",
            Effect::Ask => "ask",
            Effect::Deny => "deny",
        })
    }
}

/// The Intent or step a question is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRef {
    pub parent: Option<OperationId>,
    pub key: IntentKey,
}

/// What a Decision decides.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Question {
    pub principal: Principal,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_class: Option<EffectClass>,
    pub resources: Vec<String>,
    pub destination: Option<String>,
    /// The modules' facts; [`evaluate`] sets them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<IntentRef>,
    #[serde(skip_serializing_if = "ContextId::is_default")]
    pub context: ContextId,
}

impl Question {
    /// The tailnet login a proxy carried for the question's person, none when it carried
    /// none or the question is not under a proxy.
    pub fn login(&self) -> Option<&str> {
        self.delegation.as_ref().and_then(Delegation::login)
    }
}

/// The facts one module supplies. Modules supply facts only; they cannot replace the
/// evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleFacts {
    pub source: String,
    pub facts: BTreeMap<String, Value>,
}

/// Everything a Decision reads beside the question.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The rule-file layers in trace order: default, organisation, user, workspace.
    pub layers: Vec<Layer>,
    /// Named delegation ceilings, each a rule file with `layer: ceiling`.
    pub ceilings: BTreeMap<String, Layer>,
    pub saved: Saved,
    /// The evaluator's own identity, which the trace names.
    pub evaluator: Digest<Fold>,
}

/// A durable request to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ask {
    pub to: Principal,
    pub from_layer: LayerName,
    pub statement: String,
    pub replies: Vec<Reply>,
    pub deadline: Timestamp,
    pub on_expiry: OnExpiry,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalate_to: Option<Principal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_scope: Option<LayerName>,
    /// The pattern an "always" reply saves.
    #[serde(skip)]
    pub offered: Option<SavedPattern>,
}

/// A statement that matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceMatch {
    pub id: String,
    pub effect: Effect,
    pub matched_on: Selector,
    /// The resources of a multi-resource question it matched.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// Set when its effect is below the join so far, so it changed nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_result: Option<Effect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A statement that did not match, and the first key that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceMiss {
    pub id: String,
    pub failed_on: &'static str,
}

/// A saved pattern tried against an ask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceCandidate {
    pub pattern: String,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): one match enum: Misses, Covers, Satisfies
    pub covers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_on: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    // ast-grep-ignore: no-new-state-flag -- debt(flag): one match enum: Misses, Covers, Satisfies
    pub satisfies: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What one trace row lists: a rule file's statements, a module's facts, or the saved
/// patterns tried.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum TraceRows {
    Rules {
        matched: Vec<TraceMatch>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        not_matched: Vec<TraceMiss>,
    },
    Module {
        facts_supplied: BTreeMap<String, Value>,
        matched: Vec<TraceMatch>,
    },
    Saved {
        #[serde(skip_serializing_if = "Vec::is_empty")]
        candidates: Vec<TraceCandidate>,
    },
}

/// One layer of a trace.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TraceLayer {
    pub layer: LayerName,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none", with = "wire::opt_digest")]
    pub generation: Option<Digest<PolicyKind>>,
    #[serde(flatten)]
    pub rows: TraceRows,
    pub running_outcome: Effect,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The delegation ceiling's verdict, read before any layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CeilingCheck {
    pub ceiling: String,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): the one verdict of the check
    pub within: bool,
    pub detail: String,
}

/// The evaluator's identity in a trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Evaluator {
    #[serde(with = "wire::digest")]
    pub fold: Digest<Fold>,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a property of the evaluator, alone
    pub pure: bool,
}

/// What the evaluator returns beside the outcome.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Trace {
    pub decision: DecisionId,
    pub question: Question,
    pub layers: Vec<TraceLayer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceiling_check: Option<CeilingCheck>,
    pub outcome: Effect,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ask: Option<Ask>,
    pub evaluated_at: Timestamp,
    pub evaluator: Evaluator,
}

/// One evaluation of a question against every layer.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub id: DecisionId,
    /// `allow`, `ask` or `deny`; never `none`, which is a deny.
    pub outcome: Effect,
    pub ask: Option<Ask>,
    /// The saved approvals that turned an ask of this Decision into allow.
    pub saved: Vec<SavedPattern>,
    /// The policy Generation: the digest of every file the evaluation read.
    pub generation: Digest<PolicyKind>,
    /// The first resource nothing allowed, for a refusal's message.
    pub denied_for: Option<String>,
    pub trace: Trace,
}

/// One state per resource of the question: a question naming several resources is
/// evaluated once per resource and the outcome is the join across them.
#[derive(Debug, Clone)]
struct PerResource<'p> {
    question: Question,
    running: Effect,
    asks: Vec<AskSource<'p>>,
}

#[derive(Debug, Clone, Copy)]
struct AskSource<'p> {
    layer: LayerName,
    statement: &'p Statement,
}

/// Evaluates `question` with the modules' facts against `policy`, at `now`. Pure: the
/// same inputs give the same Decision and trace.
pub fn evaluate(
    question: &Question,
    modules: &[ModuleFacts],
    policy: &Policy,
    id: DecisionId,
    now: Timestamp,
) -> Decision {
    evaluate_lent(question, modules, policy, None, id, now)
}

/// [`evaluate`] for a question about an Intent the plan of `lender`, an approved Operation,
/// dispatched: the lends of the policy's layers are applied after the saved approvals
/// (`lend`). No lender, no lend: only the kernel names one, for a child it dispatched itself.
pub fn evaluate_lent(
    question: &Question,
    modules: &[ModuleFacts],
    policy: &Policy,
    lender: Option<&Lender>,
    id: DecisionId,
    now: Timestamp,
) -> Decision {
    let (facts, conflicts) = merge_facts(modules);
    let mut question = question.clone();
    question.facts = facts;
    let mut states = per_resource(&question);
    let multi = question.resources.len() > 1;
    let mut trace = Trace {
        decision: id,
        question: question.clone(),
        layers: Vec::new(),
        ceiling_check: None,
        outcome: Effect::Deny,
        ask: None,
        evaluated_at: now,
        evaluator: Evaluator {
            fold: policy.evaluator,
            pure: true,
        },
    };
    let mut decision = Decision {
        id,
        outcome: Effect::Deny,
        ask: None,
        saved: Vec::new(),
        generation: generation(&question, policy),
        denied_for: None,
        trace: trace.clone(),
    };

    if let Some(delegation) = &question.delegation {
        let check = match &delegation.proxy {
            Some(proxy) => proxy_check(&states, delegation, proxy, &policy.ceilings),
            None => ceiling_check(&states, &delegation.ceiling, &policy.ceilings),
        };
        let within = check.within;
        trace.ceiling_check = Some(check);
        if !within {
            decision.trace = trace;
            return decision;
        }
    }

    for layer in &policy.layers {
        let mut matched = Vec::new();
        let mut not_matched = Vec::new();
        for statement in layer.statements() {
            match match_statement(&mut states, layer.name(), statement, multi) {
                Some(m) => matched.push(m),
                None => not_matched.push(TraceMiss {
                    id: statement.id.clone(),
                    failed_on: states
                        .first()
                        .and_then(|s| failed_on(&statement.when, &s.question))
                        .unwrap_or(""),
                }),
            }
        }
        trace.layers.push(TraceLayer {
            layer: layer.name(),
            source: layer.source().to_owned(),
            generation: Some(layer.generation()),
            rows: TraceRows::Rules {
                matched,
                not_matched,
            },
            running_outcome: joined(&states),
            note: None,
        });
    }

    for module in modules {
        let names = conflicts.get(&module.source).cloned().unwrap_or_default();
        let effect = if names.is_empty() {
            Effect::None
        } else {
            Effect::Deny
        };
        for state in &mut states {
            state.running = state.running.join(effect);
        }
        trace.layers.push(TraceLayer {
            layer: LayerName::Module,
            source: module.source.clone(),
            generation: None,
            rows: TraceRows::Module {
                facts_supplied: module.facts.clone(),
                matched: Vec::new(),
            },
            running_outcome: joined(&states),
            note: (!names.is_empty()).then(|| {
                format!(
                    "facts supplied twice with different values: {}",
                    names.join(", ")
                )
            }),
        });
    }

    let (row, applied) = apply_saved(&mut states, &policy.saved, multi);
    trace.layers.push(row);
    decision.saved = applied;
    if let Some(lender) = lender {
        let lent = lend::apply(&mut states, &policy.layers, lender, multi);
        trace.layers.push(lent);
    }

    let mut outcome = Effect::None;
    let mut asks = Vec::new();
    for state in &states {
        let mut own = state.running;
        if own == Effect::None {
            own = Effect::Deny;
            if decision.denied_for.is_none() {
                decision.denied_for = state.question.resources.first().cloned();
            }
        }
        if own == Effect::Ask {
            asks.extend(state.asks.iter().copied());
        }
        outcome = outcome.join(own);
    }
    if outcome == Effect::Ask
        && let Some((from, is_final)) = ask_origin(&asks)
    {
        decision.ask = Some(build_ask(&question, from, is_final, now));
    }
    decision.outcome = outcome;
    trace.outcome = outcome;
    trace.ask.clone_from(&decision.ask);
    decision.trace = trace;
    decision
}

fn per_resource(question: &Question) -> Vec<PerResource<'_>> {
    if question.resources.is_empty() {
        return vec![PerResource {
            question: question.clone(),
            running: Effect::None,
            asks: Vec::new(),
        }];
    }
    question
        .resources
        .iter()
        .map(|r| {
            let mut one = question.clone();
            one.resources = vec![r.clone()];
            PerResource {
                question: one,
                running: Effect::None,
                asks: Vec::new(),
            }
        })
        .collect()
}

fn joined(states: &[PerResource<'_>]) -> Effect {
    states
        .iter()
        .fold(Effect::None, |out, s| out.join(s.running))
}

/// The first key of `selector` that does not match `question`, in the order principal,
/// action, effect class, resources, destination, facts; `None` when every key matches.
fn failed_on(selector: &Selector, question: &Question) -> Option<&'static str> {
    let principal = question.principal.to_string();
    if let Some(patterns) = &selector.principal
        && !patterns.matches_principal(&principal, question.login())
    {
        return Some("principal");
    }
    let effect_class = question.effect_class.map(EffectClass::as_str);
    let checks: [(&'static str, &Option<Patterns>, Vec<&str>); 4] = [
        ("action", &selector.action, vec![question.action.as_str()]),
        (
            "effect_class",
            &selector.effect_class,
            effect_class.into_iter().collect(),
        ),
        (
            "resources",
            &selector.resources,
            question.resources.iter().map(String::as_str).collect(),
        ),
        (
            "destination",
            &selector.destination,
            question.destination.as_deref().into_iter().collect(),
        ),
    ];
    for (name, patterns, values) in checks {
        if let Some(patterns) = patterns
            && !patterns.matches(values)
        {
            return Some(name);
        }
    }
    for (name, patterns) in &selector.facts {
        let text = question.facts.get(name).and_then(fact_text);
        if !text.is_some_and(|t| patterns.matches([t.as_str()])) {
            return Some("facts");
        }
    }
    None
}

/// A fact's value as the text a glob matches.
fn fact_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => Some(i.to_string()),
            (_, Some(u), _) => Some(u.to_string()),
            (_, _, Some(f)) => sw_digest::format_number(f).ok(),
            _ => None,
        },
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// Joins `statement` into every resource state it matches and returns its trace entry.
fn match_statement<'p>(
    states: &mut [PerResource<'p>],
    layer: LayerName,
    statement: &'p Statement,
    multi: bool,
) -> Option<TraceMatch> {
    let mut matched = false;
    let mut below = true;
    let mut before = Effect::None;
    let mut resources = Vec::new();
    for state in states.iter_mut() {
        if failed_on(&statement.when, &state.question).is_some() {
            continue;
        }
        matched = true;
        resources.extend(state.question.resources.iter().cloned());
        below &= statement.effect < state.running;
        before = before.join(state.running);
        state.running = state.running.join(statement.effect);
        if statement.effect == Effect::Ask {
            state.asks.push(AskSource { layer, statement });
        }
    }
    if !matched {
        return None;
    }
    Some(TraceMatch {
        id: statement.id.clone(),
        effect: statement.effect,
        matched_on: statement.when.clone(),
        resources: if multi { resources } else { Vec::new() },
        join_result: below.then_some(before),
        note: below.then(|| format!("{} does not lower {before}", statement.effect)),
    })
}

/// The asking statement whose layer ranks highest, the first in trace order among equals,
/// and whether any asking statement is final.
fn ask_origin<'p>(asks: &[AskSource<'p>]) -> Option<(AskSource<'p>, bool)> {
    let is_final = asks.iter().any(|a| a.statement.is_final);
    let mut from: Option<AskSource<'p>> = None;
    for ask in asks {
        if from.is_none_or(|f| ask.layer.rank() > f.layer.rank()) {
            from = Some(*ask);
        }
    }
    from.map(|f| (f, is_final))
}

/// The first key on which `pattern` does not cover `question`.
fn uncovered(pattern: &SavedPattern, question: &Question) -> Option<&'static str> {
    if !pattern.context.matches(&question.context) {
        return Some("context");
    }
    if !rules::glob(&pattern.action, &question.action) {
        return Some("action");
    }
    if !rules::principal_glob(
        &pattern.principal,
        &question.principal.to_string(),
        question.login(),
    ) {
        return Some("principal");
    }
    let globs = Patterns::many(pattern.resources.iter().cloned());
    if question
        .resources
        .iter()
        .any(|r| !globs.matches([r.as_str()]))
    {
        return Some("resources");
    }
    None
}

/// Applies the saved approvals after the join: a covering pattern turns a resource's ask
/// into allow when the ask came from a layer at or below the pattern's scope, no asking
/// statement is final, and every asking statement offers `always`.
fn apply_saved(
    states: &mut [PerResource<'_>],
    saved: &Saved,
    multi: bool,
) -> (TraceLayer, Vec<SavedPattern>) {
    let has_asking = states
        .iter()
        .any(|s| s.running == Effect::Ask && !s.asks.is_empty());
    let mut candidates = Vec::new();
    let mut applied = Vec::new();
    let mut allowed = vec![false; states.len()];
    if has_asking {
        for pattern in saved.patterns() {
            let mut candidate = TraceCandidate {
                pattern: pattern.to_string(),
                covers: true,
                failed_on: None,
                satisfies: true,
                resources: Vec::new(),
                detail: None,
            };
            let mut uncovered_key = None;
            let mut detail = None;
            let mut any = false;
            for (state, mark_allowed) in states.iter().zip(&mut allowed) {
                if state.running != Effect::Ask || state.asks.is_empty() {
                    continue;
                }
                match saved::judge(pattern, state) {
                    saved::Verdict::Satisfies => {
                        any = true;
                        *mark_allowed = true;
                        candidate
                            .resources
                            .extend(state.question.resources.iter().cloned());
                        continue;
                    }
                    saved::Verdict::Uncovered(key) => {
                        uncovered_key = uncovered_key.or(Some(key));
                    }
                    saved::Verdict::Final => {
                        detail = detail.or_else(|| Some("a final statement asks".to_owned()));
                    }
                    saved::Verdict::OnceOnly => {
                        detail = detail.or_else(|| {
                            Some("an asking statement offers no always reply".to_owned())
                        });
                    }
                    saved::Verdict::Below(layer) => {
                        detail = detail.or_else(|| {
                            Some(format!(
                                "saved for {}, below the {layer} layer's ask",
                                pattern.scope
                            ))
                        });
                    }
                }
                candidate.satisfies = false;
            }
            if let Some(key) = uncovered_key {
                candidate.covers = false;
                candidate.failed_on = Some(key);
            } else {
                candidate.detail = detail;
            }
            if !multi {
                candidate.resources.clear();
            }
            if any {
                applied.push(pattern.clone());
            }
            candidates.push(candidate);
        }
    }
    for (state, is_allowed) in states.iter_mut().zip(allowed) {
        if is_allowed {
            state.running = Effect::Allow;
        }
    }
    let row = TraceLayer {
        layer: LayerName::Saved,
        source: saved.source().to_owned(),
        generation: Some(saved.generation()),
        rows: TraceRows::Saved { candidates },
        running_outcome: joined(states),
        note: None,
    };
    (row, applied)
}

/// The ask the deciding statement raises. The person asked is the one a delegation acts
/// for, or the principal. When a final statement asks too, nothing can be saved, so
/// `always` is not offered.
fn build_ask(question: &Question, from: AskSource<'_>, is_final: bool, now: Timestamp) -> Ask {
    let rule = from.statement.ask.as_ref();
    let replies: Vec<Reply> = rule
        .map(|r| r.replies.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !(is_final && *r == Reply::Always))
        .collect();
    let to = question
        .delegation
        .as_ref()
        .map_or_else(|| question.principal.clone(), |d| d.for_person.clone());
    let deadline = rule
        .and_then(|r| now.checked_add(r.deadline).ok())
        .unwrap_or(now);
    let offered = replies
        .contains(&Reply::Always)
        .then(|| offered_pattern(question, from));
    Ask {
        to,
        from_layer: from.layer,
        statement: from.statement.id.clone(),
        replies,
        deadline,
        on_expiry: rule.map_or(OnExpiry::Deny, |r| r.on_expiry),
        escalate_to: rule.and_then(|r| r.escalate_to.clone()),
        save_pattern: offered.as_ref().map(|p| {
            match question.delegation.as_ref().and_then(|d| d.proxy.as_ref()) {
                // A proxied ask is decided at the daemon the proxy was for, so an always reply
                // is saved there, wherever the person answers it.
                Some(proxy) => format!("{p} at {}", proxy.audience),
                None => p.to_string(),
            }
        }),
        save_scope: offered.as_ref().map(|p| p.scope),
        offered,
    }
}

/// The saved approval an ask offers: the asking statement's action glob when it has one,
/// the principal's harness for an agent run (`agent:claude/*`) — except project trust
/// approvals (`work.project.approve.v1` / `project-trust:*`), which keep the exact principal —
/// the question's resources exactly, for the user scope when the ask comes from the user layer
/// or below and the workspace scope otherwise.
fn offered_pattern(question: &Question, from: AskSource<'_>) -> SavedPattern {
    let action_pat = from.statement.when.action.as_ref();
    let single = action_pat.and_then(Patterns::single);
    let trust_res = |r: &String| r.starts_with("project-trust:");
    let exact = from.statement.id == "project-requires-trust-ask"
        || question.resources.iter().any(trust_res);
    let scope = if from.layer.rank() > LayerName::User.rank() {
        LayerName::Workspace
    } else {
        LayerName::User
    };
    SavedPattern {
        scope,
        principal: match (exact, question.principal.harness(), question.login()) {
            (false, Some(harness), _) => format!("agent:{harness}/*"),
            (false, None, Some(login)) => format!("{LOGIN_PREFIX}{login}"),
            _ => question.principal.to_string(),
        },
        action: single.map_or_else(|| question.action.clone(), str::to_owned),
        resources: question.resources.clone(),
        context: SavedContext::Exact(question.context.clone()),
    }
}

/// The ceiling check of a question under a proxy: its action, and for a read its resources
/// and destination, are the ones the proxy carries. A delegated run's proxy names the run's
/// ceiling too, and is within only when this daemon's ceiling of that name holds as well, so
/// a carried run is never wider than its grant at either daemon.
fn proxy_check(
    states: &[PerResource<'_>],
    delegation: &Delegation,
    proxy: &sw_kernel_types::principal::Proxied,
    ceilings: &BTreeMap<String, Layer>,
) -> CeilingCheck {
    let outside = |detail: String| CeilingCheck {
        ceiling: sw_kernel_types::principal::PROXY_CEILING.to_owned(),
        within: false,
        detail,
    };
    let Some(first) = states.first() else {
        return outside("no resource states to check".to_owned());
    };
    let question = &first.question;
    let scope = &proxy.scope;
    if scope.action != question.action {
        return outside(format!(
            "the proxy carries {}, not {}",
            scope.action, question.action
        ));
    }
    if scope.action == sw_kernel_types::principal::TRANSFER {
        if let Some(r) = question
            .resources
            .iter()
            .find(|r| !scope.resources.contains(r))
        {
            return outside(format!(
                "the proxy reads {} only, not {r}",
                scope.resources.join(", ")
            ));
        }
        if question.destination != scope.destination {
            return outside(format!(
                "the proxy reads to {} only",
                scope.destination.as_deref().unwrap_or("nowhere")
            ));
        }
    }
    let carried = format!("the proxy from {} carries this {}", proxy.via, scope.action);
    if delegation.ceiling == sw_kernel_types::principal::PROXY_CEILING {
        return CeilingCheck {
            ceiling: sw_kernel_types::principal::PROXY_CEILING.to_owned(),
            within: true,
            detail: carried,
        };
    }
    let mut run = ceiling_check(states, &delegation.ceiling, ceilings);
    run.detail = format!("{carried}; {}", run.detail);
    run
}

/// Within only when every resource's question is within the ceiling: the join over that
/// ceiling's statements alone is allow or ask. An unknown ceiling is outside.
fn ceiling_check(
    states: &[PerResource<'_>],
    name: &str,
    ceilings: &BTreeMap<String, Layer>,
) -> CeilingCheck {
    let Some(layer) = ceilings
        .get(name)
        .filter(|l| l.name() == LayerName::Ceiling)
    else {
        return CeilingCheck {
            ceiling: name.to_owned(),
            within: false,
            detail: format!("no ceiling is named {name}"),
        };
    };
    let mut check = CeilingCheck {
        ceiling: name.to_owned(),
        within: true,
        detail: String::new(),
    };
    for (i, state) in states.iter().enumerate() {
        let mut outcome = Effect::None;
        let mut deciding: Option<&Statement> = None;
        for statement in layer.statements() {
            if failed_on(&statement.when, &state.question).is_some() {
                continue;
            }
            if deciding.is_none_or(|d| statement.effect > d.effect) {
                deciding = Some(statement);
            }
            outcome = outcome.join(statement.effect);
        }
        let within = matches!(outcome, Effect::Allow | Effect::Ask);
        let mut detail = match deciding {
            None => format!("no statement of ceiling {name} matched"),
            Some(s) => s
                .reason
                .clone()
                .unwrap_or_else(|| format!("statement {}", s.id)),
        };
        if states.len() > 1 {
            let resource = state
                .question
                .resources
                .first()
                .cloned()
                .unwrap_or_default();
            detail = format!("{resource}: {detail}");
        }
        if i == 0 || (check.within && !within) {
            check.detail = detail;
        }
        check.within &= within;
    }
    check
}

/// The modules' facts merged in order, and per module the facts it supplied with a value
/// an earlier module supplied differently. The earlier value stays.
fn merge_facts(
    modules: &[ModuleFacts],
) -> (BTreeMap<String, Value>, BTreeMap<String, Vec<String>>) {
    let mut facts = BTreeMap::new();
    let mut conflicts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for module in modules {
        for (name, value) in &module.facts {
            match facts.get(name) {
                Some(earlier) if earlier != value => conflicts
                    .entry(module.source.clone())
                    .or_default()
                    .push(name.clone()),
                Some(_) => {}
                None => {
                    facts.insert(name.clone(), value.clone());
                }
            }
        }
    }
    (facts, conflicts)
}

/// The policy Generation: the digest of the layer, source and Generation of every file the
/// evaluation of `question` reads, rule files in rank order, then its ceiling, then the
/// saved approvals.
fn generation(question: &Question, policy: &Policy) -> Digest<PolicyKind> {
    let mut files: Vec<(LayerName, &str, Digest<PolicyKind>)> = policy
        .layers
        .iter()
        .map(|l| (l.name(), l.source(), l.generation()))
        .collect();
    files.sort_by_key(|(name, _, _)| name.rank());
    if let Some(ceiling) = question
        .delegation
        .as_ref()
        .and_then(|d| policy.ceilings.get(&d.ceiling))
    {
        files.push((LayerName::Ceiling, ceiling.source(), ceiling.generation()));
    }
    files.push((
        LayerName::Saved,
        policy.saved.source(),
        policy.saved.generation(),
    ));
    let rows: Vec<Value> = files
        .iter()
        .map(|(layer, source, generation)| {
            serde_json::json!({"layer": layer, "source": source, "generation": generation.to_string()})
        })
        .collect();
    // Strings and arrays of them always have a canonical form.
    sw_digest::digest::<PolicyKind>(&Value::Array(rows).to_string())
        .unwrap_or_else(|_| policy.saved.generation())
}

#[cfg(test)]
mod tests;
