//! Front-door work verbs (`work.start.v1`, `work.continue.v1`, `work.finish.v1`) and the
//! `workspaces` View (docs/proposals/forge/core-platform/facts-and-offers.md, F6).
//!
//! Zero compute, network, code-host, ticket or registry kind names appear here (Rule 14).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_bundle::code_role::{BranchRequest, DynCodeHost};
use sw_bundle::network_role::ServiceTarget;
use sw_bundle::ticket_role::DynTicketSource;
use sw_compose::FamilyDaemonSlot;
use sw_conditions::{
    ConditionRow, DEFAULT_SCOPE, PlanInput, PlanRequest, PlanStatus, Recipe, plan,
};
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::lifecycle::{
    MAX_REPLANS, RecipeCatalog, WorkRecord, WorkStore, WorkspaceHooks, focuses_claim_value,
    implements_claim_value,
};
use crate::verbs::WorkFailure;
use crate::{OfferSource, WorkAccessChecker, read_condition_rows, read_workspace_record};

/// Shared runtime dependencies for the three front-door work verbs.
#[derive(Debug, Clone)]
pub(crate) struct FrontDoor {
    pub daemon: FamilyDaemonSlot,
    pub offers: Arc<dyn OfferSource>,
    pub access: Arc<dyn WorkAccessChecker>,
    pub recipes: Arc<dyn RecipeCatalog>,
    pub hooks: Arc<dyn WorkspaceHooks>,
    pub tickets: Option<Arc<dyn DynTicketSource>>,
    pub code: Option<Arc<dyn DynCodeHost>>,
    pub code_for_context: Option<Arc<dyn crate::ContextCodeHost>>,
    pub store: Arc<WorkStore>,
}

impl FrontDoor {
    /// Looks up a work record in the in-memory/file-backed [`WorkStore`], falling back to the
    /// durable kernel `workspaces` View across daemon restarts.
    async fn load_record(&self, ticket_key: &str) -> Option<WorkRecord> {
        if let Some(rec) = self.store.get(ticket_key) {
            return Some(rec);
        }
        let rehydrated = read_workspace_record(&self.daemon, ticket_key).await?;
        self.store.upsert(rehydrated.clone());
        Some(rehydrated)
    }
}

fn services_from_recipe(recipe: &Recipe) -> Vec<ServiceTarget> {
    let mut out = Vec::new();
    for svc in &recipe.needs.services {
        for proto in &svc.protocols {
            let port = match proto.as_str() {
                "ssh" => 22,
                "https" => 443,
                _ => 80,
            };
            out.push(ServiceTarget {
                service: svc.service.clone(),
                host: format!("{}.internal", svc.service),
                port,
                protocol: proto.clone(),
                dns: svc.dns.clone(),
            });
        }
    }
    out
}

fn parse_inline_conditions(raw: &[Value]) -> Result<Vec<ConditionRow>, WorkFailure> {
    let mut rows = Vec::with_capacity(raw.len());
    for v in raw {
        let row: ConditionRow = serde_json::from_value(v.clone())
            .map_err(|e| WorkFailure::InvalidCondition(format!("inline condition row: {e}")))?;
        rows.push(row);
    }
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct StartWorkInput {
    pub ticket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    #[serde(default)]
    pub without: Vec<String>,
    #[serde(default)]
    pub preferences: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub conditions: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct WorkActionOutput {
    pub ticket: String,
    pub subject: String,
    pub state: String,
    pub ready: bool,
    pub plan_digest: String,
    pub workspaces: Vec<Value>,
}

pub(crate) struct Start {
    pub ctx: FrontDoor,
}

impl Verb for Start {
    const NAME: &'static str = "work.start.v1";
    type Input = StartWorkInput;
    type Output = WorkActionOutput;
    type Class = IdempotentWrite;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Start a ticket workspace in the workspaces View.",
            "Start a ticket workspace from one request.",
        )
        .prerequisite("recipe and offers", None)
        .arguments(&[
            ("ticket", "Ticket key or URL."),
            ("subject", "Subject ID."),
            ("recipe", "Recipe name."),
            ("on", "Instance."),
            ("without", "Excluded tags."),
            ("preferences", "Preferred offers."),
            ("repository", "Repository."),
            ("owner", "Focus owner."),
            ("conditions", "Inline rows."),
        ])
        .example(json!({"ticket": "INT-9120"}))
        .cli(CliHint {
            path: Some(vec!["work".into(), "start".into()]),
            positional: vec!["ticket".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: StartWorkInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<WorkActionOutput>, WorkFailure> {
        let (canonical_ticket, project, components) = if let Some(src) = &self.ctx.tickets {
            let tref = src
                .resolve(&input.ticket)
                .await
                .map_err(|e| WorkFailure::Lifecycle(format!("ticket resolve: {e}")))?;
            let rec = src.read(&tref.id).await.ok();
            (
                tref.canonical_key,
                rec.as_ref().and_then(|r| r.project.clone()),
                rec.map(|r| r.components).unwrap_or_default(),
            )
        } else {
            (input.ticket.trim().to_ascii_uppercase(), None, Vec::new())
        };

        let recipe = self
            .ctx
            .recipes
            .resolve(project.as_deref(), &components, input.recipe.as_deref())
            .ok_or_else(|| {
                WorkFailure::RecipeRequired(format!(
                    "no recipe rule matches ticket {canonical_ticket:?}; pass --recipe"
                ))
            })?;
        let recipe_digest = recipe
            .digest()
            .map_err(|e| WorkFailure::InvalidCondition(e.to_string()))?;

        let subject = input
            .subject
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("ws-{}", canonical_ticket.to_ascii_lowercase()));
        let scope = if recipe.scope.is_empty() {
            DEFAULT_SCOPE.to_owned()
        } else {
            recipe.scope.clone()
        };

        let mut requirements = recipe
            .required_conditions(&subject)
            .map_err(|e| WorkFailure::InvalidCondition(e.to_string()))?;
        // Filter to non-exec/non-access reach conditions for network planning when exec is satisfied.
        requirements.retain(|c| c.condition_type == sw_conditions::REACH_V1);

        let mut rows = read_condition_rows(&self.ctx.daemon).await;
        rows.extend(parse_inline_conditions(&input.conditions)?);

        let offers = self.ctx.offers.offers();
        let allowed_instances = input.on.clone().into_iter().collect();
        let request = PlanRequest {
            subject: subject.clone(),
            scope: scope.clone(),
            requirements,
            without: input.without.clone(),
            allowed_instances,
            preferences: input.preferences.clone(),
        };
        let planned = plan(&PlanInput {
            request: &request,
            offers: &offers,
            conditions: &rows,
            subject_generations: &BTreeMap::new(),
            now: call.accepted,
            access: self.ctx.access.as_ref(),
        });

        let needs_wait = matches!(
            planned.status,
            PlanStatus::Unmet | PlanStatus::Incomplete | PlanStatus::Choice
        ) || planned.steps.iter().any(|s| s.needs_approval);

        let attempt_key = call.attempt.operation.to_string();
        let (state, ready, path_offer, path_instance, owned_resources) = if needs_wait {
            (
                "waiting".to_owned(),
                false,
                planned.selected.clone(),
                planned.steps.first().map(|s| s.instance.clone()),
                Vec::new(),
            )
        } else {
            let mut owned = Vec::new();
            let path_offer = planned.selected.clone();
            let path_instance = planned.steps.first().map(|s| s.instance.clone());
            if let Some(step) = planned.steps.first() {
                let svcs = services_from_recipe(&recipe);
                owned = self
                    .ctx
                    .hooks
                    .establish_network(&attempt_key, &subject, &step.offer, &step.instance, &svcs)
                    .await
                    .map_err(WorkFailure::Lifecycle)?;
            }
            let _ = self
                .ctx
                .hooks
                .apply_recipe(&attempt_key, &subject, &recipe)
                .await
                .map_err(WorkFailure::Lifecycle)?;
            let resolved_code = self
                .ctx
                .code_for_context
                .as_ref()
                .and_then(|resolver| resolver.for_context(call.context))
                .or_else(|| self.ctx.code.clone());
            if let (Some(code), Some(repo)) = (resolved_code, &input.repository) {
                let _ = code
                    .branch(
                        &attempt_key,
                        &BranchRequest {
                            repository: repo.clone(),
                            branch: canonical_ticket.clone(),
                            base: "main".into(),
                        },
                    )
                    .await
                    .map_err(|e| WorkFailure::Lifecycle(format!("branch setup: {e}")))?;
            }
            ("ready".to_owned(), true, path_offer, path_instance, owned)
        };

        let implements = implements_claim_value(&subject, &canonical_ticket);
        let focuses = input
            .owner
            .as_deref()
            .map(|o| focuses_claim_value(o, &subject, &canonical_ticket));
        let placement = input.on.unwrap_or_else(|| "default".into());
        let record = WorkRecord {
            ticket: canonical_ticket.clone(),
            subject: subject.clone(),
            scope,
            placement,
            path_offer,
            path_instance,
            recipe: recipe.recipe.clone(),
            recipe_digest,
            plan_digest: planned.digest.clone(),
            state: state.clone(),
            ready,
            owned_resources,
            cleanup_pending: Vec::new(),
            replan_count: 0,
            without: input.without,
            preferences: input.preferences,
            focus_owner: input.owner,
            uncommitted: None,
            retention: None,
            implements_claim: implements,
            focuses_claim: focuses,
            updated_at: call.accepted.to_string(),
        };
        let row = serde_json::to_value(&record)
            .map_err(|e| WorkFailure::Invalid(format!("encode work record: {e}")))?;
        self.ctx.store.upsert(record);

        let summary = format!(
            "Work for {canonical_ticket} on {subject} is {state} (plan={}).",
            planned.digest
        );
        Ok(Ran::new(
            WorkActionOutput {
                ticket: canonical_ticket,
                subject,
                state,
                ready,
                plan_digest: planned.digest,
                workspaces: vec![row],
            },
            json!({"status": planned.status}),
            summary,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct ContinueWorkInput {
    pub ticket: String,
    #[serde(default)]
    pub conditions: Vec<Value>,
}

pub(crate) struct Continue {
    pub ctx: FrontDoor,
}

impl Verb for Continue {
    const NAME: &'static str = "work.continue.v1";
    type Input = ContinueWorkInput;
    type Output = WorkActionOutput;
    type Class = IdempotentWrite;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Re-check a waiting ticket workspace and advance when ready.",
            "Call after approving access or fixing an unmet condition.",
        )
        .prerequisite("waiting workspace", None)
        .arguments(&[
            ("ticket", "Ticket key."),
            ("conditions", "Inline conditions."),
        ])
        .example(json!({"ticket": "INT-9120"}))
        .cli(CliHint {
            path: Some(vec!["work".into(), "continue".into()]),
            positional: vec!["ticket".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: ContinueWorkInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<WorkActionOutput>, WorkFailure> {
        let key = input.ticket.trim().to_ascii_uppercase();
        let mut record = self
            .ctx
            .load_record(&key)
            .await
            .ok_or_else(|| WorkFailure::UnknownWork(key.clone()))?;
        if record.replan_count >= MAX_REPLANS {
            return Err(WorkFailure::ReplanBoundExceeded(key));
        }
        let recipe = self
            .ctx
            .recipes
            .resolve(None, &[], Some(&record.recipe))
            .ok_or_else(|| WorkFailure::RecipeRequired(record.recipe.clone()))?;

        let mut requirements = recipe
            .required_conditions(&record.subject)
            .map_err(|e| WorkFailure::InvalidCondition(e.to_string()))?;
        requirements.retain(|c| c.condition_type == sw_conditions::REACH_V1);

        let mut rows = read_condition_rows(&self.ctx.daemon).await;
        rows.extend(parse_inline_conditions(&input.conditions)?);
        let offers = self.ctx.offers.offers();
        let allowed_instances = if record.placement == "default" {
            Vec::new()
        } else {
            vec![record.placement.clone()]
        };
        let request = PlanRequest {
            subject: record.subject.clone(),
            scope: record.scope.clone(),
            requirements,
            without: record.without.clone(),
            allowed_instances,
            preferences: record.preferences.clone(),
        };
        let planned = plan(&PlanInput {
            request: &request,
            offers: &offers,
            conditions: &rows,
            subject_generations: &BTreeMap::new(),
            now: call.accepted,
            access: self.ctx.access.as_ref(),
        });

        record.replan_count = record.replan_count.saturating_add(1);
        record.plan_digest = planned.digest.clone();
        record.updated_at = call.accepted.to_string();

        let still_waiting = matches!(
            planned.status,
            PlanStatus::Unmet | PlanStatus::Incomplete | PlanStatus::Choice
        ) || planned.steps.iter().any(|s| s.needs_approval);

        if !still_waiting {
            let attempt_key = call.attempt.operation.to_string();
            if let Some(step) = planned.steps.first() {
                let svcs = services_from_recipe(&recipe);
                record.owned_resources = self
                    .ctx
                    .hooks
                    .establish_network(
                        &attempt_key,
                        &record.subject,
                        &step.offer,
                        &step.instance,
                        &svcs,
                    )
                    .await
                    .map_err(WorkFailure::Lifecycle)?;
                record.path_offer = Some(step.offer.clone());
                record.path_instance = Some(step.instance.clone());
            }
            let _ = self
                .ctx
                .hooks
                .apply_recipe(&attempt_key, &record.subject, &recipe)
                .await
                .map_err(WorkFailure::Lifecycle)?;
            record.state = "ready".into();
            record.ready = true;
        }

        let row = serde_json::to_value(&record)
            .map_err(|e| WorkFailure::Invalid(format!("encode work record: {e}")))?;
        let out = WorkActionOutput {
            ticket: record.ticket.clone(),
            subject: record.subject.clone(),
            state: record.state.clone(),
            ready: record.ready,
            plan_digest: record.plan_digest.clone(),
            workspaces: vec![row],
        };
        self.ctx.store.upsert(record);
        let summary = format!("Continued work for {}: state={}.", out.ticket, out.state);
        Ok(Ran::new(out, json!({"continued": true}), summary))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct FinishWorkInput {
    pub ticket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
}

pub(crate) struct Finish {
    pub ctx: FrontDoor,
}

impl Verb for Finish {
    const NAME: &'static str = "work.finish.v1";
    type Input = FinishWorkInput;
    type Output = WorkActionOutput;
    type Class = IdempotentWrite;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Finish a workspace and release owned paths.",
            "Clean up a finished workspace.",
        )
        .prerequisite("active workspace", None)
        .arguments(&[
            ("ticket", "Ticket key."),
            ("retention", "`keep`, `archive`, or `delete`."),
        ])
        .example(json!({"ticket": "INT-9120"}))
        .cli(CliHint {
            path: Some(vec!["work".into(), "finish".into()]),
            positional: vec!["ticket".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: FinishWorkInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<WorkActionOutput>, WorkFailure> {
        let key = input.ticket.trim().to_ascii_uppercase();
        let mut record = self
            .ctx
            .load_record(&key)
            .await
            .ok_or_else(|| WorkFailure::UnknownWork(key.clone()))?;

        let uncommitted = self
            .ctx
            .hooks
            .check_uncommitted(&record.subject)
            .await
            .map_err(WorkFailure::Lifecycle)?;
        record.uncommitted = Some(uncommitted);
        record.retention = Some(input.retention.unwrap_or_else(|| "keep".into()));
        record.updated_at = call.accepted.to_string();

        let attempt_key = call.attempt.operation.to_string();
        if let Some(instance) = record.path_instance.clone()
            && !record.owned_resources.is_empty()
        {
            match self
                .ctx
                .hooks
                .release_network(&attempt_key, &record.subject, &instance)
                .await
            {
                Ok(_) => {
                    record.owned_resources.clear();
                    record.cleanup_pending.clear();
                    record.state = "finished".into();
                    record.ready = false;
                }
                Err(_) => {
                    record.cleanup_pending = record
                        .owned_resources
                        .iter()
                        .map(|r| r.id.clone())
                        .collect();
                    record.state = "cleanup_pending".into();
                    record.ready = false;
                }
            }
        } else {
            record.cleanup_pending.clear();
            record.state = "finished".into();
            record.ready = false;
        }

        let row = serde_json::to_value(&record)
            .map_err(|e| WorkFailure::Invalid(format!("encode work record: {e}")))?;
        let out = WorkActionOutput {
            ticket: record.ticket.clone(),
            subject: record.subject.clone(),
            state: record.state.clone(),
            ready: record.ready,
            plan_digest: record.plan_digest.clone(),
            workspaces: vec![row],
        };
        self.ctx.store.upsert(record);
        let summary = format!("Finished work for {}: state={}.", out.ticket, out.state);
        Ok(Ran::new(out, json!({"finished": true}), summary))
    }
}
