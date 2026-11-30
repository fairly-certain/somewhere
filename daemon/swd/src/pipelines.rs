//! Universal code-host pipeline observation (`pipelines.observe.v1`), the `"pipelines"` View,
//! and the `"pipeline-finished"` [`NotificationRule`].
//!
//! Backed purely by [`sw_extensions::Roles`] (`serving_code_host_in(context)` /
//! [`sw_bundle::code_role::DynCodeHost::pipelines`]) over Context-scoped tracked
//! `(repository, reference)` refs. Contains zero hardcoded GitLab, Jenkins, scanner, or
//! organisation-specific URLs or credentials. When no `code_role` extension is serving or no
//! tracked refs exist in the Context, returns empty rows cleanly.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_claims::{ClaimObject, ClaimRow};
use sw_core::{Composer, DaemonSlot, StartRead};
use sw_kernel::describe::Describe;
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Clause, Code, Completeness, ContextId, Effect,
    EffectCall, EffectError, EffectFuture, Execute, FoldSpec, NotificationRule, Predicate, Rate,
    Reason, Receipt, Recurrence, Retention, RuleSource, SchemaDoc, Side, SourceBudget, ViewDecl,
    ViewRequest,
};

use crate::SwdError;
use crate::config::Config;

pub const ADAPTER: &str = "pipelines";
pub const OBSERVE_CAPABILITY: &str = sw_names::PIPELINES_OBSERVE_V1;
pub const VIEW: &str = "pipelines";
pub const PIPELINE_FINISHED_RULE: &str = "pipeline-finished";

const OBSERVE_INTERVAL: SignedDuration = SignedDuration::from_secs(60);

const OBSERVE_INPUT: &str = r#"{"type":"object","properties":{"account":{"type":"string","description":"Optional code-host account key used for rate-limit bucketing"},"refs":{"type":"array","description":"Optional explicit repository@reference pairs to observe; when omitted, observes tracked refs from Context configuration and live claims","items":{"oneOf":[{"type":"string"},{"type":"object","properties":{"repository":{"type":"string","minLength":1},"reference":{"type":"string","minLength":1}},"required":["repository","reference"],"additionalProperties":false}]}}},"additionalProperties":false}"#;
const OBSERVE_OUTPUT: &str = r#"{"type":"object","properties":{"pipelines":{"type":"array"},"complete":{"type":"boolean"},"detail":{"type":"string"}},"required":["pipelines","complete","detail"]}"#;

/// Optional override hook used by `forged-harness`'s `/pipelines` control route to inject
/// synthetic pipeline snapshots without compiling in any external code-host client.
#[derive(Debug, Clone, Default)]
pub struct PipelineOverride {
    rows: Arc<Mutex<Option<Vec<Value>>>>,
}

impl PipelineOverride {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, rows: Vec<Value>) {
        *self.rows.lock().unwrap_or_else(PoisonError::into_inner) = Some(rows);
    }

    pub fn get(&self) -> Option<Vec<Value>> {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RefArg {
    Pair(String),
    Object {
        repository: String,
        reference: String,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveArgs {
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    refs: Vec<RefArg>,
}

fn parse_ref_pair(raw: &str) -> Option<(String, String)> {
    let (repo, reference) = raw.trim().split_once('@')?;
    let repo = repo.trim();
    let reference = reference.trim();
    (!repo.is_empty() && !reference.is_empty()).then(|| (repo.to_owned(), reference.to_owned()))
}

fn collect_config_tracked_refs(config: &Config) -> BTreeMap<String, Vec<(String, String)>> {
    let mut by_context: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (ctx_name, ctx_cfg) in &config.contexts {
        let mut refs = BTreeSet::new();
        for bundle_cfg in ctx_cfg.bundles.values() {
            if let Some(items) = bundle_cfg
                .settings
                .get("tracked_refs")
                .and_then(Value::as_array)
            {
                for item in items {
                    if let Some(s) = item.as_str().and_then(parse_ref_pair) {
                        refs.insert(s);
                    } else if let (Some(repo), Some(reference)) = (
                        item.get("repository").and_then(Value::as_str),
                        item.get("reference").and_then(Value::as_str),
                    ) {
                        let repo = repo.trim();
                        let reference = reference.trim();
                        if !repo.is_empty() && !reference.is_empty() {
                            refs.insert((repo.to_owned(), reference.to_owned()));
                        }
                    }
                }
            }
        }
        if !refs.is_empty() {
            by_context.insert(ctx_name.clone(), refs.into_iter().collect());
        }
    }
    by_context
}

fn normalize_pipeline_row(mut row: Value, default_provider: &str) -> Value {
    if let Some(members) = row.as_object_mut() {
        if !members.contains_key("pipeline")
            && let Some(id) = members.get("id").cloned()
        {
            members.insert("pipeline".into(), id);
        }
        if !members.contains_key("provider") {
            members.insert("provider".into(), json!(default_provider));
        }
        let key = format!(
            "{}|{}",
            members
                .get("project")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            members
                .get("ref")
                .and_then(Value::as_str)
                .unwrap_or_default()
        );
        members.insert("key".into(), json!(key));
    }
    row
}

fn err_failed(reason: Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

struct PipelinesObserve {
    daemon: DaemonSlot,
    roles: sw_extensions::Roles,
    config_refs: BTreeMap<String, Vec<(String, String)>>,
    override_rows: Option<PipelineOverride>,
}

impl PipelinesObserve {
    async fn tracked_refs_for(
        &self,
        context: &ContextId,
        explicit: &[RefArg],
    ) -> Vec<(String, String)> {
        let mut refs = BTreeSet::new();
        for item in explicit {
            match item {
                RefArg::Pair(raw) => {
                    if let Some(pair) = parse_ref_pair(raw) {
                        refs.insert(pair);
                    }
                }
                RefArg::Object {
                    repository,
                    reference,
                } => {
                    let repo = repository.trim();
                    let reference = reference.trim();
                    if !repo.is_empty() && !reference.is_empty() {
                        refs.insert((repo.to_owned(), reference.to_owned()));
                    }
                }
            }
        }
        if !refs.is_empty() {
            return refs.into_iter().collect();
        }
        if let Some(configured) = self.config_refs.get(context.as_str()) {
            for pair in configured {
                refs.insert(pair.clone());
            }
        }
        if let Some(daemon) = self.daemon.get()
            && let Ok(page) = daemon
                .view(ViewRequest {
                    view: "claims".into(),
                    operation: None,
                    budget: Budget::default(),
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: context.clone(),
                })
                .await
        {
            for row in &page.rows {
                let Some(current) = row.get("current") else {
                    continue;
                };
                if let Ok(claim) = serde_json::from_value::<ClaimRow>(current.clone())
                    && claim.is_live()
                {
                    match &claim.object {
                        ClaimObject::Value { value: val } => {
                            if let (Some(repo), Some(reference)) = (
                                val.get("repository").and_then(Value::as_str),
                                val.get("reference")
                                    .or_else(|| val.get("branch"))
                                    .and_then(Value::as_str),
                            ) {
                                let repo = repo.trim();
                                let reference = reference.trim();
                                if !repo.is_empty() && !reference.is_empty() {
                                    refs.insert((repo.to_owned(), reference.to_owned()));
                                }
                            } else if let Some(pair) = val.as_str().and_then(parse_ref_pair) {
                                refs.insert(pair);
                            }
                        }
                        ClaimObject::Reference(reference) => {
                            if let Some(pair) = parse_ref_pair(&reference.id) {
                                refs.insert(pair);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        refs.into_iter().collect()
    }
}

impl Execute for PipelinesObserve {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ObserveArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    err_failed(
                        sw_kernel::reason::SW_INTENT_ARGUMENTS,
                        format!("invalid {OBSERVE_CAPABILITY} arguments: {e}"),
                    )
                })?;

            if let Some(override_rows) = self.override_rows.as_ref().and_then(PipelineOverride::get)
            {
                let default_provider = args
                    .account
                    .as_deref()
                    .and_then(|a| a.split('/').next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("code");
                let rows: Vec<Value> = override_rows
                    .into_iter()
                    .map(|row| normalize_pipeline_row(row, default_provider))
                    .collect();
                let summary = format!("{} pipelines.", rows.len());
                let mut output = Map::new();
                output.insert("pipelines".into(), Value::Array(rows));
                output.insert("complete".into(), json!(true));
                output.insert("detail".into(), json!(""));
                return Ok(Receipt {
                    provider: ADAPTER.into(),
                    native: json!({}),
                    output,
                    summary,
                    resource_generation: None,
                });
            }

            let Some(host) = self.roles.serving_code_host_in(call.context) else {
                let mut output = Map::new();
                output.insert("pipelines".into(), Value::Array(Vec::new()));
                output.insert("complete".into(), json!(true));
                output.insert("detail".into(), json!(""));
                return Ok(Receipt {
                    provider: ADAPTER.into(),
                    native: json!({}),
                    output,
                    summary: "0 pipelines.".into(),
                    resource_generation: None,
                });
            };

            let refs = self.tracked_refs_for(call.context, &args.refs).await;
            if refs.is_empty() {
                let mut output = Map::new();
                output.insert("pipelines".into(), Value::Array(Vec::new()));
                output.insert("complete".into(), json!(true));
                output.insert("detail".into(), json!(""));
                return Ok(Receipt {
                    provider: host.kind().to_owned(),
                    native: json!({}),
                    output,
                    summary: "0 pipelines.".into(),
                    resource_generation: None,
                });
            }

            let provider = host.kind().to_owned();
            let mut rows = Vec::new();
            for (repo, reference) in refs {
                let runs = host
                    .pipelines(&repo, &reference)
                    .await
                    .map_err(|e| EffectError {
                        code: Code::Failed,
                        reason: e.reason(),
                        message: e.to_string(),
                        chain: Vec::new(),
                        retryable: true,
                    })?;
                for run in runs {
                    let id = run
                        .id
                        .parse::<u64>()
                        .map_or_else(|_| json!(run.id), |n| json!(n));
                    rows.push(normalize_pipeline_row(
                        json!({
                            "id": id,
                            "provider": provider,
                            "project": run.repository,
                            "ref": run.reference,
                            "status": run.state,
                            "web_url": run.web_url,
                            "jobs": run.jobs,
                            "published_versions": run.published_versions,
                        }),
                        &provider,
                    ));
                }
            }

            let summary = format!("{} pipelines.", rows.len());
            let mut output = Map::new();
            output.insert("pipelines".into(), Value::Array(rows));
            output.insert("complete".into(), json!(true));
            output.insert("detail".into(), json!(""));
            Ok(Receipt {
                provider,
                native: json!({}),
                output,
                summary,
                resource_generation: None,
            })
        })
    }
}

/// `pipeline-finished`: fires once per pipeline when its status transitions from an active state
/// (`created`, `pending`, `running`) to a terminal state (`success`, `failed`, `canceled`, `skipped`).
pub(crate) fn pipeline_finished() -> Result<NotificationRule, SwdError> {
    let source = CapabilityName::new(OBSERVE_CAPABILITY)
        .map_err(|e| SwdError::Failed(format!("pipelines notification rule: {e}")))?;
    Ok(NotificationRule {
        id: PIPELINE_FINISHED_RULE.into(),
        source: RuleSource::Capability(source),
        key: "{provider}:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(Side::Previous, "status", &["created", "pending", "running"]),
            Clause::is_in(
                Side::Current,
                "status",
                &["success", "failed", "canceled", "skipped"],
            ),
        ]),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: None,
        retain: None,
    })
}

/// Registers `pipelines.observe.v1`, the `"pipelines"` View, and the `"pipeline-finished"`
/// notification rule on `composer`.
pub fn register(
    composer: &mut Composer,
    config: &Config,
    roles: sw_extensions::Roles,
    follow: bool,
    override_rows: Option<PipelineOverride>,
) -> Result<(), SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("pipelines: {e}"));
    composer.adapter(ADAPTER);
    let daemon = composer.daemon();
    let cap_name = CapabilityName::new(OBSERVE_CAPABILITY).map_err(|e| bad(&e))?;

    let mut observe = CapabilityDecl::new(
        cap_name.clone(),
        SchemaDoc::parse(OBSERVE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OBSERVE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(PipelinesObserve {
            daemon,
            roles,
            config_refs: collect_config_tracked_refs(config),
            override_rows,
        })),
        ADAPTER,
    );
    observe.timeout = SignedDuration::from_secs(30);
    observe.retention = Retention::LatestOnly;
    observe.evidence = true;
    observe.publishes = vec![VIEW.into(), "notifications".into(), "operation".into()];
    observe.schedule = Some(Recurrence {
        interval: OBSERVE_INTERVAL,
        jitter: SignedDuration::from_secs(10),
        while_failing: None,
        source: Arc::new(|arguments| {
            Ok(arguments
                .get("account")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("code")
                .to_owned())
        }),
        budget: SourceBudget {
            capacity: 120,
            refill: Rate {
                tokens_per_hour: 600.0,
            },
        },
    });
    observe.describe = Describe {
        summary: "Read tracked repository pipelines from the Context's CodeRole extension into the pipelines View.".into(),
        use_when: Some(
            "Never directly on a schedule; read sw://views/pipelines or pass explicit refs to refresh on demand.".into(),
        ),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({"refs": ["org/app@main"]})),
        arguments: BTreeMap::from([
            ("account".into(), "Optional code-host account key.".into()),
            (
                "refs".into(),
                "Optional list of repository@reference pairs to query.".into(),
            ),
        ]),
        cli: None,
    };
    composer.capability(observe);

    let mut view_decl = ViewDecl::new(
        FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(150),
            unavailable_seconds: Some(360),
        },
        cap_name.clone(),
        "/pipelines",
    );
    view_decl.completeness = Some(Completeness {
        complete: "/complete".into(),
        detail: "/detail".into(),
    });
    composer.fold(view_decl);
    composer.notify(pipeline_finished()?);

    if follow {
        composer.follow(StartRead {
            name: VIEW.into(),
            capability: cap_name,
            arguments: json!({}),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_bundle::code_role::{
        BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind, CodeLookupResult,
        CodeVerb, PipelineRun, ProposeRequest, RepositoryRef,
    };
    use sw_compute::ProviderError;
    use sw_kernel::ProviderClass;

    #[derive(Debug)]
    struct StubCodeHost;

    impl CodeKind for StubCodeHost {
        const NAME: &'static str = "acme-code";
        const VERBS: &'static [CodeVerb] = &[CodeVerb::Pipelines];

        fn describe(&self) -> CodeDescribe {
            CodeDescribe {
                kind: Self::NAME.into(),
                verbs: Self::VERBS.to_vec(),
                class: ProviderClass::EvidenceOnly,
            }
        }

        async fn resolve(&self, repository: &str) -> Result<RepositoryRef, ProviderError> {
            Ok(RepositoryRef {
                repository: repository.to_owned(),
                https_url: format!("https://code.example.test/{repository}.git"),
                ssh_url: format!("git@code.example.test:{repository}.git"),
                default_branch: "main".into(),
                web_url: format!("https://code.example.test/{repository}"),
                broker_destination: None,
            })
        }

        async fn branch(
            &self,
            _: &str,
            req: &BranchRequest,
        ) -> Result<BranchReceipt, ProviderError> {
            Ok(BranchReceipt {
                repository: req.repository.clone(),
                branch: req.branch.clone(),
                head: "sha1".into(),
                created: true,
            })
        }

        async fn propose(
            &self,
            _: &str,
            req: &ProposeRequest,
        ) -> Result<ChangeRequest, ProviderError> {
            Ok(ChangeRequest {
                id: "1".into(),
                repository: req.repository.clone(),
                title: req.title.clone(),
                state: "open".into(),
                source_branch: req.branch.clone(),
                target_branch: req.base.clone(),
                head: "sha1".into(),
                web_url: "https://code.example.test/pr/1".into(),
                approved: false,
                pipeline_ids: Vec::new(),
            })
        }

        async fn changes(&self, _: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
            Ok(Vec::new())
        }

        async fn pipelines(
            &self,
            repository: &str,
            reference: &str,
        ) -> Result<Vec<PipelineRun>, ProviderError> {
            Ok(vec![PipelineRun {
                id: "701".into(),
                repository: repository.to_owned(),
                reference: reference.to_owned(),
                state: "success".into(),
                web_url: Some("https://code.example.test/pipelines/701".into()),
                jobs: vec!["build".into()],
                published_versions: vec!["1.0.0".into()],
            }])
        }

        async fn lookup(&self, _: &str) -> Result<CodeLookupResult, ProviderError> {
            Ok(CodeLookupResult::Absent)
        }
    }

    #[test]
    fn parses_tracked_ref_pairs() {
        assert_eq!(
            parse_ref_pair("services/api@main"),
            Some(("services/api".into(), "main".into()))
        );
        assert_eq!(parse_ref_pair("invalid"), None);
        assert_eq!(parse_ref_pair("@main"), None);
        assert_eq!(parse_ref_pair("repo@"), None);
    }

    #[test]
    fn normalizes_pipeline_row_with_key_and_provider() {
        let row = normalize_pipeline_row(
            json!({"id": 42, "project": "acme/api", "ref": "main", "status": "running"}),
            "acme-code",
        );
        assert_eq!(row["key"], json!("acme/api|main"));
        assert_eq!(row["pipeline"], json!(42));
        assert_eq!(row["provider"], json!("acme-code"));
    }

    #[test]
    fn pipeline_finished_rule_targets_universal_capability() {
        let rule = pipeline_finished().expect("rule");
        assert_eq!(rule.id, "pipeline-finished");
        assert_eq!(
            rule.source,
            RuleSource::Capability(CapabilityName::new(OBSERVE_CAPABILITY).unwrap())
        );
        assert_eq!(rule.key, "{provider}:{project}:pipeline:{pipeline}");
    }

    #[tokio::test]
    async fn stub_code_host_returns_pipeline_runs() {
        let host = StubCodeHost;
        let runs = host.pipelines("acme/api", "main").await.expect("runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].id, "701");
    }
}
