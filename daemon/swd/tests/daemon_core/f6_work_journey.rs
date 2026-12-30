//! Track F6 (+ Track E3 & E4) end-to-end journey test through a real `forge-core::Driver`:
//! - Monday (`work.start.v1`): resolves ticket via `TicketKind`, picks recipe by project rule,
//!   plans network, establishes owned path, applies recipe, ensures branch via `CodeKind`,
//!   records E3 `implements` + `focuses` claims, and folds `workspaces` View.
//! - Waiting -> `work.continue.v1` + `MAX_REPLANS = 2` bound.
//! - E3 multi-ticket / multi-agent isolation on the same workspace subject.
//! - Friday (`work.finish.v1`): reports uncommitted work, releases owned resources (keeping shared
//!   gateway untouched), and records `cleanup_pending` when release fails.
//! - E4 `delivers` subscriber (`deliver_change_link`): asks before approval, links once after
//!   approval, and stays idempotent across retries.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_bundle::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind, CodeLookupResult,
    CodeVerb, PipelineRun, ProposeRequest, RepositoryRef,
};
use sw_bundle::network_role::{OwnedResource, ServiceTarget};
use sw_bundle::ticket_role::{
    TicketDescribe, TicketKind, TicketLink, TicketLookupResult, TicketRecord, TicketRef,
    TicketSearchQuery, TicketVerb,
};
use sw_claims::ClaimTypeRegistry;
use sw_compute::{Clock, ManualClock, ProviderError};
use sw_conditions::{
    AccessChecker, AccessDecision, ComputeNeed, Condition, ConditionEvidence, ConditionObserver,
    ConditionRow, DEFAULT_SCOPE, EXEC_V1, GATEWAY_REACH_V1, Holds, Recipe, RecipeCommand,
    RecipeNeeds, RecipeReadyCheck, RecipeStep, ServiceNeed,
};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, DriverConfig};
use sw_family_network::{ConfiguredNetwork, RoutedKind, SshForwardKind};
use sw_family_work::{
    DeliverOutcome, MAX_REPLANS, OfferSource, RecipeCatalog, StaticOffers, StaticRecipeCatalog,
    UncommittedReport, WorkAccessChecker, WorkspaceHooks, deliver_change_link,
};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, EffectFuture, Intent, IntentKey, KernelConfig, OperationState, Principal,
    ProviderClass, RngIds, TerminalKind, ViewRequest,
};

fn test_err(msg: &str) -> ProviderError {
    ProviderError::Failed {
        reason: sw_family_work::reason::SW_WORK_LIFECYCLE_FAILED,
        message: msg.to_owned(),
    }
}

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

#[derive(Debug)]
struct FakeTickets {
    records: Mutex<BTreeMap<String, TicketRecord>>,
    link_calls: Mutex<usize>,
}

impl FakeTickets {
    fn new() -> Arc<Self> {
        let mut records = BTreeMap::new();
        for (key, title) in [
            ("INT-9120", "Assessments export"),
            ("INT-9410", "Timetable hotfix"),
            ("INT-9999", "Blocked ticket"),
        ] {
            records.insert(
                key.to_owned(),
                TicketRecord {
                    id: key.to_owned(),
                    canonical_key: key.to_owned(),
                    title: title.to_owned(),
                    state: "In Progress".into(),
                    project: Some("INT".into()),
                    components: vec!["mis".into()],
                    links: Vec::new(),
                    revision: "rev-1".into(),
                    web_url: Some(format!("https://youtrack.internal/issue/{key}")),
                },
            );
        }
        Arc::new(Self {
            records: Mutex::new(records),
            link_calls: Mutex::new(0),
        })
    }

    fn links_for(&self, id: &str) -> Vec<TicketLink> {
        self.records
            .lock()
            .expect("lock")
            .get(id)
            .map(|r| r.links.clone())
            .unwrap_or_default()
    }
}

impl TicketKind for FakeTickets {
    const NAME: &'static str = "youtrack";
    const VERBS: &'static [TicketVerb] = TicketVerb::ALL;

    fn describe(&self) -> TicketDescribe {
        TicketDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, key_or_url: &str) -> Result<TicketRef, ProviderError> {
        let key = key_or_url
            .rsplit('/')
            .next()
            .unwrap_or(key_or_url)
            .trim()
            .to_ascii_uppercase();
        Ok(TicketRef {
            source: "youtrack".into(),
            id: key.clone(),
            canonical_key: key.clone(),
            web_url: Some(format!("https://youtrack.internal/issue/{key}")),
        })
    }

    async fn read(&self, ticket_id: &str) -> Result<TicketRecord, ProviderError> {
        self.records
            .lock()
            .expect("lock")
            .get(ticket_id)
            .cloned()
            .ok_or_else(|| test_err("not found"))
    }

    async fn search(&self, _query: &TicketSearchQuery) -> Result<Vec<TicketRecord>, ProviderError> {
        Ok(self
            .records
            .lock()
            .expect("lock")
            .values()
            .cloned()
            .collect())
    }

    async fn link(
        &self,
        _attempt_key: &str,
        ticket_id: &str,
        link: &TicketLink,
    ) -> Result<TicketLink, ProviderError> {
        *self.link_calls.lock().expect("lock") += 1;
        let mut records = self.records.lock().expect("lock");
        let rec = records
            .get_mut(ticket_id)
            .ok_or_else(|| test_err("not found"))?;
        if !rec.links.iter().any(|l| l.url == link.url) {
            rec.links.push(link.clone());
        }
        Ok(link.clone())
    }

    async fn lookup(
        &self,
        ticket_id: &str,
        url: &str,
    ) -> Result<TicketLookupResult, ProviderError> {
        let records = self.records.lock().expect("lock");
        let found = records
            .get(ticket_id)
            .and_then(|r| r.links.iter().find(|l| l.url == url).cloned());
        Ok(match found {
            Some(l) => TicketLookupResult::Linked(l),
            None => TicketLookupResult::Absent,
        })
    }
}

#[derive(Debug, Default)]
struct FakeCodeHost {
    branches: Mutex<Vec<(String, String)>>,
}

impl CodeKind for FakeCodeHost {
    const NAME: &'static str = "gitlab";
    const VERBS: &'static [CodeVerb] = CodeVerb::ALL;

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
            https_url: format!("https://gitlab.internal/{repository}.git"),
            ssh_url: format!("git@gitlab.internal:{repository}.git"),
            default_branch: "main".into(),
            web_url: format!("https://gitlab.internal/{repository}"),
            broker_destination: Some("gitlab".into()),
        })
    }

    async fn branch(
        &self,
        _attempt_key: &str,
        request: &BranchRequest,
    ) -> Result<BranchReceipt, ProviderError> {
        self.branches
            .lock()
            .expect("lock")
            .push((request.repository.clone(), request.branch.clone()));
        Ok(BranchReceipt {
            repository: request.repository.clone(),
            branch: request.branch.clone(),
            head: "abc1234".into(),
            created: true,
        })
    }

    async fn propose(
        &self,
        _attempt_key: &str,
        _request: &ProposeRequest,
    ) -> Result<ChangeRequest, ProviderError> {
        Err(test_err("unused"))
    }

    async fn changes(&self, _repository: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
        Ok(Vec::new())
    }

    async fn pipelines(
        &self,
        _repository: &str,
        _reference: &str,
    ) -> Result<Vec<PipelineRun>, ProviderError> {
        Ok(Vec::new())
    }

    async fn lookup(&self, _attempt_key: &str) -> Result<CodeLookupResult, ProviderError> {
        Ok(CodeLookupResult::Absent)
    }
}

#[derive(Debug, Default)]
struct FakeHooks {
    established: Mutex<Vec<(String, String)>>,
    applied: Mutex<Vec<(String, String)>>,
    released: Mutex<Vec<String>>,
    shared_gateway_touched: Mutex<bool>,
    fail_release_for: Mutex<Option<String>>,
}

impl WorkspaceHooks for FakeHooks {
    fn establish_network<'a>(
        &'a self,
        attempt_key: &'a str,
        subject: &'a str,
        offer: &'a str,
        instance: &'a str,
        _services: &'a [ServiceTarget],
    ) -> EffectFuture<'a, Result<Vec<OwnedResource>, String>> {
        self.established
            .lock()
            .expect("lock")
            .push((subject.to_owned(), offer.to_owned()));
        let owned = vec![OwnedResource {
            id: format!("owned:{instance}:{subject}"),
            kind: "forward".into(),
            owner_attempt: attempt_key.to_owned(),
            detail: None,
        }];
        Box::pin(async move { Ok(owned) })
    }

    fn release_network<'a>(
        &'a self,
        attempt_key: &'a str,
        subject: &'a str,
        instance: &'a str,
    ) -> EffectFuture<'a, Result<Vec<OwnedResource>, String>> {
        let should_fail = self.fail_release_for.lock().expect("lock").as_deref() == Some(subject);
        let id = format!("owned:{instance}:{subject}");
        if should_fail {
            return Box::pin(async move { Err(format!("transient failure releasing {id}")) });
        }
        self.released.lock().expect("lock").push(id.clone());
        let owner_attempt = attempt_key.to_owned();
        Box::pin(async move {
            Ok(vec![OwnedResource {
                id,
                kind: "forward".into(),
                owner_attempt,
                detail: None,
            }])
        })
    }

    fn apply_recipe<'a>(
        &'a self,
        _attempt_key: &'a str,
        subject: &'a str,
        recipe: &'a Recipe,
    ) -> EffectFuture<'a, Result<Vec<ConditionRow>, String>> {
        self.applied
            .lock()
            .expect("lock")
            .push((subject.to_owned(), recipe.recipe.clone()));
        Box::pin(async { Ok(Vec::new()) })
    }

    fn check_uncommitted<'a>(
        &'a self,
        _subject: &'a str,
    ) -> EffectFuture<'a, Result<UncommittedReport, String>> {
        Box::pin(async {
            Ok(UncommittedReport {
                dirty_files: 2,
                unpushed_commits: 1,
                local_data: vec!["postgres/dev-db".into()],
            })
        })
    }
}

#[derive(Debug, Default)]
struct GatePolicy {
    approved: Mutex<Vec<String>>,
}

impl GatePolicy {
    fn approve(&self, destination: &str) {
        self.approved
            .lock()
            .expect("lock")
            .push(destination.to_owned());
    }
}

impl AccessChecker for GatePolicy {
    fn check(&self, principal: &str, destination: &str, _scope: &str) -> AccessDecision {
        if destination.starts_with("gateway:") || destination.starts_with("tickets:") {
            let approved = self.approved.lock().expect("lock");
            if approved.iter().any(|d| d == destination) {
                return AccessDecision::Allow {
                    decision_id: Some("dec_saved".into()),
                };
            }
            return AccessDecision::Ask {
                resource: format!("access:{principal}/{destination}"),
                save_pattern: Some(format!("access:*/{destination}")),
                decision_id: Some("dec_ask".into()),
            };
        }
        AccessDecision::Allow { decision_id: None }
    }
}

fn prereq_rows(guest: &str, now: Timestamp) -> Vec<Value> {
    let make = |cond_type: &str, args: BTreeMap<String, Value>| {
        let cond = Condition::new(cond_type, args, DEFAULT_SCOPE).expect("condition");
        serde_json::to_value(ConditionRow {
            scope: DEFAULT_SCOPE.into(),
            condition: cond,
            holds: Holds::True,
            observer: ConditionObserver {
                daemon: "local".into(),
                operation: "op_seed".into(),
                kind: "seed".into(),
                instance: "local".into(),
            },
            observed_generation: 1,
            at: now,
            stale_at: Some(
                now.checked_add(SignedDuration::from_mins(30))
                    .expect("stale"),
            ),
            evidence: vec![ConditionEvidence {
                kind: "seed".into(),
                selector: "seed".into(),
                summary: "seeded".into(),
            }],
            access: None,
        })
        .expect("row")
    };
    vec![
        make(EXEC_V1, BTreeMap::from([("machine".into(), json!(guest))])),
        make(
            GATEWAY_REACH_V1,
            BTreeMap::from([
                ("gateway".into(), json!("default")),
                ("service".into(), json!("gitlab")),
            ]),
        ),
        make(
            GATEWAY_REACH_V1,
            BTreeMap::from([
                ("gateway".into(), json!("default")),
                ("service".into(), json!("proget")),
            ]),
        ),
    ]
}

fn test_ticket_recipe() -> Recipe {
    Recipe {
        recipe: "acme-ticket".into(),
        version: 1,
        scope: DEFAULT_SCOPE.into(),
        capture: false,
        inputs: BTreeMap::new(),
        needs: RecipeNeeds {
            compute: ComputeNeed::default(),
            services: vec![
                ServiceNeed {
                    service: "gitlab".into(),
                    protocols: vec!["https".into(), "ssh".into()],
                    dns: "private".into(),
                },
                ServiceNeed {
                    service: "proget".into(),
                    protocols: vec!["https".into()],
                    dns: "private".into(),
                },
            ],
            destinations: vec!["gitlab".into(), "proget".into()],
        },
        steps: vec![RecipeStep {
            name: "setup".into(),
            class: "reconcilable_write".into(),
            run: RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("setup.sh".into()),
            },
            lookup: Some(RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("lookup.sh".into()),
            }),
            restart_limit: Some(1),
            timeout: Some("10m".into()),
        }],
        ready: vec![RecipeReadyCheck {
            name: "app".into(),
            run: RecipeCommand {
                argv: vec!["sh".into(), "-s".into()],
                stdin: Some("ready.sh".into()),
            },
        }],
        provides: Vec::new(),
    }
}

fn boot(
    paths: BTreeMap<String, ConfiguredNetwork>,
    access: Arc<dyn WorkAccessChecker>,
    hooks: Arc<FakeHooks>,
    tickets: Arc<FakeTickets>,
    code: Arc<FakeCodeHost>,
    clock: Arc<ManualClock>,
) -> (tempfile::TempDir, Started) {
    let dir = tempfile::tempdir().expect("tempdir");
    let claim_types = ClaimTypeRegistry::new();
    let mut composer = Composer::new();
    let net_settings = sw_family_network::Settings {
        paths,
        claim_types: Some(claim_types.clone()),
        guest_runner: None,
    };
    let offers: Arc<dyn OfferSource> = Arc::new(StaticOffers(net_settings.offers()));
    let recipes: Arc<dyn RecipeCatalog> = Arc::new(
        StaticRecipeCatalog::default()
            .with_recipe(test_ticket_recipe())
            .with_project_rule("INT", "acme-ticket"),
    );
    sw_family_network::register(&mut composer, &net_settings).expect("register network");
    sw_family_work::register(
        &mut composer,
        &sw_family_work::Settings {
            offers,
            access,
            recipes,
            hooks,
            tickets: Some(tickets),
            code: Some(code),
            code_for_context: None,
            claim_types: Some(claim_types),
        },
    )
    .expect("register work");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    (dir, started)
}

async fn submit_and_wait(
    started: &Started,
    cap: &str,
    key: &str,
    args: Value,
) -> (TerminalKind, Option<String>, Option<Value>) {
    let daemon = &started.daemon;
    let accepted = daemon
        .submit(Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");
    for _ in 0..20_000 {
        if let Some(op) = daemon.operation(accepted.operation()).await.expect("op")
            && let OperationState::Settled(terminal) = &op.record.state
        {
            let kind = terminal.kind();
            let reason = match terminal {
                sw_kernel::Terminal::Failed(e) | sw_kernel::Terminal::Faulted(e) => {
                    Some(e.to_string())
                }
                _ => None,
            };
            let output = op.record.result.map(|r| Value::Object(r.output));
            return (kind, reason, output);
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {cap} never settled");
}

async fn workspaces_view(started: &Started) -> Vec<Value> {
    started
        .daemon
        .view(ViewRequest {
            view: sw_family_work::WORKSPACES_VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("workspaces view")
        .rows
        .into_iter()
        .map(|r| r.get("current").cloned().unwrap_or(r))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monday_to_friday_work_journey_e3_isolation_and_e4_delivers() {
    let clock = Arc::new(ManualClock::new(
        "2026-11-21T12:00:00Z".parse().expect("ts"),
    ));

    // 1. Monday + E3 multi-ticket isolation + Friday finish + cleanup_pending
    {
        let hooks = Arc::new(FakeHooks::default());
        let tickets = FakeTickets::new();
        let code = Arc::new(FakeCodeHost::default());
        let policy = Arc::new(GatePolicy::default());
        let mut paths = BTreeMap::new();
        paths.insert(
            "routed-1".into(),
            ConfiguredNetwork::Routed(Arc::new(RoutedKind::new("routed-1"))),
        );
        let (_dir, started) = boot(
            paths,
            policy,
            hooks.clone(),
            tickets.clone(),
            code.clone(),
            clock.clone(),
        );

        let (kind, _, _) = submit_and_wait(
            &started,
            sw_family_work::START,
            "start-9120",
            json!({
                "ticket": "https://youtrack.internal/issue/INT-9120",
                "subject": "res_ws_shared",
                "repository": "acme/app",
                "owner": "agent-a",
                "conditions": prereq_rows("res_ws_shared", clock.now())
            }),
        )
        .await;
        assert_eq!(kind, TerminalKind::Succeeded);

        // Second ticket & second agent on the SAME workspace subject (E3 isolation).
        let (kind2, _, _) = submit_and_wait(
            &started,
            sw_family_work::START,
            "start-9410",
            json!({
                "ticket": "INT-9410",
                "subject": "res_ws_shared",
                "repository": "acme/app",
                "owner": "agent-b",
                "conditions": prereq_rows("res_ws_shared", clock.now())
            }),
        )
        .await;
        assert_eq!(kind2, TerminalKind::Succeeded);

        let rows = workspaces_view(&started).await;
        assert_eq!(rows.len(), 2);
        let r1 = rows
            .iter()
            .find(|r| r["ticket"] == "INT-9120")
            .expect("9120");
        let r2 = rows
            .iter()
            .find(|r| r["ticket"] == "INT-9410")
            .expect("9410");
        assert_eq!(r1["state"], json!("ready"));
        assert_eq!(r1["recipe"], json!("acme-ticket"));
        assert_eq!(r1["implements_claim"]["object"]["id"], json!("INT-9120"));
        assert_eq!(r1["focuses_claim"]["subject"], json!("agent-a"));
        assert_eq!(r2["implements_claim"]["object"]["id"], json!("INT-9410"));
        assert_eq!(r2["focuses_claim"]["subject"], json!("agent-b"));
        assert_eq!(code.branches.lock().expect("lock").len(), 2);

        // Friday: clean finish on INT-9120 reports uncommitted work & releases owned resource.
        let (fk, _, _) = submit_and_wait(
            &started,
            sw_family_work::FINISH,
            "finish-9120",
            json!({"ticket": "INT-9120", "retention": "keep"}),
        )
        .await;
        assert_eq!(fk, TerminalKind::Succeeded);
        let rows = workspaces_view(&started).await;
        let finished = rows
            .iter()
            .find(|r| r["ticket"] == "INT-9120")
            .expect("9120");
        assert_eq!(finished["state"], json!("finished"));
        assert_eq!(finished["uncommitted"]["dirty_files"], json!(2));
        assert_eq!(finished["owned_resources"], json!([]));
        assert!(!*hooks.shared_gateway_touched.lock().expect("lock"));

        // Failed release on INT-9410 -> state = cleanup_pending naming remaining owned resource.
        *hooks.fail_release_for.lock().expect("lock") = Some("res_ws_shared".into());
        let (fk2, _, _) = submit_and_wait(
            &started,
            sw_family_work::FINISH,
            "finish-9410",
            json!({"ticket": "INT-9410"}),
        )
        .await;
        assert_eq!(fk2, TerminalKind::Succeeded);
        let rows = workspaces_view(&started).await;
        let pending = rows
            .iter()
            .find(|r| r["ticket"] == "INT-9410")
            .expect("9410");
        assert_eq!(pending["state"], json!("cleanup_pending"));
        assert_eq!(
            pending["cleanup_pending"],
            json!(["owned:routed-1:res_ws_shared"])
        );
        assert!(!*hooks.shared_gateway_touched.lock().expect("lock"));
        started.daemon.stop();
    }

    // 2. Waiting on ssh-forward gateway approval -> work.continue.v1 -> ready;
    //    permanently unmet ticket hits MAX_REPLANS (2) bound cleanly.
    {
        let hooks = Arc::new(FakeHooks::default());
        let tickets = FakeTickets::new();
        let code = Arc::new(FakeCodeHost::default());
        let policy = Arc::new(GatePolicy::default());
        let mut paths = BTreeMap::new();
        paths.insert(
            "ssh-1".into(),
            ConfiguredNetwork::SshForward(Arc::new(SshForwardKind::new("ssh-1"))),
        );
        let (_dir, started) = boot(
            paths,
            policy.clone(),
            hooks.clone(),
            tickets.clone(),
            code,
            clock.clone(),
        );

        let (k1, _, _) = submit_and_wait(
            &started,
            sw_family_work::START,
            "start-ssh-wait",
            json!({
                "ticket": "INT-9120",
                "subject": "res_ws_ssh",
                "conditions": prereq_rows("res_ws_ssh", clock.now())
            }),
        )
        .await;
        assert_eq!(k1, TerminalKind::Succeeded);
        assert!(hooks.established.lock().expect("lock").is_empty());
        let rows = workspaces_view(&started).await;
        assert_eq!(rows[0]["state"], json!("waiting"));

        // Approve gateway -> continue advances to ready.
        policy.approve("gateway:default");
        let (k2, _, _) = submit_and_wait(
            &started,
            sw_family_work::CONTINUE,
            "continue-ssh-ready",
            json!({
                "ticket": "INT-9120",
                "conditions": prereq_rows("res_ws_ssh", clock.now())
            }),
        )
        .await;
        assert_eq!(k2, TerminalKind::Succeeded);
        let rows = workspaces_view(&started).await;
        let ready = rows
            .iter()
            .find(|r| r["ticket"] == "INT-9120")
            .expect("9120");
        assert_eq!(ready["state"], json!("ready"));
        assert_eq!(hooks.established.lock().expect("lock").len(), 1);

        // Permanently unmet ticket (without: ["ssh-forward"]) hits MAX_REPLANS = 2.
        let (kb0, _, _) = submit_and_wait(
            &started,
            sw_family_work::START,
            "start-unmet",
            json!({
                "ticket": "INT-9999",
                "subject": "res_ws_unmet",
                "without": ["ssh-forward"],
                "conditions": prereq_rows("res_ws_unmet", clock.now())
            }),
        )
        .await;
        assert_eq!(kb0, TerminalKind::Succeeded);
        for attempt in 1..=MAX_REPLANS {
            let (kc, _, _) = submit_and_wait(
                &started,
                sw_family_work::CONTINUE,
                &format!("continue-unmet-{attempt}"),
                json!({"ticket": "INT-9999"}),
            )
            .await;
            assert_eq!(kc, TerminalKind::Succeeded);
        }
        let (k_bound, reason, _) = submit_and_wait(
            &started,
            sw_family_work::CONTINUE,
            "continue-unmet-bound",
            json!({"ticket": "INT-9999"}),
        )
        .await;
        assert_eq!(k_bound, TerminalKind::Failed);
        assert_eq!(
            reason.as_deref(),
            Some(sw_family_work::reason::SW_WORK_REPLAN_BOUND.as_str())
        );

        // 3. E4 `delivers` subscriber: Ask -> Approve -> Linked once -> Retry AlreadyLinked.
        let link = TicketLink {
            url: "https://gitlab.internal/acme/app/-/merge_requests/42".into(),
            title: "INT-9120: Assessments export".into(),
        };
        let out1 = deliver_change_link(
            tickets.as_ref(),
            policy.as_ref(),
            "deliver-1",
            "person:alice",
            "INT-9120",
            &link,
            DEFAULT_SCOPE,
        )
        .await
        .expect("deliver 1");
        assert!(matches!(out1, DeliverOutcome::NeedsApproval { .. }));
        assert!(tickets.links_for("INT-9120").is_empty());

        policy.approve("tickets:INT-9120/link");
        let out2 = deliver_change_link(
            tickets.as_ref(),
            policy.as_ref(),
            "deliver-2",
            "person:alice",
            "INT-9120",
            &link,
            DEFAULT_SCOPE,
        )
        .await
        .expect("deliver 2");
        assert!(matches!(out2, DeliverOutcome::Linked { .. }));
        assert_eq!(tickets.links_for("INT-9120").len(), 1);
        assert_eq!(*tickets.link_calls.lock().expect("lock"), 1);

        let out3 = deliver_change_link(
            tickets.as_ref(),
            policy.as_ref(),
            "deliver-3",
            "person:alice",
            "INT-9120",
            &link,
            DEFAULT_SCOPE,
        )
        .await
        .expect("deliver 3");
        assert!(matches!(out3, DeliverOutcome::AlreadyLinked { .. }));
        assert_eq!(tickets.links_for("INT-9120").len(), 1);
        assert_eq!(*tickets.link_calls.lock().expect("lock"), 1);

        started.daemon.stop();
    }
}
