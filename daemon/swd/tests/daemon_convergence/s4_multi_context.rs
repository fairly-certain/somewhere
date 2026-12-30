//! Stage 4 end-to-end integration gate: ONE composed `forged` instance with multi-context
//! `forge.yaml` (`personal` + `acme`) and `access.yaml` proving:
//! (a) `host.contexts.observe.v1` / `sw://views/contexts` observes both contexts accurately.
//! (b) `machine.recipe.run.v1` executes a `starter-vite`-style recipe over a fake `Executor`
//!     instance returning `all_ready: true`, `step_evidence`, `recipe.v1` + `ready.v1`
//!     `ConditionRow`s, and structured `fault_signature` on failure.
//! (c) Side-by-side context isolation for `docker/vite-dev` (`personal`) and `local/int-123`
//!     (`acme`) across `access.grant.v1`, `Access::decide`, and `ContextBoundary`
//!     (destination, provider, and VPN boundaries).
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Allocation, Clock, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory,
    Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, LifecycleAction,
    LookupContext, MachineState, ManualClock, OperationContext, PageCoverage, Persistence,
    Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply,
    RunRequest, Verb,
};
use sw_conditions::{READY_V1, RECIPE_V1};
use sw_config::{
    BoundaryKind, ContextBoundary, REASON_CONTEXT_BOUNDARY_VIOLATION, resolve_context,
};
use sw_core::driver::{self, Open, Started};
use sw_core::{DriverConfig, OperationRead};
use sw_family_access::{Answer, Ask, SW_CONTEXT_BOUNDARY_VIOLATION};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, CoverageStatus, Disposition, EffectFuture, Intent, IntentKey, KernelConfig,
    Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc, Terminal,
    TerminalKind, ViewRequest,
};
use sw_names as names;
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};

#[derive(Debug)]
struct FakeCompute {
    machine_name: String,
    calls: Mutex<Vec<(String, BTreeMap<String, String>)>>,
}

impl FakeCompute {
    fn new(machine_name: &str) -> Arc<Self> {
        Arc::new(Self {
            machine_name: machine_name.to_owned(),
            calls: Mutex::new(Vec::new()),
        })
    }
}

impl Inventory for FakeCompute {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        let machine_name = self.machine_name.clone();
        Box::pin(async move {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId(machine_name.clone()),
                    name: machine_name,
                    external_id: None,
                    state: MachineState::Running,
                    generation: ResourceGeneration(3),
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(4096),
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: Default::default(),
                }],
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Executor for FakeCompute {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let cmd = request.argv.join(" ");
        self.calls
            .lock()
            .expect("calls lock")
            .push((cmd.clone(), request.env));
        let (status, stdout, stderr) = if cmd.contains("check-deps") {
            (0, b"{\"complete\": false}\n".to_vec(), Vec::new())
        } else if cmd.contains("always-fail") {
            (42, Vec::new(), b"vite build crashed\n".to_vec())
        } else {
            (0, b"ok\n".to_vec(), Vec::new())
        };
        Box::pin(async move {
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(stdout),
                ExecChunk::Stderr(stderr),
                ExecChunk::Exit(status),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "fake".into(),
                    native: json!({}),
                },
            })
        })
    }
}

struct TestExtras {
    docker: Arc<FakeCompute>,
    local: Arc<FakeCompute>,
}

impl TestExtras {
    fn make_factory(kind_name: &'static str, compute: Arc<FakeCompute>) -> Factory {
        Factory {
            kind: ProviderKind::new(kind_name).expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#)
                .expect("schema"),
            verbs: BTreeSet::from([Verb::Inventory, Verb::Run]),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Container,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: Vec::new(),
                channel: true,
            },
            build: Arc::new(move |factory, config, _deps| {
                let mut inst = Instance::new(config.id.clone(), factory);
                inst.inventory = Some(compute.clone());
                inst.executor = Some(compute.clone());
                Ok(inst)
            }),
        }
    }
}

impl Extras for TestExtras {
    fn command(&self) -> &'static str {
        "forged"
    }

    fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
        Ok(vec![
            Self::make_factory("docker", self.docker.clone()),
            Self::make_factory("local", self.local.clone()),
        ])
    }

    fn observe_accounts_at_start(&self) -> bool {
        crate::support::offline().observe_accounts_at_start()
    }

    fn follow_aws_session(&self, configured: bool) -> bool {
        crate::support::offline().follow_aws_session(configured)
    }

    fn follow_vpn(&self, configured: bool) -> bool {
        crate::support::offline().follow_vpn(configured)
    }

    fn follow_mirrors(&self) -> bool {
        crate::support::offline().follow_mirrors()
    }

    fn serve_web_proxy(&self) -> bool {
        crate::support::offline().serve_web_proxy()
    }

    fn vpn_family(&self) -> bool {
        crate::support::offline().vpn_family()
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

async fn submit_and_settle(
    started: &Started,
    cap: &str,
    key: &str,
    arguments: Value,
) -> (TerminalKind, Option<String>, OperationRead) {
    let daemon = &started.daemon;
    let accepted = daemon
        .submit(Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments,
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
                Terminal::Failed(r) | Terminal::Faulted(r) => Some(r.to_string()),
                _ => None,
            };
            return (kind, reason, op);
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {cap} under {key} never settled");
}

#[tokio::test]
async fn one_forged_instance_isolates_personal_and_acme_contexts_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    let config_path = config_dir.join("forge.yaml");
    std::fs::write(
        &config_path,
        r#"
default_context: personal
fleet:
  local_name: s4-test
instances:
  - id: docker
    kind: docker
  - id: local
    kind: local
contexts:
  personal:
    vpn:
      mode: none
    providers:
      - docker
    destinations:
      - github
  acme:
    vpn:
      mode: managed
      profile: work
    providers:
      - local
    destinations:
      - gitlab
      - proget
      - youtrack
"#,
    )
    .expect("write forge.yaml");

    std::fs::write(
        config_dir.join("access.yaml"),
        r#"
destinations:
  - name: github
    base: https://api.github.com
    account: GITHUB_TOKEN
    credential: bearer
    methods: [GET, POST]
    paths: [/]
  - name: gitlab
    base: https://gitlab.example.com
    account: GITLAB_TOKEN
    credential:
      header: PRIVATE-TOKEN
    methods: [GET, POST]
    paths: [/api/v4/]
  - name: proget
    base: https://proget.example.com
    account: PROGET_KEY
    credential:
      header: X-ApiKey
    methods: [GET]
    paths: [/]
  - name: youtrack
    base: https://youtrack.example.com
    account: YOUTRACK_TOKEN
    credential: bearer
    methods: [GET]
    paths: [/api/]
"#,
    )
    .expect("write access.yaml");

    std::fs::write(
        config_dir.join("secrets.env"),
        "SOMEWHERE_CTX_PERSONAL_GITHUB_TOKEN=gh_personal_secret\nSOMEWHERE_CTX_ACME_GITLAB_TOKEN=gl_acme_secret\nSOMEWHERE_CTX_ACME_PROGET_KEY=pg_acme_secret\nSOMEWHERE_CTX_ACME_YOUTRACK_TOKEN=yt_acme_secret\n",
    )
    .expect("write secrets.env");

    let config = swd::config::load(&config_path).expect("load config");
    let paths = Paths {
        home: home.clone(),
        socket: state_dir.join("sw-api.sock"),
        store: state_dir.join("swd.db"),
        state: state_dir.clone(),
        config: config_path.clone(),
        control: None,
    };

    let docker_compute = FakeCompute::new("vite-dev");
    let local_compute = FakeCompute::new("int-123");
    let extras = TestExtras {
        docker: docker_compute.clone(),
        local: local_compute.clone(),
    };
    let clock_manual = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
    let clock: Arc<dyn Clock> = clock_manual.clone();

    let composed = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose forged");

    let brokered = composed
        .brokered
        .clone()
        .expect("brokered access composed from access.yaml");
    let access = brokered.access.clone();
    access.machines(BTreeMap::from([
        ("machine:docker/vite-dev".into(), "/ch/vite-dev".into()),
        ("machine:local/int-123".into(), "/ch/int-123".into()),
    ]));
    access.opened("machine:docker/vite-dev", "epoch-vite-1");
    access.opened("machine:local/int-123", "epoch-int-1");
    access.bind_machine_context("docker/vite-dev", "personal");
    access.bind_machine_context("local/int-123", "acme");
    access.load(&[]);

    // Verify machine.recipe.run.v1 is registered and offered on Executor instances.
    assert!(
        composed
            .composition
            .registry
            .get(&CapabilityName::new(names::MACHINE_RECIPE_RUN_V1).expect("cap"))
            .is_some()
    );
    for inst_id in ["docker", "local"] {
        let inst = composed
            .composition
            .instances
            .get(&InstanceId::new(inst_id).expect("id"))
            .expect("instance");
        assert!(
            inst.capabilities
                .iter()
                .any(|c| c.as_str() == names::MACHINE_RECIPE_RUN_V1),
            "{inst_id} must offer machine.recipe.run.v1"
        );
    }

    let started = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock_manual.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    for (name, outcome) in started
        .daemon
        .submit_start_reads(&composed.composition.at_start)
        .await
    {
        outcome.unwrap_or_else(|e| panic!("start read {name} refused: {e}"));
    }

    // (a) host.contexts.observe.v1 + sw://views/contexts observe both contexts accurately.
    let (kind, reason, obs_result) = submit_and_settle(
        &started,
        names::HOST_CONTEXTS_OBSERVE_V1,
        "s4-observe-contexts",
        json!({}),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let obs = obs_result.record.result.expect("observe result");
    assert_eq!(obs.output["active"], json!("personal"));
    let obs_rows = obs.output["contexts"].as_array().expect("contexts array");
    assert_eq!(obs_rows.len(), 2);

    let contexts_view = started
        .daemon
        .view(ViewRequest {
            view: swd::contexts::VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("contexts view");
    assert_eq!(contexts_view.rows.len(), 2);
    let personal_row = contexts_view
        .rows
        .iter()
        .find(|r| r["current"]["name"] == json!("personal"))
        .expect("personal row in contexts view");
    assert_eq!(personal_row["current"]["active"], json!(true));
    assert_eq!(personal_row["current"]["vpn"]["mode"], json!("none"));
    assert_eq!(personal_row["current"]["providers"], json!(["docker"]));
    assert_eq!(personal_row["current"]["destinations"], json!(["github"]));

    let acme_row = contexts_view
        .rows
        .iter()
        .find(|r| r["current"]["name"] == json!("acme"))
        .expect("acme row in contexts view");
    assert_eq!(acme_row["current"]["active"], json!(false));
    assert_eq!(acme_row["current"]["vpn"]["mode"], json!("managed"));
    assert_eq!(acme_row["current"]["vpn"]["profile"], json!("work"));
    assert_eq!(acme_row["current"]["providers"], json!(["local"]));
    assert_eq!(
        acme_row["current"]["destinations"],
        json!(["gitlab", "proget", "youtrack"])
    );

    // (b) machine.recipe.run.v1 executes a starter-vite-style recipe over fake Executor.
    let starter_vite_recipe = json!({
        "recipe": "starter-vite-vite-dev",
        "version": 1,
        "needs": {},
        "steps": [
            {
                "name": "package-json",
                "class": "idempotent_write",
                "run": {"argv": ["sh", "-lc", "echo package.json"]}
            },
            {
                "name": "install-deps",
                "class": "reconcilable_write",
                "lookup": {"argv": ["sh", "-lc", "check-deps"]},
                "run": {"argv": ["sh", "-lc", "bun install"]},
                "restart_limit": 1
            }
        ],
        "ready": [
            {
                "name": "vite-dev",
                "run": {"argv": ["sh", "-lc", "curl -sf http://127.0.0.1:5173/"]}
            }
        ]
    });
    let (kind, reason, recipe_res) = submit_and_settle(
        &started,
        names::MACHINE_RECIPE_RUN_V1,
        "s4-starter-vite-ok",
        json!({
            "machine": "docker/vite-dev",
            "recipe": starter_vite_recipe,
            "env": {"CONTEXT_NAME": "personal"}
        }),
    )
    .await;
    assert_eq!(kind, TerminalKind::Succeeded, "reason={reason:?}");
    let out = recipe_res.record.result.expect("recipe result").output;
    assert_eq!(out["all_ready"], json!(true));
    assert_eq!(out["recipe"], json!("starter-vite-vite-dev"));
    let step_evidence = out["step_evidence"]
        .as_array()
        .expect("step_evidence array");
    assert_eq!(step_evidence.len(), 2);
    assert_eq!(step_evidence[0]["step"], json!("package-json"));
    assert_eq!(step_evidence[1]["step"], json!("install-deps"));
    assert_eq!(step_evidence[1]["lookup_before_retry"], json!(true));

    let conditions = out["conditions"].as_array().expect("conditions array");
    assert!(conditions.iter().any(|c| {
        c.pointer("/condition/type").and_then(Value::as_str) == Some(RECIPE_V1)
            && c["holds"] == json!("true")
    }));
    assert!(conditions.iter().any(|c| {
        c.pointer("/condition/type").and_then(Value::as_str) == Some(READY_V1)
            && c["holds"] == json!("true")
    }));
    {
        let calls = docker_compute.calls.lock().expect("calls lock");
        assert!(calls.iter().any(|(_, env)| {
            env.get("CONTEXT_NAME").map(String::as_str) == Some("personal")
                && env.get("SOMEWHERE_WORKSPACE_DIR").map(String::as_str) == Some("/workspace")
        }));
    }

    // Failing recipe step emits structured fault_signature.
    let (fail_kind, _, fail_record) = submit_and_settle(
        &started,
        names::MACHINE_RECIPE_RUN_V1,
        "s4-starter-vite-fail",
        json!({
            "machine": "docker/vite-dev",
            "recipe": {
                "recipe": "starter-vite-broken",
                "version": 1,
                "needs": {},
                "steps": [{
                    "name": "vite-build",
                    "class": "idempotent_write",
                    "run": {"argv": ["sh", "-lc", "always-fail"]}
                }]
            }
        }),
    )
    .await;
    assert_eq!(fail_kind, TerminalKind::Failed);
    let err_detail = fail_record
        .record
        .result
        .and_then(|r| r.error)
        .expect("failure error detail");
    assert!(
        err_detail.message.contains("fault_signature="),
        "expected fault_signature in {}",
        err_detail.message
    );
    assert!(
        err_detail.message.contains("vite build crashed"),
        "expected stderr tail in {}",
        err_detail.message
    );

    // (c) Side-by-side access.grant.v1 & Access::decide isolation between personal and acme.
    let (grant_p, reason_p, _) = submit_and_settle(
        &started,
        names::ACCESS_GRANT_V1,
        "s4-grant-personal-github",
        json!({"machine": "docker/vite-dev", "destination": "github"}),
    )
    .await;
    assert_eq!(grant_p, TerminalKind::Succeeded, "reason={reason_p:?}");

    let (grant_v, reason_v, _) = submit_and_settle(
        &started,
        names::ACCESS_GRANT_V1,
        "s4-grant-acme-gitlab",
        json!({"machine": "local/int-123", "destination": "gitlab"}),
    )
    .await;
    assert_eq!(grant_v, TerminalKind::Succeeded, "reason={reason_v:?}");

    for (key, machine, forbidden) in [
        ("s4-deny-p-gitlab", "docker/vite-dev", "gitlab"),
        ("s4-deny-p-proget", "docker/vite-dev", "proget"),
        ("s4-deny-v-github", "local/int-123", "github"),
    ] {
        let (k, r, _) = submit_and_settle(
            &started,
            names::ACCESS_GRANT_V1,
            key,
            json!({"machine": machine, "destination": forbidden}),
        )
        .await;
        assert_eq!(k, TerminalKind::Failed);
        assert_eq!(
            r.as_deref(),
            Some(SW_CONTEXT_BOUNDARY_VIOLATION.as_str()),
            "{machine} -> {forbidden}"
        );
    }

    assert!(matches!(
        access
            .decide(&Ask {
                principal: "machine:docker/vite-dev".into(),
                epoch: "epoch-vite-1".into(),
                destination: "github".into(),
                method: "GET".into(),
                path: "/user".into(),
            })
            .await,
        Answer::Allow { .. }
    ));
    assert!(matches!(
        access
            .decide(&Ask {
                principal: "machine:local/int-123".into(),
                epoch: "epoch-int-1".into(),
                destination: "gitlab".into(),
                method: "GET".into(),
                path: "/api/v4/projects".into(),
            })
            .await,
        Answer::Allow { .. }
    ));
    for (principal, epoch, forbidden, path) in [
        (
            "machine:docker/vite-dev",
            "epoch-vite-1",
            "gitlab",
            "/api/v4/projects",
        ),
        ("machine:docker/vite-dev", "epoch-vite-1", "proget", "/"),
        ("machine:local/int-123", "epoch-int-1", "github", "/user"),
    ] {
        let ans = access
            .decide(&Ask {
                principal: principal.into(),
                epoch: epoch.into(),
                destination: forbidden.into(),
                method: "GET".into(),
                path: path.into(),
            })
            .await;
        assert!(
            matches!(&ans, Answer::Refuse { reason, .. } if *reason == SW_CONTEXT_BOUNDARY_VIOLATION),
            "{principal} -> {forbidden}: {ans:?}"
        );
    }

    // ContextBoundary checks cross-context provider and VPN mismatches from resolved contexts.
    let resolved_personal =
        resolve_context(Some("personal"), None, None, &config_dir, &config).expect("personal");
    let personal_boundary =
        ContextBoundary::from_config(&resolved_personal.name, &config).expect("personal boundary");
    personal_boundary
        .check_provider("docker")
        .expect("docker ok");
    let err = personal_boundary
        .check_provider("local")
        .expect_err("personal must reject local provider");
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Provider);
    personal_boundary.check_vpn(None).expect("none vpn ok");
    let err = personal_boundary
        .check_vpn(Some("work"))
        .expect_err("personal must reject work vpn");
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Vpn);

    let resolved_acme =
        resolve_context(Some("acme"), None, None, &config_dir, &config).expect("acme");
    let acme_boundary =
        ContextBoundary::from_config(&resolved_acme.name, &config).expect("acme boundary");
    acme_boundary.check_provider("local").expect("local ok");
    let err = acme_boundary
        .check_provider("docker")
        .expect_err("acme must reject docker provider");
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Provider);
    acme_boundary.check_vpn(Some("work")).expect("work vpn ok");
    let err = acme_boundary
        .check_vpn(Some("personal"))
        .expect_err("acme must reject personal vpn");
    assert_eq!(err.reason, REASON_CONTEXT_BOUNDARY_VIOLATION);
    assert_eq!(err.kind, BoundaryKind::Vpn);
}

#[tokio::test]
async fn one_swd_instance_loads_config_toml_and_discovers_blueprint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let ws_root = dir.path().join("workspace/sub/dir");
    std::fs::create_dir_all(&config_dir).expect("mkdir cfg");
    std::fs::create_dir_all(&ws_root).expect("mkdir ws");

    let blueprint_file = dir.path().join("workspace/somewhere.env.ts");
    std::fs::write(
        &blueprint_file,
        "export default { name: 'personal-vite' };\n",
    )
    .expect("write blueprint");
    let toml_path = config_dir.join("config.toml");
    std::fs::write(
        &toml_path,
        format!(
            r#"
default_context = "personal"

[contexts.personal]
blueprint = "{}"
providers = ["docker"]
accounts_namespace = "personal"
destinations = ["api.github.com"]

[contexts.personal.vpn]
mode = "none"

[contexts.personal.integrations]
url_domain = "dev.local"
guest_user = "dev"
"#,
            blueprint_file.display()
        ),
    )
    .expect("write config.toml");

    let config = sw_config::load(&toml_path).expect("load config.toml");
    assert_eq!(
        sw_config::discover_workspace_blueprint(&ws_root),
        Some(blueprint_file)
    );
    let resolved =
        resolve_context(None, None, None, &config_dir, &config).expect("resolve default personal");
    assert_eq!(resolved.name, "personal");
    let boundary = ContextBoundary::from_config("personal", &config).expect("personal boundary");
    boundary.check_provider("docker").expect("docker allowed");
    assert_eq!(
        boundary.check_provider("firecracker").unwrap_err().reason,
        REASON_CONTEXT_BOUNDARY_VIOLATION
    );
}
