//! The access family through core's real driver loop: a person's grant lets a machine's
//! request through with the credential added, a revoke refuses the next one, a delegated run's
//! grant outside its ceiling is denied without an ask, and a machine made again under the
//! grant's name holds none of it. Under the planted bug that skips the epoch check, the copy
//! row fails, which is what proves the row.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock, ProcessError, SecretReader};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_access::{
    Access, Answer, Ask, Credential, Destination, Destinations, Settings, register,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Delegation, Effect, EffectCall, EffectError,
    EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationState,
    Principal, Receipt, RngIds, SchemaDoc, Submitted, Terminal, ViewDecl, ViewRequest,
};

#[derive(Debug)]
struct Secrets;

impl SecretReader for Secrets {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        let answer = match name {
            "GITLAB_TOKEN" => Ok(b"glpat-family-secret\n".to_vec()),
            "MODEL_KEY" => Ok(b"sk-family-model".to_vec()),
            "PERSONAL_GH_TOKEN" => Ok(b"ghp-personal-secret".to_vec()),
            "WORK_GH_TOKEN" => Ok(b"ghp-work-secret".to_vec()),
            other => Err(ProcessError::Spawn {
                program: other.to_owned(),
                message: "no such secret".into(),
            }),
        };
        Box::pin(async move { answer })
    }
}

fn destinations() -> Destinations {
    Destinations::new(vec![
        Destination {
            name: "gitlab".into(),
            base: "https://gitlab.example.com".into(),
            account: "GITLAB_TOKEN".into(),
            credential: Credential::Header("PRIVATE-TOKEN".into()),
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/api/v4/".into(), "/group/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        },
        Destination {
            name: "model".into(),
            base: "https://model.example.com".into(),
            account: "MODEL_KEY".into(),
            credential: Credential::Header("x-api-key".into()),
            methods: vec!["POST".into()],
            paths: vec!["/v1/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        },
        Destination {
            name: "proget".into(),
            base: "https://proget.example.com".into(),
            account: "PROGET_KEY".into(),
            credential: Credential::Header("X-ApiKey".into()),
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        },
    ])
    .expect("the destinations")
}

const CEILING: &str = "layer: ceiling\nversion: 1\nstatements:\n  - {id: own-gitlab, when: {action: 'access.grant.v1', resources: ['access:machine:docker/a/gitlab']}, effect: allow}\n";

fn policy() -> Policy {
    policy_with_access_resources(&["*"])
}

fn policy_with_access_resources(resources: &[&str]) -> Policy {
    let resources: Vec<String> = resources.iter().map(|r| (*r).to_owned()).collect();
    let access = |context: Option<&str>| SavedPattern {
        scope: LayerName::User,
        principal: "*@*".into(),
        action: "access.*".into(),
        resources: resources.clone(),
        context: context
            .map(|c| c.parse().expect("a context"))
            .unwrap_or_default(),
    };
    let wildcard = |action: &str| SavedPattern {
        scope: LayerName::User,
        principal: "*@*".into(),
        action: action.into(),
        resources: vec!["*".into()],
        context: Default::default(),
    };
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::from([(
            "own-gitlab".to_owned(),
            Layer::parse("ceilings/own-gitlab.yaml", CEILING).expect("the ceiling"),
        )]),
        saved: Saved::new(
            "approvals",
            vec![
                access(None),
                access(Some("personal")),
                access(Some("work")),
                wildcard("kernel.delegation.*"),
                wildcard("test.machines.v1"),
            ],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

/// The `machines` View's read, in miniature: it emits the rows its arguments name.
struct MachinesRead;

impl Execute for MachinesRead {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machines = call.arguments["machines"].clone();
        Box::pin(async move {
            let mut output = serde_json::Map::new();
            output.insert("machines".into(), machines);
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "machines listed".into(),
                resource_generation: None,
            })
        })
    }
}

fn register_machines_view(composer: &mut Composer) {
    composer.adapter("test");
    let mut read = CapabilityDecl::new(
        CapabilityName::new("test.machines.v1").expect("a name"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        Effect::RepeatableRead(Arc::new(MachinesRead)),
        "test",
    );
    read.publishes = vec!["machines".into(), "operation".into()];
    composer.capability(read);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("test.machines.v1").expect("a name"),
        "/machines",
    ));
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    access: Arc<Access>,
    clock: Arc<ManualClock>,
}

fn rig() -> Rig {
    rig_with(policy(), |_| {})
}

fn rig_with(policy: Policy, compose: impl FnOnce(&mut Composer)) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let now_clock = clock.clone();
    let access = Arc::new(Access::new(
        destinations(),
        Arc::new(Secrets),
        Arc::new(move || now_clock.now()),
    ));
    let mut composer = Composer::new();
    compose(&mut composer);
    register(&mut composer, Settings { follow: false }, access.clone())
        .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(14)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    // The machine docker/a, made with the channel /ch/a1, its socket open at epoch e1.
    access.machines(BTreeMap::from([(
        "machine:docker/a".to_owned(),
        "/ch/a1".to_owned(),
    )]));
    access.opened("machine:docker/a", "e1");
    access.load(&[]);
    Rig {
        _dir: dir,
        daemon,
        access,
        clock,
    }
}

fn intent(principal: Principal, key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal,
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

fn person() -> Principal {
    "example@gate".parse().expect("a principal")
}

async fn settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        let state = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .state;
        if matches!(state, OperationState::Settled(_)) {
            return state;
        }
        committed(&mut changes, &format!("{id} never settled")).await;
    }
    let read = daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded");
    let kinds: Vec<String> = read
        .journal
        .iter()
        .map(|e| format!("{:?}", e.kind()))
        .collect();
    panic!(
        "{id} never settled: {:?} {kinds:?} {:?}",
        read.record.state, read.record.waiting
    );
}

async fn run(daemon: &Daemon, key: &str, capability: &str, arguments: Value) -> OperationState {
    match daemon
        .submit(intent(person(), key, capability, arguments))
        .await
        .expect("submitted")
    {
        Submitted::Accepted { operation, .. } => settled(daemon, operation).await,
        other => panic!("{key} was not accepted: {other:?}"),
    }
}

async fn view(daemon: &Daemon) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: "access".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the access View")
        .rows
}

fn ask(principal: &str, epoch: &str, destination: &str, method: &str, path: &str) -> Ask {
    Ask {
        principal: principal.into(),
        epoch: epoch.into(),
        destination: destination.into(),
        method: method.into(),
        path: path.into(),
    }
}

fn reason_of(answer: &Answer) -> String {
    match answer {
        Answer::Allow { .. } => "allowed".into(),
        Answer::Refuse { reason, .. } => reason.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_adds_the_credential_and_a_revoke_refuses_the_next_request() {
    let rig = rig();
    let (daemon, access) = (&rig.daemon, &rig.access);
    let before = access
        .decide(&ask(
            "machine:docker/a",
            "e1",
            "gitlab",
            "GET",
            "/api/v4/projects",
        ))
        .await;
    assert_eq!(reason_of(&before), "SW_ACCESS_NOT_GRANTED");

    assert_eq!(
        run(
            daemon,
            "grant-1",
            "access.grant.v1",
            json!({"machine": "a", "destination": "gitlab", "methods": ["GET"]})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let allowed = access
        .decide(&ask(
            "machine:docker/a",
            "e1",
            "gitlab",
            "GET",
            "/api/v4/projects?per_page=1",
        ))
        .await;
    assert_eq!(
        allowed,
        Answer::Allow {
            base: "https://gitlab.example.com".into(),
            header: Some(("PRIVATE-TOKEN".into(), "glpat-family-secret".into())),
            rewrite_path: None,
        }
    );
    for (method, path, reason) in [
        ("POST", "/api/v4/projects", "SW_ACCESS_METHOD"),
        ("GET", "/admin/users", "SW_ACCESS_PATH"),
        ("GET", "/api/v4/../../admin", "SW_ACCESS_PATH"),
        ("GET", "/api/v4/%2e%2e/admin", "SW_ACCESS_PATH"),
    ] {
        let answer = access
            .decide(&ask("machine:docker/a", "e1", "gitlab", method, path))
            .await;
        assert_eq!(reason_of(&answer), reason, "{method} {path}");
    }
    let unknown = access
        .decide(&ask("machine:docker/a", "e1", "nowhere", "GET", "/"))
        .await;
    assert_eq!(reason_of(&unknown), "SW_ACCESS_DESTINATION_UNKNOWN");

    let rows = view(daemon).await;
    let grant = rows
        .iter()
        .map(|r| &r["current"])
        .find(|r| r["key"] == "grant:machine:docker/a/gitlab")
        .expect("the grant's row");
    assert_eq!(grant["state"], "active");
    assert_eq!(grant["channel"], "/ch/a1");
    assert!(
        !serde_json::to_string(&rows)
            .expect("rows")
            .contains("glpat"),
        "the secret reached the View"
    );

    assert_eq!(
        run(
            daemon,
            "revoke-1",
            "access.revoke.v1",
            json!({"machine": "docker/a", "destination": "gitlab"})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let after = access
        .decide(&ask(
            "machine:docker/a",
            "e1",
            "gitlab",
            "GET",
            "/api/v4/projects",
        ))
        .await;
    assert_eq!(reason_of(&after), "SW_ACCESS_NOT_GRANTED");

    // A grant that widens its destination, names no destination or no machine with a
    // channel, or whose secret cannot be read, fails before it records anything.
    for (key, arguments, reason) in [
        (
            "wide",
            json!({"machine": "a", "destination": "gitlab", "methods": ["DELETE"]}),
            "SW_ACCESS_WIDENED",
        ),
        (
            "nowhere",
            json!({"machine": "a", "destination": "nowhere"}),
            "SW_ACCESS_DESTINATION_UNKNOWN",
        ),
        (
            "no-channel",
            json!({"machine": "b", "destination": "gitlab"}),
            "SW_ACCESS_NO_CHANNEL",
        ),
        (
            "no-secret",
            json!({"machine": "a", "destination": "proget"}),
            "SW_ACCESS_SECRET",
        ),
    ] {
        let state = run(daemon, key, "access.grant.v1", arguments).await;
        assert_eq!(
            state,
            OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(reason))),
            "{key}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_runs_grant_outside_its_ceiling_is_denied_without_an_ask() {
    let rig = rig();
    let daemon = &rig.daemon;
    let expires: jiff::Timestamp = "2026-11-14T18:00:00Z".parse().expect("an instant");
    let granted = match daemon
        .submit(intent(
            person(),
            "delegate",
            "kernel.delegation.grant.v1",
            json!({"run": "agent:claude/run-1", "ceiling": "own-gitlab", "expires": expires}),
        ))
        .await
        .expect("submitted")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("the delegation was not accepted: {other:?}"),
    };
    // A delegation's Operation waits until its expiry, the grant in force meanwhile.
    let decision = daemon
        .operation(granted)
        .await
        .expect("a read")
        .expect("recorded")
        .decisions[0];
    let mut changes = daemon.feed().changes();
    let mut grant = daemon.grant(decision).await.expect("the grant");
    for _ in 0..2000 {
        if grant.at.holds() {
            break;
        }
        committed(&mut changes, "the delegation never held").await;
        grant = daemon.grant(decision).await.expect("the grant");
    }
    assert!(grant.at.holds(), "{:?}", grant.at);
    let delegation: Delegation = grant.delegation;
    let run_principal: Principal = "agent:claude/run-1".parse().expect("a run");
    let delegated = |key: &str, destination: &str| {
        let mut intent = intent(
            run_principal.clone(),
            key,
            "access.grant.v1",
            json!({"machine": "docker/a", "destination": destination}),
        );
        intent.delegation = Some(delegation.clone());
        intent
    };
    // Inside the ceiling the default layer still asks the person, as for any agent's write.
    let inside = daemon.submit(delegated("run-gitlab", "gitlab")).await;
    assert!(
        matches!(inside, Ok(Submitted::Asked { .. })),
        "inside the ceiling: {inside:?}"
    );
    // Outside it the kernel denies the grant before any policy layer, and asks nobody.
    let outside = daemon.submit(delegated("run-model", "model")).await;
    let refused = outside.expect_err("a grant outside the ceiling");
    let text = format!("{refused:?}");
    assert!(
        text.contains("DecisionDenied")
            || text.contains("decision_denied")
            || text.contains("CEILING"),
        "{text}"
    );
    assert!(!text.contains("Asked"), "{text}");
}

/// A machine whose provider instance is not its kind is named in the machines View by its
/// instance, while a grant and revoke name its kind alias. Both must resolve to the one
/// canonical principal and Decision resource, `access:machine:local-docker/a/gitlab`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kind_alias_grant_and_revoke_share_the_canonical_machine_principal_and_resource() {
    let rig = rig_with(
        policy_with_access_resources(&["access:machine:local-docker/a/gitlab"]),
        register_machines_view,
    );
    let (daemon, access) = (&rig.daemon, &rig.access);
    assert_eq!(
        run(
            daemon,
            "machines-list",
            "test.machines.v1",
            json!({"machines": [{
                "resource": {"id": "res_a"},
                "machine": "local-docker/a",
                "provider_instance": "local-docker",
                "fleet": {"provider": "docker"},
                "observed": "running"
            }]})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    access.machines(BTreeMap::from([(
        "machine:local-docker/a".to_owned(),
        "/ch/a1".to_owned(),
    )]));
    access.opened("machine:local-docker/a", "e1");

    assert_eq!(
        run(
            daemon,
            "grant-alias",
            "access.grant.v1",
            json!({"machine": "docker/a", "destination": "gitlab"})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let rows = view(daemon).await;
    let grant = rows
        .iter()
        .map(|r| &r["current"])
        .find(|r| r["key"] == "grant:machine:local-docker/a/gitlab")
        .expect("the canonical grant row");
    assert_eq!(grant["principal"], "machine:local-docker/a");
    assert_eq!(grant["state"], "active");
    let request = ask(
        "machine:local-docker/a",
        "e1",
        "gitlab",
        "GET",
        "/api/v4/projects",
    );
    assert_eq!(reason_of(&access.decide(&request).await), "allowed");

    assert_eq!(
        run(
            daemon,
            "revoke-alias",
            "access.revoke.v1",
            json!({"machine": "docker/a", "destination": "gitlab"})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let rows = view(daemon).await;
    let revoked = rows
        .iter()
        .map(|r| &r["current"])
        .find(|r| r["key"] == "grant:machine:local-docker/a/gitlab")
        .expect("the canonical revoked row");
    assert_eq!(revoked["principal"], "machine:local-docker/a");
    assert_eq!(revoked["state"], "revoked");
    // No clock advance. A live writer must win even if both IDs have the same timestamp.
    assert_eq!(grant["at"], revoked["at"]);
    assert!(
        grant["operation"].as_str().unwrap() > revoked["operation"].as_str().unwrap(),
        "this seed must exercise the reverse ID order"
    );
    assert_eq!(
        reason_of(&access.decide(&request).await),
        "SW_ACCESS_NOT_GRANTED"
    );
    access.load(std::slice::from_ref(grant));
    assert_eq!(
        reason_of(&access.decide(&request).await),
        "SW_ACCESS_NOT_GRANTED"
    );
}

/// The copy row: a machine deleted and made again from its capture under the same name is
/// given another channel, so the grant of the machine before it does not answer for it; and a
/// request on the socket of a start before the last is refused. Under the planted bug that
/// skips the epoch check, both pass, and the row fails.
async fn copy_row(access: &Access) -> Result<(), String> {
    let made_again = access
        .decide(&ask(
            "machine:docker/a",
            "e2",
            "gitlab",
            "GET",
            "/api/v4/projects",
        ))
        .await;
    if reason_of(&made_again) != "SW_ACCESS_EPOCH" {
        return Err(format!(
            "the machine made again was answered {made_again:?}"
        ));
    }
    let stale = access
        .decide(&ask(
            "machine:docker/a",
            "e1",
            "gitlab",
            "GET",
            "/api/v4/projects",
        ))
        .await;
    if reason_of(&stale) != "SW_ACCESS_EPOCH" {
        return Err(format!("the old socket was answered {stale:?}"));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_machine_made_again_under_the_name_holds_no_grant_of_the_one_before() {
    let rig = rig();
    let (daemon, access) = (&rig.daemon, &rig.access);
    assert_eq!(
        run(
            daemon,
            "grant-copy",
            "access.grant.v1",
            json!({"machine": "docker/a", "destination": "gitlab"})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    // The machine is deleted and made again from its capture: another channel, a new socket.
    access.machines(BTreeMap::from([(
        "machine:docker/a".to_owned(),
        "/ch/a2".to_owned(),
    )]));
    access.opened("machine:docker/a", "e2");
    let row = copy_row(access).await;
    if cfg!(feature = "planted") {
        assert!(row.is_err(), "the planted bug passed the copy row");
    } else {
        row.expect("the copy row");
        let rows = view(daemon).await;
        assert!(rows.iter().all(|r| r["current"]["kind"] != "usage"));
        let usage = access.rows();
        let standing = usage
            .iter()
            .find(|r| r["key"] == "usage:machine:docker/a/gitlab")
            .map(|r| r["standing"].clone());
        assert_eq!(
            standing,
            Some(json!("ended: the machine it was made for is gone"))
        );
    }
}

/// The refusal row of a bundle's process (K3): a destination its manifest did not declare is
/// refused, its grant and its requests, even when access.yaml configures one of that name.
/// Under the planted bug that takes access.yaml's destination for a bundle, the row fails.
async fn undeclared_row(daemon: &Daemon, access: &Access, principal: &str) -> Result<(), String> {
    let granted = run(
        daemon,
        "grant-bundle-undeclared",
        "access.grant.v1",
        json!({"principal": principal, "destination": "gitlab"}),
    )
    .await;
    if granted == OperationState::Settled(Terminal::Succeeded) {
        return Err("a destination the bundle did not declare was granted".into());
    }
    let asked = access
        .decide(&ask(principal, "b1", "gitlab", "GET", "/api/v4/projects"))
        .await;
    if reason_of(&asked) != "SW_ACCESS_DESTINATION_UNKNOWN" {
        return Err(format!("an undeclared destination was answered {asked:?}"));
    }
    Ok(())
}

/// A bundle's process (K3) is granted the destinations its manifest declares, bound to its
/// executable's digest: a granted request goes with the credential the process never holds,
/// an undeclared destination is refused, and once its process ends its grant answers nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bundles_process_reaches_only_the_destinations_it_declares() {
    let rig = rig();
    let (daemon, access) = (&rig.daemon, &rig.access);
    let digest = "a".repeat(64);
    let principal = format!("bundle:sw-kind-acme@{digest}");
    let cloud = Destination {
        name: "cloud".into(),
        base: "https://cloud.example.com".into(),
        account: "MODEL_KEY".into(),
        credential: Credential::Bearer,
        methods: vec!["GET".into(), "POST".into()],
        paths: vec!["/v1/".into()],
        allowed_hosts: Vec::new(),
        configurable_base: false,
    };
    access.declare_bundle(
        &principal,
        &digest,
        Destinations::new(vec![cloud]).expect("the destination"),
    );
    access.opened(&principal, "b1");
    assert_eq!(
        run(
            daemon,
            "grant-bundle",
            "access.grant.v1",
            json!({"principal": principal, "destination": "cloud"})
        )
        .await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let allowed = access
        .decide(&ask(&principal, "b1", "cloud", "POST", "/v1/machines"))
        .await;
    assert_eq!(
        allowed,
        Answer::Allow {
            base: "https://cloud.example.com".into(),
            header: Some(("Authorization".into(), "Bearer sk-family-model".into())),
            rewrite_path: None,
        }
    );
    let row = undeclared_row(daemon, access, &principal).await;
    if cfg!(feature = "planted") {
        assert!(row.is_err(), "the planted bug passed the refusal row");
        return;
    }
    row.expect("the refusal row");
    access.end_bundle(&principal);
    let ended = access
        .decide(&ask(&principal, "b1", "cloud", "GET", "/v1/machines"))
        .await;
    assert_eq!(reason_of(&ended), "SW_ACCESS_EPOCH");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contexts_isolate_shared_destination_grants_leases_and_revocations() {
    let rig = rig();
    let (daemon, access) = (&rig.daemon, &rig.access);
    let personal: sw_kernel::ContextId = "personal".parse().expect("personal context");
    let work: sw_kernel::ContextId = "work".parse().expect("work context");

    // Both isolated Contexts allow "github.com", each with its own credential binding.
    access.bind_context(
        sw_family_access::ContextPolicy::new("personal", ["github.com"])
            .with_accounts_namespace("personal"),
    );
    access.bind_context(
        sw_family_access::ContextPolicy::new("work", ["github.com"])
            .with_accounts_namespace("work"),
    );
    access.bind_context_destination(
        &personal,
        Destination {
            name: "github.com".into(),
            base: "https://api.github.com".into(),
            account: "PERSONAL_GH_TOKEN".into(),
            credential: Credential::Bearer,
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        }
        .checked()
        .expect("personal github.com"),
    );
    access.bind_context_destination(
        &work,
        Destination {
            name: "github.com".into(),
            base: "https://api.github.com".into(),
            account: "WORK_GH_TOKEN".into(),
            credential: Credential::Bearer,
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/".into()],
            allowed_hosts: Vec::new(),
            configurable_base: false,
        }
        .checked()
        .expect("work github.com"),
    );
    access.machines(BTreeMap::from([
        ("machine:docker/personal-vm".to_owned(), "/ch/p1".to_owned()),
        ("machine:docker/work-vm".to_owned(), "/ch/w1".to_owned()),
    ]));
    access.bind_machine_context("docker/personal-vm", "personal");
    access.bind_machine_context("docker/work-vm", "work");
    access.opened("machine:docker/personal-vm", "ep1");
    access.opened("machine:docker/work-vm", "ew1");

    // Verify context-scoped Leases for "github.com" do not collide across Contexts, while
    // same-Context grants share one Lease resource.
    let grant_decl = {
        let mut composer = Composer::new();
        register(&mut composer, Settings { follow: false }, access.clone()).expect("register");
        composer
            .compose(1)
            .expect("compose")
            .registry
            .get(&sw_kernel::CapabilityName::new("access.grant.v1").expect("cap"))
            .expect("grant decl")
            .clone()
    };
    let same_args = json!({"machine": "docker/shared", "destination": "github.com"});
    let lease_personal = grant_decl.leases[0]
        .resource_in_context(&same_args, &sw_kernel::AsWritten, &personal)
        .expect("personal lease");
    let lease_work = grant_decl.leases[0]
        .resource_in_context(&same_args, &sw_kernel::AsWritten, &work)
        .expect("work lease");
    assert_ne!(lease_personal, lease_work);
    assert!(lease_personal.starts_with("ctx:personal/"));
    assert!(lease_work.starts_with("ctx:work/"));
    assert_eq!(
        lease_personal,
        grant_decl.leases[0]
            .resource_in_context(&same_args, &sw_kernel::AsWritten, &personal)
            .expect("same context lease")
    );

    let submit_in = |ctx: &sw_kernel::ContextId, key: &str, cap: &str, args: Value| {
        let mut i = intent(person(), key, cap, args);
        i.context = ctx.clone();
        i
    };

    // 1. Grant "github.com" in "personal" ONLY.
    let op_p = match daemon
        .submit(submit_in(
            &personal,
            "grant-p-gh",
            "access.grant.v1",
            json!({"machine": "docker/personal-vm", "destination": "github.com"}),
        ))
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(
        settled(daemon, op_p).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    // "personal" is authorized with personal token.
    assert_eq!(
        access
            .decide_in_context(
                &personal,
                &ask(
                    "machine:docker/personal-vm",
                    "ep1",
                    "github.com",
                    "GET",
                    "/user"
                )
            )
            .await,
        Answer::Allow {
            base: "https://api.github.com".into(),
            header: Some(("Authorization".into(), "Bearer ghp-personal-secret".into())),
            rewrite_path: None,
        }
    );

    // "work" has no "work" grant yet -> refused with SW_CONTEXT_BOUNDARY_VIOLATION!
    let cross = access
        .decide_in_context(
            &work,
            &ask(
                "machine:docker/work-vm",
                "ew1",
                "github.com",
                "GET",
                "/user",
            ),
        )
        .await;
    assert_eq!(
        reason_of(&cross),
        sw_family_access::SW_CONTEXT_BOUNDARY_VIOLATION.as_str(),
        "{cross:?}"
    );

    // Cross-context explicit override is also refused with SW_CONTEXT_BOUNDARY_VIOLATION.
    let op_mismatch = match daemon
        .submit(submit_in(
            &personal,
            "grant-mismatch",
            "access.grant.v1",
            json!({"machine": "docker/work-vm", "destination": "github.com", "context": "work"}),
        ))
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(
        settled(daemon, op_mismatch).await,
        OperationState::Settled(Terminal::Failed(
            sw_family_access::SW_CONTEXT_BOUNDARY_VIOLATION
        ))
    );

    // 2. Grant "github.com" in "work" too: both contexts now work independently with separate tokens.
    let op_w = match daemon
        .submit(submit_in(
            &work,
            "grant-w-gh",
            "access.grant.v1",
            json!({"machine": "docker/work-vm", "destination": "github.com"}),
        ))
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(
        settled(daemon, op_w).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(
        access
            .decide_in_context(
                &work,
                &ask(
                    "machine:docker/work-vm",
                    "ew1",
                    "github.com",
                    "GET",
                    "/user"
                )
            )
            .await,
        Answer::Allow {
            base: "https://api.github.com".into(),
            header: Some(("Authorization".into(), "Bearer ghp-work-secret".into())),
            rewrite_path: None,
        }
    );

    // 3. Revoking "github.com" in "personal" leaves "work"'s grant and secret 100% intact.
    rig.clock.advance(jiff::SignedDuration::from_secs(1));
    let op_rev = match daemon
        .submit(submit_in(
            &personal,
            "revoke-p-gh",
            "access.revoke.v1",
            json!({"machine": "docker/personal-vm", "destination": "github.com"}),
        ))
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(
        settled(daemon, op_rev).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let personal_after = access
        .decide_in_context(
            &personal,
            &ask(
                "machine:docker/personal-vm",
                "ep1",
                "github.com",
                "GET",
                "/user",
            ),
        )
        .await;
    assert_eq!(
        reason_of(&personal_after),
        sw_family_access::SW_CONTEXT_BOUNDARY_VIOLATION.as_str(),
        "{personal_after:?}"
    );
    assert_eq!(
        access
            .decide_in_context(
                &work,
                &ask(
                    "machine:docker/work-vm",
                    "ew1",
                    "github.com",
                    "GET",
                    "/user"
                )
            )
            .await,
        Answer::Allow {
            base: "https://api.github.com".into(),
            header: Some(("Authorization".into(), "Bearer ghp-work-secret".into())),
            rewrite_path: None,
        }
    );
}

/// How long a wait for the daemon's next commit may last before the test fails. Each wait is
/// on this process's own driver, so the bound only ends a hang; no wait runs it out.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Waits for the driver's next commit, which is when anything a test reads through the
/// daemon can change, failing with `what` when none comes.
async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
    tokio::time::timeout(COMMIT_WAIT, changes.changed())
        .await
        .unwrap_or_else(|_| panic!("{what}: no commit within {COMMIT_WAIT:?}"))
        .expect("the feed");
}
