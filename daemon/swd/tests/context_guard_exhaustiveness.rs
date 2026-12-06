//! Exhaustiveness test for composition-level capability and fast-read context boundaries:
//!
//! 1. Builds a multi-context `swd` composition (`personal` + `work`) with isolated provider
//!    instances (`mockcloud-personal`, `mockcloud-work`) and a compiled-in `mockcloud` factory
//!    plus installed `mockcloud` bundle.
//! 2. Inspects EVERY registered capability in `composition.registry.decls()` and the `capabilities`
//!    View, plus EVERY `FastReads` workspace route (`workspace.read.v1`, `workspace.search.v1`,
//!    `workspace.list.v1`).
//! 3. Asserts that EVERY capability whose input schema has `/properties/instance` or
//!    `/properties/machine`, whose `instance` / `bulkhead` is set, whose `provider` names a
//!    configured provider instance, or is `access.grant.v1` / `access.revoke.v1` refuses
//!    cross-context (`work` -> `personal`) and delegated `default` (`default` + delegation ->
//!    `work`) access with `SW_CONTEXT_BOUNDARY_VIOLATION`, and that `providers.observe.v1`
//!    filters out out-of-context instances.
//! 4. Maintains an explicit audited allowlist (`CONTEXT_NEUTRAL_CAPABILITIES`) for all remaining
//!    capabilities so any future unguarded compute/machine/workspace verb fails this test immediately.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: creates temporary bundle and broker fixtures under /tmp"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{
    Allocation, Clock, Constraints, Factory, Instance, Isolation, Persistence, ProviderKind,
    SystemClock, Verb,
};
use sw_config::{Config, ContextConfig, InstanceSpec};
use sw_core::DriverConfig;
use sw_core::driver::{self, Open, Started};
use sw_extensions::installed;
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Attempt, CapabilityDecl, CapabilityName, ContextId, DaemonIdentity, Delegation, Effect,
    EffectCall, Fence, FoldSpec, Intent, IntentKey, Interacted, KernelConfig, OperationId,
    Principal, ProviderClass, RestartCount, RngIds, SchemaDoc, Submitted, ViewRequest,
};
use sw_names as names;
use sw_transport::FastCall;
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};

const BUNDLE_ID: &str = "sw-kind-mockcloud";
const KIND: &str = "mockcloud";
const BOUNDARY_REASON: &str = "SW_CONTEXT_BOUNDARY_VIOLATION";

/// Explicitly audited list of context-neutral capabilities that do NOT target a compute provider
/// instance, guest machine, or context-scoped bundle principal.
///
/// Adding ANY capability with `/properties/instance`, `/properties/machine`, `instance`,
/// `bulkhead`, or a `provider` matching a configured instance to this list is rejected by
/// structural assertions below. Any new capability not in this list MUST be guarded and will fail
/// this test until audited.
const CONTEXT_NEUTRAL_CAPABILITIES: &[&str] = &[
    // Accounts / credentials (host-level or account-level, no compute provider instance)
    names::ACCOUNTS_OBSERVE_V1,
    names::ACCOUNTS_SET_V1,
    names::AWS_LOGIN_V1,
    names::AWS_SESSION_OBSERVE_V1,
    names::GCLOUD_LOGIN_V1,
    // Access observe
    names::ACCESS_OBSERVE_V1,
    // Host artifacts / bases / claims / diagnosis / fleet / proxy / mirror / secrets / updates / vpn
    names::ARTIFACTS_FETCH_V1,
    names::ARTIFACTS_SERVE_V1,
    names::ARTIFACTS_STATUS_V1,
    names::BUNDLE_SYNC_V1,
    names::CLAIMS_ASSERT_V1,
    names::CLAIMS_RETRACT_V1,
    names::DIAGNOSIS_NETWORK_V1,
    names::FLEET_CONVERGE_V1,
    names::GATEWAY_START_V1,
    names::GATEWAY_STATUS_V1,
    names::GATEWAY_STOP_V1,
    names::GATEWAY_UPGRADE_V1,
    names::GITLAB_MIRROR_REFRESH_V1,
    names::HOST_CONTEXTS_OBSERVE_V1,
    names::HOST_SETUP_APPLY_V1,
    names::HOST_SETUP_CHECK_V1,
    names::HOST_UPGRADE_V1,
    names::INGRESS_GRANT_REVOKE_V1,
    names::INGRESS_GRANTS_SWEEP_V1,
    names::INGRESS_OBSERVE_V1,
    names::INGRESS_PERSONAS_OBSERVE_V1,
    names::INGRESS_POLL_V1,
    names::INGRESS_REVOKE_V1,
    names::INGRESS_SHARES_SWEEP_V1,
    names::INGRESS_UNPIN_V1,
    names::MACHINE_BASE_HISTORY_V1,
    names::MACHINE_BASE_SELECT_V1,
    names::MACHINE_BASE_STATUS_V1,
    names::MACHINE_PROXY_INSTALL_V1,
    names::MACHINE_PROXY_POLL_V1,
    names::MACHINE_PROXY_STATUS_V1,
    names::MACHINE_PROXY_UNINSTALL_V1,
    names::MIRROR_SERVE_V1,
    names::NETWORK_VERIFY_V1,
    names::PIPELINES_OBSERVE_V1,
    names::PLAN_APPLY_V1,
    names::POOL_OBSERVE_V1,
    names::POOL_RETURN_V1,
    names::READINESS_CHECK_DAEMON_V1,
    names::RELEASE_QUARANTINE_V1,
    names::SECRETS_BIND_V1,
    names::SECRETS_BINDINGS_OBSERVE_V1,
    names::SECRETS_CHECK_V1,
    names::SECRETS_PROVIDER_DELETE_V1,
    names::SECRETS_PROVIDER_ITEMS_V1,
    names::SECRETS_PROVIDER_UPSERT_V1,
    names::SECRETS_PROVIDERS_OBSERVE_V1,
    names::SECRETS_RUN_V1,
    names::SECRETS_STORE_V1,
    names::SECRETS_SYNC_V1,
    names::SECRETS_TEST_V1,
    names::SECRETS_UNBIND_V1,
    names::TICKETS_RESOLVE_V1,
    names::TICKETS_SNAPSHOTS_OBSERVE_V1,
    names::UPDATES_CHECK_V1,
    names::UPDATES_CLIENT_REGISTER_V1,
    names::UPDATES_CLIENT_RELOAD_V1,
    names::UPDATES_DECISION_SNOOZE_V1,
    "updates.gc.v1",
    // Host VPN capabilities
    "vpn.boat.enrol.v1",
    "vpn.boat.key.v1",
    "vpn.boat.oauth.v1",
    "vpn.boat.prune.v1",
    "vpn.boat.remove.v1",
    "vpn.boat.status.v1",
    "vpn.client.guard.v1",
    "vpn.control.status.v1",
    "vpn.disconnect.v1",
    "vpn.gateway.close-bootstrap.v1",
    "vpn.gateway.down.v1",
    "vpn.gateway.status.v1",
    "vpn.gateway.up.v1",
    "vpn.install.v1",
    "vpn.use.v1",
    "vpn.web.alerts.v1",
    "vpn.web.devices.v1",
    "vpn.web.pair.v1",
    "vpn.web.revoke.v1",
    // Work / ticket orchestration (operates on ticket refs / work plans, not provider instances)
    names::WORK_CONTINUE_V1,
    names::WORK_FINISH_V1,
    names::WORK_PLAN_V1,
    names::WORK_START_V1,
    "work.cleanup.v1",
    "work.cleanup.verify.v1",
    "work.project.approve.v1",
    // Extension & kernel capabilities
    sw_kernel::bundle::UNINSTALL,
    sw_kernel::bundle::START,
    sw_kernel::bundle::STOP,
    sw_kernel::bundle::UPGRADE,
    "kernel.approval.save.v1",
    "kernel.daemon.enroll.v1",
    "kernel.daemon.quarantine.v1",
    "kernel.daemon.revoke.v1",
    "kernel.delegation.grant.v1",
    "kernel.delegation.proxy.v1",
    "kernel.module.drain.v1",
    "module.class.v1",
    "host.notify.v1",
    "machine.readiness.v1",
];

fn mockcloud_factory() -> Factory {
    Factory {
        kind: ProviderKind::new(KIND).expect("kind"),
        schema: SchemaDoc::parse(
            r#"{"type":"object","properties":{"tag":{"type":"string"}},"additionalProperties":false}"#,
        )
        .expect("schema"),
        verbs: [
            Verb::Inventory,
            Verb::Allocate,
            Verb::Delete,
            Verb::Start,
            Verb::Stop,
            Verb::Run,
            Verb::Capture,
            Verb::Restore,
        ]
        .into(),
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|factory, config, _deps| Ok(Instance::new(config.id.clone(), factory))),
    }
}

fn mockcloud_role() -> sw_bundle::Role {
    sw_bundle::Role {
        bundle: BUNDLE_ID.into(),
        version: "1.0.0".into(),
        publisher: "somewhere".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}

#[derive(Default)]
struct CaptureExtras {
    extensions: Mutex<Option<sw_extensions::Extensions>>,
}

impl Extras for CaptureExtras {
    fn command(&self) -> &'static str {
        "swd"
    }

    fn extensions(&self, extensions: &sw_extensions::Extensions) {
        *self.extensions.lock().expect("extensions lock") = Some(extensions.clone());
    }

    fn observe_accounts_at_start(&self) -> bool {
        false
    }

    fn follow_aws_session(&self, _configured: bool) -> bool {
        false
    }

    fn follow_vpn(&self, _configured: bool) -> bool {
        false
    }

    fn follow_mirrors(&self) -> bool {
        false
    }

    fn serve_web_proxy(&self) -> bool {
        false
    }

    fn vpn_family(&self) -> bool {
        false
    }
}

fn sha256(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn make_paths(home: &Path) -> Paths {
    let config_dir = home.join("config");
    let state_dir = home.join("state");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    Paths {
        home: home.to_path_buf(),
        config: config_dir.join("config.toml"),
        state: state_dir.clone(),
        store: state_dir.join("swd.db"),
        socket: state_dir.join("sw-api.sock"),
        control: None,
    }
}

fn install_mockcloud_bundle(bundles_dir: &Path) -> (String, PathBuf) {
    let dir = bundles_dir.join(BUNDLE_ID);
    sw_bundle::serve::write_manifest(&mockcloud_factory(), &mockcloud_role(), &dir)
        .expect("write manifest");
    let script = "#!/usr/bin/env sh\nexit 0\n";
    let executable = dir.join("mockcloud");
    std::fs::write(&executable, script).expect("write executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let exec_sha = sha256(script.as_bytes());
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": "mockcloud",
            "executable_sha256": exec_sha,
            "trust": "trusted",
        })
        .to_string(),
    )
    .expect("install.json");
    (exec_sha, dir)
}

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped layer"),
            Layer::parse(
                "policy.yaml",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-delegation, when: {action: ['kernel.delegation.grant.v1', 'providers.observe.v1']}, effect: allow}\n",
            )
            .expect("user layer"),
        ],
        ceilings: BTreeMap::from([(
            "all".into(),
            Layer::parse(
                "ceiling.yaml",
                "layer: ceiling\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
            )
            .expect("ceiling layer"),
        )]),
        saved: Saved::new(
            "approvals",
            ["*@*", "agent:test/*"]
                .into_iter()
                .map(|principal| SavedPattern {
                    scope: LayerName::User,
                    principal: principal.into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                })
                .collect(),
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
        .expect("digest"),
    }
}

async fn grant_test_delegation(daemon: &sw_core::Daemon, key: &str) -> Delegation {
    let person: Principal = "alice@workstation".parse().expect("person");
    let expires = "2099-01-01T00:00:00Z"
        .parse::<jiff::Timestamp>()
        .expect("ts");
    let intent = Intent {
        principal: person.clone(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("key"),
        capability: CapabilityName::new(sw_kernel::delegation::GRANT).expect("capability"),
        arguments: json!({
            "run": "agent:test/run-1",
            "ceiling": "all",
            "expires": expires.to_string(),
        }),
        expires: None,
        preconditions: Vec::new(),
        context: ContextId::default(),
    };
    let op_id = match daemon
        .submit(intent)
        .await
        .expect("submit delegation grant")
    {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        Submitted::Asked { operation, .. } => {
            daemon
                .deliver(
                    operation,
                    sw_kernel::OperationIntent::Answer {
                        key: IntentKey::new(format!("ans-{key}")).expect("answer key"),
                        reply: Some(sw_kernel::Reply::Once),
                        code: None,
                    },
                    person,
                )
                .await
                .expect("answer delegation ask");
            operation
        }
        other => panic!("delegation grant {key} was not accepted: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op_id).await.expect("operation read")
            && let Some(&granted_by) = read.record.decisions.first()
            && let Ok(grant) = daemon.grant(granted_by).await
            && grant.at.holds()
        {
            return grant.delegation;
        }
        assert!(
            changes.changed().await.is_ok(),
            "daemon feed closed before delegation grant {op_id} held"
        );
    }
}

fn set_json_pointer(root: &mut Value, pointer: &str, val: Value) {
    let parts: Vec<&str> = pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return;
    }
    let mut cur = root;
    for part in &parts[..parts.len() - 1] {
        if !cur.is_object() {
            *cur = json!({});
        }
        let obj = cur.as_object_mut().expect("object");
        cur = obj.entry((*part).to_owned()).or_insert_with(|| json!({}));
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.insert((*parts.last().expect("last")).to_owned(), val);
    }
}

fn cross_context_arguments_for(
    decl: &CapabilityDecl,
    target_instance: &str,
    target_ctx: &str,
    target_pool: &str,
) -> Value {
    let mut args = json!({});
    let schema = decl.input.value();
    if matches!(
        decl.name.as_str(),
        names::ACCESS_GRANT_V1 | names::ACCESS_REVOKE_V1
    ) {
        set_json_pointer(
            &mut args,
            "/principal",
            json!(format!(
                "bundle:{BUNDLE_ID}@{}#ctx:{target_ctx}",
                "a".repeat(64)
            )),
        );
        return args;
    }
    if decl.name.as_str() == names::PLACEMENT_PLAN_V1 {
        return json!({
            "memory_mib": 1024,
            "providers": [target_instance],
        });
    }
    if let Some(ptr) = &decl.instance {
        set_json_pointer(&mut args, ptr, json!(target_instance));
    }
    if schema.pointer("/properties/instance").is_some() {
        set_json_pointer(&mut args, "/instance", json!(target_instance));
    }
    if schema.pointer("/properties/pool").is_some() {
        set_json_pointer(&mut args, "/pool", json!(target_pool));
    }
    if let Some(qb) = &decl.bulkhead {
        let val = if qb.pointer == "/instance" {
            json!(target_instance)
        } else {
            json!(format!("{target_instance}/box"))
        };
        set_json_pointer(&mut args, &qb.pointer, val);
    }
    if schema.pointer("/properties/machine").is_some()
        && decl
            .bulkhead
            .as_ref()
            .is_none_or(|qb| qb.pointer != "/machine")
    {
        set_json_pointer(
            &mut args,
            "/machine",
            json!(format!("{target_instance}/box")),
        );
    }
    args
}

async fn assert_boundary_refused(
    decl: &CapabilityDecl,
    context: &ContextId,
    delegation: Option<&Delegation>,
    arguments: &Value,
    daemon_id: &DaemonIdentity,
    label: &str,
) {
    let now = SystemClock.now();
    let op_id = OperationId::from_parts(now, 9001);
    let fence: Fence = serde_json::from_value(json!(1)).expect("fence");
    let attempt = Attempt {
        operation: op_id,
        restart: RestartCount::default(),
        fence,
    };
    let key = IntentKey::new("exhaustiveness-check").expect("intent key");
    let make_call = || EffectCall {
        attempt: &attempt,
        daemon: daemon_id,
        capability: &decl.name,
        arguments,
        provider: &decl.provider,
        fences: &[],
        children: &[],
        key: &key,
        accepted: now,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation,
        context,
    };

    match &decl.effect {
        Effect::RepeatableRead(exec)
        | Effect::IdempotentWrite(exec)
        | Effect::NonReplayable(exec) => {
            let exec_err = exec.execute(make_call()).await.expect_err(label);
            assert_eq!(
                exec_err.reason.as_str(),
                BOUNDARY_REASON,
                "{} execute ({label}): expected {BOUNDARY_REASON}, got {exec_err:?}",
                decl.name
            );
            let interact_err = exec.interact(make_call(), None).await.expect_err(label);
            assert_eq!(
                interact_err.reason.as_str(),
                BOUNDARY_REASON,
                "{} interact ({label}): expected {BOUNDARY_REASON}, got {interact_err:?}",
                decl.name
            );
        }
        Effect::ReconcilableWrite(rec) => {
            let exec_err = rec.execute(make_call()).await.expect_err(label);
            assert_eq!(
                exec_err.reason.as_str(),
                BOUNDARY_REASON,
                "{} execute ({label}): expected {BOUNDARY_REASON}, got {exec_err:?}",
                decl.name
            );
            let interact_err = rec.interact(make_call(), None).await.expect_err(label);
            assert_eq!(
                interact_err.reason.as_str(),
                BOUNDARY_REASON,
                "{} interact ({label}): expected {BOUNDARY_REASON}, got {interact_err:?}",
                decl.name
            );
            let rec_err = rec.reconcile(make_call()).await.expect_err(label);
            assert_eq!(
                rec_err.reason.as_str(),
                BOUNDARY_REASON,
                "{} reconcile ({label}): expected {BOUNDARY_REASON}, got {rec_err:?}",
                decl.name
            );
        }
    };
}

fn assert_plan_output_scoped(
    output: &serde_json::Map<String, Value>,
    forbidden: &[&str],
    label: &str,
) {
    let is_forbidden = |v: &Value| {
        v.get("instance")
            .and_then(Value::as_str)
            .is_some_and(|inst| forbidden.contains(&inst))
    };
    if let Some(sel) = output.get("selected") {
        assert!(!is_forbidden(sel), "{label}: selected leaked {sel:?}");
    }
    if let Some(apply) = output.get("apply") {
        assert!(!is_forbidden(apply), "{label}: apply leaked {apply:?}");
    }
    if let Some(Value::Array(judged)) = output.get("judged") {
        assert!(
            !judged.iter().any(is_forbidden),
            "{label}: judged leaked {judged:?}"
        );
    }
    if let Some(Value::Object(plan)) = output.get("plan") {
        if let Some(sel) = plan.get("selected") {
            assert!(!is_forbidden(sel), "{label}: plan.selected leaked {sel:?}");
        }
        if let Some(apply) = plan.get("apply") {
            assert!(!is_forbidden(apply), "{label}: plan.apply leaked {apply:?}");
        }
        if let Some(pm) = plan.get("pool_member") {
            assert!(!is_forbidden(pm), "{label}: plan.pool_member leaked {pm:?}");
        }
        for key in ["candidates", "read"] {
            if let Some(Value::Array(rows)) = plan.get(key) {
                assert!(
                    !rows.iter().any(is_forbidden),
                    "{label}: plan.{key} leaked {rows:?}"
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_capability_and_fast_read_enforces_context_boundary_or_is_audited_neutral()
{
    let home = tempfile::Builder::new()
        .prefix("sw-ctx-exhaust-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let paths = make_paths(home.path());
    let config_dir = paths.config.parent().expect("config dir");
    let bundles_dir = config_dir.join("bundles");
    std::fs::create_dir_all(&bundles_dir).expect("bundles dir");
    install_mockcloud_bundle(&bundles_dir);
    std::fs::write(
        config_dir.join(swd::pools::FILE),
        "pools:\n  - {name: personal-pool, instance: mockcloud-personal, source: mockcloud-personal/seed, size: 1}\n  - {name: work-pool, instance: mockcloud-work, source: mockcloud-work/seed, size: 1}\n",
    )
    .expect("write pools.yaml");

    let mut config = Config::default();
    config.instances.push(InstanceSpec {
        id: "mockcloud-personal".into(),
        kind: KIND.into(),
        configuration: json!({"tag": "personal"}),
        placement: Default::default(),
    });
    config.instances.push(InstanceSpec {
        id: "mockcloud-work".into(),
        kind: KIND.into(),
        configuration: json!({"tag": "work"}),
        placement: Default::default(),
    });
    config.contexts.insert(
        "personal".into(),
        ContextConfig {
            providers: vec!["mockcloud-personal".into()],
            ..ContextConfig::default()
        },
    );
    config.contexts.insert(
        "work".into(),
        ContextConfig {
            providers: vec!["mockcloud-work".into()],
            ..ContextConfig::default()
        },
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let extras = CaptureExtras::default();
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
    .expect("compose_offline");

    let Started { daemon, thread, .. } = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: policy(),
            kernel: KernelConfig {
                bundles: composed.composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composed.composition.registry, "ctx-exhaust-test")
                        .expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(77)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("driver open");

    let delegation = grant_test_delegation(&daemon, "exhaust-delegation").await;
    let default_ctx = ContextId::default();
    let work: ContextId = "work".parse().expect("work");
    let daemon_id = DaemonIdentity::alone(daemon.info().id);
    let configured_instances: BTreeSet<&str> =
        config.instances.iter().map(|s| s.id.as_str()).collect();
    let neutral_set: BTreeSet<&str> = CONTEXT_NEUTRAL_CAPABILITIES.iter().copied().collect();

    // 1. Inspect the `registry` View and ensure every View row matches a registered capability
    //    or kernel built-in intent.
    let cap_view = daemon
        .view(ViewRequest {
            view: "registry".into(),
            budget: sw_kernel::Budget {
                rows: None,
                bytes: None,
            },
            ..Default::default()
        })
        .await
        .expect("registry view");
    let registered_names: BTreeSet<String> = composed
        .composition
        .registry
        .decls()
        .map(|d| d.name.as_str().to_owned())
        .collect();
    assert!(!registered_names.is_empty(), "registry must not be empty");
    for row in &cap_view.rows {
        let Some(cap) = row["capability"].as_str() else {
            continue;
        };
        if cap.starts_with("kernel.operation.")
            || cap.starts_with("kernel.delegation.")
            || cap.starts_with("kernel.approval.")
            || cap.starts_with("kernel.daemon.")
            || cap.starts_with("kernel.resource.")
        {
            continue;
        }
        assert!(
            registered_names.contains(cap),
            "registry View lists {cap}, which is missing from composition.registry.decls()"
        );
    }

    // 2. Exhaustively audit EVERY registered capability in composition.registry.decls().
    let mut guarded_checked = Vec::new();
    let mut neutral_seen = BTreeSet::new();
    let mut audit_errors = Vec::new();
    for decl in composed.composition.registry.decls() {
        let name = decl.name.as_str();
        let schema = decl.input.value();
        let has_instance_arg = schema.pointer("/properties/instance").is_some();
        let has_machine_arg = schema.pointer("/properties/machine").is_some();
        let has_pool_arg = schema.pointer("/properties/pool").is_some();
        let has_provider_binding = configured_instances.contains(decl.provider.as_str());
        let is_grant_verb = matches!(name, names::ACCESS_GRANT_V1 | names::ACCESS_REVOKE_V1);
        let is_providers_observe = name == names::PROVIDERS_OBSERVE_V1;
        let is_placement_plan = name == names::PLACEMENT_PLAN_V1;
        let requires_guard = has_instance_arg
            || has_machine_arg
            || has_pool_arg
            || decl.instance.is_some()
            || decl.bulkhead.is_some()
            || has_provider_binding
            || is_grant_verb
            || is_providers_observe
            || is_placement_plan;

        if requires_guard {
            if neutral_set.contains(name) {
                audit_errors.push(format!(
                    "guarded capability {name} (instance_arg={has_instance_arg}, machine_arg={has_machine_arg}, pool_arg={has_pool_arg}, instance={:?}, bulkhead={:?}, provider={:?}) MUST NOT appear in CONTEXT_NEUTRAL_CAPABILITIES",
                    decl.instance,
                    decl.bulkhead.as_ref().map(|b| &b.pointer),
                    decl.provider
                ));
                continue;
            }
            if is_providers_observe {
                // `providers.observe.v1` scopes live probes & filters output rows by context.
                let now = SystemClock.now();
                let op_id = OperationId::from_parts(now, 9002);
                let fence: Fence = serde_json::from_value(json!(1)).expect("fence");
                let attempt = Attempt {
                    operation: op_id,
                    restart: RestartCount::default(),
                    fence,
                };
                let key = IntentKey::new("exhaust-providers-work").expect("key");
                let args = json!({});
                let make_call = || EffectCall {
                    attempt: &attempt,
                    daemon: &daemon_id,
                    capability: &decl.name,
                    arguments: &args,
                    provider: &decl.provider,
                    fences: &[],
                    children: &[],
                    key: &key,
                    accepted: now,
                    leases: &[],
                    steps: &[],
                    missing: &[],
                    delegation: None,
                    context: &work,
                };
                let Effect::RepeatableRead(exec) = &decl.effect else {
                    panic!(
                        "unexpected effect class for providers.observe.v1: {:?}",
                        decl.effect
                    );
                };
                for (mode, receipt) in [
                    (
                        "execute",
                        exec.execute(make_call())
                            .await
                            .expect("providers.observe execute"),
                    ),
                    (
                        "interact",
                        match exec
                            .interact(make_call(), None)
                            .await
                            .expect("providers.observe interact")
                        {
                            Interacted::Done(r) => r,
                            other => panic!("unexpected interact outcome: {other:?}"),
                        },
                    ),
                ] {
                    let rows = receipt
                        .output
                        .get("providers")
                        .and_then(Value::as_array)
                        .expect("providers array");
                    assert!(
                        rows.iter().all(|row| {
                            row.get("instance").and_then(Value::as_str) == Some("mockcloud-work")
                        }),
                        "providers.observe.v1 {mode} in work leaked non-work instances: {rows:?}"
                    );
                }
                guarded_checked.push(name.to_owned());
                continue;
            }

            let work_args = cross_context_arguments_for(
                decl,
                "mockcloud-personal",
                "personal",
                "personal-pool",
            );
            assert_boundary_refused(
                decl,
                &work,
                None,
                &work_args,
                &daemon_id,
                "work caller targeting personal instance",
            )
            .await;

            let deleg_args =
                cross_context_arguments_for(decl, "mockcloud-work", "work", "work-pool");
            assert_boundary_refused(
                decl,
                &default_ctx,
                Some(&delegation),
                &deleg_args,
                &daemon_id,
                "delegated default caller targeting work instance",
            )
            .await;

            if is_placement_plan {
                let now = SystemClock.now();
                let op_id = OperationId::from_parts(now, 9003);
                let fence: Fence = serde_json::from_value(json!(1)).expect("fence");
                let attempt = Attempt {
                    operation: op_id,
                    restart: RestartCount::default(),
                    fence,
                };
                let key = IntentKey::new("exhaust-plan-scope").expect("key");
                let Effect::RepeatableRead(exec) = &decl.effect else {
                    panic!(
                        "unexpected effect class for placement.plan.v1: {:?}",
                        decl.effect
                    );
                };
                for (caller_ctx, caller_deleg, req_args, forbidden, label) in [
                    (
                        &work,
                        None,
                        json!({"memory_mib": 1024}),
                        vec!["mockcloud-personal"],
                        "work unconstrained placement.plan.v1",
                    ),
                    (
                        &work,
                        None,
                        json!({"memory_mib": 1024, "providers": ["mockcloud"]}),
                        vec!["mockcloud-personal"],
                        "work kind-filtered placement.plan.v1",
                    ),
                    (
                        &default_ctx,
                        Some(&delegation),
                        json!({"memory_mib": 1024}),
                        vec!["mockcloud-personal", "mockcloud-work"],
                        "delegated default unconstrained placement.plan.v1",
                    ),
                ] {
                    let make_call = || EffectCall {
                        attempt: &attempt,
                        daemon: &daemon_id,
                        capability: &decl.name,
                        arguments: &req_args,
                        provider: &decl.provider,
                        fences: &[],
                        children: &[],
                        key: &key,
                        accepted: now,
                        leases: &[],
                        steps: &[],
                        missing: &[],
                        delegation: caller_deleg,
                        context: caller_ctx,
                    };
                    let exec_receipt = exec.execute(make_call()).await.expect(label);
                    assert_plan_output_scoped(&exec_receipt.output, &forbidden, label);
                    let interact_receipt =
                        match exec.interact(make_call(), None).await.expect(label) {
                            Interacted::Done(r) => r,
                            other => panic!("{label}: unexpected interact outcome: {other:?}"),
                        };
                    assert_plan_output_scoped(&interact_receipt.output, &forbidden, label);
                }
            }
            guarded_checked.push(name.to_owned());
        } else {
            if !neutral_set.contains(name) {
                audit_errors.push(format!(
                    "unguarded capability {name} (provider={:?}) is NOT in CONTEXT_NEUTRAL_CAPABILITIES",
                    decl.provider
                ));
            }
            neutral_seen.insert(name.to_owned());
        }
    }
    assert!(
        audit_errors.is_empty(),
        "capability audit mismatches:\n{}",
        audit_errors.join("\n")
    );

    for required in [
        names::MACHINE_CREATE_V1,
        names::MACHINE_START_V1,
        names::MACHINE_STOP_V1,
        names::MACHINE_DELETE_V1,
        names::MACHINE_FORK_V1,
        names::MACHINE_CHECKPOINT_V1,
        names::MACHINE_REVERT_V1,
        names::POOL_BORROW_V1,
        names::PLACEMENT_PLAN_V1,
    ] {
        assert!(
            guarded_checked.iter().any(|c| c == required),
            "expected conditional/guarded capability {required} to be registered and verified; checked={guarded_checked:?}"
        );
    }

    // 3. Exhaustively test ALL FastReads routes (`sw_family_workspace::FAST_READS`:
    //    `read`, `search`, `list`, `outline`, `capsule`).
    let fast = composed.fast.as_ref().expect("fast reads registered");
    let mut fast_checked = BTreeSet::new();
    for cap in registered_names
        .iter()
        .map(String::as_str)
        .chain(sw_family_workspace::FAST_READS.iter().copied())
    {
        if !fast.serves(cap) || !fast_checked.insert(cap.to_owned()) {
            continue;
        }
        let work_err = fast
            .call_in_context(
                &work,
                None,
                FastCall {
                    capability: CapabilityName::new(cap).expect("cap"),
                    arguments: json!({"machine": "mockcloud-personal/box"}),
                    daemon: daemon_id.clone(),
                    now: SystemClock.now(),
                },
            )
            .await
            .expect_err("work fast-read targeting personal must fail");
        assert_eq!(work_err.reason.as_str(), BOUNDARY_REASON, "{work_err:?}");

        let deleg_err = fast
            .call_in_context(
                &default_ctx,
                Some(&delegation),
                FastCall {
                    capability: CapabilityName::new(cap).expect("cap"),
                    arguments: json!({"machine": "mockcloud-work/box"}),
                    daemon: daemon_id.clone(),
                    now: SystemClock.now(),
                },
            )
            .await
            .expect_err("delegated default fast-read targeting work must fail");
        assert_eq!(deleg_err.reason.as_str(), BOUNDARY_REASON, "{deleg_err:?}");
    }
    let expected_fast: BTreeSet<String> = sw_family_workspace::FAST_READS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(
        fast_checked, expected_fast,
        "expected full sw_family_workspace::FAST_READS ({expected_fast:?}), got {fast_checked:?}"
    );

    daemon.stop();
    let _ = thread.join();
}
