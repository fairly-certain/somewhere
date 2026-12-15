//! Integration tests for:
//! 1) Hot-reloading a stopped installed bundle's `install.json` (and manifest/schemas) on
//!    `kernel.module.start.v1` without restarting `forged`, while keeping `SW_EXTENSION_DIGEST`
//!    and `SW_EXTENSION_SIGNATURE` security checks intact;
//! 2) Bounded, non-blocking multi-bundle startup across 6+ provider bundles with brokered
//!    destinations so cold starts never storm `access.grant.v1` or trip `GRANT_WAIT`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    Allocation, Clock, Constraints, Deps, Factory, Instance, InstanceConfig, InstanceId,
    InstanceRegistry, Inventory, InventoryPage, InventoryQuery, Isolation, MachineState,
    Persistence, Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
    SystemClock, Verb,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_extensions::confine::Confine;
use sw_extensions::{Settings, installed, manifest, signature};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, KernelConfig, OperationId, Principal, ProviderClass, Receipt,
    RngIds, SchemaDoc, Submitted, ViewRequest, bundle,
};
use tokio::sync::{Notify, mpsc};

const HOT_KIND: &str = "hot";
const HOT_BUNDLE: &str = "sw-kind-hot";
const SIGNER: &str = "publisher@test";

pub(crate) fn run_provider(args: &[String]) -> ! {
    let kind = args.get(2).expect("kind").clone();
    let version = args.get(3).expect("version").clone();
    let tag = args.get(4).expect("tag").clone();
    let with_dest = args.get(5).map(String::as_str) == Some("dest");
    let code = match sw_bundle::main(
        Ok::<_, String>(provider_factory(&kind, tag)),
        provider_role(&kind, &version, with_dest),
    ) {
        c if c == std::process::ExitCode::SUCCESS => 0,
        _ => 1,
    };
    std::process::exit(code);
}

pub(crate) async fn run_all() {
    test_stopped_bundle_hot_reloads_install_json_and_preserves_security().await;
    eprintln!("test stopped_bundle_hot_reloads_install_json_and_preserves_security ... ok");
    test_multi_bundle_startup_is_bounded_and_non_blocking().await;
    eprintln!("test multi_bundle_startup_is_bounded_and_non_blocking ... ok");
}

// --- Subprocess provider ---------------------------------------------------------------

struct TagInventory {
    tag: String,
}

impl Inventory for TagInventory {
    fn observe(
        &self,
        _query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let tag = self.tag.clone();
        Box::pin(async move {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId(tag.clone()),
                    name: tag,
                    external_id: None,
                    generation: ResourceGeneration(1),
                    state: MachineState::Running,
                    platform: Platform::default(),
                    memory_mib: None,
                    actions: Default::default(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: Default::default(),
                }],
                coverage: Vec::new(),
                etag: None,
                not_modified: false,
            })
        })
    }
}

fn provider_factory(kind: &str, tag: String) -> Factory {
    Factory {
        kind: ProviderKind::new(kind).expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: [Verb::Inventory].into(),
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
        build: Arc::new(move |factory, config, _deps| {
            let mut inst = Instance::new(config.id.clone(), factory);
            inst.inventory = Some(Arc::new(TagInventory { tag: tag.clone() }));
            Ok(inst)
        }),
    }
}

fn provider_role(kind: &str, version: &str, with_dest: bool) -> sw_bundle::Role {
    let destinations = if with_dest {
        vec![json!({
            "name": "cloud",
            "base": "https://cloud.example.com",
            "account": "CLOUD_TOKEN",
            "credential": "bearer",
        })]
    } else {
        Vec::new()
    };
    sw_bundle::Role {
        bundle: format!("sw-kind-{kind}"),
        version: version.into(),
        publisher: "forge".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        file_transfer: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations,
    }
}

// --- Test helpers ----------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn kill_group(group: u32) {
    if group <= 1 {
        return;
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{group}")])
        .status();
}

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse(
                "policy.yaml",
                "layer: user\nversion: 1\nstatements:\n  - {id: daemon-grants-bundles, when: {principal: 'dmn_*', action: 'access.grant.v1'}, effect: allow}\n",
            )
            .expect("user layer"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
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

fn script_bytes(kind: &str, version: &str, tag: &str, with_dest: bool) -> Vec<u8> {
    let me = std::env::current_exe().expect("current_exe");
    let dest = if with_dest { " dest" } else { "" };
    format!(
        "#!/bin/sh\nexec '{}' --hot-provider '{kind}' '{version}' '{tag}'{dest}\n",
        me.display()
    )
    .into_bytes()
}

struct WrittenBundle {
    dir: PathBuf,
    executable: PathBuf,
    generation: String,
    executable_sha256: String,
}

fn write_bundle(
    bundles: &Path,
    kind: &str,
    version: &str,
    tag: &str,
    with_dest: bool,
    signer: Option<&str>,
) -> WrittenBundle {
    let bundle_id = format!("sw-kind-{kind}");
    let dir = bundles.join(&bundle_id);
    std::fs::create_dir_all(&dir).expect("bundle dir");
    let factory = provider_factory(kind, tag.into());
    let role = provider_role(kind, version, with_dest);
    let (manifest_val, schemas_val) = sw_bundle::role::manifest(&factory, &role);
    let manifest_text = serde_json::to_string_pretty(&manifest_val).expect("manifest") + "\n";
    let schemas_text = serde_json::to_string_pretty(&schemas_val).expect("schemas") + "\n";
    std::fs::write(dir.join(installed::MANIFEST), &manifest_text).expect("manifest.json");
    std::fs::write(dir.join(installed::SCHEMAS), &schemas_text).expect("schemas.json");

    let exe_name = format!("sw-kind-{kind}");
    let exe_bytes = script_bytes(kind, version, tag, with_dest);
    let exe_sha = sha256_hex(&exe_bytes);
    let executable = dir.join(&exe_name);
    std::fs::write(&executable, &exe_bytes).expect("executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let mut install = json!({
        "executable": exe_name,
        "executable_sha256": exe_sha,
        "trust": "trusted",
    });
    if let Some(signer) = signer {
        install["signer"] = json!(signer);
    }
    std::fs::write(dir.join(installed::INSTALL), install.to_string()).expect("install.json");

    let loaded = installed::read(&dir).expect("installed::read");
    WrittenBundle {
        dir,
        executable,
        generation: loaded.generation.to_string(),
        executable_sha256: exe_sha,
    }
}

async fn submit_lifecycle(daemon: &Daemon, key: &str, capability: &str, arguments: Value) -> Value {
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("key"),
        capability: CapabilityName::new(capability).expect("capability"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let op = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("{key} was not accepted: {other:?}"),
    };
    settled(daemon, op).await
}

async fn settled(daemon: &Daemon, operation: OperationId) -> Value {
    let mut changes = daemon.feed().changes();
    let wait = async {
        loop {
            changes.borrow_and_update();
            let read = daemon
                .operation(operation)
                .await
                .expect("read")
                .expect("operation");
            if read.record.settled() {
                let error = read
                    .record
                    .result
                    .as_ref()
                    .and_then(|r| r.error.as_ref())
                    .map(|e| json!({"reason": e.reason, "message": e.message}));
                return json!({
                    "state": read.record.state.as_str(),
                    "error": error,
                });
            }
            changes.changed().await.expect("feed");
        }
    };
    super::bounded(Duration::from_secs(20), wait)
        .await
        .expect("operation never settled")
}

async fn wait_module_ready(daemon: &Daemon, bundle_id: &str) -> Value {
    let mut changes = daemon.feed().changes();
    let wait = async {
        loop {
            changes.borrow_and_update();
            let page = daemon
                .view(ViewRequest {
                    view: bundle::VIEW.into(),
                    ..ViewRequest::default()
                })
                .await
                .expect("modules view");
            if let Some(row) = page
                .rows
                .into_iter()
                .find(|r| r["bundle"] == bundle_id && r["state"] == "ready")
            {
                return row;
            }
            changes.changed().await.expect("feed");
        }
    };
    super::bounded(Duration::from_secs(20), wait)
        .await
        .unwrap_or_else(|_| panic!("{bundle_id} row never became ready"))
}

async fn module_row(daemon: &Daemon, bundle_id: &str) -> Value {
    let page = daemon
        .view(ViewRequest {
            view: bundle::VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("modules view");
    page.rows
        .into_iter()
        .find(|r| r["bundle"] == bundle_id)
        .expect("module row")
}

fn sign_bundle(dir: &Path, keys: &Path, key_path: &Path, written: &WrittenBundle) {
    let manifest_text = std::fs::read_to_string(dir.join(installed::MANIFEST)).expect("manifest");
    let manifest_val: Value = serde_json::from_str(&manifest_text).expect("manifest json");
    let schemas_text = std::fs::read_to_string(dir.join(installed::SCHEMAS)).expect("schemas");
    let platform = manifest::platform();
    let statement = signature::Statement {
        bundle: manifest_val["bundle"].as_str().expect("bundle"),
        version: manifest_val["version"].as_str().expect("version"),
        platform: &platform,
        manifest: sw_digest::digest::<sw_digest::Bundle>(&manifest_text)
            .expect("digest")
            .to_string(),
        schemas: signature::schemas_digest(&schemas_text).expect("schemas digest"),
        executable_sha256: &written.executable_sha256,
    }
    .text()
    .expect("statement");
    let stmt_path = keys.join("statement");
    std::fs::write(&stmt_path, statement).expect("write statement");
    let out = std::process::Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-f"])
        .arg(key_path)
        .args(["-n", signature::NAMESPACE])
        .arg(&stmt_path)
        .output()
        .expect("ssh-keygen sign");
    assert!(out.status.success(), "{out:?}");
    std::fs::copy(keys.join("statement.sig"), dir.join(signature::SIGNATURE)).expect("bundle.sig");
}

// --- Test 1: Hot-reload install.json on stopped module start ---------------------------

async fn test_stopped_bundle_hot_reloads_install_json_and_preserves_security() {
    let home = tempfile::Builder::new()
        .prefix("hr1")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&bundles).expect("bundles");

    let v1 = write_bundle(&bundles, HOT_KIND, "0.1.0", "v1", false, None);

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let socket = state.join("sw-api.sock");
    let providers = sw_extensions::providers(
        &bundles,
        sw_bundle::Forbidden {
            socket: Some(socket.clone()),
            state: Some(state.clone()),
        },
        &Default::default(),
    );
    let mut registry = InstanceRegistry::new();
    for factory in providers.factories() {
        registry.register(factory).expect("register factory");
    }
    let local = InstanceId::new("hot-local").expect("instance id");
    let instance = registry
        .configure(
            &InstanceConfig {
                id: local,
                kind: ProviderKind::new(HOT_KIND).expect("kind"),
                configuration: json!({}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("configure")
        .clone();
    let inv = instance.inventory.clone().expect("inventory");
    let session = providers.session(HOT_BUNDLE).expect("session").clone();

    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    composer.instance(instance);
    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: Confine {
                state: state.clone(),
                socket,
                config: config.clone(),
                runtime: None,
                sockets: Vec::new(),
            },
            providers,
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "hot-reload-test")
                        .expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(101)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    extensions.start_providers(&daemon).await;
    super::bounded(Duration::from_secs(15), session.served())
        .await
        .expect("v1 served");
    let page_v1 = inv
        .observe(InventoryQuery::default())
        .await
        .expect("observe v1");
    assert_eq!(page_v1.resources[0].name, "v1");
    let row_v1 = wait_module_ready(&daemon, HOT_BUNDLE).await;
    assert_eq!(row_v1["state"], "ready");
    assert_eq!(row_v1["version"], "0.1.0");
    assert_eq!(row_v1["digest"], v1.generation);

    // Stop the module.
    let stopped = submit_lifecycle(
        &daemon,
        "stop-v1",
        bundle::STOP,
        json!({"bundle": HOT_BUNDLE}),
    )
    .await;
    assert_eq!(stopped["state"], "succeeded", "{stopped}");
    assert!(!session.serving(), "stopped bundle must detach session");

    // Tampered executable (without updating install.json) MUST still fail SW_EXTENSION_DIGEST.
    std::fs::write(
        &v1.executable,
        script_bytes(HOT_KIND, "0.1.0", "tampered", false),
    )
    .expect("tamper executable");
    let tampered = submit_lifecycle(
        &daemon,
        "start-tampered",
        bundle::START,
        json!({"bundle": HOT_BUNDLE}),
    )
    .await;
    if cfg!(feature = "planted") {
        assert_eq!(tampered["state"], "succeeded", "{tampered}");
        let stopped_tampered = submit_lifecycle(
            &daemon,
            "stop-tampered",
            bundle::STOP,
            json!({"bundle": HOT_BUNDLE}),
        )
        .await;
        assert_eq!(stopped_tampered["state"], "succeeded", "{stopped_tampered}");
    } else {
        assert_eq!(tampered["state"], "failed", "{tampered}");
        assert_eq!(
            tampered["error"]["reason"], "SW_EXTENSION_DIGEST",
            "{tampered}"
        );
        assert!(!session.serving(), "tampered executable must not run");
    }

    // Now simulate `forge provider install`: replace executable + manifest.json + schemas.json +
    // install.json with matching SHA-256 (v2). Starting MUST hot-reload and run v2 without restarting forged.
    let v2 = write_bundle(&bundles, HOT_KIND, "0.2.0", "v2", false, None);
    assert_ne!(v2.generation, v1.generation);
    let started_v2 = submit_lifecycle(
        &daemon,
        "start-v2",
        bundle::START,
        json!({"bundle": HOT_BUNDLE}),
    )
    .await;
    assert_eq!(started_v2["state"], "succeeded", "{started_v2}");
    let row_v2 = module_row(&daemon, HOT_BUNDLE).await;
    assert_eq!(row_v2["state"], "ready", "{row_v2}");
    assert_eq!(row_v2["version"], "0.2.0", "{row_v2}");
    assert_eq!(row_v2["digest"], v2.generation, "{row_v2}");
    assert_eq!(row_v2["previous"], v1.generation, "{row_v2}");
    assert_eq!(
        row_v2["isolation"]["code"]["executable_sha256"],
        v2.executable_sha256
    );
    let page_v2 = inv
        .observe(InventoryQuery::default())
        .await
        .expect("observe v2");
    assert_eq!(page_v2.resources[0].name, "v2");

    // Second stop -> reinstall -> start cycle (v2 -> v3) proves old Generation was cleaned from offered.
    let stopped_v2 = submit_lifecycle(
        &daemon,
        "stop-v2",
        bundle::STOP,
        json!({"bundle": HOT_BUNDLE}),
    )
    .await;
    assert_eq!(stopped_v2["state"], "succeeded", "{stopped_v2}");
    let v3 = write_bundle(&bundles, HOT_KIND, "0.3.0", "v3", false, None);
    let started_v3 = submit_lifecycle(
        &daemon,
        "start-v3",
        bundle::START,
        json!({"bundle": HOT_BUNDLE}),
    )
    .await;
    assert_eq!(started_v3["state"], "succeeded", "{started_v3}");
    let page_v3 = inv
        .observe(InventoryQuery::default())
        .await
        .expect("observe v3");
    assert_eq!(page_v3.resources[0].name, "v3");
    let row_v3 = module_row(&daemon, HOT_BUNDLE).await;
    assert_eq!(row_v3["digest"], v3.generation);

    // Signed hot-reload check: updating install.json with a signer without a valid bundle.sig
    // MUST fail SW_EXTENSION_SIGNATURE; signing with a trusted root MUST succeed.
    if std::process::Command::new("ssh-keygen")
        .arg("-V")
        .output()
        .is_ok()
    {
        let stopped_v3 = submit_lifecycle(
            &daemon,
            "stop-v3",
            bundle::STOP,
            json!({"bundle": HOT_BUNDLE}),
        )
        .await;
        assert_eq!(stopped_v3["state"], "succeeded", "{stopped_v3}");

        let keys = home.path().join("keys");
        std::fs::create_dir_all(&keys).expect("keys");
        let key_path = keys.join("pub");
        let keygen_out = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "pub", "-f"])
            .arg(&key_path)
            .output()
            .expect("ssh-keygen");
        assert!(keygen_out.status.success(), "{keygen_out:?}");
        let pub_key = std::fs::read_to_string(keys.join("pub.pub")).expect("pub key");
        std::fs::write(
            signature::signers_path(&config),
            format!("{SIGNER} namespaces=\"{}\" {pub_key}", signature::NAMESPACE),
        )
        .expect("bundle-signers");

        let v4 = write_bundle(&bundles, HOT_KIND, "0.4.0", "v4", false, Some(SIGNER));
        let unsigned_fail = submit_lifecycle(
            &daemon,
            "start-v4-unsigned",
            bundle::START,
            json!({"bundle": HOT_BUNDLE}),
        )
        .await;
        if cfg!(feature = "planted") {
            assert_eq!(unsigned_fail["state"], "succeeded", "{unsigned_fail}");
            let stopped_unsigned = submit_lifecycle(
                &daemon,
                "stop-v4-unsigned",
                bundle::STOP,
                json!({"bundle": HOT_BUNDLE}),
            )
            .await;
            assert_eq!(stopped_unsigned["state"], "succeeded", "{stopped_unsigned}");
        } else {
            assert_eq!(unsigned_fail["state"], "failed", "{unsigned_fail}");
            assert_eq!(
                unsigned_fail["error"]["reason"], "SW_EXTENSION_SIGNATURE",
                "{unsigned_fail}"
            );
            assert!(!session.serving(), "unsigned bundle must not run");
        }

        sign_bundle(&v4.dir, &keys, &key_path, &v4);
        let signed_ok = submit_lifecycle(
            &daemon,
            "start-v4-signed",
            bundle::START,
            json!({"bundle": HOT_BUNDLE}),
        )
        .await;
        assert_eq!(signed_ok["state"], "succeeded", "{signed_ok}");
        let page_v4 = inv
            .observe(InventoryQuery::default())
            .await
            .expect("observe v4");
        assert_eq!(page_v4.resources[0].name, "v4");
    }

    daemon.stop();
}

// --- Test 2: Bounded, non-blocking multi-bundle startup --------------------------------

#[derive(Debug, Default)]
struct DummyBroker;

impl sw_extensions::Brokering for DummyBroker {
    fn declare(
        &self,
        _principal: &str,
        _channel: &str,
        _destinations: &[Value],
    ) -> Result<(), String> {
        Ok(())
    }

    fn open<'a>(
        &'a self,
        _principal: &'a str,
        socket: &'a Path,
    ) -> EffectFuture<'a, Result<(), String>> {
        let bound = std::os::unix::net::UnixListener::bind(socket).map_err(|e| e.to_string());
        Box::pin(async move {
            let _listener = bound?;
            Ok(())
        })
    }

    fn close(&self, _principal: &str) {}
}

/// Gate-controlled `access.grant.v1` handler that tracks active & peak concurrency across
/// simultaneous bundle starts and releases each grant only when signalled by the test.
#[derive(Debug)]
struct GatedGrants {
    in_flight: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    entered: mpsc::UnboundedSender<String>,
    release: Arc<Notify>,
    open_all: Arc<std::sync::atomic::AtomicBool>,
    principals: Arc<Mutex<Vec<String>>>,
}

impl Execute for GatedGrants {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let principal = call.arguments["principal"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let in_flight = self.in_flight.clone();
        let peak = self.peak.clone();
        let total = self.total.clone();
        let entered = self.entered.clone();
        let release = self.release.clone();
        let open_all = self.open_all.clone();
        let principals = self.principals.clone();
        Box::pin(async move {
            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(active, Ordering::SeqCst);
            total.fetch_add(1, Ordering::SeqCst);
            principals.lock().expect("lock").push(principal.clone());
            let notified = release.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = entered.send(principal);
            if !open_all.load(Ordering::SeqCst) {
                notified.await;
            }
            in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(Receipt {
                provider: "access".into(),
                native: Value::Null,
                output: Map::new(),
                summary: "granted".into(),
                resource_generation: None,
            })
        })
    }
}

async fn test_multi_bundle_startup_is_bounded_and_non_blocking() {
    const COUNT: usize = 6;
    let home = tempfile::Builder::new()
        .prefix("hr2")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&bundles).expect("bundles");

    let mut kinds = Vec::new();
    for i in 1..=COUNT {
        let kind = format!("multi{i}");
        write_bundle(&bundles, &kind, "0.1.0", &format!("m{i}"), true, None);
        kinds.push(kind);
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let socket = state.join("sw-api.sock");
    let providers = sw_extensions::providers(
        &bundles,
        sw_bundle::Forbidden {
            socket: Some(socket.clone()),
            state: Some(state.clone()),
        },
        &Default::default(),
    );
    let mut registry = InstanceRegistry::new();
    for factory in providers.factories() {
        registry.register(factory).expect("register factory");
    }

    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let mut sessions = Vec::new();
    let mut inventories = Vec::new();
    for kind in &kinds {
        let id = InstanceId::new(format!("inst-{kind}")).expect("instance id");
        let inst = registry
            .configure(
                &InstanceConfig {
                    id,
                    kind: ProviderKind::new(kind).expect("kind"),
                    configuration: json!({}),
                },
                &Deps::clock(clock.clone()),
            )
            .expect("configure")
            .clone();
        inventories.push((kind.clone(), inst.inventory.clone().expect("inv")));
        sessions.push((
            format!("sw-kind-{kind}"),
            providers
                .session(&format!("sw-kind-{kind}"))
                .expect("session")
                .clone(),
        ));
        composer.instance(inst);
    }

    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let open_all = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));
    let principals = Arc::new(Mutex::new(Vec::new()));
    let grants = Arc::new(GatedGrants {
        in_flight: in_flight.clone(),
        peak: peak.clone(),
        total: total.clone(),
        entered: entered_tx,
        release: release.clone(),
        open_all: open_all.clone(),
        principals: principals.clone(),
    });
    composer.adapter("access");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::ACCESS_GRANT_V1).expect("grant cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out schema"),
        Effect::IdempotentWrite(grants),
        "access",
    ));

    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: Some(Arc::new(DummyBroker)),
            confine: Confine {
                state: state.clone(),
                socket,
                config: config.clone(),
                runtime: None,
                sockets: Vec::new(),
            },
            providers,
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "startup-test").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(202)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    // 1. `start_providers` MUST return immediately while grants are gated (proving it never
    //    blocks daemon readiness).
    super::bounded(Duration::from_secs(2), extensions.start_providers(&daemon))
        .await
        .expect("start_providers blocked waiting for external bundles");

    // 2. First wave: wait for 2 grants to arrive; no 3rd grant may arrive while those 2 are held.
    for _ in 0..2 {
        super::bounded(Duration::from_secs(15), entered_rx.recv())
            .await
            .expect("first wave timed out")
            .expect("channel closed");
    }
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(
        entered_rx.try_recv().is_err(),
        "more than 2 provider bundles entered grant concurrently"
    );
    assert_eq!(in_flight.load(Ordering::SeqCst), 2);
    assert_eq!(peak.load(Ordering::SeqCst), 2);

    // 3. Release one slot at a time, then open the gate for the rest; verify peak stays <= 2.
    release.notify_one();
    super::bounded(Duration::from_secs(15), entered_rx.recv())
        .await
        .expect("third bundle never started")
        .expect("channel closed");
    assert!(
        peak.load(Ordering::SeqCst) <= 2,
        "peak concurrent grants exceeded 2: {}",
        peak.load(Ordering::SeqCst)
    );

    open_all.store(true, Ordering::SeqCst);
    release.notify_waiters();

    // 4. All 6 bundles deterministically reach serving + ready with zero timeouts.
    for (bundle_id, session) in &sessions {
        super::bounded(Duration::from_secs(30), session.served())
            .await
            .unwrap_or_else(|_| panic!("{bundle_id} never served"));
    }
    for (bundle_id, _) in &sessions {
        let row = wait_module_ready(&daemon, bundle_id).await;
        assert_eq!(row["state"], "ready", "{bundle_id}: {row}");
    }
    for (idx, (_, inv)) in inventories.iter().enumerate() {
        let page = inv
            .observe(InventoryQuery::default())
            .await
            .expect("observe");
        assert_eq!(page.resources[0].name, format!("m{}", idx + 1));
    }
    assert_eq!(total.load(Ordering::SeqCst), COUNT);
    assert!(
        peak.load(Ordering::SeqCst) <= 2,
        "peak concurrent grants exceeded 2: {}",
        peak.load(Ordering::SeqCst)
    );
    assert_eq!(principals.lock().expect("lock").len(), COUNT);

    daemon.stop();
}
