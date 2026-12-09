//! Permanent Gate 2: Stock-Daemon Out-of-Tree Org Fixture Pack Gate (`bundles/acme-pack/<sha256>/`).
//!
//! Installs `acme-pack` into the 2-level content-addressed store with:
//!   - declarative `FoldSpec` View (`acme-items`),
//!   - `host_permissions`, `config_schema`, `CliHint`,
//!   - `ReconcilableWrite` producer (`acme.produce.v1`, holding an exclusive write Lease) invoking
//!     `NonReplayable` consumer (`acme.consume.v1`, borrowing parent's unfenced Lease!),
//!   - `ticket_role`, `code_role`, `registry_role`.
//!
//! Proves on a stock daemon:
//!   1. `FoldSpec` View folds rows in the kernel;
//!   2. Producer -> consumer via `host.view` / `host.invoke` + unfenced ancestor Lease borrowing;
//!   3. `NonReplayable` lost-reply recovery does NOT re-execute the effect;
//!   4. Two-Context isolation (`alpha` vs `beta`, distinct `ProcessKey`, isolated views, `#ctx:` broker principals);
//!   5. `kernel.module.upgrade.v1` hot-upgrades `<sha256_v1>` -> `<sha256_v2>` preserving `consumer_cursors`;
//!   6. Confinement matrix (Linux Tier-1/Tier-2 confined + `/dev/null` socket mask; macOS Tier-1 ok, Tier-2 refused `SW_CONFINEMENT_UNSUPPORTED_HOST`).

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sw_bundle::frame::{self, Conn};
use sw_extensions::broker_principal;
use sw_extensions::confine::{CONFINEMENT_UNSUPPORTED_HOST, Confine, Mechanism, Tier};
use sw_extensions::installed::{self, Trust};
use sw_extensions::manifest::Manifest;
use sw_extensions::upgrade::{
    BundleFetcher, FetchError, FetchRequest, FetchedBundle, UpgradeSettings,
};
use sw_kernel::{ContextId, Principal, ViewRequest};
use tokio::io::BufReader;

use crate::{
    allow_policy, kill_group, obj_schema, schema_doc, sha256_hex, start_stock_daemon_with_runtime,
    submit_and_settle, write_wrapper,
};

const ACME_BUNDLE: &str = "acme-pack";
const PRODUCE_CAP: &str = "acme.produce.v1";
const CONSUME_CAP: &str = "acme.consume.v1";

fn acme_config_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["org_slug"],
        "properties": {
            "org_slug": {"type": "string", "minLength": 1},
            "max_batch": {"type": "integer", "minimum": 1}
        }
    })
}

fn build_acme_manifest(version: &str, cfg_dig: &str, in_dig: &str, out_dig: &str) -> Value {
    let produce = json!({
        "capability": PRODUCE_CAP,
        "summary": "Produce an Acme item row and invoke consumer under a borrowed write Lease.",
        "effect": "reconcilable_write",
        "schema_in": in_dig,
        "schema_out": out_dig,
        "error_schema": out_dig,
        "cancellation": ["before_effect"],
        "concurrency": "lease",
        "leases": [
            {
                "kind": "resource",
                "mode": "exclusive_write",
                "names": "resource",
                "pointer": "/resource",
                "context_scoped": true
            }
        ],
        "when_busy": "reject",
        "steerable": [],
        "timeout_seconds": 30,
        "max_result_bytes": 65536,
        "callers": ["tool"],
        "prerequisites": [],
        "presentation": {"form": "schema", "renderer": null},
        "cli": {
            "path": ["acme", "produce"],
            "positional": ["id"],
            "columns": ["id", "version"]
        },
        "examples": [{"arguments": {"id": "item-1", "resource": "res-1"}}],
        "selection": {"use_when": "Producing an Acme item."}
    });
    let consume = json!({
        "capability": CONSUME_CAP,
        "summary": "Non-replayable Acme consumer borrowing its parent's write Lease.",
        "effect": "non_replayable",
        "schema_in": in_dig,
        "schema_out": out_dig,
        "error_schema": out_dig,
        "cancellation": ["before_effect"],
        "concurrency": "lease",
        "leases": [
            {
                "kind": "resource",
                "mode": "exclusive_write",
                "names": "resource",
                "pointer": "/resource",
                "context_scoped": true
            }
        ],
        "when_busy": "reject",
        "steerable": [],
        "timeout_seconds": 30,
        "max_result_bytes": 65536,
        "callers": ["tool"],
        "prerequisites": [],
        "presentation": {"form": "schema", "renderer": null},
        "cli": {
            "path": ["acme", "consume"],
            "positional": ["id"]
        },
        "examples": [{"arguments": {"id": "item-1", "resource": "res-1"}}],
        "selection": {"use_when": "Consuming an Acme item."}
    });
    json!({
        "bundle": ACME_BUNDLE,
        "version": version,
        "publisher": "acme",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": cfg_dig,
        "config_schema": acme_config_schema(),
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "host_permissions": {
            "views": ["acme-items", "generations", "modules"],
            "capabilities": [CONSUME_CAP]
        },
        "ticket_role": {
            "kind": "acme-tickets",
            "verbs": ["read", "search", "resolve"],
            "class": "evidence_only"
        },
        "code_role": {
            "kind": "acme-git",
            "verbs": ["resolve", "propose", "changes", "lookup"],
            "class": "evidence_only"
        },
        "registry_role": {
            "kind": "acme-registry",
            "verbs": ["resolve", "observe", "lookup"],
            "class": "evidence_only"
        },
        "views": if version.starts_with("3.") {
            json!([
                {
                    "view": "modules",
                    "capability": PRODUCE_CAP,
                    "rows": "/rows_v2",
                    "key": "/id",
                    "replace": false
                }
            ])
        } else if version.starts_with("2.") {
            json!([
                {
                    "view": "acme-items",
                    "capability": PRODUCE_CAP,
                    "rows": "/rows_v2",
                    "key": "/id",
                    "replace": false
                }
            ])
        } else {
            json!([
                {
                    "view": "acme-items",
                    "capability": PRODUCE_CAP,
                    "rows": "/rows",
                    "key": "/id",
                    "replace": false
                },
                {
                    "view": "acme-legacy-only",
                    "capability": PRODUCE_CAP,
                    "rows": "/rows",
                    "key": "/id",
                    "replace": false
                }
            ])
        },
        "notifications": if version.starts_with("1.") {
            json!([
                {
                    "id": "acme-legacy-rule",
                    "capability": PRODUCE_CAP,
                    "key": "{id}",
                    "rows": "/rows",
                    "alert_when": [{"exists": "current"}]
                }
            ])
        } else {
            json!([])
        },
        "provides": [produce, consume]
    })
}

fn build_acme_bundle_parts(version: &str, self_exe: &Path) -> (String, String, String, Vec<u8>) {
    let (cfg_dig, cfg_val) = obj_schema();
    let (in_dig, in_val) = schema_doc(json!({
        "type": "object",
        "required": ["resource"],
        "properties": {
            "id": {"type": "string"},
            "resource": {"type": "string"},
            "ack_cursor_seq": {"type": "integer"},
            "crash_mid_effect": {"type": "boolean"},
            "sock_path": {"type": "string"}
        }
    }));
    let (out_dig, out_val) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(cfg_dig.clone(), cfg_val);
    schemas.insert(in_dig.clone(), in_val);
    schemas.insert(out_dig.clone(), out_val);
    let schemas_json = serde_json::to_string_pretty(&schemas).expect("schemas json");

    let manifest = build_acme_manifest(version, &cfg_dig, &in_dig, &out_dig);
    let manifest_json = serde_json::to_string_pretty(&manifest).expect("manifest json");
    let digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_json)
        .expect("digest")
        .to_string();

    let tmp_wrap = tempfile::tempdir().expect("wrap tmp");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(ACME_BUNDLE),
        self_exe,
        &["--w3d-acme", version, &digest],
    );
    (digest, manifest_json, schemas_json, exe_bytes)
}

fn install_acme_v1_in_content_store(installed_dir: &Path, self_exe: &Path) -> (String, Manifest) {
    let (digest, manifest_json, schemas_json, exe_bytes) =
        build_acme_bundle_parts("1.0.0", self_exe);
    let manifest_digest: sw_digest::Digest<sw_digest::Bundle> =
        digest.parse().expect("manifest digest");
    let exe_sha = sha256_hex(&exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("generation digest");
    let hex = installed::digest_dir_name(&gen_digest);
    let content_dir = installed_dir.join(ACME_BUNDLE).join(&hex);
    std::fs::create_dir_all(&content_dir).expect("create 2-level store dir");
    std::fs::write(content_dir.join(installed::MANIFEST), &manifest_json).expect("write manifest");
    std::fs::write(content_dir.join(installed::SCHEMAS), &schemas_json).expect("write schemas");
    let exe_path = content_dir.join(ACME_BUNDLE);
    std::fs::write(&exe_path, &exe_bytes).expect("write exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let record = json!({
        "executable": ACME_BUNDLE,
        "executable_sha256": exe_sha,
        "trust": "trusted"
    });
    std::fs::write(
        content_dir.join(installed::INSTALL),
        serde_json::to_string_pretty(&record).expect("record"),
    )
    .expect("write record");
    // Point `<bundles>/acme-pack/.current` symlink at `<sha256>` (2-level content-addressed store).
    let link = installed_dir.join(ACME_BUNDLE).join(installed::CURRENT);
    std::os::unix::fs::symlink(&hex, &link).expect("symlink .current");

    let schemas_map: BTreeMap<String, Value> =
        serde_json::from_str(&schemas_json).expect("schemas map");
    let parsed = Manifest::read(&manifest_json, &schemas_map).expect("manifest read");
    (digest, parsed)
}

#[derive(Debug)]
struct QueueFetcher(Mutex<std::collections::VecDeque<FetchedBundle>>);

impl BundleFetcher for QueueFetcher {
    fn fetch<'a>(
        &'a self,
        _request: &'a FetchRequest,
    ) -> sw_kernel::EffectFuture<'a, Result<FetchedBundle, FetchError>> {
        Box::pin(async move {
            self.0
                .lock()
                .expect("lock")
                .pop_front()
                .ok_or_else(|| FetchError::FetchFailed("no queued bundle".into()))
        })
    }
}

pub(crate) fn run_subprocess(args: &[String]) -> i32 {
    let version = args.first().cloned().unwrap_or_else(|| "1.0.0".into());
    let digest = args.get(1).cloned().unwrap_or_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let boot_dir = std::env::current_dir()
            .expect("cwd")
            .to_string_lossy()
            .into_owned();

        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": [CONSUME_CAP, PRODUCE_CAP],
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true, "version": version})));
                }
                "ticket.resolve" => {
                    let key = req.params["key_or_url"].as_str().unwrap_or("ACME-1");
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "ticket": {
                                "source": "acme-tickets",
                                "id": key,
                                "canonical_key": format!("acme-tickets:{key}"),
                                "web_url": format!("https://tickets.acme.example/{key}")
                            }
                        })),
                    );
                }
                "ticket.read" => {
                    let id = req.params["ticket_id"].as_str().unwrap_or("ACME-1");
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "ticket": {
                                "id": id,
                                "canonical_key": format!("acme-tickets:{id}"),
                                "title": format!("Acme ticket {id}"),
                                "state": "open",
                                "revision": "rev-1",
                                "web_url": format!("https://tickets.acme.example/{id}")
                            }
                        })),
                    );
                }
                "code.resolve" => {
                    let repo = req.params["repository"].as_str().unwrap_or("acme/repo");
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "repository": {
                                "repository": repo,
                                "https_url": format!("https://git.acme.example/{repo}.git"),
                                "ssh_url": format!("git@git.acme.example:{repo}.git"),
                                "default_branch": "main",
                                "web_url": format!("https://git.acme.example/{repo}")
                            }
                        })),
                    );
                }
                "code.changes" => {
                    let _ = conn.answer(req.id, Ok(json!({"changes": []})));
                }
                "registry.resolve" => {
                    let name = req.params["name"].as_str().unwrap_or("pkg");
                    let ver = req.params["version"].as_str().unwrap_or("1.0.0");
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "artifact": {
                                "name": name,
                                "version": ver,
                                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                                "url": format!("https://reg.acme.example/{name}/{ver}")
                            }
                        })),
                    );
                }
                "registry.observe" => {
                    let name = req.params["name"].as_str().unwrap_or("pkg");
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "versions": [{
                                "name": name,
                                "version": version,
                                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000001"
                            }]
                        })),
                    );
                }
                frame::INVOKE => {
                    let conn_task = conn.clone();
                    let version_task = version.clone();
                    let boot_task = boot_dir.clone();
                    tokio::spawn(async move {
                        let cap = req.params["capability"].as_str().unwrap_or("");
                        let call_token = req.params["call_token"].as_str().unwrap_or("").to_owned();
                        let ctx = req.params["context"]
                            .as_str()
                            .unwrap_or("default")
                            .to_owned();
                        let a = &req.params["arguments"];
                        if cap == PRODUCE_CAP {
                            let id = a["id"].as_str().unwrap_or("item").to_owned();
                            let resource = a["resource"].as_str().unwrap_or("res-1").to_owned();
                            let sock_path = a["sock_path"].as_str().unwrap_or("");
                            let sock_masked =
                                tokio::net::UnixStream::connect(sock_path).await.is_err();

                            // Read host View over Protocol 2.
                            let gens = conn_task
                                .call(
                                    frame::HOST_VIEW,
                                    json!({"view": "generations", "call_token": call_token}),
                                )
                                .await
                                .expect("host.view generations");
                            let view_ok = gens["rows"].is_array();

                            // Invoke NonReplayable consumer via host.invoke -> borrows parent's unfenced exclusive write Lease!
                            let child = conn_task
                                .call(
                                    frame::HOST_INVOKE,
                                    json!({
                                        "capability": CONSUME_CAP,
                                        "key": format!("consume-{ctx}-{id}"),
                                        "arguments": {"id": id, "resource": resource},
                                        "wait": true,
                                        "call_token": call_token,
                                    }),
                                )
                                .await
                                .expect("host.invoke acme.consume.v1");

                            // Optional cursor write/read check to test preservation across hot-upgrade.
                            let cursor_seq = if let Some(ack_seq) = a["ack_cursor_seq"].as_u64() {
                                let saved = conn_task
                                    .call(
                                        frame::HOST_CURSOR_ACK,
                                        json!({
                                            "stream": "acme-stream",
                                            "seq": ack_seq,
                                            "cursor": format!("acme-{ack_seq}"),
                                            "call_token": call_token,
                                        }),
                                    )
                                    .await
                                    .expect("host.cursor.ack");
                                saved["seq"].as_u64().unwrap_or(0)
                            } else {
                                let read = conn_task
                                    .call(
                                        frame::HOST_CURSOR_READ,
                                        json!({"stream": "acme-stream", "call_token": call_token}),
                                    )
                                    .await
                                    .expect("host.cursor.read");
                                read["seq"].as_u64().unwrap_or(0)
                            };

                            let rows_key = if version_task.starts_with("2.") {
                                "rows_v2"
                            } else {
                                "rows"
                            };
                            let mut data = serde_json::Map::new();
                            data.insert(
                                rows_key.into(),
                                json!([{
                                    "id": id,
                                    "context": ctx,
                                    "version": version_task,
                                    "consumed_state": child["state"],
                                }]),
                            );
                            data.insert("version".into(), json!(version_task));
                            data.insert("boot_dir".into(), json!(boot_task));
                            data.insert("view_ok".into(), json!(view_ok));
                            data.insert("sock_masked".into(), json!(sock_masked));
                            data.insert("child_state".into(), child["state"].clone());
                            data.insert("cursor_seq".into(), json!(cursor_seq));
                            data.insert("received_settings".into(), req.params["settings"].clone());
                            let _ = conn_task.answer(
                                req.id,
                                Ok(json!({
                                    "data": Value::Object(data),
                                    "summary": format!("produced {id} on v{version_task}")
                                })),
                            );
                        } else if cap == CONSUME_CAP {
                            let id = a["id"].as_str().unwrap_or("item");
                            if a["crash_mid_effect"].as_bool().unwrap_or(false) {
                                // Simulate lost reply / crash mid-NonReplayable effect.
                                std::process::exit(99);
                            }
                            let _ = conn_task.answer(
                                req.id,
                                Ok(json!({
                                    "data": {
                                        "id": id,
                                        "consumed_by": version_task,
                                        "boot_dir": boot_task,
                                    },
                                    "summary": format!("consumed {id} on v{version_task}")
                                })),
                            );
                        }
                    });
                }
                _ => {}
            }
        }
        0
    })
}

pub(crate) fn run_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Separate `<state>/bundles` (where upgrades land) and `<config>/bundles` (legacy/initial root).
        let state_bundles = tmp.path().join("state").join("bundles");
        let config_bundles = tmp.path().join("config").join("bundles");
        std::fs::create_dir_all(&state_bundles).expect("state bundles dir");
        std::fs::create_dir_all(&config_bundles).expect("config bundles dir");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 in `<config>/bundles/acme-pack/<gen_sha256_v1>/`.
        let (_digest_v1, manifest_v1) =
            install_acme_v1_in_content_store(&config_bundles, &self_exe);
        let (discovered, load_errs) = installed::load(&config_bundles);
        assert!(load_errs.is_empty(), "load errors: {load_errs:?}");
        assert_eq!(discovered.len(), 1);
        let installed_v1 = discovered[0].clone();

        // Confinement & containment checks:
        // (a) `.current` symlink pointing outside `bundle_dir` is ignored/refused by `current_dir`.
        let escape_tmp = tempfile::tempdir().expect("escape tmp");
        let outside_dir = escape_tmp.path().join("outside");
        std::fs::create_dir_all(&outside_dir).expect("outside");
        std::fs::write(outside_dir.join(installed::MANIFEST), "{}").expect("dummy manifest");
        let escape_bundle = escape_tmp.path().join("evil-bundle");
        std::fs::create_dir_all(&escape_bundle).expect("evil");
        std::os::unix::fs::symlink(&outside_dir, escape_bundle.join(installed::CURRENT))
            .expect("escape symlink");
        assert!(
            installed::current_dir(&escape_bundle).is_none(),
            "escaping .current symlink must be refused"
        );
        // (b) Digest-named directory whose hex does not match `installed::generation` is refused.
        let fake_hex = "0".repeat(64);
        let mismatch_dir = escape_tmp.path().join("mismatch").join(&fake_hex);
        std::fs::create_dir_all(&mismatch_dir).expect("mismatch");
        for name in [
            installed::MANIFEST,
            installed::SCHEMAS,
            installed::INSTALL,
            ACME_BUNDLE,
        ] {
            std::fs::copy(installed_v1.dir.join(name), mismatch_dir.join(name)).expect("copy");
        }
        assert!(
            installed::read(&mismatch_dir).is_err(),
            "mismatched digest directory name must be refused by installed::read"
        );

        assert!(manifest_v1.ticket_role().is_some(), "ticket_role declared");
        assert!(manifest_v1.code_role().is_some(), "code_role declared");
        assert!(
            manifest_v1.registry_role().is_some(),
            "registry_role declared"
        );
        assert!(
            manifest_v1.config_schema().is_some(),
            "config_schema declared"
        );
        manifest_v1
            .validate_settings(&json!({"org_slug": "acme", "max_batch": 8}))
            .expect("valid settings must pass config_schema");
        let bad_settings = manifest_v1
            .validate_settings(&json!({"max_batch": 0}))
            .expect_err("invalid settings must fail config_schema");
        assert!(
            bad_settings
                .to_string()
                .contains("SW_CONFIG_VALIDATION_FAILED")
        );

        // Runtime `[bundles.acme-pack].settings` validation MUST fail closed at register_with_runtime.
        {
            let mut bad_composer = sw_core::Composer::new();
            let bad_err = sw_extensions::register_with_runtime(
                &mut bad_composer,
                sw_extensions::Settings {
                    installed: state_bundles.clone(),
                    compiled: Vec::new(),
                    work: tmp.path().join("state").join("work"),
                    now: Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
                    kill_group: Arc::new(kill_group),
                    brokering: None,
                    confine: Confine {
                        state: tmp.path().join("state"),
                        socket: tmp.path().join("sock").join("sw-api.sock"),
                        config: tmp.path().join("config"),
                        runtime: None,
                        sockets: Vec::new(),
                    },
                    providers: Default::default(),
                    ceilings: Default::default(),
                    claim_types: None,
                },
                sw_extensions::RuntimeConfig {
                    extra_installed: vec![config_bundles.clone()],
                    bundle_settings: BTreeMap::from([(
                        ACME_BUNDLE.into(),
                        json!({"max_batch": 0}),
                    )]),
                    context_bundle_settings: BTreeMap::new(),
                    roles: None,
                    preloaded: None,
                    desired_trust: BTreeMap::new(),
                },
            )
            .expect_err("invalid runtime bundle settings must fail closed");
            assert!(
                bad_err
                    .to_string()
                    .contains("SW_CONFIG_VALIDATION_FAILED"),
                "expected SW_CONFIG_VALIDATION_FAILED, got {bad_err}"
            );

            // Empty `{}` `[bundles.acme-pack]` settings MUST ALSO fail `required: ["org_slug"]`.
            let mut empty_composer = sw_core::Composer::new();
            let empty_err = sw_extensions::register_with_runtime(
                &mut empty_composer,
                sw_extensions::Settings {
                    installed: state_bundles.clone(),
                    compiled: Vec::new(),
                    work: tmp.path().join("work-empty"),
                    now: Arc::new(|| {
                        jiff::Timestamp::from_second(1_760_000_000).expect("timestamp")
                    }),
                    kill_group: Arc::new(kill_group),
                    brokering: None,
                    confine: sw_extensions::confine::Confine {
                        state: tmp.path().join("state"),
                        socket: tmp.path().join("sock").join("sw-api.sock"),
                        config: tmp.path().join("config"),
                        runtime: None,
                        sockets: Vec::new(),
                    },
                    providers: Default::default(),
                    ceilings: Default::default(),
                    claim_types: None,
                },
                sw_extensions::RuntimeConfig {
                    extra_installed: vec![config_bundles.clone()],
                    bundle_settings: BTreeMap::from([(ACME_BUNDLE.into(), json!({}))]),
                    context_bundle_settings: BTreeMap::new(),
                    roles: None,
                    preloaded: None,
                    desired_trust: BTreeMap::new(),
                },
            )
            .expect_err("empty `{}` bundle settings must fail required config_schema");
            assert!(
                empty_err
                    .to_string()
                    .contains("SW_CONFIG_VALIDATION_FAILED"),
                "expected SW_CONFIG_VALIDATION_FAILED for empty settings, got {empty_err}"
            );

            // Missing `[bundles.acme-pack]` block (effective `{}`) MUST ALSO fail closed.
            let mut missing_composer = sw_core::Composer::new();
            let missing_err = sw_extensions::register_with_runtime(
                &mut missing_composer,
                sw_extensions::Settings {
                    installed: state_bundles.clone(),
                    compiled: Vec::new(),
                    work: tmp.path().join("work-missing"),
                    now: Arc::new(|| {
                        jiff::Timestamp::from_second(1_760_000_000).expect("timestamp")
                    }),
                    kill_group: Arc::new(kill_group),
                    brokering: None,
                    confine: sw_extensions::confine::Confine {
                        state: tmp.path().join("state"),
                        socket: tmp.path().join("sock").join("sw-api.sock"),
                        config: tmp.path().join("config"),
                        runtime: None,
                        sockets: Vec::new(),
                    },
                    providers: Default::default(),
                    ceilings: Default::default(),
                    claim_types: None,
                },
                sw_extensions::RuntimeConfig {
                    extra_installed: vec![config_bundles.clone()],
                    bundle_settings: BTreeMap::new(),
                    context_bundle_settings: BTreeMap::new(),
                    roles: None,
                    preloaded: None,
                    desired_trust: BTreeMap::new(),
                },
            )
            .expect_err("missing bundle settings block must fail required config_schema");
            assert!(
                missing_err
                    .to_string()
                    .contains("SW_CONFIG_VALIDATION_FAILED"),
                "expected SW_CONFIG_VALIDATION_FAILED for missing settings block, got {missing_err}"
            );
        }

        // Prepare v2 bundle payload (with changed FoldSpec `rows: "/rows_v2"` and dropped legacy
        // view/rule) plus v3 payload whose view `"modules"` collides with the host-owned view.
        let (_digest_v2, m2, s2, e2) = build_acme_bundle_parts("2.0.0", &self_exe);
        let e2_sha = sha256_hex(&e2);
        let (_digest_v3, m3, s3, e3) = build_acme_bundle_parts("3.0.0", &self_exe);
        let e3_sha = sha256_hex(&e3);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([
                FetchedBundle {
                    manifest_json: m2,
                    schemas_json: s2,
                    executable_name: ACME_BUNDLE.into(),
                    executable_sha256: e2_sha,
                    executable_bytes: e2,
                    bundle_sig: None,
                    conformance_json: None,
                    conformance_sig: None,
                    signer: None,
                    version: "2.0.0".into(),
                    resolved_reference: Some("mock://acme-pack:2.0.0".into()),
                },
                FetchedBundle {
                    manifest_json: m3,
                    schemas_json: s3,
                    executable_name: ACME_BUNDLE.into(),
                    executable_sha256: e3_sha,
                    executable_bytes: e3,
                    bundle_sig: None,
                    conformance_json: None,
                    conformance_sig: None,
                    signer: None,
                    version: "3.0.0".into(),
                    resolved_reference: Some("mock://acme-pack:3.0.0".into()),
                },
            ]),
        )));

        let alpha: ContextId = "alpha".parse().expect("alpha");
        let beta: ContextId = "beta".parse().expect("beta");
        let default_ctx = ContextId::default();

        let runtime_cfg = || sw_extensions::RuntimeConfig {
            extra_installed: vec![config_bundles.clone()],
            bundle_settings: BTreeMap::from([(
                ACME_BUNDLE.into(),
                json!({"org_slug": "acme-global", "max_batch": 4}),
            )]),
            context_bundle_settings: BTreeMap::from([(
                alpha.clone(),
                BTreeMap::from([(ACME_BUNDLE.into(), json!({"org_slug": "acme-alpha"}))]),
            )]),
            roles: None,
            preloaded: None,
            desired_trust: BTreeMap::new(),
        };

        let mut stock_policy = allow_policy(&["default", "alpha", "beta"]);
        let del_ceiling_layer = sw_kernel::policy::Layer::parse(
            "acme-del.yaml",
            "layer: ceiling\nversion: 1\nstatements:\n  - {id: allow-acme, when: {principal: '*', action: '*'}, effect: allow}\n",
        )
        .expect("delegation ceiling layer");
        stock_policy
            .ceilings
            .insert("acme-del".into(), del_ceiling_layer);

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &state_bundles,
            runtime_cfg(),
            stock_policy,
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                composer.capability(
                    sw_extensions::upgrade::declaration(
                        UpgradeSettings {
                            bundles_dir: bundles_dir.to_path_buf(),
                            config_dir: config_dir.to_path_buf(),
                            work_dir: work_dir.to_path_buf(),
                            confine,
                            ceilings: Default::default(),
                            kill_group: Arc::new(kill_group),
                            now: Arc::new(move || clock.now()),
                            providers: Default::default(),
                            daemon: daemon_slot,
                            desired_trust: BTreeMap::from([(ACME_BUNDLE.into(), Trust::Trusted)]),
                            probe_timeout: Duration::from_secs(5),
                            default_drain_timeout: Duration::from_secs(2),
                            fetcher: crate::auto_sign_fetcher(
                                config_dir.to_path_buf(),
                                Arc::clone(&fetcher),
                            ),
                            modules: Some(ext.modules().clone()),
                        },
                        "swd",
                    )
                    .expect("upgrade decl"),
                );
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("person@local".into());

        // Start acme-pack v1 (loaded via fallback `<config>/bundles` root!).
        let start_op = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "start-acme-v1",
            sw_kernel::bundle::START,
            json!({"bundle": ACME_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_op.record.state.as_str(),
            "succeeded",
            "start v1: {:?}",
            start_op.record.result
        );

        // End-to-end Protocol 2 Role RPCs (TicketRole, CodeRole, RegistryRole) on stock daemon!
        let ticket_src = stock
            .ext
            .roles()
            .ticket_source(ACME_BUNDLE)
            .expect("TicketRole registered");
        let tref = ticket_src
            .resolve("ACME-42")
            .await
            .expect("ticket.resolve RPC");
        assert_eq!(tref.canonical_key, "acme-tickets:ACME-42");
        let trec = ticket_src.read("ACME-42").await.expect("ticket.read RPC");
        assert_eq!(trec.title, "Acme ticket ACME-42");

        let code_host = stock
            .ext
            .roles()
            .code_host(ACME_BUNDLE)
            .expect("CodeRole registered");
        let rref = code_host
            .resolve("acme/widgets")
            .await
            .expect("code.resolve RPC");
        assert_eq!(rref.default_branch, "main");
        let changes = code_host
            .changes("acme/widgets")
            .await
            .expect("code.changes RPC");
        assert!(changes.is_empty());

        let art_reg = stock
            .ext
            .roles()
            .artifact_registry(ACME_BUNDLE)
            .expect("RegistryRole registered");
        let aloc = art_reg
            .resolve("acme-pkg", "1.0.0")
            .await
            .expect("registry.resolve RPC");
        assert_eq!(aloc.url, "https://reg.acme.example/acme-pkg/1.0.0");
        let versions = art_reg
            .observe("acme-pkg")
            .await
            .expect("registry.observe RPC");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.0.0");

        // 1 & 2. Producer -> consumer via host.view / host.invoke + unfenced ancestor Lease borrowing
        //        + FoldSpec View + merged runtime settings delivery + cursor ack seq=7 in `alpha`.
        let alpha_op = submit_and_settle(
            daemon,
            person.clone(),
            "produce-alpha-1",
            PRODUCE_CAP,
            json!({
                "id": "alpha-item-1",
                "resource": "shared-res",
                "ack_cursor_seq": 7,
                "sock_path": stock.daemon_socket.to_string_lossy(),
            }),
            alpha.clone(),
        )
        .await;
        assert_eq!(
            alpha_op.record.state.as_str(),
            "succeeded",
            "alpha produce: {:?}",
            alpha_op.record.result
        );
        let alpha_out = &alpha_op
            .record
            .result
            .as_ref()
            .expect("alpha result")
            .output;
        assert_eq!(alpha_out["version"], json!("1.0.0"));
        assert_eq!(alpha_out["view_ok"], json!(true));
        assert_eq!(alpha_out["sock_masked"], json!(true));
        assert_eq!(alpha_out["child_state"], json!("succeeded"));
        assert_eq!(alpha_out["cursor_seq"], json!(7));
        assert_eq!(
            alpha_out["received_settings"],
            json!({"org_slug": "acme-alpha", "max_batch": 4}),
            "alpha must receive context-merged bundle settings"
        );

        // 4. Two-Context isolation: run same bundle digest in Context `beta`.
        let beta_op = submit_and_settle(
            daemon,
            person.clone(),
            "produce-beta-1",
            PRODUCE_CAP,
            json!({
                "id": "beta-item-1",
                "resource": "shared-res",
                "sock_path": stock.daemon_socket.to_string_lossy(),
            }),
            beta.clone(),
        )
        .await;
        assert_eq!(
            beta_op.record.state.as_str(),
            "succeeded",
            "beta produce: {:?}",
            beta_op.record.result
        );
        let beta_out = &beta_op.record.result.as_ref().expect("beta result").output;
        assert_ne!(
            alpha_out["boot_dir"], beta_out["boot_dir"],
            "alpha and beta must run in distinct ProcessKey subprocesses"
        );
        assert_eq!(
            beta_out["cursor_seq"],
            json!(0),
            "beta cursor must be isolated from alpha"
        );
        assert_eq!(
            beta_out["received_settings"],
            json!({"org_slug": "acme-global", "max_batch": 4}),
            "beta must receive global bundle settings"
        );

        // Verify ProcessKey & broker principal isolation (#ctx:).
        let keys = stock.ext.modules().process_keys();
        let pk_alpha = keys
            .iter()
            .find(|k| k.context.as_ref() == Some(&alpha))
            .expect("alpha process key missing");
        let pk_beta = keys
            .iter()
            .find(|k| k.context.as_ref() == Some(&beta))
            .expect("beta process key missing");
        assert_ne!(pk_alpha, pk_beta);
        let bp_alpha = broker_principal(&installed_v1, Some(&alpha));
        let bp_beta = broker_principal(&installed_v1, Some(&beta));
        assert_ne!(bp_alpha, bp_beta);
        assert!(
            bp_alpha.contains("#ctx:alpha") && bp_beta.contains("#ctx:beta"),
            "expected #ctx: isolation, got alpha={bp_alpha} beta={bp_beta}"
        );

        // Verify Context-scoped `Roles`: starting `acme-pack` in `beta` MUST NOT overwrite
        // `alpha`'s RoleSession link, and both Contexts serve independently.
        let alpha_ticket_src = stock
            .ext
            .roles()
            .ticket_source_in(ACME_BUNDLE, &alpha)
            .expect("alpha TicketRole registered");
        let alpha_ticket = alpha_ticket_src
            .read("ACME-ALPHA-AFTER-BETA")
            .await
            .expect("alpha ticket.read must still work after beta started");
        assert_eq!(alpha_ticket.title, "Acme ticket ACME-ALPHA-AFTER-BETA");
        let beta_ticket_src = stock
            .ext
            .roles()
            .ticket_source_in(ACME_BUNDLE, &beta)
            .expect("beta TicketRole registered");
        let beta_ticket = beta_ticket_src
            .read("ACME-BETA-1")
            .await
            .expect("beta ticket.read must serve independently");
        assert_eq!(beta_ticket.title, "Acme ticket ACME-BETA-1");

        // Verify STRICT Context isolation on declarative FoldSpec View (`acme-items`):
        // `alpha` sees ONLY `alpha-item-1`, `beta` sees ONLY `beta-item-1`!
        let acme_alpha_view = daemon
            .view(ViewRequest {
                view: "acme-items".into(),
                context: alpha.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("alpha acme-items view");
        let alpha_ids: Vec<&str> = acme_alpha_view
            .rows
            .iter()
            .filter_map(|r| r["current"]["id"].as_str().or_else(|| r["id"].as_str()))
            .collect();
        assert_eq!(
            alpha_ids,
            vec!["alpha-item-1"],
            "alpha acme-items view must be strictly isolated: {:?}",
            acme_alpha_view.rows
        );
        let acme_beta_view = daemon
            .view(ViewRequest {
                view: "acme-items".into(),
                context: beta.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("beta acme-items view");
        let beta_ids: Vec<&str> = acme_beta_view
            .rows
            .iter()
            .filter_map(|r| r["current"]["id"].as_str().or_else(|| r["id"].as_str()))
            .collect();
        assert_eq!(
            beta_ids,
            vec!["beta-item-1"],
            "beta acme-items view must be strictly isolated: {:?}",
            acme_beta_view.rows
        );

        // Verify Context isolation on the `generations` View (`beta` never sees `alpha`'s produce op).
        let beta_ops = daemon
            .view(ViewRequest {
                view: "generations".into(),
                context: beta.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("beta generations view");
        let alpha_op_id = alpha_op.record.id.to_string();
        let beta_op_ids: Vec<&str> = beta_ops
            .rows
            .iter()
            .filter_map(|r| r["operation"].as_str().or_else(|| r["id"].as_str()))
            .collect();
        assert!(
            !beta_op_ids.contains(&alpha_op_id.as_str()),
            "beta generations view must not leak alpha operation {alpha_op_id}"
        );

        // 3. NonReplayable lost-reply recovery: subprocess exits mid-effect -> MUST end
        //    OutcomeUnknown without re-executing, AND Context-scoped supervision must NOT kill
        //    sibling Context `alpha`'s live subprocess!
        let crash_consume = submit_and_settle(
            daemon,
            person.clone(),
            "consume-crash-1",
            CONSUME_CAP,
            json!({"id": "nr-1", "resource": "nr-res", "crash_mid_effect": true}),
            beta.clone(),
        )
        .await;
        assert!(
            crash_consume.record.outcome_unknown(),
            "mid-effect NonReplayable subprocess exit must map to OutcomeUnknown: {:?}",
            crash_consume.record.result
        );
        assert_eq!(
            crash_consume.record.restarts.get(),
            0,
            "NonReplayable effect must never be re-executed after subprocess crash"
        );
        // Verify alpha's subprocess survived beta's crash (same boot_dir)!
        let alpha_after_beta_crash = submit_and_settle(
            daemon,
            person.clone(),
            "produce-alpha-after-beta-crash",
            PRODUCE_CAP,
            json!({
                "id": "alpha-item-1b",
                "resource": "shared-res",
                "sock_path": stock.daemon_socket.to_string_lossy(),
            }),
            alpha.clone(),
        )
        .await;
        assert_eq!(alpha_after_beta_crash.record.state.as_str(), "succeeded");
        assert_eq!(
            alpha_after_beta_crash
                .record
                .result
                .as_ref()
                .expect("res")
                .output["boot_dir"],
            alpha_out["boot_dir"],
            "beta's subprocess exit/supervision stop must NOT kill alpha's live subprocess"
        );
        // Alpha's Context-scoped RoleSession MUST still be serving even after beta crashed!
        let alpha_role_after_beta_crash = stock
            .ext
            .roles()
            .ticket_source_in(ACME_BUNDLE, &alpha)
            .expect("alpha ticket role")
            .read("ACME-ALPHA-SURVIVED")
            .await
            .expect("alpha RoleSession must survive beta's crash");
        assert_eq!(alpha_role_after_beta_crash.title, "Acme ticket ACME-ALPHA-SURVIVED");

        // 4. Delegated process crash MUST NOT respawn as `Principal::Daemon` without delegation.
        // Note: `kernel.delegation.grant.v1` stays live (`waiting`) until expiry or revocation,
        // so submit it directly and read its admission decision rather than waiting for settlement.
        let delegated_ceiling = "acme-del";
        let grant_expires = daemon.now() + jiff::SignedDuration::from_mins(10);
        let mut grant_changes = daemon.feed().changes();
        let grant_sub = daemon
            .submit(sw_kernel::Intent {
                principal: person.clone(),
                delegation: None,
                parent: None,
                key: sw_kernel::IntentKey::new("grant-delegated-crash").expect("grant key"),
                capability: sw_kernel::CapabilityName::new(sw_kernel::delegation::GRANT)
                    .expect("grant cap"),
                arguments: json!({
                    "run": "agent:bundle/crash-run",
                    "ceiling": delegated_ceiling,
                    "expires": grant_expires.to_string(),
                }),
                expires: None,
                preconditions: Vec::new(),
                context: beta.clone(),
            })
            .await
            .expect("submit delegation grant");
        let grant_id = grant_sub.operation();
        if matches!(&grant_sub, sw_kernel::Submitted::Asked { .. }) {
            let pre = daemon
                .operation(grant_id)
                .await
                .expect("read grant op")
                .expect("grant op exists");
            daemon
                .deliver(
                    grant_id,
                    sw_kernel::OperationIntent::Answer {
                        key: sw_kernel::IntentKey::new(format!(
                            "attempt-{}",
                            pre.record.attempts
                        ))
                        .expect("answer key"),
                        reply: Some(sw_kernel::Reply::Once),
                        code: None,
                    },
                    person.clone(),
                )
                .await
                .expect("approve delegation grant");
        }
        let grant_op = loop {
            grant_changes.borrow_and_update();
            if let Some(op) = daemon.operation(grant_id).await.expect("read grant op")
                && op
                    .journal
                    .iter()
                    .any(|e| e.kind() == sw_kernel::EntryKind::EffectBegun)
            {
                break op;
            }
            grant_changes.changed().await.expect("grant feed open");
        };
        let granted_by = *grant_op.record.decisions.first().expect("grant decision");
        let del_key_authority = granted_by.to_string();
        let del_principal: Principal = "agent:bundle/crash-run".parse().expect("agent principal");
        let delegation = sw_kernel::Delegation {
            for_person: person.clone(),
            ceiling: delegated_ceiling.into(),
            expires: grant_expires,
            granted_by,
            proxy: None,
            compute_allowance: None,
        };
        let mut del_changes = daemon.feed().changes();
        let submitted_del = daemon
            .submit(sw_kernel::Intent {
                principal: del_principal.clone(),
                delegation: Some(delegation.clone()),
                parent: None,
                key: sw_kernel::IntentKey::new("delegated-crash-consume").expect("del key"),
                capability: sw_kernel::CapabilityName::new(CONSUME_CAP).expect("consume cap"),
                arguments: json!({
                    "id": "nr-del-1",
                    "resource": "nr-del-res",
                    "crash_mid_effect": true
                }),
                expires: None,
                preconditions: Vec::new(),
                context: beta.clone(),
            })
            .await
            .expect("submit delegated consume");
        let del_op_id = submitted_del.operation();
        loop {
            del_changes.borrow_and_update();
            if let Some(rec) = daemon.operation(del_op_id).await.expect("del op")
                && rec.record.settled()
            {
                assert!(rec.record.outcome_unknown());
                break;
            }
            del_changes.changed().await.expect("feed open");
        }
        // Wait for `supervise()` to reap the crashed delegated process, then confirm NO process
        // with the delegated authority was respawned and no daemon restart op was submitted.
        for _ in 0..64 {
            if !stock
                .ext
                .modules()
                .process_keys()
                .iter()
                .any(|k| k.authority.as_deref() == Some(del_key_authority.as_str()))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        let keys_after_del_crash = stock.ext.modules().process_keys();
        assert!(
            !keys_after_del_crash
                .iter()
                .any(|k| k.authority.as_deref() == Some(del_key_authority.as_str())),
            "crashed delegated process must NOT be auto-respawned by daemon supervision: {keys_after_del_crash:?}"
        );

        // 5. Hot-upgrade acme-pack from v1 (in config/bundles) to v2 (written to state/bundles,
        //    updating FoldSpec `acme-items` rows pointer to `/rows_v2`) preserving consumer_cursors!
        let upgrade_op = submit_and_settle(
            daemon,
            person.clone(),
            "upgrade-acme-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": ACME_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            upgrade_op.record.state.as_str(),
            "succeeded",
            "hot-upgrade failed: {:?}",
            upgrade_op.record.result
        );

        // Run acme.produce.v1 in Context `alpha` on v2: proves v2 serves, hot-updated `/rows_v2`
        // FoldSpec View folds `alpha-item-2`, AND durable cursor seq=7 survived!
        let alpha_v2_op = submit_and_settle(
            daemon,
            person.clone(),
            "produce-alpha-v2",
            PRODUCE_CAP,
            json!({
                "id": "alpha-item-2",
                "resource": "shared-res",
                "sock_path": stock.daemon_socket.to_string_lossy(),
            }),
            alpha.clone(),
        )
        .await;
        assert_eq!(
            alpha_v2_op.record.state.as_str(),
            "succeeded",
            "alpha v2: {:?}",
            alpha_v2_op.record.result
        );
        let alpha_v2_out = &alpha_v2_op
            .record
            .result
            .as_ref()
            .expect("v2 result")
            .output;
        assert_eq!(alpha_v2_out["version"], json!("2.0.0"));
        assert_eq!(
            alpha_v2_out["cursor_seq"],
            json!(7),
            "durable consumer cursor must survive kernel.module.upgrade.v1 hot-swap"
        );
        let acme_v2_view = daemon
            .view(ViewRequest {
                view: "acme-items".into(),
                context: alpha.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("acme-items view after hot-upgrade");
        let v2_ids: Vec<&str> = acme_v2_view
            .rows
            .iter()
            .filter_map(|r| r["current"]["id"].as_str().or_else(|| r["id"].as_str()))
            .collect();
        assert!(
            v2_ids.contains(&"alpha-item-2"),
            "hot-upgraded FoldSpec (/rows_v2) must fold alpha-item-2 immediately: {v2_ids:?}"
        );

        // 5b. Attempting an upgrade whose View collides with host-owned `"modules"` MUST fail
        //     pre-commit (`SW_MODULE_UPGRADE_ROLLED_BACK`), leaving `.current` at v2 and the
        //     live v2 process untouched and serving!
        let current_file = state_bundles.join(ACME_BUNDLE).join(".current");
        let v2_hex = std::fs::read_to_string(&current_file)
            .expect("read .current")
            .trim()
            .to_owned();
        assert_eq!(v2_hex.len(), 64, ".current must contain v2 64-hex digest");
        let collision_op = submit_and_settle(
            daemon,
            person.clone(),
            "upgrade-acme-v3-view-collision",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": ACME_BUNDLE, "version": "3.0.0"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            collision_op.record.state.as_str(),
            "failed",
            "view-colliding v3 upgrade must fail: {:?}",
            collision_op.record.result
        );
        let col_err = collision_op
            .record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .expect("collision error");
        assert_eq!(col_err.reason, sw_extensions::upgrade::ROLLED_BACK);
        assert_eq!(
            std::fs::read_to_string(&current_file)
                .expect("read .current after failed upgrade")
                .trim(),
            v2_hex,
            ".current must remain on v2 after pre-commit declaration collision"
        );
        let still_v2_op = submit_and_settle(
            daemon,
            person.clone(),
            "produce-alpha-still-v2",
            PRODUCE_CAP,
            json!({
                "id": "alpha-item-2b",
                "resource": "shared-res",
                "sock_path": stock.daemon_socket.to_string_lossy(),
            }),
            alpha.clone(),
        )
        .await;
        assert_eq!(still_v2_op.record.state.as_str(), "succeeded");
        assert_eq!(
            still_v2_op
                .record
                .result
                .as_ref()
                .expect("still v2 result")
                .output["version"],
            json!("2.0.0"),
            "previous v2 generation must remain active and serving after declaration collision"
        );

        // 5c. Symlink at `.previous` root itself MUST be refused on rollback with ROLLED_BACK.
        #[cfg(unix)]
        {
            let prev_dir = state_bundles.join(ACME_BUNDLE).join(".previous");
            let decoy = tmp.path().join("decoy-previous");
            std::fs::create_dir_all(&decoy).expect("mkdir decoy");
            std::fs::write(decoy.join("manifest.json"), b"{}").expect("write decoy manifest");
            let _ = std::fs::remove_dir_all(&prev_dir);
            std::os::unix::fs::symlink(&decoy, &prev_dir).expect("symlink .previous");
            let sym_rb = submit_and_settle(
                daemon,
                person.clone(),
                "rollback-acme-symlink-previous",
                sw_kernel::bundle::UPGRADE,
                json!({"bundle": ACME_BUNDLE, "action": "rollback"}),
                default_ctx.clone(),
            )
            .await;
            assert_eq!(sym_rb.record.state.as_str(), "failed");
            let sym_err = sym_rb
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .expect("symlink rollback error");
            assert_eq!(sym_err.reason, sw_extensions::upgrade::ROLLED_BACK);
            assert!(
                sym_err.message.contains("refusing symlink"),
                "expected symlink refusal, got {}",
                sym_err.message
            );
            let _ = std::fs::remove_file(&prev_dir);
            assert_eq!(
                std::fs::read_to_string(&current_file)
                    .expect("read .current after symlink rollback")
                    .trim(),
                v2_hex
            );
        }

        // 6. STOP and RESTART the stock daemon from disk (v1 still in config/bundles, v2 + .current
        //    in state/bundles): proves unified bundle store root, `.current` selection at boot
        //    without explicit digest, updated FoldSpec view, dropped v1 views/rules stay absent,
        //    and preserved consumer_cursors!
        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
        drop(stock._listener);

        let restarted = start_stock_daemon_with_runtime(
            tmp.path(),
            &state_bundles,
            runtime_cfg(),
            allow_policy(&["default", "alpha", "beta"]),
            Vec::new(),
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon2 = &restarted.started.daemon;
        let daemon2_principal = Principal::Daemon(daemon2.info().id);
        let restart_start = submit_and_settle(
            daemon2,
            daemon2_principal,
            "start-acme-after-restart",
            sw_kernel::bundle::START,
            json!({"bundle": ACME_BUNDLE}),
            default_ctx,
        )
        .await;
        assert_eq!(
            restart_start.record.state.as_str(),
            "succeeded",
            "boot start with multiple generations must select .current (v2): {:?}",
            restart_start.record.result
        );
        let alpha_v2_after_restart = submit_and_settle(
            daemon2,
            person,
            "produce-alpha-v2-restarted",
            PRODUCE_CAP,
            json!({
                "id": "alpha-item-3",
                "resource": "shared-res",
                "sock_path": restarted.daemon_socket.to_string_lossy(),
            }),
            alpha.clone(),
        )
        .await;
        assert_eq!(
            alpha_v2_after_restart.record.state.as_str(),
            "succeeded",
            "alpha v2 after restart: {:?}",
            alpha_v2_after_restart.record.result
        );
        let restarted_out = &alpha_v2_after_restart
            .record
            .result
            .as_ref()
            .expect("restarted result")
            .output;
        assert_eq!(
            restarted_out["version"],
            json!("2.0.0"),
            "restarted stock daemon must boot v2 from state/bundles/.current"
        );
        assert_eq!(
            restarted_out["cursor_seq"],
            json!(7),
            "consumer cursor must survive daemon restart"
        );
        let restarted_view = daemon2
            .view(ViewRequest {
                view: "acme-items".into(),
                context: alpha,
                ..ViewRequest::default()
            })
            .await
            .expect("acme-items view after restart");
        let restarted_ids: Vec<&str> = restarted_view
            .rows
            .iter()
            .filter_map(|r| r["current"]["id"].as_str().or_else(|| r["id"].as_str()))
            .collect();
        assert!(
            restarted_ids.contains(&"alpha-item-3"),
            "restarted FoldSpec (/rows_v2) must fold alpha-item-3: {restarted_ids:?}"
        );
        // Views and notification rules dropped by `.current` (v2) MUST NOT be resurrected on
        // restart even though v1 is still present on disk in `config/bundles`.
        let legacy_view_err = daemon2
            .view(ViewRequest {
                view: "acme-legacy-only".into(),
                ..ViewRequest::default()
            })
            .await
            .expect_err("v1 view dropped by .current v2 must not be resurrected at boot");
        assert!(
            legacy_view_err.to_string().contains("acme-legacy-only")
                || legacy_view_err.to_string().contains("unknown")
                || legacy_view_err.to_string().contains("no View"),
            "unexpected error for dropped legacy view: {legacy_view_err}"
        );
        assert!(
            restarted
                .ext
                .modules()
                .bundle_view_decls()
                .iter()
                .all(|(_, d)| d.fold.view != "acme-legacy-only"),
            "bundle_view_decls must exclude v1 views dropped by .current v2"
        );
        assert!(
            restarted
                .ext
                .modules()
                .bundle_notification_rules()
                .iter()
                .all(|(_, r)| r.id != "acme-legacy-rule"),
            "bundle_notification_rules must exclude v1 rules dropped by .current v2"
        );

        // 7. Confinement matrix check (Linux Tier-1/Tier-2 ok; macOS Tier-1 ok, Tier-2 refused SW_CONFINEMENT_UNSUPPORTED_HOST).
        assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::First, false).is_ok());
        assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::Second, true).is_ok());
        assert!(Confine::check_matrix(Mechanism::SandboxExec, Tier::First, false).is_ok());
        let mac_err = Confine::check_matrix(Mechanism::SandboxExec, Tier::Second, false)
            .expect_err("macOS Tier-2 must fail closed");
        assert_eq!(mac_err.reason, CONFINEMENT_UNSUPPORTED_HOST);
    });
}
