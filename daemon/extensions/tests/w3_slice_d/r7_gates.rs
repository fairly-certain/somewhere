//! Wave-3 Slice W3-R7-A stock-daemon acceptance gates:
//!   1. Real-host Protocol 2 observer discovering failed Operations via built-in `operations`
//!      View, enforcing cross-Context isolation, delivering `kernel.operation.note.v1` as
//!      `agent:bundle/<id>`, and advancing `consumer_cursors` only after note delivery succeeds.
//!   2. Transactional upgrade rollback restoring old Views, `.current`, and live v1 process when
//!      disk commit fails AFTER `replace_declarations_pre_commit` has already swapped kernel Views.
//!   3. Reloaded generation (`stop -> overwrite v2 on disk -> start`) immediately attaching v2's
//!      `RoleSession` so `Roles::serving_code_host_in` routes to v2 without restart.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_bundle::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind, CodeLookupResult,
    CodeVerb, PipelineRun, ProposeRequest, RepositoryRef,
};
use sw_bundle::frame::{self, Conn};
use sw_bundle::serve::{RoleRouter, serve_roles_with};
use sw_compute::ProviderError;
use sw_extensions::installed;
use sw_extensions::upgrade::{BundleFetcher, FetchError, FetchRequest, FetchedBundle};
use sw_kernel::{
    Body, CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectError,
    EffectFuture, Execute, Principal, ProviderClass, Receipt, SchemaDoc, ViewRequest, reason,
};
use tokio::io::BufReader;

use crate::{
    allow_policy, obj_schema, sha256_hex, start_stock_daemon_with_runtime, submit_and_settle,
    write_wrapper,
};

const REAL_OBS_BUNDLE: &str = "r7-real-observer";
const REAL_OBS_POLL_CAP: &str = "r7.observer.poll.v1";
const FAILING_CAP: &str = "r7.fail-target.v1";

pub(super) const TX_BUNDLE: &str = "r7-tx-pack";
pub(super) const TX_PING_CAP: &str = "r7.tx.ping.v1";

const RELOAD_ROLE_BUNDLE: &str = "r7-reload-code";

// ---------------------------------------------------------------------------
// Subprocess entry points (dispatched from w3_slice_d_gates::main)
// ---------------------------------------------------------------------------

pub(crate) fn run_real_observer_subprocess(args: &[String]) -> i32 {
    let digest = args.first().cloned().unwrap_or_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": [REAL_OBS_POLL_CAP],
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true})));
                }
                frame::INVOKE => {
                    let args = &req.params["arguments"];
                    let forbidden_cross_ctx_op = args["cross_ctx_op"].as_str().map(str::to_owned);
                    let conn_bg = conn.clone();
                    // Answer the trigger call FIRST so `active_calls` drains and the observer runs
                    // its real background poll (`call_token: None` -> `agent:bundle/r7-real-observer`)!
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "output": {"triggered": true},
                            "summary": "background observer poll scheduled",
                        })),
                    );
                    tokio::spawn(run_background_observer_poll(
                        conn_bg,
                        forbidden_cross_ctx_op,
                    ));
                }
                _ => {
                    let _ = conn.answer(
                        req.id,
                        Err(frame::RpcError {
                            code: frame::METHOD_NOT_FOUND,
                            message: "unsupported".into(),
                            data: None,
                        }),
                    );
                }
            }
        }
    });
    0
}

async fn run_background_observer_poll(conn_bg: Conn, forbidden_cross_ctx_op: Option<String>) {
    let mut view_resp = None;
    for _ in 0..200 {
        match conn_bg
            .call(
                frame::HOST_VIEW,
                json!({
                    "view": "operations",
                    "arguments": {"after_seq": "0"},
                }),
            )
            .await
        {
            Ok(v) => {
                view_resp = Some(v);
                break;
            }
            Err(_) => tokio::task::yield_now().await,
        }
    }
    let view = view_resp.expect("background host.view(operations)");
    let rows = view["rows"].as_array().expect("operations rows array");

    // Cross-Context op MUST NOT be visible in this Context's `operations` View.
    if let Some(cross_id) = &forbidden_cross_ctx_op {
        assert!(
            rows.iter()
                .all(|r| r["id"].as_str() != Some(cross_id.as_str())),
            "cross-context operation {cross_id} leaked into operations view!"
        );
        // Attempting to note the cross-Context op MUST be refused!
        let cross_err = conn_bg
            .call(
                frame::HOST_INVOKE,
                json!({
                    "capability": sw_kernel::describe::NOTE,
                    "key": format!("cross-note-{cross_id}"),
                    "arguments": {
                        "operation": cross_id,
                        "text": "should be refused across contexts",
                    },
                    "wait": true,
                }),
            )
            .await;
        assert!(
            cross_err.is_err(),
            "cross-context note delivery must be refused, got {cross_err:?}"
        );
    }

    // Find the real failed Operation row (`id`, `seq > 0`, `cursor`, `state == "failed"`, `result.error.reason`).
    let failed = rows
        .iter()
        .find(|r| {
            r["capability"].as_str() == Some(FAILING_CAP) && r["state"].as_str() == Some("failed")
        })
        .expect("observer must discover failed operation row");
    let failed_id = failed["id"].as_str().expect("failed id");
    let failed_seq = failed["seq"].as_u64().expect("failed seq");
    let failed_cursor = failed["cursor"].as_str().expect("failed cursor");
    assert!(failed_seq > 0, "failed op seq must be > 0");
    assert!(
        !failed_cursor.is_empty(),
        "failed op cursor must be populated"
    );
    assert_eq!(
        failed["result"]["error"]["reason"].as_str(),
        Some(reason::SW_EFFECT_FAILED.as_str()),
        "failed op row must expose result.error.reason"
    );

    // Deliver `kernel.operation.note.v1` BEFORE acking cursor!
    let note_resp = conn_bg
        .call(
            frame::HOST_INVOKE,
            json!({
                "capability": sw_kernel::describe::NOTE,
                "key": format!("obs-note-{failed_id}"),
                "arguments": {
                    "operation": failed_id,
                    "text": format!("diagnosed failure at seq={failed_seq}"),
                },
                "wait": true,
            }),
        )
        .await
        .expect("host.invoke(kernel.operation.note.v1) must succeed");
    assert_eq!(note_resp["state"].as_str(), Some("succeeded"));
    assert_eq!(note_resp["existing"].as_bool(), Some(false));

    // Only AFTER note delivery succeeds, advance consumer_cursors!
    let ack = conn_bg
        .call(
            frame::HOST_CURSOR_ACK,
            json!({
                "stream": "operations",
                "seq": failed_seq,
                "cursor": failed_cursor,
            }),
        )
        .await
        .expect("host.cursor.ack after note");
    assert_eq!(ack["seq"].as_u64(), Some(failed_seq));
}

pub(crate) fn run_tx_subprocess(args: &[String]) -> i32 {
    let version = args.first().cloned().unwrap_or_else(|| "1.0.0".into());
    let digest = args.get(1).cloned().unwrap_or_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        let mut hello_marker: Option<String> = None;
        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    hello_marker = req.params["settings"]["marker"].as_str().map(str::to_owned);
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": [TX_PING_CAP],
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true})));
                }
                frame::INVOKE => {
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "data": {
                                "version": version,
                                "marker": hello_marker,
                                "rows": [{"id": format!("ping-{version}"), "version": version}],
                            },
                            "summary": format!("tx-pack {version}"),
                        })),
                    );
                }
                _ => {
                    let _ = conn.answer(
                        req.id,
                        Err(frame::RpcError {
                            code: frame::METHOD_NOT_FOUND,
                            message: "unsupported".into(),
                            data: None,
                        }),
                    );
                }
            }
        }
    });
    0
}

#[derive(Debug)]
struct VersionedCodeKind {
    version: String,
}

impl CodeKind for VersionedCodeKind {
    const NAME: &'static str = "reload-git";
    const VERBS: &'static [CodeVerb] = &[CodeVerb::Resolve, CodeVerb::Pipelines];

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
            https_url: format!("https://reload.example/{repository}.git"),
            ssh_url: format!("git@reload.example:{repository}.git"),
            default_branch: format!("branch-{}", self.version),
            web_url: format!("https://reload.example/{repository}"),
            broker_destination: None,
        })
    }

    async fn branch(&self, _: &str, _: &BranchRequest) -> Result<BranchReceipt, ProviderError> {
        unreachable!()
    }
    async fn propose(&self, _: &str, _: &ProposeRequest) -> Result<ChangeRequest, ProviderError> {
        unreachable!()
    }
    async fn changes(&self, _: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
        unreachable!()
    }
    async fn pipelines(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<Vec<PipelineRun>, ProviderError> {
        Ok(vec![PipelineRun {
            id: format!("pipe-{}", self.version),
            repository: repository.to_owned(),
            reference: reference.to_owned(),
            state: "success".into(),
            web_url: None,
            jobs: Vec::new(),
            published_versions: vec![self.version.clone()],
        }])
    }
    async fn lookup(&self, _: &str) -> Result<CodeLookupResult, ProviderError> {
        unreachable!()
    }
}

pub(crate) fn run_reload_code_subprocess(args: &[String]) -> i32 {
    let version = args.first().cloned().unwrap_or_else(|| "1.0.0".into());
    let digest = args.get(1).cloned().unwrap_or_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let _ = serve_roles_with(
            move |_deps| {
                RoleRouter::new(RELOAD_ROLE_BUNDLE, digest.clone()).with_code(VersionedCodeKind {
                    version: version.clone(),
                })
            },
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await;
    });
    0
}

// ---------------------------------------------------------------------------
// Gate 1: Real Host Observer Acceptance Gate (Item 1)
// ---------------------------------------------------------------------------

struct AlwaysFail;

impl Execute for AlwaysFail {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                reason::SW_EFFECT_FAILED,
                "simulated build failure for observer",
            ))
        })
    }
}

fn failing_decl() -> CapabilityDecl {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(FAILING_CAP).expect("cap"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(AlwaysFail)),
        "synth",
    );
    decl.describe.summary = "Always fails for real observer acceptance test.".into();
    decl
}

fn install_real_observer_bundle(bundles_dir: &Path, self_exe: &Path) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let manifest = json!({
        "bundle": REAL_OBS_BUNDLE,
        "version": "1.0.0",
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "host_permissions": {
            "views": ["operations", "operation", "evidence"],
            "capabilities": [sw_kernel::describe::NOTE]
        },
        "provides": [
            {
                "capability": REAL_OBS_POLL_CAP,
                "summary": "Trigger background observer poll.",
                "effect": "repeatable_read",
                "schema_in": schema_digest,
                "schema_out": schema_digest,
                "error_schema": schema_digest,
                "cancellation": ["before_effect", "during_effect"],
                "concurrency": "none",
                "leases": [],
                "when_busy": "reject",
                "steerable": [],
                "timeout_seconds": 30,
                "max_result_bytes": 65536,
                "callers": ["tool"],
                "prerequisites": [],
                "presentation": {"form": "schema", "renderer": null},
                "examples": [{"arguments": {}}],
                "selection": {"use_when": "Triggering observer poll."}
            }
        ]
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest json");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let tmp_wrap = tempfile::tempdir().expect("wrap");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(REAL_OBS_BUNDLE),
        self_exe,
        &["--w3d-real-observer", &manifest_digest.to_string()],
    );
    let exe_sha = sha256_hex(&exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("gen");
    let hex = installed::digest_dir_name(&gen_digest);
    let dir = bundles_dir.join(REAL_OBS_BUNDLE).join(&hex);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join(installed::MANIFEST), manifest_text).expect("write manifest");
    std::fs::write(
        dir.join(installed::SCHEMAS),
        serde_json::to_string_pretty(&schemas).expect("schemas"),
    )
    .expect("write schemas");
    let exe_path = dir.join(REAL_OBS_BUNDLE);
    std::fs::write(&exe_path, &exe_bytes).expect("write exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": REAL_OBS_BUNDLE,
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("write install");
    std::fs::write(
        bundles_dir.join(REAL_OBS_BUNDLE).join(installed::CURRENT),
        hex,
    )
    .expect("write .current");
}

pub(crate) fn run_real_observer_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");
        install_real_observer_bundle(&bundles, &self_exe);

        let alpha: ContextId = "alpha".parse().expect("alpha");
        let beta: ContextId = "beta".parse().expect("beta");
        let person = Principal::Person("example@mac".into());

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default", "alpha", "beta"]),
            vec![failing_decl()],
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;

        // 1. Submit one failing op in Context `alpha` and one in Context `beta`.
        let failed_alpha = submit_and_settle(
            daemon,
            person.clone(),
            "fail-alpha-1",
            FAILING_CAP,
            json!({}),
            alpha.clone(),
        )
        .await;
        assert_eq!(failed_alpha.record.state.as_str(), "failed");
        let failed_beta = submit_and_settle(
            daemon,
            person.clone(),
            "fail-beta-1",
            FAILING_CAP,
            json!({}),
            beta.clone(),
        )
        .await;
        assert_eq!(failed_beta.record.state.as_str(), "failed");

        // 2. Start the observer bundle (registering its capabilities), then invoke its poll trigger
        //    in Context `alpha` so its background observer loop runs bound to Context `alpha`.
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let start_obs = submit_and_settle(
            daemon,
            daemon_principal,
            "start-real-obs",
            sw_kernel::bundle::START,
            json!({"bundle": REAL_OBS_BUNDLE}),
            ContextId::default(),
        )
        .await;
        assert_eq!(
            start_obs.record.state.as_str(),
            "succeeded",
            "observer start must succeed: {:?}",
            start_obs.record.result
        );
        let trigger = submit_and_settle(
            daemon,
            person.clone(),
            "trigger-obs-alpha",
            REAL_OBS_POLL_CAP,
            json!({"cross_ctx_op": failed_beta.record.id.to_string()}),
            alpha.clone(),
        )
        .await;
        assert_eq!(
            trigger.record.state.as_str(),
            "succeeded",
            "observer trigger must succeed: {:?}",
            trigger.record.result
        );

        // 3. Wait reactively on `daemon.feed().changes()` for both the Note AND consumer_cursor!
        let mut changes = daemon.feed().changes();
        let mut noted_op = None;
        let mut cursor_seq = 0u64;
        for _ in 0..5_000 {
            changes.borrow_and_update();
            let op_read = daemon
                .operation(failed_alpha.record.id)
                .await
                .expect("read failed_alpha")
                .expect("failed_alpha present");
            let cur = daemon
                .read_consumer_cursor(alpha.clone(), REAL_OBS_BUNDLE.into(), "operations".into())
                .await
                .expect("read consumer cursor");
            if op_read.record.notes > 0 && cur.as_ref().is_some_and(|c| c.seq > 0) {
                noted_op = Some(op_read);
                cursor_seq = cur.expect("cursor").seq;
                break;
            }
            if op_read.record.notes > 0 {
                // `host.cursor.ack` writes `consumer_cursors` without firing a feed change;
                // yield until the in-flight ack completes rather than blocking on `changes`.
                tokio::task::yield_now().await;
                continue;
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
        let noted_op = noted_op.expect("observer must persist note and advance consumer_cursors");
        assert_eq!(noted_op.record.notes, 1);
        assert!(
            cursor_seq > 0,
            "consumer cursor must advance to failed op seq"
        );

        // Verify the Note entry in the journal is authored by `agent:bundle/r7-real-observer`.
        let expected_author = Principal::Agent {
            harness: "bundle".into(),
            run: REAL_OBS_BUNDLE.into(),
        };
        let note_entry = noted_op
            .journal
            .iter()
            .find_map(|e| match &e.body {
                Body::Note(n) => Some(n),
                _ => None,
            })
            .expect("Body::Note must be persisted in journal");
        assert_eq!(note_entry.by, expected_author);
        assert!(
            note_entry.text.contains("diagnosed failure"),
            "unexpected note text: {}",
            note_entry.text
        );

        // Verify `resume` View includes the persisted note.
        let resume_page = daemon
            .view(ViewRequest {
                view: "resume".into(),
                operation: Some(failed_alpha.record.id),
                context: alpha.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("resume view");
        let resume_text = serde_json::to_string(&resume_page.rows).expect("resume json");
        assert!(
            resume_text.contains("diagnosed failure"),
            "resume view must expose persisted note: {resume_text}"
        );

        // Cross-Context beta op MUST still have 0 notes!
        let beta_after = daemon
            .operation(failed_beta.record.id)
            .await
            .expect("read beta")
            .expect("beta present");
        assert_eq!(
            beta_after.record.notes, 0,
            "beta op must never be noted from alpha"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 2: Transactional Upgrade Rollback Gate (Item 2)
// ---------------------------------------------------------------------------

pub(super) fn build_tx_bundle_parts(
    version: &str,
    view_name: &str,
    claim_type: Option<&str>,
    self_exe: &Path,
) -> (String, String, String, Vec<u8>) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let mut manifest = json!({
        "bundle": TX_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "views": [{
            "view": view_name,
            "capability": TX_PING_CAP,
            "rows": "/rows",
            "key": "/id",
            "replace": false
        }],
        "provides": [{
            "capability": TX_PING_CAP,
            "summary": "Ping tx bundle.",
            "effect": "repeatable_read",
            "schema_in": schema_digest,
            "schema_out": schema_digest,
            "error_schema": schema_digest,
            "cancellation": ["before_effect", "during_effect"],
            "concurrency": "none",
            "leases": [],
            "when_busy": "reject",
            "steerable": [],
            "timeout_seconds": 30,
            "max_result_bytes": 65536,
            "callers": ["tool"],
            "prerequisites": [],
            "presentation": {"form": "schema", "renderer": null},
            "examples": [{"arguments": {}}],
            "selection": {"use_when": "Testing transactional upgrade rollback."}
        }]
    });
    if let Some(ct) = claim_type {
        manifest.as_object_mut().expect("obj").insert(
            "claim_types".into(),
            json!([{
                "name": ct,
                "role": "about",
                "cardinality": "one",
                "object": {"kind": "value", "schema": {"type": "string"}}
            }]),
        );
    }
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    let schemas_text = serde_json::to_string_pretty(&schemas).expect("schemas");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let tmp_wrap = tempfile::tempdir().expect("wrap");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(TX_BUNDLE),
        self_exe,
        &["--w3d-tx", version, &manifest_digest.to_string()],
    );
    (
        manifest_digest.to_string(),
        manifest_text,
        schemas_text,
        exe_bytes,
    )
}

#[derive(Debug)]
pub(super) struct QueueFetcher(pub(super) Mutex<std::collections::VecDeque<FetchedBundle>>);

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

pub(crate) fn run_transactional_upgrade_rollback_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 with `v1-view`.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let hex1 = installed::digest_dir_name(&gen1);
        let bdir = bundles.join(TX_BUNDLE);
        let gen1_dir = bdir.join(&hex1);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        std::fs::write(bdir.join(installed::CURRENT), &hex1).expect("current1");

        // Prepare v2 declaring `v2-only-view` (dropping `v1-view`).
        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-only-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([FetchedBundle {
                manifest_json: m2_text,
                schemas_json: s2_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e2_sha,
                executable_bytes: e2_bytes,
                bundle_sig: None,
                conformance_json: None,
                conformance_sig: None,
                signer: None,
                version: "2.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
            }]),
        )));

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let person = Principal::Person("example@mac".into());
        let default_ctx = ContextId::default();

        // 1. Start v1 and call its capability so v1 is live and `v1-view` has a row.
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let start_tx = submit_and_settle(
            daemon,
            daemon_principal,
            "start-tx-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_tx.record.state.as_str(), "succeeded");
        let p1 = submit_and_settle(
            daemon,
            person.clone(),
            "tx-ping-1",
            TX_PING_CAP,
            json!({}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(p1.record.state.as_str(), "succeeded");
        assert_eq!(
            p1.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        // 2. Make `bundles/r7-tx-pack` read-only (0o555) so staging, spawning, probing, AND
        //    `replace_declarations_pre_commit` ALL RUN AND SUCCEED, then `rotate_backup` /
        //    `install_generation` fails with EACCES!
        std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o555)).expect("chmod ro");
        let up_op = submit_and_settle(
            daemon,
            person.clone(),
            "tx-upgrade-fail-post-decl",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0"}),
            default_ctx.clone(),
        )
        .await;
        // Restore writable perms immediately so cleanup succeeds even if an assertion fails.
        std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o755)).expect("chmod rw");

        assert_eq!(
            up_op.record.state.as_str(),
            "failed",
            "post-declaration disk failure must fail upgrade: {:?}",
            up_op.record.result
        );
        let err = up_op
            .record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .expect("upgrade error");
        assert_eq!(err.reason, sw_extensions::upgrade::ROLLED_BACK);

        // Assert ALL THREE transactional rollback invariants:
        // (i) Old `v1-view` is still served and `v2-only-view` is NOT served.
        let v1_view = daemon
            .view(ViewRequest {
                view: "v1-view".into(),
                ..ViewRequest::default()
            })
            .await
            .expect("v1-view must be restored after post-declaration rollback");
        assert!(
            !v1_view.rows.is_empty(),
            "v1-view must retain its folded row after rollback"
        );
        let v2_view_err = daemon
            .view(ViewRequest {
                view: "v2-only-view".into(),
                ..ViewRequest::default()
            })
            .await
            .expect_err("v2-only-view must NOT remain registered after rollback");
        assert!(
            v2_view_err.to_string().contains("v2-only-view")
                || v2_view_err.to_string().contains("no View"),
            "unexpected v2 view error: {v2_view_err}"
        );

        // (ii) `.current` still points to v1.
        assert_eq!(
            std::fs::read_to_string(bdir.join(installed::CURRENT))
                .expect("read .current")
                .trim(),
            hex1
        );

        // (iii) v1's process is still live and serving capabilities uninterrupted!
        let p1_after = submit_and_settle(
            daemon,
            person,
            "tx-ping-after-rollback",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(p1_after.record.state.as_str(), "succeeded");
        assert_eq!(
            p1_after.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0"),
            "v1 process must keep serving uninterrupted after transactional rollback"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 3: Reloaded Generation Role Session Attachment Gate (Item 3)
// ---------------------------------------------------------------------------

fn write_flat_reload_code_bundle(bundle_dir: &Path, version: &str, self_exe: &Path) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let manifest = json!({
        "bundle": RELOAD_ROLE_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 4},
        "code_role": {
            "kind": "reload-git",
            "verbs": ["resolve", "pipelines"],
            "class": "evidence_only"
        },
        "provides": []
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let tmp_wrap = tempfile::tempdir().expect("wrap");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(RELOAD_ROLE_BUNDLE),
        self_exe,
        &["--w3d-reload-code", version, &manifest_digest.to_string()],
    );
    let exe_sha = sha256_hex(&exe_bytes);
    std::fs::create_dir_all(bundle_dir).expect("mkdir bundle_dir");
    std::fs::write(bundle_dir.join(installed::MANIFEST), manifest_text).expect("manifest");
    std::fs::write(
        bundle_dir.join(installed::SCHEMAS),
        serde_json::to_string_pretty(&schemas).expect("schemas"),
    )
    .expect("schemas");
    let exe_path = bundle_dir.join(RELOAD_ROLE_BUNDLE);
    std::fs::write(&exe_path, &exe_bytes).expect("exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        bundle_dir.join(installed::INSTALL),
        json!({
            "executable": RELOAD_ROLE_BUNDLE,
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("install");
}

pub(crate) fn run_reloaded_role_session_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(RELOAD_ROLE_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        // 1. Install v1 on disk and start stock daemon.
        write_flat_reload_code_bundle(&bundle_dir, "1.0.0", &self_exe);
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let default_ctx = ContextId::default();

        // Start v1 and confirm `Roles::serving_code_host_in` routes to v1!
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "start-reload-v1",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let host_v1 = stock
            .ext
            .roles()
            .serving_code_host_in(&default_ctx)
            .expect("v1 code host must be serving");
        let resolved_v1 = host_v1.resolve("acme/repo").await.expect("v1 resolve");
        assert_eq!(resolved_v1.default_branch, "branch-1.0.0");

        // 2. Stop v1, overwrite on disk with v2 (new digest!), and start again.
        let stop_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "stop-reload-v1",
            sw_kernel::bundle::STOP,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop_v1.record.state.as_str(), "succeeded");

        write_flat_reload_code_bundle(&bundle_dir, "2.0.0", &self_exe);

        let start_v2 = submit_and_settle(
            daemon,
            daemon_principal,
            "start-reload-v2",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v2.record.state.as_str(),
            "succeeded",
            "reloaded v2 start must succeed: {:?}",
            start_v2.record.result
        );

        // 3. `Roles::serving_code_host_in` MUST immediately route to v2!
        let host_v2 = stock
            .ext
            .roles()
            .serving_code_host_in(&default_ctx)
            .expect("reloaded v2 code host must attach to RoleSession immediately");
        let resolved_v2 = host_v2.resolve("acme/repo").await.expect("v2 resolve");
        assert_eq!(
            resolved_v2.default_branch, "branch-2.0.0",
            "Roles must route to newly reloaded v2 generation immediately after start"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 4: Real Shipped TypeScript `forge-doctor` Bundle + Real Rust Daemon E2E
// ---------------------------------------------------------------------------

const DOCTOR_HEALTH_CAP: &str = "doctor.health.v1";

fn find_bun_executable() -> Option<std::path::PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("bun");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = std::path::PathBuf::from(home).join(".bun/bin/bun");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn install_shipped_doctor_bundle(
    bundles_dir: &Path,
    bun: &Path,
    manifest_ts: &Path,
    index_ts: &Path,
) -> String {
    let stage = tempfile::tempdir().expect("doctor stage dir");
    let status = std::process::Command::new(bun)
        .arg("-e")
        .arg("const mod = await import(process.argv[1]); mod.writeDoctorManifest(process.argv[2]);")
        .arg(manifest_ts)
        .arg(stage.path())
        .status()
        .expect("run bun writeDoctorManifest");
    assert!(
        status.success(),
        "bun writeDoctorManifest failed with {status}"
    );

    let manifest_text =
        std::fs::read_to_string(stage.path().join(installed::MANIFEST)).expect("read manifest");
    let schemas_text =
        std::fs::read_to_string(stage.path().join(installed::SCHEMAS)).expect("read schemas");
    let manifest_val: serde_json::Value =
        serde_json::from_str(&manifest_text).expect("parse manifest");
    let bundle_id = manifest_val["bundle"]
        .as_str()
        .expect("manifest.bundle string")
        .to_owned();
    let manifest_digest =
        sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("manifest digest");

    let index_str = index_ts.to_string_lossy().into_owned();
    let exe_bytes = write_wrapper(&stage.path().join(&bundle_id), bun, &[&index_str]);
    let exe_sha = sha256_hex(&exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("generation");
    let hex = installed::digest_dir_name(&gen_digest);

    let dir = bundles_dir.join(&bundle_id).join(&hex);
    std::fs::create_dir_all(&dir).expect("mkdir doctor gen");
    std::fs::write(dir.join(installed::MANIFEST), manifest_text).expect("write manifest");
    std::fs::write(dir.join(installed::SCHEMAS), schemas_text).expect("write schemas");
    let exe_path = dir.join(&bundle_id);
    std::fs::write(&exe_path, &exe_bytes).expect("write wrapper");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod wrapper");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": bundle_id,
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("write install.json");
    std::fs::write(bundles_dir.join(&bundle_id).join(installed::CURRENT), hex)
        .expect("write .current");
    bundle_id
}

async fn wait_for_doctor_note_and_cursor(
    daemon: &sw_core::Daemon,
    person: &Principal,
    bundle_id: &str,
    failed_op: sw_kernel::OperationId,
    failed_seq: u64,
) -> (sw_core::OperationRead, u64) {
    let default_ctx = ContextId::default();
    let mut changes = daemon.feed().changes();
    let mut noted_op = None;
    for _ in 0..200 {
        changes.borrow_and_update();
        let op_read = daemon
            .operation(failed_op)
            .await
            .expect("read failed_op")
            .expect("failed_op present");
        if op_read.record.notes > 0 {
            noted_op = Some(op_read);
            break;
        }
        if changes.changed().await.is_err() {
            break;
        }
    }
    let noted_op = noted_op.expect("real forge-doctor must persist note on failed_op");

    for attempt in 0..50usize {
        if let Some(cur) = daemon
            .read_consumer_cursor(default_ctx.clone(), bundle_id.to_owned(), "faults".into())
            .await
            .expect("read consumer cursor")
            && cur.seq >= failed_seq
        {
            return (noted_op, cur.seq);
        }
        // Round-trip a lightweight read-only health call through bun's event loop so
        // `host.cursor.ack` queued immediately after `kernel.operation.note.v1` flushes
        // into SQLite without using real-time sleeps.
        let health = submit_and_settle(
            daemon,
            person.clone(),
            &format!("doctor-cursor-sync-{attempt}"),
            DOCTOR_HEALTH_CAP,
            json!({"check_daemon": false}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            health.record.state.as_str(),
            "succeeded",
            "doctor.health.v1 sync must succeed: {:?}",
            health.record.result
        );
    }
    let cur_seq = daemon
        .read_consumer_cursor(default_ctx, bundle_id.to_owned(), "faults".into())
        .await
        .expect("read final consumer cursor")
        .map_or(0, |c| c.seq);
    (noted_op, cur_seq)
}

pub(crate) fn run_real_shipped_doctor_ts_gate() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let index_ts = repo_root.join("providers/doctor/src/index.ts");
    let manifest_ts = repo_root.join("providers/doctor/src/manifest.ts");
    if !index_ts.is_file() || !manifest_ts.is_file() {
        // Wave 4 extracts `providers/doctor/` out of tree; return early cleanly when absent.
        return;
    }
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    if let Err(why) = sw_extensions::scope::available(runtime_dir.as_deref()) {
        // `forge-doctor`'s shipped manifest declares memory/CPU/task limits requiring a Linux
        // systemd user scope; skip cleanly on macOS or headless containers without a user bus.
        eprintln!("skipping real_shipped_doctor_ts_bundle gate: {why}");
        return;
    }
    let bun = find_bun_executable()
        .expect("bun must be available when providers/doctor/src/index.ts is present in tree");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let bundle_id = install_shipped_doctor_bundle(&bundles, &bun, &manifest_ts, &index_ts);

        let default_ctx = ContextId::default();
        let person = Principal::Person("example@mac".into());
        let mut runtime = sw_extensions::RuntimeConfig::default();
        runtime
            .bundle_settings
            .insert(bundle_id.clone(), json!({"enabled": true}));

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            runtime,
            allow_policy(&["default"]),
            vec![failing_decl()],
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;

        // 1. Submit a real failing Operation and capture its ID and operations-view `seq`.
        let failed = submit_and_settle(
            daemon,
            person.clone(),
            "doctor-e2e-fail-1",
            FAILING_CAP,
            json!({}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(failed.record.state.as_str(), "failed");
        let failed_id = failed.record.id;
        let ops_page = daemon
            .view(ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([("after_seq".into(), "0".into())]),
                context: default_ctx.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("operations view");
        let failed_seq = ops_page
            .rows
            .iter()
            .find(|r| r["id"].as_str() == Some(failed_id.to_string().as_str()))
            .and_then(|r| r["seq"].as_u64())
            .expect("failed op must appear in operations view with positive seq");
        assert!(failed_seq > 0, "failed op seq must be > 0");

        // 2. Start the real TypeScript `forge-doctor` bundle via `kernel.module.start.v1`.
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let start_doctor = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "start-real-doctor",
            sw_kernel::bundle::START,
            json!({"bundle": bundle_id}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_doctor.record.state.as_str(),
            "succeeded",
            "forge-doctor start must succeed: {:?}",
            start_doctor.record.result
        );

        // 3. Wait reactively for the real TypeScript Doctor observer to diagnose `failed_id`,
        //    persist a `Body::Note` authored by `agent:bundle/forge-doctor`, and advance
        //    `consumer_cursors` for `(bundle_id, "faults")` to `seq >= failed_seq`.
        let (noted_op, cursor_seq) =
            wait_for_doctor_note_and_cursor(daemon, &person, &bundle_id, failed_id, failed_seq)
                .await;

        let expected_author = Principal::Agent {
            harness: "bundle".into(),
            run: bundle_id.clone(),
        };
        let note_entry = noted_op
            .journal
            .iter()
            .find_map(|e| match &e.body {
                Body::Note(n) => Some(n),
                _ => None,
            })
            .expect("Body::Note must be persisted in failed_op SQLite journal");
        assert_eq!(note_entry.by, expected_author);
        assert!(
            note_entry.text.contains("[forge-doctor non-authoritative]"),
            "persisted doctor note must carry non-authoritative marker, got: {}",
            note_entry.text
        );
        assert!(
            cursor_seq >= failed_seq,
            "consumer_cursors for ({bundle_id}, faults) must advance to >= {failed_seq}, got {cursor_seq}"
        );

        // 4. Stop `forge-doctor` and prove `Host::stop` closing stdin causes `DoctorRpcServer`
        //    to exit cleanly in < 1500ms (measured from the daemon's own SystemClock journal
        //    timestamps, proving it never hits the 2000ms STOP_WAIT kill_group timeout).
        let stop_doctor = submit_and_settle(
            daemon,
            daemon_principal,
            "stop-real-doctor",
            sw_kernel::bundle::STOP,
            json!({"bundle": bundle_id}),
            default_ctx,
        )
        .await;
        assert_eq!(
            stop_doctor.record.state.as_str(),
            "succeeded",
            "forge-doctor stop must succeed: {:?}",
            stop_doctor.record.result
        );
        let stop_started_at = stop_doctor
            .journal
            .first()
            .expect("stop journal start entry")
            .at;
        let stop_settled_at = stop_doctor
            .journal
            .last()
            .expect("stop journal settled entry")
            .at;
        let stop_elapsed_ms = stop_settled_at.duration_since(stop_started_at).as_millis();
        assert!(
            stop_elapsed_ms < 1500,
            "forge-doctor must exit cleanly on stdin EOF in < 1500ms (not hit 2000ms STOP_WAIT), took {stop_elapsed_ms}ms"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 5: Symlink `.current` Preservation on Upgrade Rollback (W3-R8-A Item 2a)
// ---------------------------------------------------------------------------

pub(crate) fn run_symlink_current_rollback_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 in `<bundle>/<hex1>/` and point `.current` as a SYMLINK to `<hex1>`.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let hex1 = installed::digest_dir_name(&gen1);
        let bdir = bundles.join(TX_BUNDLE);
        let gen1_dir = bdir.join(&hex1);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        let current_ptr = bdir.join(installed::CURRENT);
        std::os::unix::fs::symlink(&hex1, &current_ptr).expect("symlink .current");

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-only-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([FetchedBundle {
                manifest_json: m2_text,
                schemas_json: s2_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e2_sha,
                executable_bytes: e2_bytes,
                bundle_sig: None,
                conformance_json: None,
                conformance_sig: None,
                signer: None,
                version: "2.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
            }]),
        )));

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let person = Principal::Person("example@mac".into());
        let default_ctx = ContextId::default();

        let start_tx = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "start-sym-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_tx.record.state.as_str(), "succeeded");
        let p1 = submit_and_settle(
            daemon,
            person.clone(),
            "sym-ping-1",
            TX_PING_CAP,
            json!({}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(p1.record.state.as_str(), "succeeded");

        // Place a symlink inside `gen1_dir` so `rotate_backup` fails AFTER
        // `replace_declarations_pre_commit` while `bdir` remains writable!
        let poison = gen1_dir.join("poison-symlink");
        std::os::unix::fs::symlink("/nonexistent", &poison).expect("poison symlink");
        let up_op = submit_and_settle(
            daemon,
            person.clone(),
            "sym-upgrade-fail",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0"}),
            default_ctx.clone(),
        )
        .await;
        let _ = std::fs::remove_file(&poison);
        assert_eq!(up_op.record.state.as_str(), "failed");

        // `.current` MUST STILL be a symlink pointing directly to `<hex1>` (never deleted!).
        let meta =
            std::fs::symlink_metadata(&current_ptr).expect(".current symlink must still exist");
        assert!(
            meta.file_type().is_symlink(),
            ".current must remain a symlink after rollback"
        );
        assert_eq!(
            std::fs::read_link(&current_ptr).expect("read_link"),
            Path::new(&hex1)
        );
        // `v1-view` remains live and v1 keeps serving.
        let v1_view = daemon
            .view(ViewRequest {
                view: "v1-view".into(),
                ..ViewRequest::default()
            })
            .await
            .expect("v1-view restored");
        assert!(!v1_view.rows.is_empty());
        let p1_after = submit_and_settle(
            daemon,
            person,
            "sym-ping-after",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(p1_after.record.state.as_str(), "succeeded");
        assert_eq!(
            p1_after.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 6: Rollback Failure Preserves `.previous` Backup for Retry (W3-R8-A Item 2b)
// ---------------------------------------------------------------------------

pub(crate) fn run_rollback_preserves_previous_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let hex1 = installed::digest_dir_name(&gen1);
        let bdir = bundles.join(TX_BUNDLE);
        let gen1_dir = bdir.join(&hex1);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        std::fs::write(bdir.join(installed::CURRENT), &hex1).expect("current1");

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-only-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([FetchedBundle {
                manifest_json: m2_text,
                schemas_json: s2_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e2_sha,
                executable_bytes: e2_bytes,
                bundle_sig: None,
                conformance_json: None,
                conformance_sig: None,
                signer: None,
                version: "2.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
            }]),
        )));

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let person = Principal::Person("example@mac".into());
        let default_ctx = ContextId::default();

        // 1. Start v1 and upgrade cleanly to v2 so `.previous` holds v1.
        let start_v1 = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "rb-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "rb-upgrade-v2",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            up_v2.record.state.as_str(),
            "succeeded",
            "initial upgrade to v2 must succeed: {:?}",
            up_v2.record.result
        );
        let prev_dir = bdir.join(".previous");
        assert!(
            prev_dir.join(installed::MANIFEST).is_file(),
            ".previous must exist after v1 -> v2 upgrade"
        );

        // 2. Block `write_current_pointer`'s `.current.upgrade.tmp` with a directory so
        //    `UpgradeAction::Rollback` fails INSIDE `commit_generation_transactional` (even when
        //    existing `<bundle>/<hex1>` is reused in-place!).
        let blocked_tmp = bdir.join(".current.upgrade.tmp");
        std::fs::create_dir_all(&blocked_tmp).expect("mkdir blocked tmp");

        let rb_fail = submit_and_settle(
            daemon,
            person.clone(),
            "rb-attempt-1-fail",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        // Remove obstacle immediately.
        std::fs::remove_dir_all(&blocked_tmp).expect("remove blocked");

        assert_eq!(
            rb_fail.record.state.as_str(),
            "failed",
            "blocked rollback must fail cleanly: {:?}",
            rb_fail.record.result
        );
        // `.previous` MUST STILL BE INTACT!
        assert!(
            prev_dir.join(installed::MANIFEST).is_file(),
            ".previous must NOT be deleted when Rollback fails before commit completes"
        );

        // 3. Retry Rollback now that obstacle is removed -> MUST SUCCEED and restore v1!
        let rb_ok = submit_and_settle(
            daemon,
            person.clone(),
            "rb-attempt-2-succeed",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            rb_ok.record.state.as_str(),
            "succeeded",
            "retry of rollback must succeed using preserved .previous: {:?}",
            rb_ok.record.result
        );
        let p_after = submit_and_settle(
            daemon,
            person,
            "rb-ping-after",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(p_after.record.state.as_str(), "succeeded");
        assert_eq!(
            p_after.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 7: Sibling Digest Reinstall Resolves `.current` on Unpinned Start (W3-R8-A Item 3)
// ---------------------------------------------------------------------------

fn write_sibling_reload_code_generation(
    bundle_dir: &Path,
    version: &str,
    self_exe: &Path,
) -> (String, String) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let manifest = json!({
        "bundle": RELOAD_ROLE_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "code_role": {
            "kind": "reload-git",
            "verbs": ["resolve", "pipelines"],
            "class": "evidence_only"
        },
        "provides": []
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let tmp_wrap = tempfile::tempdir().expect("wrap");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(RELOAD_ROLE_BUNDLE),
        self_exe,
        &["--w3d-reload-code", version, &manifest_digest.to_string()],
    );
    let exe_sha = sha256_hex(&exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("gen");
    let hex = installed::digest_dir_name(&gen_digest);
    let gen_dir = bundle_dir.join(&hex);
    std::fs::create_dir_all(&gen_dir).expect("mkdir gen");
    std::fs::write(gen_dir.join(installed::MANIFEST), manifest_text).expect("write manifest");
    std::fs::write(
        gen_dir.join(installed::SCHEMAS),
        serde_json::to_string_pretty(&schemas).expect("schemas"),
    )
    .expect("write schemas");
    let exe_path = gen_dir.join(RELOAD_ROLE_BUNDLE);
    std::fs::write(&exe_path, &exe_bytes).expect("write exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        gen_dir.join(installed::INSTALL),
        json!({
            "executable": RELOAD_ROLE_BUNDLE,
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("write install");
    (gen_digest.to_string(), hex)
}

pub(crate) fn run_sibling_digest_reinstall_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(RELOAD_ROLE_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 in sibling `<bundle>/<v1_hex>/` and point `.current` -> `v1_hex`.
        let (v1_digest, v1_hex) =
            write_sibling_reload_code_generation(&bundle_dir, "1.0.0", &self_exe);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current v1");

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let default_ctx = ContextId::default();

        // 1. Start v1 -> serves `branch-1.0.0`.
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "sib-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let host_v1 = stock
            .ext
            .roles()
            .serving_code_host_in(&default_ctx)
            .expect("v1 code host serving");
        assert_eq!(
            host_v1
                .resolve("acme/repo")
                .await
                .expect("v1 resolve")
                .default_branch,
            "branch-1.0.0"
        );

        // 2. Stop v1, install v2 in sibling `<bundle>/<v2_hex>/` leaving `v1_hex` untouched,
        //    and advance `.current` -> `v2_hex`.
        let stop_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "sib-stop-v1",
            sw_kernel::bundle::STOP,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop_v1.record.state.as_str(), "succeeded");

        let (_v2_digest, v2_hex) =
            write_sibling_reload_code_generation(&bundle_dir, "2.0.0", &self_exe);
        assert_ne!(v1_hex, v2_hex);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v2_hex).expect("write .current v2");
        assert!(
            bundle_dir.join(&v1_hex).join(installed::MANIFEST).is_file(),
            "v1 sibling directory must remain untouched on disk"
        );

        // 3. Unpinned `kernel.module.start.v1` MUST follow `.current` to v2!
        let start_v2 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "sib-start-v2-unpinned",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v2.record.state.as_str(),
            "succeeded",
            "unpinned start must load sibling v2: {:?}",
            start_v2.record.result
        );
        let host_v2 = stock
            .ext
            .roles()
            .serving_code_host_in(&default_ctx)
            .expect("v2 code host must attach immediately");
        assert_eq!(
            host_v2
                .resolve("acme/repo")
                .await
                .expect("v2 resolve")
                .default_branch,
            "branch-2.0.0",
            "unpinned start must resolve sibling .current generation v2"
        );

        // 4. Stop v2 and start EXPLICITLY PINNED to `v1_digest` -> MUST still resolve v1!
        let stop_v2 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "sib-stop-v2",
            sw_kernel::bundle::STOP,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop_v2.record.state.as_str(), "succeeded");

        let start_v1_pinned = submit_and_settle(
            daemon,
            daemon_principal,
            "sib-start-v1-pinned",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE, "digest": v1_digest}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v1_pinned.record.state.as_str(),
            "succeeded",
            "explicit digest-pinned start of v1 must still succeed: {:?}",
            start_v1_pinned.record.result
        );
        let pinned_mod = &start_v1_pinned.record.result.as_ref().expect("res").output["module"];
        assert_eq!(
            pinned_mod["version"],
            json!("1.0.0"),
            "explicit digest-pinned start must resolve v1 rather than following .current to v2"
        );
        assert_eq!(
            pinned_mod["digest"],
            json!(v1_digest),
            "explicit digest-pinned start must stay on v1 digest"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 8: Unreadable Mode-000 `.current` Aborts Upgrade Without Unlinking (W3-R9-A Item 2a)
// ---------------------------------------------------------------------------

fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.trim() == "0")
}

pub(crate) fn run_unreadable_current_pointer_gate() {
    if running_as_root() {
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let hex1 = installed::digest_dir_name(&gen1);
        let bdir = bundles.join(TX_BUNDLE);
        let gen1_dir = bdir.join(&hex1);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        let current_ptr = bdir.join(installed::CURRENT);
        std::fs::write(&current_ptr, &hex1).expect("current1");

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-only-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([FetchedBundle {
                manifest_json: m2_text,
                schemas_json: s2_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e2_sha,
                executable_bytes: e2_bytes,
                bundle_sig: None,
                conformance_json: None,
                conformance_sig: None,
                signer: None,
                version: "2.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
            }]),
        )));

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let person = Principal::Person("example@mac".into());
        let default_ctx = ContextId::default();

        let start_v1 = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "unreadable-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // Make `.current` unreadable (0o000) while `bdir` remains writable!
        std::fs::set_permissions(&current_ptr, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000 .current");
        let up_op = submit_and_settle(
            daemon,
            person.clone(),
            "unreadable-upgrade-v2",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0"}),
            default_ctx.clone(),
        )
        .await;
        // Restore readable perms immediately so assertions and tempdir cleanup succeed.
        let exists_after = std::fs::symlink_metadata(&current_ptr).is_ok();
        if exists_after {
            std::fs::set_permissions(&current_ptr, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644 .current");
        }

        assert_eq!(
            up_op.record.state.as_str(),
            "failed",
            "unreadable .current must abort upgrade: {:?}",
            up_op.record.result
        );
        let err = up_op
            .record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .expect("upgrade error");
        assert_eq!(err.reason, sw_extensions::upgrade::ROLLED_BACK);
        assert!(
            exists_after,
            ".current must NOT be unlinked when snapshot_current_pointer fails with EACCES"
        );
        assert_eq!(
            std::fs::read_to_string(&current_ptr)
                .expect("read .current")
                .trim(),
            hex1
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 9: Failed Upgrade Preserves Pre-Existing `.previous` Backup (W3-R9-A Item 2b)
// ---------------------------------------------------------------------------

pub(crate) fn run_failed_upgrade_preserves_previous_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 on disk.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let hex1 = installed::digest_dir_name(&gen1);
        let bdir = bundles.join(TX_BUNDLE);
        let gen1_dir = bdir.join(&hex1);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        std::fs::write(bdir.join(installed::CURRENT), &hex1).expect("current1");

        // Queue v2 (succeeds, populating `.previous` with v1) AND v3 (blocked during install).
        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let (m3_dig, m3_text, s3_text, e3_bytes) =
            build_tx_bundle_parts("3.0.0", "v3-view", None, &self_exe);
        let e3_sha = sha256_hex(&e3_bytes);
        let gen3 = installed::generation(&m3_dig.parse().expect("digest3"), &e3_sha).expect("gen3");
        let hex3 = installed::digest_dir_name(&gen3);

        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([
                FetchedBundle {
                    manifest_json: m2_text,
                    schemas_json: s2_text,
                    executable_name: TX_BUNDLE.into(),
                    executable_sha256: e2_sha,
                    executable_bytes: e2_bytes,
                    bundle_sig: None,
                    conformance_json: None,
                    conformance_sig: None,
                    signer: None,
                    version: "2.0.0".into(),
                    resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
                },
                FetchedBundle {
                    manifest_json: m3_text,
                    schemas_json: s3_text,
                    executable_name: TX_BUNDLE.into(),
                    executable_sha256: e3_sha,
                    executable_bytes: e3_bytes,
                    bundle_sig: None,
                    conformance_json: None,
                    conformance_sig: None,
                    signer: None,
                    version: "3.0.0".into(),
                    resolved_reference: Some("mock://r7-tx-pack:3.0.0".into()),
                },
            ]),
        )));

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let person = Principal::Person("example@mac".into());
        let default_ctx = ContextId::default();

        // 1. Start v1 and upgrade cleanly to v2 -> `.previous` now holds v1 ("1.0.0").
        let start_v1 = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "prev-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "prev-upgrade-v2",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");
        let prev_manifest = bdir.join(".previous").join(installed::MANIFEST);
        assert!(
            std::fs::read_to_string(&prev_manifest)
                .expect("read .previous manifest")
                .contains("\"1.0.0\""),
            ".previous must hold v1 after v1 -> v2 upgrade"
        );

        // 2. Block v3's `install_generation` via a read-only `.{hex3}.tmp` directory!
        let blocked_tmp = bdir.join(format!(".{hex3}.tmp"));
        std::fs::create_dir_all(&blocked_tmp).expect("mkdir blocked");
        std::fs::write(blocked_tmp.join("lock"), b"x").expect("lock");
        std::fs::set_permissions(&blocked_tmp, std::fs::Permissions::from_mode(0o555))
            .expect("chmod blocked ro");

        let up_v3_fail = submit_and_settle(
            daemon,
            person,
            "prev-upgrade-v3-fail",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "3.0.0"}),
            default_ctx,
        )
        .await;
        std::fs::set_permissions(&blocked_tmp, std::fs::Permissions::from_mode(0o755))
            .expect("chmod blocked rw");
        std::fs::remove_dir_all(&blocked_tmp).expect("rm blocked");

        assert_eq!(up_v3_fail.record.state.as_str(), "failed");
        // Older `.previous` (v1) MUST remain 100% intact (NOT overwritten with v2!) and
        // staging `.previous.next` MUST be cleaned up!
        assert!(
            std::fs::read_to_string(&prev_manifest)
                .expect("read preserved .previous")
                .contains("\"1.0.0\""),
            "failed v2 -> v3 upgrade must preserve older v1 .previous backup intact"
        );
        assert!(
            !bdir.join(".previous.next").exists(),
            ".previous.next staging dir must be removed on failed upgrade"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 10: Isolation-Change Reload Recomputes ProcessKey & Settings (W3-R9-A Item 3a)
// ---------------------------------------------------------------------------

fn write_tx_flat_with_isolation(
    bundle_dir: &Path,
    version: &str,
    with_host_permissions: bool,
    self_exe: &Path,
) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let mut manifest = json!({
        "bundle": TX_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "provides": [{
            "capability": TX_PING_CAP,
            "summary": "Ping tx bundle with hello marker.",
            "effect": "repeatable_read",
            "schema_in": schema_digest,
            "schema_out": schema_digest,
            "error_schema": schema_digest,
            "cancellation": ["before_effect", "during_effect"],
            "concurrency": "none",
            "leases": [],
            "when_busy": "reject",
            "steerable": [],
            "timeout_seconds": 30,
            "max_result_bytes": 65536,
            "callers": ["tool"],
            "prerequisites": [],
            "presentation": {"form": "schema", "renderer": null},
            "examples": [{"arguments": {}}],
            "selection": {"use_when": "Testing isolation-change reload."}
        }]
    });
    if with_host_permissions {
        manifest.as_object_mut().expect("obj").insert(
            "host_permissions".into(),
            json!({
                "views": ["operations"],
                "capabilities": []
            }),
        );
    }
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let tmp_wrap = tempfile::tempdir().expect("wrap");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(TX_BUNDLE),
        self_exe,
        &["--w3d-tx", version, &manifest_digest.to_string()],
    );
    let exe_sha = sha256_hex(&exe_bytes);
    std::fs::create_dir_all(bundle_dir).expect("mkdir bundle_dir");
    std::fs::write(bundle_dir.join(installed::MANIFEST), manifest_text).expect("manifest");
    std::fs::write(
        bundle_dir.join(installed::SCHEMAS),
        serde_json::to_string_pretty(&schemas).expect("schemas"),
    )
    .expect("schemas");
    let exe_path = bundle_dir.join(TX_BUNDLE);
    std::fs::write(&exe_path, &exe_bytes).expect("exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        bundle_dir.join(installed::INSTALL),
        json!({
            "executable": TX_BUNDLE,
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("install");
}

pub(crate) fn run_isolation_change_reload_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 WITHOUT `host_permissions` (shared across contexts -> ProcessKey.context = None).
        write_tx_flat_with_isolation(&bundle_dir, "1.0.0", false, &self_exe);

        let alpha: ContextId = "ctx-alpha".parse().expect("ctx-alpha");
        let mut runtime = sw_extensions::RuntimeConfig::default();
        runtime
            .bundle_settings
            .insert(TX_BUNDLE.into(), json!({"marker": "global-default"}));
        runtime.context_bundle_settings.insert(
            alpha.clone(),
            BTreeMap::from([(TX_BUNDLE.into(), json!({"marker": "alpha-secret"}))]),
        );

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            runtime,
            allow_policy(&["default", "ctx-alpha"]),
            Vec::new(),
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        // 1. Start v1, confirm it runs shared with global settings, then stop.
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "iso-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            ContextId::default(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let p1 = submit_and_settle(
            daemon,
            person.clone(),
            "iso-ping-v1",
            TX_PING_CAP,
            json!({}),
            alpha.clone(),
        )
        .await;
        assert_eq!(p1.record.state.as_str(), "succeeded");
        assert_eq!(
            p1.record.result.as_ref().expect("res").output["marker"],
            json!("global-default")
        );

        let stop_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "iso-stop-v1",
            sw_kernel::bundle::STOP,
            json!({"bundle": TX_BUNDLE}),
            ContextId::default(),
        )
        .await;
        assert_eq!(stop_v1.record.state.as_str(), "succeeded");

        // 2. Overwrite on disk with v2 that ADDS `host_permissions` (now context-isolated!),
        //    then run unpinned `kernel.module.start.v1` in `ctx-alpha`.
        write_tx_flat_with_isolation(&bundle_dir, "2.0.0", true, &self_exe);
        let start_v2 = submit_and_settle(
            daemon,
            daemon_principal,
            "iso-start-v2-alpha",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            alpha.clone(),
        )
        .await;
        assert_eq!(
            start_v2.record.state.as_str(),
            "succeeded",
            "isolation-changing reload must succeed: {:?}",
            start_v2.record.result
        );

        // 3. Invoking in `ctx-alpha` MUST hit the reloaded v2 process isolated to `ctx-alpha`
        //    and carrying `ctx-alpha`'s settings (`"alpha-secret"`, NOT `"global-default"`)!
        let p2 = submit_and_settle(
            daemon,
            person,
            "iso-ping-v2-alpha",
            TX_PING_CAP,
            json!({}),
            alpha,
        )
        .await;
        assert_eq!(p2.record.state.as_str(), "succeeded");
        let out2 = &p2.record.result.as_ref().expect("res").output;
        assert_eq!(out2["version"], json!("2.0.0"));
        assert_eq!(
            out2["marker"],
            json!("alpha-secret"),
            "v2 must receive ctx-alpha settings after ProcessKey recomputation"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 11: Nested `<bundle>/generations/<hex>` Reinstall & Pinned v1 (W3-R9-A Item 3b)
// ---------------------------------------------------------------------------

pub(crate) fn run_nested_generations_reinstall_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(RELOAD_ROLE_BUNDLE);
        let gens_dir = bundle_dir.join("generations");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 under `<bundle>/generations/<v1_hex>/` and point `.current` -> `generations/<v1_hex>`.
        let (v1_digest, v1_hex) =
            write_sibling_reload_code_generation(&gens_dir, "1.0.0", &self_exe);
        std::fs::write(
            bundle_dir.join(installed::CURRENT),
            format!("generations/{v1_hex}"),
        )
        .expect("write .current v1");

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let default_ctx = ContextId::default();

        // 1. Start v1 -> serves `branch-1.0.0`.
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "nested-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let host_v1 = stock
            .ext
            .roles()
            .serving_code_host_in(&default_ctx)
            .expect("v1 code host serving");
        assert_eq!(
            host_v1
                .resolve("acme/repo")
                .await
                .expect("v1 resolve")
                .default_branch,
            "branch-1.0.0"
        );

        // 2. Stop v1, install v2 under `<bundle>/generations/<v2_hex>/` and point `.current`
        //    -> `generations/<v2_hex>` (leaving v1 untouched).
        let stop_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "nested-stop-v1",
            sw_kernel::bundle::STOP,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop_v1.record.state.as_str(), "succeeded");

        let (_v2_digest, v2_hex) =
            write_sibling_reload_code_generation(&gens_dir, "2.0.0", &self_exe);
        std::fs::write(
            bundle_dir.join(installed::CURRENT),
            format!("generations/{v2_hex}"),
        )
        .expect("write .current v2");

        // 3. Unpinned start MUST resolve `generations/<v2_hex>` and serve `branch-2.0.0`!
        let start_v2 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "nested-start-v2",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v2.record.state.as_str(),
            "succeeded",
            "unpinned start must load nested generations/<v2>: {:?}",
            start_v2.record.result
        );
        let host_v2 = stock
            .ext
            .roles()
            .serving_code_host_in(&default_ctx)
            .expect("v2 code host serving");
        assert_eq!(
            host_v2
                .resolve("acme/repo")
                .await
                .expect("v2 resolve")
                .default_branch,
            "branch-2.0.0"
        );

        // 4. Stop v2 and run explicit digest-pinned start for `v1_digest` -> MUST still start v1!
        let stop_v2 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "nested-stop-v2",
            sw_kernel::bundle::STOP,
            json!({"bundle": RELOAD_ROLE_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop_v2.record.state.as_str(), "succeeded");

        let start_v1_pinned = submit_and_settle(
            daemon,
            daemon_principal,
            "nested-start-v1-pinned",
            sw_kernel::bundle::START,
            json!({"bundle": RELOAD_ROLE_BUNDLE, "digest": v1_digest}),
            default_ctx,
        )
        .await;
        assert_eq!(
            start_v1_pinned.record.state.as_str(),
            "succeeded",
            "explicit digest-pinned start of nested v1 must succeed: {:?}",
            start_v1_pinned.record.result
        );
        let pinned_mod = &start_v1_pinned.record.result.as_ref().expect("res").output["module"];
        assert_eq!(pinned_mod["version"], json!("1.0.0"));
        assert_eq!(pinned_mod["digest"], json!(v1_digest));

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 12: Nested `<bundle>/generations/<hex>` Upgrade Preserves Pinned v1 (W3-R10-A Item 3)
// ---------------------------------------------------------------------------

pub(crate) fn run_nested_generations_upgrade_preserves_pinned_v1_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let gens_dir = bundle_dir.join("generations");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 under `<bundle>/generations/<v1_hex>/` and point `.current` -> `generations/<v1_hex>`.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-nested-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_digest = gen1.to_string();
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = gens_dir.join(&v1_hex);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        std::fs::write(
            bundle_dir.join(installed::CURRENT),
            format!("generations/{v1_hex}"),
        )
        .expect("write .current v1");

        // Prepare v2 for `kernel.module.upgrade.v1`.
        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-nested-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([FetchedBundle {
                manifest_json: m2_text,
                schemas_json: s2_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e2_sha,
                executable_bytes: e2_bytes,
                bundle_sig: None,
                conformance_json: None,
                conformance_sig: None,
                signer: None,
                version: "2.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
            }]),
        )));

        let alpha = ContextId::new("ctx-alpha").expect("ctx-alpha");
        let beta = ContextId::new("ctx-beta").expect("ctx-beta");
        let default_ctx = ContextId::default();

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default", "ctx-alpha", "ctx-beta"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        // 1. Start v1 in `ctx-alpha` and confirm v1 serves.
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "nested-upg-start-v1-alpha",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            alpha.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let p1 = submit_and_settle(
            daemon,
            person.clone(),
            "nested-upg-ping-v1-alpha",
            TX_PING_CAP,
            json!({}),
            alpha,
        )
        .await;
        assert_eq!(p1.record.state.as_str(), "succeeded");
        assert_eq!(
            p1.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        // 2. Upgrade to v2 in `default` context.
        let upg = submit_and_settle(
            daemon,
            person.clone(),
            "nested-upg-to-v2-default",
            sw_extensions::upgrade::CAPABILITY,
            json!({
                "bundle": TX_BUNDLE,
                "version": "2.0.0",
                "action": "upgrade"
            }),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            upg.record.state.as_str(),
            "succeeded",
            "upgrade from nested generations/<v1> to v2 must succeed: {:?}",
            upg.record.result
        );
        let p2 = submit_and_settle(
            daemon,
            person,
            "nested-upg-ping-v2-default",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(p2.record.state.as_str(), "succeeded");
        assert_eq!(
            p2.record.result.as_ref().expect("res").output["version"],
            json!("2.0.0")
        );

        // 3. `<bundle>/generations/<v1_hex>` MUST still exist on disk and remain in `offered`,
        //    so `ctx-beta` can still `kernel.module.start.v1` with explicit pinned `digest: v1`!
        assert!(
            gen1_dir.is_dir() && gen1_dir.join(installed::MANIFEST).is_file(),
            "<bundle>/generations/<v1> must remain on disk after upgrade"
        );
        assert!(
            !bundle_dir.join(".previous").join("generations").exists(),
            ".previous backup must never copy generations/ subtree"
        );

        let start_v1_beta = submit_and_settle(
            daemon,
            daemon_principal,
            "nested-upg-start-v1-beta-pinned",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE, "digest": v1_digest}),
            beta,
        )
        .await;
        assert_eq!(
            start_v1_beta.record.state.as_str(),
            "succeeded",
            "ctx-beta must still start pinned v1 from <bundle>/generations/<v1> after upgrade: {:?}",
            start_v1_beta.record.result
        );
        let pinned_mod = &start_v1_beta.record.result.as_ref().expect("res").output["module"];
        assert_eq!(pinned_mod["version"], json!("1.0.0"));
        assert_eq!(pinned_mod["digest"], json!(v1_digest));

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 13: Failed Upgrade Onto Pre-Existing v1 Preserves v1 Directory (W3-R11-A Item 1)
// ---------------------------------------------------------------------------

pub(crate) fn run_failed_upgrade_onto_preexisting_v1_preserves_v1_dir_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 at `<bundle>/<v1_hex>/` with a sentinel file to prove exact preservation.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-preexist-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_digest = gen1.to_string();
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        let sentinel = gen1_dir.join("pinned-sentinel.txt");
        std::fs::write(&sentinel, b"keep-v1-intact").expect("sentinel");
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("current v1");

        // Queue v2 (succeeds) and then v1 again (will fail after `stage_target_generation`).
        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-preexist-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([
                FetchedBundle {
                    manifest_json: m2_text,
                    schemas_json: s2_text,
                    executable_name: TX_BUNDLE.into(),
                    executable_sha256: e2_sha,
                    executable_bytes: e2_bytes,
                    bundle_sig: None,
                    conformance_json: None,
                    conformance_sig: None,
                    signer: None,
                    version: "2.0.0".into(),
                    resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
                },
                FetchedBundle {
                    manifest_json: m1_text,
                    schemas_json: s1_text,
                    executable_name: TX_BUNDLE.into(),
                    executable_sha256: e1_sha,
                    executable_bytes: e1_bytes,
                    bundle_sig: None,
                    conformance_json: None,
                    conformance_sig: None,
                    signer: None,
                    version: "1.0.0".into(),
                    resolved_reference: Some("mock://r7-tx-pack:1.0.0".into()),
                },
            ]),
        )));

        let default_ctx = ContextId::default();
        let beta = ContextId::new("ctx-beta").expect("ctx-beta");
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default", "ctx-beta"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        // 1. Start v1 and upgrade to v2 (leaving `<bundle>/<v1_hex>` on disk).
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "preexist-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "preexist-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");
        assert!(
            sentinel.is_file(),
            "v1 dir must remain on disk after v2 upgrade"
        );

        // 2. Block `.previous.old` with a non-removable read-only subdir so Step 3 fails AFTER
        //    Step 2 (`stage_target_generation`) has stashed `<bundle>/<v1_hex>` -> `.<v1_hex>.old`!
        let prev_old = bundle_dir.join(".previous.old");
        let locked_sub = prev_old.join("locked");
        std::fs::create_dir_all(&locked_sub).expect("mkdir locked");
        std::fs::write(locked_sub.join("guard"), b"block").expect("write guard");
        std::fs::set_permissions(&locked_sub, std::fs::Permissions::from_mode(0o555))
            .expect("chmod locked ro");
        std::fs::set_permissions(&prev_old, std::fs::Permissions::from_mode(0o555))
            .expect("chmod prev_old ro");

        let up_v1_fail = submit_and_settle(
            daemon,
            person.clone(),
            "preexist-up-v1-fail",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;

        std::fs::set_permissions(&prev_old, std::fs::Permissions::from_mode(0o755))
            .expect("chmod prev_old rw");
        std::fs::set_permissions(&locked_sub, std::fs::Permissions::from_mode(0o755))
            .expect("chmod locked rw");
        std::fs::remove_dir_all(&prev_old).expect("rm prev_old");

        assert_eq!(
            up_v1_fail.record.state.as_str(),
            "failed",
            "blocked .previous.old swap must roll back"
        );
        // Pre-existing `<bundle>/<v1_hex>` MUST be restored intact (including sentinel file)!
        assert_eq!(
            std::fs::read(&sentinel).expect("sentinel restored"),
            b"keep-v1-intact",
            "pre-existing v1 directory must be restored intact from .<hex>.old on rollback"
        );
        assert!(
            !bundle_dir.join(format!(".{v1_hex}.old")).exists(),
            "stashed .<hex>.old must be moved back to <hex>"
        );
        // v2 remains serving in `default`, and pinned `v1` still starts cleanly in `ctx-beta`!
        let p2 = submit_and_settle(
            daemon,
            person,
            "preexist-ping-v2",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(p2.record.state.as_str(), "succeeded");
        assert_eq!(
            p2.record.result.as_ref().expect("res").output["version"],
            json!("2.0.0")
        );

        let start_v1_beta = submit_and_settle(
            daemon,
            daemon_principal,
            "preexist-start-v1-beta",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE, "digest": v1_digest}),
            beta,
        )
        .await;
        assert_eq!(
            start_v1_beta.record.state.as_str(),
            "succeeded",
            "pinned v1 must still start after failed upgrade rollback: {:?}",
            start_v1_beta.record.result
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 14: Interrupted `.previous.old` / `.previous.next` Crash Recovery (W3-R11-A Item 2)
// ---------------------------------------------------------------------------

pub(crate) fn run_interrupted_previous_rotation_recovers_on_rollback_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-recover-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("current v1");

        // Queue v2 twice (for `.previous.old` recovery test and `.previous.next` recovery test).
        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-recover-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let v2_fetch = FetchedBundle {
            manifest_json: m2_text,
            schemas_json: s2_text,
            executable_name: TX_BUNDLE.into(),
            executable_sha256: e2_sha,
            executable_bytes: e2_bytes,
            bundle_sig: None,
            conformance_json: None,
            conformance_sig: None,
            signer: None,
            version: "2.0.0".into(),
            resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
        };
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([v2_fetch.clone(), v2_fetch]),
        )));

        let default_ctx = ContextId::default();
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal,
            "recover-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // Case (a): `.current == v2`, `.previous` absent, `.previous.old == v1`, `.previous.next == v2`
        // -> Rollback must recover `v1` from `.previous.old`, discard `.previous.next`, and a second
        //    Rollback must return `NO_PREVIOUS`!
        let up = submit_and_settle(
            daemon,
            person.clone(),
            "recover-up-v2-0",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up.record.state.as_str(), "succeeded");

        let previous_dir = bundle_dir.join(".previous");
        let prev_old = bundle_dir.join(".previous.old");
        let prev_next = bundle_dir.join(".previous.next");
        let cur_v2_dir = installed::current_dir(&bundle_dir).expect("current v2 dir");
        std::fs::rename(&previous_dir, &prev_old).expect("stash v1 into .previous.old");
        std::fs::create_dir_all(&prev_next).expect("mkdir .previous.next");
        for entry in std::fs::read_dir(&cur_v2_dir).expect("readdir v2") {
            let entry = entry.expect("entry");
            let from = entry.path();
            let to = prev_next.join(entry.file_name());
            std::fs::copy(&from, &to).expect("copy v2 file");
            std::fs::set_permissions(&to, entry.metadata().expect("meta").permissions())
                .expect("chmod");
        }
        assert!(!previous_dir.exists() && prev_old.is_dir() && prev_next.is_dir());

        let rb = submit_and_settle(
            daemon,
            person.clone(),
            "recover-rb-0",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            rb.record.state.as_str(),
            "succeeded",
            "rollback must recover .previous.old (v1) and discard .previous.next: {:?}",
            rb.record.result
        );
        assert!(!prev_old.exists() && !prev_next.exists());

        let ping = submit_and_settle(
            daemon,
            person.clone(),
            "recover-ping-v1-0",
            TX_PING_CAP,
            json!({}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(ping.record.state.as_str(), "succeeded");
        assert_eq!(
            ping.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        let rb_second = submit_and_settle(
            daemon,
            person.clone(),
            "recover-rb-second-no-prev",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(rb_second.record.state.as_str(), "failed");
        assert_eq!(
            rb_second
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| e.reason.as_str()),
            Some(sw_extensions::upgrade::NO_PREVIOUS.as_str()),
            "second rollback after consuming .previous must return NO_PREVIOUS"
        );

        // Case (c): Lone `.previous.next == v2` when `.current == v1` and `.previous` is absent
        // -> Rollback must return `NO_PREVIOUS` (MUST NOT promote `.previous.next` or install v2!).
        std::fs::create_dir_all(&prev_next).expect("mkdir lone .previous.next");
        for entry in std::fs::read_dir(&cur_v2_dir).expect("readdir v2") {
            let entry = entry.expect("entry");
            let from = entry.path();
            let to = prev_next.join(entry.file_name());
            std::fs::copy(&from, &to).expect("copy v2 file");
            std::fs::set_permissions(&to, entry.metadata().expect("meta").permissions())
                .expect("chmod");
        }
        assert!(!previous_dir.exists() && !prev_old.exists() && prev_next.is_dir());

        let rb_lone_next = submit_and_settle(
            daemon,
            person.clone(),
            "recover-rb-lone-next",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(rb_lone_next.record.state.as_str(), "failed");
        assert_eq!(
            rb_lone_next
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| e.reason.as_str()),
            Some(sw_extensions::upgrade::NO_PREVIOUS.as_str()),
            "lone .previous.next=v2 when .current=v1 must return NO_PREVIOUS, not install v2"
        );
        assert!(
            !prev_next.exists(),
            "lone .previous.next must be cleaned unconditionally"
        );
        let ping_still_v1 = submit_and_settle(
            daemon,
            person,
            "recover-ping-still-v1",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(ping_still_v1.record.state.as_str(), "succeeded");
        assert_eq!(
            ping_still_v1.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 15: `sha256-<hex>` Prefixed Generation Dir Retained Across Upgrade (W3-R11-A Item 3)
// ---------------------------------------------------------------------------

pub(crate) fn run_sha256_prefixed_generation_dir_retained_across_upgrade_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let gens_dir = bundle_dir.join("generations");
        let self_exe = std::env::current_exe().expect("self exe");

        // Install v1 under `<bundle>/generations/sha256-<v1_hex>/` and point `.current` to it.
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-sha256-prefix-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_digest = gen1.to_string();
        let v1_prefixed = format!("sha256-{}", installed::digest_dir_name(&gen1));
        let gen1_dir = gens_dir.join(&v1_prefixed);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");
        std::fs::write(
            bundle_dir.join(installed::CURRENT),
            format!("generations/{v1_prefixed}"),
        )
        .expect("write .current v1");

        // Verify `has_generation_dir` recognizes `generations/sha256-<hex>` and rejects mismatched digests.
        assert!(installed::has_generation_dir(&bundle_dir, &gen1));

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-sha256-prefix-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(
            std::collections::VecDeque::from([FetchedBundle {
                manifest_json: m2_text,
                schemas_json: s2_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e2_sha,
                executable_bytes: e2_bytes,
                bundle_sig: None,
                conformance_json: None,
                conformance_sig: None,
                signer: None,
                version: "2.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:2.0.0".into()),
            }]),
        )));

        let alpha = ContextId::new("ctx-alpha").expect("ctx-alpha");
        let beta = ContextId::new("ctx-beta").expect("ctx-beta");
        let default_ctx = ContextId::default();

        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default", "ctx-alpha", "ctx-beta"]),
            Vec::new(),
            |composer, ext, bundles_dir, config_dir, work_dir, confine, clock| {
                composer.adapter("swd");
                let daemon_slot = composer.daemon();
                let upgrade_decl = sw_extensions::upgrade::declaration(
                    sw_extensions::upgrade::UpgradeSettings {
                        bundles_dir: bundles_dir.to_path_buf(),
                        config_dir: config_dir.to_path_buf(),
                        work_dir: work_dir.to_path_buf(),
                        fetcher: crate::auto_sign_fetcher(
                            config_dir.to_path_buf(),
                            Arc::clone(&fetcher),
                        ),
                        providers: Default::default(),
                        desired_trust: BTreeMap::from([(
                            TX_BUNDLE.into(),
                            sw_extensions::installed::Trust::Trusted,
                        )]),
                        ceilings: Default::default(),
                        kill_group: Arc::new(crate::kill_group),
                        confine,
                        now: Arc::new(move || clock.now()),
                        default_drain_timeout: std::time::Duration::from_secs(5),
                        probe_timeout: std::time::Duration::from_secs(5),
                        modules: Some(Arc::clone(ext.modules())),
                        daemon: daemon_slot,
                    },
                    "swd",
                )
                .expect("upgrade decl");
                composer.capability(upgrade_decl);
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        // 1. Start v1 from `<bundle>/generations/sha256-<v1_hex>` in `ctx-alpha`.
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "sha256-pref-start-v1-alpha",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            alpha,
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // 2. Upgrade `default` context to v2.
        let upg = submit_and_settle(
            daemon,
            person,
            "sha256-pref-upg-v2-default",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx,
        )
        .await;
        assert_eq!(upg.record.state.as_str(), "succeeded");
        assert!(
            installed::has_generation_dir(&bundle_dir, &gen1),
            "sha256-prefixed nested generation dir must still be recognized after upgrade"
        );

        // 3. Start pinned `digest: v1` in `ctx-beta` -> MUST succeed without SW_MODULE_UNKNOWN!
        let start_v1_beta = submit_and_settle(
            daemon,
            daemon_principal,
            "sha256-pref-start-v1-beta",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE, "digest": v1_digest}),
            beta,
        )
        .await;
        assert_eq!(
            start_v1_beta.record.state.as_str(),
            "succeeded",
            "pinned v1 in sha256-<hex> dir must start cleanly after upgrade: {:?}",
            start_v1_beta.record.result
        );
        let pinned_mod = &start_v1_beta.record.result.as_ref().expect("res").output["module"];
        assert_eq!(pinned_mod["version"], json!("1.0.0"));
        assert_eq!(pinned_mod["digest"], json!(v1_digest));

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}
