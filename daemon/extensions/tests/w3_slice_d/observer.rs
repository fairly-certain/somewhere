//! Permanent Gate 1: Zero-LLM Synthetic Slow-Path Observer Gate.
//!
//! Runs a tiny confined observer binary over Bundle Protocol 2 (`host.cursor.read`, `host.view`,
//! `host.invoke`, `host.cursor.ack`) with `sw-api.sock` masked as `/dev/null` inside `bwrap`:
//!   - Processes a 2-window burst (`seq=1`, `seq=2`) where `seq=2` completes first (`host.invoke`
//!     with idempotent key `obs-seq-2`) while `seq=1` crashes mid-flight before `host.cursor.ack`.
//!   - Proves `host.cursor.ack` stays at `0` (`min(open_seqs) - 1`).
//!   - On restart, `host.cursor.read` returns `seq=0`, replays `seq=1` (`existing: false`) and
//!     `seq=2` (`existing: true`, deduplicated by Context-scoped `intent_keys` so the underlying
//!     remediation runs ONCE total!), advances `host.cursor.ack` to `2`, and writes `0` local files.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use sw_bundle::frame::{self, Conn};
use sw_extensions::installed;
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, Principal, Receipt, SchemaDoc,
};
use tokio::io::BufReader;

use crate::{
    default_only_policy, obj_schema, sha256_hex, start_stock_daemon,
    start_stock_daemon_with_runtime, submit_and_settle, write_wrapper,
};

const OBSERVER_BUNDLE: &str = "synth-observer";
const OBSERVER_CAP: &str = "observer.process-burst.v1";
const REMEDIATE_CAP: &str = "synth.remediate.v1";

struct CountingRemediate {
    runs: Arc<AtomicU64>,
}

impl Execute for CountingRemediate {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let runs = Arc::clone(&self.runs);
        let seq = call.arguments["seq"].as_u64().unwrap_or(0);
        Box::pin(async move {
            let count = runs.fetch_add(1, Ordering::SeqCst) + 1;
            let mut output = serde_json::Map::new();
            output.insert("seq".into(), json!(seq));
            output.insert("run_count".into(), json!(count));
            Ok(Receipt {
                provider: "synth".into(),
                native: json!({"seq": seq, "run_count": count}),
                output,
                summary: format!("remediated seq={seq} (run #{count})"),
                resource_generation: None,
            })
        })
    }
}

fn remediate_decl(runs: Arc<AtomicU64>) -> CapabilityDecl {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(REMEDIATE_CAP).expect("cap"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(CountingRemediate { runs })),
        "synth",
    );
    decl.describe.summary = "Synthetic idempotent remediation invoked by observer.".into();
    decl
}

fn build_observer_manifest(schema_digest: &str) -> Value {
    json!({
        "bundle": OBSERVER_BUNDLE,
        "version": "0.1.0",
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
            "views": ["generations", "modules"],
            "capabilities": [REMEDIATE_CAP, "kernel.module.stop.v1"]
        },
        "provides": [
            {
                "capability": OBSERVER_CAP,
                "summary": "Process a synthetic 2-window burst with contiguous-prefix cursor watermarks.",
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
                "examples": [{"arguments": {"crash_seq1": false}}],
                "selection": {"use_when": "Testing zero-LLM observer watermark recovery."}
            }
        ]
    })
}

fn install_observer_bundle(installed_dir: &Path, self_exe: &Path) -> String {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);

    let manifest = build_observer_manifest(&schema_digest);
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest json");
    let manifest_digest =
        sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("manifest digest");
    let digest = manifest_digest.to_string();

    let tmp_wrap = tempfile::tempdir().expect("wrap tmp");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(OBSERVER_BUNDLE),
        self_exe,
        &["--w3d-observer", &digest],
    );
    let exe_sha = sha256_hex(&exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("generation digest");
    let hex = installed::digest_dir_name(&gen_digest);
    let dir = installed_dir.join(OBSERVER_BUNDLE).join(&hex);
    std::fs::create_dir_all(&dir).expect("create observer dir");

    std::fs::write(
        dir.join(installed::SCHEMAS),
        serde_json::to_string_pretty(&schemas).expect("schemas"),
    )
    .expect("write schemas");
    std::fs::write(dir.join(installed::MANIFEST), &manifest_text).expect("write manifest");

    let exe_path = dir.join(OBSERVER_BUNDLE);
    std::fs::write(&exe_path, &exe_bytes).expect("write exe");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let record = json!({
        "executable": OBSERVER_BUNDLE,
        "executable_sha256": exe_sha,
        "trust": "trusted"
    });
    std::fs::write(
        dir.join(installed::INSTALL),
        serde_json::to_string_pretty(&record).expect("record json"),
    )
    .expect("write install record");
    digest
}

async fn wait_for_background_view(conn: &Conn) -> Value {
    for _ in 0..10_000 {
        if let Ok(v) = conn
            .call(frame::HOST_VIEW, json!({"view": "generations"}))
            .await
        {
            return v;
        }
        tokio::task::yield_now().await;
    }
    panic!("host.view did not become available for background observer within 10_000 yields");
}

pub(crate) fn run_subprocess(args: &[String]) -> i32 {
    let digest = args.first().cloned().unwrap_or_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        let report: Arc<tokio::sync::Mutex<Option<Value>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let report_ready = Arc::new(tokio::sync::Notify::new());

        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": [OBSERVER_CAP],
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true})));
                }
                frame::INVOKE => {
                    let args = req.params["arguments"].clone();
                    let action = args["action"].as_str().unwrap_or("arm").to_owned();
                    if action == "report" {
                        let report = Arc::clone(&report);
                        let report_ready = Arc::clone(&report_ready);
                        let conn_task = conn.clone();
                        tokio::spawn(async move {
                            let data = loop {
                                if let Some(val) = report.lock().await.clone() {
                                    break val;
                                }
                                report_ready.notified().await;
                            };
                            let _ = conn_task.answer(
                                req.id,
                                Ok(json!({
                                    "data": data,
                                    "summary": "observer report"
                                })),
                            );
                        });
                        continue;
                    }

                    // Answer the arming invoke immediately so the host clears `active`,
                    // allowing the background observer loop to use background-observer
                    // authority (`call_token: None` -> `Scope::Root`, `parent: None`) so
                    // kernel `intent_keys` deduplicate across process crashes & restarts!
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "data": {"armed": true},
                            "summary": "observer armed"
                        })),
                    );

                    let conn_task = conn.clone();
                    let report = Arc::clone(&report);
                    let report_ready = Arc::clone(&report_ready);
                    tokio::spawn(async move {
                        if action == "escalate" {
                            let _ = wait_for_background_view(&conn_task).await;
                            let res = conn_task
                                .call(
                                    frame::HOST_INVOKE,
                                    json!({
                                        "capability": "kernel.module.stop.v1",
                                        "key": "try-escalate-stop",
                                        "arguments": {"bundle": OBSERVER_BUNDLE},
                                        "wait": true,
                                    }),
                                )
                                .await;
                            let err_text = match res {
                                Ok(v) => format!("UNEXPECTED_OK:{v}"),
                                Err(e) => format!("{e}"),
                            };
                            *report.lock().await = Some(json!({ "escalation_result": err_text }));
                            report_ready.notify_waiters();
                            return;
                        }
                        let crash_seq1 = args["crash_seq1"].as_bool().unwrap_or(false);
                        let sock_path = args["sock_path"].as_str().unwrap_or("").to_owned();

                        // Wait until the host has unwound the `arm` invocation so background
                        // `host.view` (with no `call_token`) is admitted.
                        let gens = wait_for_background_view(&conn_task).await;
                        let view_ok = gens["rows"].is_array();

                        // Verify daemon Unix socket is /dev/null-masked inside bwrap.
                        let sock_masked =
                            tokio::net::UnixStream::connect(&sock_path).await.is_err();

                        // 1. Read starting durable cursor from host via Protocol 2.
                        let cur = conn_task
                            .call(frame::HOST_CURSOR_READ, json!({"stream": "burst"}))
                            .await
                            .expect("host.cursor.read");
                        let start_seq = cur["seq"].as_u64().unwrap_or(0);

                        // 2. Process 2-window burst [seq=1, seq=2] with out-of-order completion:
                        //    seq=2 runs and finishes FIRST while seq=1 is open!
                        let mut open_seqs: BTreeSet<u64> = BTreeSet::new();
                        let mut completed: BTreeSet<u64> = BTreeSet::new();
                        let mut committed = start_seq;

                        for s in [1u64, 2u64] {
                            if s > committed {
                                open_seqs.insert(s);
                            }
                        }

                        // seq=2 finishes first via idempotent root host.invoke key `obs-seq-2`.
                        let mut seq2_existing = false;
                        if open_seqs.contains(&2) {
                            let inv2 = conn_task
                                .call(
                                    frame::HOST_INVOKE,
                                    json!({
                                        "capability": REMEDIATE_CAP,
                                        "key": "obs-seq-2",
                                        "arguments": {"seq": 2},
                                        "wait": true,
                                    }),
                                )
                                .await
                                .expect("host.invoke seq=2");
                            seq2_existing = inv2["existing"].as_bool().unwrap_or(false);
                            open_seqs.remove(&2);
                            completed.insert(2);
                            // Contiguous watermark: min(open_seqs) - 1 = 1 - 1 = 0 -> MUST NOT ack!
                            let ceiling =
                                open_seqs.iter().next().map_or(2, |m| m.saturating_sub(1));
                            assert_eq!(ceiling, 0, "seq=1 still open: watermark must stay at 0");
                        }

                        // If crash_seq1 is requested, crash the subprocess mid-flight on seq=1!
                        if crash_seq1 && open_seqs.contains(&1) {
                            std::process::exit(42);
                        }

                        // Normal / restarted path: process seq=1, then advance watermark contiguously!
                        let mut seq1_existing = false;
                        if open_seqs.contains(&1) {
                            let inv1 = conn_task
                                .call(
                                    frame::HOST_INVOKE,
                                    json!({
                                        "capability": REMEDIATE_CAP,
                                        "key": "obs-seq-1",
                                        "arguments": {"seq": 1},
                                        "wait": true,
                                    }),
                                )
                                .await
                                .expect("host.invoke seq=1");
                            seq1_existing = inv1["existing"].as_bool().unwrap_or(false);
                            open_seqs.remove(&1);
                            completed.insert(1);
                        }

                        let ceiling = open_seqs.iter().next().map_or(2, |m| m.saturating_sub(1));
                        while completed.contains(&(committed + 1)) && committed < ceiling {
                            committed += 1;
                        }
                        if committed > start_seq {
                            let _ = conn_task
                                .call(
                                    frame::HOST_CURSOR_ACK,
                                    json!({
                                        "stream": "burst",
                                        "seq": committed,
                                        "cursor": format!("burst-{committed}"),
                                    }),
                                )
                                .await
                                .expect("host.cursor.ack");
                        }

                        // Verify 0 local files created in private working directory.
                        let cwd = std::env::current_dir().expect("cwd");
                        let local_files: Vec<String> = std::fs::read_dir(&cwd)
                            .expect("read cwd")
                            .filter_map(|e| e.ok())
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .filter(|n| n != OBSERVER_BUNDLE)
                            .collect();

                        *report.lock().await = Some(json!({
                            "start_seq": start_seq,
                            "committed_seq": committed,
                            "seq1_existing": seq1_existing,
                            "seq2_existing": seq2_existing,
                            "view_ok": view_ok,
                            "sock_masked": sock_masked,
                            "local_files": local_files,
                        }));
                        report_ready.notify_waiters();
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
        let installed_dir = tmp.path().join("bundles");
        std::fs::create_dir_all(&installed_dir).expect("bundles dir");
        let self_exe = std::env::current_exe().expect("self exe");
        let _digest = install_observer_bundle(&installed_dir, &self_exe);

        let remediate_runs = Arc::new(AtomicU64::new(0));
        let stock = start_stock_daemon(
            tmp.path(),
            &installed_dir,
            &["default"],
            vec![remediate_decl(Arc::clone(&remediate_runs))],
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("person@local".into());
        let ctx = ContextId::default();

        // Start observer bundle on the stock daemon.
        let started_op = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "start-observer-1",
            sw_kernel::bundle::START,
            json!({"bundle": OBSERVER_BUNDLE}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            started_op.record.state.as_str(),
            "succeeded",
            "start observer: {:?}",
            started_op.record.result
        );

        // Run 1: arm background observer -> seq=2 finishes via root host.invoke (`obs-seq-2`),
        // then seq=1 crashes subprocess mid-flight!
        let arm1 = submit_and_settle(
            daemon,
            person.clone(),
            "burst-arm-1",
            OBSERVER_CAP,
            json!({
                "action": "arm",
                "crash_seq1": true,
                "sock_path": stock.daemon_socket.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
        assert_eq!(arm1.record.state.as_str(), "succeeded");

        // Wait until seq=2 remediation ran once on the host.
        let mut changes = daemon.feed().changes();
        while remediate_runs.load(Ordering::SeqCst) < 1 {
            changes.borrow_and_update();
            if remediate_runs.load(Ordering::SeqCst) >= 1 {
                break;
            }
            changes.changed().await.expect("feed open");
        }
        // Now calling report must fail because the observer crashed mid-flight on seq=1.
        let crash_report = submit_and_settle(
            daemon,
            person.clone(),
            "burst-report-1",
            OBSERVER_CAP,
            json!({"action": "report"}),
            ctx.clone(),
        )
        .await;
        assert_eq!(crash_report.record.state.as_str(), "failed");
        assert_eq!(
            remediate_runs.load(Ordering::SeqCst),
            1,
            "seq=2 ran once before seq=1 crashed"
        );

        // Durable cursor MUST still be None / seq=0 (min(open_seqs)-1 = 0)!
        let cursor_after_crash = daemon
            .read_consumer_cursor(ctx.clone(), OBSERVER_BUNDLE.into(), "burst".into())
            .await
            .expect("read cursor");
        assert!(
            cursor_after_crash.is_none(),
            "cursor must remain uncommitted (seq=0) after seq=1 crash, got {cursor_after_crash:?}"
        );

        // Wait until `supervise()` finishes reaping the crashed subprocess so `start-observer-2`
        // always spawns a fresh subprocess rather than racing cleanup.
        let mut reaped = false;
        for _ in 0..10_000 {
            if stock.ext.modules().process_keys().is_empty() {
                reaped = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            reaped,
            "crashed observer process was not reaped before restart"
        );

        // Restart observer module cleanly after crash.
        let restart_op = submit_and_settle(
            daemon,
            daemon_principal,
            "start-observer-2",
            sw_kernel::bundle::START,
            json!({"bundle": OBSERVER_BUNDLE}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            restart_op.record.state.as_str(),
            "succeeded",
            "restart observer: {:?}",
            restart_op.record.result
        );

        // Run 2: observer reads seq=0, replays seq=2 (`existing: true`, deduplicated by Scope::Root
        // intent_keys!), runs seq=1 (`existing: false`), and advances durable cursor to seq=2
        // with 0 local files written.
        let arm2 = submit_and_settle(
            daemon,
            person.clone(),
            "burst-arm-2",
            OBSERVER_CAP,
            json!({
                "action": "arm",
                "crash_seq1": false,
                "sock_path": stock.daemon_socket.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            arm2.record.state.as_str(),
            "succeeded",
            "arm2: {:?}",
            arm2.record.result
        );

        // Wait until durable cursor reaches seq=2 (proves background loop finished all callbacks).
        let mut cursor_reached = false;
        for _ in 0..10_000 {
            changes.borrow_and_update();
            if let Some(c) = daemon
                .read_consumer_cursor(ctx.clone(), OBSERVER_BUNDLE.into(), "burst".into())
                .await
                .expect("read cursor")
                && c.seq >= 2
            {
                cursor_reached = true;
                break;
            }
            if remediate_runs.load(Ordering::SeqCst) >= 2 {
                tokio::task::yield_now().await;
                continue;
            }
            changes.changed().await.expect("feed open");
        }
        assert!(cursor_reached, "durable cursor did not reach seq=2");

        let replay_op = submit_and_settle(
            daemon,
            person,
            "burst-report-2",
            OBSERVER_CAP,
            json!({"action": "report"}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            replay_op.record.state.as_str(),
            "succeeded",
            "replay failed: {:?}",
            replay_op.record.result
        );
        let out = &replay_op.record.result.as_ref().expect("result").output;
        assert_eq!(out["start_seq"], json!(0));
        assert_eq!(out["committed_seq"], json!(2));
        assert_eq!(
            out["seq1_existing"],
            json!(false),
            "seq=1 must execute on replay"
        );
        assert_eq!(
            out["seq2_existing"],
            json!(true),
            "seq=2 must be deduplicated by intent_keys"
        );
        assert_eq!(out["view_ok"], json!(true));
        assert_eq!(
            out["sock_masked"],
            json!(true),
            "sw-api.sock must be /dev/null-masked inside bwrap"
        );
        assert_eq!(
            out["local_files"],
            json!([]),
            "observer must write zero local cursor/SQLite files"
        );

        // Total remediation executions: 1 (seq=2 in run 1) + 1 (seq=1 in run 2) = 2 (NEVER 3!).
        assert_eq!(
            remediate_runs.load(Ordering::SeqCst),
            2,
            "seq=2 must not execute twice across restart"
        );

        let cursor_final = daemon
            .read_consumer_cursor(ctx, OBSERVER_BUNDLE.into(), "burst".into())
            .await
            .expect("read final cursor")
            .expect("persisted cursor");
        assert_eq!(cursor_final.seq, 2);
        assert_eq!(cursor_final.cursor.as_deref(), Some("burst-2"));
    });
}

/// Negative security gate: a background bundle callback (`call_token: None`) runs under a
/// non-daemon bundle principal (`agent:bundle/<id>`), NEVER `Principal::Daemon`, so under
/// `default.yaml` it is denied daemon-only `kernel.module.stop.v1` even when declared in
/// `host_permissions.capabilities`. Also verifies `#auth:` broker principal isolation.
pub(crate) fn run_privilege_boundary_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let tmp = tempfile::tempdir().expect("tempdir");
        let installed_dir = tmp.path().join("bundles");
        std::fs::create_dir_all(&installed_dir).expect("bundles dir");
        let self_exe = std::env::current_exe().expect("self exe");
        let _digest = install_observer_bundle(&installed_dir, &self_exe);

        // Verify distinct delegated authorities yield distinct #auth: broker principals.
        let (loaded, errs) = installed::load(&installed_dir);
        assert!(errs.is_empty(), "{errs:?}");
        let inst = &loaded[0];
        let k1 = sw_extensions::ProcessKey::scoped(
            inst.generation,
            ContextId::default(),
            Some("dec_alpha".into()),
        );
        let k2 = sw_extensions::ProcessKey::scoped(
            inst.generation,
            ContextId::default(),
            Some("dec_beta".into()),
        );
        let p1 = sw_extensions::broker_principal_for_key(inst, &k1);
        let p2 = sw_extensions::broker_principal_for_key(inst, &k2);
        assert!(p1.contains("#auth:") && p2.contains("#auth:"), "{p1} {p2}");
        assert_ne!(p1, p2, "distinct delegated authorities must isolate broker principals");

        // Boot stock daemon with ONLY default.yaml (no allow-all user policy!).
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &installed_dir,
            sw_extensions::RuntimeConfig::default(),
            default_only_policy(),
            Vec::new(),
            |_, _, _, _, _, _, _| {},
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("person@local".into());
        let ctx = ContextId::default();

        let started_op = submit_and_settle(
            daemon,
            daemon_principal,
            "start-observer-priv",
            sw_kernel::bundle::START,
            json!({"bundle": OBSERVER_BUNDLE}),
            ctx.clone(),
        )
        .await;
        assert_eq!(started_op.record.state.as_str(), "succeeded");

        // Arm the background escalation attempt (repeatable_read allowed by default.yaml).
        let arm = submit_and_settle(
            daemon,
            person.clone(),
            "arm-escalate",
            OBSERVER_CAP,
            json!({"action": "escalate"}),
            ctx.clone(),
        )
        .await;
        assert_eq!(arm.record.state.as_str(), "succeeded");

        let report = submit_and_settle(
            daemon,
            person,
            "report-escalate",
            OBSERVER_CAP,
            json!({"action": "report"}),
            ctx,
        )
        .await;
        assert_eq!(report.record.state.as_str(), "succeeded");
        let text = report
            .record
            .result
            .as_ref()
            .expect("result")
            .output["escalation_result"]
            .as_str()
            .unwrap_or("");
        assert!(
            !text.starts_with("UNEXPECTED_OK"),
            "background bundle callback MUST NOT be allowed to invoke kernel.module.stop.v1 under default.yaml: {text}"
        );
    });
}
