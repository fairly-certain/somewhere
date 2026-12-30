//! Durable hot-swap and rollback tests (`kernel.module.upgrade.v1`, `network_role`, W3-A, W3-B)
//! plus permanent Wave-3 Slice W3-D gates on a stock daemon (`Composer` + `sw_extensions::register`,
//! zero compiled-in org or LLM code):
//! 1) Live compute (`provider-role`) hot-swap preserving configured instance with zero downtime;
//! 2) Live `network_role` hot-swap + rollback + missing `.previous/` refusal;
//! 3) Faulty v2 (probe failure / configure failure) auto-rolls back leaving v1 live & healthy;
//! 4) Untrusted bundle or unsigned/tampered conformance refuses authoritative promotion while
//!    trusted + signed + passing conformance auto-promotes;
//! 5) Mid-upgrade candidate crash + digest mismatch on fetched blob;
//! 6) W3-D zero-LLM slow-path observer and out-of-tree `acme-pack` / transactional upgrade gates.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-test-files holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sw_bundle::frame::{self, Conn};
use sw_compute::{
    Allocation, Clock, Constraints, Deps, Factory, Instance, InstanceConfig, InstanceId,
    InstanceRegistry, Inventory, InventoryPage, InventoryQuery, Isolation, MachineState,
    Persistence, Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
    SystemClock, Verb,
};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_extensions::confine::Confine;
use sw_extensions::installed::{self, Trust};
use sw_extensions::upgrade::{
    BundleFetcher, FetchError, FetchRequest, FetchedBundle, UpgradeSettings,
};
use sw_extensions::{Extensions, RuntimeConfig, Settings, manifest};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, EffectFuture, Intent, IntentKey, KernelConfig, OperationId,
    Principal, ProviderClass, RngIds, SchemaDoc, Submitted, ViewRequest,
};
use tokio::io::BufReader;

#[path = "support/mod.rs"]
mod support;
#[path = "upgrade/w3_slice_a.rs"]
mod w3_slice_a;
#[path = "upgrade/w3_slice_b.rs"]
mod w3_slice_b;
mod w3_slice_d;

pub(crate) use support::{
    auto_sign_fetcher, kill_group, sha256_hex, sign_fetched_if_unsigned, submit_and_settle,
    write_wrapper,
};

const PROVIDER_BUNDLE: &str = "sw-kind-filed";
const NETWORK_BUNDLE: &str = "net-wg";

enum TestEntry {
    Async(
        &'static str,
        fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
    ),
    Sync(&'static str, fn()),
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--provider-v1") => std::process::exit(run_provider("v1", false)),
        Some("--provider-v2") => std::process::exit(run_provider("v2", false)),
        Some("--provider-fail-probe") => std::process::exit(run_raw_probe(false, false)),
        Some("--provider-crash") => std::process::exit(9),
        Some("--network-v1") => std::process::exit(run_network_bundle("0.1.0")),
        Some("--network-v2") => std::process::exit(run_network_bundle("0.2.0")),
        Some("--pack-subprocess") => {
            std::process::exit(w3_slice_a::run_pack_subprocess_from_args(&args))
        }
        Some("--host-cb-subprocess") => {
            std::process::exit(w3_slice_b::run_cb_subprocess_from_args(&args))
        }
        Some("--w3d-observer") => {
            std::process::exit(w3_slice_d::observer::run_subprocess(&args[2..]))
        }
        Some("--w3d-acme") => std::process::exit(w3_slice_d::acme_pack::run_subprocess(&args[2..])),
        Some("--w3d-real-observer") => std::process::exit(
            w3_slice_d::r7_gates::run_real_observer_subprocess(&args[2..]),
        ),
        Some("--w3d-tx") => std::process::exit(w3_slice_d::r7_gates::run_tx_subprocess(&args[2..])),
        Some("--w3d-reload-code") => {
            std::process::exit(w3_slice_d::r7_gates::run_reload_code_subprocess(&args[2..]))
        }
        _ => {}
    }

    let tests: &[TestEntry] = &[
        TestEntry::Async("live_provider_hotswap_and_faulty_rollback", || {
            Box::pin(test_live_provider_hotswap_and_faulty_rollback())
        }),
        TestEntry::Async("live_network_role_hotswap_and_rollback", || {
            Box::pin(test_live_network_role_hotswap_and_rollback())
        }),
        TestEntry::Async("promotion_gating_and_digest_mismatch", || {
            Box::pin(test_promotion_gating_and_digest_mismatch())
        }),
        TestEntry::Async("w3_slice_a", || Box::pin(w3_slice_a::run_all())),
        TestEntry::Async("w3_slice_b", || Box::pin(w3_slice_b::run_all())),
        TestEntry::Sync(
            "zero_llm_synthetic_observer_watermark_and_dedup",
            w3_slice_d::observer::run_gate,
        ),
        TestEntry::Sync(
            "background_callback_cannot_escalate_to_daemon_ops",
            w3_slice_d::observer::run_privilege_boundary_gate,
        ),
        TestEntry::Sync(
            "out_of_tree_acme_pack_end_to_end_stock_daemon",
            w3_slice_d::acme_pack::run_gate,
        ),
        TestEntry::Sync(
            "real_host_observer_discovers_failed_operation_notes_and_acks_with_context_isolation",
            w3_slice_d::r7_gates::run_real_observer_gate,
        ),
        TestEntry::Sync(
            "transactional_upgrade_rollback_restores_views_current_and_serving_process",
            w3_slice_d::r7_gates::run_transactional_upgrade_rollback_gate,
        ),
        TestEntry::Sync(
            "reloaded_generation_attaches_role_session_after_stop_reinstall_start",
            w3_slice_d::r7_gates::run_reloaded_role_session_gate,
        ),
        TestEntry::Sync(
            "real_shipped_doctor_ts_bundle_notes_real_rust_daemon_fault_and_stops_cleanly",
            w3_slice_d::r7_gates::run_real_shipped_doctor_ts_gate,
        ),
        TestEntry::Sync(
            "symlink_current_pointer_preserved_on_upgrade_rollback",
            w3_slice_d::r7_gates::run_symlink_current_rollback_gate,
        ),
        TestEntry::Sync(
            "rollback_failure_preserves_previous_backup_for_retry",
            w3_slice_d::r7_gates::run_rollback_preserves_previous_gate,
        ),
        TestEntry::Sync(
            "sibling_digest_reinstall_updates_unpinned_start_and_keeps_pinned_v1",
            w3_slice_d::r7_gates::run_sibling_digest_reinstall_gate,
        ),
        TestEntry::Sync(
            "unreadable_current_pointer_aborts_upgrade_without_unlinking",
            w3_slice_d::r7_gates::run_unreadable_current_pointer_gate,
        ),
        TestEntry::Sync(
            "failed_upgrade_preserves_existing_previous_backup",
            w3_slice_d::r7_gates::run_failed_upgrade_preserves_previous_gate,
        ),
        TestEntry::Sync(
            "isolation_change_reload_recomputes_process_key_and_context_settings",
            w3_slice_d::r7_gates::run_isolation_change_reload_gate,
        ),
        TestEntry::Sync(
            "nested_generations_dir_reinstall_and_pinned_v1",
            w3_slice_d::r7_gates::run_nested_generations_reinstall_gate,
        ),
        TestEntry::Sync(
            "nested_generations_upgrade_preserves_pinned_v1_across_contexts",
            w3_slice_d::r7_gates::run_nested_generations_upgrade_preserves_pinned_v1_gate,
        ),
        TestEntry::Sync(
            "failed_upgrade_onto_preexisting_v1_preserves_v1_dir",
            w3_slice_d::r7_gates::run_failed_upgrade_onto_preexisting_v1_preserves_v1_dir_gate,
        ),
        TestEntry::Sync(
            "interrupted_previous_rotation_recovers_on_rollback",
            w3_slice_d::r7_gates::run_interrupted_previous_rotation_recovers_on_rollback_gate,
        ),
        TestEntry::Sync(
            "sha256_prefixed_generation_dir_retained_across_upgrade",
            w3_slice_d::r7_gates::run_sha256_prefixed_generation_dir_retained_across_upgrade_gate,
        ),
        TestEntry::Sync(
            "mid_rotation_crash_v2_prev_v1_recovers_v1_not_v2",
            w3_slice_d::r12_gates::run_mid_rotation_crash_recovers_v1_gate,
        ),
        TestEntry::Sync(
            "failed_current_publish_undoes_candidate_claims",
            w3_slice_d::r12_gates::run_failed_current_publish_undoes_candidate_claims_gate,
        ),
        TestEntry::Sync(
            "reuse_verified_generation_in_place_and_startup_stash_recovery",
            w3_slice_d::r12_gates::run_reuse_verified_generation_and_startup_recovery_gate,
        ),
        TestEntry::Sync(
            "coexisting_flat_v1_and_sha256_prefixed_v1_survives_upgrade_to_v2",
            w3_slice_d::r12_gates::run_coexisting_flat_and_prefixed_v1_survives_upgrade_gate,
        ),
        TestEntry::Sync(
            "regular_file_previous_recovery_and_same_gen_reapply_preserves_previous",
            w3_slice_d::r13_gates::run_regular_file_previous_and_same_gen_reapply_gate,
        ),
        TestEntry::Sync(
            "failed_current_publish_preserves_preexisting_claim_and_undoes_only_new",
            w3_slice_d::r13_gates::run_failed_current_preserves_preexisting_claims_gate,
        ),
        TestEntry::Sync(
            "corrupted_existing_generation_executable_is_repaired_via_replaced_stashed",
            w3_slice_d::r13_gates::run_corrupted_existing_executable_repaired_gate,
        ),
        TestEntry::Sync(
            "reinstall_signed_v1_updates_trust_in_place_and_rolls_back_on_current_failure",
            w3_slice_d::r13_gates::run_reinstall_signed_trust_update_and_rollback_gate,
        ),
        TestEntry::Sync(
            "nested_boot_orphan_cleanup_and_untrusted_to_trusted_conformance_sync",
            w3_slice_d::r13_gates::run_nested_boot_orphan_cleanup_and_untrusted_to_trusted_sync_gate,
        ),
        TestEntry::Sync(
            "same_gen_renamed_executable_swaps_atomically_and_preserves_inode",
            w3_slice_d::r14_gates::run_same_gen_renamed_executable_hardlink_gate,
        ),
        TestEntry::Sync(
            "symlink_and_unreadable_bundle_sig_preserved_intact_on_upgrade_rollback",
            w3_slice_d::r14_gates::run_symlink_and_unreadable_sig_preserved_on_rollback_gate,
        ),
        TestEntry::Sync(
            "atomic_metadata_swap_and_current_aware_generation_crash_recovery",
            w3_slice_d::r14_gates::run_atomic_metadata_swap_and_crash_recovery_gate,
        ),
        TestEntry::Sync(
            "dot_prefixed_executable_upgrade_backup_and_rollback",
            w3_slice_d::r15_gates::run_dot_prefixed_executable_upgrade_backup_and_rollback_gate,
        ),
        TestEntry::Sync(
            "absent_target_unconditionally_restores_damaged_stashed_old",
            w3_slice_d::r15_gates::run_absent_target_unconditionally_restores_damaged_stashed_old_gate,
        ),
        TestEntry::Sync(
            "current_generation_damaged_metadata_restores_stashed_old",
            w3_slice_d::r15_gates::run_current_generation_damaged_metadata_restores_stashed_old_gate,
        ),
        TestEntry::Sync(
            "abs_current_symlink_and_manifestless_old_recovery",
            w3_slice_d::r16_gates::run_abs_current_symlink_and_manifestless_old_recovery_gate,
        ),
        TestEntry::Sync(
            "upgrade_tmp_named_executable_backup_and_rollback",
            w3_slice_d::r16_gates::run_upgrade_tmp_named_executable_backup_and_rollback_gate,
        ),
        TestEntry::Sync(
            "dangling_conformance_sig_and_mismatched_class_recovery",
            w3_slice_d::r16_gates::run_dangling_conformance_sig_and_mismatched_class_recovery_gate,
        ),
        TestEntry::Sync(
            "symlink_current_upgrade_and_rollback_relative_and_absolute",
            w3_slice_d::w4_gates::run_symlink_current_upgrade_and_rollback_gate,
        ),
        TestEntry::Sync(
            "fresh_install_preserves_settings_and_modules",
            w3_slice_d::w4_gates::run_fresh_install_preserves_settings_and_modules_gate,
        ),
    ];

    self_check_arg_parser();
    let parsed = parse_test_args(&args[1..]);

    if parsed.list {
        if parsed.ignored {
            return;
        }
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        for entry in tests {
            let name = match entry {
                TestEntry::Async(n, _) | TestEntry::Sync(n, _) => *n,
            };
            if matches_test(name, &parsed) {
                let _ = writeln!(out, "{name}: test");
            }
        }
        return;
    }

    let mut runtime: Option<tokio::runtime::Runtime> = None;
    let mut ran = 0usize;
    for entry in tests {
        let name = match entry {
            TestEntry::Async(n, _) | TestEntry::Sync(n, _) => *n,
        };
        if !matches_test(name, &parsed) {
            continue;
        }
        match entry {
            TestEntry::Async(_, f) => {
                let rt = runtime.get_or_insert_with(|| {
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                        .expect("runtime")
                });
                rt.block_on(f());
                eprintln!("test {name} ... ok");
            }
            TestEntry::Sync(_, f) => {
                eprintln!("running {name} ...");
                f();
                eprintln!("test {name} ... ok");
            }
        }
        ran += 1;
    }
    assert!(
        ran > 0,
        "no upgrade tests matched filters {:?} (skips {:?})",
        parsed.filters,
        parsed.skips
    );
}

#[derive(Debug, PartialEq, Eq)]
struct TestArgs {
    list: bool,
    ignored: bool,
    exact: bool,
    filters: Vec<String>,
    skips: Vec<String>,
}

fn parse_test_args(args: &[String]) -> TestArgs {
    let mut list = false;
    let mut ignored = false;
    let mut exact = false;
    let mut filters = Vec::new();
    let mut skips = Vec::new();
    let mut after_dashdash = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if after_dashdash {
            filters.push(arg.clone());
            continue;
        }
        match arg.as_str() {
            "--" => after_dashdash = true,
            "--list" => list = true,
            "--ignored" => ignored = true,
            "--exact" => exact = true,
            "--skip" => {
                if let Some(val) = iter.next() {
                    skips.push(val.clone());
                }
            }
            "--test-threads" | "--format" | "--color" | "--logfile" | "--shuffle-seed" => {
                let _ = iter.next();
            }
            s => {
                if let Some(val) = s.strip_prefix("--skip=") {
                    skips.push(val.to_owned());
                } else if !s.starts_with('-') {
                    filters.push(s.to_owned());
                }
            }
        }
    }

    TestArgs {
        list,
        ignored,
        exact,
        filters,
        skips,
    }
}

fn matches_test(name: &str, parsed: &TestArgs) -> bool {
    let matches_pattern = |pat: &str| {
        if parsed.exact {
            name == pat
        } else {
            name.contains(pat)
        }
    };
    let included = parsed.filters.is_empty() || parsed.filters.iter().any(|f| matches_pattern(f));
    let skipped = parsed.skips.iter().any(|s| matches_pattern(s));
    included && !skipped
}

fn self_check_arg_parser() {
    let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();

    let threads = parse_test_args(&s(&["--test-threads", "1", "--list"]));
    assert!(threads.list);
    assert!(threads.filters.is_empty());
    assert!(matches_test("any_test_name", &threads));

    let multi = parse_test_args(&s(&[
        "--test-threads=1",
        "--format",
        "terse",
        "--color",
        "never",
        "--logfile",
        "/tmp/log",
        "alpha",
        "beta",
        "--skip",
        "alpha_skip",
        "--skip=beta_skip",
    ]));
    assert_eq!(multi.filters, s(&["alpha", "beta"]));
    assert_eq!(multi.skips, s(&["alpha_skip", "beta_skip"]));
    assert!(matches_test("alpha_one", &multi));
    assert!(matches_test("beta_two", &multi));
    assert!(!matches_test("alpha_skip_one", &multi));
    assert!(!matches_test("beta_skip_two", &multi));
    assert!(!matches_test("gamma", &multi));

    let exact = parse_test_args(&s(&["--exact", "alpha", "beta", "--skip", "beta"]));
    assert!(matches_test("alpha", &exact));
    assert!(!matches_test("alpha_extra", &exact));
    assert!(!matches_test("beta", &exact));
}

// --- Subprocess modes ------------------------------------------------------------------

struct TagInventory {
    tag: &'static str,
}

impl Inventory for TagInventory {
    fn observe(
        &self,
        _query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let tag = self.tag;
        Box::pin(async move {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId(tag.into()),
                    name: tag.into(),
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

fn provider_factory(tag: &'static str) -> Factory {
    Factory {
        kind: ProviderKind::new("filed").expect("kind"),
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
            inst.inventory = Some(Arc::new(TagInventory { tag }));
            Ok(inst)
        }),
    }
}

fn provider_role(version: &str) -> sw_bundle::Role {
    sw_bundle::Role {
        bundle: PROVIDER_BUNDLE.into(),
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
        destinations: Vec::new(),
    }
}

fn run_provider(tag: &'static str, _fail: bool) -> i32 {
    let ver = if tag == "v1" { "0.1.0" } else { "0.2.0" };
    match sw_bundle::main(Ok::<_, String>(provider_factory(tag)), provider_role(ver)) {
        code if code == std::process::ExitCode::SUCCESS => 0,
        _ => 1,
    }
}

fn run_raw_probe(ready: bool, fail_hello: bool) -> i32 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    if fail_hello {
                        return;
                    }
                    let (manifest, _) = sw_bundle::role::manifest(
                        &provider_factory("bad"),
                        &provider_role("0.3.0"),
                    );
                    let digest = sw_bundle::role::digest(&manifest).expect("digest");
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": [],
                            "provider": {"kind": "filed", "verbs": ["inventory"]}
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({"ready": ready, "detail": "synthetic probe failure"})),
                    );
                }
                _ => {}
            }
        }
    });
    0
}

fn network_manifest_and_schemas(version: &str) -> (String, String, String) {
    let cfg = json!({"type": "object"});
    let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg.to_string())
        .expect("digest")
        .to_string();
    let mut schemas = BTreeMap::new();
    schemas.insert(cfg_digest.clone(), cfg);
    let manifest = json!({
        "bundle": NETWORK_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "configuration": cfg_digest,
        "provides": [],
        "requires": [],
        "optional": [],
        "secrets": [],
        "network": [],
        "devices": [],
        "permissions": [],
        "required_host_features": ["network_role"],
        "network_role": {
            "kind": "wireguard-userspace",
            "verbs": ["inspect", "establish", "verify", "release", "lookup"],
            "class": "evidence_only",
            "uses": [],
            "carries": {"protocols": ["tcp"], "dns": ["private"]},
            "owns": ["wg-iface"],
            "offers": []
        }
    });
    let manifest_str = serde_json::to_string_pretty(&manifest).expect("upgrade test") + "\n";
    let digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_str)
        .expect("upgrade test")
        .to_string();
    let schemas_str = serde_json::to_string_pretty(&schemas).expect("upgrade test") + "\n";
    (manifest_str, schemas_str, digest)
}

fn run_network_bundle(version: &str) -> i32 {
    let (_, _, digest) = network_manifest_and_schemas(version);
    let rt = tokio::runtime::Builder::new_current_thread()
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
                            "capabilities": []
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true})));
                }
                _ => {}
            }
        }
    });
    0
}

// --- Test Harness & Fetcher ------------------------------------------------------------

#[derive(Debug, Default)]
struct MockFetcher {
    next: Mutex<Option<Result<FetchedBundle, FetchError>>>,
}

impl MockFetcher {
    fn set(&self, res: Result<FetchedBundle, FetchError>) {
        *self.next.lock().expect("upgrade test") = Some(res);
    }
}

impl BundleFetcher for MockFetcher {
    fn fetch<'a>(
        &'a self,
        _request: &'a FetchRequest,
    ) -> EffectFuture<'a, Result<FetchedBundle, FetchError>> {
        let res = self
            .next
            .lock()
            .expect("upgrade test")
            .take()
            .unwrap_or_else(|| Err(FetchError::FetchFailed("no mock payload staged".into())));
        Box::pin(async move { res })
    }
}

fn script_executable(flag: &str) -> Vec<u8> {
    support::script_bytes(&[flag])
}

pub(crate) fn allow_policy(contexts: &[&str]) -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            contexts
                .iter()
                .flat_map(|ctx| {
                    ["*@*", "agent:bundle/*"]
                        .into_iter()
                        .map(move |principal| SavedPattern {
                            scope: LayerName::User,
                            principal: principal.into(),
                            action: "*".into(),
                            resources: vec!["*".into()],
                            context: ctx.parse().expect("ctx"),
                        })
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

pub(crate) fn default_only_policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

pub(crate) struct StockDaemon {
    pub(crate) started: Started,
    pub(crate) ext: Extensions,
    pub(crate) daemon_socket: PathBuf,
    pub(crate) _listener: tokio::net::UnixListener,
}

pub(crate) async fn start_stock_daemon(
    root: &Path,
    installed_dir: &Path,
    contexts: &[&str],
    extra_capabilities: Vec<CapabilityDecl>,
    extra_register: impl FnOnce(
        &mut Composer,
        &Extensions,
        &Path,
        &Path,
        &Path,
        Confine,
        Arc<dyn Clock>,
    ),
) -> StockDaemon {
    start_stock_daemon_with_runtime(
        root,
        installed_dir,
        RuntimeConfig::default(),
        allow_policy(contexts),
        extra_capabilities,
        extra_register,
    )
    .await
}

pub(crate) async fn start_stock_daemon_with_runtime(
    root: &Path,
    installed_dir: &Path,
    runtime: RuntimeConfig,
    policy: Policy,
    extra_capabilities: Vec<CapabilityDecl>,
    extra_register: impl FnOnce(
        &mut Composer,
        &Extensions,
        &Path,
        &Path,
        &Path,
        Confine,
        Arc<dyn Clock>,
    ),
) -> StockDaemon {
    start_stock_daemon_with_claims(
        root,
        installed_dir,
        runtime,
        policy,
        None,
        extra_capabilities,
        extra_register,
    )
    .await
}

pub(crate) async fn start_stock_daemon_with_claims(
    root: &Path,
    installed_dir: &Path,
    runtime: RuntimeConfig,
    policy: Policy,
    claim_types: Option<sw_claims::ClaimTypeRegistry>,
    extra_capabilities: Vec<CapabilityDecl>,
    extra_register: impl FnOnce(
        &mut Composer,
        &Extensions,
        &Path,
        &Path,
        &Path,
        Confine,
        Arc<dyn Clock>,
    ),
) -> StockDaemon {
    let state_dir = root.join("state");
    let work_dir = state_dir.join("work");
    let config_dir = root.join("config");
    let sock_dir = root.join("sock");
    for d in [&state_dir, &work_dir, &config_dir, &sock_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    let daemon_socket = sock_dir.join("sw-api.sock");
    let _ = std::fs::remove_file(&daemon_socket);
    let listener = tokio::net::UnixListener::bind(&daemon_socket).expect("bind dummy daemon sock");
    let confine = Confine {
        state: state_dir.clone(),
        socket: daemon_socket.clone(),
        config: config_dir.clone(),
        runtime: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        sockets: Vec::new(),
    };

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let reading = clock.clone();
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    for decl in extra_capabilities {
        composer.adapter("synth");
        composer.capability(decl);
    }

    let ext = sw_extensions::register_with_runtime(
        &mut composer,
        Settings {
            installed: installed_dir.to_path_buf(),
            compiled: Vec::new(),
            work: work_dir.clone(),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: confine.clone(),
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types,
        },
        runtime,
    )
    .expect("register extensions")
    .expect("some extensions");

    extra_register(
        &mut composer,
        &ext,
        installed_dir,
        &config_dir,
        &work_dir,
        confine,
        clock.clone(),
    );

    let composition = composer.compose(1).expect("compose");
    let store_path = state_dir.join("swd.db");
    let started = driver::open(
        &composition,
        Open {
            path: &store_path,
            policy,
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-slice-d").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::from_system()),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open stock daemon");

    StockDaemon {
        started,
        ext,
        daemon_socket,
        _listener: listener,
    }
}

pub(crate) fn schema_doc(val: Value) -> (String, Value) {
    let text = serde_json::to_string(&val).expect("schema json");
    let digest = sw_digest::digest::<sw_digest::Schema>(&text)
        .expect("schema digest")
        .to_string();
    (digest, val)
}

pub(crate) fn obj_schema() -> (String, Value) {
    schema_doc(json!({"type": "object"}))
}

fn policy() -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            ["kernel.module.*"]
                .into_iter()
                .map(|action| SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: action.into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn build_provider_payload(
    flag: &str,
    version: &str,
    bundle_sig: Option<String>,
    conformance_json: Option<String>,
    conformance_sig: Option<String>,
    signer: Option<String>,
) -> FetchedBundle {
    let (manifest_val, schemas_val) =
        sw_bundle::role::manifest(&provider_factory("tag"), &provider_role(version));
    let manifest_json = serde_json::to_string_pretty(&manifest_val).expect("upgrade test") + "\n";
    let schemas_json = serde_json::to_string_pretty(&schemas_val).expect("upgrade test") + "\n";
    let exe = script_executable(flag);
    let exe_sha = sha256_hex(&exe);
    FetchedBundle {
        manifest_json,
        schemas_json,
        executable_name: "filed".into(),
        executable_sha256: exe_sha,
        executable_bytes: exe,
        bundle_sig,
        conformance_json,
        conformance_sig,
        signer,
        version: version.into(),
        resolved_reference: Some(format!("mock://{PROVIDER_BUNDLE}:{version}")),
    }
}

fn install_provider_v1(bundles: &Path) -> String {
    let dir = bundles.join(PROVIDER_BUNDLE);
    sw_bundle::serve::write_manifest(&provider_factory("v1"), &provider_role("0.1.0"), &dir)
        .expect("upgrade test");
    let exe = script_executable("--provider-v1");
    let exe_sha = sha256_hex(&exe);
    std::fs::write(dir.join("filed"), &exe).expect("upgrade test");
    std::fs::set_permissions(dir.join("filed"), std::fs::Permissions::from_mode(0o700))
        .expect("upgrade test");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({"executable": "filed", "executable_sha256": exe_sha, "trust": "trusted"})
            .to_string(),
    )
    .expect("upgrade test");
    installed::read(&dir)
        .expect("upgrade test")
        .generation
        .to_string()
}

fn install_network_v1(bundles: &Path) -> String {
    let dir = bundles.join(NETWORK_BUNDLE);
    std::fs::create_dir_all(&dir).expect("upgrade test");
    let (m, s, _) = network_manifest_and_schemas("0.1.0");
    std::fs::write(dir.join(installed::MANIFEST), m).expect("upgrade test");
    std::fs::write(dir.join(installed::SCHEMAS), s).expect("upgrade test");
    let exe = script_executable("--network-v1");
    let exe_sha = sha256_hex(&exe);
    std::fs::write(dir.join("wg-bundle"), &exe).expect("upgrade test");
    std::fs::set_permissions(
        dir.join("wg-bundle"),
        std::fs::Permissions::from_mode(0o700),
    )
    .expect("upgrade test");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({"executable": "wg-bundle", "executable_sha256": exe_sha, "trust": "trusted"})
            .to_string(),
    )
    .expect("upgrade test");
    installed::read(&dir)
        .expect("upgrade test")
        .generation
        .to_string()
}

async fn settled(daemon: &sw_core::Daemon, operation: OperationId) -> Value {
    let mut changes = daemon.feed().changes();
    let settle = async {
        loop {
            changes.borrow_and_update();
            let read = daemon
                .operation(operation)
                .await
                .expect("upgrade test")
                .expect("upgrade test");
            if read.record.settled() {
                let error = read
                    .record
                    .result
                    .as_ref()
                    .and_then(|r| r.error.as_ref())
                    .map(|e| json!({"reason": e.reason, "message": e.message}));
                let output = read.record.result.as_ref().map(|r| r.output.clone());
                return json!({
                    "state": read.record.state.as_str(),
                    "error": error,
                    "output": output
                });
            }
            changes.changed().await.expect("upgrade test");
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the Operation's settlement
    tokio::time::timeout(Duration::from_secs(20), settle)
        .await
        .expect("operation settled")
}

async fn submit_upgrade(daemon: &sw_core::Daemon, key: &str, args: Value) -> Value {
    let sub = daemon
        .submit(Intent {
            principal: Principal::Person("owner@host".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(key.to_owned()).expect("upgrade test"),
            capability: CapabilityName::new(sw_extensions::upgrade::CAPABILITY)
                .expect("upgrade test"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit upgrade");
    let op = match sub {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit: {other:?}"),
    };
    settled(daemon, op).await
}

// --- Tests -----------------------------------------------------------------------------

async fn test_live_provider_hotswap_and_faulty_rollback() {
    let home = tempfile::Builder::new()
        .prefix("up1")
        .tempdir_in("/tmp")
        .expect("upgrade test");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("upgrade test");
    std::fs::create_dir_all(&bundles).expect("upgrade test");
    let gen_v1 = install_provider_v1(&bundles);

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
    for f in providers.factories() {
        registry.register(f).expect("upgrade test");
    }
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let local = InstanceId::new("local").expect("upgrade test");
    let instance = registry
        .configure(
            &InstanceConfig {
                id: local.clone(),
                kind: ProviderKind::new("filed").expect("upgrade test"),
                configuration: json!({}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("upgrade test")
        .clone();
    let inv = instance.inventory.clone().expect("upgrade test");
    let session = providers
        .session(PROVIDER_BUNDLE)
        .expect("upgrade test")
        .clone();

    let fetcher = Arc::new(MockFetcher::default());
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    composer.instance(instance);
    let reading = clock.clone();
    let confine = Confine {
        state: state.clone(),
        socket,
        config: config.clone(),
        runtime: None,
        sockets: Vec::new(),
    };
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: confine.clone(),
            providers: providers.clone(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("upgrade test")
    .expect("upgrade test");

    composer.adapter("swd");
    let daemon_slot = composer.daemon();
    composer.capability(
        sw_extensions::upgrade::declaration(
            UpgradeSettings {
                bundles_dir: bundles.clone(),
                config_dir: config.clone(),
                work_dir: state.join("extensions"),
                confine,
                ceilings: Default::default(),
                kill_group: Arc::new(kill_group),
                now: Arc::new(move || clock.now()),
                providers,
                daemon: daemon_slot,
                desired_trust: BTreeMap::from([(PROVIDER_BUNDLE.into(), Trust::Trusted)]),
                probe_timeout: Duration::from_secs(5),
                default_drain_timeout: Duration::from_secs(2),
                fetcher: auto_sign_fetcher(config.clone(), fetcher.clone()),
                modules: extensions.modules().clone(),
            },
            "swd",
        )
        .expect("upgrade test"),
    );
    let composition = composer.compose(1).expect("upgrade test");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "upgrade-test")
                        .expect("upgrade test"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(1)),
            clock: Arc::new(SystemClock),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("upgrade test");
    extensions.start_providers(&daemon).await;
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the bundle's process serving
    tokio::time::timeout(Duration::from_secs(10), session.served())
        .await
        .expect("v1 served");
    let page_v1 = inv
        .observe(InventoryQuery::default())
        .await
        .expect("upgrade test");
    assert_eq!(page_v1.resources[0].name, "v1");

    // 1. Live provider hot-swap v1 -> v2
    fetcher.set(Ok(build_provider_payload(
        "--provider-v2",
        "0.2.0",
        None,
        None,
        None,
        None,
    )));
    let res = submit_upgrade(&daemon, "up-v2", json!({"bundle": PROVIDER_BUNDLE})).await;
    assert_eq!(res["state"], "succeeded", "{res}");
    assert_eq!(res["output"]["from_generation"], gen_v1);
    assert_eq!(res["output"]["previous_preserved"], true);
    assert!(
        bundles
            .join(PROVIDER_BUNDLE)
            .join(".previous/manifest.json")
            .exists()
    );
    let page_v2 = inv
        .observe(InventoryQuery::default())
        .await
        .expect("upgrade test");
    assert_eq!(page_v2.resources[0].name, "v2");

    // 3. Faulty v3 (fails probe) auto-rolls back, keeping v2 live & healthy.
    fetcher.set(Ok(build_provider_payload(
        "--provider-fail-probe",
        "0.3.0",
        None,
        None,
        None,
        None,
    )));
    let fail_probe = submit_upgrade(&daemon, "up-v3-bad", json!({"bundle": PROVIDER_BUNDLE})).await;
    assert_eq!(fail_probe["state"], "failed", "{fail_probe}");
    assert_eq!(
        fail_probe["error"]["reason"],
        "SW_MODULE_UPGRADE_ROLLED_BACK"
    );
    assert!(
        fail_probe["error"]["message"]
            .as_str()
            .expect("upgrade test")
            .contains("fault_signature="),
        "{fail_probe}"
    );
    let still_v2 = inv
        .observe(InventoryQuery::default())
        .await
        .expect("upgrade test");
    assert_eq!(still_v2.resources[0].name, "v2");

    // 5a. Candidate crash mid-upgrade leaves v2 live & healthy.
    fetcher.set(Ok(build_provider_payload(
        "--provider-crash",
        "0.4.0",
        None,
        None,
        None,
        None,
    )));
    let crash = submit_upgrade(&daemon, "up-v4-crash", json!({"bundle": PROVIDER_BUNDLE})).await;
    assert_eq!(crash["state"], "failed", "{crash}");
    assert_eq!(crash["error"]["reason"], "SW_MODULE_UPGRADE_ROLLED_BACK");
    let still_v2_again = inv
        .observe(InventoryQuery::default())
        .await
        .expect("upgrade test");
    assert_eq!(still_v2_again.resources[0].name, "v2");
}

async fn test_live_network_role_hotswap_and_rollback() {
    let home = tempfile::Builder::new()
        .prefix("up2")
        .tempdir_in("/tmp")
        .expect("upgrade test");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("upgrade test");
    std::fs::create_dir_all(&bundles).expect("upgrade test");
    let gen_v1 = install_network_v1(&bundles);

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
    let fetcher = Arc::new(MockFetcher::default());
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let reading = clock.clone();
    let confine = Confine {
        state: state.clone(),
        socket,
        config: config.clone(),
        runtime: None,
        sockets: Vec::new(),
    };
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: confine.clone(),
            providers: providers.clone(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("upgrade test")
    .expect("upgrade test");
    composer.adapter("swd");
    let daemon_slot = composer.daemon();
    composer.capability(
        sw_extensions::upgrade::declaration(
            UpgradeSettings {
                bundles_dir: bundles.clone(),
                config_dir: config.clone(),
                work_dir: state.join("extensions"),
                confine,
                ceilings: Default::default(),
                kill_group: Arc::new(kill_group),
                now: Arc::new(move || clock.now()),
                providers,
                daemon: daemon_slot,
                desired_trust: BTreeMap::from([(NETWORK_BUNDLE.into(), Trust::Trusted)]),
                probe_timeout: Duration::from_secs(5),
                default_drain_timeout: Duration::from_secs(2),
                fetcher: auto_sign_fetcher(config.clone(), fetcher.clone()),
                modules: extensions.modules().clone(),
            },
            "swd",
        )
        .expect("upgrade test"),
    );
    let composition = composer.compose(1).expect("upgrade test");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "net-test")
                        .expect("upgrade test"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(2)),
            clock: Arc::new(SystemClock),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("upgrade test");

    // Start v1 network_role bundle (submitted as daemon, as kernel.module.start.v1 is daemon-only)
    let start_sub = daemon
        .submit(Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new("start-net-v1").expect("upgrade test"),
            capability: CapabilityName::new(sw_kernel::bundle::START).expect("upgrade test"),
            arguments: json!({"bundle": NETWORK_BUNDLE, "digest": gen_v1}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("upgrade test");
    let start_op = match start_sub {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("{other:?}"),
    };
    assert_eq!(settled(&daemon, start_op).await["state"], "succeeded");

    // Hot-swap to v2
    let (m2, s2, _) = network_manifest_and_schemas("0.2.0");
    let exe2 = script_executable("--network-v2");
    fetcher.set(Ok(FetchedBundle {
        manifest_json: m2,
        schemas_json: s2,
        executable_name: "wg-bundle".into(),
        executable_sha256: sha256_hex(&exe2),
        executable_bytes: exe2,
        bundle_sig: None,
        conformance_json: None,
        conformance_sig: None,
        signer: None,
        version: "0.2.0".into(),
        resolved_reference: None,
    }));
    let up = submit_upgrade(&daemon, "net-up-v2", json!({"bundle": NETWORK_BUNDLE})).await;
    assert_eq!(up["state"], "succeeded", "{up}");
    assert_eq!(up["output"]["version"], "0.2.0");
    assert_eq!(up["output"]["previous_preserved"], true);

    let view = daemon
        .view(ViewRequest {
            view: "modules".into(),
            ..ViewRequest::default()
        })
        .await
        .expect("upgrade test");
    assert!(
        view.rows
            .iter()
            .any(|r| r["bundle"] == NETWORK_BUNDLE && r["version"] == "0.2.0")
    );

    // A pinned rollback checks both generations under the bundle lock: another active
    // generation, or another .previous than the target, refuses and changes nothing.
    let v1 = up["output"]["from_generation"]
        .as_str()
        .expect("v1")
        .to_owned();
    let v2 = up["output"]["to_generation"]
        .as_str()
        .expect("v2")
        .to_owned();
    let elsewhere = format!("sha256:{}", "e".repeat(64));
    for (key, expected, target) in [
        ("net-rb-pin-active", elsewhere.as_str(), v1.as_str()),
        ("net-rb-pin-target", v2.as_str(), elsewhere.as_str()),
    ] {
        let refused = submit_upgrade(
            &daemon,
            key,
            json!({"bundle": NETWORK_BUNDLE, "action": "rollback", "expected_generation": expected, "target_generation": target}),
        )
        .await;
        assert_eq!(refused["state"], "failed", "{refused}");
        assert_eq!(
            refused["error"]["reason"], "SW_MODULE_UPGRADE_GENERATION_CHANGED",
            "{refused}"
        );
    }

    // Roll back to v1, pinned to exactly the generations the upgrade recorded
    let rb = submit_upgrade(
        &daemon,
        "net-rb-1",
        json!({"bundle": NETWORK_BUNDLE, "action": "rollback", "expected_generation": v2, "target_generation": v1}),
    )
    .await;
    assert_eq!(rb["state"], "succeeded", "{rb}");
    assert_eq!(rb["output"]["to_generation"], v1.as_str());
    assert_eq!(rb["output"]["version"], "0.1.0");
    assert_eq!(rb["output"]["rolled_back"], true);
    assert_eq!(rb["output"]["previous_preserved"], false);

    // Second rollback with no .previous/ is refused with SW_MODULE_UPGRADE_NO_PREVIOUS
    let rb2 = submit_upgrade(
        &daemon,
        "net-rb-2",
        json!({"bundle": NETWORK_BUNDLE, "action": "rollback"}),
    )
    .await;
    assert_eq!(rb2["state"], "failed", "{rb2}");
    assert_eq!(rb2["error"]["reason"], "SW_MODULE_UPGRADE_NO_PREVIOUS");
}

fn ssh_sign(dir: &Path, key: &Path, namespace: &str, payload_name: &str, bytes: &[u8]) -> String {
    let p = dir.join(payload_name);
    std::fs::write(&p, bytes).expect("upgrade test");
    let out = std::process::Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", namespace])
        .arg(&p)
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success(), "{out:?}");
    std::fs::read_to_string(dir.join(format!("{payload_name}.sig"))).expect("upgrade test")
}

async fn test_promotion_gating_and_digest_mismatch() {
    if std::process::Command::new("ssh-keygen")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("skipped ssh-keygen promotion test: ssh-keygen unavailable");
        return;
    }

    let home = tempfile::Builder::new()
        .prefix("up3")
        .tempdir_in("/tmp")
        .expect("upgrade test");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let keys = home.path().join("keys");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("upgrade test");
    std::fs::create_dir_all(&bundles).expect("upgrade test");
    std::fs::create_dir_all(&keys).expect("upgrade test");

    let key_path = keys.join("release");
    let gen_key = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "release", "-f"])
        .arg(&key_path)
        .output()
        .expect("upgrade test");
    assert!(gen_key.status.success());
    let pub_key = std::fs::read_to_string(keys.join("release.pub")).expect("upgrade test");
    std::fs::write(
        config.join(sw_extensions::signature::SIGNERS),
        format!("release@example.com namespaces=\"sw-bundle,sw-conformance\" {pub_key}"),
    )
    .expect("upgrade test");

    let gen_v1 = install_provider_v1(&bundles);
    // Raise v1 to Authoritative so prior Authoritative chain exists.
    std::fs::write(
        bundles
            .join(PROVIDER_BUNDLE)
            .join(sw_extensions::class::CLASS),
        json!({
            "class": "authoritative",
            "generation": gen_v1,
            "chain": ["forged extension host", "filed"],
            "report": null,
            "operation": "op_init"
        })
        .to_string(),
    )
    .expect("upgrade test");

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
        registry.register(factory).expect("upgrade test");
    }
    let instance = registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("upgrade test"),
                kind: ProviderKind::new("filed").expect("upgrade test"),
                configuration: json!({}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("upgrade test")
        .clone();
    let fetcher = Arc::new(MockFetcher::default());
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    composer.instance(instance);
    let reading = clock.clone();
    let confine = Confine {
        state: state.clone(),
        socket,
        config: config.clone(),
        runtime: None,
        sockets: Vec::new(),
    };
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: confine.clone(),
            providers: providers.clone(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("upgrade test")
    .expect("upgrade test");
    composer.adapter("swd");
    let daemon_slot = composer.daemon();
    composer.capability(
        sw_extensions::upgrade::declaration(
            UpgradeSettings {
                bundles_dir: bundles.clone(),
                config_dir: config.clone(),
                work_dir: state.join("extensions"),
                confine,
                ceilings: Default::default(),
                kill_group: Arc::new(kill_group),
                now: Arc::new(move || clock.now()),
                providers,
                daemon: daemon_slot,
                desired_trust: BTreeMap::from([(PROVIDER_BUNDLE.into(), Trust::Trusted)]),
                probe_timeout: Duration::from_secs(5),
                default_drain_timeout: Duration::from_secs(2),
                fetcher: fetcher.clone(),
                modules: extensions.modules().clone(),
            },
            "swd",
        )
        .expect("upgrade test"),
    );
    let composition = composer.compose(1).expect("upgrade test");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "promo-test")
                        .expect("upgrade test"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(3)),
            clock: Arc::new(SystemClock),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("upgrade test");

    // Build signed v2 payload + signed conformance report bound to v2's generation.
    let mut payload = build_provider_payload("--provider-v2", "0.2.0", None, None, None, None);
    let schemas: BTreeMap<String, Value> =
        serde_json::from_str(&payload.schemas_json).expect("upgrade test");
    let checked_manifest =
        manifest::Manifest::read(&payload.manifest_json, &schemas).expect("upgrade test");
    let gen_v2 = installed::generation(&checked_manifest.digest, &payload.executable_sha256)
        .expect("upgrade test")
        .to_string();
    let stmt = sw_extensions::signature::Statement {
        bundle: PROVIDER_BUNDLE,
        version: "0.2.0",
        platform: &manifest::platform(),
        manifest: checked_manifest.digest.to_string(),
        schemas: sw_extensions::signature::schemas_digest(&payload.schemas_json)
            .expect("upgrade test"),
        executable_sha256: &payload.executable_sha256,
    }
    .text()
    .expect("upgrade test");
    let bundle_sig = ssh_sign(&keys, &key_path, "sw-bundle", "stmt", stmt.as_bytes());
    let conf_parts: Vec<Value> = (0..12)
        .map(|i| json!({"part": format!("p{i}"), "outcome": "pass"}))
        .collect();
    let conformance = json!({
        "generation": gen_v2,
        "executable_sha256": payload.executable_sha256,
        "counts": {"passed": 12, "failed": 0, "skipped": 0},
        "lines": [{"line": "core", "parts": conf_parts}]
    })
    .to_string();
    let conf_sig = ssh_sign(
        &keys,
        &key_path,
        "sw-conformance",
        "conf",
        conformance.as_bytes(),
    );
    payload.bundle_sig = Some(bundle_sig);
    payload.conformance_json = Some(conformance.clone());
    payload.conformance_sig = Some(conf_sig);

    // 5b. Digest mismatch on fetched blob fails SW_MODULE_UPGRADE_DIGEST_MISMATCH
    let mut bad_digest = payload.clone();
    bad_digest.executable_sha256 = "0".repeat(64);
    fetcher.set(Ok(bad_digest));
    let mismatch = submit_upgrade(
        &daemon,
        "up-mismatch",
        json!({"bundle": PROVIDER_BUNDLE, "trust": "trusted"}),
    )
    .await;
    assert_eq!(mismatch["state"], "failed", "{mismatch}");
    assert_eq!(
        mismatch["error"]["reason"],
        "SW_MODULE_UPGRADE_DIGEST_MISMATCH"
    );

    // 4a. Caller cannot override host config trust tier via request args.
    fetcher.set(Ok(payload.clone()));
    let trust_conflict = submit_upgrade(
        &daemon,
        "up-trust-conflict",
        json!({"bundle": PROVIDER_BUNDLE, "trust": "untrusted", "promote_authoritative": true}),
    )
    .await;
    assert_eq!(trust_conflict["state"], "failed", "{trust_conflict}");
    assert_eq!(
        trust_conflict["error"]["reason"],
        "SW_MODULE_UPGRADE_ROLLED_BACK"
    );

    // 4b. Trusted bundle with tampered conformance refuses promote_authoritative=true
    let mut tampered_conf = payload.clone();
    tampered_conf.conformance_json = Some(conformance.replace("\"failed\":0", "\"failed\":1"));
    fetcher.set(Ok(tampered_conf));
    let conf_refused = submit_upgrade(
        &daemon,
        "up-conf-tampered",
        json!({"bundle": PROVIDER_BUNDLE, "trust": "trusted", "promote_authoritative": true}),
    )
    .await;
    assert_eq!(conf_refused["state"], "failed", "{conf_refused}");
    assert_eq!(
        conf_refused["error"]["reason"],
        "SW_MODULE_UPGRADE_PROMOTION_REFUSED"
    );

    // 4c. Trusted + signed bundle.sig + prior Authoritative + signed passing conformance auto-promotes
    fetcher.set(Ok(payload));
    let promoted = submit_upgrade(
        &daemon,
        "up-trusted-promote",
        json!({"bundle": PROVIDER_BUNDLE, "trust": "trusted"}),
    )
    .await;
    assert_eq!(promoted["state"], "succeeded", "{promoted}");
    assert_eq!(promoted["output"]["auto_promoted"], true);
    assert_eq!(promoted["output"]["class"], "authoritative");
    let (class, _) = sw_extensions::class::class_of(&bundles.join(PROVIDER_BUNDLE), &gen_v2);
    assert_eq!(class.name(), "authoritative");
}
