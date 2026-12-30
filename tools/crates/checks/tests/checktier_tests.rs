//! Ported unit tests for `checktier` planner, groups, suites, linker, wrapper, and narrowings.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use sw_checks::{
    AST_GREP_CACHE, CARGO_CONFIG, Crate, DIST_CONFIG, DepInfo, FIXTURES, FORGED_RUST_RUNS,
    FULL_IMPORTERS_ENV, GoTime, Group, Inputs, KILL_GATE, KILL_SCENARIOS, LockChange, LockDep,
    MAC_CRATES, MAC_GATE, MOLD_FLAG, MOLD_INSTALL, Package, Plan, REGISTERS, REMEASURE_SECONDS,
    RUNTIME_MODULE, SCORECARD_CHAIN, SCORECARD_FILE, SWEEP_CHAIN, SWEEP_CRATE, SWEEP_REPORTS,
    TestTarget, Tier, Tools, all_crate_targets, choose, choose_ci, crate_target, diff_lock,
    gate_runs, go_times, linker_preflight, linker_preflight_with_env, lock_key, measure_go_times,
    parse_metadata, parse_resolve, rule_for, runs_tests_of, rust_test_command, slow_packages,
    unit_name, with_dev, wrapper_preflight,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn test_crates() -> Vec<Crate> {
    vec![
        Crate {
            name: "sw-digest".into(),
            dir: "core/digest".into(),
            lib: true,
            ..Default::default()
        },
        Crate {
            name: "sw-store".into(),
            dir: "core/store".into(),
            lib: true,
            deps: vec!["sw-digest".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-kernel".into(),
            dir: "core/kernel".into(),
            lib: true,
            deps: vec!["sw-digest".into(), "sw-store".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-core".into(),
            dir: "core/driver".into(),
            lib: true,
            deps: vec!["sw-kernel".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-family-pools".into(),
            dir: "families/pools".into(),
            lib: true,
            deps: vec!["sw-core".into(), "sw-kernel".into()],
            features: vec!["newly-added".into(), "planted".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-scenario".into(),
            dir: "testing/scenario".into(),
            lib: true,
            deps: vec!["sw-kernel".into()],
            features: vec!["faults".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-contract-gen".into(),
            dir: "core/contract-gen".into(),
            deps: vec!["sw-kernel".into()],
            ..Default::default()
        },
        Crate {
            name: "swd".into(),
            dir: "daemon/swd".into(),
            lib: true,
            deps: vec!["sw-core".into(), "sw-family-pools".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-client-core".into(),
            dir: "clients/core".into(),
            lib: true,
            ..Default::default()
        },
        Crate {
            name: "sw-harness".into(),
            dir: "testing/harness".into(),
            lib: true,
            deps: vec!["sw-client-core".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-gates".into(),
            dir: "testing/gates".into(),
            lib: true,
            deps: vec!["sw-client-core".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-names".into(),
            dir: "core/names".into(),
            lib: true,
            ..Default::default()
        },
        Crate {
            name: "sw-tools-core".into(),
            dir: "tools/crates/core".into(),
            lib: true,
            ..Default::default()
        },
        Crate {
            name: "sw-scorecard".into(),
            dir: "tools/crates/scorecard".into(),
            lib: true,
            deps: vec!["sw-tools-core".into()],
            ..Default::default()
        },
        Crate {
            name: "sw-eval".into(),
            dir: "tools/crates/eval".into(),
            lib: true,
            deps: vec!["sw-tools-core".into()],
            ..Default::default()
        },
    ]
}

fn test_packages() -> Vec<Package> {
    vec![
        Package {
            path: format!("{RUNTIME_MODULE}/internal/multivpn"),
            dir: "runtime/internal/multivpn".into(),
            ..Default::default()
        },
        Package {
            path: format!("{RUNTIME_MODULE}/internal/gateway"),
            dir: "runtime/internal/gateway".into(),
            imports: vec![format!("{RUNTIME_MODULE}/internal/multivpn")],
            ..Default::default()
        },
        Package {
            path: format!("{RUNTIME_MODULE}/internal/baseinputs"),
            dir: "runtime/internal/baseinputs".into(),
            ..Default::default()
        },
    ]
}

fn default_tools() -> Tools {
    Tools {
        golangci_lint: "v2".into(),
        typos: "1".into(),
        ast_grep: "0.51.1".into(),
        shellcheck: true,
        bun: String::new(),
    }
}

fn choose_for(tier: Tier, changed: &[&str]) -> Plan {
    let inputs = Inputs {
        base: "base".into(),
        changed: changed.iter().map(|s| (*s).to_owned()).collect(),
        crates: test_crates(),
        packages: test_packages(),
        goos: "linux".into(),
        tools: default_tools(),
        ..Default::default()
    };
    choose(tier, &inputs)
}

fn commands(plan: &Plan) -> Vec<String> {
    plan.steps.iter().map(|s| s.command()).collect()
}

fn assert_has(plan: &Plan, wants: &[&str]) {
    let all = commands(plan).join("\n");
    for w in wants {
        assert!(
            all.contains(w),
            "the {} plan has no step {w:?}:\n{all}",
            plan.tier
        );
    }
}

fn assert_has_not(plan: &Plan, unwanted: &[&str]) {
    let all = commands(plan).join("\n");
    for w in unwanted {
        assert!(
            !all.contains(w),
            "the {} plan has unwanted step {w:?}:\n{all}",
            plan.tier
        );
    }
}

fn assert_said(plan: &Plan, want: &str) {
    assert!(
        plan.said.iter().any(|s| s.contains(want)),
        "the {} plan does not say {want:?}: {:?}",
        plan.tier,
        plan.said
    );
}

#[test]
fn no_change_only_runs_structural_rules() {
    for tier in [Tier::Smoke, Tier::Targeted] {
        let p = choose_for(tier, &[]);
        let expected = if tier == Tier::Smoke {
            format!("AST_GREP_VERSION=0.51.1 tools/scripts/ast-grep.sh --cache {AST_GREP_CACHE} .")
        } else {
            "AST_GREP_VERSION=0.51.1 tools/scripts/ast-grep.sh .".to_owned()
        };
        assert_eq!(commands(&p), vec![expected]);
        assert!(p.suggest.is_empty());
    }
    assert!(commands(&choose_for(Tier::Check, &[])).is_empty());
}

#[test]
fn family_change_reaches_dependants_gates_and_kill_scenarios() {
    let smoke = choose_for(Tier::Smoke, &["families/pools/src/reset.rs"]);
    assert_has(
        &smoke,
        &[
            "cargo fmt --check -p sw-family-pools",
            "cargo clippy --locked --all-targets -p sw-family-pools -- -D warnings",
            "tools/scripts/rust-test.sh --locked -p sw-family-pools",
            "tools/scripts/rust-test.sh --locked --lib -p swd",
        ],
    );
    assert_has_not(&smoke, &["sweep", "swd-rust", "live-docker"]);
    let targeted = choose_for(Tier::Targeted, &["families/pools/src/reset.rs"]);
    assert_has(
        &targeted,
        &[
            "cargo clippy -p sw-family-pools --features planted",
            "cargo clippy -p sw-family-pools --features newly-added",
            "tools/scripts/rust-test.sh --locked -p sw-family-pools --features planted",
            "make swd-rust",
        ],
    );
    assert_has_not(&targeted, &["--test sweep", "live-docker-kill"]);
    assert!(
        targeted.suggest.contains(
            &concat!(
                "SOMEWHERE_DOCKER_",
                "LIVE=1 SOMEWHERE_DOCKER_KILL_ONLY=pool-reset,pool-fill make live-docker-kill"
            )
            .to_owned()
        )
    );
    assert_said(&targeted, "Sweep: none");
}

#[test]
fn wiring_rows_run_in_smoke_only_for_swd_or_harness() {
    let rows = "tools/scripts/rust-test.sh --locked --features harness --test harness -p swd";
    for file in ["daemon/swd/src/serve.rs", "testing/harness/src/lib.rs"] {
        assert_has(&choose_for(Tier::Smoke, &[file]), &[rows]);
        assert_has(&choose_for(Tier::Targeted, &[file]), &["make swd-rust"]);
        assert_has_not(&choose_for(Tier::Targeted, &[file]), &[rows]);
    }
    assert_has_not(
        &choose_for(Tier::Smoke, &["families/pools/src/reset.rs"]),
        &[rows],
    );
    assert_has_not(
        &choose_for(Tier::Smoke, &["core/kernel/src/journal.rs"]),
        &[rows],
    );
}

#[test]
fn sweep_runs_files_change_reaches() {
    assert_has(
        &choose_for(Tier::Targeted, &["core/kernel/src/journal.rs"]),
        &[
            "tools/scripts/rust-test.sh --locked --features faults --test sweep -p sw-scenario -- sweep",
        ],
    );
    let s17 = format!("{FIXTURES}/scenario-s17.yaml");
    let s3 = format!("{FIXTURES}/scenario-s3.yaml");
    let files = choose_for(Tier::Targeted, &[&s17, &s3]);
    assert_has(
        &files,
        &["--test sweep -p sw-scenario -- --exact sweep_file_s3 sweep_file_s17"],
    );
    assert_has_not(
        &files,
        &["sweep_total", "SOMEWHERE_SWEEP_FILES", "swd-rust"],
    );
    assert_said(&files, "Sweep: S3, S17");
    for s in &files.steps {
        if s.command().contains("--test sweep") {
            assert_eq!(s.group, Group::Last);
        }
    }
}

#[test]
fn whole_sweep_runs_total_after_file_tests() {
    let p = choose_for(Tier::Targeted, &["core/kernel/src/journal.rs"]);
    let chain: Vec<String> = p
        .steps
        .iter()
        .filter(|s| s.chain == SWEEP_CHAIN)
        .map(|s| {
            assert_eq!(s.group, Group::Last);
            s.command()
        })
        .collect();
    assert_eq!(
        chain,
        vec![
            format!("rm -rf {SWEEP_REPORTS}"),
            format!(
                "SOMEWHERE_SWEEP_REPORTS={SWEEP_REPORTS} NEXTEST_PROFILE=targeted tools/scripts/rust-test.sh --locked --features faults --test sweep -p sw-scenario -- sweep"
            ),
            format!(
                "SOMEWHERE_SWEEP_REPORTS={SWEEP_REPORTS} NEXTEST_PROFILE=targeted tools/scripts/rust-test.sh --locked --features faults --test sweep -p sw-scenario -- --ignored --exact sweep_total"
            ),
        ]
    );
    assert_said(&p, "then sweep_total");
}

#[test]
fn unplaced_and_workspace_files_run_full_checks() {
    let p = choose_for(Tier::Targeted, &["somewhere/new.txt"]);
    assert_has(&p, &["--test sweep -p sw-scenario -- sweep"]);
    assert_said(&p, "does not place somewhere/new.txt");
    assert!(
        p.suggest
            .contains(&concat!("SOMEWHERE_DOCKER_", "LIVE=1 make live-docker-kill").to_owned())
    );

    let w = choose_for(Tier::Targeted, &["Cargo.lock"]);
    assert_has(
        &w,
        &[
            "cargo fmt --all --check",
            "cargo clippy --locked --all-targets --workspace",
            "tools/scripts/rust-test.sh --locked --workspace",
            "--test sweep -p sw-scenario -- sweep",
            "make swd-rust",
        ],
    );
}

#[test]
fn models_run_tlc_and_statechart_in_both_tiers() {
    for file in [
        "spec/OperationFlow.tla",
        "spec/CoreLifetime.cfg",
        "tools/scripts/statecharts.sh",
    ] {
        for tier in [Tier::Smoke, Tier::Targeted] {
            let p = choose_for(tier, &[file]);
            assert_has(
                &p,
                &[
                    "make statecharts",
                    "rust-test.sh --locked -p sw-scenario --test statechart",
                ],
            );
            assert_has_not(&p, &["--test sweep"]);
        }
    }
    assert_has_not(
        &choose_for(Tier::Smoke, &["spec/README.md"]),
        &["make statecharts", "--test statechart"],
    );
}

#[test]
fn make_files_and_lint_files_are_placed() {
    for file in ["Makefile", "tools/mk/rust.mk"] {
        let r = rule_for(file).expect("rule");
        assert_eq!(r.name, "Makefile, its included files and the scripts");
        let p = choose_for(Tier::Targeted, &[file]);
        assert_has_not(&p, &["--test sweep"]);
    }
    for file in [
        "lint/planted/check.sh",
        "lint/ast-grep/rust-time.yml",
        "lint/ast-grep/shell-timeout.yml",
        "lint/ast-grep-tests/rust-time-test.yml",
        "lint/ast-grep/README.md",
    ] {
        let p = choose_for(Tier::Smoke, &[file]);
        assert!(
            !p.said.iter().any(|s| s.starts_with("Unplaced")),
            "{file} was unplaced"
        );
    }
    for file in [
        "lint/planted/check.sh",
        "lint/ast-grep/rust-time.yml",
        "clippy.toml",
    ] {
        assert_has(&choose_for(Tier::Targeted, &[file]), &["make lint-planted"]);
    }
    assert_has_not(
        &choose_for(Tier::Targeted, &["lint/ast-grep/shell-timeout.yml"]),
        &["lint-planted"],
    );
}

#[test]
fn go_changes_importers_and_cross_os_vet() {
    let smoke = choose_for(Tier::Smoke, &["runtime/internal/multivpn/vpn.go"]);
    assert_has(
        &smoke,
        &[
            "(cd runtime && go vet ./internal/multivpn)",
            "(cd runtime && go test ./internal/multivpn ./internal/gateway)",
            "golangci-lint@v2 run --config ../.golangci.yml ./internal/multivpn)",
        ],
    );
    assert_has_not(&smoke, &["go test ./...", "cargo check", "GOOS=darwin"]);

    let targeted = choose_for(Tier::Targeted, &["runtime/internal/multivpn/vpn.go"]);
    assert_has(
        &targeted,
        &[
            "(cd runtime && GOOS=darwin go vet ./...)",
            "make go-boundary",
        ],
    );
    let kill_gates = choose_for(
        Tier::Targeted,
        &["testing/gates/tests/live_docker_gates/kill.rs"],
    );
    assert_has(
        &kill_gates,
        &["SOMEWHERE_HARNESS_PROFILE=dev make swd-rust"],
    );
    assert_has_not(&kill_gates, &["(cd runtime && go build", "(cd tools &&"]);
    assert!(
        kill_gates
            .suggest
            .contains(&concat!("SOMEWHERE_DOCKER_", "LIVE=1 make live-docker-kill").to_owned())
    );

    let core_gates = choose_for(Tier::Targeted, &["testing/gates/tests/core_gates.rs"]);
    assert_has(
        &core_gates,
        &["SOMEWHERE_HARNESS_PROFILE=dev make swd-rust"],
    );
    assert_has_not(
        &core_gates,
        &["(cd runtime && go build", "live-docker-kill"],
    );

    let live_src = choose_for(Tier::Targeted, &["testing/gates/src/live/mod.rs"]);
    assert_has(&live_src, &["SOMEWHERE_HARNESS_PROFILE=dev make swd-rust"]);
    assert!(
        live_src
            .suggest
            .contains(&concat!("SOMEWHERE_DOCKER_", "LIVE=1 make live-docker-kill").to_owned())
    );

    let gomod = choose_for(Tier::Smoke, &["runtime/go.mod"]);
    assert!(commands(&gomod).contains(&"(cd runtime && go test ./...)".to_owned()));
}

#[test]
fn documents_and_registers_checks() {
    let smoke = choose_for(Tier::Smoke, &["docs/somewhere-development-reference.md"]);
    assert_has(
        &smoke,
        &["typos@1 --format brief --force-exclude docs/somewhere-development-reference.md"],
    );
    assert_has_not(&smoke, &["rust-test.sh", "go test"]);
    let targeted = choose_for(
        Tier::Targeted,
        &[
            "docs/somewhere-development-reference.md",
            "core/driver/README.md",
        ],
    );
    assert_has(&targeted, &["make doc-links", "make spellcheck"]);

    let f192 = format!("{REGISTERS}/findings/F192.md");
    assert_has(&choose_for(Tier::Smoke, &[&f192]), &["make registers-lint"]);
    assert_said(
        &choose_for(Tier::Smoke, &[&f192]),
        "Registers: 1 files of the findings or the implementation log changed",
    );
    assert_has_not(
        &choose_for(Tier::Smoke, &[&format!("{REGISTERS}/delivery.md")]),
        &["make registers-lint"],
    );
}

#[test]
fn dependant_without_library_and_scorecard_chain() {
    let p = choose_for(Tier::Smoke, &["core/kernel/src/lib.rs"]);
    assert_has_not(&p, &["--lib -p sw-contract-gen"]);
    assert_said(
        &p,
        "dependants with no library, so no unit tests in smoke: sw-contract-gen",
    );

    let sc = choose_for(Tier::Targeted, &["tools/crates/scorecard/src/lib.rs"]);
    let chain: Vec<String> = sc
        .steps
        .iter()
        .filter(|s| s.chain == SCORECARD_CHAIN)
        .map(|s| s.args[s.args.len() - 2].clone())
        .collect();
    assert_eq!(
        chain,
        vec!["-f", "eval-quick", "descriptor-counts", "scorecard-check"]
    );
    assert_has(&sc, &[SCORECARD_FILE]);

    let ev = choose_for(Tier::Targeted, &["tools/crates/eval/src/lib.rs"]);
    let ev_chain: Vec<String> = ev
        .steps
        .iter()
        .filter(|s| s.chain == SCORECARD_CHAIN)
        .map(|s| s.args[s.args.len() - 2].clone())
        .collect();
    assert_eq!(ev_chain, vec!["-f", "eval-quick", "scorecard-check"]);
    assert_has(&ev, &[SCORECARD_FILE]);

    let core = choose_for(Tier::Targeted, &["tools/crates/core/src/lib.rs"]);
    let core_chain: Vec<String> = core
        .steps
        .iter()
        .filter(|s| s.chain == SCORECARD_CHAIN)
        .map(|s| s.args[s.args.len() - 2].clone())
        .collect();
    assert_eq!(
        core_chain,
        vec!["-f", "eval-quick", "descriptor-counts", "scorecard-check"]
    );

    let thresholds = choose_for(Tier::Smoke, &["tools/testdata/scorecard/thresholds.json"]);
    assert_has(&thresholds, &["-p sw-dev-loop -p sw-scorecard"]);
    assert_has_not(&thresholds, &["./internal/scorecard", "./cmd/sw-scorecard"]);
}

#[test]
fn every_workspace_member_is_placed_in_crate_targets() {
    let root = repo_root();
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let value: toml::Value = toml::from_str(&manifest).expect("parse Cargo.toml");
    let members = value["workspace"]["members"].as_array().expect("members");
    let known: BTreeSet<&str> = all_crate_targets().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        members.len(),
        known.len(),
        "workspace member count vs crate_targets count mismatch"
    );
    for m in members {
        let dir = m.as_str().expect("member string");
        let crate_toml =
            std::fs::read_to_string(root.join(dir).join("Cargo.toml")).expect("member Cargo.toml");
        let parsed: toml::Value = toml::from_str(&crate_toml).expect("parse member Cargo.toml");
        let name = parsed["package"]["name"].as_str().expect("package name");
        assert!(
            known.contains(name),
            "{name} ({dir}) missing from crate_targets"
        );
    }
    for (name, target) in all_crate_targets() {
        for k in target.kill {
            assert!(
                *k == "all" || KILL_SCENARIOS.contains(k),
                "{name} references unknown kill scenario {k}"
            );
        }
    }
}

#[test]
fn steps_are_grouped_and_ordered() {
    let f192 = format!("{REGISTERS}/findings/F192.md");
    let p = choose_for(
        Tier::Targeted,
        &[
            "families/pools/src/reset.rs",
            "runtime/internal/multivpn/vpn.go",
            "tools/scripts/install.sh",
            &f192,
            "docs/somewhere-development-reference.md",
        ],
    );
    let rank = |g: Group| match g {
        Group::First => 0,
        Group::Rust => 1,
        Group::Go => 2,
        Group::Last => 3,
    };
    for pair in p.steps.windows(2) {
        assert!(rank(pair[0].group) <= rank(pair[1].group));
    }
    let first_pairs: Vec<String> = p
        .steps
        .iter()
        .filter(|s| s.group == Group::First)
        .map(|s| format!("{} {}", s.args[0], s.args[1]))
        .collect();
    assert_eq!(
        first_pairs,
        vec![
            "bash -n",
            "shellcheck -x",
            "tools/scripts/ast-grep.sh .",
            "uvx typos@1",
            "cargo fmt",
            "make registers-lint",
        ]
    );
    assert_said(&p, "Order: first (6), then rust (");
    let _ = crate_target("sw-checks");
}

#[test]
fn smoke_leaves_slow_importers_to_targeted() {
    let mut times = BTreeMap::new();
    times.insert(
        "runtime/internal/gateway".into(),
        GoTime {
            seconds: 30.4,
            commit: "c".into(),
        },
    );
    times.insert(
        "runtime/internal/multivpn".into(),
        GoTime {
            seconds: 500.0,
            commit: "c".into(),
        },
    );

    let mut inputs = Inputs {
        base: "base".into(),
        changed: vec!["runtime/internal/multivpn/vpn.go".into()],
        crates: test_crates(),
        packages: test_packages(),
        goos: "linux".into(),
        tools: default_tools(),
        go_times: times,
        ..Default::default()
    };
    let smoke = choose(Tier::Smoke, &inputs);
    assert_has(&smoke, &["(cd runtime && go test ./internal/multivpn)"]);
    assert_said(
        &smoke,
        &format!(
            "Go: importers over the 30 s budget, left to targeted: runtime/internal/gateway (30 s); {FULL_IMPORTERS_ENV}=1 runs them in smoke"
        ),
    );

    inputs.full_importers = true;
    let full = choose(Tier::Smoke, &inputs);
    assert_has(
        &full,
        &["(cd runtime && go test ./internal/multivpn ./internal/gateway)"],
    );
    assert_said(
        &full,
        &format!(
            "Go: {FULL_IMPORTERS_ENV}=1: every direct importer's tests run, the 30 s budget is off"
        ),
    );
}

#[test]
fn gotimes_table_and_measurement() {
    let table = go_times().expect("gotimes.json");
    assert!(!table.is_empty());
    for (k, v) in &table {
        assert!(!k.is_empty() && !v.commit.is_empty() && v.seconds >= 0.0);
        assert!(
            k.starts_with("runtime/"),
            "unexpected non-runtime gotimes entry: {k}"
        );
    }

    let s1 = format!(
        r#"{{"Action":"run","Package":"{RUNTIME_MODULE}/internal/workvpn","Test":"TestA"}}
{{"Action":"pass","Package":"{RUNTIME_MODULE}/internal/workvpn","Test":"TestA","Elapsed":3}}
{{"Action":"pass","Package":"{RUNTIME_MODULE}/internal/workvpn","Elapsed":29.84}}
{{"Action":"fail","Package":"{RUNTIME_MODULE}/internal/baseinputs","Elapsed":78.66}}
{{"Action":"skip","Package":"{RUNTIME_MODULE}/cmd/none","Elapsed":0}}
# comment
"#
    );
    let s2 = format!(
        r#"{{"Action":"pass","Package":"{RUNTIME_MODULE}/internal/baseinputs","Elapsed":61.04}}
{{"Action":"pass","Package":"{RUNTIME_MODULE}/internal/workvpn","Elapsed":31}}
"#
    );
    let mut c1 = Cursor::new(s1.as_bytes());
    let mut c2 = Cursor::new(s2.as_bytes());
    let mut runs: Vec<&mut dyn std::io::Read> = vec![&mut c1, &mut c2];
    let measured = measure_go_times("abc", &mut runs).expect("measure");
    assert_eq!(measured["runtime/internal/workvpn"].seconds, 29.8);
    assert_eq!(measured["runtime/internal/baseinputs"].seconds, 61.0);

    let mut slow_in = Cursor::new(s1.as_bytes());
    let slow = slow_packages(&mut slow_in, REMEASURE_SECONDS).expect("slow");
    assert_eq!(
        slow,
        vec!["runtime/internal/baseinputs", "runtime/internal/workvpn"]
    );
}

#[test]
fn rust_test_command_formatting() {
    assert_eq!(
        rust_test_command(&["a", "b"], &[], &[]).join(" "),
        "tools/scripts/rust-test.sh --locked -p a -p b"
    );
    assert_eq!(
        rust_test_command(&["s"], &["--test", "sweep"], &["sweep", "--nocapture"]).join(" "),
        "tools/scripts/rust-test.sh --locked --test sweep -p s -- sweep --nocapture"
    );
}

#[test]
fn ci_scope_rules() {
    let mut crates = test_crates();
    crates.retain(|c| c.name != "sw-client-core");
    crates.push(Crate {
        name: "sw-client-core".into(),
        dir: "clients/core".into(),
        lib: true,
        deps: vec!["sw-contract".into()],
        ..Default::default()
    });
    crates.push(Crate {
        name: "sw-contract".into(),
        dir: "core/contract".into(),
        lib: true,
        ..Default::default()
    });
    crates.push(Crate {
        name: "sw-provider-apple".into(),
        dir: "providers/compute/apple".into(),
        lib: true,
        ..Default::default()
    });

    for (changed, code, mac) in [
        (vec![], false, false),
        (vec!["docs/x.md", "core/driver/README.md"], false, false),
        (
            vec!["families/pools/src/reset.rs", "core/kernel/src/lib.rs"],
            true,
            false,
        ),
        (
            vec!["docs/x.md", &format!("{FIXTURES}/scenario-s3.yaml")],
            true,
            true,
        ),
        (vec!["clients/assets/skills/x/SKILL.md"], true, true),
        (vec!["core/contract/src/lib.rs"], true, true),
        (vec!["providers/compute/apple/src/lib.rs"], true, true),
        (vec!["runtime/internal/multivpn/vpn.go"], true, true),
        (vec!["Cargo.lock"], true, true),
    ] {
        let inputs = Inputs {
            changed: changed.iter().map(|s| s.to_string()).collect(),
            crates: crates.clone(),
            ..Default::default()
        };
        let scope = choose_ci(&inputs);
        assert_eq!(
            (scope.code, scope.mac),
            (code, mac),
            "{changed:?}: {:?}",
            scope.why
        );
    }
    assert!(MAC_CRATES.contains(&"sw-provider-apple"));
}

#[test]
fn suites_helpers_match_expected_runs() {
    assert!(runs_tests_of(FORGED_RUST_RUNS, "sw-gates"));
    assert!(runs_tests_of(FORGED_RUST_RUNS, "swd"));
    assert!(runs_tests_of(gate_runs(MAC_GATE), "sw-provider-apple"));
    assert!(runs_tests_of(gate_runs(KILL_GATE), "sw-provider-docker"));
    assert!(!runs_tests_of(gate_runs(KILL_GATE), "sw-kernel"));
}

#[test]
fn linker_preflight_checks_mold_and_ohm_wild() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join(".cargo")).expect("mkdir");
    let missing = |_: &str| None;
    let only_mold = |name: &str| (name == "ld.mold").then(|| PathBuf::from("/usr/bin/ld.mold"));
    let only_wild = |name: &str| (name == "ld.wild").then(|| PathBuf::from("/usr/bin/ld.wild"));

    assert!(linker_preflight(dir.path(), "linux", "amd64", &missing).is_ok());

    sw_tools_core::atomic::write_atomic(
        &dir.path().join(CARGO_CONFIG),
        format!("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"{MOLD_FLAG}\"]\n")
            .as_bytes(),
        0o600,
        0o750,
    )
    .expect("write");

    let err = linker_preflight(dir.path(), "linux", "amd64", &missing).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains(MOLD_INSTALL) && msg.contains("no ld.mold is on PATH"));
    assert!(linker_preflight(dir.path(), "linux", "x86_64", &only_mold).is_ok());
    assert!(linker_preflight(dir.path(), "darwin", "arm64", &missing).is_ok());
    assert!(linker_preflight(dir.path(), "linux", "arm64", &missing).is_ok());

    // RUSTUP_TOOLCHAIN=ohm allows ld.wild / wild on Linux x86_64.
    let ohm = |k: &str| (k == "RUSTUP_TOOLCHAIN").then(|| "ohm".to_owned());
    assert!(linker_preflight_with_env(dir.path(), "linux", "x86_64", &only_wild, &ohm).is_ok());
    let no_env = |_: &str| None;
    assert!(linker_preflight_with_env(dir.path(), "linux", "x86_64", &only_wild, &no_env).is_err());

    let root = repo_root();
    assert!(root.join(DIST_CONFIG).is_file());
}

#[test]
fn wrapper_preflight_checks_config_and_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    let no_env = |_: &str| None;
    let runs_ok = |_: &str, _: &[&str]| Ok(());
    let runs_err = |_: &str, _: &[&str]| Err("not found".to_owned());

    assert!(wrapper_preflight(dir.path(), &no_env, &runs_err).is_ok());
    sw_tools_core::atomic::write_atomic(
        &config,
        b"[net]\ngit-fetch-with-cli = true\n",
        0o600,
        0o750,
    )
    .expect("write");
    assert!(wrapper_preflight(dir.path(), &no_env, &runs_err).is_ok());

    sw_tools_core::atomic::write_atomic(
        &config,
        b"[build]\nrustc-wrapper = \"sccache\"\n",
        0o600,
        0o750,
    )
    .expect("write");
    assert!(wrapper_preflight(dir.path(), &no_env, &runs_ok).is_ok());
    let err = wrapper_preflight(dir.path(), &no_env, &runs_err).unwrap_err();
    assert!(err.to_string().contains("make sccache-unset"));

    let empty_env = |k: &str| (k == "RUSTC_WRAPPER").then(String::new);
    assert!(wrapper_preflight(dir.path(), &empty_env, &runs_err).is_ok());

    let set_env = |k: &str| (k == "RUSTC_WRAPPER").then(|| "sccache".to_owned());
    let err = wrapper_preflight(dir.path(), &set_env, &runs_err).unwrap_err();
    assert!(err.to_string().contains("RUSTC_WRAPPER makes sccache"));
}

#[test]
fn narrowings_tests_only_and_lock_diff() {
    let mut crates = test_crates();
    for c in &mut crates {
        if c.name == "sw-kernel" {
            c.tests = vec![TestTarget {
                name: "identity".into(),
                path: "core/kernel/tests/identity.rs".into(),
                required_features: vec![],
            }];
        }
    }
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut units = BTreeMap::new();
    units.insert(
        format!("{SWEEP_CRATE}/sweep"),
        "/r/testing/scenario/tests/sweep.rs\n".into(),
    );
    units.insert(
        "sw-kernel/identity".into(),
        "/r/core/kernel/tests/identity.rs\n".into(),
    );
    for name in with_dev(
        &crates,
        &[SWEEP_CRATE, "swd", "sw-provider-docker", "sw-broker"],
    ) {
        if let Some(c) = crates.iter().find(|c| c.name == name && c.lib) {
            units.insert(
                format!("{name}/{}", unit_name(&name)),
                format!("/r/{}/src/lib.rs\n", c.dir),
            );
        }
    }
    let built: BTreeMap<String, _> = units.keys().map(|k| (k.clone(), t0)).collect();
    let mut sources = BTreeMap::new();
    sources.insert("sw-kernel".into(), t0 - Duration::from_secs(3600));
    let dep_info = DepInfo {
        units,
        built,
        sources,
    };

    let narrowed = choose(
        Tier::Targeted,
        &Inputs {
            base: "base".into(),
            changed: vec!["core/kernel/tests/identity.rs".into()],
            crates: crates.clone(),
            packages: test_packages(),
            goos: "linux".into(),
            tools: default_tools(),
            dep_info: Some(dep_info),
            ..Default::default()
        },
    );
    assert_said(&narrowed, "Sweep: not run for sw-kernel");
    assert_has_not(&narrowed, &["--test sweep", "swd-rust"]);
    assert_has(&narrowed, &["-p sw-kernel"]);

    let base = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\nchecksum = \"1\"\n\n[[package]]\nname = \"m\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n";
    let now = base
        .replace("version = \"1.0.0\"", "version = \"1.0.1\"")
        .replace("checksum = \"1\"", "checksum = \"2\"")
        .replace("dependencies = [\"a\"]", "dependencies = [\"a\", \"b\"]");
    assert_eq!(
        diff_lock(base, &now).expect("diff"),
        vec!["a 1.0.1 registry+x", "m 0.1.0 "]
    );
    assert!(diff_lock(base, &base.replace("version = 4", "version = 3")).is_err());

    let reg = "registry+https://github.com/rust-lang/crates.io-index";
    let mut members = BTreeMap::new();
    let mut graph: BTreeMap<String, Vec<LockDep>> = BTreeMap::new();
    for c in &crates {
        let mk = lock_key(&c.name, "0.1.0", "");
        members.insert(c.name.clone(), mk.clone());
        graph.insert(
            mk,
            c.deps
                .iter()
                .map(|d| LockDep {
                    pkg: lock_key(d, "0.1.0", ""),
                    normal: true,
                    dev: false,
                    bld: false,
                })
                .collect(),
        );
    }
    graph
        .entry(lock_key("sw-family-pools", "0.1.0", ""))
        .or_default()
        .push(LockDep {
            pkg: lock_key("insta", "1.0.0", reg),
            normal: false,
            dev: true,
            bld: false,
        });
    let lock = LockChange {
        changed: vec![lock_key("insta", "1.0.0", reg)],
        graph,
        members,
    };
    let lock_plan = choose(
        Tier::Targeted,
        &Inputs {
            base: "base".into(),
            changed: vec!["Cargo.lock".into()],
            crates,
            goos: "linux".into(),
            tools: default_tools(),
            lock: Some(lock),
            ..Default::default()
        },
    );
    assert_has(
        &lock_plan,
        &["tools/scripts/rust-test.sh --locked -p sw-family-pools"],
    );
    assert_has_not(
        &lock_plan,
        &["--workspace --locked", "--test sweep", "swd-rust"],
    );

    // Smoke test metadata and resolve parsers.
    let meta_json = br#"{"target_directory":"/t","workspace_members":["m1"],"packages":[{"id":"m1","name":"foo","version":"0.1.0","source":null,"manifest_path":"/r/foo/Cargo.toml","dependencies":[],"targets":[{"name":"foo","kind":["lib"],"src_path":"/r/foo/src/lib.rs"}],"features":{}}],"resolve":{"nodes":[{"id":"m1","deps":[]}]}}"#;
    let parsed = parse_metadata(Path::new("/r"), meta_json).expect("meta");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].dir, "foo");
    let (_, mems) = parse_resolve(meta_json).expect("resolve");
    assert_eq!(mems["foo"], lock_key("foo", "0.1.0", ""));
}

#[test]
fn sw_gates_tests_only_keeps_swd_rust_and_kill_driver_suggestion() {
    let mut crates = test_crates();
    for c in &mut crates {
        if c.name == "sw-gates" {
            c.tests = vec![
                TestTarget {
                    name: "core_gates".into(),
                    path: "testing/gates/tests/core_gates.rs".into(),
                    required_features: vec![],
                },
                TestTarget {
                    name: "live_docker_gates".into(),
                    path: "testing/gates/tests/live_docker_gates/kill.rs".into(),
                    required_features: vec![],
                },
            ];
        }
    }
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut units = BTreeMap::new();
    units.insert(
        format!("{SWEEP_CRATE}/sweep"),
        "/r/testing/scenario/tests/sweep.rs\n".into(),
    );
    units.insert(
        "sw-gates/core_gates".into(),
        "/r/testing/gates/tests/core_gates.rs\n".into(),
    );
    units.insert(
        "sw-gates/live_docker_gates".into(),
        "/r/testing/gates/tests/live_docker_gates/kill.rs\n".into(),
    );
    for name in with_dev(
        &crates,
        &[SWEEP_CRATE, "swd", "sw-provider-docker", "sw-broker"],
    ) {
        if let Some(c) = crates.iter().find(|c| c.name == name && c.lib) {
            units.insert(
                format!("{name}/{}", unit_name(&name)),
                format!("/r/{}/src/lib.rs\n", c.dir),
            );
        }
    }
    let built: BTreeMap<String, _> = units.keys().map(|k| (k.clone(), t0)).collect();
    let mut sources = BTreeMap::new();
    sources.insert("sw-gates".into(), t0 - Duration::from_secs(3600));
    let dep_info = DepInfo {
        units,
        built,
        sources,
    };

    let core_plan = choose(
        Tier::Targeted,
        &Inputs {
            base: "base".into(),
            changed: vec!["testing/gates/tests/core_gates.rs".into()],
            crates: crates.clone(),
            packages: test_packages(),
            goos: "linux".into(),
            tools: default_tools(),
            dep_info: Some(dep_info.clone()),
            ..Default::default()
        },
    );
    assert_said(&core_plan, "Sweep: not run for sw-gates");
    assert_said(&core_plan, "swd-rust");
    assert_has(&core_plan, &["SOMEWHERE_HARNESS_PROFILE=dev make swd-rust"]);
    assert_has_not(&core_plan, &["--test sweep"]);
    assert!(core_plan.suggest.is_empty());

    let kill_plan = choose(
        Tier::Targeted,
        &Inputs {
            base: "base".into(),
            changed: vec!["testing/gates/tests/live_docker_gates/kill.rs".into()],
            crates,
            packages: test_packages(),
            goos: "linux".into(),
            tools: default_tools(),
            dep_info: Some(dep_info),
            ..Default::default()
        },
    );
    assert_said(&kill_plan, "Sweep: not run for sw-gates");
    assert_has(&kill_plan, &["SOMEWHERE_HARNESS_PROFILE=dev make swd-rust"]);
    assert_has_not(&kill_plan, &["--test sweep"]);
    assert!(
        kill_plan
            .suggest
            .contains(&concat!("SOMEWHERE_DOCKER_", "LIVE=1 make live-docker-kill").to_owned())
    );
}

#[test]
fn rust_crates_under_go_module_dirs_do_not_trigger_go_list() {
    let rust_only = vec![
        "runtime/crates/server/src/state.rs".to_owned(),
        "tools/crates/checks/src/collect.rs".to_owned(),
    ];
    assert!(!sw_checks::needs_packages(&rust_only));
    assert!(sw_checks::affected_go_modules(&rust_only).is_empty());
    assert!(sw_checks::direct_go_modules(&rust_only).is_empty());

    let go_change = vec!["runtime/cmd/sw-netd/main.go".to_owned()];
    assert!(sw_checks::needs_packages(&go_change));
    assert_eq!(sw_checks::affected_go_modules(&go_change).len(), 1);
}
