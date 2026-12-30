//! Planted-defect proofs for every rule in `sw-contract-guard` (O1–O13, C5, C6).
//!
//! Each test builds a minimal clean fixture tree under a tempdir, plants exactly one defect (or
//! additive change for O5b), and asserts that the exact expected rule fires with the expected
//! severity and that unrelated rules stay quiet.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: writes temporary fixture trees and runs local git/binary checks"
)]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use sw_contract_guard::{BaselineEntry, Options, Report, Severity, canonicalize_openapi_yaml, run};

#[path = "planted_bp2.rs"]
mod planted_bp2;

const BASE_OPENAPI: &str = r#"openapi: 3.0.3
info:
  title: Fixture
  version: "9"
paths:
  /v1/items:
    get:
      operationId: listItems
      responses:
        "200":
          description: ok
components:
  schemas:
    ContractVersion:
      type: integer
      enum: [9]
    ItemState:
      type: string
      enum:
        - active
        - stopped
    Item:
      type: object
      required:
        - id
      properties:
        id:
          type: string
          format: uuid
          pattern: "^[a-z0-9-]+$"
        count:
          type: integer
          format: int64
          minimum: 0
          maximum: 100
        tags:
          type: array
          items:
            type: string
          minItems: 0
          maxItems: 10
        note:
          type: string
          minLength: 1
          maxLength: 64
        extra:
          type: object
          additionalProperties: true
"#;

const BASE_BOUNDARY: &str = r#"[allowed]
sw-client-core = ["sw-contract", "sw-digest", "sw-ident", "sw-names"]
sw-client-cli = ["sw-client-core", "sw-config"]
sw-config = ["sw-digest", "sw-ident"]
sw-contract = []
sw-digest = []
sw-ident = []
sw-names = []
"#;

const VALID_DIGEST: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn setup_fixture(current_yaml: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    write_clean_tree(dir.path(), BASE_OPENAPI, current_yaml, BASE_BOUNDARY, true);
    dir
}

fn write_clean_tree(
    root: &Path,
    baseline_yaml: &str,
    current_yaml: &str,
    boundary_toml: &str,
    init_git: bool,
) -> String {
    let (canon, digest) = canonicalize_openapi_yaml(baseline_yaml).expect("canonicalize baseline");

    let contract_dir = root.join("contract");
    let baseline_dir = contract_dir.join("baseline");
    std::fs::create_dir_all(&baseline_dir).expect("mkdir baseline");
    std::fs::write(contract_dir.join("openapi.yaml"), baseline_yaml).expect("write baseline yaml");
    std::fs::write(baseline_dir.join("openapi-v9.json"), &canon).expect("write baseline json");

    let mut commit = "deadbeef".to_owned();
    if init_git {
        git(root, &["init", "-q"]);
        git(root, &["config", "user.email", "test@example.com"]);
        git(root, &["config", "user.name", "Test"]);
        git(root, &["add", "contract/openapi.yaml"]);
        git(root, &["commit", "-q", "-m", "baseline"]);
        git(root, &["tag", "baseline-v9"]);
        commit = git_stdout(root, &["rev-parse", "--short", "HEAD"]);
    }

    let entries = vec![BaselineEntry {
        version: 9,
        file: "openapi-v9.json".to_owned(),
        digest: digest.clone(),
        commit,
        tag: "baseline-v9".to_owned(),
    }];
    std::fs::write(
        baseline_dir.join("index.json"),
        serde_json::to_string_pretty(&entries).expect("serialize index"),
    )
    .expect("write index");

    // Overwrite current openapi.yaml with the mutated candidate after committing baseline.
    std::fs::write(contract_dir.join("openapi.yaml"), current_yaml).expect("write current yaml");
    std::fs::write(root.join("boundary.toml"), boundary_toml).expect("write boundary.toml");

    let fam_tests = root.join("families/sample/tests");
    std::fs::create_dir_all(&fam_tests).expect("mkdir fam tests");
    std::fs::write(
        fam_tests.join("schemas.json"),
        serde_json::json!([
            {
                "name": "sample.get.v1",
                "input_digest": VALID_DIGEST,
                "output_digest": VALID_DIGEST,
            }
        ])
        .to_string(),
    )
    .expect("write schemas.json");

    digest
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_stdout(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned()
}

fn error_rules(report: &Report) -> BTreeSet<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .map(|f| f.rule.clone())
        .collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn bump_to_v10(yaml: &str) -> String {
    yaml.replace("version: \"9\"", "version: \"10\"")
        .replace("enum: [9]", "enum: [10]")
}

#[test]
fn clean_fixture_passes_all_rules() {
    let dir = setup_fixture(BASE_OPENAPI);
    let mut opts = Options::new(dir.path());
    opts.strict_tags = true;
    let report = run(&opts).expect("run guard");
    assert!(
        report.passed(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(
        report.findings.is_empty(),
        "expected zero findings, got {:?}",
        report.findings
    );
}

#[test]
fn o1_removed_path_and_changed_operation_id_fail() {
    let removed = BASE_OPENAPI.replace(
        "  /v1/items:\n    get:\n      operationId: listItems\n      responses:\n        \"200\":\n          description: ok\n",
        "",
    );
    let dir = setup_fixture(&removed);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O1", "O10"]));

    let renamed = BASE_OPENAPI.replace("operationId: listItems", "operationId: fetchItems");
    let dir2 = setup_fixture(&renamed);
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["O1", "O10"]));
}

#[test]
fn o2_removed_schema_fails() {
    let mutated = BASE_OPENAPI.replace(
        "    ItemState:\n      type: string\n      enum:\n        - active\n        - stopped\n",
        "",
    );
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O2", "O10"]));
}

#[test]
fn o3_required_added_or_removed_fails() {
    let added = BASE_OPENAPI.replace(
        "      required:\n        - id\n",
        "      required:\n        - id\n        - note\n",
    );
    let dir = setup_fixture(&added);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O3", "O10"]));

    let removed = BASE_OPENAPI.replace("      required:\n        - id\n", "");
    let dir2 = setup_fixture(&removed);
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["O3", "O10"]));
}

#[test]
fn o4_removed_property_fails() {
    let mutated = BASE_OPENAPI.replace(
        "        note:\n          type: string\n          minLength: 1\n          maxLength: 64\n",
        "",
    );
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O4", "O10"]));
}

#[test]
fn o5a_enum_removal_hard_fails() {
    let mutated = BASE_OPENAPI.replace("        - stopped\n", "");
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O5a", "O10"]));
}

#[test]
fn o5b_additive_enum_is_permitted_without_bump() {
    let mutated = BASE_OPENAPI.replace(
        "        - stopped\n",
        "        - stopped\n        - draining\n",
    );
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert!(
        report.passed(),
        "additive enum must pass: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "O5b" && f.severity == Severity::Note),
        "expected O5b informational note, got {:?}",
        report.findings
    );

    // Bumping ContractVersion solely for an additive enum is vacuous under O11.
    let bumped = bump_to_v10(&mutated);
    let dir2 = setup_fixture(&bumped);
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["O11"]));
}

#[test]
fn o6_type_and_ref_flip_fail() {
    let mutated = BASE_OPENAPI.replace(
        "        count:\n          type: integer",
        "        count:\n          type: string",
    );
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O6", "O10"]));

    let ref_flip = BASE_OPENAPI.replace(
        "        note:\n          type: string\n          minLength: 1\n          maxLength: 64",
        "        note:\n          $ref: \"#/components/schemas/ItemState\"",
    );
    let dir2 = setup_fixture(&ref_flip);
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["O6", "O10"]));
}

#[test]
fn o7_format_narrowing_fails() {
    let mutated = BASE_OPENAPI.replace("format: int64", "format: int32");
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O7", "O10"]));
}

#[test]
fn o8_constraint_tightening_and_additional_properties_false_fail() {
    let tight_min = BASE_OPENAPI.replace("minimum: 0", "minimum: 1");
    let dir1 = setup_fixture(&tight_min);
    assert_eq!(
        error_rules(&run(&Options::new(dir1.path())).expect("run")),
        set(&["O8", "O10"])
    );

    let tight_max = BASE_OPENAPI.replace("maximum: 100", "maximum: 50");
    let dir2 = setup_fixture(&tight_max);
    assert_eq!(
        error_rules(&run(&Options::new(dir2.path())).expect("run")),
        set(&["O8", "O10"])
    );

    let tight_len = BASE_OPENAPI.replace("maxLength: 64", "maxLength: 32");
    let dir3 = setup_fixture(&tight_len);
    assert_eq!(
        error_rules(&run(&Options::new(dir3.path())).expect("run")),
        set(&["O8", "O10"])
    );

    let tight_items = BASE_OPENAPI.replace("maxItems: 10", "maxItems: 5");
    let dir4 = setup_fixture(&tight_items);
    assert_eq!(
        error_rules(&run(&Options::new(dir4.path())).expect("run")),
        set(&["O8", "O10"])
    );

    let ap_false =
        BASE_OPENAPI.replace("additionalProperties: true", "additionalProperties: false");
    let dir5 = setup_fixture(&ap_false);
    assert_eq!(
        error_rules(&run(&Options::new(dir5.path())).expect("run")),
        set(&["O8", "O10"])
    );

    let added_pat = BASE_OPENAPI.replace(
        "          minLength: 1",
        "          minLength: 1\n          pattern: \"^[a-z]+$\"",
    );
    let dir6 = setup_fixture(&added_pat);
    assert_eq!(
        error_rules(&run(&Options::new(dir6.path())).expect("run")),
        set(&["O8", "O10"])
    );
}

#[test]
fn o4_removed_entire_properties_block_fails() {
    let base = r#"openapi: 3.0.3
info:
  title: Fixture
  version: "9"
paths:
  /v1/items:
    get:
      operationId: listItems
      responses:
        "200":
          description: ok
components:
  schemas:
    ContractVersion:
      type: integer
      enum: [9]
    Item:
      type: object
      properties:
        id:
          type: string
        note:
          type: string
"#;
    let stripped = base.replace(
        "      properties:\n        id:\n          type: string\n        note:\n          type: string\n",
        "",
    );
    let dir = tempfile::tempdir().expect("tempdir");
    write_clean_tree(dir.path(), base, &stripped, BASE_BOUNDARY, true);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O4", "O10"]));
    let o4_msgs: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == "O4" && f.severity == Severity::Error)
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(
        o4_msgs.len(),
        2,
        "expected O4 for both removed properties, got {o4_msgs:?}"
    );
    assert!(o4_msgs.iter().any(|m| m.contains("\"id\"")));
    assert!(o4_msgs.iter().any(|m| m.contains("\"note\"")));
}

#[test]
fn o8_removed_nullable_and_added_enum_fail() {
    let base_nullable = BASE_OPENAPI.replace(
        "        note:\n          type: string",
        "        note:\n          type: string\n          nullable: true",
    );
    let dir1 = tempfile::tempdir().expect("tempdir");
    write_clean_tree(
        dir1.path(),
        &base_nullable,
        BASE_OPENAPI,
        BASE_BOUNDARY,
        true,
    );
    let report1 = run(&Options::new(dir1.path())).expect("run");
    assert_eq!(error_rules(&report1), set(&["O8", "O10"]));
    assert!(
        report1
            .findings
            .iter()
            .any(|f| f.rule == "O8" && f.message.contains("removed nullable: true")),
        "expected removed nullable: true finding, got {:?}",
        report1.findings
    );

    let added_enum = BASE_OPENAPI.replace(
        "        note:\n          type: string",
        "        note:\n          type: string\n          enum: [\"a\", \"b\"]",
    );
    let dir2 = setup_fixture(&added_enum);
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["O8", "O10"]));
    assert!(
        report2
            .findings
            .iter()
            .any(|f| f.rule == "O8" && f.message.contains("added enum restriction")),
        "expected added enum restriction finding, got {:?}",
        report2.findings
    );
}

#[test]
fn o9_pattern_change_fails() {
    let mutated = BASE_OPENAPI.replace(r#"pattern: "^[a-z0-9-]+$""#, r#"pattern: "^[a-z]+$""#);
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O9", "O10"]));
}

#[test]
fn o10_breaking_change_passes_when_version_bumps_by_one() {
    let mutated = bump_to_v10(&BASE_OPENAPI.replace("        - stopped\n", ""));
    let dir = setup_fixture(&mutated);
    let report = run(&Options::new(dir.path())).expect("run");
    assert!(
        report.passed(),
        "breaking change bumped by +1 must pass: {:?}",
        report.findings
    );
    assert_eq!(report.error_count(), 0);
    assert!(
        report.findings.iter().any(|f| {
            f.rule == "O5a"
                && f.severity == Severity::Note
                && f.message
                    .starts_with("acknowledged by ContractVersion bump 9->10: ")
        }),
        "expected acknowledged O5a note, got {:?}",
        report.findings
    );

    // CLI exits 0 when bumped by +1.
    let ok_out = Command::new(env!("CARGO_BIN_EXE_sw-contract-guard"))
        .arg(dir.path())
        .output()
        .expect("spawn sw-contract-guard");
    assert_eq!(ok_out.status.code(), Some(0));

    // Jumping by +2 still fails O5a and O10.
    let jumped = BASE_OPENAPI
        .replace("        - stopped\n", "")
        .replace("version: \"9\"", "version: \"11\"")
        .replace("enum: [9]", "enum: [11]");
    let dir2 = setup_fixture(&jumped);
    assert_eq!(
        error_rules(&run(&Options::new(dir2.path())).expect("run")),
        set(&["O5a", "O10"])
    );
    let fail_out = Command::new(env!("CARGO_BIN_EXE_sw-contract-guard"))
        .arg(dir2.path())
        .output()
        .expect("spawn sw-contract-guard");
    assert_eq!(fail_out.status.code(), Some(1));
}

#[test]
fn o11_vacuous_bump_fails() {
    let bumped = bump_to_v10(BASE_OPENAPI);
    let dir = setup_fixture(&bumped);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O11"]));
}

#[test]
fn o12_mismatched_version_fields_fail() {
    let mismatch = BASE_OPENAPI.replace("version: \"9\"", "version: \"10\"");
    let dir = setup_fixture(&mismatch);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["O12"]));

    let non_int = BASE_OPENAPI.replace("version: \"9\"", "version: \"9.0.0\"");
    let dir2 = setup_fixture(&non_int);
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["O12"]));
}

#[test]
fn o13_tampered_baseline_and_missing_strict_tag_fail() {
    let dir = setup_fixture(BASE_OPENAPI);
    // Tamper with both baseline file and index digest so file self-hash passes,
    // forcing the git tag integrity check to catch the laundering edit.
    let tampered_yaml = BASE_OPENAPI.replace("minimum: 0", "minimum: 1");
    let (tampered_canon, tampered_digest) =
        canonicalize_openapi_yaml(&tampered_yaml).expect("canonicalize tampered");
    std::fs::write(
        dir.path().join("contract/baseline/openapi-v9.json"),
        tampered_canon,
    )
    .expect("overwrite baseline");
    let index_path = dir.path().join("contract/baseline/index.json");
    let mut entries: Vec<BaselineEntry> =
        serde_json::from_str(&std::fs::read_to_string(&index_path).expect("read index"))
            .expect("parse index");
    entries[0].digest = tampered_digest;
    std::fs::write(
        &index_path,
        serde_json::to_string_pretty(&entries).expect("serialize"),
    )
    .expect("write tampered index");

    let report = run(&Options::new(dir.path())).expect("run");
    assert!(
        error_rules(&report).contains("O13"),
        "expected O13 on tampered baseline, got {:?}",
        report.findings
    );

    // Missing tag: advisory without --strict-tags, hard error with --strict-tags.
    let dir2 = tempfile::tempdir().expect("tempdir");
    write_clean_tree(
        dir2.path(),
        BASE_OPENAPI,
        BASE_OPENAPI,
        BASE_BOUNDARY,
        false,
    );
    let advisory = run(&Options::new(dir2.path())).expect("run advisory");
    assert!(
        advisory.passed(),
        "missing tag should warn without --strict-tags: {:?}",
        advisory.findings
    );
    assert!(
        advisory
            .findings
            .iter()
            .any(|f| f.rule == "O13" && f.severity == Severity::Warn)
    );

    let mut strict = Options::new(dir2.path());
    strict.strict_tags = true;
    let strict_report = run(&strict).expect("run strict");
    assert_eq!(error_rules(&strict_report), set(&["O13"]));

    // --strict-git fails when neither tag nor commit is reachable.
    let strict_git_out = Command::new(env!("CARGO_BIN_EXE_sw-contract-guard"))
        .arg(dir2.path())
        .arg("--strict-git")
        .output()
        .expect("spawn sw-contract-guard");
    assert_eq!(strict_git_out.status.code(), Some(1));
    let mut strict_git = Options::new(dir2.path());
    strict_git.strict_git = true;
    assert_eq!(error_rules(&run(&strict_git).expect("run")), set(&["O13"]));

    // --strict-git passes when commit is reachable even if the tag is missing (--strict-tags fails).
    let dir3 = setup_fixture(BASE_OPENAPI);
    git(dir3.path(), &["tag", "-d", "baseline-v9"]);
    let mut sg_commit = Options::new(dir3.path());
    sg_commit.strict_git = true;
    let sg_commit_report = run(&sg_commit).expect("run strict-git with commit");
    assert!(
        sg_commit_report.passed(),
        "reachable commit should satisfy --strict-git: {:?}",
        sg_commit_report.findings
    );
    let mut st_commit = Options::new(dir3.path());
    st_commit.strict_tags = true;
    assert_eq!(error_rules(&run(&st_commit).expect("run")), set(&["O13"]));
}

#[test]
fn c5_invalid_digest_fails() {
    let dir = setup_fixture(BASE_OPENAPI);
    std::fs::write(
        dir.path().join("families/sample/tests/schemas.json"),
        serde_json::json!([
            {
                "name": "sample.bad.v1",
                "input_digest": "sha256:NOTHEX",
                "output_digest": VALID_DIGEST,
            }
        ])
        .to_string(),
    )
    .expect("write bad schemas.json");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C5"]));
}

#[test]
fn c5_refuses_to_pass_while_schema_bless_env_is_set() {
    let dir = setup_fixture(BASE_OPENAPI);
    let out = Command::new(env!("CARGO_BIN_EXE_sw-contract-guard"))
        .arg(dir.path())
        .args(["--only", "C5", "--format", "json"])
        .env("SOMEWHERE_SCHEMA_BLESS", "1")
        .output()
        .expect("spawn sw-contract-guard");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1, got {:?}",
        out.status
    );
    let report: Report = serde_json::from_slice(&out.stdout).expect("parse json report");
    assert_eq!(error_rules(&report), set(&["C5"]));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.slug == "guard-bless-active")
    );
}

#[test]
fn c6_transitive_client_leak_fails_with_witness_path() {
    let leaky = r#"[allowed]
sw-client-cli = ["sw-client-core", "sw-intent-types"]
sw-client-core = ["sw-contract"]
sw-contract = []
sw-intent-types = ["sw-shared-helper"]
sw-shared-helper = ["sw-kernel-types"]
sw-kernel-types = []
"#;
    let dir = tempfile::tempdir().expect("tempdir");
    write_clean_tree(dir.path(), BASE_OPENAPI, BASE_OPENAPI, leaky, true);
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C6"]));
    let msg = &report
        .findings
        .iter()
        .find(|f| f.rule == "C6")
        .expect("C6 finding")
        .message;
    assert!(
        msg.contains("sw-client-cli -> sw-intent-types -> sw-shared-helper -> sw-kernel-types"),
        "expected full witness path, got {msg:?}"
    );
}

#[test]
fn c1_unexempt_local_verb_input_fails() {
    let dir = setup_fixture(BASE_OPENAPI);
    let verb_file = dir.path().join("families/sample/src/verbs.rs");
    std::fs::create_dir_all(verb_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &verb_file,
        r#"
struct LocalArgs { machine: String }
struct SampleVerb;
impl Verb for SampleVerb {
    const NAME: &'static str = "sample.get.v1";
    type Input = LocalArgs;
}
"#,
    )
    .expect("write verb");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C1"]));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "C1" && f.message.contains("LocalArgs"))
    );
}

#[test]
fn c1_verb_keyed_exemption_rejects_new_verb_reusing_exempt_input() {
    let dir = setup_fixture(BASE_OPENAPI);
    let exempt = dir.path().join("core/intent-types/exempt.toml");
    std::fs::create_dir_all(exempt.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &exempt,
        r#"[inputs]
"families/machines/src/handlers.rs::Checkpoint::WriteArguments" = "pre-existing"
"#,
    )
    .expect("write exempt.toml");
    let handlers = dir.path().join("families/machines/src/handlers.rs");
    std::fs::create_dir_all(handlers.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &handlers,
        r#"
struct WriteArguments { machine: String }
struct Checkpoint;
impl Verb for Checkpoint {
    const NAME: &'static str = "machine.checkpoint.v1";
    type Input = WriteArguments;
}
struct PlantedNewVerb;
impl Verb for PlantedNewVerb {
    const NAME: &'static str = "machine.planted.v1";
    type Input = WriteArguments;
}
"#,
    )
    .expect("write handlers.rs");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C1"]));
    let c1: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "C1" && f.severity == Severity::Error)
        .collect();
    assert_eq!(c1.len(), 1, "expected exactly 1 C1 finding, got {c1:?}");
    assert!(
        c1[0]
            .message
            .contains("families/machines/src/handlers.rs::PlantedNewVerb::WriteArguments"),
        "expected verb-keyed C1 message, got {:?}",
        c1[0].message
    );
}

#[test]
fn c2_mismatched_capability_name_fails() {
    let dir = setup_fixture(BASE_OPENAPI);
    let leaf = dir.path().join("core/intent-types/src/sample.rs");
    std::fs::create_dir_all(leaf.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &leaf,
        r#"
#[serde(deny_unknown_fields)]
pub struct SampleGet {
    pub machine: String,
}
impl TypedIntent for SampleGet {
    const CAPABILITY: &'static str = "sample.get.v1";
}
"#,
    )
    .expect("write leaf");
    let verb_file = dir.path().join("families/sample/src/verbs.rs");
    std::fs::create_dir_all(verb_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &verb_file,
        r#"
struct SampleVerb;
impl Verb for SampleVerb {
    const NAME: &'static str = "sample.wrong.v1";
    type Input = sw_intent_types::sample::SampleGet;
}
"#,
    )
    .expect("write verb");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C2"]));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "C2" && f.message.contains("sample.wrong.v1"))
    );
}

#[test]
fn c3_missing_deny_unknown_fields_and_schema_additional_properties_fail() {
    // Source half: struct in sw-intent-types without #[serde(deny_unknown_fields)].
    let dir = setup_fixture(BASE_OPENAPI);
    let leaf = dir.path().join("core/intent-types/src/sample.rs");
    std::fs::create_dir_all(leaf.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &leaf,
        r#"
pub struct MissingDeny {
    pub machine: String,
}
"#,
    )
    .expect("write leaf");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C3"]));

    // Data half: schemas.json input without "additionalProperties": false.
    let dir2 = setup_fixture(BASE_OPENAPI);
    std::fs::write(
        dir2.path().join("families/sample/tests/schemas.json"),
        serde_json::json!([
            {
                "name": "sample.get.v1",
                "input_digest": VALID_DIGEST,
                "output_digest": VALID_DIGEST,
                "input": r#"{"type":"object","properties":{"machine":{"type":"string"}}}"#,
            }
        ])
        .to_string(),
    )
    .expect("write schemas.json");
    let report2 = run(&Options::new(dir2.path())).expect("run");
    assert_eq!(error_rules(&report2), set(&["C3"]));
}

#[test]
fn c4_option_field_without_skip_serializing_if_fails() {
    let dir = setup_fixture(BASE_OPENAPI);
    let leaf = dir.path().join("core/intent-types/src/sample.rs");
    std::fs::create_dir_all(leaf.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &leaf,
        r#"
#[serde(deny_unknown_fields)]
pub struct MissingSkip {
    pub machine: String,
    #[serde(default)]
    pub note: Option<String>,
}
"#,
    )
    .expect("write leaf");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C4"]));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "C4" && f.message.contains("MissingSkip.note"))
    );
}

#[test]
fn c5_three_way_capability_parity_mismatch_fails() {
    let dir = setup_fixture(BASE_OPENAPI);
    // declarations.json disagrees with schemas.json.
    std::fs::write(
        dir.path().join("families/sample/tests/declarations.json"),
        serde_json::json!([{ "name": "sample.other.v1" }]).to_string(),
    )
    .expect("write declarations.json");
    // core/names/src/generated.rs lacks sample.get.v1.
    let names_path = dir.path().join("core/names/src/generated.rs");
    std::fs::create_dir_all(names_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &names_path,
        "pub const UNRELATED_V1: &str = \"unrelated.v1\";\n",
    )
    .expect("write names");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C5"]));
    let c5_count = report
        .findings
        .iter()
        .filter(|f| f.rule == "C5" && f.severity == Severity::Error)
        .count();
    assert_eq!(
        c5_count, 4,
        "expected schemas-only, decls-only, missing-in-names, and missing-in-schemas findings, got {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "C5" && f.message.contains("`unrelated.v1`"))
    );
}

#[test]
fn c5_reverse_parity_catches_deleted_schema_and_declaration() {
    let dir = setup_fixture(BASE_OPENAPI);
    let fam_tests = dir.path().join("families/machines/tests");
    std::fs::create_dir_all(&fam_tests).expect("mkdir machines tests");
    // Keep another capability present while removing machine.start.v1 from BOTH files.
    std::fs::write(
        fam_tests.join("schemas.json"),
        serde_json::json!([
            {
                "name": "machine.stop.v1",
                "input_digest": VALID_DIGEST,
                "output_digest": VALID_DIGEST,
            }
        ])
        .to_string(),
    )
    .expect("write schemas.json");
    std::fs::write(
        fam_tests.join("declarations.json"),
        serde_json::json!([{ "name": "machine.stop.v1" }]).to_string(),
    )
    .expect("write declarations.json");
    let names_path = dir.path().join("core/names/src/generated.rs");
    std::fs::create_dir_all(names_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &names_path,
        concat!(
            "pub const MACHINE_START_V1: &str = \"machine.start.v1\";\n",
            "pub const MACHINE_STOP_V1: &str = \"machine.stop.v1\";\n",
            "pub const SAMPLE_GET_V1: &str = \"sample.get.v1\";\n",
        ),
    )
    .expect("write names");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C5"]));
    let c5: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "C5" && f.severity == Severity::Error)
        .collect();
    assert_eq!(c5.len(), 1, "expected exactly 1 C5 finding, got {c5:?}");
    assert!(
        c5[0].message.contains("`machine.start.v1`"),
        "expected missing machine.start.v1 finding, got {:?}",
        c5[0].message
    );
}

#[test]
fn c6_intent_types_workspace_dependency_leak_fails() {
    let dir = setup_fixture(BASE_OPENAPI);
    let manifest = dir.path().join("core/intent-types/Cargo.toml");
    std::fs::create_dir_all(manifest.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &manifest,
        r#"[package]
name = "sw-intent-types"
[dependencies]
sw-ident = { path = "../ident" }
sw-kernel-types = { path = "../kernel-types" }
"#,
    )
    .expect("write manifest");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C6"]));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "C6" && f.message.contains("sw-kernel-types"))
    );
}

#[test]
fn c7_json_args_ratchet_catches_growth_and_unlisted_files_while_ignoring_tests_and_comments() {
    let dir = setup_fixture(BASE_OPENAPI);
    let baseline = dir.path().join("clients/json-args-baseline.json");
    std::fs::create_dir_all(baseline.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &baseline,
        serde_json::json!({
            "total": 1,
            "files": {
                "clients/cli-compute/src/ok.rs": 1
            }
        })
        .to_string(),
    )
    .expect("write baseline");
    let ok_file = dir.path().join("clients/cli-compute/src/ok.rs");
    std::fs::create_dir_all(ok_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &ok_file,
        r#"
// json!({"comment": true})
fn prod() {
    let s = "json!({\"string\": true})";
    let _ = s;
    let _ = json!({"real": 1});
}
#[cfg(test)]
mod tests {
    fn t() {
        let _ = json!({"in_test": true});
    }
}
"#,
    )
    .expect("write ok.rs");
    let fake_file = dir.path().join("clients/core/src/fake.rs");
    std::fs::create_dir_all(fake_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&fake_file, "fn f() { let _ = json!({}); }\n").expect("write fake.rs");
    assert!(
        run(&Options::new(dir.path())).expect("run").passed(),
        "comments, strings, #[cfg(test)], and fake.rs must be ignored"
    );

    // Growing an existing file fails C7.
    let grew = std::fs::read_to_string(&ok_file)
        .expect("read ok.rs")
        .replace(
            "let _ = json!({\"real\": 1});",
            "let _ = json!({\"real\": 1}); let _ = json!({\"real\": 2});",
        );
    std::fs::write(&ok_file, grew).expect("overwrite ok.rs");
    let report = run(&Options::new(dir.path())).expect("run");
    assert_eq!(error_rules(&report), set(&["C7"]));

    // Adding an unlisted file with json! fails C7.
    let new_file = dir.path().join("clients/cli-admin/src/new_cmd.rs");
    std::fs::create_dir_all(new_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&new_file, "fn g() { let _ = json!({}); }\n").expect("write new_cmd.rs");
    let report2 = run(&Options::new(dir.path())).expect("run");
    assert!(
        report2
            .findings
            .iter()
            .any(|f| f.rule == "C7" && f.location == "clients/cli-admin/src/new_cmd.rs")
    );

    // Unlisted json! in cli-core and cli-updater also fail C7.
    let cli_core_file = dir.path().join("clients/cli-core/src/extra.rs");
    std::fs::create_dir_all(cli_core_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&cli_core_file, "fn a() { let _ = json!({}); }\n").expect("write cli-core");
    let cli_updater_file = dir.path().join("clients/cli-updater/src/extra.rs");
    std::fs::create_dir_all(cli_updater_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&cli_updater_file, "fn b() { let _ = json!({}); }\n")
        .expect("write cli-updater");
    let report3 = run(&Options::new(dir.path())).expect("run");
    assert!(
        report3
            .findings
            .iter()
            .any(|f| f.rule == "C7" && f.location == "clients/cli-core/src/extra.rs")
    );
    assert!(
        report3
            .findings
            .iter()
            .any(|f| f.rule == "C7" && f.location == "clients/cli-updater/src/extra.rs")
    );
}
