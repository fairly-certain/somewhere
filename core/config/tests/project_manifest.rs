//! Shared conformance corpus, host-vs-project separation, upward discovery, and trust digest
//! tests for `core/config`'s project manifest (`somewhere.toml`).

#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::{Path, PathBuf};

use serde_json::Value;
use sw_config::{
    ProjectSourceKind, REASON_AMBIGUOUS_PROJECT_MANIFEST, compute_project_trust_digest,
    discover_project_manifest, load_project_manifest, parse_project_manifest, path as host_path,
};

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/project-manifest")
}

#[test]
fn shared_project_manifest_conformance_corpus_passes() {
    let dir = corpus_dir();
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    let mut ambiguous_count = 0usize;

    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("read corpus dir")
        .map(|e| e.expect("entry").path())
        .collect();
    entries.sort();

    for entry in entries {
        if entry.is_dir() {
            let expected_path = entry.join("expected-error.json");
            assert!(
                expected_path.is_file(),
                "directory fixture {} missing expected-error.json",
                entry.display()
            );
            let expected: Value =
                serde_json::from_str(&std::fs::read_to_string(&expected_path).expect("read"))
                    .expect("json");
            let err = discover_project_manifest(&entry)
                .expect_err(&format!("expected discovery error for {}", entry.display()));
            assert_eq!(
                err.reason,
                expected["reason"].as_str().expect("reason"),
                "fixture {}",
                entry.display()
            );
            if let Some(sub) = expected["contains"].as_str() {
                assert!(
                    err.message.contains(sub),
                    "fixture {}: {:?} did not contain {sub:?}",
                    entry.display(),
                    err.message
                );
            }
            ambiguous_count += 1;
            continue;
        }

        if entry.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let stem = entry
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("file stem");
        let expected_ok = dir.join(format!("{stem}.expected.json"));
        let expected_err = dir.join(format!("{stem}.expected-error.json"));

        if expected_ok.is_file() {
            let manifest = load_project_manifest(&entry)
                .unwrap_or_else(|e| panic!("valid fixture {} failed: {e}", entry.display()));
            let actual = serde_json::to_value(&manifest).expect("serialize manifest");
            let expected_doc: Value =
                serde_json::from_str(&std::fs::read_to_string(&expected_ok).expect("read"))
                    .expect("expected json");
            assert_eq!(
                actual,
                expected_doc["manifest"],
                "normalized JSON mismatch for {}",
                entry.display()
            );
            if let Some(expected_digest) = expected_doc["trust_digest"].as_str() {
                let got =
                    compute_project_trust_digest("/repo/demo", "default", &manifest.requires, None)
                        .expect("trust digest");
                assert_eq!(got, expected_digest, "trust_digest mismatch for {stem}");
            }
            valid_count += 1;
        } else if expected_err.is_file() {
            let expected: Value =
                serde_json::from_str(&std::fs::read_to_string(&expected_err).expect("read"))
                    .expect("expected error json");
            let err = load_project_manifest(&entry).expect_err(&format!(
                "invalid fixture {} unexpectedly passed",
                entry.display()
            ));
            assert_eq!(
                err.reason,
                expected["reason"].as_str().expect("reason"),
                "fixture {}: got {err}",
                entry.display()
            );
            if let Some(sub) = expected["contains"].as_str() {
                assert!(
                    err.message.contains(sub),
                    "fixture {}: {:?} did not contain {sub:?}",
                    entry.display(),
                    err.message
                );
            }
            invalid_count += 1;
        } else {
            panic!(
                "fixture {} has neither .expected.json nor .expected-error.json",
                entry.display()
            );
        }
    }

    assert!(
        valid_count >= 4,
        "expected >= 4 valid fixtures, got {valid_count}"
    );
    assert!(
        invalid_count >= 5,
        "expected >= 5 invalid fixtures, got {invalid_count}"
    );
    assert!(
        ambiguous_count >= 1,
        "expected >= 1 ambiguous directory fixture, got {ambiguous_count}"
    );
}

#[test]
fn host_config_path_supports_config_toml_under_somewhere() {
    let home = tempfile::tempdir().expect("tempdir");

    // 1. Default when nothing exists is ~/.config/somewhere/config.toml.
    let sw_dir = home.path().join(".config/somewhere");
    let sw_cfg = sw_dir.join("config.toml");
    assert_eq!(host_path(None, home.path()), sw_cfg);

    // 2. Legacy forge.toml / forge.yaml are ignored (no dual-read shims in v0.1.0).
    std::fs::create_dir_all(&sw_dir).expect("mkdir somewhere");
    std::fs::write(
        sw_dir.join("forge.toml"),
        "default_context = \"personal\"\n",
    )
    .expect("write forge.toml");
    std::fs::write(sw_dir.join("forge.yaml"), "fleet:\n  local_name: host\n")
        .expect("write forge.yaml");
    assert_eq!(host_path(None, home.path()), sw_cfg);

    // 3. Quiet YAML reader fallback ~/.config/somewhere/config.yaml is discovered when config.toml is absent.
    let config_yaml = sw_dir.join("config.yaml");
    std::fs::write(&config_yaml, "fleet:\n  local_name: host\n").expect("write config.yaml");
    assert_eq!(host_path(None, home.path()), config_yaml);

    // 4. Canonical ~/.config/somewhere/config.toml takes precedence over config.yaml.
    std::fs::write(&sw_cfg, "default_context = \"personal\"\n").expect("write config.toml");
    assert_eq!(host_path(None, home.path()), sw_cfg);
}

#[test]
fn discovery_recognizes_somewhere_toml_and_env_ts_and_rejects_ambiguous() {
    // 1. Upward walk finds somewhere.toml from nested subdir.
    let dir = tempfile::tempdir().expect("tempdir");
    let nested = dir.path().join("packages/app/src");
    std::fs::create_dir_all(&nested).expect("mkdir");
    let sw = dir.path().join("somewhere.toml");
    std::fs::write(&sw, "[workspace]\nname = \"demo\"\n").expect("write");
    let found = discover_project_manifest(&nested)
        .expect("discover")
        .expect("some");
    assert_eq!(found.kind, ProjectSourceKind::Toml);
    assert_eq!(found.path, sw);
    assert_eq!(found.root, dir.path());

    // 2. Upward walk finds somewhere.env.ts when no somewhere.toml exists.
    let dir2 = tempfile::tempdir().expect("tempdir");
    let bp = dir2.path().join("somewhere.env.ts");
    std::fs::write(&bp, "export default {};\n").expect("write");
    let found2 = discover_project_manifest(dir2.path())
        .expect("discover")
        .expect("some");
    assert_eq!(found2.kind, ProjectSourceKind::Blueprint);
    assert_eq!(found2.path, bp);

    // 3. Legacy forge.toml and forge.env.ts are ignored (zero dual-read shims).
    let dir3 = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir3.path().join("forge.toml"),
        "[workspace]\nname = \"legacy\"\n",
    )
    .expect("write");
    std::fs::write(dir3.path().join("forge.env.ts"), "export default {};\n").expect("write");
    assert_eq!(
        discover_project_manifest(dir3.path()).expect("discover"),
        None
    );

    // 4. Both somewhere.toml and somewhere.env.ts in the same directory -> AMBIGUOUS.
    let dir4 = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir4.path().join("somewhere.toml"),
        "[workspace]\nname = \"a\"\n",
    )
    .unwrap();
    std::fs::write(dir4.path().join("somewhere.env.ts"), "export default {};\n").unwrap();
    let amb = discover_project_manifest(dir4.path()).expect_err("ambiguous rejected");
    assert_eq!(amb.reason, REASON_AMBIGUOUS_PROJECT_MANIFEST);
}

#[test]
fn trust_digest_is_order_independent_and_changes_on_context_root_or_requires_delta() {
    let m1 = parse_project_manifest(
        Path::new("somewhere.toml"),
        r#"
[requires]
destinations = ["b.example", "a.example"]
secrets = ["S2", "S1"]
"#,
    )
    .expect("m1");
    let m2 = parse_project_manifest(
        Path::new("somewhere.toml"),
        r#"
[requires]
destinations = ["a.example", "b.example", "a.example"]
secrets = ["S1", "S2"]
"#,
    )
    .expect("m2");
    let d1 = m1.trust_digest("/repo/demo", "default", None).expect("d1");
    let d2 = m2.trust_digest("/repo/demo", "default", None).expect("d2");
    assert_eq!(d1, d2);
    assert!(d1.starts_with("sha256:"));
    assert_eq!(d1.len(), 7 + 64);

    let d_other_ctx = m1.trust_digest("/repo/demo", "work", None).expect("ctx");
    assert_ne!(d1, d_other_ctx);

    let d_other_root = m1
        .trust_digest("/repo/other", "default", None)
        .expect("root");
    assert_ne!(d1, d_other_root);

    let d_bp = m1
        .trust_digest("/repo/demo", "default", Some("sha256:abcd"))
        .expect("bp");
    assert_ne!(d1, d_bp);
}

#[test]
fn rejects_loopback_lookalike_urls_and_control_chars_in_requires() {
    for valid_url in [
        "/healthz",
        "http://127.0.0.1/healthz",
        "http://127.0.0.1:8080/healthz",
        "https://localhost:8443/ready",
        "http://[::1]:8080/healthz",
        "http://[::1]/ready",
    ] {
        let toml = format!(
            "[services.api]\ncmd = [\"node\", \"server.js\"]\n[services.api.ready]\nhttp = {valid_url:?}\n"
        );
        parse_project_manifest(Path::new("somewhere.toml"), &toml)
            .unwrap_or_else(|e| panic!("expected valid loopback URL {valid_url:?}: {e}"));
    }

    for bad_url in [
        "http://127.0.0.1.evil.example/healthz",
        "http://localhost.evil.example/healthz",
        "https://127.0.0.1@evil.example/healthz",
        "http://[::1].evil.example/healthz",
        "http://127.0.0.1:0/healthz",
        "http://127.0.0.1:99999/healthz",
        "http://127.0.0.1:abc/healthz",
        "http://127.0.0.1\x1b[31m/healthz",
    ] {
        let toml = format!(
            "[services.api]\ncmd = [\"node\", \"server.js\"]\n[services.api.ready]\nhttp = {bad_url:?}\n"
        );
        parse_project_manifest(Path::new("somewhere.toml"), &toml).expect_err(&format!(
            "must reject non-loopback/malformed URL {bad_url:?}"
        ));
    }

    for bad_requires in [
        "[requires]\ndestinations = [\"api.github.com\\u001b[31m\"]\n",
        "[requires]\nsecrets = [\"DB_PASS\\u001b\"]\n",
        "[requires]\nvpn = \"corp\\u001b[2J\"\n",
        "[requires]\nnetwork = [\"lan\\u0007\"]\n",
        "[requires]\nproviders = [\"boat\\u001b\"]\n",
        "[requires]\nbundles = [\"ext\\u0000\"]\n",
    ] {
        parse_project_manifest(Path::new("somewhere.toml"), bad_requires)
            .expect_err(&format!("must reject control chars in {bad_requires:?}"));
    }
}

#[test]
fn plan_slug_falls_back_on_punctuation_only_workspace_name_and_local_providers_match_exact_lowercase()
 {
    let m_with_root = parse_project_manifest(
        Path::new("/repos/My_Project/somewhere.toml"),
        "[workspace]\nname = \"!!!\"\n",
    )
    .expect("parse punctuation name");
    assert_eq!(m_with_root.plan_slug(), "my-project");

    let mut m_no_root = parse_project_manifest(
        Path::new("somewhere.toml"),
        "[workspace]\nname = \"---!!!\"\n",
    )
    .expect("parse punctuation name without root");
    m_no_root.root = None;
    assert_eq!(m_no_root.plan_slug(), "workspace");

    // Exact lowercase local-free providers are exempt; mixed-case or cloud providers are NOT.
    for local in ["local", "local_free", "docker", "apple", "firecracker"] {
        assert!(sw_config::is_local_free_provider(local), "{local}");
        let req = sw_config::ProjectRequires {
            providers: vec![local.into()],
            ..Default::default()
        };
        assert!(!req.requires_trust_approval(None), "{local} must be exempt");
    }
    for non_local in ["Docker", "APPLE", "boat", "exe", "cloud-pool"] {
        assert!(!sw_config::is_local_free_provider(non_local), "{non_local}");
        let req = sw_config::ProjectRequires {
            providers: vec![non_local.into()],
            ..Default::default()
        };
        assert!(
            req.requires_trust_approval(None),
            "{non_local} must require trust approval"
        );
    }

    // [workspace].provider = "boat" with empty [requires] folds into effective_requires().
    let boat_manifest = parse_project_manifest(
        Path::new("/repo/somewhere.toml"),
        "[workspace]\nprovider = \"boat\"\n",
    )
    .expect("parse boat manifest");
    assert_eq!(boat_manifest.effective_requires().providers, vec!["boat"]);
    assert!(
        boat_manifest
            .effective_requires()
            .requires_trust_approval(None)
    );

    // [workspace].provider = "docker" with empty [requires] stays exempt.
    let docker_manifest = parse_project_manifest(
        Path::new("/repo/somewhere.toml"),
        "[workspace]\nprovider = \"docker\"\n",
    )
    .expect("parse docker manifest");
    assert!(docker_manifest.effective_requires().providers.is_empty());
    assert!(
        !docker_manifest
            .effective_requires()
            .requires_trust_approval(None)
    );
}

#[test]
fn parses_and_validates_declarative_bindings() {
    let manifest = parse_project_manifest(
        Path::new("/repo/somewhere.toml"),
        r#"
[workspace]
name = "frontend-app"
provider = "hostdir"

[bindings.api]
machine = "backend-1"
service = "api-v1"
port = 8080
listen_port = 9080
mode = "pin"
tap = true
fixture_ref = "fixtures/api"
ttl_seconds = 300

[bindings.auth]
consumer = "custom-consumer"
machine = "auth-1"
service = "auth"
"#,
    )
    .expect("valid bindings manifest");
    assert_eq!(manifest.bindings.len(), 2);
    assert!(manifest.effective_requires().providers.is_empty());
    assert!(!manifest.effective_requires().requires_trust_approval(None));
    let api = &manifest.bindings["api"];
    assert_eq!(api.machine, "backend-1");
    assert_eq!(api.service, "api-v1");
    assert_eq!(api.port, Some(8080));
    assert_eq!(api.listen_port, Some(9080));
    assert_eq!(api.mode.as_deref(), Some("pin"));
    assert!(api.tap);
    assert_eq!(api.fixture_ref.as_deref(), Some("fixtures/api"));
    assert_eq!(api.ttl_seconds, Some(300));
    let auth = &manifest.bindings["auth"];
    assert_eq!(auth.consumer.as_deref(), Some("custom-consumer"));
    assert!(!auth.tap);
    assert!(auth.mode.is_none());

    // JSON round-trip preserves omitted fields as absent.
    let val = serde_json::to_value(&manifest).expect("serialize");
    assert!(val["bindings"]["auth"].get("tap").is_none());
    assert!(val["bindings"]["auth"].get("mode").is_none());

    for (label, bad_toml) in [
        (
            "unknown key",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nextra = true\n",
        ),
        ("missing machine", "[bindings.a]\nservice = \"api\"\n"),
        (
            "double dash in service",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api--v1\"\n",
        ),
        (
            "bad service uppercase",
            "[bindings.a]\nmachine = \"m\"\nservice = \"API\"\n",
        ),
        (
            "privileged port",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nport = 80\n",
        ),
        (
            "privileged listen_port",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nlisten_port = 443\n",
        ),
        (
            "duplicate listen_port",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nlisten_port = 9000\n[bindings.b]\nmachine = \"m\"\nservice = \"web\"\nlisten_port = 9000\n",
        ),
        (
            "invalid mode",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nmode = \"sticky\"\n",
        ),
        (
            "zero ttl",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nttl_seconds = 0\n",
        ),
        (
            "too small ttl",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nttl_seconds = 59\n",
        ),
        (
            "too large ttl",
            "[bindings.a]\nmachine = \"m\"\nservice = \"api\"\nttl_seconds = 86401\n",
        ),
        (
            "bad binding ident",
            "[bindings.BadName]\nmachine = \"m\"\nservice = \"api\"\n",
        ),
    ] {
        parse_project_manifest(Path::new("/repo/somewhere.toml"), bad_toml)
            .expect_err(&format!("expected failure for {label}"));
    }
}
