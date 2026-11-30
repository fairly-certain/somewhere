//! The test connector's files beside `cmd/forge-testconn`, which the Go connector serves,
//! read as an installed bundle: its manifest decodes strictly as the contract's, its digest
//! is the one the Go connector states at hello, every schema it names is beside it and
//! compiles, and its examples pass their input schemas. The install record names the
//! executable's SHA-256, and the Generation is the manifest's digest and the executable's
//! together (F142).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::{Path, PathBuf};

use sw_extensions::installed::{self, Trust};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn record(executable: &str, sha: &str) -> String {
    format!(r#"{{"executable": "{executable}", "executable_sha256": "{sha}", "trust": "trusted"}}"#)
}

fn connector() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/cmd/sw-testconn")
}

#[test]
fn the_test_connectors_files_load_as_an_installed_bundle() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for name in [installed::MANIFEST, installed::SCHEMAS] {
        std::fs::copy(connector().join(name), dir.path().join(name)).expect("copy");
    }
    std::fs::write(
        dir.path().join(installed::INSTALL),
        record("forge-testconn", SHA),
    )
    .expect("install.json");
    let executable = dir.path().join("forge-testconn");
    std::fs::write(&executable, "#!/bin/sh\n").expect("the executable");
    let mut permissions = std::fs::metadata(&executable).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&executable, permissions).expect("chmod");
    let bundle = installed::read(dir.path()).expect("the connector loads");
    assert_eq!(bundle.manifest.reference(), "forge-test-connector@0.4.0");
    assert_eq!(bundle.trust, Trust::Trusted);
    assert_eq!(bundle.manifest.manifest.provides.len(), 2);
    assert!(bundle.manifest.digest.to_string().starts_with("sha256:"));
    assert_eq!(bundle.executable_sha256, SHA);
    assert_eq!(
        bundle.generation,
        installed::generation(&bundle.manifest.digest, SHA).expect("a Generation")
    );
    assert_ne!(bundle.generation, bundle.manifest.digest);

    // Another executable under the same manifest is another Generation.
    let other = SHA.replace('0', "1");
    std::fs::write(
        dir.path().join(installed::INSTALL),
        record("forge-testconn", &other),
    )
    .expect("install.json");
    let again = installed::read(dir.path()).expect("the connector loads");
    assert_eq!(again.manifest.digest, bundle.manifest.digest);
    assert_ne!(again.generation, bundle.generation);

    // A record without the digest, or with one not of 64 lowercase hexadecimal digits,
    // refuses the bundle.
    for refused in [
        r#"{"executable": "forge-testconn", "trust": "trusted"}"#.to_owned(),
        record("forge-testconn", &SHA.to_uppercase()),
        record("forge-testconn", &SHA[1..]),
    ] {
        std::fs::write(dir.path().join(installed::INSTALL), &refused).expect("install.json");
        assert!(installed::read(dir.path()).is_err(), "{refused}");
    }
    std::fs::write(
        dir.path().join(installed::INSTALL),
        record("forge-testconn", SHA),
    )
    .expect("install.json");

    // Unknown optional members load with warnings instead of refusing the bundle.
    let text = std::fs::read_to_string(dir.path().join(installed::MANIFEST)).expect("read");
    let widened = text.replacen("\"publisher\"", "\"colour\": \"red\", \"publisher\"", 1);
    std::fs::write(dir.path().join(installed::MANIFEST), widened).expect("write");
    let loaded = installed::read(dir.path()).expect("unknown optional member warns, not refuses");
    assert_eq!(loaded.manifest.warnings, vec!["colour".to_owned()]);

    // Supported required_host_features load; an unsupported one refuses with SW_MANIFEST_FEATURE_UNSUPPORTED.
    let supported = text.replacen(
        "\"publisher\"",
        "\"required_host_features\": [\"broker_destinations\", \"provider_role\"], \"publisher\"",
        1,
    );
    std::fs::write(dir.path().join(installed::MANIFEST), supported).expect("write");
    let loaded_supported = installed::read(dir.path()).expect("supported features load");
    assert!(loaded_supported.manifest.warnings.is_empty());

    let unsupported = text.replacen(
        "\"publisher\"",
        "\"required_host_features\": [\"future_feature_v9\"], \"publisher\"",
        1,
    );
    std::fs::write(dir.path().join(installed::MANIFEST), unsupported).expect("write");
    let refused = installed::read(dir.path()).expect_err("unsupported feature refuses");
    assert!(
        refused
            .to_string()
            .contains("SW_MANIFEST_FEATURE_UNSUPPORTED"),
        "{refused}"
    );
    assert!(
        refused.to_string().contains("future_feature_v9"),
        "{refused}"
    );

    // An install record that names a path refuses it.
    std::fs::write(dir.path().join(installed::MANIFEST), text).expect("write");
    std::fs::write(
        dir.path().join(installed::INSTALL),
        record("../forge-testconn", SHA),
    )
    .expect("install.json");
    assert!(installed::read(dir.path()).is_err());
}

/// Copies the bundle files in `from` into a fresh directory with an executable, recorded
/// with `trust`.
fn installed_copy(from: &Path, trust: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for name in [installed::MANIFEST, installed::SCHEMAS] {
        std::fs::copy(from.join(name), dir.path().join(name)).expect("copy");
    }
    let executable = dir.path().join("bundle");
    std::fs::write(&executable, "#!/bin/sh\n").expect("the executable");
    let mut permissions = std::fs::metadata(&executable).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&executable, permissions).expect("chmod");
    let signer = if trust == "untrusted" {
        r#", "signer": "publisher@test""#
    } else {
        ""
    };
    std::fs::write(
        dir.path().join(installed::INSTALL),
        format!(
            r#"{{"executable": "bundle", "executable_sha256": "{SHA}", "trust": "{trust}"{signer}}}"#
        ),
    )
    .expect("install.json");
    dir
}

/// Rewrites the manifest in `dir` with `change`.
fn rewrite(dir: &Path, change: impl FnOnce(&mut serde_json::Value)) {
    let path = dir.join(installed::MANIFEST);
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("JSON");
    change(&mut manifest);
    std::fs::write(&path, manifest.to_string()).expect("write");
}

/// K4: an untrusted bundle takes the default limits, and is refused at load when it names a
/// socket for `deps.http` (decision 10) or a device, or asks for more than the operator's
/// ceilings. A trusted bundle keeps what it names, and only that.
#[test]
fn an_untrusted_bundle_is_held_to_the_second_tiers_rules() {
    use sw_extensions::scope::{Ceilings, Limits};
    let trusted = installed_copy(&connector(), "trusted");
    let bundle = installed::read(trusted.path()).expect("the connector loads trusted");
    assert_eq!(bundle.limits, Limits::default());

    let untrusted = installed_copy(&connector(), "untrusted");
    let bundle = installed::read(untrusted.path()).expect("the connector loads untrusted");
    assert_eq!(bundle.signer.as_deref(), Some("publisher@test"));
    // An untrusted record that names no signer does not load (K4 phase 2).
    let unsigned = installed_copy(&connector(), "untrusted");
    std::fs::write(
        unsigned.path().join(installed::INSTALL),
        format!(
            r#"{{"executable": "bundle", "executable_sha256": "{SHA}", "trust": "untrusted"}}"#
        ),
    )
    .expect("install.json");
    let refused = installed::read(unsigned.path()).expect_err("no signer");
    assert!(refused.to_string().contains("names no signer"), "{refused}");
    assert_eq!(
        bundle.limits,
        Limits {
            memory_mib: Some(256),
            cpu_percent: Some(100),
            tasks: Some(32)
        }
    );

    // Past a ceiling: refused at load, naming the member; the default ceilings hold 512 MiB.
    rewrite(untrusted.path(), |m| {
        m["limits"] = serde_json::json!({"in_flight": 2, "memory_mib": 1024});
    });
    let bundles = tempfile::tempdir().expect("a bundles directory");
    let copied = bundles.path().join("connector");
    std::fs::create_dir(&copied).expect("a bundle directory");
    for entry in std::fs::read_dir(untrusted.path())
        .expect("the bundle")
        .flatten()
    {
        std::fs::copy(entry.path(), copied.join(entry.file_name())).expect("copy");
    }
    let (loaded, problems) = installed::load_within(bundles.path(), &Ceilings::default());
    assert!(loaded.is_empty(), "past its ceiling, it does not load");
    let (loaded, _) = installed::load_within(
        bundles.path(),
        &Ceilings {
            memory_mib: 1024,
            ..Ceilings::default()
        },
    );
    assert_eq!(loaded.len(), 1, "within a raised ceiling, it loads");
    assert!(
        problems
            .iter()
            .any(|p| p.to_string().contains("limits.memory_mib 1024")),
        "{problems:?}"
    );
    // Out of the contract's range: refused by the manifest's own check.
    rewrite(untrusted.path(), |m| {
        m["limits"] = serde_json::json!({"in_flight": 2, "tasks": 1000});
    });
    let refused = installed::read(untrusted.path()).expect_err("out of range");
    assert!(
        refused.to_string().contains("limits.tasks 1000"),
        "{refused}"
    );

    // A device: refused untrusted.
    rewrite(untrusted.path(), |m| {
        m.as_object_mut().expect("an object").remove("limits");
        m["devices"] = serde_json::json!(["/dev/kvm"]);
    });
    let refused = installed::read(untrusted.path()).expect_err("a device");
    assert!(
        refused.to_string().contains("SW_MANIFEST_UNTRUSTED"),
        "{refused}"
    );

    // A provider bundle with a socket for deps.http: refused untrusted, kept trusted.
    let docker =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers/compute/docker/bundle");
    let untrusted = installed_copy(&docker, "untrusted");
    let refused = installed::read(untrusted.path()).expect_err("a socket");
    assert!(
        refused.to_string().contains("provider.sockets"),
        "{refused}"
    );
    let trusted = installed_copy(&docker, "trusted");
    installed::read(trusted.path()).expect("the Docker kind loads trusted");
}

/// K4 decision 6: the provider factory takes a person's raise only for the build it names.
#[test]
fn a_provider_factory_reads_its_class_for_its_own_build_only() {
    let bundles = tempfile::tempdir().expect("a bundles directory");
    let docker =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers/compute/docker/bundle");
    let copy = installed_copy(&docker, "trusted");
    let dir = bundles.path().join("docker");
    std::fs::create_dir(&dir).expect("a bundle directory");
    for entry in std::fs::read_dir(copy.path())
        .expect("the bundle")
        .flatten()
    {
        std::fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
    }
    let bundle = installed::read(&dir).expect("the Docker kind loads");
    let class = |dir: &Path| {
        let providers = sw_extensions::providers(
            dir,
            sw_bundle::Forbidden::default(),
            &sw_extensions::scope::Ceilings::default(),
        );
        providers.factories()[0].class.name()
    };
    assert_eq!(class(bundles.path()), "evidence_only");
    let raised = |generation: String| {
        serde_json::json!({"class": "authoritative", "generation": generation, "chain": ["forged extension host", "dockerd"], "operation": "op_raise"})
            .to_string()
    };
    std::fs::write(
        dir.join("class.json"),
        raised(bundle.generation.to_string()),
    )
    .expect("class.json");
    assert_eq!(class(bundles.path()), "authoritative");
    std::fs::write(
        dir.join("class.json"),
        raised(format!("sha256:{}", "e".repeat(64))),
    )
    .expect("class.json");
    assert_eq!(
        class(bundles.path()),
        "evidence_only",
        "another build's raise"
    );
    let row = sw_extensions::host::isolation(&bundle);
    assert_eq!(row["class"]["name"], "evidence_only");
    assert!(
        row["class"]["why"]
            .as_str()
            .is_some_and(|w| w.contains("raised Generation")),
        "{row}"
    );
}
