//! Unit tests for dev-override parsing, component receipts, PATH shadow detection,
//! safe file/symlink guards, release path matching, and stale running binary checks.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use jiff::Timestamp;

use super::components::{
    ComponentReceipt, ComponentState, MAX_RECEIPT_BYTES, find_path_shadow, is_restart_pending,
    parse_dev_override, read_regular_file_under, scan_components_with, scan_path_shadows,
    scan_proc_running_binaries,
};
use super::components_io::{exe_matches_receipt, normalize_sha256, sha256_file};
use super::version::Channel;

fn make_executable(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }
}

fn path_env_from(dirs: &[&Path]) -> OsString {
    std::env::join_paths(dirs).unwrap()
}

fn sha_hex(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[test]
fn dev_override_parses_strict_schema_and_rejects_incomplete_or_bad_leases() {
    let ok = parse_dev_override(
        r#"{
            "schema_version": 1,
            "active": true,
            "version": "dev-20261227T120000Z-fdf718e",
            "commit": "fdf718e7",
            "dirty": false,
            "manifest_digest": "sha256:abc",
            "installed_at": "2026-12-27T12:00:00Z",
            "return_channel": "canary"
        }"#,
    )
    .unwrap();
    assert!(ok.active);
    assert_eq!(ok.return_channel_parsed(), Some(Channel::Canary));
    let val = ok.to_row_value();
    assert_eq!(val["active"], true);
    assert_eq!(val["commit"], "fdf718e7");
    assert_eq!(val["dirty"], false);
    assert_eq!(val["return_channel"], "canary");
    assert!(val.get("schema_version").is_none());

    let inactive = parse_dev_override(r#"{"schema_version":1,"active":false}"#).unwrap();
    assert!(!inactive.active);

    for bad in [
        "{broken",
        "{}",
        r#"{"active":true,"return_channel":"beta"}"#,
        r#"{"schema_version":1}"#,
        r#"{"schema_version":2,"active":true,"version":"dev-1","commit":"abc1234","return_channel":"canary"}"#,
        r#"{"schema_version":1,"active":true,"commit":"abc1234","return_channel":"canary"}"#,
        r#"{"schema_version":1,"active":true,"version":"   ","commit":"abc1234","return_channel":"canary"}"#,
        r#"{"schema_version":1,"active":true,"version":"dev-1","return_channel":"canary"}"#,
        r#"{"schema_version":1,"active":true,"version":"dev-1","commit":"","return_channel":"canary"}"#,
        r#"{"schema_version":1,"active":true,"version":"dev-1","commit":"abc1234"}"#,
        r#"{"schema_version":1,"active":true,"version":"dev-1","commit":"abc1234","return_channel":"local"}"#,
    ] {
        assert!(parse_dev_override(bad).is_err(), "expected error for {bad}");
    }
}

#[test]
fn path_shadow_ignores_symlinks_to_same_target_and_catches_distinct_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let local_bin = home.join(".local/bin");
    let release_bin = home.join(".local/share/somewhere/releases/v1/sw");
    let usr_local_bin = tmp.path().join("usr_local_bin");
    let other_bin = tmp.path().join("other/sw");

    make_executable(&release_bin, b"#!/bin/sh\necho v1\n");
    fs::create_dir_all(&local_bin).unwrap();
    fs::create_dir_all(&usr_local_bin).unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&release_bin, local_bin.join("sw")).unwrap();
    #[cfg(not(unix))]
    make_executable(&local_bin.join("sw"), b"#!/bin/sh\necho v1\n");

    let expected = local_bin.join("sw");

    // Symlink in earlier PATH dir pointing to the exact same real target is NOT a shadow.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&release_bin, usr_local_bin.join("sw")).unwrap();
        let path_env = path_env_from(&[&usr_local_bin, &local_bin]);
        assert_eq!(find_path_shadow("sw", &path_env, &expected), None);
        fs::remove_file(usr_local_bin.join("sw")).unwrap();
    }

    // Distinct executable earlier on PATH IS a shadow.
    make_executable(&other_bin, b"#!/bin/sh\necho old\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&other_bin, usr_local_bin.join("sw")).unwrap();
    #[cfg(not(unix))]
    make_executable(&usr_local_bin.join("sw"), b"#!/bin/sh\necho old\n");

    let path_env = path_env_from(&[&usr_local_bin, &local_bin]);
    assert_eq!(
        find_path_shadow("sw", &path_env, &expected),
        Some(usr_local_bin.join("sw"))
    );

    // When ~/.local/bin comes first, the later copy is NOT shadowing it.
    let ok_path = path_env_from(&[&local_bin, &usr_local_bin]);
    assert_eq!(find_path_shadow("sw", &ok_path, &expected), None);

    // scan_path_shadows reports only shadowed binaries under home/.local/bin.
    let shadows = scan_path_shadows(&path_env, &home);
    assert_eq!(shadows.get("sw"), Some(&usr_local_bin.join("sw")));
    assert_eq!(shadows.len(), 1);
}

#[test]
fn restart_pending_detects_mismatched_running_sha256() {
    let expected = sha_hex('a');
    let old = sha_hex('b');
    let receipt = ComponentReceipt {
        schema_version: 1,
        component: "sw-artifact-cache".into(),
        binary_sha256: Some(format!("sha256:{expected}")),
        ..ComponentReceipt::default()
    };

    assert!(!is_restart_pending(&receipt, &[]));
    assert!(!is_restart_pending(
        &receipt,
        std::slice::from_ref(&expected)
    ));
    assert!(!is_restart_pending(
        &receipt,
        &[format!("SHA256:{expected}").to_ascii_lowercase()]
    ));
    assert!(is_restart_pending(&receipt, std::slice::from_ref(&old)));
    assert!(is_restart_pending(&receipt, &[expected, old]));

    assert_eq!(
        normalize_sha256(&format!("sha256:{}", sha_hex('A'))),
        Some(sha_hex('a'))
    );
    assert_eq!(normalize_sha256("not-a-hash"), None);
}

#[cfg(unix)]
#[test]
fn exe_matches_releases_platform_releases_flat_and_versions_layouts() {
    let tmp = tempfile::tempdir().unwrap();
    let v1_plat = tmp.path().join("share/releases/v1/linux-amd64/swd");
    let v2_plat = tmp.path().join("share/releases/v2/linux-amd64/swd");
    let current_plat = tmp.path().join("share/current");
    make_executable(&v1_plat, b"swd-v1");
    make_executable(&v2_plat, b"swd-v2");
    std::os::unix::fs::symlink(
        tmp.path().join("share/releases/v2/linux-amd64"),
        &current_plat,
    )
    .unwrap();

    let plat_receipt = ComponentReceipt {
        schema_version: 1,
        component: "swd".into(),
        installed_path: Some(current_plat.join("swd").display().to_string()),
        ..ComponentReceipt::default()
    };
    assert!(exe_matches_receipt(&v1_plat, &plat_receipt));
    assert!(exe_matches_receipt(
        Path::new(&format!("{} (deleted)", v1_plat.display())),
        &plat_receipt
    ));

    // Flat releases/<ver>/<bin> layout matches.
    let v1_flat = tmp.path().join("share/releases/v1/swd");
    assert!(exe_matches_receipt(&v1_flat, &plat_receipt));

    // Desktop versions/<ver>/<bin> layout matches.
    let desk_v1 = tmp.path().join("desktop/versions/0.1.0/somewhere-desktop");
    let desk_v2 = tmp.path().join("desktop/versions/0.2.0/somewhere-desktop");
    make_executable(&desk_v1, b"desk-v1");
    make_executable(&desk_v2, b"desk-v2");
    let desk_receipt = ComponentReceipt {
        schema_version: 1,
        component: "somewhere-desktop".into(),
        installed_path: Some(desk_v2.display().to_string()),
        ..ComponentReceipt::default()
    };
    assert!(exe_matches_receipt(&desk_v1, &desk_receipt));
    assert!(!exe_matches_receipt(&v1_plat, &desk_receipt));
}

#[cfg(unix)]
#[test]
fn proc_scanner_tracks_all_pids_and_separates_artifact_cache_from_swd() {
    let tmp = tempfile::tempdir().unwrap();
    let v1_bin = tmp.path().join("share/releases/v1/linux-amd64/swd");
    let v2_bin = tmp.path().join("share/releases/v2/linux-amd64/swd");
    let current_link = tmp.path().join("share/current");
    let proc_dir = tmp.path().join("proc");

    make_executable(&v1_bin, b"binary-version-1");
    make_executable(&v2_bin, b"binary-version-2");
    std::os::unix::fs::symlink(
        tmp.path().join("share/releases/v2/linux-amd64"),
        &current_link,
    )
    .unwrap();

    let v1_hash = sha256_file(&v1_bin).unwrap();
    let v2_hash = sha256_file(&v2_bin).unwrap();
    assert_ne!(v1_hash, v2_hash);

    // PID 100: healthy swd (v2).
    fs::create_dir_all(proc_dir.join("100")).unwrap();
    std::os::unix::fs::symlink(&v2_bin, proc_dir.join("100/exe")).unwrap();
    fs::write(proc_dir.join("100/cmdline"), b"swd\0--daemon\0").unwrap();

    // PID 101: stale swd (v1) — second PID for swd must still trigger restart_pending!
    fs::create_dir_all(proc_dir.join("101")).unwrap();
    std::os::unix::fs::symlink(&v1_bin, proc_dir.join("101/exe")).unwrap();
    fs::write(proc_dir.join("101/cmdline"), b"swd\0--daemon\0").unwrap();

    // PID 200: stale sw-artifact-cache (`swd --serve-artifacts`) on v1.
    fs::create_dir_all(proc_dir.join("200")).unwrap();
    std::os::unix::fs::symlink(&v1_bin, proc_dir.join("200/exe")).unwrap();
    fs::write(
        proc_dir.join("200/cmdline"),
        b"swd\0--serve-artifacts\0--port\08080\0",
    )
    .unwrap();

    // Non-numeric dir must be skipped.
    fs::create_dir_all(proc_dir.join("self")).unwrap();
    std::os::unix::fs::symlink(&v1_bin, proc_dir.join("self/exe")).unwrap();

    let receipts = vec![
        ComponentReceipt {
            schema_version: 1,
            component: "swd".into(),
            installed_path: Some(current_link.join("swd").display().to_string()),
            binary_sha256: Some(format!("sha256:{v2_hash}")),
            ..ComponentReceipt::default()
        },
        ComponentReceipt {
            schema_version: 1,
            component: "sw-artifact-cache".into(),
            installed_path: Some(current_link.join("swd").display().to_string()),
            binary_sha256: Some(format!("sha256:{v2_hash}")),
            ..ComponentReceipt::default()
        },
    ];

    let hashes = scan_proc_running_binaries(&proc_dir, &receipts);
    assert!(hashes["swd"].contains(&v2_hash));
    assert!(hashes["swd"].contains(&v1_hash));
    assert!(is_restart_pending(&receipts[0], &hashes["swd"]));
    assert_eq!(
        hashes.get("sw-artifact-cache"),
        Some(&vec![v1_hash.clone()])
    );
    assert!(is_restart_pending(
        &receipts[1],
        &hashes["sw-artifact-cache"]
    ));

    // When only healthy swd (v2) and stale sw-artifact-cache (v1) run, swd is OK while
    // sw-artifact-cache is restart_pending (healthy swd never conceals stale cache).
    fs::remove_dir_all(proc_dir.join("101")).unwrap();
    let hashes = scan_proc_running_binaries(&proc_dir, &receipts);
    assert_eq!(hashes.get("swd"), Some(&vec![v2_hash]));
    assert!(!is_restart_pending(&receipts[0], &hashes["swd"]));
    assert_eq!(hashes.get("sw-artifact-cache"), Some(&vec![v1_hash]));
    assert!(is_restart_pending(
        &receipts[1],
        &hashes["sw-artifact-cache"]
    ));
}

#[cfg(unix)]
#[test]
fn file_guards_reject_symlink_ancestor_symlink_file_and_oversized_file() {
    let tmp = tempfile::tempdir().unwrap();
    let real_target = tmp.path().join("real.json");
    fs::write(&real_target, r#"{"schema_version":1,"active":false}"#).unwrap();

    // Symlinked ancestor directory under home fails closed.
    let home_sym_dir = tmp.path().join("home_sym_dir");
    let real_state = tmp.path().join("real_state");
    fs::create_dir_all(real_state.join("somewhere/components")).unwrap();
    fs::create_dir_all(home_sym_dir.join(".local")).unwrap();
    std::os::unix::fs::symlink(&real_state, home_sym_dir.join(".local/state")).unwrap();

    let rows = scan_components_with(&home_sym_dir, &OsString::new(), &BTreeMap::new());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, ComponentState::Error);
    assert!(
        rows[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("symlink"))
    );

    let err = read_regular_file_under(
        &home_sym_dir,
        &home_sym_dir.join(".local/state/somewhere/components/swd.json"),
        MAX_RECEIPT_BYTES,
    )
    .unwrap_err();
    assert!(err.contains("symlink"), "{err}");

    // Symlinked receipt file fails closed.
    let home = tmp.path().join("home");
    let comp_dir = home.join(".local/state/somewhere/components");
    fs::create_dir_all(&comp_dir).unwrap();
    std::os::unix::fs::symlink(&real_target, comp_dir.join("swd.json")).unwrap();
    let rows = scan_components_with(&home, &OsString::new(), &BTreeMap::new());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].component, "swd");
    assert_eq!(rows[0].state, ComponentState::Error);
    assert!(
        rows[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("symlink"))
    );

    // Oversized file (>64 KiB) fails closed.
    fs::write(comp_dir.join("big.json"), " ".repeat(MAX_RECEIPT_BYTES + 1)).unwrap();
    let err =
        read_regular_file_under(&home, &comp_dir.join("big.json"), MAX_RECEIPT_BYTES).unwrap_err();
    assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn scan_components_classifies_ok_dev_override_restart_shadow_and_malformed_receipts() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let comp_dir = home.join(".local/state/somewhere/components");
    let local_bin = home.join(".local/bin");
    let shadow_dir = tmp.path().join("shadow_bin");
    fs::create_dir_all(&comp_dir).unwrap();
    fs::create_dir_all(&local_bin).unwrap();
    fs::create_dir_all(&shadow_dir).unwrap();

    make_executable(&local_bin.join("sw"), b"new-sw");
    make_executable(&shadow_dir.join("sw"), b"old-sw");

    let expected_cache = sha_hex('1');
    let stale_cache = sha_hex('2');
    fs::write(
        comp_dir.join("sw-artifact-cache.json"),
        serde_json::json!({
            "schema_version": 1,
            "component": "sw-artifact-cache",
            "version": "0.2.0",
            "channel": "canary",
            "dev_override": false,
            "installed_path": "/opt/sw/sw-artifact-cache",
            "binary_sha256": format!("sha256:{expected_cache}"),
            "service_unit": "sw-artifact-cache.service"
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        comp_dir.join("somewhere-desktop.json"),
        serde_json::json!({
            "schema_version": 1,
            "component": "somewhere-desktop",
            "version": "0.2.0",
            "commit": "77c8f0f",
            "channel": "canary",
            "dev_override": true,
            "installed_path": "/Applications/Somewhere.app/Contents/MacOS/somewhere-desktop"
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        comp_dir.join("io-fabric.json"),
        serde_json::json!({
            "schema_version": 1,
            "component": "io-fabric",
            "version": "0.1.0",
            "dev_override": false
        })
        .to_string(),
    )
    .unwrap();
    fs::write(comp_dir.join("broken.json"), "{not json").unwrap();
    fs::write(
        comp_dir.join("oversized.json"),
        " ".repeat(MAX_RECEIPT_BYTES + 1),
    )
    .unwrap();
    fs::write(comp_dir.join("ignored.txt"), "not a receipt").unwrap();

    let mut running = BTreeMap::new();
    running.insert("sw-artifact-cache".into(), vec![stale_cache]);
    let path_env = path_env_from(&[&shadow_dir, &local_bin]);

    let rows = scan_components_with(&home, &path_env, &running);
    let by_name: BTreeMap<_, _> = rows.into_iter().map(|r| (r.component.clone(), r)).collect();

    assert_eq!(
        by_name["sw-artifact-cache"].state,
        ComponentState::RestartPending
    );
    assert_eq!(
        by_name["sw-artifact-cache"].service_unit.as_deref(),
        Some("sw-artifact-cache.service")
    );
    assert_eq!(
        by_name["somewhere-desktop"].state,
        ComponentState::DevOverride
    );
    assert!(by_name["somewhere-desktop"].dev_override);
    assert_eq!(by_name["io-fabric"].state, ComponentState::Ok);
    assert_eq!(by_name["sw"].state, ComponentState::PathShadow);
    assert_eq!(
        by_name["sw"].shadow_path.as_deref(),
        Some(shadow_dir.join("sw").to_string_lossy().as_ref())
    );
    assert_eq!(by_name["broken"].state, ComponentState::Error);
    assert_eq!(by_name["oversized"].state, ComponentState::Error);
    assert!(!by_name.contains_key("ignored"));

    let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
    let view_row = by_name["sw-artifact-cache"].clone().into_view_row(now);
    assert_eq!(view_row["key"], "component:sw-artifact-cache");
    assert_eq!(view_row["kind"], "component");
    assert_eq!(view_row["state"], "restart_pending");
    assert!(view_row.get("shadow_path").is_none());
}

#[test]
fn dev_override_error_row_emits_only_for_unreadable_or_malformed_leases() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let share_dir = home.join(".local/share/somewhere");
    fs::create_dir_all(&share_dir).unwrap();
    let dev_path = share_dir.join("dev-override.json");

    // Absent dev-override.json emits nothing.
    let rows = scan_components_with(&home, &OsString::new(), &BTreeMap::new());
    assert!(rows.is_empty());

    // Valid active and inactive dev-override.json emit nothing.
    for valid in [
        r#"{"schema_version":1,"active":false}"#,
        r#"{"schema_version":1,"active":true,"version":"dev-20261227T120000Z-fdf718e","commit":"fdf718e7","return_channel":"canary"}"#,
    ] {
        fs::write(&dev_path, valid).unwrap();
        let rows = scan_components_with(&home, &OsString::new(), &BTreeMap::new());
        assert!(rows.is_empty(), "unexpected rows for {valid}: {rows:?}");
    }

    // Malformed JSON emits component:dev-override with state Error and exact path.
    fs::write(&dev_path, "{broken").unwrap();
    let rows = scan_components_with(&home, &OsString::new(), &BTreeMap::new());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].component, "dev-override");
    assert_eq!(rows[0].state, ComponentState::Error);
    assert_eq!(
        rows[0].installed_path.as_deref(),
        Some(dev_path.display().to_string().as_str())
    );
    assert!(
        rows[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("dev-override.json"))
    );

    // Oversized file also emits component:dev-override error row.
    fs::write(&dev_path, " ".repeat(MAX_RECEIPT_BYTES + 1)).unwrap();
    let rows = scan_components_with(&home, &OsString::new(), &BTreeMap::new());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].component, "dev-override");
    assert_eq!(rows[0].state, ComponentState::Error);
    assert!(
        rows[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("exceeds"))
    );
}
