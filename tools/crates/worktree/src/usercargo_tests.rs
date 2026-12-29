//! Unit tests ported from `tools/internal/worktree/usercargo_test.go`.

use std::fs;
use std::path::Path;

use jiff::SignedDuration;

use crate::sccache::SCCACHE_CACHE_SIZE;
use crate::sccache_tests::sccache_fixture;
use crate::usercargo::{SccacheSetupRequest, sccache_status, setup_sccache, unset_sccache};
use crate::usercargo_plan::{
    SCCACHE_MARKER, SccacheSetting, decode_toml, line_diff, plan_sccache_setup, plan_sccache_unset,
    sccache_settings,
};
use crate::worktree_tests::fixed_now;

fn test_settings() -> Vec<SccacheSetting> {
    sccache_settings(Path::new("/home/u/.cache/somewhere/sccache"))
}

#[test]
fn sccache_setup_merges_and_unset_restores() {
    let settings = test_settings();
    for (name, old) in [
        ("no file", ""),
        (
            "other tables",
            "# my settings\n[net]\ngit-fetch-with-cli = true\n\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=native\"]\n",
        ),
        (
            "build and env headers",
            "[build]\njobs = 8 # mine\n\n[env]\nFOO = \"bar\"\n\n[alias]\nb = \"build\"\n",
        ),
        ("part set", "[build]\nrustc-wrapper = \"sccache\"\n"),
    ] {
        let (merged, changed) = plan_sccache_setup(old.as_bytes(), &settings).expect(name);
        assert!(changed, "{name}: expected changed");
        let merged_str = String::from_utf8(merged.clone()).expect("utf8");
        for line in old.split('\n') {
            assert!(
                merged_str.contains(line),
                "{name}: merge lost {line:?}:\n{merged_str}"
            );
        }
        let m = decode_toml(&merged).expect("decode");
        assert_eq!(
            m.get("build")
                .and_then(toml::Value::as_table)
                .and_then(|b| b.get("rustc-wrapper"))
                .and_then(toml::Value::as_str),
            Some("sccache")
        );
        let e = m
            .get("env")
            .and_then(toml::Value::as_table)
            .expect("env table");
        assert_eq!(
            e.get("SCCACHE_DIR").and_then(toml::Value::as_str),
            Some("/home/u/.cache/somewhere/sccache")
        );
        assert_eq!(
            e.get("SCCACHE_CACHE_SIZE").and_then(toml::Value::as_str),
            Some(SCCACHE_CACHE_SIZE)
        );
        assert_eq!(
            e.get("SCCACHE_IGNORE_SERVER_IO_ERROR")
                .and_then(toml::Value::as_str),
            Some("1")
        );

        let (again, changed) = plan_sccache_setup(&merged, &settings).expect("idempotent");
        assert!(!changed, "{name}: second setup changed");
        assert_eq!(again, merged);

        let (restored, changed) = plan_sccache_unset(&merged, &settings).expect("unset");
        assert!(changed, "{name}: unset did not change");
        assert_eq!(
            String::from_utf8_lossy(&restored),
            old,
            "{name}: unset mismatch"
        );
    }
}

#[test]
fn sccache_setup_refuses_unmergeable() {
    let settings = test_settings();
    for (old, why) in [
        (
            "[build]\nrustc-wrapper = \"/usr/bin/other\"\n",
            "[build] rustc-wrapper is /usr/bin/other, not \"sccache\"",
        ),
        (
            "[env]\nSCCACHE_DIR = \"/elsewhere\"\n",
            "[env] SCCACHE_DIR is /elsewhere",
        ),
        (
            "[env]\nSCCACHE_CACHE_SIZE = { value = \"40G\", force = true }\n",
            "SCCACHE_CACHE_SIZE is map",
        ),
        ("build.jobs = 4\n", "without a [build] header"),
        ("env = { FOO = \"1\" }\n", "without a [env] header"),
        ("[build\n", "not valid TOML"),
    ] {
        let err = plan_sccache_setup(old.as_bytes(), &settings).expect_err(old);
        assert!(
            err.to_string().contains(why),
            "{old:?}: got {err}, want {why:?}"
        );
    }
}

#[test]
fn sccache_unset_keeps_keys_added_since() {
    let settings = test_settings();
    let (merged, _) = plan_sccache_setup(b"", &settings).expect("setup");
    let merged_str = String::from_utf8(merged).expect("utf8");
    let edited = merged_str.replacen("SCCACHE_DIR", "RUST_LOG = \"info\"\nSCCACHE_DIR", 1);
    let (out, changed) = plan_sccache_unset(edited.as_bytes(), &settings).expect("unset");
    assert!(changed);
    assert_eq!(
        String::from_utf8_lossy(&out),
        "[env]\nRUST_LOG = \"info\"\n"
    );

    let forged = format!("[env]\nRUST_LOG = \"x\" {SCCACHE_MARKER}\n");
    assert!(plan_sccache_unset(forged.as_bytes(), &settings).is_err());
}

#[test]
fn line_diff_matches_changes() {
    let got = line_diff(b"a\nb\nc\n", b"a\nx\nc\nd\n");
    assert!(
        got == "-b\n+x\n+d\n" || got == "+x\n-b\n+d\n",
        "got {got:?}"
    );
}

#[test]
fn setup_sccache_on_host() {
    let (_f, have, env) = sccache_fixture();
    let home = env().cargo_home;
    let user = home.join("config.toml");
    fs::create_dir_all(&home).expect("mkdir cargo home");
    let old = "[net]\ngit-fetch-with-cli = true\n";
    fs::write(&user, old).expect("write user");
    let now = fixed_now();

    *have.lock().expect("lock") = String::new();
    let err = setup_sccache(
        &env(),
        &SccacheSetupRequest {
            dry_run: false,
            cargo_home: home.clone(),
            now,
        },
        &mut Vec::new(),
    )
    .expect_err("no sccache");
    assert!(err.to_string().contains("nothing was written"));

    *have.lock().expect("lock") = "0.19.0".to_owned();
    let mut out = Vec::new();
    setup_sccache(
        &env(),
        &SccacheSetupRequest {
            dry_run: true,
            cargo_home: home.clone(),
            now,
        },
        &mut out,
    )
    .expect("dry run");
    assert_eq!(fs::read_to_string(&user).expect("read"), old);
    assert!(
        String::from_utf8_lossy(&out)
            .contains(&format!("+rustc-wrapper = \"sccache\" {SCCACHE_MARKER}"))
    );

    let (line, ok) = sccache_status(&env(), &home).expect("status before");
    assert!(!ok);
    assert!(line.contains("not set up"));

    setup_sccache(
        &env(),
        &SccacheSetupRequest {
            dry_run: false,
            cargo_home: home.clone(),
            now,
        },
        &mut Vec::new(),
    )
    .expect("setup");
    let backup = home.join("config.toml.bak-20261117T090000Z");
    assert_eq!(fs::read_to_string(&backup).expect("backup"), old);

    let (_line, ok) = sccache_status(&env(), &home).expect("status after");
    assert!(ok);

    fs::write(home.join("config"), "").expect("legacy config");
    let later = now
        .checked_add(SignedDuration::from_secs(1))
        .expect("later");
    assert!(
        unset_sccache(
            &env(),
            &SccacheSetupRequest {
                dry_run: false,
                cargo_home: home.clone(),
                now: later,
            },
            &mut Vec::new(),
        )
        .is_err()
    );
    fs::remove_file(home.join("config")).expect("rm legacy");
    unset_sccache(
        &env(),
        &SccacheSetupRequest {
            dry_run: false,
            cargo_home: home,
            now: later,
        },
        &mut Vec::new(),
    )
    .expect("unset");
    assert_eq!(fs::read_to_string(&user).expect("restored"), old);
}

#[test]
fn sccache_setup_and_unset_are_byte_exact() {
    let settings = test_settings();
    for old in [
        "[net]\ngit-fetch-with-cli = true\n\n\n# two blank lines above\n[alias]\nb = \"build\"",
        "[alias]\r\nb = \"build\"\r\n\r\n\r\n[build]\r\njobs = 4\r\n",
        "[alias]\r\nb = \"build\"",
        "[build]\njobs = 4\n\n[env]",
        "\n\n",
        "[env]\nFOO = \"1\"\n\n\n",
    ] {
        let (merged, changed) = plan_sccache_setup(old.as_bytes(), &settings).expect(old);
        assert!(changed);
        let merged_str = String::from_utf8(merged.clone()).expect("utf8");
        if old.contains("\r\n") {
            assert_eq!(
                merged_str.matches('\n').count(),
                merged_str.matches("\r\n").count(),
                "mixed line endings for {old:?}:\n{merged_str:?}"
            );
        }
        let (again, changed) = plan_sccache_setup(&merged, &settings).expect("second setup");
        assert!(!changed);
        assert_eq!(again, merged);

        let (restored, changed) = plan_sccache_unset(&merged, &settings).expect("unset");
        assert!(changed);
        assert_eq!(
            String::from_utf8_lossy(&restored),
            old,
            "unset mismatch for {old:?}"
        );
    }
}

#[test]
fn user_configuration_file_cases() {
    let (_f, _have, env) = sccache_fixture();
    let home = env().cargo_home;
    let user = home.join("config.toml");
    fs::create_dir_all(&home).expect("mkdir");
    let now = fixed_now();
    let old = "[net]\ngit-fetch-with-cli = true\n\n\n";
    fs::write(&user, old).expect("write");
    let req = SccacheSetupRequest {
        dry_run: false,
        cargo_home: home.clone(),
        now,
    };
    setup_sccache(&env(), &req, &mut Vec::new()).expect("setup 1");
    setup_sccache(&env(), &req, &mut Vec::new()).expect("setup 2");
    unset_sccache(&env(), &req, &mut Vec::new()).expect("unset");
    let first = fs::read_to_string(home.join("config.toml.bak-20261117T090000Z")).expect("bak1");
    let second = fs::read_to_string(home.join("config.toml.bak-20261117T090000Z-2")).expect("bak2");
    assert_eq!(fs::read_to_string(&user).expect("user"), old);
    assert_eq!(first, old);
    assert!(second.contains(SCCACHE_MARKER));

    // Symlink: target changes, link stays.
    let dot_dir = tempfile::tempdir().expect("dot dir");
    let dot = dot_dir.path().join("dotfiles-cargo.toml");
    fs::write(&dot, old).expect("write dot");
    fs::remove_file(&user).expect("rm user");
    std::os::unix::fs::symlink(&dot, &user).expect("symlink");
    setup_sccache(&env(), &req, &mut Vec::new()).expect("setup via link");
    assert!(
        fs::symlink_metadata(&user)
            .expect("lstat")
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::read_to_string(&dot)
            .expect("dot")
            .contains("rustc-wrapper")
    );

    // Legacy config linked to config.toml is treated as the same file.
    std::os::unix::fs::symlink("config.toml", home.join("config")).expect("legacy symlink");
    unset_sccache(&env(), &req, &mut Vec::new()).expect("unset via link");
    assert_eq!(fs::read_to_string(&dot).expect("dot restored"), old);

    // Read-only file is refused, named, and unchanged.
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dot, fs::Permissions::from_mode(0o444)).expect("chmod");
    }
    let err = setup_sccache(&env(), &req, &mut Vec::new()).expect_err("read-only");
    assert!(err.to_string().contains("read-only"));
    assert!(err.to_string().contains(&dot.display().to_string()));
    assert_eq!(fs::read_to_string(&dot).expect("dot unchanged"), old);
}
