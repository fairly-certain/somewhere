//! Isolated root Linux role-marker component tests (ported from Go's `host_linux_test.go`).
//!
//! Runs only inside `tools/scripts/role-marker-test.sh`'s `FROM scratch` Docker container
//! when `SOMEWHERE_ROLE_COMPONENT_TEST=1`; returns early cleanly otherwise so normal
//! `cargo test` passes without root.
#![cfg(target_os = "linux")]
#![allow(
    clippy::disallowed_methods,
    reason = "isolated root container tests operate on real /etc/somewhere paths"
)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};

use rustix::fs::{FileType, Gid, Mode, OFlags, Uid, chown, mknodat, openat};

const MARKER_PATH: &str = "/etc/somewhere/role";
const MARKER_DIR: &str = "/etc/somewhere";

fn run_bin(bin: &str, expect_ok: bool, explicit_role: Option<&str>, args: &[&str]) -> String {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("HOME", "/tmp")
        .env("PATH", "/absent")
        .env("XDG_CONFIG_HOME", "/tmp/config");
    if let Some(role) = explicit_role {
        cmd.env("SOMEWHERE_ROLE", role);
    }
    let out = cmd.output().expect("spawn component binary");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.success(),
        expect_ok,
        "{bin} {args:?} returned {}: {combined}",
        out.status
    );
    combined
}

fn reset_marker_dir() {
    let _ = fs::remove_file(MARKER_DIR);
    let _ = fs::remove_dir_all(MARKER_DIR);
    let _ = fs::remove_dir_all("/etc/somewhere-original");
}

fn write_marker_file(contents: &str, mode: u32) {
    fs::create_dir_all(MARKER_DIR).expect("create /etc/somewhere");
    fs::set_permissions(MARKER_DIR, fs::Permissions::from_mode(0o755)).expect("chmod dir");
    fs::write(MARKER_PATH, contents).expect("write role marker");
    fs::set_permissions(MARKER_PATH, fs::Permissions::from_mode(mode)).expect("chmod marker");
}

fn verify_refusal_cases() {
    let cases = [
        "guest",
        "unknown",
        "redirected-file",
        "redirected-directory",
        "foreign-file",
        "writable-directory",
        "private-marker",
        "hardlink",
        "fifo",
    ];
    for case in cases {
        reset_marker_dir();
        write_marker_file("host\n", 0o644);
        match case {
            "guest" => write_marker_file("guest\n", 0o644),
            "unknown" => write_marker_file("unknown\n", 0o644),
            "redirected-file" => {
                fs::rename(MARKER_PATH, "/etc/somewhere/role-original").expect("rename role");
                symlink("role-original", MARKER_PATH).expect("symlink role");
            }
            "redirected-directory" => {
                fs::rename(MARKER_DIR, "/etc/somewhere-original").expect("rename dir");
                symlink("somewhere-original", MARKER_DIR).expect("symlink dir");
            }
            "foreign-file" => {
                chown(MARKER_PATH, Some(Uid::from_raw(1234)), None::<Gid>).expect("chown role");
            }
            "writable-directory" => {
                fs::set_permissions(MARKER_DIR, fs::Permissions::from_mode(0o777))
                    .expect("chmod 0777");
            }
            "private-marker" => {
                fs::set_permissions(MARKER_PATH, fs::Permissions::from_mode(0o600))
                    .expect("chmod 0600");
            }
            "hardlink" => {
                fs::hard_link(MARKER_PATH, "/etc/somewhere/role-linked").expect("hard link");
            }
            "fifo" => {
                fs::remove_file(MARKER_PATH).expect("remove regular role");
                let dir_fd = openat(
                    rustix::fs::CWD,
                    MARKER_DIR,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .expect("open marker dir");
                mknodat(
                    &dir_fd,
                    "role",
                    FileType::Fifo,
                    Mode::from_raw_mode(0o644),
                    0,
                )
                .expect("mkfifo role");
            }
            _ => unreachable!(),
        }

        let before = fs::symlink_metadata(MARKER_PATH).expect("lstat before");
        for apply in [false, true] {
            let args: &[&str] = if apply {
                &["internal", "host-role", "--apply"]
            } else {
                &["internal", "host-role"]
            };
            let _ = run_bin("/sw-machined", false, Some("host"), args);
            let _ = run_bin("/somewhere", false, Some("host"), args);
            if case == "fifo" {
                let _ = run_bin("/somewhere", false, None, args);
            }
        }
        let after = fs::symlink_metadata(MARKER_PATH).expect("lstat after");
        assert_eq!(before.ino(), after.ino(), "{case}: refusal replaced inode");
        assert_eq!(
            before.mode(),
            after.mode(),
            "{case}: refusal changed file mode"
        );
        if case != "fifo" {
            let expected = match case {
                "guest" => "guest\n",
                "unknown" => "unknown\n",
                _ => "host\n",
            };
            assert_eq!(
                fs::read_to_string(MARKER_PATH).expect("read after refusal"),
                expected,
                "{case}: refusal modified marker contents"
            );
        }
    }
}

fn verify_concurrent_publication() {
    reset_marker_dir();
    fs::create_dir_all(MARKER_DIR).expect("create /etc/somewhere");
    fs::set_permissions(MARKER_DIR, fs::Permissions::from_mode(0o755)).expect("chmod dir");

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let gate = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            gate.wait();
            run_bin(
                "/sw-machined",
                true,
                None,
                &["internal", "host-role", "--apply"],
            );
        }));
    }
    for handle in handles {
        handle.join().expect("concurrent publish thread");
    }

    let entries: Vec<String> = fs::read_dir(MARKER_DIR)
        .expect("read /etc/somewhere")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        entries,
        vec!["role".to_owned()],
        "concurrent publication left unexpected entries: {entries:?}"
    );
    assert_eq!(
        fs::read_to_string(MARKER_PATH).expect("read role"),
        "host\n"
    );
    assert_eq!(
        fs::symlink_metadata(MARKER_PATH)
            .expect("lstat role")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // Concurrent guest marker must never be overwritten.
    write_marker_file("guest\n", 0o644);
    let out = run_bin(
        "/sw-machined",
        false,
        Some("host"),
        &["internal", "host-role", "--apply"],
    );
    assert!(
        out.contains("guest or unknown"),
        "expected guest/unknown refusal, got: {out}"
    );
    assert_eq!(
        fs::read_to_string(MARKER_PATH).expect("read guest role"),
        "guest\n"
    );
}

#[test]
fn root_clean_linux_role_component_suite() {
    if std::env::var("SOMEWHERE_ROLE_COMPONENT_TEST").as_deref() != Ok("1") {
        return;
    }
    let scope = fs::read_to_string("/sw-role-component-test").expect("read component scope file");
    assert_eq!(scope, "isolated-role-component\n");
    assert!(
        rustix::process::geteuid().is_root(),
        "isolated role component test must run as root"
    );
    assert!(
        !Path::new(MARKER_PATH).exists(),
        "clean component image already contains {MARKER_PATH}"
    );

    // Dry-run does not create /etc/somewhere.
    let _ = run_bin("/somewhere", true, None, &["internal", "host-role"]);
    assert!(
        !Path::new(MARKER_DIR).exists(),
        "dry-run created {MARKER_DIR}"
    );

    // Apply installs /etc/somewhere/role as "host\n" mode 0644.
    let _ = run_bin(
        "/somewhere",
        true,
        None,
        &["internal", "host-role", "--apply"],
    );
    assert_eq!(
        fs::read_to_string(MARKER_PATH).expect("read role"),
        "host\n"
    );
    let before = fs::symlink_metadata(MARKER_PATH).expect("stat installed marker");
    assert_eq!(before.permissions().mode() & 0o777, 0o644);

    // Idempotent replay via sw-machined does not replace the existing valid host marker.
    let _ = run_bin(
        "/sw-machined",
        true,
        None,
        &["internal", "host-role", "--apply"],
    );
    let after = fs::symlink_metadata(MARKER_PATH).expect("stat replayed marker");
    assert_eq!(before.ino(), after.ino(), "replay replaced marker inode");
    assert_eq!(
        before.mtime(),
        after.mtime(),
        "replay modified marker mtime"
    );

    // Verify sw-machined release-info and somewhere doctor --help.
    let info_out = run_bin(
        "/sw-machined",
        true,
        None,
        &["host", "runtime", "release-info", "--output", "json"],
    );
    let descriptor: serde_json::Value =
        serde_json::from_str(&info_out).expect("parse release-info JSON");
    assert_eq!(descriptor["runtime"]["protocol"], 1);

    let doctor_help = run_bin("/somewhere", true, None, &["doctor", "--help"]);
    assert!(
        doctor_help.contains("version drift"),
        "doctor help missing version drift: {doctor_help}"
    );

    // Explicit host bootstrap must refuse to overwrite an existing guest marker.
    write_marker_file("guest\n", 0o644);
    let refused = run_bin(
        "/somewhere",
        false,
        Some("host"),
        &["internal", "host-role", "--apply"],
    );
    assert!(
        refused.contains("guest or unknown"),
        "unexpected refusal message: {refused}"
    );
    assert_eq!(
        fs::read_to_string(MARKER_PATH).expect("read guest role"),
        "guest\n"
    );

    verify_refusal_cases();
    verify_concurrent_publication();
}
