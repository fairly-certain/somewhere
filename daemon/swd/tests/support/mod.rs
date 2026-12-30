//! Shared test helpers for consolidated `swd` integration test binaries.
#![allow(dead_code)]
#![allow(
    clippy::disallowed_methods,
    reason = "tests: shared test harness helpers"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use sw_extensions::installed;
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{Intent, OperationId, Submitted};
use swd::serve::{CompositionOptions, Paths};

/// Offline composition defaults with background network/proxy/auto-enrol loops disabled.
pub(crate) const fn offline() -> CompositionOptions {
    CompositionOptions::offline()
}

/// Create `config/` and `state/` under `home` and return standard test [`Paths`].
pub(crate) fn make_paths(home: &Path) -> Paths {
    let config_dir = home.join("config");
    let state_dir = home.join("state");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    Paths {
        home: home.to_path_buf(),
        config: config_dir.join("config.toml"),
        state: state_dir.clone(),
        store: state_dir.join("swd.db"),
        socket: state_dir.join("sw-api.sock"),
        control: None,
    }
}

/// Lowercase hex SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Send SIGKILL to process group `pid` (ignoring PID 0/1).
pub(crate) fn kill_group(pid: u32) {
    if pid <= 1 {
        return;
    }
    let _ = Command::new("kill")
        .args(["-9", "--", &format!("-{pid}")])
        .status();
}

/// Permissive allow-all test policy keyed by `evaluator_tag`.
pub(crate) fn allow_all_policy(evaluator_tag: &str) -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(&json!({"evaluator": evaluator_tag}).to_string())
            .expect("digest"),
    }
}

/// Write a trusted bundle executable and `install.json` into `dir` (manifest must already exist).
pub(crate) fn install_trusted_bundle(
    dir: &Path,
    exe_name: &str,
    script: &[u8],
) -> (String, PathBuf) {
    let executable = dir.join(exe_name);
    std::fs::write(&executable, script).expect("write executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let exec_sha = sha256_hex(script);
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": exe_name,
            "executable_sha256": exec_sha,
            "trust": "trusted",
        })
        .to_string(),
    )
    .expect("install.json");
    (exec_sha, dir.to_path_buf())
}

/// Submit `intent` and wait until its operation reaches a settled state.
pub(crate) async fn submit_and_settle(
    daemon: &sw_core::Daemon,
    intent: Intent,
) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    let op: OperationId = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit: {other:?}"),
    };
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op).await.expect("operation")
            && read.record.settled()
        {
            return read;
        }
        changes.changed().await.expect("feed open");
    }
}
