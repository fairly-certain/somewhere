//! Shared test helpers for consolidated `sw-extensions` integration test binaries.
#![allow(dead_code)]
#![allow(
    clippy::disallowed_methods,
    reason = "tests: shared test harness helpers"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sw_extensions::manifest;
use sw_extensions::upgrade::{BundleFetcher, FetchError, FetchRequest, FetchedBundle};
use sw_kernel::{
    CapabilityName, ContextId, EffectFuture, Intent, IntentKey, OperationId, Principal, Submitted,
};

/// Lowercase hex SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Send SIGKILL to process group `group` (ignoring PID 0/1).
pub(crate) fn kill_group(group: u32) {
    if group <= 1 {
        return;
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{group}")])
        .status();
}

/// Shell-quoted wrapper script invoking `self_exe` with `args`.
pub(crate) fn wrapper_script(self_exe: &Path, args: &[&str]) -> Vec<u8> {
    let joined = args
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    let script = if joined.is_empty() {
        format!("#!/bin/sh\nexec '{}'\n", self_exe.display())
    } else {
        format!("#!/bin/sh\nexec '{}' {joined}\n", self_exe.display())
    };
    script.into_bytes()
}

/// Shell-quoted wrapper script invoking the current test executable with `args`.
pub(crate) fn script_bytes(args: &[&str]) -> Vec<u8> {
    let self_exe = std::env::current_exe().expect("current_exe");
    wrapper_script(&self_exe, args)
}

/// Write an executable wrapper script at `path` invoking `self_exe` with `args`.
pub(crate) fn write_wrapper(path: &Path, self_exe: &Path, args: &[&str]) -> Vec<u8> {
    let bytes = wrapper_script(self_exe, args);
    std::fs::write(path, &bytes).expect("write wrapper");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod wrapper");
    bytes
}

/// Submit an intent and wait until its operation settles.
pub(crate) async fn submit_and_settle(
    daemon: &sw_core::Daemon,
    principal: Principal,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    let intent = Intent {
        principal,
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("cap"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    let op: OperationId = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit for {key} ({capability}): {other:?}"),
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

/// Shared ephemeral ed25519 signing keypair for bundle signature tests.
pub(crate) fn test_signing_key() -> &'static (tempfile::TempDir, PathBuf, String) {
    static KEY: OnceLock<(tempfile::TempDir, PathBuf, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let dir = tempfile::Builder::new()
            .prefix("sw-ext-key-")
            .tempdir_in("/tmp")
            .expect("key tempdir");
        let priv_key = dir.path().join("key");
        let out = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "ext-test-pub",
                "-f",
                priv_key.to_str().expect("utf8"),
            ])
            .output()
            .expect("ssh-keygen");
        assert!(out.status.success(), "ssh-keygen: {out:?}");
        let pub_key = std::fs::read_to_string(dir.path().join("key.pub")).expect("pub");
        (dir, priv_key, pub_key)
    })
}

/// Sign `fetched` with the shared test key if unsigned and trust that signer in `config_dir`.
pub(crate) fn sign_fetched_if_unsigned(config_dir: &Path, fetched: &mut FetchedBundle) {
    if fetched.bundle_sig.is_some() {
        return;
    }
    let (_, priv_key, pub_key) = test_signing_key();
    let signer = "test-publisher@example";
    let signers_path = sw_extensions::signature::signers_path(config_dir);
    let _ = std::fs::create_dir_all(config_dir);
    let line = format!(
        "{signer} namespaces=\"{}\" {pub_key}",
        sw_extensions::signature::NAMESPACE
    );
    let existing = std::fs::read_to_string(&signers_path).unwrap_or_default();
    if !existing.contains(pub_key.trim()) {
        let _ = std::fs::write(&signers_path, format!("{existing}{line}"));
    }
    let Ok(schemas) = serde_json::from_str::<BTreeMap<String, Value>>(&fetched.schemas_json) else {
        return;
    };
    let Ok(manifest) = manifest::Manifest::read(&fetched.manifest_json, &schemas) else {
        return;
    };
    let Ok(schemas_dig) = sw_extensions::signature::schemas_digest(&fetched.schemas_json) else {
        return;
    };
    let plat = manifest::platform();
    let Ok(stmt) = sw_extensions::signature::Statement {
        bundle: manifest.id(),
        version: &manifest.manifest.version,
        platform: &plat,
        manifest: manifest.digest.to_string(),
        schemas: schemas_dig,
        executable_sha256: &fetched.executable_sha256,
    }
    .text() else {
        return;
    };
    let work = tempfile::Builder::new()
        .prefix("sw-ext-sign-")
        .tempdir_in("/tmp")
        .expect("sign tmp");
    let stmt_path = work.path().join("stmt");
    std::fs::write(&stmt_path, stmt).expect("write stmt");
    let out = std::process::Command::new("ssh-keygen")
        .args([
            "-q",
            "-Y",
            "sign",
            "-f",
            priv_key.to_str().expect("utf8"),
            "-n",
            sw_extensions::signature::NAMESPACE,
            stmt_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("ssh-keygen sign");
    assert!(out.status.success(), "ssh-keygen sign: {out:?}");
    let sig = std::fs::read_to_string(work.path().join("stmt.sig")).expect("read sig");
    fetched.bundle_sig = Some(sig);
    fetched.signer = Some(signer.to_owned());
}

#[derive(Debug)]
struct AutoSignFetcher {
    config_dir: PathBuf,
    inner: Arc<dyn BundleFetcher>,
}

impl BundleFetcher for AutoSignFetcher {
    fn fetch<'a>(
        &'a self,
        request: &'a FetchRequest,
    ) -> EffectFuture<'a, Result<FetchedBundle, FetchError>> {
        let fut = self.inner.fetch(request);
        let cfg = self.config_dir.clone();
        Box::pin(async move {
            let mut res = fut.await?;
            sign_fetched_if_unsigned(&cfg, &mut res);
            Ok(res)
        })
    }
}

/// Wrap `inner` so fetched bundles without a signature are signed with [`test_signing_key`].
pub(crate) fn auto_sign_fetcher(
    config_dir: PathBuf,
    inner: Arc<dyn BundleFetcher>,
) -> Arc<dyn BundleFetcher> {
    Arc::new(AutoSignFetcher { config_dir, inner })
}
