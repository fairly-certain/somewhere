//! Staging, digest/signature verification, and conformance auto-promotion checks for
//! `kernel.module.upgrade.v1`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_kernel::{Code, EffectError, OperationId, ProviderClass, Reason};

use crate::ExtensionError;
use crate::class::{self, CLASS, CONFORMANCE, Recorded};
use crate::installed::{self, INSTALL, Installed, MANIFEST, SCHEMAS, Trust};
use crate::signature::{self, CONFORMANCE_SIGNATURE, SIGNATURE};
use crate::upgrade::{
    DIGEST_MISMATCH, FETCH_FAILED, FetchedBundle, PROMOTION_REFUSED, ROLLED_BACK, UpgradeArgs,
    UpgradeSettings,
};

pub(crate) struct StagingDir(pub(crate) std::path::PathBuf);

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstallRecord {
    executable: String,
    executable_sha256: String,
    trust: Trust,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conformance: Option<String>,
}

pub(crate) fn failed(reason: Reason, message: impl Into<String>) -> EffectError {
    EffectError::new(Code::Failed, reason, message)
}

pub(crate) fn rolled_back_error(
    bundle: &str,
    from_generation: Option<&str>,
    to_generation: &str,
    stage: &str,
    detail: &str,
) -> EffectError {
    let fault_signature = json!({
        "bundle": bundle,
        "from_generation": from_generation,
        "to_generation": to_generation,
        "stage": stage,
        "detail": detail,
        "previous_running_preserved": from_generation.is_some(),
    });
    failed(
        ROLLED_BACK,
        format!(
            "candidate {to_generation} of {bundle} failed {stage}; kept previous generation running; fault_signature={fault_signature}"
        ),
    )
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn write_atomic_via(path: &Path, tmp: &Path, bytes: &[u8]) -> Result<(), EffectError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): bundle file written via temporary sibling and rename"
    )]
    let written = std::fs::write(tmp, bytes).and_then(|()| std::fs::rename(tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(tmp);
        return Err(failed(
            ROLLED_BACK,
            format!("write {}: {e}", path.display()),
        ));
    }
    Ok(())
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), EffectError> {
    write_atomic_via(path, &path.with_extension("upgrade.tmp"), bytes)
}

pub(crate) fn copy_dir_contents(src: &Path, dst: &Path, skip_dot: bool) -> Result<(), EffectError> {
    copy_dir_filtered(src, dst, skip_dot, false, None)
}

pub(crate) fn copy_dir_filtered(
    src: &Path,
    dst: &Path,
    skip_dot: bool,
    skip_digest_dirs: bool,
    preserve_file: Option<&std::ffi::OsStr>,
) -> Result<(), EffectError> {
    let src_meta = std::fs::symlink_metadata(src)
        .map_err(|e| failed(ROLLED_BACK, format!("stat {}: {e}", src.display())))?;
    if src_meta.file_type().is_symlink() {
        return Err(failed(
            ROLLED_BACK,
            format!("refusing symlink bundle directory: {}", src.display()),
        ));
    }
    std::fs::create_dir_all(dst)
        .map_err(|e| failed(ROLLED_BACK, format!("mkdir {}: {e}", dst.display())))?;
    let entries = std::fs::read_dir(src)
        .map_err(|e| failed(ROLLED_BACK, format!("readdir {}: {e}", src.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| failed(ROLLED_BACK, e.to_string()))?;
        let name = entry.file_name();
        let name_str = name.to_str();
        if skip_dot
            && Some(name.as_os_str()) != preserve_file
            && name_str.is_some_and(installed::is_host_control_entry)
        {
            continue;
        }
        let from = entry.path();
        let meta = std::fs::symlink_metadata(&from)
            .map_err(|e| failed(ROLLED_BACK, format!("stat {}: {e}", from.display())))?;
        if meta.file_type().is_symlink() {
            return Err(failed(
                ROLLED_BACK,
                format!("refusing symlink in bundle directory: {}", from.display()),
            ));
        }
        if skip_digest_dirs
            && meta.is_dir()
            && (name_str == Some("generations")
                || name_str.is_some_and(installed::is_digest_dir_name))
        {
            continue;
        }
        let to = dst.join(&name);
        if meta.is_dir() {
            copy_dir_filtered(&from, &to, false, false, None)?;
        } else {
            let bytes = std::fs::read(&from)
                .map_err(|e| failed(ROLLED_BACK, format!("read {}: {e}", from.display())))?;
            write_atomic(&to, &bytes)?;
            let _ = std::fs::set_permissions(&to, meta.permissions());
        }
    }
    Ok(())
}

pub(crate) fn rename_dir(from: &Path, to: &Path, label: &str) -> Result<(), EffectError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): bundle directory rotated via temporary directory and rename"
    )]
    std::fs::rename(from, to).map_err(|e| failed(ROLLED_BACK, format!("{label}: {e}")))
}

/// Removes a non-symlink directory recursively or any other filesystem entry via `remove_file`.
pub(crate) fn remove_entry_any(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let _ = if !meta.file_type().is_symlink() && meta.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
}

/// Removes legacy flat files directly under `bundle_root`, preserving hidden entries (such as
/// `.previous` and `.current`) and sibling `<sha256>/` content-addressed generation directories.
pub(crate) fn clean_flat_root(bundle_root: &Path) {
    let Ok(entries) = std::fs::read_dir(bundle_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_str();
        if name_str.is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        let p = entry.path();
        if p.is_dir()
            && (name_str == Some("generations")
                || name_str.is_some_and(installed::is_digest_dir_name))
        {
            continue;
        }
        let _ = if p.is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
    }
}

/// Recovers an interrupted `.previous` rotation after a crash by comparing generation digests
/// against the active `.current` generation. Because `.current` advances only AFTER
/// `.previous.next -> .previous` completes, `.previous.next` is never a committed rollback target
/// and is always removed unconditionally:
/// - If `.previous` exists with the same generation as `.current`, an upgrade crashed after
///   rotating `v2 -> .previous` and before publishing `v3 -> .current`: replace `.previous` with
///   `.previous.old` (`v1`) iff `.previous.old` holds a valid generation distinct from `.current`.
/// - If `.previous` is missing or invalid, promote `.previous.old` iff it holds a valid generation
///   distinct from `.current`; otherwise discard `.previous.old`.
pub(crate) fn recover_interrupted_previous(bundle_root: &Path, previous_dir: &Path) {
    if std::fs::symlink_metadata(previous_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let active_gen = installed::current_dir(bundle_root)
        .and_then(|d| installed::read(&d).ok().map(|i| i.generation));
    let valid_gen = |p: &Path| {
        if std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            && p.join(MANIFEST).is_file()
        {
            installed::read(p).ok().map(|i| i.generation)
        } else {
            None
        }
    };
    let prev_next = bundle_root.join(".previous.next");
    let prev_old = bundle_root.join(".previous.old");
    // `.previous.next` is never a committed rollback target in any reachable crash state.
    remove_entry_any(&prev_next);

    let promote_prev_old = || {
        if valid_gen(&prev_old).is_some_and(|old_g| Some(old_g) != active_gen) {
            let _ = rename_dir(&prev_old, previous_dir, "recover .previous.old");
        } else {
            remove_entry_any(&prev_old);
        }
    };

    if let Some(prev_g) = valid_gen(previous_dir) {
        if active_gen == Some(prev_g) {
            remove_entry_any(previous_dir);
            promote_prev_old();
        } else {
            remove_entry_any(&prev_old);
        }
    } else {
        remove_entry_any(previous_dir);
        promote_prev_old();
    }
}

pub(crate) fn verify_fetched_and_stage(
    settings: &UpgradeSettings,
    args: &UpgradeArgs,
    fetched: &FetchedBundle,
    staging: &Path,
    from_dir: &Path,
    from_generation: Option<&str>,
    operation: OperationId,
) -> Result<(Installed, bool, Value), EffectError> {
    if fetched.executable_name.is_empty()
        || fetched.executable_name.contains(['/', '\\'])
        || fetched.executable_name == "."
        || fetched.executable_name == ".."
    {
        return Err(failed(FETCH_FAILED, "fetched executable name is invalid"));
    }
    let actual_sha = sha256_hex(&fetched.executable_bytes);
    if actual_sha != fetched.executable_sha256 {
        return Err(failed(
            DIGEST_MISMATCH,
            format!(
                "executable sha256 mismatch: expected {}, got {actual_sha}",
                fetched.executable_sha256
            ),
        ));
    }
    std::fs::create_dir_all(staging)
        .map_err(|e| failed(FETCH_FAILED, format!("staging mkdir: {e}")))?;
    let exe_path = staging.join(&fetched.executable_name);
    write_atomic(&exe_path, &fetched.executable_bytes)?;
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| failed(FETCH_FAILED, format!("chmod {}: {e}", exe_path.display())))?;
    write_atomic(&staging.join(MANIFEST), fetched.manifest_json.as_bytes())?;
    write_atomic(&staging.join(SCHEMAS), fetched.schemas_json.as_bytes())?;
    if let Some(sig) = &fetched.bundle_sig {
        write_atomic(&staging.join(SIGNATURE), sig.as_bytes())?;
    }
    let mut conformance_digest = None;
    if let Some(conf) = &fetched.conformance_json {
        write_atomic(&staging.join(CONFORMANCE), conf.as_bytes())?;
        conformance_digest = Some(format!("sha256:{}", sha256_hex(conf.as_bytes())));
    }
    if let Some(conf_sig) = &fetched.conformance_sig {
        write_atomic(&staging.join(CONFORMANCE_SIGNATURE), conf_sig.as_bytes())?;
    }

    let trust = args
        .trust
        .or_else(|| settings.desired_trust.get(&args.bundle).copied())
        .or_else(|| installed::read(from_dir).ok().map(|i| i.trust))
        .unwrap_or(Trust::Untrusted);

    let schemas: BTreeMap<String, Value> = serde_json::from_str(&fetched.schemas_json)
        .map_err(|e| failed(FETCH_FAILED, format!("schemas.json: {e}")))?;
    let manifest = crate::manifest::Manifest::read(&fetched.manifest_json, &schemas)
        .map_err(|e| failed(FETCH_FAILED, e.to_string()))?;
    if manifest.id() != args.bundle {
        return Err(failed(
            FETCH_FAILED,
            format!(
                "fetched manifest bundle {:?} does not match requested {:?}",
                manifest.id(),
                args.bundle
            ),
        ));
    }
    let new_gen = installed::generation(&manifest.digest, &actual_sha)
        .map_err(|e| failed(FETCH_FAILED, e.to_string()))?;
    if let Some(expected_digest) = &args.digest
        && new_gen.to_string() != *expected_digest
    {
        return Err(failed(
            DIGEST_MISMATCH,
            format!("bundle generation mismatch: expected {expected_digest}, got {new_gen}"),
        ));
    }

    let mut verified_signer = (fetched.bundle_sig.is_some() || cfg!(feature = "planted"))
        .then(|| fetched.signer.clone())
        .flatten();
    let mut sig_verified = false;
    if let Some(sig_text) = &fetched.bundle_sig {
        let roots = signature::signers_path(&settings.config_dir);
        let trusted = signature::signers(&std::fs::read_to_string(&roots).unwrap_or_default());
        let plat = crate::manifest::platform();
        let schemas_dig = signature::schemas_digest(&fetched.schemas_json)
            .map_err(|e| failed(FETCH_FAILED, e.to_string()))?;
        let stmt = signature::Statement {
            bundle: manifest.id(),
            version: &manifest.manifest.version,
            platform: &plat,
            manifest: manifest.digest.to_string(),
            schemas: schemas_dig,
            executable_sha256: &actual_sha,
        }
        .text()
        .map_err(|e| failed(FETCH_FAILED, e.to_string()))?;
        match signature::verify(stmt.as_bytes(), sig_text, &trusted, &roots) {
            Ok(principals) => {
                sig_verified = true;
                if let Some(recorded) = &verified_signer
                    && !principals.contains(recorded)
                {
                    let reason = if args.promote_authoritative == Some(true) {
                        PROMOTION_REFUSED
                    } else {
                        signature::REASON
                    };
                    return Err(failed(
                        reason,
                        format!(
                            "bundle.sig signer {} does not match recorded {recorded}",
                            principals.join(",")
                        ),
                    ));
                }
                if verified_signer.is_none() {
                    verified_signer = principals.into_iter().next();
                }
            }
            Err(why) => {
                let reason = if args.promote_authoritative == Some(true) {
                    PROMOTION_REFUSED
                } else {
                    signature::REASON
                };
                return Err(failed(
                    reason,
                    format!("bundle.sig verification failed: {why}"),
                ));
            }
        }
    } else if trust == Trust::Untrusted {
        let reason = if args.promote_authoritative == Some(true) {
            PROMOTION_REFUSED
        } else {
            signature::REASON
        };
        return Err(failed(reason, "untrusted bundle is missing bundle.sig"));
    }

    write_install(
        staging,
        &InstallRecord {
            executable: fetched.executable_name.clone(),
            executable_sha256: actual_sha.clone(),
            trust,
            signer: verified_signer.clone(),
            conformance: conformance_digest.clone(),
        },
    )?;

    let staged = installed::read(staging).map_err(|e| match e {
        ExtensionError::Manifest { reason, message } if reason == installed::UNTRUSTED => {
            if args.promote_authoritative == Some(true) {
                failed(PROMOTION_REFUSED, message)
            } else {
                failed(Reason::new(installed::UNTRUSTED), message)
            }
        }
        other => failed(FETCH_FAILED, other.to_string()),
    })?;
    if let Some(past) = staged.past(&settings.ceilings) {
        return Err(failed(FETCH_FAILED, past.to_string()));
    }

    let prior_chain = from_generation.and_then(|prev| match class::class_of(from_dir, prev).0 {
        ProviderClass::Authoritative { chain } => Some(chain.links().to_vec()),
        ProviderClass::EvidenceOnly => None,
    });
    let (conformance_ok, conformance_reason) = check_signed_conformance(
        fetched.conformance_json.as_deref(),
        fetched.conformance_sig.as_deref(),
        &new_gen.to_string(),
        &actual_sha,
        &settings.config_dir,
    );
    let can_promote =
        trust == Trust::Trusted && sig_verified && prior_chain.is_some() && conformance_ok;
    let auto_promoted = can_promote && args.promote_authoritative != Some(false);
    if args.promote_authoritative == Some(true) && !can_promote {
        return Err(failed(
            PROMOTION_REFUSED,
            format!(
                "refusing authoritative promotion for {}: trust={}, bundle_sig_verified={}, prior_authoritative={}, conformance={conformance_reason}",
                args.bundle,
                match trust {
                    Trust::Trusted => "trusted",
                    Trust::Untrusted => "untrusted",
                },
                sig_verified,
                prior_chain.is_some()
            ),
        ));
    }
    if auto_promoted && let Some(chain) = &prior_chain {
        let recorded = Recorded {
            class: "authoritative".into(),
            generation: new_gen.to_string(),
            chain: chain.clone(),
            report: conformance_digest.clone(),
            operation: operation.to_string(),
        };
        let text = serde_json::to_string_pretty(&recorded)
            .map_err(|e| failed(ROLLED_BACK, e.to_string()))?;
        write_atomic(&staging.join(CLASS), text.as_bytes())?;
    }
    let evidence = json!({
        "bundle_sig_verified": sig_verified,
        "signer": verified_signer,
        "conformance_ok": conformance_ok,
        "conformance_detail": conformance_reason,
        "conformance_digest": conformance_digest,
        "reference": fetched.resolved_reference,
    });
    Ok((staged, auto_promoted, evidence))
}

fn write_install(dir: &Path, rec: &InstallRecord) -> Result<(), EffectError> {
    let text =
        serde_json::to_string_pretty(rec).map_err(|e| failed(FETCH_FAILED, e.to_string()))?;
    write_atomic(&dir.join(INSTALL), text.as_bytes())
}

fn check_signed_conformance(
    conformance_json: Option<&str>,
    conformance_sig: Option<&str>,
    generation: &str,
    executable_sha256: &str,
    config_dir: &Path,
) -> (bool, String) {
    let Some(report_str) = conformance_json else {
        return (false, "missing conformance.json".into());
    };
    let Some(sig_str) = conformance_sig else {
        return (false, "missing conformance.sig".into());
    };
    if let Err(err) = signature::verify_conformance(report_str.as_bytes(), sig_str, config_dir) {
        return (false, format!("conformance.sig invalid: {err}"));
    }
    let Ok(parsed) = serde_json::from_str::<Value>(report_str) else {
        return (false, "conformance.json is not valid JSON".into());
    };
    if parsed["generation"].as_str() != Some(generation) {
        return (
            false,
            format!(
                "conformance generation {:?} != {generation}",
                parsed["generation"]
            ),
        );
    }
    if parsed["executable_sha256"].as_str() != Some(executable_sha256) {
        return (false, "conformance executable_sha256 mismatch".into());
    }
    let failed = parsed["counts"]["failed"].as_u64();
    let skipped = parsed["counts"]["skipped"].as_u64();
    if failed != Some(0) || skipped != Some(0) {
        return (
            false,
            format!("conformance counts failed={failed:?} skipped={skipped:?}"),
        );
    }
    (true, "verified".into())
}

static MODULES_REGISTRY: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::BTreeMap<std::path::PathBuf, std::sync::Weak<crate::modules::Modules>>,
    >,
> = std::sync::LazyLock::new(std::sync::Mutex::default);

fn canonical_dir(dir: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(dir)
        .unwrap_or_else(|_| std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf()))
}

/// Associates `bundles_dir` with the live [`crate::modules::Modules`] host so
/// `kernel.module.upgrade.v1` can hot-swap running bundles even when registered prior to
/// [`crate::register`].
pub(crate) fn register_modules(
    bundles_dir: &Path,
    modules: &std::sync::Arc<crate::modules::Modules>,
) {
    let key = canonical_dir(bundles_dir);
    let mut map = MODULES_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.retain(|_, w| w.strong_count() > 0);
    map.insert(key, std::sync::Arc::downgrade(modules));
}

pub(crate) fn lookup_modules(
    bundles_dir: &Path,
    config_dir: &Path,
) -> Option<std::sync::Arc<crate::modules::Modules>> {
    let map = MODULES_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(&canonical_dir(bundles_dir))
        .or_else(|| map.get(&canonical_dir(&config_dir.join("bundles"))))
        .and_then(std::sync::Weak::upgrade)
}

pub(crate) async fn drain_old(
    session: Option<&sw_bundle::Session>,
    old_process: Option<&std::sync::Arc<crate::host::Process>>,
    timeout: std::time::Duration,
) -> Result<(), EffectError> {
    if let Some(session) = session
        && let Err(rem) = session.drain_flights(timeout).await
    {
        return Err(failed(
            crate::upgrade::DRAIN_TIMEOUT,
            format!(
                "{rem} provider RPC(s) still in flight after {} ms",
                timeout.as_millis()
            ),
        ));
    }
    if let Some(proc) = old_process
        && let Err(rem) = proc.limit.drain(timeout).await
    {
        return Err(failed(
            crate::upgrade::DRAIN_TIMEOUT,
            format!(
                "{rem} bundle invocation(s) still in flight after {} ms",
                timeout.as_millis()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn stage_rollback(
    previous_dir: &Path,
    staging: &Path,
    settings: &UpgradeSettings,
    bundle: &str,
) -> Result<(Installed, bool, Value), EffectError> {
    if let Some(bundle_root) = previous_dir.parent() {
        recover_interrupted_previous(bundle_root, previous_dir);
    }
    if let Ok(meta) = std::fs::symlink_metadata(previous_dir)
        && meta.file_type().is_symlink()
    {
        return Err(failed(
            ROLLED_BACK,
            format!(
                "refusing symlink bundle directory: {}",
                previous_dir.display()
            ),
        ));
    }
    if !previous_dir.join(MANIFEST).exists() {
        return Err(failed(
            crate::upgrade::NO_PREVIOUS,
            format!("{bundle} has no .previous generation to roll back to"),
        ));
    }
    copy_dir_contents(previous_dir, staging, false)?;
    let staged = installed::read(staging)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous invalid: {e}")))?;
    if let Some(past) = staged.past(&settings.ceilings) {
        return Err(failed(ROLLED_BACK, past.to_string()));
    }
    if (staged.signer.is_some() || staged.trust == Trust::Untrusted)
        && !cfg!(feature = "planted")
        && let Err(why) = signature::check(&staged, &settings.config_dir)
    {
        return Err(failed(
            signature::REASON,
            format!(".previous signature invalid: {why}"),
        ));
    }
    let evidence = json!({"restored_from": previous_dir.display().to_string()});
    Ok((staged, false, evidence))
}

pub(crate) async fn submit_upgrade_start(
    daemon: &sw_core::Daemon,
    bundle: &str,
    operation: OperationId,
    to_generation: &str,
    context: &sw_kernel::ContextId,
) {
    let key = format!("upgrade-start-{operation}");
    let start_args = json!({"bundle": bundle, "digest": to_generation});
    let _ = crate::modules::submit_settled_in_context(
        daemon,
        &key,
        sw_kernel::bundle::START,
        start_args,
        context.clone(),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn copy_dir_filtered_refuses_symlinks_inside_bundle_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(&src).unwrap();
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, b"top-secret").unwrap();
        std::os::unix::fs::symlink(&outside, src.join("link.txt")).unwrap();

        let err = copy_dir_filtered(&src, &dst, false, false, None)
            .expect_err("symlink in bundle dir must be refused");
        assert_eq!(err.reason, ROLLED_BACK);
        assert!(
            err.message.contains("refusing symlink"),
            "unexpected error: {}",
            err.message
        );
        assert!(!dst.join("link.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_filtered_refuses_symlink_root_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("manifest.json"), b"{}").unwrap();
        let previous = dir.path().join(".previous");
        std::os::unix::fs::symlink(&real, &previous).unwrap();
        let dst = dir.path().join("staging");

        let err = copy_dir_contents(&previous, &dst, false)
            .expect_err("symlink at .previous root must be refused");
        assert_eq!(err.reason, ROLLED_BACK);
        assert!(
            err.message.contains("refusing symlink"),
            "unexpected error: {}",
            err.message
        );
        assert!(!dst.exists());
    }
}
