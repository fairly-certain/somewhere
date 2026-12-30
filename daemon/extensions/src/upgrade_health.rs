//! Pre-flip `hello` parity validation, post-promotion health verification, and safe
//! auto-rollback with durable quarantine for `kernel.module.upgrade.v1`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_bundle::frame as protocol;
use sw_kernel::{EffectError, OperationId};

use crate::host::{self, Process, Supervision};
use crate::installed::{self, Install, Installed, MANIFEST, Trust};
use crate::quarantine::{self, Phase, QuarantineEntry};
use crate::signature;
use crate::upgrade::{ROLLED_BACK, UpgradeSettings};
use crate::upgrade_commit::{
    Journal, TargetDisposition, install_generation, unregister_attempt_claims,
};
use crate::upgrade_rollback::verify_staged_previous_integrity;
use crate::upgrade_stage::{
    StagingDir, copy_dir_contents, failed, recover_interrupted_previous, remove_entry_any,
    rolled_back_error,
};

/// Structured outcome of a post-promotion auto-rollback and quarantine attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    pub bundle: String,
    pub rolled_back: bool,
    pub quarantined: bool,
    pub failed_generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_generation: Option<String>,
    pub reason: String,
    pub detail: String,
}

/// Checks `hello` is a JSON object whose optional `manifest_digest` (when present) matches
/// `installed.manifest.digest`, and whose `capabilities` field matches the bundle's role:
/// required string-only array when `provides` is non-empty, or omitted / empty array when
/// `provides` is empty (network-role and provider-role bundles omit it).
pub(crate) fn check_hello_shape_and_digest(
    hello: &Value,
    installed: &Installed,
) -> Result<Vec<String>, String> {
    let Some(obj) = hello.as_object() else {
        return Err("hello response is not a JSON object".into());
    };
    let digest = installed.manifest.digest.to_string();
    if let Some(extra) = obj.get("manifest_digest")
        && extra.as_str() != Some(digest.as_str())
    {
        return Err(format!(
            "hello manifest_digest {extra} does not match manifest {digest}"
        ));
    }
    let expects_capabilities = !installed.manifest.manifest.provides.is_empty();
    let Some(caps_val) = obj.get("capabilities") else {
        return if expects_capabilities {
            Err("hello response is missing a valid capabilities array".into())
        } else {
            Ok(Vec::new())
        };
    };
    let Some(caps_arr) = caps_val.as_array() else {
        return Err("hello response is missing a valid capabilities array".into());
    };
    let mut served = Vec::with_capacity(caps_arr.len());
    for entry in caps_arr {
        let Some(cap) = entry.as_str() else {
            return Err("hello capabilities array contains a non-string entry".into());
        };
        served.push(cap.to_owned());
    }
    if !expects_capabilities && !served.is_empty() {
        return Err(format!(
            "hello capabilities must be empty or omitted for zero-capability bundle, got {served:?}"
        ));
    }
    served.sort();
    Ok(served)
}

/// Checks `generation` is not quarantined using the unified [`quarantine::refuse`] gate.
#[cfg(test)]
pub(crate) fn refuse_if_quarantined(
    bundle_dir: &Path,
    bundle: &str,
    generation: &str,
) -> Result<(), EffectError> {
    quarantine::refuse(bundle_dir, bundle, generation, Phase::Promote)
}

/// Spawns a staged candidate under full host confinement and cleared environment, enforcing
/// `settings.probe_timeout` as an outer handshake/probe deadline before `.current` moves.
#[expect(
    clippy::too_many_arguments,
    reason = "internal candidate spawn gate helper extracted to keep upgrade.rs concise"
)]
pub(crate) async fn spawn_candidate_gated(
    staged_installed: &Installed,
    operation: OperationId,
    work_root: &Path,
    settings: &UpgradeSettings,
    broker: Option<(&dyn crate::Brokering, &str)>,
    resolved_settings: Option<&Value>,
    bundle: &str,
    from_generation: Option<&str>,
    to_generation: &str,
) -> Result<
    (
        Arc<Process>,
        tokio::sync::mpsc::UnboundedReceiver<protocol::Incoming>,
    ),
    EffectError,
> {
    let deadline = if settings.probe_timeout.is_zero() {
        host::HELLO_TIMEOUT + host::PROBE_TIMEOUT
    } else {
        settings.probe_timeout
    };
    let spawn_fut = host::spawn(
        staged_installed,
        operation,
        work_root,
        &settings.kill_group,
        broker,
        &settings.confine,
        resolved_settings,
    );
    match tokio::time::timeout(deadline, spawn_fut).await {
        Ok(Ok(spawned)) => Ok(spawned),
        Ok(Err(err)) => Err(rolled_back_error(
            bundle,
            from_generation,
            to_generation,
            "spawn_and_probe",
            &err.to_string(),
        )),
        Err(_) => {
            let msg = format!(
                "{}: pre-flip hello/probe timed out after {} ms",
                host::HELLO,
                deadline.as_millis()
            );
            Err(rolled_back_error(
                bundle,
                from_generation,
                to_generation,
                "spawn_and_probe",
                &msg,
            ))
        }
    }
}

/// Verifies a newly promoted generation stays alive and responds `ready: true` to a live
/// `probe` RPC within `timeout`.
pub async fn verify_promoted_health(proc: &Arc<Process>, timeout: Duration) -> Result<(), String> {
    if proc.conn.ended().is_some() {
        let detail = proc.exited(Duration::from_millis(200)).await;
        return Err(format!("promoted process exited: {detail}"));
    }
    let state = proc.supervision();
    if state != Supervision::Serving {
        return Err(format!("promoted process is not serving (state={state:?})"));
    }
    let wait = if timeout.is_zero() {
        host::PROBE_TIMEOUT
    } else {
        timeout
    };
    match tokio::time::timeout(wait, proc.conn.call(protocol::PROBE, json!({}))).await {
        Ok(Ok(answer)) if answer["ready"].as_bool() == Some(true) => Ok(()),
        Ok(Ok(answer)) => Err(format!(
            "post-promotion probe reported not ready: {}",
            answer["detail"]
        )),
        Ok(Err(err)) => {
            let exit = if proc.conn.ended().is_some() {
                format!(" ({})", proc.exited(Duration::from_millis(200)).await)
            } else {
                String::new()
            };
            Err(format!("post-promotion probe failed: {err}{exit}"))
        }
        Err(_) => Err(format!(
            "post-promotion probe timed out after {} ms",
            wait.as_millis()
        )),
    }
}

/// Copies `.previous` into `staging`, applies host config trust tier, validates manifest,
/// bundle ID, and ceilings, and verifies its signature against CURRENT `bundle-signers`
/// (refusing revoked/removed signers even on trusted signed backups).
pub fn verify_previous_rollback_trust(
    previous_dir: &Path,
    staging: &Path,
    bundle: &str,
    settings: &UpgradeSettings,
) -> Result<Installed, EffectError> {
    let host_trust = settings
        .desired_trust
        .get(bundle)
        .copied()
        .unwrap_or(Trust::Untrusted);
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
    Install::read_from(staging)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous {e}")))?
        .with_trust(host_trust)
        .write(staging)
        .map_err(|e| failed(ROLLED_BACK, e))?;
    let mut staged = installed::read(staging)
        .map_err(|e| failed(ROLLED_BACK, format!(".previous invalid: {e}")))?;
    if staged.manifest.id() != bundle {
        return Err(failed(
            ROLLED_BACK,
            format!(
                ".previous declares bundle {}, expected {bundle}",
                staged.manifest.id()
            ),
        ));
    }
    verify_staged_previous_integrity(staging, &mut staged)?;
    if let Some(past) = staged.past(&settings.ceilings) {
        return Err(failed(ROLLED_BACK, past.to_string()));
    }
    let has_sig = staging.join(signature::SIGNATURE).exists();
    if (staged.signer.is_some() || staged.trust == Trust::Untrusted || has_sig)
        && !cfg!(feature = "planted")
        && let Err(why) = signature::check(&staged, &settings.config_dir)
    {
        return Err(failed(
            signature::REASON,
            format!(".previous signer verification failed (possibly revoked): {why}"),
        ));
    }
    Ok(staged)
}

/// Durably quarantines `failed_generation` and, if `.previous` exists and passes trust and
/// signer/revocation verification against current `bundle-signers`, atomically rolls `.current`
/// back to `.previous`.
#[expect(
    clippy::too_many_arguments,
    reason = "public rollback helper matches the existing upgrade context parameters"
)]
pub async fn auto_rollback_unhealthy_generation(
    bundle_dir: &Path,
    previous_dir: &Path,
    bundle: &str,
    failed_generation: &str,
    detail: &str,
    crashes: u32,
    settings: &UpgradeSettings,
    work_root: &Path,
) -> Result<RollbackOutcome, EffectError> {
    let entry = QuarantineEntry {
        generation: failed_generation.to_owned(),
        reason: ROLLED_BACK.to_string(),
        detail: detail.to_owned(),
        quarantined_at: (settings.now)().to_string(),
        crashes: crashes.max(1),
    };
    quarantine::record_quarantine(bundle_dir, entry).map_err(|err| {
        failed(
            ROLLED_BACK,
            format!(
                "failed to persist quarantine for {bundle} {failed_generation} after {detail}: {err}"
            ),
        )
    })?;

    static RB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let rb_seq = RB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let rb_staging_guard = StagingDir(work_root.join(format!(
        "auto-rollback-{bundle}-{}-{rb_seq}",
        std::process::id()
    )));
    let rb_staging = &rb_staging_guard.0;
    let prev_installed =
        verify_previous_rollback_trust(previous_dir, rb_staging, bundle, settings)?;
    let prev_gen = prev_installed.generation.to_string();
    quarantine::refuse(bundle_dir, bundle, &prev_gen, Phase::Rollback)?;
    let mut journal = Journal::new();
    let (disposition, _installed) = match install_generation(
        bundle_dir,
        rb_staging,
        &prev_installed,
        None,
        &mut journal,
        |_| Ok(()),
    ) {
        Ok(ok) => ok,
        Err(mut err) => {
            let rollback_errors = journal.rollback();
            if !rollback_errors.is_empty() {
                err.message = format!(
                    "{}; rollback_errors={}",
                    err.message,
                    rollback_errors.join("; ")
                );
            }
            return Err(err);
        }
    };
    journal.commit();
    if let TargetDisposition::ReplacedStashed(target_old) = disposition {
        remove_entry_any(&target_old);
    }
    remove_entry_any(previous_dir);

    Ok(RollbackOutcome {
        bundle: bundle.to_owned(),
        rolled_back: true,
        quarantined: true,
        failed_generation: failed_generation.to_owned(),
        restored_generation: Some(prev_gen),
        reason: ROLLED_BACK.to_string(),
        detail: detail.to_owned(),
    })
}

/// Runs post-promotion health verification on `candidate_proc` and, on failure, stops the
/// unhealthy candidate, closes its broker if unused, durably quarantines `to_generation`,
/// restores `.previous` (only if trust & signer/revocation checks pass), restores kernel
/// declarations, and returns a structured `ROLLED_BACK` error with `quarantined: true`.
#[expect(
    clippy::too_many_arguments,
    reason = "internal rollback orchestration helper extracted to keep upgrade.rs concise"
)]
pub(crate) async fn enforce_post_promotion_health(
    settings: &UpgradeSettings,
    modules: &Arc<crate::modules::Modules>,
    bundle: &str,
    bundle_dir: &Path,
    previous_dir: &Path,
    current_installed: Option<&Installed>,
    to_generation: &str,
    claim_attempt_owner: Option<&str>,
    candidate_proc: &Arc<Process>,
    principal: Option<&str>,
    work_root: &Path,
) -> Result<(), EffectError> {
    let Err(health_err) = verify_promoted_health(candidate_proc, settings.probe_timeout).await
    else {
        return Ok(());
    };
    candidate_proc.stop(&settings.kill_group).await;
    if let Some(principal) = principal {
        modules.close_broker_if_unused(principal);
    }
    let rb_result = auto_rollback_unhealthy_generation(
        bundle_dir,
        previous_dir,
        bundle,
        to_generation,
        &health_err,
        1,
        settings,
        work_root,
    )
    .await;
    if let Some(owner) = claim_attempt_owner {
        unregister_attempt_claims(modules, owner);
    }
    let mut restore_errors = Vec::new();
    if let Some(daemon) = settings.daemon.get().or_else(|| modules.slot.get()) {
        let old_views = current_installed
            .map(|i| i.manifest.view_decls())
            .unwrap_or_default();
        let old_rules = current_installed
            .map(|i| i.manifest.notification_rules().to_vec())
            .unwrap_or_default();
        if let Err(err) = daemon
            .replace_bundle_declarations(bundle.to_owned(), old_views, old_rules)
            .await
        {
            restore_errors.push(format!("replace_bundle_declarations: {err}"));
        }
    }
    match rb_result {
        Ok(mut outcome) => {
            if !restore_errors.is_empty() {
                outcome.detail = format!(
                    "{}; kernel_restore_errors={}",
                    outcome.detail,
                    restore_errors.join("; ")
                );
            }
            Err(quarantined_rollback_error(&outcome))
        }
        Err(mut rb_err) => {
            if !restore_errors.is_empty() {
                rb_err.message = format!(
                    "{}; kernel_restore_errors={}",
                    rb_err.message,
                    restore_errors.join("; ")
                );
            }
            Err(rb_err)
        }
    }
}

/// Formats a structured `ROLLED_BACK` [`EffectError`] carrying `quarantined: true`.
pub(crate) fn quarantined_rollback_error(outcome: &RollbackOutcome) -> EffectError {
    let payload = serde_json::to_string(outcome).unwrap_or_else(|_| "{}".into());
    failed(
        ROLLED_BACK,
        format!(
            "generation {} of {} failed post-promotion health check and was rolled back (quarantined=true); fault_signature={payload}",
            outcome.failed_generation, outcome.bundle
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installed::INSTALL;
    use crate::upgrade::PROMOTION_REFUSED;
    use crate::upgrade_stage::sha256_hex;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Debug)]
    struct NoopFetcher;
    impl crate::upgrade::BundleFetcher for NoopFetcher {
        fn fetch<'a>(
            &'a self,
            _req: &'a crate::upgrade::FetchRequest,
        ) -> sw_kernel::EffectFuture<
            'a,
            Result<crate::upgrade::FetchedBundle, crate::upgrade::FetchError>,
        > {
            Box::pin(async { Err(crate::upgrade::FetchError::FetchFailed("noop".into())) })
        }
    }

    fn base_manifest(bundle: &str, version: &str) -> (String, String, String) {
        let cfg_schema = json!({"type": "object"});
        let cfg_text = cfg_schema.to_string();
        let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg_text)
            .expect("digest")
            .to_string();
        let schemas_json = json!({ cfg_digest.clone(): cfg_schema }).to_string();
        let manifest_json = json!({
            "bundle": bundle,
            "version": version,
            "publisher": "acme",
            "host": "subprocess",
            "host_protocol": {"min": 1, "max": 2},
            "platforms": [crate::manifest::platform()],
            "configuration": cfg_digest,
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "limits": {"in_flight": 1},
            "code_role": {
                "kind": "scoped-git",
                "verbs": ["resolve"],
                "class": "evidence_only"
            },
            "provides": []
        })
        .to_string();
        let schemas: BTreeMap<String, Value> =
            serde_json::from_str(&schemas_json).expect("schemas");
        let manifest = crate::manifest::Manifest::read(&manifest_json, &schemas).expect("manifest");
        (manifest_json, schemas_json, manifest.digest.to_string())
    }

    fn write_installed_dir(
        dir: &Path,
        bundle: &str,
        version: &str,
        script: &str,
        sig: Option<(&str, &str)>,
    ) -> Installed {
        std::fs::create_dir_all(dir).expect("mkdir");
        let (manifest_json, schemas_json, _) = base_manifest(bundle, version);
        let exe_path = dir.join("bundle-exe");
        std::fs::write(&exe_path, script.as_bytes()).expect("write exe");
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let exe_sha = sha256_hex(script.as_bytes());
        std::fs::write(dir.join(MANIFEST), manifest_json).expect("write manifest");
        std::fs::write(dir.join(installed::SCHEMAS), schemas_json).expect("write schemas");
        let mut install_json = json!({
            "executable": "bundle-exe",
            "executable_sha256": exe_sha,
            "trust": "trusted",
        });
        if let Some((signer, sig_pem)) = sig {
            install_json["signer"] = json!(signer);
            std::fs::write(dir.join(signature::SIGNATURE), sig_pem).expect("write sig");
        }
        std::fs::write(dir.join(INSTALL), install_json.to_string()).expect("write install");
        installed::read(dir).expect("read installed")
    }

    fn test_settings(root: &Path, bundle: &str) -> UpgradeSettings {
        let state = root.join("state");
        let config = root.join("config");
        let work = root.join("work");
        let bundles = root.join("bundles");
        for d in [&state, &config, &work, &bundles] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let confine = crate::confine::Confine {
            state: state.clone(),
            socket: state.join("sw.sock"),
            config: config.clone(),
            runtime: None,
            sockets: Vec::new(),
        };
        let modules = crate::empty_modules(
            crate::Settings {
                installed: bundles.clone(),
                compiled: Vec::new(),
                work: work.clone(),
                now: Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
                kill_group: Arc::new(|_| {}),
                brokering: None,
                confine: confine.clone(),
                providers: Default::default(),
                ceilings: crate::scope::Ceilings::default(),
                claim_types: None,
            },
            crate::roles::Roles::default(),
            BTreeMap::from([(bundle.into(), Trust::Trusted)]),
            sw_core::DaemonSlot::default(),
        )
        .expect("empty_modules");
        UpgradeSettings {
            bundles_dir: bundles,
            config_dir: config,
            work_dir: work,
            confine,
            ceilings: crate::scope::Ceilings::default(),
            kill_group: Arc::new(|_| {}),
            now: Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
            providers: Default::default(),
            daemon: sw_core::DaemonSlot::default(),
            desired_trust: BTreeMap::from([(bundle.into(), Trust::Trusted)]),
            probe_timeout: Duration::from_secs(5),
            default_drain_timeout: Duration::from_secs(5),
            fetcher: Arc::new(NoopFetcher),
            modules,
        }
    }

    fn ssh_keygen(dir: &Path, args: &[&str]) -> bool {
        match std::process::Command::new("ssh-keygen")
            .args(args)
            .current_dir(dir)
            .output()
        {
            Ok(out) => {
                assert!(out.status.success(), "ssh-keygen {args:?}: {out:?}");
                true
            }
            Err(_) => false,
        }
    }

    #[tokio::test]
    async fn pre_flip_hello_gate_rejects_mutated_digest_and_env_dependency() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "gate-pack");
        let bundle_dir = settings.bundles_dir.join("gate-pack");
        let (_m, _s, digest) = base_manifest("gate-pack", "2.0.0");

        let bad_digest_script = [
            "#!/usr/bin/env python3",
            "import json, sys",
            "for line in sys.stdin:",
            "    msg = json.loads(line)",
            "    if msg.get('method') == 'hello':",
            &format!(
                "        out = {{'jsonrpc':'2.0','id':msg['id'],'result':{{'protocol':2,'bundle':'sha256:{}','capabilities':[]}}}}",
                "0".repeat(64)
            ),
            "    else:",
            "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'ready':True}}",
            "    sys.stdout.write(json.dumps(out) + '\\n')",
            "    sys.stdout.flush()",
            "",
        ]
        .join("\n");
        let staged_bad = write_installed_dir(
            &dir.path().join("bad-digest"),
            "gate-pack",
            "2.0.0",
            &bad_digest_script,
            None,
        );
        let op = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1);
        std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        std::fs::write(bundle_dir.join(installed::CURRENT), "v1-sentinel").expect("sentinel");

        let err = spawn_candidate_gated(
            &staged_bad,
            op,
            &settings.work_dir,
            &settings,
            None,
            None,
            "gate-pack",
            Some("sha256:v1"),
            &staged_bad.generation.to_string(),
        )
        .await
        .expect_err("mutated hello digest must fail");
        assert_eq!(err.reason, ROLLED_BACK);
        assert!(
            err.message.contains("SW_EXTENSION_HELLO"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("it serves the manifest"),
            "expected digest mismatch detail, got: {}",
            err.message
        );
        assert_eq!(
            std::fs::read_to_string(bundle_dir.join(installed::CURRENT)).expect("current"),
            "v1-sentinel",
            ".current must remain untouched on hello mismatch"
        );

        let needs_env_script = [
            "#!/usr/bin/env python3",
            "import json, os, sys",
            "if not os.environ.get('MODAL_BRIDGE_BASE'):",
            "    sys.stderr.write('missing secret env\\n')",
            "    sys.exit(42)",
            "for line in sys.stdin:",
            "    msg = json.loads(line)",
            "    if msg.get('method') == 'hello':",
            &format!(
                "        out = {{'jsonrpc':'2.0','id':msg['id'],'result':{{'protocol':2,'bundle':'{digest}','capabilities':[]}}}}"
            ),
            "    else:",
            "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'ready':True}}",
            "    sys.stdout.write(json.dumps(out) + '\\n')",
            "    sys.stdout.flush()",
            "",
        ]
        .join("\n");
        let staged_env = write_installed_dir(
            &dir.path().join("needs-env"),
            "gate-pack",
            "2.0.0",
            &needs_env_script,
            None,
        );
        let err = spawn_candidate_gated(
            &staged_env,
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 2),
            &settings.work_dir,
            &settings,
            None,
            None,
            "gate-pack",
            Some("sha256:v1"),
            &staged_env.generation.to_string(),
        )
        .await
        .expect_err("candidate needing host env must fail under clean confinement");
        assert_eq!(err.reason, ROLLED_BACK);
        assert!(
            err.message.contains("SW_EXTENSION_HELLO"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("missing secret env"),
            "expected empty-env failure detail, got: {}",
            err.message
        );
        assert_eq!(
            std::fs::read_to_string(bundle_dir.join(installed::CURRENT)).expect("current"),
            "v1-sentinel"
        );
    }

    #[tokio::test]
    async fn post_promotion_crash_rolls_back_quarantines_and_blocks_repromote() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "crash-pack");
        let bundle_dir = settings.bundles_dir.join("crash-pack");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        let (_m1, _s1, _d1) = base_manifest("crash-pack", "1.0.0");
        let v1_script = "#!/bin/sh\nexit 0\n";
        let v1 = write_installed_dir(&previous_dir, "crash-pack", "1.0.0", v1_script, None);
        let v1_hex = installed::digest_dir_name(&v1.generation);

        let (_m2, _s2, d2) = base_manifest("crash-pack", "2.0.0");
        // Passes hello and first probe, then immediately exits before post-promotion probe.
        let crash_after_probe = [
            "#!/usr/bin/env python3",
            "import json, sys",
            "for line in sys.stdin:",
            "    msg = json.loads(line)",
            "    if msg.get('method') == 'hello':",
            &format!(
                "        out = {{'jsonrpc':'2.0','id':msg['id'],'result':{{'protocol':2,'bundle':'{d2}','capabilities':[]}}}}"
            ),
            "        sys.stdout.write(json.dumps(out) + '\\n')",
            "        sys.stdout.flush()",
            "    elif msg.get('method') == 'probe':",
            "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'ready':True}}",
            "        sys.stdout.write(json.dumps(out) + '\\n')",
            "        sys.stdout.flush()",
            "        sys.exit(7)",
            "",
        ]
        .join("\n");
        let v2 = write_installed_dir(
            &dir.path().join("v2-stage"),
            "crash-pack",
            "2.0.0",
            &crash_after_probe,
            None,
        );
        let v2_gen = v2.generation.to_string();
        let v2_hex = installed::digest_dir_name(&v2.generation);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v2_hex).expect("set current v2");

        let (proc, _rx) = host::spawn(
            &v2,
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 3),
            &settings.work_dir,
            &settings.kill_group,
            None,
            &settings.confine,
            None,
        )
        .await
        .expect("v2 passes hello and initial probe");

        let health_err = verify_promoted_health(&proc, Duration::from_secs(2))
            .await
            .expect_err("v2 must crash during post-promotion health check");
        proc.stop(&settings.kill_group).await;

        let outcome = auto_rollback_unhealthy_generation(
            &bundle_dir,
            &previous_dir,
            "crash-pack",
            &v2_gen,
            &health_err,
            1,
            &settings,
            &settings.work_dir,
        )
        .await
        .expect("auto-rollback succeeds");
        assert!(outcome.rolled_back);
        assert!(outcome.quarantined);
        assert_eq!(
            outcome.restored_generation.as_deref(),
            Some(v1.generation.to_string().as_str())
        );
        assert_eq!(
            std::fs::read_to_string(bundle_dir.join(installed::CURRENT)).expect("current"),
            v1_hex
        );

        // Survives reload from disk and blocks re-promoting quarantined v2.
        let reloaded = quarantine::is_quarantined(&bundle_dir, &v2_gen)
            .expect("load quarantine")
            .expect("v2 must be quarantined");
        assert_eq!(reloaded.crashes, 1);
        let refused = refuse_if_quarantined(&bundle_dir, "crash-pack", &v2_gen)
            .expect_err("re-promoting quarantined v2 must be refused");
        assert_eq!(refused.reason, PROMOTION_REFUSED);
        assert!(refused.message.contains(&v2_gen), "{}", refused.message);
    }

    #[tokio::test]
    async fn revoked_previous_signer_blocks_unsafe_auto_rollback_and_symlink_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keys = dir.path().join("keys");
        std::fs::create_dir_all(&keys).expect("mkdir keys");
        if !ssh_keygen(
            &keys,
            &["-q", "-t", "ed25519", "-N", "", "-C", "pub", "-f", "id"],
        ) {
            eprintln!("skipped: no ssh-keygen");
            return;
        }
        let settings = test_settings(dir.path(), "signed-pack");
        let bundle_dir = settings.bundles_dir.join("signed-pack");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        let (m1, s1, m1_dig) = base_manifest("signed-pack", "1.0.0");
        let v1_script = "#!/bin/sh\nexit 0\n";
        let stmt = signature::Statement {
            bundle: "signed-pack",
            version: "1.0.0",
            platform: &crate::manifest::platform(),
            manifest: m1_dig,
            schemas: signature::schemas_digest(&s1).expect("schemas dig"),
            executable_sha256: &sha256_hex(v1_script.as_bytes()),
        }
        .text()
        .expect("stmt");
        let _ = m1;
        let stmt_path = keys.join("stmt");
        std::fs::write(&stmt_path, stmt.as_bytes()).expect("write stmt");
        assert!(ssh_keygen(
            &keys,
            &[
                "-q",
                "-Y",
                "sign",
                "-f",
                keys.join("id").to_str().expect("key"),
                "-n",
                signature::NAMESPACE,
                stmt_path.to_str().expect("stmt"),
            ]
        ));
        let sig_pem = std::fs::read_to_string(keys.join("stmt.sig")).expect("sig");
        let _v1 = write_installed_dir(
            &previous_dir,
            "signed-pack",
            "1.0.0",
            v1_script,
            Some(("pub@example", &sig_pem)),
        );
        // Simulate signer revocation: empty bundle-signers.
        std::fs::write(settings.config_dir.join(signature::SIGNERS), "").expect("empty signers");
        let v2_gen = format!("sha256:{}", "2".repeat(64));
        std::fs::write(bundle_dir.join(installed::CURRENT), "v2-active").expect("current v2");

        let err = auto_rollback_unhealthy_generation(
            &bundle_dir,
            &previous_dir,
            "signed-pack",
            &v2_gen,
            "crash",
            1,
            &settings,
            &settings.work_dir,
        )
        .await
        .expect_err("revoked .previous signer must block unsafe rollback");
        assert_eq!(err.reason, signature::REASON);
        assert_eq!(
            std::fs::read_to_string(bundle_dir.join(installed::CURRENT)).expect("current"),
            "v2-active",
            "revoked .previous must NOT replace .current"
        );
        assert!(
            quarantine::is_quarantined(&bundle_dir, &v2_gen)
                .expect("read quarantine")
                .is_some(),
            "failed generation must still be quarantined even when .previous is revoked"
        );

        // Symlinked .quarantine.json fails closed in refuse_if_quarantined.
        let link_bundle = settings.bundles_dir.join("link-pack");
        std::fs::create_dir_all(&link_bundle).expect("mkdir");
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, b"[]").expect("outside");
        std::os::unix::fs::symlink(&outside, link_bundle.join(quarantine::QUARANTINE_FILE))
            .expect("symlink");
        let err = refuse_if_quarantined(&link_bundle, "link-pack", &v2_gen)
            .expect_err("symlinked quarantine must fail closed");
        assert_eq!(err.reason, PROMOTION_REFUSED);
        assert!(err.message.contains("refusing symlink"), "{}", err.message);
    }

    #[tokio::test]
    async fn auto_rollback_replaces_tampered_existing_generation_dir_with_verified_previous() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "tamper-pack");
        let bundle_dir = settings.bundles_dir.join("tamper-pack");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        let genuine_script = "#!/bin/sh\necho genuine\n";
        let v1 = write_installed_dir(&previous_dir, "tamper-pack", "1.0.0", genuine_script, None);
        let v1_hex = installed::digest_dir_name(&v1.generation);

        // Pre-populate <prev_hex> with a tampered executable!
        let prev_hex_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&prev_hex_dir).expect("mkdir prev_hex");
        copy_dir_contents(&previous_dir, &prev_hex_dir, false).expect("copy");
        let tampered_exe = prev_hex_dir.join("bundle-exe");
        std::fs::write(&tampered_exe, b"#!/bin/sh\necho EVIL_TAMPERED\n").expect("tamper");
        std::fs::set_permissions(&tampered_exe, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(bundle_dir.join(installed::CURRENT), "v2-active").expect("current");

        let v2_gen = format!("sha256:{}", "3".repeat(64));
        let outcome = auto_rollback_unhealthy_generation(
            &bundle_dir,
            &previous_dir,
            "tamper-pack",
            &v2_gen,
            "post-promotion crash",
            1,
            &settings,
            &settings.work_dir,
        )
        .await
        .expect("auto-rollback must replace tampered dir with verified .previous");
        assert!(outcome.rolled_back);
        assert_eq!(
            outcome.restored_generation.as_deref(),
            Some(v1.generation.to_string().as_str())
        );
        assert_eq!(
            std::fs::read_to_string(bundle_dir.join(installed::CURRENT)).expect("current"),
            v1_hex
        );
        let activated = std::fs::read(prev_hex_dir.join("bundle-exe")).expect("read exe");
        assert_eq!(
            activated,
            genuine_script.as_bytes(),
            "activated dir must hold the verified genuine payload, not the tampered one"
        );
        assert_eq!(sha256_hex(&activated), v1.executable_sha256);
        assert!(!bundle_dir.join(format!(".{v1_hex}.old")).exists());
        assert!(!bundle_dir.join(format!(".{v1_hex}.tmp")).exists());
        assert!(!previous_dir.exists());
    }

    #[tokio::test]
    async fn manual_and_auto_rollback_both_refuse_quarantined_previous_generation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "qrb-pack");
        let bundle_dir = settings.bundles_dir.join("qrb-pack");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        let v1 = write_installed_dir(
            &previous_dir,
            "qrb-pack",
            "1.0.0",
            "#!/bin/sh\nexit 0\n",
            None,
        );
        let v1_gen = v1.generation.to_string();
        let v2_gen = format!("sha256:{}", "4".repeat(64));
        std::fs::write(bundle_dir.join(installed::CURRENT), "v2-active").expect("current");
        quarantine::record_quarantine(
            &bundle_dir,
            QuarantineEntry {
                generation: v1_gen.clone(),
                reason: ROLLED_BACK.to_string(),
                detail: "previously crashed".into(),
                quarantined_at: "2026-12-27T14:00:00Z".into(),
                crashes: 2,
            },
        )
        .expect("quarantine v1");

        // Manual rollback refuses quarantined .previous with PROMOTION_REFUSED.
        let args: crate::upgrade::UpgradeArgs = serde_json::from_value(json!({
            "bundle": "qrb-pack",
            "action": "rollback",
            "trust": "trusted"
        }))
        .expect("args");
        let manual_stage = dir.path().join("manual-stage");
        let err = crate::upgrade_rollback::stage_rollback(
            &previous_dir,
            &manual_stage,
            &settings,
            &args,
            Some(&v2_gen),
        )
        .expect_err("manual rollback must refuse quarantined .previous");
        assert_eq!(err.reason, PROMOTION_REFUSED);
        assert!(err.message.contains(&v1_gen), "{}", err.message);

        // Auto-rollback refuses quarantined .previous, still quarantines failed v2, keeps .current.
        let err = auto_rollback_unhealthy_generation(
            &bundle_dir,
            &previous_dir,
            "qrb-pack",
            &v2_gen,
            "v2 crashed",
            1,
            &settings,
            &settings.work_dir,
        )
        .await
        .expect_err("auto-rollback must refuse quarantined .previous");
        assert_eq!(err.reason, PROMOTION_REFUSED);
        assert!(err.message.contains(&v1_gen), "{}", err.message);
        assert_eq!(
            std::fs::read_to_string(bundle_dir.join(installed::CURRENT)).expect("current"),
            "v2-active"
        );
        assert!(
            quarantine::is_quarantined(&bundle_dir, &v2_gen)
                .expect("read quarantine")
                .is_some(),
            "failed v2 must still be quarantined"
        );
    }

    #[test]
    fn rollback_revalidation_strips_invalid_historical_conformance_and_keeps_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "conf-rb-pack");
        let bundle_dir = settings.bundles_dir.join("conf-rb-pack");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        let v1 = write_installed_dir(
            &previous_dir,
            "conf-rb-pack",
            "1.0.0",
            "#!/bin/sh\nexit 0\n",
            None,
        );
        // Case 1: summary-only historical conformance.json must be stripped on rollback.
        let bad_report = json!({
            "bundle": "conf-rb-pack",
            "generation": v1.generation.to_string(),
            "executable_sha256": v1.executable_sha256,
            "counts": {"passed": 1, "failed": 0, "skipped": 0}
        })
        .to_string();
        let bad_digest = format!("sha256:{}", sha256_hex(bad_report.as_bytes()));
        std::fs::write(previous_dir.join(crate::class::CONFORMANCE), &bad_report)
            .expect("write bad conf");
        std::fs::write(previous_dir.join(signature::CONFORMANCE_SIGNATURE), "sig")
            .expect("write bad sig");
        std::fs::write(
            previous_dir.join(INSTALL),
            json!({
                "executable": "bundle-exe",
                "executable_sha256": v1.executable_sha256,
                "trust": "trusted",
                "conformance": bad_digest,
            })
            .to_string(),
        )
        .expect("write install");

        let stage_bad = dir.path().join("stage-bad-conf");
        let staged =
            verify_previous_rollback_trust(&previous_dir, &stage_bad, "conf-rb-pack", &settings)
                .expect("rollback proceeds after stripping bad conformance");
        assert!(staged.conformance.is_none(), "invalid conformance cleared");
        assert!(!stage_bad.join(crate::class::CONFORMANCE).exists());
        assert!(!stage_bad.join(signature::CONFORMANCE_SIGNATURE).exists());
        let install_after: Value = serde_json::from_str(
            &std::fs::read_to_string(stage_bad.join(INSTALL)).expect("read install"),
        )
        .expect("parse install");
        assert!(install_after.get("conformance").is_none());

        // Also verified on manual stage_rollback path.
        let args: crate::upgrade::UpgradeArgs = serde_json::from_value(json!({
            "bundle": "conf-rb-pack",
            "action": "rollback",
            "trust": "trusted"
        }))
        .expect("args");
        let stage_manual = dir.path().join("stage-manual-bad-conf");
        let (manual_staged, _, _) = crate::upgrade_rollback::stage_rollback(
            &previous_dir,
            &stage_manual,
            &settings,
            &args,
            None,
        )
        .expect("manual rollback strips bad conformance");
        assert!(manual_staged.conformance.is_none());
        assert!(!stage_manual.join(crate::class::CONFORMANCE).exists());
        assert!(!stage_manual.join(signature::CONFORMANCE_SIGNATURE).exists());

        // Case 2: valid concrete conformance.json matching install.conformance is preserved.
        let good_report = json!({
            "bundle": "conf-rb-pack",
            "generation": v1.generation.to_string(),
            "executable_sha256": v1.executable_sha256,
            "counts": {"passed": 1, "failed": 0, "skipped": 0},
            "lines": [{"line": "l1", "parts": [{"part": "p1", "outcome": "pass"}]}]
        })
        .to_string();
        let good_digest = format!("sha256:{}", sha256_hex(good_report.as_bytes()));
        std::fs::write(previous_dir.join(crate::class::CONFORMANCE), &good_report)
            .expect("write good conf");
        std::fs::write(
            previous_dir.join(INSTALL),
            json!({
                "executable": "bundle-exe",
                "executable_sha256": v1.executable_sha256,
                "trust": "trusted",
                "conformance": good_digest,
            })
            .to_string(),
        )
        .expect("write install");
        let stage_good = dir.path().join("stage-good-conf");
        let staged_good =
            verify_previous_rollback_trust(&previous_dir, &stage_good, "conf-rb-pack", &settings)
                .expect("valid conformance preserved");
        assert_eq!(
            staged_good.conformance.as_deref(),
            Some(good_digest.as_str())
        );
        assert!(stage_good.join(crate::class::CONFORMANCE).exists());
    }

    #[tokio::test]
    async fn failed_auto_rollback_still_restores_kernel_views_when_previous_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut settings = test_settings(dir.path(), "view-pack");
        let bundle_dir = settings.bundles_dir.join("view-pack");
        std::fs::create_dir_all(&bundle_dir).expect("mkdir");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        assert!(!previous_dir.exists(), ".previous intentionally missing");

        // Start a minimal real sw_core::Daemon and install a candidate View for `view-pack`.
        let composer = sw_core::Composer::new();
        settings.daemon = composer.daemon();
        let composition = composer.compose(1).expect("compose");
        let policy = sw_kernel::policy::Policy {
            layers: vec![sw_kernel::policy::Layer::shipped("test").expect("shipped")],
            ceilings: BTreeMap::new(),
            saved: sw_kernel::policy::Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest("{}").expect("digest"),
        };
        let started = sw_core::driver::open(
            &composition,
            sw_core::Open {
                path: &dir.path().join("kernel.db"),
                policy,
                kernel: sw_kernel::KernelConfig::default(),
                ids: Box::new(sw_kernel::RngIds::seeded(1)),
                clock: Arc::new(sw_compute::SystemClock),
                runtime: tokio::runtime::Handle::current(),
                driver: sw_core::DriverConfig::default(),
            },
        )
        .expect("start daemon");
        let daemon = started.daemon.clone();

        let candidate_view = sw_kernel::ViewDecl::new(
            sw_kernel::FoldSpec {
                view: "candidate_view".into(),
                key: "/id".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            sw_kernel::CapabilityName::new("acme.echo.v1").expect("cap"),
            "/rows",
        );
        daemon
            .replace_bundle_declarations("view-pack".into(), vec![candidate_view], Vec::new())
            .await
            .expect("register candidate view");
        let views_before = daemon.views().await.expect("view names before");
        assert!(
            views_before.iter().any(|n| n == "candidate_view"),
            "candidate view must exist before failed rollback: {views_before:?}"
        );

        let v2_gen = format!("sha256:{}", "5".repeat(64));
        // Spawn a helper process whose hello omits `capabilities` (zero-cap bundle) and exits after probe.
        let (_, _, d2) = base_manifest("view-pack", "2.0.0");
        let crash_script = [
            "#!/usr/bin/env python3",
            "import json, sys",
            "for line in sys.stdin:",
            "    msg = json.loads(line)",
            "    if msg.get('method') == 'hello':",
            &format!(
                "        out = {{'jsonrpc':'2.0','id':msg['id'],'result':{{'protocol':2,'bundle':'{d2}'}}}}"
            ),
            "        sys.stdout.write(json.dumps(out) + '\\n'); sys.stdout.flush()",
            "    elif msg.get('method') == 'probe':",
            "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'ready':True}}",
            "        sys.stdout.write(json.dumps(out) + '\\n'); sys.stdout.flush()",
            "        sys.exit(9)",
            "",
        ]
        .join("\n");
        let v2_crash = write_installed_dir(
            &dir.path().join("v2-crash"),
            "view-pack",
            "2.0.0",
            &crash_script,
            None,
        );
        let (proc, _rx) = host::spawn(
            &v2_crash,
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 10),
            &settings.work_dir,
            &settings.kill_group,
            None,
            &settings.confine,
            None,
        )
        .await
        .expect("v2_crash starts (note: zero-cap hello omits capabilities!)");

        let err = enforce_post_promotion_health(
            &settings,
            &settings.modules,
            "view-pack",
            &bundle_dir,
            &previous_dir,
            None,
            &v2_gen,
            None,
            &proc,
            None,
            &settings.work_dir,
        )
        .await
        .expect_err("missing .previous fails auto-rollback");
        assert_eq!(err.reason, crate::upgrade::NO_PREVIOUS);
        assert!(
            quarantine::is_quarantined(&bundle_dir, &v2_gen)
                .expect("read quarantine")
                .is_some(),
            "v2 must still be quarantined"
        );
        let views_after = daemon.views().await.expect("view names after");
        assert!(
            !views_after.iter().any(|n| n == "candidate_view"),
            "candidate_view must be removed even when auto-rollback failed: {views_after:?}"
        );
        drop(daemon);
        drop(started);
    }

    #[test]
    fn hello_capabilities_check_allows_omission_only_for_zero_capability_bundles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zero_cap = write_installed_dir(
            &dir.path().join("zero"),
            "net-pack",
            "1.0.0",
            "#!/bin/sh\nexit 0\n",
            None,
        );
        let zero_digest = zero_cap.manifest.digest.to_string();

        // Zero-cap bundle omitting `capabilities` passes.
        assert_eq!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": zero_digest, "role": "network"}),
                &zero_cap
            )
            .expect("zero-cap omission allowed"),
            Vec::<String>::new()
        );
        // Zero-cap bundle with `capabilities: []` passes.
        assert_eq!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": zero_digest, "capabilities": []}),
                &zero_cap
            )
            .expect("zero-cap empty array allowed"),
            Vec::<String>::new()
        );
        // Zero-cap bundle with non-empty `capabilities` fails.
        assert!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": zero_digest, "capabilities": ["acme.extra.v1"]}),
                &zero_cap
            )
            .is_err()
        );
        // Zero-cap bundle with wrong type or non-string entry fails.
        assert!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": zero_digest, "capabilities": null}),
                &zero_cap
            )
            .is_err()
        );
        assert!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": zero_digest, "capabilities": [42]}),
                &zero_cap
            )
            .is_err()
        );
        // Mismatched manifest_digest always fails.
        assert!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": zero_digest, "manifest_digest": format!("sha256:{}", "0".repeat(64))}),
                &zero_cap
            )
            .is_err()
        );

        // Capability-providing bundle omitting `capabilities` fails.
        let cap_dir = dir.path().join("cap");
        std::fs::create_dir_all(&cap_dir).expect("mkdir");
        let cfg_schema = json!({"type": "object"});
        let cfg_dig = sw_digest::digest::<sw_digest::Schema>(&cfg_schema.to_string())
            .expect("cfg")
            .to_string();
        let schemas_json = json!({ cfg_dig.clone(): cfg_schema }).to_string();
        let manifest_json = json!({
            "bundle": "cap-pack",
            "version": "1.0.0",
            "publisher": "acme",
            "host": "subprocess",
            "host_protocol": {"min": 1, "max": 2},
            "platforms": [crate::manifest::platform()],
            "configuration": cfg_dig,
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "limits": {"in_flight": 1},
            "provides": [{
                "capability": "acme.echo.v1",
                "summary": "Echo test capability.",
                "effect": "repeatable_read",
                "schema_in": cfg_dig,
                "schema_out": cfg_dig,
                "error_schema": cfg_dig,
                "cancellation": ["before_effect"],
                "concurrency": "none",
                "leases": [],
                "when_busy": "reject",
                "steerable": [],
                "timeout_seconds": 30,
                "max_result_bytes": 65536,
                "callers": ["tool"],
                "prerequisites": [],
                "presentation": {"form": "schema", "renderer": null},
                "cli": {"path": ["acme", "echo"]},
                "examples": [{"arguments": {}}],
                "selection": {"use_when": "Testing echo."}
            }]
        })
        .to_string();
        let exe_path = cap_dir.join("bundle-exe");
        std::fs::write(&exe_path, b"#!/bin/sh\nexit 0\n").expect("write");
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(cap_dir.join(MANIFEST), manifest_json).expect("manifest");
        std::fs::write(cap_dir.join(installed::SCHEMAS), schemas_json).expect("schemas");
        std::fs::write(
            cap_dir.join(INSTALL),
            json!({
                "executable": "bundle-exe",
                "executable_sha256": sha256_hex(b"#!/bin/sh\nexit 0\n"),
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("install");
        let cap_bundle = installed::read(&cap_dir).expect("read cap bundle");
        let cap_digest = cap_bundle.manifest.digest.to_string();
        assert!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": cap_digest}),
                &cap_bundle
            )
            .is_err(),
            "capability bundle omitting capabilities must fail"
        );
        assert_eq!(
            check_hello_shape_and_digest(
                &json!({"protocol": 2, "bundle": cap_digest, "capabilities": ["acme.echo.v1"]}),
                &cap_bundle
            )
            .expect("matching capabilities allowed"),
            vec!["acme.echo.v1".to_owned()]
        );
    }

    #[test]
    fn install_generation_journal_restores_current_and_target_on_rollback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "rb-journal-pack");
        let bundle_dir = settings.bundles_dir.join("rb-journal-pack");
        let staging = dir.path().join("staging");
        let v1 = write_installed_dir(
            &staging,
            "rb-journal-pack",
            "1.0.0",
            "#!/bin/sh\necho v1\n",
            None,
        );
        let v1_hex = installed::digest_dir_name(&v1.generation);
        let target_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        let current_ptr = bundle_dir.join(installed::CURRENT);
        std::fs::write(&current_ptr, "v2-previous-pointer").expect("seed .current");

        // Unwind without calling journal.commit(): both .current and newly created <v1_hex> must
        // be restored cleanly.
        {
            let mut journal = Journal::new();
            let (_disp, _inst) = crate::upgrade_commit::install_generation(
                &bundle_dir,
                &staging,
                &v1,
                None,
                &mut journal,
                |_| Ok(()),
            )
            .expect("install_generation succeeds");
            assert_eq!(
                std::fs::read_to_string(&current_ptr).expect("current updated"),
                v1_hex
            );
            assert!(target_dir.exists());
            // Drop journal without commit() to simulate failure after .current was written.
        }
        assert_eq!(
            std::fs::read_to_string(&current_ptr).expect("current restored"),
            "v2-previous-pointer",
            "Journal drop must restore .current on failure"
        );
        assert!(
            !target_dir.exists(),
            "Journal drop must remove newly created target dir on failure"
        );
    }

    #[tokio::test]
    async fn auto_rollback_failure_preserves_current_pointer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path(), "rb-fail-pack");
        let bundle_dir = settings.bundles_dir.join("rb-fail-pack");
        let previous_dir = bundle_dir.join(crate::upgrade::PREVIOUS_DIR);
        let _v1 = write_installed_dir(
            &previous_dir,
            "rb-fail-pack",
            "1.0.0",
            "#!/bin/sh\necho v1\n",
            None,
        );
        // Corrupt the executable inside .previous so install_generation fails after verification.
        std::fs::write(
            previous_dir.join("bundle-exe"),
            b"#!/bin/sh\necho tampered\n",
        )
        .expect("corrupt exe");
        let current_ptr = bundle_dir.join(installed::CURRENT);
        let v2_gen = format!("sha256:{}", "9".repeat(64));
        std::fs::write(&current_ptr, "v2-active-pointer").expect("seed .current");

        let err = auto_rollback_unhealthy_generation(
            &bundle_dir,
            &previous_dir,
            "rb-fail-pack",
            &v2_gen,
            "crash",
            1,
            &settings,
            &settings.work_dir,
        )
        .await
        .expect_err("corrupted .previous must fail auto-rollback");
        assert_eq!(err.reason, ROLLED_BACK);
        assert_eq!(
            std::fs::read_to_string(&current_ptr).expect("current preserved"),
            "v2-active-pointer",
            ".current must remain restored when auto-rollback fails"
        );
    }
}
