//! Android device readiness probes, boot ID checks, port validation, and session capability parsing.

use std::path::Path;

use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::{open_daemon, operation_result_value, resolve_machine, submit_intent_cmd};
use crate::mobile::{MOBILE_DEFAULT_APK, MobileManifest, MobileSession, save_mobile_manifest};
use crate::provider::hash::sha256_hex;

pub(crate) const ALLOWED_CAPS: &[&str] = &["observe", "control", "app_lifecycle", "open_action"];
pub(crate) const MOBILE_HELPER: &str = "/usr/local/bin/sw-android-emu.sh";

pub(crate) fn parse_caps(raw: &str) -> CliResult<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let cap = part.trim();
        if cap.is_empty() {
            continue;
        }
        if !ALLOWED_CAPS.contains(&cap) {
            return Err(CliError::new(
                "SW_USAGE",
                format!(
                    "unknown capability {cap:?}; allowed: {}",
                    ALLOWED_CAPS.join(",")
                ),
            ));
        }
        if !out.iter().any(|c: &String| c == cap) {
            out.push(cap.to_owned());
        }
    }
    if out.is_empty() {
        out.push("observe".to_owned());
    }
    Ok(out)
}

pub(crate) fn validate_port(raw: &str) -> CliResult<u16> {
    if raw.is_empty() || raw.starts_with('0') {
        return Err(CliError::new(
            "SW_USAGE",
            "expected a decimal TCP port between 1 and 65535",
        ));
    }
    let port: u16 = raw.parse().map_err(|_| {
        CliError::new(
            "SW_USAGE",
            "expected a decimal TCP port between 1 and 65535",
        )
    })?;
    if port == 0 {
        return Err(CliError::new(
            "SW_USAGE",
            "expected a decimal TCP port between 1 and 65535",
        ));
    }
    Ok(port)
}

pub(crate) fn is_valid_boot_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(crate) fn fetch_android_liveness(ctx: &mut CliCtx<'_>, target: &str) -> CliResult<Value> {
    let args = json!({
        "machine": target,
        "argv": [MOBILE_HELPER, "liveness"],
    });
    let op = submit_intent_cmd(ctx, sw_names::MACHINE_EXEC_V1, &args, None, false, None)?;
    let res = operation_result_value(&op);
    let status = res.get("status").and_then(Value::as_i64).unwrap_or(0);
    if status != 0 {
        return Err(CliError::new(
            "SW_MOBILE_NOT_READY",
            format!("Android liveness probe failed on {target} (exit {status})"),
        ));
    }
    let stdout = res.get("stdout").and_then(Value::as_str).unwrap_or("");
    serde_json::from_str(stdout).map_err(|e| {
        CliError::new(
            "SW_MOBILE_GUEST",
            format!("invalid Android liveness report on {target}: {e}"),
        )
    })
}

pub(crate) fn probe_local_android_boot_id(ctx: &CliCtx<'_>, serial: &str) -> CliResult<String> {
    let state_spec = CommandSpec::new("adb").args(["-s", serial, "get-state"]);
    let state_out = ctx.runner.run(&state_spec).map_err(|e| {
        CliError::new(
            "SW_MOBILE_NOT_READY",
            format!("local Android device {serial} is not ready: {}", e.message),
        )
    })?;
    if !state_out.success {
        return Err(CliError::new(
            "SW_MOBILE_NOT_READY",
            format!(
                "local Android device {serial} is not ready: {}",
                String::from_utf8_lossy(&state_out.stderr).trim()
            ),
        ));
    }
    let state = String::from_utf8_lossy(&state_out.stdout).trim().to_owned();
    if state != "device" {
        return Err(CliError::new(
            "SW_MOBILE_NOT_READY",
            format!("local Android device {serial} state is {state:?} (expected \"device\")"),
        ));
    }

    let mut boot_id = String::new();
    let prop_spec = CommandSpec::new("adb").args(["-s", serial, "shell", "getprop", "sys.boot_id"]);
    if let Ok(out) = ctx.runner.run(&prop_spec)
        && out.success
    {
        boot_id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    }
    if boot_id.is_empty() {
        let proc_spec = CommandSpec::new("adb").args([
            "-s",
            serial,
            "shell",
            "cat",
            "/proc/sys/kernel/random/boot_id",
        ]);
        let proc_out = ctx.runner.run(&proc_spec).map_err(|e| {
            CliError::new(
                "SW_MOBILE_NOT_READY",
                format!("failed reading boot_id for {serial}: {}", e.message),
            )
        })?;
        if !proc_out.success {
            return Err(CliError::new(
                "SW_MOBILE_NOT_READY",
                format!(
                    "failed reading boot_id for {serial}: {}",
                    String::from_utf8_lossy(&proc_out.stderr).trim()
                ),
            ));
        }
        boot_id = String::from_utf8_lossy(&proc_out.stdout).trim().to_owned();
    }
    if !is_valid_boot_id(&boot_id) {
        return Err(CliError::new(
            "SW_MOBILE_NOT_READY",
            format!("local Android device {serial} returned invalid or empty boot_id: {boot_id:?}"),
        ));
    }
    Ok(boot_id)
}

/// Rolls back any verified Android sandboxes recorded in `manifest`, retaining entries whose
/// deletion fails or whose resource identity was never confirmed so `sw mobile down` can finish.
pub(crate) fn rollback_android_sessions(
    ctx: &mut CliCtx<'_>,
    manifest: &mut MobileManifest,
    state_file: &Path,
    mut cause: CliError,
) -> CliError {
    let mut idx = manifest.sessions.len();
    while idx > 0 {
        idx -= 1;
        if manifest.sessions[idx].resource_id.is_empty() {
            continue;
        }
        let tgt = manifest.sessions[idx].target.clone();
        let del_args = json!({ "machine": tgt, "force": true });
        match submit_intent_cmd(
            ctx,
            sw_names::MACHINE_DELETE_V1,
            &del_args,
            None,
            false,
            None,
        ) {
            Ok(_) => {
                manifest.sessions.remove(idx);
                if let Err(save_err) = save_mobile_manifest(state_file, manifest) {
                    cause.message = format!("{}; save failed: {}", cause.message, save_err.message);
                }
            }
            Err(del_err) => {
                cause.message = format!(
                    "{}; cleanup unconfirmed for {tgt}: {}",
                    cause.message, del_err.message
                );
            }
        }
    }
    cause
}

/// Inputs for [`provision_android_sessions`].
pub(crate) struct ProvisionRequest<'a> {
    pub(crate) platform: &'a str,
    pub(crate) provider: &'a str,
    pub(crate) planned_targets: &'a [String],
    pub(crate) branches: &'a [&'a str],
    pub(crate) default_branch: &'a str,
    pub(crate) repo_dir: &'a str,
    pub(crate) apk_path: &'a str,
}

/// Persists pending bindings before creating each Android sandbox, records verified resource
/// identity from the `machines` View, and rolls back verified creates on partial failure.
pub(crate) fn provision_android_sessions(
    ctx: &mut CliCtx<'_>,
    manifest: &mut MobileManifest,
    state_file: &Path,
    req: &ProvisionRequest<'_>,
) -> CliResult<Vec<MobileSession>> {
    let mut created = Vec::with_capacity(req.planned_targets.len());
    for (idx, target) in req.planned_targets.iter().enumerate() {
        let create_key = format!("mobile-create-{}", sha256_hex(target.as_bytes()));
        let session_branch = req
            .branches
            .get(idx)
            .copied()
            .unwrap_or(req.default_branch)
            .to_owned();
        let mut s = MobileSession {
            platform: req.platform.to_owned(),
            ios_owner: String::new(),
            target: target.clone(),
            provider: req.provider.to_owned(),
            repo_dir: req.repo_dir.to_owned(),
            branch: session_branch,
            source_sha256: String::new(),
            apk_path: if req.apk_path.is_empty() {
                MOBILE_DEFAULT_APK.to_owned()
            } else {
                req.apk_path.to_owned()
            },
            created_at: String::new(),
            pending: true,
            create_intent_key: create_key.clone(),
            create_operation_id: String::new(),
            next_action: String::new(),
            resource_id: String::new(),
            external_id: String::new(),
            generation: 0,
            emulators: Vec::new(),
        };
        manifest.sessions.push(s.clone());
        if let Err(e) = save_mobile_manifest(state_file, manifest) {
            manifest.sessions.pop();
            return Err(rollback_android_sessions(ctx, manifest, state_file, e));
        }
        let args = json!({
            "machine": target,
            "instance": req.provider,
            "no_credentials": true,
        });
        let op = match submit_intent_cmd(
            ctx,
            sw_names::MACHINE_CREATE_V1,
            &args,
            Some(&create_key),
            false,
            None,
        ) {
            Ok(op) => op,
            Err(e) => return Err(rollback_android_sessions(ctx, manifest, state_file, e)),
        };
        s.create_operation_id = op.id;
        if let Some(slot) = manifest.sessions.last_mut() {
            *slot = s.clone();
        }
        if let Err(e) = save_mobile_manifest(state_file, manifest) {
            return Err(rollback_android_sessions(ctx, manifest, state_file, e));
        }
        let row = {
            let client = match open_daemon(ctx) {
                Ok(c) => c,
                Err(e) => return Err(rollback_android_sessions(ctx, manifest, state_file, e)),
            };
            resolve_machine(&client, target, None)
        };
        let row = match row {
            Ok(r) => r,
            Err(e) => {
                return Err(rollback_android_sessions(
                    ctx,
                    manifest,
                    state_file,
                    CliError::new(
                        "SW_MOBILE_VERIFY",
                        format!(
                            "created {target} but cannot verify its identity, inspect before cleanup: {}",
                            e.message
                        ),
                    ),
                ));
            }
        };
        s.resource_id = row
            .raw
            .get("resource")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        s.external_id = row.external_id;
        s.generation = row.generation.unwrap_or(0);
        s.pending = false;
        if let Some(slot) = manifest.sessions.last_mut() {
            *slot = s.clone();
        }
        if let Err(e) = save_mobile_manifest(state_file, manifest) {
            return Err(rollback_android_sessions(ctx, manifest, state_file, e));
        }
        created.push(s);
    }
    Ok(created)
}
