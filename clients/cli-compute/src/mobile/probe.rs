//! Android device readiness probes, boot ID checks, port validation, and session capability parsing.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::exec_output_of;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;
use sw_intent_types::machines::MachineExec;

use crate::helpers::{open_daemon, resolve_machine, submit_intent_cmd, submit_typed_cmd};
use crate::mobile::{
    MOBILE_DEFAULT_APK, MobileEmulator, MobileManifest, MobileSession, save_mobile_manifest,
};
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

pub(crate) fn fetch_android_liveness(
    ctx: &mut CliCtx<'_>,
    session: &MobileSession,
) -> CliResult<Value> {
    let target = &session.target;
    let args = json!({
        "machine": target,
        "instance": session.provider,
        "argv": [MOBILE_HELPER, "liveness"],
    });
    let op = submit_intent_cmd(ctx, sw_names::MACHINE_EXEC_V1, &args, None, false, None)?;
    let output = exec_output_of(&op)?;
    let status = output.exit_code.unwrap_or(0);
    if status != 0 {
        return Err(CliError::new(
            "SW_MOBILE_NOT_READY",
            format!("Android liveness probe failed on {target} (exit {status})"),
        ));
    }
    serde_json::from_str(&output.stdout).map_err(|e| {
        CliError::new(
            "SW_MOBILE_GUEST",
            format!("invalid Android liveness report on {target}: {e}"),
        )
    })
}

/// Starts the headless Android emulator inside a freshly created sandbox.
pub(crate) fn start_android_emulator(
    ctx: &mut CliCtx<'_>,
    session: &MobileSession,
) -> CliResult<()> {
    let exec = MachineExec {
        machine: session.target.clone(),
        instance: (!session.provider.trim().is_empty()).then(|| session.provider.clone()),
        argv: vec![MOBILE_HELPER.to_owned(), "start".to_owned()],
        timeout_seconds: Some(300),
        ..MachineExec::default()
    };
    let op = submit_typed_cmd(ctx, &exec, None, false, Some(Duration::from_secs(330)))?;
    let output = exec_output_of(&op)?;
    let status = output.exit_code.unwrap_or(0);
    if status != 0 {
        let detail = output.stderr.trim();
        return Err(CliError::new(
            "SW_MOBILE_BOOT",
            if detail.is_empty() {
                format!(
                    "Android emulator start failed on {} (exit {status})",
                    session.target
                )
            } else {
                format!(
                    "Android emulator start failed on {} (exit {status}): {detail}",
                    session.target
                )
            },
        ));
    }
    Ok(())
}

/// Decodes a guest liveness report into the recorded emulator manifest entry.
/// Requires a ready boot (`boot_ok: true`) and non-empty `serial` and `boot_id`
/// so a crashed emulator fails boot verification and triggers rollback.
pub(crate) fn emulator_from_liveness(
    session: &MobileSession,
    report: &Value,
) -> Option<MobileEmulator> {
    if !report
        .get("boot_ok")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    let serial = report
        .get("serial")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let boot_id = report
        .get("boot_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = serial
        .strip_prefix("emulator-")
        .and_then(|p| p.parse::<u16>().ok());
    let id = port
        .map(|p| format!("emu-{p}"))
        .unwrap_or_else(|| serial.to_owned());
    Some(MobileEmulator {
        id,
        platform: if session.platform.is_empty() {
            "android".to_owned()
        } else {
            session.platform.clone()
        },
        serial: serial.to_owned(),
        boot_id: boot_id.to_owned(),
        state: report
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        headless: true,
        controller: report
            .get("controller")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        adb_port: port.and_then(|p| p.checked_add(1)),
        stream_port: None,
        app_package: String::new(),
        apk_sha256: String::new(),
        js_revision: String::new(),
        updated_at: report
            .get("checked_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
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
        let session = &manifest.sessions[idx];
        let tgt = &session.target;
        match submit_typed_cmd(ctx, &session.delete_args(), None, false, None) {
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
    pub(crate) boot: bool,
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
        if req.boot {
            if let Err(e) = start_android_emulator(ctx, &s) {
                return Err(rollback_android_sessions(ctx, manifest, state_file, e));
            }
            let report = match fetch_android_liveness(ctx, &s) {
                Ok(report) => report,
                Err(e) => return Err(rollback_android_sessions(ctx, manifest, state_file, e)),
            };
            let emulator = match emulator_from_liveness(&s, &report) {
                Some(emulator) => emulator,
                None => {
                    let e = CliError::new(
                        "SW_MOBILE_GUEST",
                        format!("Android liveness report on {target} omitted serial or boot state"),
                    );
                    return Err(rollback_android_sessions(ctx, manifest, state_file, e));
                }
            };
            s.emulators = vec![emulator];
            if let Some(slot) = manifest.sessions.last_mut() {
                *slot = s.clone();
            }
            if let Err(e) = save_mobile_manifest(state_file, manifest) {
                return Err(rollback_android_sessions(ctx, manifest, state_file, e));
            }
        }
        created.push(s);
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use sw_client_core::OperationRecord;
    use sw_client_core::exec_output::{BulkArtifactReader, hydrate_exec_output};

    use super::*;

    /// A reader over the one body the kernel retained for a spilled `stdout`.
    struct BodyReader(String);

    impl BulkArtifactReader for BodyReader {
        fn read_bulk(&self, _artifact: &str, _selector: &str) -> Result<String, String> {
            Ok(self.0.clone())
        }
    }

    fn operation(result: Value) -> OperationRecord {
        OperationRecord {
            id: "op_liveness".to_owned(),
            state: "succeeded".to_owned(),
            cursor: None,
            capability: Some(sw_names::MACHINE_EXEC_V1.to_owned()),
            authority: None,
            epoch: None,
            cancel_requested: false,
            terminal: true,
            body: json!({ "id": "op_liveness", "result": result }).to_string(),
        }
    }

    /// A liveness report over the kernel's 2048-byte inline threshold, as the guest sends it.
    fn spilled_liveness_report() -> String {
        json!({
            "boot_id": "5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b",
            "sdk": 34,
            "padding": "x".repeat(4096),
        })
        .to_string()
    }

    #[test]
    fn a_spilled_liveness_stdout_hydrates_and_extracts_the_boot_id() {
        let report = spilled_liveness_report();
        assert!(report.len() > 2048, "the report must spill");
        let result = json!({
            "status": 0,
            "stdout": {
                "artifact": "ev_01M6GZ0NM81S1D9JQ8GS4GHR6F",
                "omitted_bytes": report.len(),
                "selector": "/stdout",
            },
        });

        let output = hydrate_exec_output(&result, Some(&BodyReader(report.clone())))
            .expect("the stub hydrates");
        assert_eq!(output.stdout, report);
        assert_eq!(output.exit_code, Some(0));

        let parsed: Value = serde_json::from_str(&output.stdout).expect("liveness JSON");
        assert_eq!(
            parsed["boot_id"],
            json!("5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b")
        );
        assert!(is_valid_boot_id(
            parsed["boot_id"].as_str().expect("boot_id")
        ));
    }

    #[test]
    fn an_unhydrated_liveness_stdout_stub_is_an_explicit_error_never_empty() {
        let record = operation(json!({
            "status": 0,
            "stdout": {
                "artifact": "ev_01M6GZ0NM81S1D9JQ8GS4GHR6F",
                "omitted_bytes": 4096,
                "selector": "/stdout",
            },
        }));

        let err = exec_output_of(&record).expect_err("an unresolved stub must not read as output");
        assert_eq!(err.code, "SW_EXEC_OUTPUT_UNHYDRATED");
        assert!(
            err.message.contains("ev_01M6GZ0NM81S1D9JQ8GS4GHR6F"),
            "{}",
            err.message
        );
        assert!(
            !err.message.contains("EOF while parsing"),
            "the stub must never be handed to the JSON parser as empty text: {}",
            err.message
        );
    }

    #[test]
    fn a_hydrated_liveness_stdout_reads_through_the_operation_record() {
        let record = operation(json!({ "status": 0, "stdout": spilled_liveness_report() }));
        let output = exec_output_of(&record).expect("a string member needs no reader");
        let parsed: Value = serde_json::from_str(&output.stdout).expect("liveness JSON");
        assert_eq!(
            parsed["boot_id"],
            json!("5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b")
        );
    }
}
