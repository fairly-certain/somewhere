//! Local `adb` backend and isolation-class policy checks for `MobileTargetKind::Local` sessions.
//!
//! Drives host-local Android emulators and opted-in dedicated physical test handsets directly via
//! `adb -s <serial>` with bounded timeouts, `kill_on_drop(true)`, and zero `adb reverse
//! --remove-all` teardown so developer Metro forwards on local emulators stay intact.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{ProcessError, ProcessRequest, ProcessRunner};
use sw_kernel_types::EffectFuture;

use super::MobileSessionGrant;
use super::backend::{DispatchTracker, MobileToolBackend, ToolBackendError};
use super::backend_plan::{
    DEFAULT_LOG_MAX_BYTES, LIVENESS_TIMEOUT, app_state_steps, filter_notifications_for_package,
    is_dry_run, plan_app_state, plan_get_logs, plan_mutation_for, request_timeout, truncate_utf8,
};

const BACKEND_LABEL: &str = "local adb backend";
const MAX_LOCAL_SERIAL_LEN: usize = 128;
const MAX_LOCAL_ADB_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MUTATION_TIMEOUT: Duration = Duration::from_secs(30);
const MUTATING_CAPABILITIES: &[&str] = &["control", "app_lifecycle", "open_action"];

/// Returns the canonical exclusive-lease device ID for a local `adb` serial.
pub fn canonical_local_device_id(serial: &str) -> String {
    format!("local:{serial}")
}

/// Returns `true` when `boot_id` is non-empty and matches `^[a-zA-Z0-9._-]+$`.
pub fn is_valid_boot_id(boot_id: &str) -> bool {
    !boot_id.is_empty()
        && boot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a local `adb` device serial (non-empty, `<= 128`, ASCII graphic, no leading `-`).
pub fn validate_local_serial(serial: &str) -> Result<(), String> {
    if serial.is_empty() {
        return Err("local serial must be non-empty".into());
    }
    if serial.len() > MAX_LOCAL_SERIAL_LEN {
        return Err(format!(
            "local serial must be at most {MAX_LOCAL_SERIAL_LEN} bytes"
        ));
    }
    if serial.starts_with('-') {
        return Err("local serial must not start with '-'".into());
    }
    if !serial.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "local serial must contain only printable non-whitespace ASCII characters".into(),
        );
    }
    Ok(())
}

/// Returns `true` only for local emulator serials matching `emulator-<1..=6 digits>`.
pub fn is_local_emulator_serial(serial: &str) -> bool {
    let Some(suffix) = serial.strip_prefix("emulator-") else {
        return false;
    };
    (1..=6).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Enforces Section 4.1 isolation policy for local Android sessions.
///
/// Observe-only sessions are permitted on physical handsets. Mutating capabilities (`control`,
/// `app_lifecycle`, `open_action`) on non-emulator serials require `allow_physical == true`.
pub fn check_local_isolation(
    serial: &str,
    capabilities: &[String],
    allow_physical: bool,
) -> Result<(), String> {
    if is_local_emulator_serial(serial) || allow_physical {
        return Ok(());
    }
    if capabilities
        .iter()
        .any(|c| MUTATING_CAPABILITIES.contains(&c.as_str()))
    {
        return Err(format!(
            "local physical device '{serial}' denies mutating capabilities without allow_physical=true"
        ));
    }
    Ok(())
}

/// Resolves the host `adb` binary from `ANDROID_HOME`, `ANDROID_SDK_ROOT`, or `PATH`.
pub fn resolve_adb_binary() -> PathBuf {
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(root) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let candidate = PathBuf::from(root).join("platform-tools").join("adb");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("adb")
}

/// Async command runner abstraction for local `adb` execution.
pub trait LocalAdbRunner: Send + Sync + 'static {
    fn run_adb<'a>(
        &'a self,
        args: &'a [String],
        timeout: Duration,
    ) -> EffectFuture<'a, Result<sw_compute::RunOutput, String>>;
}

/// Real [`LocalAdbRunner`] executing host `adb` with `kill_on_drop(true)` and strict timeout.
#[derive(Debug, Clone)]
pub struct ProcessAdbRunner {
    adb_path: PathBuf,
}

impl Default for ProcessAdbRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessAdbRunner {
    pub fn new() -> Self {
        Self {
            adb_path: resolve_adb_binary(),
        }
    }

    pub fn with_path(adb_path: PathBuf) -> Self {
        Self { adb_path }
    }
}

impl LocalAdbRunner for ProcessAdbRunner {
    fn run_adb<'a>(
        &'a self,
        args: &'a [String],
        timeout: Duration,
    ) -> EffectFuture<'a, Result<sw_compute::RunOutput, String>> {
        Box::pin(async move {
            let signed_timeout =
                SignedDuration::try_from(timeout).unwrap_or_else(|_| SignedDuration::from_secs(30));
            let request = ProcessRequest {
                program: self.adb_path.clone(),
                args: args.to_vec(),
                stdin: None,
                timeout: signed_timeout,
                output_cap: MAX_LOCAL_ADB_OUTPUT_BYTES,
            };
            let out = crate::process::Runner
                .run(request)
                .await
                .map_err(|err| match err {
                    ProcessError::Timeout { .. } => {
                        format!("adb command timed out after {}ms", timeout.as_millis())
                    }
                    ProcessError::Spawn { program, message } => {
                        format!("failed spawning {program}: {message}")
                    }
                    ProcessError::Io { program, message } => {
                        format!("failed running {program}: {message}")
                    }
                })?;
            Ok(sw_compute::RunOutput {
                status: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: out.truncated > 0,
            })
        })
    }
}

/// [`MobileToolBackend`] driving a local Android emulator or opted-in physical handset via `adb`.
pub struct LocalAdbBackend {
    runner: Arc<dyn LocalAdbRunner>,
}

impl std::fmt::Debug for LocalAdbBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAdbBackend").finish_non_exhaustive()
    }
}

impl Default for LocalAdbBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalAdbBackend {
    pub fn new() -> Self {
        Self {
            runner: Arc::new(ProcessAdbRunner::new()),
        }
    }

    pub fn with_runner(runner: Arc<dyn LocalAdbRunner>) -> Self {
        Self { runner }
    }

    fn strip_adb_program(argv: &[String]) -> &[String] {
        if argv.first().map(String::as_str) == Some("adb") {
            &argv[1..]
        } else {
            argv
        }
    }

    async fn run_adb_checked(
        &self,
        action: &str,
        argv: &[String],
        timeout: Duration,
    ) -> Result<String, ToolBackendError> {
        let args = Self::strip_adb_program(argv);
        let out = self
            .runner
            .run_adb(args, timeout)
            .await
            .map_err(ToolBackendError::ExecutionFailed)?;
        if !out.succeeded() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(ToolBackendError::ExecutionFailed(format!(
                "{action} exited {}: {}",
                out.status,
                stderr.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    async fn read_boot_id(&self, serial: &str) -> Result<String, ToolBackendError> {
        let prop_args = [
            "-s".to_owned(),
            serial.to_owned(),
            "shell".to_owned(),
            "getprop".to_owned(),
            "sys.boot_id".to_owned(),
        ];
        let prop_out = self
            .runner
            .run_adb(&prop_args, LIVENESS_TIMEOUT)
            .await
            .map_err(ToolBackendError::ExecutionFailed)?;
        let mut boot_id = if prop_out.succeeded() {
            String::from_utf8_lossy(&prop_out.stdout).trim().to_owned()
        } else {
            String::new()
        };
        if boot_id.is_empty() {
            let proc_args = [
                "-s".to_owned(),
                serial.to_owned(),
                "shell".to_owned(),
                "cat".to_owned(),
                "/proc/sys/kernel/random/boot_id".to_owned(),
            ];
            let proc_out = self
                .runner
                .run_adb(&proc_args, LIVENESS_TIMEOUT)
                .await
                .map_err(ToolBackendError::ExecutionFailed)?;
            if !proc_out.succeeded() {
                let stderr = String::from_utf8_lossy(&proc_out.stderr);
                return Err(ToolBackendError::SessionRevoked(format!(
                    "adb boot_id probe exited {}: {}",
                    proc_out.status,
                    stderr.trim()
                )));
            }
            boot_id = String::from_utf8_lossy(&proc_out.stdout).trim().to_owned();
        }
        if !is_valid_boot_id(&boot_id) {
            return Err(ToolBackendError::SessionRevoked(format!(
                "local device returned invalid or empty boot_id: '{boot_id}'"
            )));
        }
        Ok(boot_id)
    }

    async fn verify_liveness(&self, grant: &MobileSessionGrant) -> Result<Value, ToolBackendError> {
        let state_args = [
            "-s".to_owned(),
            grant.serial.clone(),
            "get-state".to_owned(),
        ];
        let state_out = self
            .runner
            .run_adb(&state_args, LIVENESS_TIMEOUT)
            .await
            .map_err(ToolBackendError::ExecutionFailed)?;
        if !state_out.succeeded() {
            let stderr = String::from_utf8_lossy(&state_out.stderr);
            return Err(ToolBackendError::SessionRevoked(format!(
                "adb get-state exited {}: {}",
                state_out.status,
                stderr.trim()
            )));
        }
        let state = String::from_utf8_lossy(&state_out.stdout).trim().to_owned();
        if state != "device" {
            return Err(ToolBackendError::SessionRevoked(format!(
                "local device state is '{state}', expected 'device'"
            )));
        }

        let boot_id = self.read_boot_id(&grant.serial).await?;
        if boot_id != grant.boot_id {
            return Err(ToolBackendError::SessionRevoked(format!(
                "boot_id mismatch: expected '{}', got '{boot_id}'",
                grant.boot_id
            )));
        }
        Ok(json!({
            "serial": grant.serial,
            "boot_id": boot_id,
            "transport_ok": true,
            "boot_ok": true,
            "state": state,
        }))
    }

    async fn run_mutation(
        &self,
        grant: &MobileSessionGrant,
        tool: &str,
        request: &Value,
        tracker: &DispatchTracker,
        planned: Vec<Vec<String>>,
        result: Value,
    ) -> Result<Value, ToolBackendError> {
        if is_dry_run(request) {
            return Ok(json!({
                "ok": true,
                "dry_run": true,
                "dispatched": false,
                "tool": tool,
                "serial": grant.serial,
                "boot_id": grant.boot_id,
                "planned_argv": planned,
            }));
        }
        let mut last_out = String::new();
        for (idx, argv) in planned.iter().enumerate() {
            if idx > 0 {
                self.verify_liveness(grant).await?;
            }
            tracker
                .check_live()
                .map_err(ToolBackendError::SessionRevoked)?;
            tracker.mark_dispatched();
            last_out = self.run_adb_checked(tool, argv, MUTATION_TIMEOUT).await?;
        }
        let mut reply = result;
        if let Some(obj) = reply.as_object_mut()
            && matches!(tool, "launch_app" | "open_url")
        {
            obj.insert("output".into(), Value::String(last_out.trim().to_owned()));
        }
        Ok(reply)
    }

    async fn get_logs(
        &self,
        grant: &MobileSessionGrant,
        request: &Value,
    ) -> Result<Value, ToolBackendError> {
        let plan = plan_get_logs(&grant.serial, request, BACKEND_LABEL)?;
        let timeout = request_timeout(request);
        let text = tokio::time::timeout(
            timeout,
            self.run_adb_checked("get_logs", &plan.argv, timeout),
        )
        .await
        .map_err(|_| {
            ToolBackendError::ExecutionFailed(format!(
                "get_logs timed out after {}ms",
                timeout.as_millis()
            ))
        })??;
        let bounded = truncate_utf8(&text, plan.max_bytes);
        Ok(json!({
            "ok": true,
            "buffer": plan.buffer,
            "lines": plan.lines,
            "truncated": bounded.len() < text.len(),
            "logs": bounded,
        }))
    }

    async fn app_state(
        &self,
        grant: &MobileSessionGrant,
        request: &Value,
    ) -> Result<Value, ToolBackendError> {
        let plan = plan_app_state(request)?;
        let steps = app_state_steps(
            &grant.serial,
            plan.package.as_deref(),
            plan.include_gfxinfo,
            plan.include_notifications,
        );
        let timeout = request_timeout(request);
        tokio::time::timeout(timeout, async {
            let mut reply = json!({ "ok": true });
            if let Some(ref pkg) = plan.package {
                reply["package"] = Value::String(pkg.clone());
            }
            for (action, key, argv) in steps {
                let raw = self.run_adb_checked(action, &argv, timeout).await?;
                let content = if key == "notifications" {
                    match plan.package.as_deref() {
                        Some(pkg) => filter_notifications_for_package(&raw, pkg),
                        None => raw,
                    }
                } else {
                    raw
                };
                reply[key] =
                    Value::String(truncate_utf8(&content, DEFAULT_LOG_MAX_BYTES).to_owned());
            }
            Ok(reply)
        })
        .await
        .map_err(|_| {
            ToolBackendError::ExecutionFailed(format!(
                "app_state timed out after {}ms",
                timeout.as_millis()
            ))
        })?
    }
}

impl MobileToolBackend for LocalAdbBackend {
    fn execute<'a>(
        &'a self,
        grant: &'a MobileSessionGrant,
        tool: &'a str,
        request: &'a Value,
        tracker: Arc<DispatchTracker>,
    ) -> EffectFuture<'a, Result<Value, ToolBackendError>> {
        Box::pin(async move {
            if matches!(tool, "get_logs" | "app_state") {
                tokio::time::timeout(LIVENESS_TIMEOUT, self.verify_liveness(grant))
                    .await
                    .map_err(|_| {
                        ToolBackendError::ExecutionFailed(format!(
                            "{tool} liveness timed out after {}ms",
                            LIVENESS_TIMEOUT.as_millis()
                        ))
                    })??;
                return if tool == "get_logs" {
                    self.get_logs(grant, request).await
                } else {
                    self.app_state(grant, request).await
                };
            }
            let liveness = tokio::time::timeout(LIVENESS_TIMEOUT, self.verify_liveness(grant))
                .await
                .map_err(|_| {
                    ToolBackendError::ExecutionFailed(format!(
                        "{tool} liveness timed out after {}ms",
                        LIVENESS_TIMEOUT.as_millis()
                    ))
                })??;
            match tool {
                "device_info" => Ok(json!({
                    "ok": true,
                    "device_id": grant.device_id,
                    "serial": grant.serial,
                    "name": grant.name,
                    "platform": grant.platform,
                    "boot_id": grant.boot_id,
                    "target_kind": "local",
                    "liveness": liveness,
                })),
                "launch_app" | "open_url" | "tap" | "swipe" | "press_key" | "type_text" => {
                    let (planned, reply) = plan_mutation_for(grant, tool, request, BACKEND_LABEL)?;
                    self.run_mutation(grant, tool, request, &tracker, planned, reply)
                        .await
                }
                other => Err(ToolBackendError::ToolUnsupported(format!(
                    "tool '{other}' is not implemented by {BACKEND_LABEL}"
                ))),
            }
        })
    }

    fn on_revoke<'a>(
        &'a self,
        _grant: &'a MobileSessionGrant,
        _reason: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        // Local sessions install no persistent device-side reverse routes or guest bridge
        // processes, and in-flight commands are terminated by handler drain + `kill_on_drop`.
        // Returning `Ok(())` without invoking `adb` preserves pre-existing developer Metro
        // forwards and prevents stranding a device in `CleanupPending` if `adb` is unavailable.
        Box::pin(async { Ok(()) })
    }
}
