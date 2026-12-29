//! Backend trait, dispatch tracker, and real `GuestMobileBackend` executing safe `argv`-array
//! commands through `sw_bundle::network_role::GuestRunner` and `sw-android-emu.sh`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use sw_bundle::network_role::GuestRunner;
use sw_kernel_types::EffectFuture;

use super::MobileSessionGrant;
use super::backend_plan::{
    DEFAULT_LOG_MAX_BYTES, LIVENESS_TIMEOUT, app_state_steps, check_agent_controller,
    filter_notifications_for_package, is_dry_run, plan_app_state, plan_get_logs, plan_mutation,
    request_timeout, truncate_utf8,
};
use super::policy::sanitize_wire_message;

const DEFAULT_HELPER: &str = "/usr/local/bin/sw-android-emu.sh";
const BACKEND_LABEL: &str = "guest mobile backend";

type LiveCheckFn = dyn Fn() -> Result<(), String> + Send + Sync;

/// Tracks whether a backend has crossed the mutation dispatch boundary for the current tool call.
///
/// Backends must call [`DispatchTracker::mark_dispatched`] immediately before submitting a
/// mutating command (never during read-only liveness checks, validation, or `dry_run: true`).
#[derive(Default)]
pub struct DispatchTracker {
    dispatched: AtomicBool,
    live_check: Option<Arc<LiveCheckFn>>,
}

impl std::fmt::Debug for DispatchTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchTracker")
            .field("dispatched", &self.is_dispatched())
            .field("has_live_check", &self.live_check.is_some())
            .finish()
    }
}

impl DispatchTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_live_check(check: Arc<LiveCheckFn>) -> Self {
        Self {
            dispatched: AtomicBool::new(false),
            live_check: Some(check),
        }
    }

    pub fn mark_dispatched(&self) {
        self.dispatched.store(true, Ordering::SeqCst);
    }

    pub fn is_dispatched(&self) -> bool {
        self.dispatched.load(Ordering::SeqCst)
    }

    /// Re-verifies that the lease is active, unfenced, and unexpired before mutating.
    pub fn check_live(&self) -> Result<(), String> {
        match &self.live_check {
            Some(check) => check(),
            None => Ok(()),
        }
    }
}

/// Structured error returned by a [`MobileToolBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolBackendError {
    SessionRevoked(String),
    HumanHoldActive(String),
    PolicyBlocked(String),
    ToolUnsupported(String),
    ExecutionFailed(String),
    Structured {
        kind: &'static str,
        message: String,
        dispatched: Option<bool>,
    },
}

impl ToolBackendError {
    pub fn error_kind(&self) -> &'static str {
        match self {
            Self::SessionRevoked(_) => "SessionRevoked",
            Self::HumanHoldActive(_) => "HumanHoldActive",
            Self::PolicyBlocked(_) => "PolicyBlocked",
            Self::ToolUnsupported(_) => "ToolUnsupported",
            Self::ExecutionFailed(_) => "ToolFailed",
            Self::Structured { kind, .. } => kind,
        }
    }

    pub fn message(&self) -> String {
        let raw = match self {
            Self::SessionRevoked(m)
            | Self::HumanHoldActive(m)
            | Self::PolicyBlocked(m)
            | Self::ToolUnsupported(m)
            | Self::ExecutionFailed(m) => m,
            Self::Structured { message, .. } => message,
        };
        sanitize_wire_message(raw)
    }

    /// Optional explicit `dispatched` override (e.g. `false` when `hydraulics` rejects a
    /// pre-dispatch `if_tag` check before submitting any RPC to the device).
    pub fn dispatched_override(&self) -> Option<bool> {
        match self {
            Self::Structured { dispatched, .. } => *dispatched,
            _ => None,
        }
    }
}

/// Execution backend invoked by the managed mobile session broker after policy checks pass.
pub trait MobileToolBackend: Send + Sync + 'static {
    /// Returns optional Hydraulics v5 tool names supported by this backend.
    fn supported_v5_tools(&self) -> Vec<String> {
        Vec::new()
    }

    /// Executes an authorized tool call for `grant`, updating `tracker` only right before mutating.
    fn execute<'a>(
        &'a self,
        grant: &'a MobileSessionGrant,
        tool: &'a str,
        request: &'a Value,
        tracker: Arc<DispatchTracker>,
    ) -> EffectFuture<'a, Result<Value, ToolBackendError>>;

    /// Tears down live relays/viewers/fences inside the guest when a session is revoked.
    fn on_revoke<'a>(
        &'a self,
        grant: &'a MobileSessionGrant,
        reason: &'a str,
    ) -> EffectFuture<'a, Result<(), String>>;
}

/// Real backend wrapping [`GuestRunner`] and `/usr/local/bin/sw-android-emu.sh`.
pub struct GuestMobileBackend {
    runner: Arc<dyn GuestRunner>,
    helper: String,
}

impl std::fmt::Debug for GuestMobileBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestMobileBackend")
            .field("helper", &self.helper)
            .finish_non_exhaustive()
    }
}

impl GuestMobileBackend {
    pub const DEFAULT_HELPER: &'static str = DEFAULT_HELPER;

    pub fn new(runner: Arc<dyn GuestRunner>) -> Self {
        Self {
            runner,
            helper: DEFAULT_HELPER.into(),
        }
    }

    pub fn with_helper(mut self, helper: impl Into<String>) -> Self {
        self.helper = helper.into();
        self
    }

    async fn run_argv(
        &self,
        guest: &str,
        argv: &[String],
    ) -> Result<sw_compute::RunOutput, ToolBackendError> {
        self.runner
            .run_in_guest(guest, argv)
            .await
            .map_err(|e| ToolBackendError::ExecutionFailed(e.to_string()))
    }

    async fn verify_liveness(
        &self,
        grant: &MobileSessionGrant,
        require_agent_control: bool,
    ) -> Result<Value, ToolBackendError> {
        let argv = [self.helper.clone(), "liveness".into()];
        let out = self.run_argv(&grant.guest, &argv).await?;
        if !out.succeeded() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(ToolBackendError::SessionRevoked(format!(
                "liveness exited {}: {}",
                out.status,
                stderr.trim()
            )));
        }
        let report: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            ToolBackendError::ExecutionFailed(format!("invalid liveness JSON: {e}"))
        })?;
        let transport_ok = report
            .get("transport_ok")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let boot_ok = report
            .get("boot_ok")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let boot_id = report.get("boot_id").and_then(Value::as_str).unwrap_or("");
        if !transport_ok || !boot_ok {
            return Err(ToolBackendError::SessionRevoked(format!(
                "device transport/boot unhealthy (transport_ok={transport_ok}, boot_ok={boot_ok})"
            )));
        }
        if boot_id != grant.boot_id {
            return Err(ToolBackendError::SessionRevoked(format!(
                "boot_id mismatch: expected '{}', got '{boot_id}'",
                grant.boot_id
            )));
        }
        if require_agent_control {
            check_agent_controller(&report)?;
        }
        Ok(report)
    }

    async fn adb_checked(
        &self,
        grant: &MobileSessionGrant,
        action: &str,
        args: &[String],
    ) -> Result<String, ToolBackendError> {
        let out = self.run_argv(&grant.guest, args).await?;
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
            // Re-check human takeover on subsequent commands in multi-command mutations (e.g.
            // a human takeover between `am force-stop` and `monkey`).
            if idx > 0 {
                self.verify_liveness(grant, true).await?;
            }
            // Re-check lease/expiry before every command in multi-command mutations.
            tracker
                .check_live()
                .map_err(ToolBackendError::SessionRevoked)?;
            // `GuestRunner::run_in_guest` is the narrowest submission boundary exposed by the
            // trait. Marking immediately before each submission ensures that if command 1 has
            // already been submitted and command 2 fails the pre-flight check, `dispatched`
            // remains `true`.
            tracker.mark_dispatched();
            last_out = self.adb_checked(grant, tool, argv).await?;
        }
        let mut reply = result;
        if let Some(obj) = reply.as_object_mut()
            && matches!(tool, "launch_app" | "open_url")
        {
            obj.insert("output".into(), Value::String(last_out.trim().to_owned()));
        }
        Ok(reply)
    }
}

impl MobileToolBackend for GuestMobileBackend {
    fn execute<'a>(
        &'a self,
        grant: &'a MobileSessionGrant,
        tool: &'a str,
        request: &'a Value,
        tracker: Arc<DispatchTracker>,
    ) -> EffectFuture<'a, Result<Value, ToolBackendError>> {
        Box::pin(async move {
            if matches!(tool, "get_logs" | "app_state") {
                // Bound remote liveness separately from the caller's adb read `timeout_ms` so WAN
                // Boat `sw fs run` liveness (~1.7 s) does not starve a 3 s `get_logs` read budget.
                tokio::time::timeout(LIVENESS_TIMEOUT, self.verify_liveness(grant, false))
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
            let is_mutation = matches!(
                tool,
                "launch_app" | "open_url" | "tap" | "swipe" | "press_key" | "type_text"
            );
            let liveness = self.verify_liveness(grant, is_mutation).await?;
            match tool {
                "device_info" => Ok(json!({
                    "ok": true,
                    "device_id": grant.device_id,
                    "serial": grant.serial,
                    "name": grant.name,
                    "platform": grant.platform,
                    "boot_id": grant.boot_id,
                    "controller": liveness.get("controller").cloned().unwrap_or(Value::Null),
                    "liveness": liveness,
                })),
                "launch_app" | "open_url" | "tap" | "swipe" | "press_key" | "type_text" => {
                    let (planned, reply) = plan_mutation(grant, tool, request)?;
                    self.run_mutation(grant, tool, request, &tracker, planned, reply)
                        .await
                }
                other => Err(ToolBackendError::ToolUnsupported(format!(
                    "tool '{other}' is not implemented by guest mobile backend"
                ))),
            }
        })
    }

    fn on_revoke<'a>(
        &'a self,
        grant: &'a MobileSessionGrant,
        _reason: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let argv = [self.helper.clone(), "revoke".into(), grant.boot_id.clone()];
            let out = self
                .runner
                .run_in_guest(&grant.guest, &argv)
                .await
                .map_err(|e| format!("failed running guest revoke: {e}"))?;
            if !out.succeeded() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("boot changed") || stderr.contains("boot_id mismatch") {
                    return Ok(());
                }
                return Err(format!(
                    "guest revoke exited {}: {}",
                    out.status,
                    stderr.trim()
                ));
            }
            Ok(())
        })
    }
}

impl GuestMobileBackend {
    async fn get_logs(
        &self,
        grant: &MobileSessionGrant,
        request: &Value,
    ) -> Result<Value, ToolBackendError> {
        let plan = plan_get_logs(&grant.serial, request, BACKEND_LABEL)?;
        let timeout = request_timeout(request);
        let text = tokio::time::timeout(timeout, self.adb_checked(grant, "get_logs", &plan.argv))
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
        let timeout = request_timeout(request);
        tokio::time::timeout(
            timeout,
            self.collect_app_state(
                grant,
                plan.package,
                plan.include_gfxinfo,
                plan.include_notifications,
            ),
        )
        .await
        .map_err(|_| {
            ToolBackendError::ExecutionFailed(format!(
                "app_state timed out after {}ms",
                timeout.as_millis()
            ))
        })?
    }

    async fn collect_app_state(
        &self,
        grant: &MobileSessionGrant,
        package: Option<String>,
        include_gfxinfo: bool,
        include_notifications: bool,
    ) -> Result<Value, ToolBackendError> {
        let mut reply = json!({ "ok": true });
        if let Some(ref pkg) = package {
            reply["package"] = Value::String(pkg.clone());
        }
        for (action, key, argv) in app_state_steps(
            &grant.serial,
            package.as_deref(),
            include_gfxinfo,
            include_notifications,
        ) {
            let raw = self.adb_checked(grant, action, &argv).await?;
            let content = if key == "notifications" {
                match package.as_deref() {
                    Some(pkg) => filter_notifications_for_package(&raw, pkg),
                    None => raw,
                }
            } else {
                raw
            };
            reply[key] = Value::String(truncate_utf8(&content, DEFAULT_LOG_MAX_BYTES).to_owned());
        }
        Ok(reply)
    }
}
