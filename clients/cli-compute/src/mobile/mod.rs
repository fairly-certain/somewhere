//! `sw mobile` plumbing command group.

pub(crate) mod cdp;
pub(crate) mod lifecycle;
pub(crate) mod platform;
pub(crate) mod probe;
pub(crate) mod session;

use std::path::{Path, PathBuf};

use clap::{ArgMatches, Command};
use serde::{Deserialize, Serialize};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_intent_types::machines::MachineDelete;

use crate::helpers::{generate_uuid_v4, random_hex_nonce};

pub(crate) const MOBILE_STATE_FILE: &str = "sw-mobile-sessions.json";
pub(crate) const MOBILE_DEFAULT_APK: &str = "app/build/outputs/apk/debug/app-debug.apk";
pub(crate) const MOBILE_DEFAULT_PROVIDER: &str = "boat-android-emu";
pub(crate) const MOBILE_SESSIONS_PATH: &str = "/v1/mobile/sessions";

/// Recorded emulator or simulator entry inside a mobile worktree manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MobileEmulator {
    pub(crate) id: String,
    pub(crate) platform: String,
    pub(crate) serial: String,
    #[serde(default)]
    pub(crate) boot_id: String,
    #[serde(default)]
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) headless: bool,
    #[serde(default)]
    pub(crate) controller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) adb_port: Option<u16>,
    #[serde(default)]
    pub(crate) stream_port: Option<u16>,
    #[serde(default)]
    pub(crate) app_package: String,
    #[serde(default)]
    pub(crate) apk_sha256: String,
    #[serde(default)]
    pub(crate) js_revision: String,
    #[serde(default)]
    pub(crate) updated_at: String,
}

/// Recorded mobile sandbox session binding inside `sw-mobile-sessions.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MobileSession {
    #[serde(default)]
    pub(crate) platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) ios_owner: String,
    pub(crate) target: String,
    pub(crate) provider: String,
    #[serde(default)]
    pub(crate) repo_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) branch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) source_sha256: String,
    #[serde(default)]
    pub(crate) apk_path: String,
    #[serde(default)]
    pub(crate) created_at: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) pending: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) create_intent_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) create_operation_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) next_action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) resource_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) external_id: String,
    #[serde(default)]
    pub(crate) generation: i64,
    #[serde(default)]
    pub(crate) emulators: Vec<MobileEmulator>,
}

impl MobileSession {
    // Cleanup must use the binding that was recorded before create, including on rollback.
    fn delete_args(&self) -> MachineDelete {
        MachineDelete {
            machine: self.target.clone(),
            instance: Some(self.provider.clone()),
            force: true,
            ..MachineDelete::default()
        }
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Per-worktree mobile binding manifest (`sw-mobile-sessions.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MobileManifest {
    #[serde(default)]
    pub(crate) worktree_path: String,
    #[serde(default)]
    pub(crate) sessions: Vec<MobileSession>,
}

/// Builds the visible `sw mobile` plumbing command tree.
pub(crate) fn command() -> Command {
    Command::new("mobile")
        .about("Manage headless Android emulators and iOS Simulators for this worktree")
        .subcommand(lifecycle::up_command())
        .subcommand(lifecycle::status_command())
        .subcommand(lifecycle::down_command())
        .subcommand(lifecycle::pull_apk_command())
        .subcommand(lifecycle::snapshot_command())
        .subcommand(platform::devices_command())
        .subcommand(platform::ios_command())
        .subcommand(platform::android_command())
        .subcommand(platform::tunnel_command())
        .subcommand(platform::simulator_command())
        .subcommand(session::session_command())
        .subcommand(session::liveness_command())
        .subcommand(session::recover_command())
        .subcommand(session::revoke_command())
        .subcommand(session::route_command())
        .subcommand(cdp::cdp_command())
}

/// Dispatches `sw mobile <subcommand>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("up", sub)) => lifecycle::cmd_up(ctx, sub),
        Some(("status", sub)) => lifecycle::cmd_status(ctx, sub),
        Some(("down", sub)) => lifecycle::cmd_down(ctx, sub),
        Some(("pull-apk", sub)) => lifecycle::cmd_pull_apk(ctx, sub),
        Some(("snapshot", sub)) => lifecycle::cmd_snapshot(ctx, sub),
        Some(("devices", sub)) => platform::cmd_devices(ctx, sub),
        Some(("ios", sub)) => platform::cmd_platform(ctx, "ios", sub),
        Some(("android", sub)) => platform::cmd_platform(ctx, "android", sub),
        Some(("tunnel", sub)) => platform::cmd_tunnel(ctx, sub),
        Some(("simulator", sub)) => platform::cmd_simulator(ctx, sub),
        Some(("session", sub)) => session::dispatch_session(ctx, sub),
        Some(("liveness", sub)) => session::cmd_liveness(ctx, sub),
        Some(("recover", sub)) => session::cmd_android_action(ctx, "recover", sub),
        Some(("revoke", sub)) => session::cmd_android_action(ctx, "revoke", sub),
        Some(("route", sub)) => session::dispatch_route(ctx, sub),
        Some(("cdp", sub)) => cdp::cmd_cdp(ctx, sub),
        None => lifecycle::cmd_status(ctx, matches),
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown mobile subcommand {other:?}"),
        )),
    }
}

/// Resolves the current worktree root and mobile manifest path.
pub(crate) fn resolve_mobile_context(ctx: &CliCtx<'_>) -> CliResult<(PathBuf, PathBuf)> {
    let cwd =
        std::env::current_dir().map_err(|e| CliError::new("SW_IO", format!("resolve cwd: {e}")))?;
    let root = find_git_root(&cwd).unwrap_or(cwd);
    let file = ctx.daemon.state_dir.join(MOBILE_STATE_FILE);
    Ok((root, file))
}

fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    loop {
        if cur.join(".git").exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

pub(crate) fn load_mobile_manifest(file: &Path, root: &Path) -> CliResult<MobileManifest> {
    let root_str = root.display().to_string();
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(MobileManifest {
                worktree_path: root_str,
                sessions: Vec::new(),
            });
        }
        Err(e) => {
            return Err(CliError::new(
                "SW_IO",
                format!("read {}: {e}", file.display()),
            ));
        }
    };
    let mut manifest: MobileManifest = serde_json::from_slice(&bytes).map_err(|e| {
        CliError::new(
            "SW_MOBILE_BINDING",
            format!("parse {}: {e}", file.display()),
        )
    })?;
    for s in &mut manifest.sessions {
        if s.platform.is_empty() {
            s.platform = "android".to_owned();
        }
    }
    Ok(manifest)
}

pub(crate) fn save_mobile_manifest(file: &Path, manifest: &MobileManifest) -> CliResult<()> {
    if manifest.sessions.is_empty() {
        match std::fs::remove_file(file) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(CliError::new(
                    "SW_IO",
                    format!("remove {}: {e}", file.display()),
                ));
            }
        }
    }
    let mut data = serde_json::to_vec_pretty(manifest)
        .map_err(|e| CliError::new("SW_MOBILE_BINDING", e.to_string()))?;
    data.push(b'\n');
    write_atomic(file, &data, 0o600, 0o700)
}

/// Validates a provider instance name for Android KVM sandboxes.
pub(crate) fn validate_mobile_provider(instance: &str) -> CliResult<()> {
    let ok = !instance.is_empty()
        && instance.len() <= 64
        && instance.as_bytes()[0].is_ascii_alphanumeric()
        && instance
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !ok {
        return Err(CliError::new(
            "SW_USAGE",
            format!("invalid mobile provider instance: {instance}"),
        ));
    }
    let kind = instance
        .split_once('-')
        .map_or(instance, |(k, _)| k)
        .to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "daytona" | "modal" | "vercel" | "e2b" | "apple" | "macos" | "direct"
    ) {
        return Err(CliError::new(
            "SW_MOBILE_KVM",
            format!(
                "{instance} cannot supply an isolated x86_64 Android guest with /dev/kvm. Use a KVM-enabled Boat, GCP or local Linux profile."
            ),
        ));
    }
    Ok(())
}

/// Generates a new mobile sandbox identifier using pure-Rust UUIDv4 entropy (no `uuidgen`).
pub(crate) fn new_mobile_session_id() -> String {
    generate_uuid_v4()
}

/// Generates a short lowercase hex nonce for temp directories and sandbox names.
pub(crate) fn new_mobile_nonce() -> String {
    random_hex_nonce(16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v4_and_provider_validation_work_without_uuidgen() {
        let u1 = new_mobile_session_id();
        let u2 = new_mobile_session_id();
        assert_eq!(u1.len(), 36);
        assert_eq!(u1.as_bytes()[14], b'4');
        assert_ne!(u1, u2);
        assert!(validate_mobile_provider("boat-android-emu").is_ok());
        assert!(validate_mobile_provider("daytona").is_err());
        assert!(validate_mobile_provider("apple").is_err());
    }
}
