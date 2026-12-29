//! Drain/health-gate, sibling restart, auto-rollback, and metadata reconciliation helpers.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;
use sw_client_core::{Core, CoreConfig, default_config};

use crate::anti_rollback::{advance_and_persist_floor, clear_staged_and_update_floor};
use crate::components::{
    ARTIFACT_CACHE_LAUNCHD_LABEL, ARTIFACT_CACHE_SYSTEMD_UNIT, write_host_component_receipts,
};
use crate::daemon_gate::{
    DaemonRunning, REASON_HEALTH_GATE_FAILED, probe_daemon, start_previous_daemon, stop_daemon,
};
use crate::layout::{
    DevOverride, PENDING_PRIVILEGED_FILENAME, PRIVILEGED_FINALIZE_HINT, PendingPrivileged,
    PendingPrivilegedComponent, STATE_ERROR, STATE_ROLLED_BACK, STATE_SCHEMA_VERSION,
    STATE_WAITING_FOR_DRAIN, UpdateState, UpdateStateError, UpdaterClock, UpgradeEvidence,
    UpgradeReceipt, append_upgrade_evidence, append_upgrade_receipt, bin_path, clear_dev_override,
    install_root, normalize_return_channel, now_rfc3339, read_update_state, write_dev_override,
    write_json_file, write_update_state,
};
use crate::links::{LinkSnapshot, is_managed_swd_link, restore_snapshot, version_from_target};
use crate::manifest::{CHANNEL_LOCAL, MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME};
use crate::manifest_binary::file_sha256_and_size;
use crate::transaction::{
    DEFAULT_DRAIN_POLL_MS, DEFAULT_DRAIN_TIMEOUT_MS, InstallOptions, TxInput, UpdateResult,
    UpdaterOptions, current_installed_version,
};
use crate::trust_roots::{VerifiedManifest, VerifyManifestOptions, verify_signed_manifest};

const REASON_DAEMON_PINNED: &str = "SW_DAEMON_BUILD_PINNED";
const REASON_DRAIN_TIMEOUT: &str = "SW_UPDATE_DRAIN_TIMEOUT";

pub(crate) fn read_and_verify_manifest(
    opts: &UpdaterOptions<'_>,
    dir: &Path,
    install: &InstallOptions,
) -> CliResult<(VerifiedManifest, Vec<u8>)> {
    let manifest_raw = fs::read(dir.join(MANIFEST_FILENAME)).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            "SW_UPDATE_MANIFEST_MISSING"
        } else {
            "SW_UPDATE_MANIFEST_INVALID"
        };
        CliError::new(code, "cannot read release-manifest.json").with_cause(e)
    })?;
    let sig_raw = fs::read(dir.join(MANIFEST_SIGNATURE_FILENAME)).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            "SW_UPDATE_SIGNATURE_MISSING"
        } else {
            "SW_UPDATE_SIGNATURE_INVALID"
        };
        CliError::new(code, "cannot read release-manifest.sig").with_cause(e)
    })?;
    let verified = verify_manifest_bytes(opts, &manifest_raw, &sig_raw, install)?;
    Ok((verified, sig_raw))
}

pub(crate) fn verify_manifest_bytes(
    opts: &UpdaterOptions<'_>,
    manifest_raw: &[u8],
    sig_raw: &[u8],
    install: &InstallOptions,
) -> CliResult<VerifiedManifest> {
    let signers_path = if !install.signers_path.is_empty() {
        Some(Path::new(&install.signers_path))
    } else {
        opts.signers_path.as_deref()
    };
    let allow_dev: &[String] = install
        .allow_dev_signers
        .as_deref()
        .unwrap_or(&opts.allow_dev_signers);
    let clock = opts.clock();
    verify_signed_manifest(
        manifest_raw,
        sig_raw,
        &VerifyManifestOptions {
            home_dir: Some(opts.home_dir),
            signers_path,
            trust_roots: opts.trust_roots,
            allow_dev_signers: allow_dev,
            clock: Some(clock.as_ref()),
        },
    )
}

pub(crate) fn drain_store(
    opts: &UpdaterOptions<'_>,
    tx: &TxInput,
    staged_swd: &Path,
    store_path: &Path,
    clock: &dyn UpdaterClock,
) -> CliResult<bool> {
    let runner = opts.runner();
    let timeout_ms = opts.drain_timeout_ms.unwrap_or(DEFAULT_DRAIN_TIMEOUT_MS);
    let poll_ms = opts.drain_poll_ms.unwrap_or(DEFAULT_DRAIN_POLL_MS);
    let deadline = clock
        .now_ms()
        .saturating_add(i64::try_from(timeout_ms).unwrap_or(i64::MAX));
    let (mut waited, mut quiet) = (false, false);
    loop {
        let out = runner.run(
            &CommandSpec::new(staged_swd.display().to_string())
                .args(["--check-store", "--store"])
                .arg(store_path),
        )?;
        if out.success {
            return Ok(waited);
        }
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if !detail.contains("SW_GENERATION_PINNED") {
            return Err(CliError::new(
                "SW_DAEMON_BUILD_SCHEMA",
                format!("store check failed: {detail}"),
            ));
        }
        let pinned_ops: Vec<String> = detail
            .split_whitespace()
            .map(|f| f.trim_matches(|c: char| ".,:;()[]{}\"'".contains(c)))
            .filter(|f| f.starts_with("op_"))
            .map(str::to_owned)
            .collect();
        if !quiet {
            let _ = append_upgrade_evidence(
                opts.home_dir,
                UpgradeEvidence {
                    schema_version: 1,
                    kind: "host.upgrade.blocked_pinned".to_owned(),
                    timestamp: now_rfc3339(clock),
                    host_os: opts.host_os.clone(),
                    host_arch: opts.host_arch.clone(),
                    from_version: current_installed_version(opts),
                    to_version: tx.release_version.clone(),
                    manifest_digest: tx.manifest_digest.clone(),
                    reason_code: REASON_DAEMON_PINNED.to_owned(),
                    summary: format!(
                        "upgrade to {} blocked: pinned operations",
                        tx.release_version
                    ),
                    detail: detail.clone(),
                    rollback_target: String::new(),
                    rollback_ok: false,
                    pinned_operations: pinned_ops.clone(),
                },
            );
        }
        quiet = true;
        if !tx.wait_for_drain {
            return Err(CliError::new(REASON_DAEMON_PINNED, detail));
        }
        waited = true;
        record_state(
            opts.home_dir,
            tx,
            STATE_WAITING_FOR_DRAIN,
            pinned_ops.clone(),
            None,
            clock,
        )?;
        if clock.now_ms() >= deadline {
            let _ = record_state(
                opts.home_dir,
                tx,
                STATE_ERROR,
                pinned_ops,
                Some(UpdateStateError {
                    reason: REASON_DRAIN_TIMEOUT.to_owned(),
                    message: format!("Operations still pinned running build after {timeout_ms}ms"),
                }),
                clock,
            );
            return Err(CliError::new(REASON_DRAIN_TIMEOUT, "drain timed out"));
        }
        clock.sleep_ms(poll_ms);
    }
}

pub(crate) fn open_core(opts: &UpdaterOptions<'_>) -> Option<Arc<Core>> {
    let store_dir = opts
        .home_dir
        .join(".local")
        .join("state")
        .join("somewhere")
        .join("client");
    let _ = fs::create_dir_all(&store_dir);
    let cfg: CoreConfig = default_config(
        opts.socket_path().display().to_string(),
        store_dir.join("updater.db").display().to_string(),
        "sw-updater".to_owned(),
    );
    Core::new(cfg).ok()
}

pub(crate) fn restart_siblings(opts: &UpdaterOptions<'_>) -> CliResult<Vec<String>> {
    let runner = opts.runner();
    let mut restarted = Vec::new();
    match opts.host_os.as_str() {
        "linux" => {
            let unit = ARTIFACT_CACHE_SYSTEMD_UNIT;
            if runner
                .run(&CommandSpec::new("systemctl").args(["--user", "is-active", unit]))?
                .success
            {
                let res =
                    runner.run(&CommandSpec::new("systemctl").args(["--user", "restart", unit]))?;
                if !res.success {
                    return Err(CliError::new(
                        "SW_UPDATE_SIBLING_RESTART_FAILED",
                        format!("restart {unit} failed"),
                    ));
                }
                restarted.push(unit.to_owned());
            }
        }
        "darwin" => {
            let label = ARTIFACT_CACHE_LAUNCHD_LABEL;
            let plist = opts
                .home_dir
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{label}.plist"));
            if plist.is_file() {
                let target = format!("gui/{}/{label}", rustix::process::getuid().as_raw());
                let res = runner.run(&CommandSpec::new("launchctl").args([
                    "kickstart",
                    "-k",
                    &target,
                ]))?;
                if !res.success {
                    return Err(CliError::new(
                        "SW_UPDATE_SIBLING_RESTART_FAILED",
                        format!("restart {label} failed"),
                    ));
                }
                restarted.push(label.to_owned());
            }
        }
        _ => {}
    }
    Ok(restarted)
}

#[expect(
    clippy::too_many_arguments,
    reason = "captures the exact transaction rollback state for health verification and evidence"
)]
pub(crate) fn auto_rollback(
    opts: &UpdaterOptions<'_>,
    snap: &LinkSnapshot,
    release_dir: &Path,
    from_version: &str,
    tx: &TxInput,
    failed_build: &str,
    before_daemon: Option<&DaemonRunning>,
    cause: CliError,
    clock: &dyn UpdaterClock,
) -> CliResult<UpdateResult> {
    let stop_res = stop_daemon(opts);
    let restore_res = restore_snapshot(opts.home_dir, &opts.platform(), snap, release_dir);
    let start_res = if restore_res.is_ok() {
        start_previous_daemon(opts)
    } else {
        Ok(())
    };
    let mut rollback_ok = restore_res.is_ok() && start_res.is_ok();
    let mut probe_err_msg = String::new();
    if rollback_ok && let Some(prev) = before_daemon {
        match probe_daemon(opts) {
            Ok(Some(now)) => {
                if !failed_build.is_empty() && now.build == failed_build && now.build != prev.build
                {
                    rollback_ok = false;
                    probe_err_msg =
                        format!("rollback probe still answered with failed build {failed_build}");
                }
            }
            Ok(None) => {
                rollback_ok = false;
                probe_err_msg = "previous daemon did not answer after rollback restart".to_owned();
            }
            Err(e) => {
                rollback_ok = false;
                probe_err_msg = format!("previous daemon probe failed: {e}");
            }
        }
    }
    let now = now_rfc3339(clock);
    let duration_ms = clock.now_ms().saturating_sub(tx.tx_start_ms).max(0);
    let mut parts = vec![cause.to_string()];
    if let Err(ref e) = stop_res {
        parts.push(format!("stop error: {e}"));
    }
    if let Err(ref e) = restore_res {
        parts.push(format!("restore error: {e}"));
    }
    if let Err(ref e) = start_res {
        parts.push(format!("start error: {e}"));
    }
    if !probe_err_msg.is_empty() {
        parts.push(probe_err_msg);
    }
    let detail = parts.join("; ");
    let rollback_target = if !snap.prev_current_target.as_os_str().is_empty() {
        snap.prev_current_target.display().to_string()
    } else {
        snap.prev_somewhere_target.display().to_string()
    };
    let _ = append_upgrade_evidence(
        opts.home_dir,
        UpgradeEvidence {
            schema_version: 1,
            kind: "host.upgrade.rolled_back".to_owned(),
            timestamp: now.clone(),
            host_os: opts.host_os.clone(),
            host_arch: opts.host_arch.clone(),
            from_version: from_version.to_owned(),
            to_version: tx.release_version.clone(),
            manifest_digest: tx.manifest_digest.clone(),
            reason_code: REASON_HEALTH_GATE_FAILED.to_owned(),
            summary: format!("rolled back {} to {from_version}", tx.release_version),
            detail: detail.clone(),
            rollback_target,
            rollback_ok,
            pinned_operations: Vec::new(),
        },
    );
    let _ = append_upgrade_receipt(
        opts.home_dir,
        UpgradeReceipt {
            schema_version: 1,
            id: String::new(),
            timestamp: now,
            host_os: opts.host_os.clone(),
            host_arch: opts.host_arch.clone(),
            from_version: from_version.to_owned(),
            to_version: tx.release_version.clone(),
            from_digest: tx.from_digest.clone(),
            to_digest: tx.manifest_digest.clone(),
            channel: tx.manifest.channel.clone(),
            duration_ms,
            health_gate_ms: tx.health_gate_ms,
            rolled_back: true,
            reason: REASON_HEALTH_GATE_FAILED.to_owned(),
            detail,
            rollback_ok: Some(rollback_ok),
        },
    );
    let _ = record_state(
        opts.home_dir,
        tx,
        STATE_ROLLED_BACK,
        Vec::new(),
        Some(UpdateStateError {
            reason: REASON_HEALTH_GATE_FAILED.to_owned(),
            message: format!("rolled back {} to {from_version}", tx.release_version),
        }),
        clock,
    );
    Err(cause)
}

pub(crate) fn reconcile_metadata(
    opts: &UpdaterOptions<'_>,
    tx: &TxInput,
    release_dir: &Path,
    result: &mut UpdateResult,
    clock: &dyn UpdaterClock,
) -> CliResult<()> {
    if tx.manifest.channel == CHANNEL_LOCAL {
        let lease = DevOverride {
            schema_version: STATE_SCHEMA_VERSION,
            active: true,
            version: tx.release_version.clone(),
            commit: tx.manifest.commit.clone(),
            dirty: tx.manifest.dirty,
            manifest_digest: tx.manifest_digest.clone(),
            installed_at: now_rfc3339(clock),
            return_channel: normalize_return_channel(&tx.return_channel).to_owned(),
        };
        write_dev_override(opts.home_dir, &lease)?;
        result.dev_override = Some(lease);
    } else {
        result.cleared_dev_override = clear_dev_override(opts.home_dir)?;
    }
    write_host_component_receipts(
        opts.home_dir,
        &opts.host_os,
        &opts.host_arch,
        &tx.manifest,
        release_dir,
        clock,
    )?;
    advance_and_persist_floor(opts.home_dir, &tx.manifest, tx.allow_downgrade, clock)
}

pub(crate) fn finalize_activation(
    opts: &UpdaterOptions<'_>,
    tx: &TxInput,
    release_dir: &Path,
    result: &mut UpdateResult,
    clock: &dyn UpdaterClock,
) -> CliResult<()> {
    reconcile_metadata(opts, tx, release_dir, result, clock)?;
    clear_staged_and_update_floor(opts.home_dir, &tx.manifest, tx.allow_downgrade, clock)?;
    append_upgrade_receipt(
        opts.home_dir,
        UpgradeReceipt {
            schema_version: 1,
            id: String::new(),
            timestamp: now_rfc3339(clock),
            host_os: opts.host_os.clone(),
            host_arch: opts.host_arch.clone(),
            from_version: version_from_target(&result.previous_target),
            to_version: tx.release_version.clone(),
            from_digest: tx.from_digest.clone(),
            to_digest: tx.manifest_digest.clone(),
            channel: tx.manifest.channel.clone(),
            duration_ms: clock.now_ms().saturating_sub(tx.tx_start_ms).max(0),
            health_gate_ms: tx.health_gate_ms,
            rolled_back: false,
            reason: "ok".to_owned(),
            detail: String::new(),
            rollback_ok: None,
        },
    )
}

pub(crate) fn with_privileged(
    opts: &UpdaterOptions<'_>,
    mut result: UpdateResult,
    release_dir: &Path,
    tx: &TxInput,
) -> CliResult<UpdateResult> {
    let platform = opts.platform();
    let mut pending = Vec::new();
    if let Some(plat) = tx.manifest.platforms.get(&platform) {
        for (name, comp) in &plat.components {
            if !comp.privileged {
                continue;
            }
            let Some(target) = opts.privileged_target(name) else {
                continue;
            };
            if !target.exists() {
                continue;
            }
            let (installed_sha, _) = file_sha256_and_size(&target)?;
            if installed_sha != comp.binary_sha256 {
                pending.push(PendingPrivilegedComponent {
                    name: name.clone(),
                    staged_path: release_dir.join(&platform).join(name).display().to_string(),
                    target: target.display().to_string(),
                    staged_sha256: comp.binary_sha256.clone(),
                    installed_sha256: installed_sha,
                });
            }
        }
    }
    let pending_path = install_root(opts.home_dir).join(PENDING_PRIVILEGED_FILENAME);
    if pending.is_empty() {
        let _ = fs::remove_file(&pending_path);
        return Ok(result);
    }
    write_json_file(
        &pending_path,
        &PendingPrivileged {
            schema_version: STATE_SCHEMA_VERSION,
            version: tx.release_version.clone(),
            release_dir: release_dir.display().to_string(),
            manifest_digest: tx.manifest_digest.clone(),
            components: pending,
        },
    )?;
    result.pending_privileged = true;
    result.privileged_hint = PRIVILEGED_FINALIZE_HINT.to_owned();
    Ok(result)
}

pub(crate) fn record_state(
    home: &Path,
    tx: &TxInput,
    state: &str,
    pinned: Vec<String>,
    error: Option<UpdateStateError>,
    clock: &dyn UpdaterClock,
) -> CliResult<()> {
    let floors = read_update_state(home)?
        .map(|s| s.min_release_epoch)
        .unwrap_or_default();
    write_update_state(
        home,
        &UpdateState {
            schema_version: STATE_SCHEMA_VERSION,
            state: state.to_owned(),
            available_version: tx.release_version.clone(),
            manifest_digest: tx.manifest_digest.clone(),
            pinned_operations: pinned,
            min_release_epoch: floors,
            error,
            updated_at: now_rfc3339(clock),
        },
    )
}

pub(crate) fn is_daemon_managed(opts: &UpdaterOptions<'_>) -> bool {
    let root = install_root(opts.home_dir);
    matches!(
        is_managed_swd_link(&bin_path(opts.home_dir, "swd"), &root),
        Ok((_, true))
    ) || matches!(
        is_managed_swd_link(&bin_path(opts.home_dir, "forged"), &root),
        Ok((_, true))
    ) || probe_daemon(opts).ok().flatten().is_some()
}
